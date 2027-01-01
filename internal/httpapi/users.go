package httpapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/httpapi/apigen"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/locale"
	"github.com/fireab/iam/internal/onboarding"
	"github.com/fireab/iam/internal/policy"
	"github.com/fireab/iam/internal/tenancy"
)

// CreateUser adds a person to the caller's Tenant (docs/04 F7). Nothing it
// answers depends on whether they had an Account.
func (s *Server) CreateUser(ctx context.Context, r apigen.CreateUserRequestObject) (apigen.CreateUserResponseObject, error) {
	c, err := caller(ctx)
	if err != nil {
		return nil, err
	}
	in, err := userRequest(r.Body)
	if err != nil {
		return nil, err
	}
	out, err := s.Onboarding.Create(ctx, c.onboarder(), in, c.Actor)
	if err != nil {
		return nil, userError(err)
	}
	return apigen.CreateUser202JSONResponse{
		InvitationId: "inv_" + out.InvitationID.String(), MembershipId: "mem_" + out.MembershipID.String(), Status: "pending",
	}, nil
}

const (
	maxRoles        = 100
	maxTempPassword = 256
)

// userRequest checks the body against the contract, which the generated code
// does not, and collects every fault.
func userRequest(b *apigen.UserCreate) (onboarding.Request, error) {
	var bad fieldErrors
	in := onboarding.Request{Kind: identity.Kind(b.Identifier.Kind), Identifier: b.Identifier.Value}
	if in.Kind != identity.KindEmail && in.Kind != identity.KindPhone {
		bad.add("/identifier/kind", "invalid_value", "Must be email or phone")
	}
	if in.Identifier == "" || len(in.Identifier) > 254 {
		bad.add("/identifier/value", "invalid_length", "Must have 1 to 254 characters")
	}
	if p := b.Profile; p != nil {
		text := func(name string, v *string, limit int) string {
			if v == nil {
				return ""
			}
			if utf8.RuneCountInString(*v) > limit || strings.ContainsFunc(*v, unicode.IsControl) {
				bad.add("/profile/"+name, "invalid_format", fmt.Sprintf("Must have at most %d characters and no control characters", limit))
			}
			return strings.TrimSpace(*v)
		}
		in.Profile = onboarding.Profile{
			Name: text("name", p.Name, 200), GivenName: text("given_name", p.GivenName, 100),
			FamilyName: text("family_name", p.FamilyName, 100), Picture: text("picture", p.Picture, 2000),
		}
		if in.Profile.Picture != "" {
			if u, err := url.Parse(in.Profile.Picture); err != nil || u.Scheme != "https" || u.Host == "" {
				bad.add("/profile/picture", "invalid_format", "Must be an https URL")
			}
		}
		if p.Locale != nil {
			if in.Profile.Locale = string(*p.Locale); !slices.Contains(locale.All, in.Profile.Locale) {
				bad.add("/profile/locale", "invalid_value", "Must be en or am")
			}
		}
	}
	if b.Attributes != nil {
		in.Attributes = tenancy.Attributes(*b.Attributes)
	}
	if b.Roles != nil {
		in.Roles = roleRefs(*b.Roles, &bad)
	}
	if b.OnboardingMethod != nil {
		if in.Method = string(*b.OnboardingMethod); !slices.Contains(policy.OnboardingMethods, in.Method) {
			bad.add("/onboarding_method", "invalid_value", "Must be email_link, sms_code or temp_password")
		}
	}
	if b.TempPassword != nil {
		in.TempPassword = *b.TempPassword
		if n := utf8.RuneCountInString(in.TempPassword); n < 8 || n > maxTempPassword {
			bad.add("/temp_password", "invalid_length", "Must have 8 to 256 characters")
		}
	}
	return in, bad.err()
}

func roleRefs(roles []string, bad *fieldErrors) []onboarding.RoleRef {
	if len(roles) > maxRoles {
		bad.add("/roles", "invalid_length", fmt.Sprintf("Must have at most %d items", maxRoles))
		return nil
	}
	seen := map[string]bool{}
	out := make([]onboarding.RoleRef, len(roles))
	for i, r := range roles {
		at := fmt.Sprintf("/roles/%d", i)
		if r == "" || utf8.RuneCountInString(r) > 128 || strings.ContainsFunc(r, unicode.IsControl) {
			bad.add(at, "invalid_format", "Must be a Role ID or a Role name")
		}
		if seen[r] {
			bad.add(at, "duplicate", "Is in the list twice")
		}
		seen[r] = true
		out[i].Name = r
		if raw, ok := strings.CutPrefix(r, "rol_"); ok {
			if id, err := uuid.Parse(raw); err == nil && id != uuid.Nil {
				out[i] = onboarding.RoleRef{ID: id}
			}
		}
	}
	return out
}

// userError words a refusal of the onboarding service.
func userError(err error) error {
	var role *onboarding.RoleError
	var attribute *tenancy.AttributeError
	unprocessable := func(code, title string, f ...apigen.FieldError) error {
		return &Error{Status: http.StatusUnprocessableEntity, Code: code, Title: title, Errors: f}
	}
	switch {
	case errors.Is(err, tenancy.ErrAlreadyMember):
		return &Error{Status: http.StatusConflict, Code: "already_member", Title: "The person is already a Member of this Tenant, or invited"}
	case errors.Is(err, onboarding.ErrMethodNotAllowed):
		return unprocessable("onboarding_method_not_allowed", "The Onboarding Method is not allowed",
			fieldError("/onboarding_method", "not_allowed", "The Tenant Policy and this Service Client must both allow it. Without one, the Policy's default is used"))
	case errors.Is(err, onboarding.ErrMethodIdentifier):
		return invalid(fieldError("/onboarding_method", "wrong_identifier_kind", "email_link needs an email address, sms_code a phone number"))
	case errors.Is(err, onboarding.ErrTempPassword):
		return invalid(fieldError("/temp_password", "invalid_value", "Is required with the method temp_password, and only allowed with it"))
	case errors.Is(err, onboarding.ErrUnreachable):
		return invalid(fieldError("/identifier/value", "unreachable", "This Tenant cannot send messages to it"))
	case errors.Is(err, identity.ErrInvalidEmail):
		return invalid(fieldError("/identifier/value", "invalid_format", "Is not an email address"))
	case errors.Is(err, identity.ErrInvalidPhone):
		return invalid(fieldError("/identifier/value", "invalid_format", "Is not a phone number in E.164 form"))
	case errors.Is(err, identity.ErrPasswordTooShort), errors.Is(err, identity.ErrPasswordTooLong),
		errors.Is(err, identity.ErrPasswordBreached), errors.Is(err, identity.ErrPasswordInvalid):
		return unprocessable("password_refused", "The temporary password is refused",
			fieldError("/temp_password", "refused", "Is too short for the Tenant Policy, too long, or on a list of breached passwords"))
	case errors.As(err, &role):
		at := fmt.Sprintf("/roles/%d", role.Index)
		if errors.Is(err, clients.ErrRoleAmbiguous) {
			return unprocessable("role_ambiguous", "Several Clients define a Role of this name", fieldError(at, "ambiguous", "Use the Role ID"))
		}
		return unprocessable("role_not_assignable", "The Role cannot be assigned in this Tenant", fieldError(at, "not_assignable", "No Client this Tenant can use defines it"))
	case errors.As(err, &attribute):
		code, detail := attributeFault(attribute)
		return invalid(fieldError("/attributes/"+pointerEscape.Replace(attribute.Key), code, detail))
	}
	return err
}

// attributeFault words what is wrong with a Tenant Attribute.
func attributeFault(e *tenancy.AttributeError) (code, detail string) {
	switch {
	case errors.Is(e, tenancy.ErrUnknownAttribute):
		return "unknown", "The Tenant does not define this attribute"
	case errors.Is(e, tenancy.ErrMissingAttribute):
		return "required", "The Tenant requires this attribute"
	}
	return "invalid_value", "Must be " + e.Want
}
