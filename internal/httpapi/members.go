package httpapi

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/httpapi/apigen"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/tenancy"
)

// ListMembers lists the Members of the caller's Tenant.
func (s *Server) ListMembers(ctx context.Context, r apigen.ListMembersRequestObject) (apigen.ListMembersResponseObject, error) {
	c, err := caller(ctx)
	if err != nil {
		return nil, err
	}
	limit, after, err := pageOf(r.Params.Limit, r.Params.Cursor)
	if err != nil {
		return nil, err
	}
	q, err := memberQuery(r.Params)
	if err != nil {
		return nil, err
	}
	q.After, q.PageSize = after, int32(limit)+1 // #nosec G115 -- at most maxLimit; one more tells whether a page follows
	var rows []tenancy.Member
	err = InTenant(ctx, s.Pool, func(tx pgx.Tx) error {
		if a := r.Params.Attribute; a != nil {
			key, text, _ := strings.Cut(*a, ":")
			v, err := tenancy.AttributeFromText(ctx, tx, c.TenantID, key, text)
			var refused *tenancy.AttributeError
			if errors.As(err, &refused) {
				code, detail := attributeFault(refused)
				return badQuery("attribute", code, detail)
			}
			if err != nil {
				return err
			}
			q.Attributes = tenancy.Attributes{key: v}
		}
		var err error
		rows, err = tenancy.ListMembers(ctx, tx, c.TenantID, q)
		return err
	})
	if err != nil {
		return nil, err
	}
	rows, next := page(rows, limit, func(m tenancy.Member) uuid.UUID { return m.ID })
	out := apigen.ListMembers200JSONResponse{Data: []apigen.Member{}, NextCursor: next}
	for _, m := range rows {
		out.Data = append(out.Data, member(m))
	}
	return out, nil
}

// memberQuery reads the filters that need no database.
func memberQuery(p apigen.ListMembersParams) (tenancy.MemberQuery, error) {
	var q tenancy.MemberQuery
	if p.Status != nil {
		q.Status = tenancy.MembershipStatus(*p.Status)
		if !slices.Contains([]tenancy.MembershipStatus{tenancy.MembershipPending, tenancy.MembershipActive, tenancy.MembershipSuspended}, q.Status) {
			return q, badQuery("status", "invalid_value", "Must be pending, active or suspended")
		}
	}
	if p.Role != nil {
		id, err := pathID("rol_", *p.Role)
		if err != nil {
			return q, badQuery("role", "invalid_value", "Must be a Role ID")
		}
		q.RoleID = uuid.NullUUID{UUID: id, Valid: true}
	}
	if p.Attribute != nil {
		key, value, ok := strings.Cut(*p.Attribute, ":")
		if !ok || !tenancy.ValidAttributeKey(key) || value == "" || !utf8.ValidString(value) {
			return q, badQuery("attribute", "invalid_format", "Must be key:value")
		}
	}
	if p.Identifier != nil {
		_, value, err := identity.ParseIdentifier(*p.Identifier, "")
		if err != nil {
			return q, badQuery("identifier", "invalid_format", "Must be an email address or a phone number in E.164 form, with + encoded as %2B")
		}
		q.Identifier = value
	}
	return q, nil
}

// inMember runs fn in the caller's Tenant with the Member a path names.
// Another Tenant's is not found.
func (s *Server) inMember(ctx context.Context, mem string, fn func(tx pgx.Tx, m tenancy.Member) error) error {
	id, err := pathID("mem_", mem)
	if err != nil {
		return err
	}
	err = InTenant(ctx, s.Pool, func(tx pgx.Tx) error {
		c, err := caller(ctx)
		if err != nil {
			return err
		}
		m, err := tenancy.GetMember(ctx, tx, c.TenantID, id)
		if err != nil {
			return err
		}
		return fn(tx, m)
	})
	if errors.Is(err, tenancy.ErrMembershipNotFound) {
		return ErrNotFound
	}
	return err
}

// GetMember returns one Member with its ETag.
func (s *Server) GetMember(ctx context.Context, r apigen.GetMemberRequestObject) (apigen.GetMemberResponseObject, error) {
	var out apigen.Member
	if err := s.inMember(ctx, r.Mem, func(_ pgx.Tx, m tenancy.Member) error {
		out = member(m)
		return nil
	}); err != nil {
		return nil, err
	}
	return apigen.GetMember200JSONResponse{Body: out, Headers: apigen.GetMember200ResponseHeaders{ETag: &out.Etag}}, nil
}

// UpdateMember changes a Member's status, Tenant Attributes, or both.
func (s *Server) UpdateMember(ctx context.Context, r apigen.UpdateMemberRequestObject) (apigen.UpdateMemberResponseObject, error) {
	c, err := caller(ctx)
	if err != nil {
		return nil, err
	}
	// The contract asks for one of the scopes; each part needs its own.
	for scope, asked := range map[string]bool{"users:update": r.Body.Status != nil, "attributes:write": r.Body.Attributes != nil} {
		if asked && !slices.Contains(c.Scopes, scope) {
			return nil, &Error{Status: http.StatusForbidden, Code: "insufficient_scope", Title: "The token does not allow this", Detail: "Required scope: " + scope}
		}
	}
	change, err := memberChange(r.Body)
	if err != nil {
		return nil, err
	}
	if change.Version, err = versionOf(r.Params.IfMatch); err != nil {
		return nil, err
	}
	var out apigen.Member
	if err := s.inMember(ctx, r.Mem, func(tx pgx.Tx, m tenancy.Member) error {
		if change.Status == tenancy.MembershipSuspended {
			if err := c.mayEnd(ctx, tx, m); err != nil {
				return err
			}
		}
		if err := tenancy.UpdateMember(ctx, tx, c.TenantID, m.ID, change, c.Actor); err != nil {
			return memberError(err)
		}
		m, err := tenancy.GetMember(ctx, tx, c.TenantID, m.ID)
		out = member(m)
		return err
	}); err != nil {
		return nil, err
	}
	return apigen.UpdateMember200JSONResponse{Body: out, Headers: apigen.UpdateMember200ResponseHeaders{ETag: &out.Etag}}, nil
}

func memberChange(b *apigen.MemberUpdate) (tenancy.MemberChange, error) {
	var change tenancy.MemberChange
	if b.Status == nil && b.Attributes == nil {
		return change, invalid(fieldError("", "required", "Give status, attributes or both"))
	}
	if b.Status != nil {
		change.Status = tenancy.MembershipStatus(*b.Status)
		if change.Status != tenancy.MembershipActive && change.Status != tenancy.MembershipSuspended {
			return change, invalid(fieldError("/status", "invalid_value", "Must be active or suspended"))
		}
	}
	if b.Attributes != nil {
		change.Attributes = tenancy.Attributes{}
		for key, v := range *b.Attributes {
			if v == nil {
				change.Attributes[key] = nil // removes it
			} else {
				change.Attributes[key] = *v
			}
		}
	}
	return change, nil
}

func memberError(err error) error {
	var attribute *tenancy.AttributeError
	switch {
	case errors.Is(err, tenancy.ErrVersionConflict):
		return errChanged
	case errors.Is(err, tenancy.ErrMembershipPending):
		return &Error{Status: http.StatusConflict, Code: "invalid_state", Title: "The Membership is pending",
			Detail: "It can change once its Invitation is accepted"}
	case errors.As(err, &attribute):
		return userError(err)
	}
	return err
}

// RemoveMember removes a Membership; the Account stays.
func (s *Server) RemoveMember(ctx context.Context, r apigen.RemoveMemberRequestObject) (apigen.RemoveMemberResponseObject, error) {
	c, err := caller(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.inMember(ctx, r.Mem, func(tx pgx.Tx, m tenancy.Member) error {
		if err := c.mayEnd(ctx, tx, m); err != nil {
			return err
		}
		return tenancy.RemoveMemberByID(ctx, tx, c.TenantID, m.ID, c.Actor)
	}); err != nil {
		return nil, err
	}
	return apigen.RemoveMember204Response{}, nil
}

// AssignRole gives a Member a Role.
func (s *Server) AssignRole(ctx context.Context, r apigen.AssignRoleRequestObject) (apigen.AssignRoleResponseObject, error) {
	c, err := caller(ctx)
	if err != nil {
		return nil, err
	}
	role, badRole := pathID("rol_", r.Body.RoleId)
	if badRole != nil {
		return nil, invalid(fieldError("/role_id", "invalid_format", "Must be a Role ID"))
	}
	var out apigen.Member
	if err := s.inMember(ctx, r.Mem, func(tx pgx.Tx, m tenancy.Member) error {
		// FindRole also leaves out Clients the Tenant cannot use now.
		_, err := clients.FindRole(ctx, tx, c.TenantID, role, "")
		if err == nil {
			err = clients.AssignRole(ctx, tx, c.TenantID, m.ID, role, c.Actor)
		}
		if errors.Is(err, clients.ErrRoleNotFound) {
			return &Error{Status: http.StatusUnprocessableEntity, Code: "role_not_assignable", Title: "The Role cannot be assigned in this Tenant",
				Errors: []apigen.FieldError{fieldError("/role_id", "not_assignable", "No Client this Tenant can use defines it")}}
		}
		if err != nil {
			return err
		}
		m, err = tenancy.GetMember(ctx, tx, c.TenantID, m.ID)
		out = member(m)
		return err
	}); err != nil {
		return nil, err
	}
	return apigen.AssignRole200JSONResponse{Body: out, Headers: apigen.AssignRole200ResponseHeaders{ETag: &out.Etag}}, nil
}

// UnassignRole takes a Role from a Member.
func (s *Server) UnassignRole(ctx context.Context, r apigen.UnassignRoleRequestObject) (apigen.UnassignRoleResponseObject, error) {
	c, err := caller(ctx)
	if err != nil {
		return nil, err
	}
	role, err := pathID("rol_", r.Rol)
	if err != nil {
		return nil, err
	}
	if err := s.inMember(ctx, r.Mem, func(tx pgx.Tx, m tenancy.Member) error {
		err := clients.UnassignRole(ctx, tx, c.TenantID, m.ID, role, c.Actor)
		if errors.Is(err, clients.ErrRoleNotFound) {
			return ErrNotFound
		}
		return err
	}); err != nil {
		return nil, err
	}
	return apigen.UnassignRole204Response{}, nil
}

// ListMemberGrants lists a Member's active Grants in the caller's Tenant.
func (s *Server) ListMemberGrants(ctx context.Context, r apigen.ListMemberGrantsRequestObject) (apigen.ListMemberGrantsResponseObject, error) {
	limit, after, err := pageOf(r.Params.Limit, r.Params.Cursor)
	if err != nil {
		return nil, err
	}
	var rows []session.TenantGrant
	if err := s.inMember(ctx, r.Mem, func(tx pgx.Tx, m tenancy.Member) error {
		if m.AccountID == uuid.Nil {
			return nil // pending: never signed in here
		}
		var err error
		rows, err = session.GrantsInTenant(ctx, tx, m.TenantID, m.AccountID, after, int32(limit)+1) // #nosec G115 -- at most maxLimit
		return err
	}); err != nil {
		return nil, err
	}
	rows, next := page(rows, limit, func(g session.TenantGrant) uuid.UUID { return g.ID })
	out := apigen.ListMemberGrants200JSONResponse{Data: []apigen.Grant{}, NextCursor: next}
	for _, g := range rows {
		out.Data = append(out.Data, apigen.Grant{
			Id: "grt_" + g.ID.String(), ClientId: "cli_" + g.ClientID.String(), ClientName: g.ClientName, Scopes: g.Scopes,
			CreatedAt: g.CreatedAt.UTC(), LastUsedAt: g.LastUsedAt.UTC(), ExpiresAt: g.ExpiresAt.UTC(),
		})
	}
	return out, nil
}

// RevokeMemberGrants cuts a Member off in the caller's Tenant (docs/04 F10).
func (s *Server) RevokeMemberGrants(ctx context.Context, r apigen.RevokeMemberGrantsRequestObject) (apigen.RevokeMemberGrantsResponseObject, error) {
	c, err := caller(ctx)
	if err != nil {
		return nil, err
	}
	var n int
	if err := s.inMember(ctx, r.Mem, func(tx pgx.Tx, m tenancy.Member) error {
		var err error
		n, err = tenancy.RevokeMemberGrants(ctx, tx, c.TenantID, m.ID, c.Actor)
		return err
	}); err != nil {
		return nil, err
	}
	return apigen.RevokeMemberGrants200JSONResponse{RevokedGrants: n}, nil
}

func member(m tenancy.Member) apigen.Member {
	text := func(s string) *string {
		if s == "" {
			return nil
		}
		return &s
	}
	p := m.Profile
	out := apigen.Member{
		Id: "mem_" + m.ID.String(), Status: apigen.MembershipStatus(m.Status),
		Profile:     apigen.Profile{Name: text(p.Name), GivenName: text(p.GivenName), FamilyName: text(p.FamilyName), Picture: text(p.Picture)},
		Identifiers: []apigen.Identifier{}, Roles: roleSummaries(m.Roles), Attributes: apigen.TenantAttributes(m.Attributes),
		TenantAdmin: m.TenantAdmin, CreatedAt: m.CreatedAt.UTC(), UpdatedAt: m.UpdatedAt.UTC(), Etag: etag(m.Version),
	}
	if m.AccountID != uuid.Nil {
		id := "acc_" + m.AccountID.String()
		out.AccountId = &id
	}
	if p.Locale != "" {
		l := apigen.ProfileLocale(p.Locale)
		out.Profile.Locale = &l
	}
	for kind, value := range map[identity.Kind]string{identity.KindEmail: m.Email, identity.KindPhone: m.Phone} {
		if value != "" {
			out.Identifiers = append(out.Identifiers, apigen.Identifier{Kind: apigen.IdentifierKind(kind), Value: value})
		}
	}
	slices.SortFunc(out.Identifiers, func(a, b apigen.Identifier) int { return strings.Compare(string(a.Kind), string(b.Kind)) })
	return out
}

func etag(version int64) string { return `"` + strconv.FormatInt(version, 10) + `"` }

// errChanged answers an If-Match that names an older version.
var errChanged = &Error{Status: http.StatusPreconditionFailed, Code: "precondition_failed", Title: "The resource has changed",
	Detail: "Read it again and repeat the change with its new ETag"}

// checkTag compares If-Match with the current ETag of what the transaction
// has locked.
func checkTag(ifMatch, current string) error {
	if !etagPattern.MatchString(ifMatch) {
		return errBadTag
	}
	if ifMatch != current {
		return errChanged
	}
	return nil
}

var errBadTag = badRequest("If-Match must be one ETag in double quotes, as it was returned")

var etagPattern = regexp.MustCompile(`^"[!#-~]+"$`)

// versionOf reads If-Match: one strong ETag. One that is not ours names no
// version, so it matches none.
func versionOf(ifMatch string) (int64, error) {
	if !etagPattern.MatchString(ifMatch) {
		return 0, errBadTag
	}
	v, err := strconv.ParseInt(strings.Trim(ifMatch, `"`), 10, 64)
	if err != nil || etag(v) != ifMatch {
		return 0, nil // versions start at 1
	}
	return v, nil
}
