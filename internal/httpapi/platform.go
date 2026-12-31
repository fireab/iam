package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/google/uuid"
	"github.com/oapi-codegen/nullable"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/httpapi/apigen"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/onboarding"
	"github.com/fireab/iam/internal/platform/redis"
	"github.com/fireab/iam/internal/platformadmin"
	"github.com/fireab/iam/internal/tenancy"
	"github.com/fireab/iam/internal/token"
)

type platformKey struct{}

// PlatformFrom is the Platform Admin of an authorized /platform request.
func PlatformFrom(ctx context.Context) (platformadmin.Caller, bool) {
	c, ok := ctx.Value(platformKey{}).(platformadmin.Caller)
	return c, ok
}

// reasonHeader carries why a Platform Admin makes a call.
const reasonHeader = "X-IAM-Reason"

// authorizePlatform guards a /platform operation: a session of the Platform
// console, for a write the CSRF token, and always a reason. A bearer token and
// an ordinary IAM Session count for nothing here.
func (h *handler) authorizePlatform(next http.Handler, w http.ResponseWriter, r *http.Request) {
	sess, err := h.Platform(r)
	if errors.Is(err, platformadmin.ErrNotAdmin) {
		h.unauthenticated(w, r, "")
		return
	}
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	if !h.withinLimit(w, r, redis.RateLimitAccount, sess.AccountID, h.Limits.PerAccount) {
		return
	}
	if r.Method != http.MethodGet && !h.PlatformCSRF(r, sess.ID) {
		h.writeError(w, r, errCSRF)
		return
	}
	raw := r.Header.Get(reasonHeader)
	if raw == "" {
		h.writeError(w, r, &Error{Status: http.StatusBadRequest, Code: "reason_missing", Title: "A reason is required",
			Detail: "Send in " + reasonHeader + " why you do this, for example a ticket ID"})
		return
	}
	reason, err := url.PathUnescape(raw)
	reason, ok := platformadmin.ValidReason(reason)
	if err != nil || !ok {
		h.writeError(w, r, badRequest(reasonHeader+" must be 1 to 500 characters of percent-encoded UTF-8, without control characters"))
		return
	}
	next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), platformKey{}, platformadmin.CallerOf(r, sess, reason))))
}

// admin is PlatformFrom for a handler: authorize has put it there.
func admin(ctx context.Context) (platformadmin.Caller, error) {
	c, ok := PlatformFrom(ctx)
	if !ok {
		return c, errNoCaller
	}
	return c, nil
}

// platformError words a refusal of internal/platformadmin.
func platformError(err error) error {
	state := func(title, detail string) error {
		return &Error{Status: http.StatusConflict, Code: "invalid_state", Title: title, Detail: detail}
	}
	var role *platformadmin.RoleError
	switch {
	case err == nil:
		return nil
	case errors.Is(err, tenancy.ErrNotFound), errors.Is(err, identity.ErrNotFound), errors.Is(err, platformadmin.ErrNotAdmin):
		return ErrNotFound
	case errors.Is(err, platformadmin.ErrChanged):
		return errChanged
	case errors.Is(err, platformadmin.ErrReauthenticate):
		return &Error{Status: http.StatusForbidden, Code: "reauthentication_required", Title: "A recent sign-in is needed",
			Detail: "Confirm with the passkey in the Platform console first"}
	case errors.Is(err, tenancy.ErrSlugTaken):
		return errExists
	case errors.Is(err, tenancy.ErrInvalidTenant):
		return invalid(fieldError("", "invalid_value", "The slug must be lowercase letters, digits and inner hyphens, not a UUID, and the name must not be blank"))
	case errors.Is(err, tenancy.ErrNotActive):
		return state("The Tenant is not active", "")
	case errors.Is(err, tenancy.ErrNotRestorable):
		return state("The Tenant is not suspended", "Only a suspended Tenant can be restored, for 30 days, or deleted")
	case errors.Is(err, identity.ErrAlreadyDisabled):
		return state("The Account is disabled already", "")
	case errors.Is(err, identity.ErrNotDisabled):
		return state("The Account is not disabled", "")
	case errors.Is(err, platformadmin.ErrBeingDeleted):
		return state("The Account is being deleted", "")
	case errors.Is(err, platformadmin.ErrIsAdmin):
		return state("The Account is a Platform Admin", "Remove the role first")
	case errors.Is(err, token.ErrNextKeyTooNew):
		return state("The next key is too new", "Some Clients may not have it yet. Try again in "+token.AnnounceWindow.String())
	case errors.Is(err, platformadmin.ErrAlreadyAdmin):
		return errExists
	case errors.Is(err, platformadmin.ErrLastAdmin):
		return &Error{Status: http.StatusConflict, Code: "last_platform_admin", Title: "Nobody else could open the Platform console"}
	case errors.Is(err, platformadmin.ErrNotEligible):
		return &Error{Status: http.StatusUnprocessableEntity, Code: "account_not_eligible", Title: "The Account cannot become a Platform Admin",
			Detail: "It must exist, be active and have a passkey"}
	case errors.As(err, &role):
		if errors.Is(err, clients.ErrRoleNotFound) {
			return userError(&onboarding.RoleError{Index: role.Index, Err: role.Err})
		}
		return err
	}
	if _, own := errors.AsType[*Error](clientError(err)); own {
		return clientError(err)
	}
	return userError(err)
}

func tenant(t tenancy.Tenant) apigen.Tenant {
	return apigen.Tenant{
		Id: "ten_" + t.ID.String(), Slug: t.Slug, Name: t.Name, Status: apigen.TenantStatus(t.Status),
		SuspendedAt: nullableTime(t.SuspendedAt), PurgeAfter: nullableTime(t.PurgeAfter),
		CreatedAt: t.CreatedAt.UTC(), UpdatedAt: t.UpdatedAt.UTC(), Etag: etag(t.Version),
	}
}

func nullableTime(t time.Time) nullable.Nullable[time.Time] {
	if t.IsZero() {
		return nullable.NewNullNullable[time.Time]()
	}
	return nullable.NewNullableWithValue(t.UTC())
}

// ListTenants lists every Tenant.
func (s *Server) ListTenants(ctx context.Context, r apigen.ListTenantsRequestObject) (apigen.ListTenantsResponseObject, error) {
	c, err := admin(ctx)
	if err != nil {
		return nil, err
	}
	limit, after, err := pageOf(r.Params.Limit, r.Params.Cursor)
	if err != nil {
		return nil, err
	}
	var status tenancy.TenantStatus
	if r.Params.Status != nil {
		status = tenancy.TenantStatus(*r.Params.Status)
		if status != tenancy.TenantActive && status != tenancy.TenantSuspended && status != tenancy.TenantDeleted {
			return nil, badQuery("status", "invalid_value", "Must be active, suspended or deleted")
		}
	}
	rows, err := s.Admin.Tenants(ctx, c, status, after, int32(limit)+1) // #nosec G115 -- at most maxLimit
	if err != nil {
		return nil, platformError(err)
	}
	rows, next := page(rows, limit, func(t tenancy.Tenant) uuid.UUID { return t.ID })
	out := apigen.ListTenants200JSONResponse{Data: []apigen.Tenant{}, NextCursor: next}
	for _, t := range rows {
		out.Data = append(out.Data, tenant(t))
	}
	return out, nil
}

// CreateTenant creates a Tenant.
func (s *Server) CreateTenant(ctx context.Context, r apigen.CreateTenantRequestObject) (apigen.CreateTenantResponseObject, error) {
	c, err := admin(ctx)
	if err != nil {
		return nil, err
	}
	t, err := s.Admin.CreateTenant(ctx, c, r.Body.Slug, r.Body.Name)
	if err != nil {
		return nil, platformError(err)
	}
	out := tenant(t)
	return apigen.CreateTenant201JSONResponse{Body: out, Headers: apigen.CreateTenant201ResponseHeaders{
		ETag: &out.Etag, Location: location("platform/tenants", out.Id),
	}}, nil
}

// onTenant runs one call on the Tenant a path names.
func onTenant(ctx context.Context, ten string, f func(platformadmin.Caller, uuid.UUID) (tenancy.Tenant, error)) (apigen.Tenant, error) {
	c, err := admin(ctx)
	if err != nil {
		return apigen.Tenant{}, err
	}
	id, err := pathID("ten_", ten)
	if err != nil {
		return apigen.Tenant{}, err
	}
	t, err := f(c, id)
	return tenant(t), platformError(err)
}

// GetTenant returns one Tenant, with its ETag.
func (s *Server) GetTenant(ctx context.Context, r apigen.GetTenantRequestObject) (apigen.GetTenantResponseObject, error) {
	out, err := onTenant(ctx, r.Ten, func(c platformadmin.Caller, id uuid.UUID) (tenancy.Tenant, error) { return s.Admin.Tenant(ctx, c, id) })
	if err != nil {
		return nil, err
	}
	return apigen.GetTenant200JSONResponse{Body: out, Headers: apigen.GetTenant200ResponseHeaders{ETag: &out.Etag}}, nil
}

// UpdateTenant changes a Tenant's slug or name.
func (s *Server) UpdateTenant(ctx context.Context, r apigen.UpdateTenantRequestObject) (apigen.UpdateTenantResponseObject, error) {
	version, err := versionOf(r.Params.IfMatch)
	if err != nil {
		return nil, err
	}
	if r.Body.Slug == nil && r.Body.Name == nil {
		return nil, errNothingToChange
	}
	out, err := onTenant(ctx, r.Ten, func(c platformadmin.Caller, id uuid.UUID) (tenancy.Tenant, error) {
		return s.Admin.UpdateTenant(ctx, c, id, platformadmin.TenantChange{Version: version, Slug: r.Body.Slug, Name: r.Body.Name})
	})
	if err != nil {
		return nil, err
	}
	return apigen.UpdateTenant200JSONResponse{Body: out, Headers: apigen.UpdateTenant200ResponseHeaders{ETag: &out.Etag}}, nil
}

// SuspendTenant suspends a Tenant.
func (s *Server) SuspendTenant(ctx context.Context, r apigen.SuspendTenantRequestObject) (apigen.SuspendTenantResponseObject, error) {
	out, err := onTenant(ctx, r.Ten, func(c platformadmin.Caller, id uuid.UUID) (tenancy.Tenant, error) {
		return s.Admin.SuspendTenant(ctx, c, id)
	})
	if err != nil {
		return nil, err
	}
	return apigen.SuspendTenant200JSONResponse{Body: out, Headers: apigen.SuspendTenant200ResponseHeaders{ETag: &out.Etag}}, nil
}

// RestoreTenant restores a suspended Tenant.
func (s *Server) RestoreTenant(ctx context.Context, r apigen.RestoreTenantRequestObject) (apigen.RestoreTenantResponseObject, error) {
	out, err := onTenant(ctx, r.Ten, func(c platformadmin.Caller, id uuid.UUID) (tenancy.Tenant, error) {
		return s.Admin.RestoreTenant(ctx, c, id)
	})
	if err != nil {
		return nil, err
	}
	return apigen.RestoreTenant200JSONResponse{Body: out, Headers: apigen.RestoreTenant200ResponseHeaders{ETag: &out.Etag}}, nil
}

// DeleteTenant deletes a suspended Tenant's data.
func (s *Server) DeleteTenant(ctx context.Context, r apigen.DeleteTenantRequestObject) (apigen.DeleteTenantResponseObject, error) {
	out, err := onTenant(ctx, r.Ten, func(c platformadmin.Caller, id uuid.UUID) (tenancy.Tenant, error) {
		return s.Admin.DeleteTenant(ctx, c, id)
	})
	if err != nil {
		return nil, err
	}
	return apigen.DeleteTenant200JSONResponse{Body: out, Headers: apigen.DeleteTenant200ResponseHeaders{ETag: &out.Etag}}, nil
}

// AddMemberDirectly gives an Account a Membership without an Invitation.
func (s *Server) AddMemberDirectly(ctx context.Context, r apigen.AddMemberDirectlyRequestObject) (apigen.AddMemberDirectlyResponseObject, error) {
	c, err := admin(ctx)
	if err != nil {
		return nil, err
	}
	in := platformadmin.DirectMember{}
	if in.TenantID, err = pathID("ten_", r.Ten); err != nil {
		return nil, err
	}
	var bad fieldErrors
	if in.AccountID, err = pathID("acc_", r.Body.AccountId); err != nil {
		bad.add("/account_id", "invalid_format", "Must be an Account ID")
	}
	if r.Body.Roles != nil {
		if len(*r.Body.Roles) > maxRoles {
			bad.add("/roles", "invalid_length", "Must have at most 100 items")
		}
		for _, raw := range *r.Body.Roles {
			id, err := pathID("rol_", raw)
			if err != nil {
				bad.add("/roles", "invalid_format", "Must be Role IDs")
				break
			}
			in.Roles = append(in.Roles, id)
		}
	}
	if err := bad.err(); err != nil {
		return nil, err
	}
	if r.Body.Attributes != nil {
		in.Attributes = tenancy.Attributes(*r.Body.Attributes)
	}
	set(&in.TenantAdmin, r.Body.TenantAdmin)
	m, err := s.Admin.AddMember(ctx, c, in)
	if errors.Is(err, identity.ErrNotFound) || errors.Is(err, identity.ErrNotActive) {
		return nil, &Error{Status: http.StatusUnprocessableEntity, Code: "account_not_eligible", Title: "The Account cannot be added",
			Detail: "It must exist and be active", Errors: []apigen.FieldError{fieldError("/account_id", "not_eligible", "Must be an active Account")}}
	}
	if err != nil {
		return nil, platformError(err)
	}
	out := member(m)
	return apigen.AddMemberDirectly201JSONResponse{Body: out, Headers: apigen.AddMemberDirectly201ResponseHeaders{ETag: &out.Etag}}, nil
}

func accountView(v platformadmin.AccountView) apigen.Account {
	out := apigen.Account{
		Id: "acc_" + v.ID.String(), Status: apigen.AccountStatus(v.Status), Profile: profile(v.Account), CreatedAt: v.CreatedAt.UTC(),
		DisabledReason: nullableText(v.DisabledReason), LastLoginAt: nullableTime(v.LastLoginAt),
		Identifiers: []apigen.AccountIdentifier{}, MfaFactors: []apigen.MfaFactor{}, Memberships: []apigen.AccountMembership{},
	}
	for _, i := range v.Identifiers {
		out.Identifiers = append(out.Identifiers, apigen.AccountIdentifier{
			Id: "idf_" + i.ID.String(), Kind: apigen.AccountIdentifierKind(i.Kind), Value: i.Value, Verified: i.Verified(), Primary: i.Primary,
		})
	}
	for _, f := range v.Factors.Kinds() {
		out.MfaFactors = append(out.MfaFactors, apigen.MfaFactor(f))
	}
	for _, m := range v.Memberships {
		own := ownMembership(m)
		out.Memberships = append(out.Memberships, apigen.AccountMembership{
			Id: own.Id, Status: own.Status, Tenant: own.Tenant, Roles: own.Roles, InvitationId: own.InvitationId, CreatedAt: own.CreatedAt,
		})
	}
	return out
}

func profile(a identity.Account) apigen.Profile { return meOf(a).Profile }

// onAccount runs one call on the Account a path names.
func onAccount[T any](ctx context.Context, acc string, f func(platformadmin.Caller, uuid.UUID) (T, error)) (T, error) {
	var none T
	c, err := admin(ctx)
	if err != nil {
		return none, err
	}
	id, err := pathID("acc_", acc)
	if err != nil {
		return none, err
	}
	v, err := f(c, id)
	return v, platformError(err)
}

// GetAccount returns one Account.
func (s *Server) GetAccount(ctx context.Context, r apigen.GetAccountRequestObject) (apigen.GetAccountResponseObject, error) {
	v, err := onAccount(ctx, r.Acc, func(c platformadmin.Caller, id uuid.UUID) (platformadmin.AccountView, error) {
		return s.Admin.Account(ctx, c, id)
	})
	if err != nil {
		return nil, err
	}
	return apigen.GetAccount200JSONResponse(accountView(v)), nil
}

// DisableAccount disables an Account.
func (s *Server) DisableAccount(ctx context.Context, r apigen.DisableAccountRequestObject) (apigen.DisableAccountResponseObject, error) {
	v, err := onAccount(ctx, r.Acc, func(c platformadmin.Caller, id uuid.UUID) (platformadmin.AccountView, error) {
		return s.Admin.DisableAccount(ctx, c, id)
	})
	if err != nil {
		return nil, err
	}
	return apigen.DisableAccount200JSONResponse(accountView(v)), nil
}

// EnableAccount enables a disabled Account.
func (s *Server) EnableAccount(ctx context.Context, r apigen.EnableAccountRequestObject) (apigen.EnableAccountResponseObject, error) {
	v, err := onAccount(ctx, r.Acc, func(c platformadmin.Caller, id uuid.UUID) (platformadmin.AccountView, error) {
		return s.Admin.EnableAccount(ctx, c, id)
	})
	if err != nil {
		return nil, err
	}
	return apigen.EnableAccount200JSONResponse(accountView(v)), nil
}

// ResetAccountMfa removes an Account's second factors.
func (s *Server) ResetAccountMfa(ctx context.Context, r apigen.ResetAccountMfaRequestObject) (apigen.ResetAccountMfaResponseObject, error) {
	v, err := onAccount(ctx, r.Acc, func(c platformadmin.Caller, id uuid.UUID) (platformadmin.AccountView, error) {
		return s.Admin.ResetMFA(ctx, c, id)
	})
	if err != nil {
		return nil, err
	}
	return apigen.ResetAccountMfa200JSONResponse(accountView(v)), nil
}

// RevokeAccountSessions ends an Account's IAM Sessions.
func (s *Server) RevokeAccountSessions(ctx context.Context, r apigen.RevokeAccountSessionsRequestObject) (apigen.RevokeAccountSessionsResponseObject, error) {
	n, err := onAccount(ctx, r.Acc, func(c platformadmin.Caller, id uuid.UUID) (int, error) { return s.Admin.RevokeSessions(ctx, c, id) })
	if err != nil {
		return nil, err
	}
	return apigen.RevokeAccountSessions200JSONResponse{RevokedSessions: n}, nil
}

// ListPlatformClients lists the Platform Clients.
func (s *Server) ListPlatformClients(ctx context.Context, r apigen.ListPlatformClientsRequestObject) (apigen.ListPlatformClientsResponseObject, error) {
	c, err := admin(ctx)
	if err != nil {
		return nil, err
	}
	limit, after, err := pageOf(r.Params.Limit, r.Params.Cursor)
	if err != nil {
		return nil, err
	}
	rows, err := s.Admin.Clients(ctx, c, after, int32(limit)+1) // #nosec G115 -- at most maxLimit
	if err != nil {
		return nil, platformError(err)
	}
	rows, next := page(rows, limit, func(c clients.Client) uuid.UUID { return c.ID })
	out := apigen.ListPlatformClients200JSONResponse{Data: []apigen.Client{}, NextCursor: next}
	for _, row := range rows {
		a, err := client(row)
		if err != nil {
			return nil, err
		}
		out.Data = append(out.Data, a)
	}
	return out, nil
}

// CreatePlatformClient registers a Platform Client. Its secret is in this
// answer only.
func (s *Server) CreatePlatformClient(ctx context.Context, r apigen.CreatePlatformClientRequestObject) (apigen.CreatePlatformClientResponseObject, error) {
	by, err := admin(ctx)
	if err != nil {
		return nil, err
	}
	b := r.Body
	if clients.Type(b.Type) == clients.TypeService || b.Service != nil {
		return nil, invalid(fieldError("/type", "invalid_value", "A Service Client belongs to a Tenant"))
	}
	in := clients.NewClient{Name: b.Name, Type: clients.Type(b.Type), AuthMethod: clients.AuthMethod(b.AuthMethod)}
	set(&in.Development, b.Development)
	set(&in.PKCEOptional, b.PkceOptional)
	set(&in.RedirectURIs, b.RedirectUris)
	set(&in.PostLogoutRedirectURIs, b.PostLogoutRedirectUris)
	set(&in.AllowedScopes, b.AllowedScopes)
	set(&in.IntrospectionEnabled, b.IntrospectionEnabled)
	set(&in.BackchannelLogoutURI, given(b.BackchannelLogoutUri))
	var keys *[]json.RawMessage
	if keys, err = jwks(b.Keys); err != nil {
		return nil, err
	}
	set(&in.Keys, keys)
	c, secret, err := s.Admin.CreateClient(ctx, by, in)
	if err != nil {
		return nil, platformError(err)
	}
	a, err := client(c)
	if err != nil {
		return nil, err
	}
	out := created(a, secret)
	return apigen.CreatePlatformClient201JSONResponse{Body: out, Headers: apigen.CreatePlatformClient201ResponseHeaders{
		ETag: &out.Etag, Location: location("platform/clients", out.Id),
	}}, nil
}

// onClient runs one call on the Client a path names.
func onClient(ctx context.Context, cli string, f func(platformadmin.Caller, uuid.UUID) (clients.Client, error)) (apigen.Client, error) {
	by, err := admin(ctx)
	if err != nil {
		return apigen.Client{}, err
	}
	id, err := pathID("cli_", cli)
	if err != nil {
		return apigen.Client{}, err
	}
	c, err := f(by, id)
	if err != nil {
		return apigen.Client{}, platformError(err)
	}
	return client(c)
}

// GetPlatformClient returns any Client, with its ETag.
func (s *Server) GetPlatformClient(ctx context.Context, r apigen.GetPlatformClientRequestObject) (apigen.GetPlatformClientResponseObject, error) {
	out, err := onClient(ctx, r.Cli, func(c platformadmin.Caller, id uuid.UUID) (clients.Client, error) { return s.Admin.Client(ctx, c, id) })
	if err != nil {
		return nil, err
	}
	return apigen.GetPlatformClient200JSONResponse{Body: out, Headers: apigen.GetPlatformClient200ResponseHeaders{ETag: &out.Etag}}, nil
}

// UpdatePlatformClient changes a Platform Client.
func (s *Server) UpdatePlatformClient(ctx context.Context, r apigen.UpdatePlatformClientRequestObject) (apigen.UpdatePlatformClientResponseObject, error) {
	version, err := versionOf(r.Params.IfMatch)
	if err != nil {
		return nil, err
	}
	b := r.Body
	if b.Service != nil {
		return nil, invalid(fieldError("/service", "invalid_value", "A Platform Client is never a Service Client"))
	}
	ch := clients.Change{
		Name: b.Name, RedirectURIs: b.RedirectUris, PostLogoutRedirectURIs: b.PostLogoutRedirectUris, AllowedScopes: b.AllowedScopes,
		BackchannelLogoutURI: given(b.BackchannelLogoutUri), IntrospectionEnabled: b.IntrospectionEnabled,
		Enabled: b.Enabled, PKCEOptional: b.PkceOptional,
	}
	if ch.Keys, err = jwks(b.Keys); err != nil {
		return nil, err
	}
	if ch == (clients.Change{}) {
		return nil, errNothingToChange
	}
	out, err := onClient(ctx, r.Cli, func(c platformadmin.Caller, id uuid.UUID) (clients.Client, error) {
		return s.Admin.UpdateClient(ctx, c, id, version, ch)
	})
	if err != nil {
		return nil, err
	}
	return apigen.UpdatePlatformClient200JSONResponse{Body: out, Headers: apigen.UpdatePlatformClient200ResponseHeaders{ETag: &out.Etag}}, nil
}

// SetFirstParty makes a Client First-party or Third-party.
func (s *Server) SetFirstParty(ctx context.Context, r apigen.SetFirstPartyRequestObject) (apigen.SetFirstPartyResponseObject, error) {
	version, err := versionOf(r.Params.IfMatch)
	if err != nil {
		return nil, err
	}
	if !hasMember(ctx, "first_party") { // left out it would read as false
		return nil, invalid(fieldError("/first_party", "required", "Is required"))
	}
	out, err := onClient(ctx, r.Cli, func(c platformadmin.Caller, id uuid.UUID) (clients.Client, error) {
		return s.Admin.SetFirstParty(ctx, c, id, version, r.Body.FirstParty)
	})
	if err != nil {
		return nil, err
	}
	return apigen.SetFirstParty200JSONResponse{Body: out, Headers: apigen.SetFirstParty200ResponseHeaders{ETag: &out.Etag}}, nil
}

func platformAdmin(a platformadmin.Admin) apigen.PlatformAdmin {
	return apigen.PlatformAdmin{AccountId: "acc_" + a.ID.String(), Profile: profile(a.Account), GrantedAt: a.GrantedAt.UTC(),
		GrantedBy: nullableID("acc_", a.GrantedBy)}
}

// ListPlatformAdmins lists the Platform Admins.
func (s *Server) ListPlatformAdmins(ctx context.Context, r apigen.ListPlatformAdminsRequestObject) (apigen.ListPlatformAdminsResponseObject, error) {
	c, err := admin(ctx)
	if err != nil {
		return nil, err
	}
	limit, after, err := pageOf(r.Params.Limit, r.Params.Cursor)
	if err != nil {
		return nil, err
	}
	rows, err := s.Admin.Admins(ctx, c, after, int32(limit)+1) // #nosec G115 -- at most maxLimit
	if err != nil {
		return nil, platformError(err)
	}
	rows, next := page(rows, limit, func(a platformadmin.Admin) uuid.UUID { return a.ID })
	out := apigen.ListPlatformAdmins200JSONResponse{Data: []apigen.PlatformAdmin{}, NextCursor: next}
	for _, a := range rows {
		out.Data = append(out.Data, platformAdmin(a))
	}
	return out, nil
}

// GrantPlatformAdmin makes an Account a Platform Admin.
func (s *Server) GrantPlatformAdmin(ctx context.Context, r apigen.GrantPlatformAdminRequestObject) (apigen.GrantPlatformAdminResponseObject, error) {
	c, err := admin(ctx)
	if err != nil {
		return nil, err
	}
	id, err := pathID("acc_", r.Body.AccountId)
	if err != nil {
		return nil, invalid(fieldError("/account_id", "invalid_format", "Must be an Account ID"))
	}
	a, err := s.Admin.GrantAdmin(ctx, c, id)
	if err != nil {
		return nil, platformError(err)
	}
	return apigen.GrantPlatformAdmin201JSONResponse(platformAdmin(a)), nil
}

// RevokePlatformAdmin takes the role away.
func (s *Server) RevokePlatformAdmin(ctx context.Context, r apigen.RevokePlatformAdminRequestObject) (apigen.RevokePlatformAdminResponseObject, error) {
	if _, err := onAccount(ctx, r.Acc, func(c platformadmin.Caller, id uuid.UUID) (struct{}, error) {
		return struct{}{}, s.Admin.RevokeAdmin(ctx, c, id)
	}); err != nil {
		return nil, err
	}
	return apigen.RevokePlatformAdmin204Response{}, nil
}

func signingKeys(keys []token.KeyInfo) apigen.SigningKeys {
	out := apigen.SigningKeys{Data: []apigen.SigningKey{}}
	for _, k := range keys {
		out.Data = append(out.Data, apigen.SigningKey{Kid: k.KID, Alg: apigen.SigningKeyAlg(k.Alg), Status: apigen.SigningKeyStatus(k.Status),
			ActivatedAt: nullableTime(k.ActivatedAt), RetiredAt: nullableTime(k.RetiredAt), CreatedAt: k.CreatedAt.UTC()})
	}
	return out
}

// ListSigningKeys lists the token signing keys.
func (s *Server) ListSigningKeys(ctx context.Context, _ apigen.ListSigningKeysRequestObject) (apigen.ListSigningKeysResponseObject, error) {
	c, err := admin(ctx)
	if err != nil {
		return nil, err
	}
	keys, err := s.Admin.SigningKeys(ctx, c)
	if err != nil {
		return nil, platformError(err)
	}
	return apigen.ListSigningKeys200JSONResponse(signingKeys(keys)), nil
}

// RotateSigningKeys makes the next key sign.
func (s *Server) RotateSigningKeys(ctx context.Context, _ apigen.RotateSigningKeysRequestObject) (apigen.RotateSigningKeysResponseObject, error) {
	c, err := admin(ctx)
	if err != nil {
		return nil, err
	}
	keys, err := s.Admin.RotateKeys(ctx, c)
	if err != nil {
		return nil, platformError(err)
	}
	return apigen.RotateSigningKeys200JSONResponse(signingKeys(keys)), nil
}

// ListAllAuditEvents is the global audit log, newest first.
func (s *Server) ListAllAuditEvents(ctx context.Context, r apigen.ListAllAuditEventsRequestObject) (apigen.ListAllAuditEventsResponseObject, error) {
	c, err := admin(ctx)
	if err != nil {
		return nil, err
	}
	p := r.Params
	limit, err := limitOf(p.Limit)
	if err != nil {
		return nil, err
	}
	f, err := auditFilterOf(p.From, p.To, p.Action, p.Actor, p.Subject, (*string)(p.Result))
	if err != nil {
		return nil, err
	}
	q := audit.GlobalQuery{From: f.query.From, To: f.query.To, Action: f.query.Action, Result: f.query.Result,
		ByAccount: f.actor, ByClient: f.query.ByClient, About: f.subject, PageSize: int32(limit) + 1} // #nosec G115 -- at most maxLimit
	if p.Tenant != nil {
		if q.Tenant, err = pathID("ten_", *p.Tenant); err != nil || q.Tenant == uuid.Nil {
			return nil, badQuery("tenant", "invalid_value", "Must be a Tenant ID")
		}
	}
	if p.Cursor != nil {
		if q.Before, err = audit.ParseCursor(*p.Cursor); err != nil {
			return nil, errBadCursor
		}
	}
	ctx, cancel := context.WithTimeout(ctx, auditReadTimeout)
	defer cancel()
	rows, err := s.Admin.AuditEvents(ctx, c, q)
	if err != nil {
		return nil, platformError(err)
	}
	out := apigen.ListAllAuditEvents200JSONResponse{Data: []apigen.AuditEvent{}, NextCursor: nullable.NewNullNullable[string]()}
	if len(rows) > limit {
		rows = rows[:limit]
		last := rows[limit-1]
		out.NextCursor = nullable.NewNullableWithValue(audit.Position{At: last.OccurredAt, ID: last.ID}.Cursor())
	}
	for _, e := range rows {
		out.Data = append(out.Data, auditEvent(e))
	}
	return out, nil
}
