package httpapi

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/oapi-codegen/nullable"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/httpapi/apigen"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/tenancy"
)

// The /me operations: the signed-in Account's own data (docs/07 §5).

func me(ctx context.Context) (AccountCaller, error) {
	c, ok := AccountFrom(ctx)
	if !ok {
		return c, errNoCaller
	}
	return c, nil
}

// GetMe returns the signed-in Account.
func (s *Server) GetMe(ctx context.Context, _ apigen.GetMeRequestObject) (apigen.GetMeResponseObject, error) {
	c, err := me(ctx)
	if err != nil {
		return nil, err
	}
	var acc identity.Account
	if err := s.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		var err error
		acc, err = identity.GetAccount(ctx, tx, c.AccountID)
		return err
	}); err != nil {
		return nil, err
	}
	out := account(acc)
	return apigen.GetMe200JSONResponse{Body: out, Headers: apigen.GetMe200ResponseHeaders{ETag: &out.Etag}}, nil
}

// UpdateMe changes the Global Profile.
func (s *Server) UpdateMe(ctx context.Context, r apigen.UpdateMeRequestObject) (apigen.UpdateMeResponseObject, error) {
	c, err := me(ctx)
	if err != nil {
		return nil, err
	}
	change, err := profileChange(r.Body)
	if err != nil {
		return nil, err
	}
	if change.Version, err = versionOf(r.Params.IfMatch); err != nil {
		return nil, err
	}
	var acc identity.Account
	err = s.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		var err error
		acc, err = identity.UpdateProfile(ctx, tx, c.AccountID, change, c.Actor)
		return err
	})
	if errors.Is(err, identity.ErrVersionConflict) {
		return nil, errChanged
	}
	if err != nil {
		return nil, err
	}
	out := account(acc)
	return apigen.UpdateMe200JSONResponse{Body: out, Headers: apigen.UpdateMe200ResponseHeaders{ETag: &out.Etag}}, nil
}

func account(a identity.Account) apigen.Me {
	locale := apigen.ProfileLocale(a.Locale)
	return apigen.Me{
		Id: "acc_" + a.ID.String(), Status: apigen.AccountStatus(a.Status), CreatedAt: a.CreatedAt.UTC(), Etag: etag(a.Version),
		Profile: apigen.Profile{Name: optionalText(a.DisplayName), GivenName: optionalText(a.GivenName), FamilyName: optionalText(a.FamilyName),
			Picture: optionalText(a.PictureURL), Locale: &locale},
	}
}

func optionalText(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func profileChange(b *apigen.ProfileUpdate) (identity.ProfileChange, error) {
	var change identity.ProfileChange
	var faults []apigen.FieldError
	for _, m := range []struct {
		name  string
		from  nullable.Nullable[string]
		to    **string
		limit int
	}{
		{"name", b.Name, &change.DisplayName, 200}, {"given_name", b.GivenName, &change.GivenName, 100},
		{"family_name", b.FamilyName, &change.FamilyName, 100}, {"picture", b.Picture, &change.PictureURL, 2000},
	} {
		if !m.from.IsSpecified() {
			continue
		}
		value, _ := m.from.Get() // null clears it
		if utf8.RuneCountInString(value) > m.limit {
			faults = append(faults, fieldError("/"+m.name, "too_long", "Too long"))
		}
		*m.to = &value
	}
	if p := change.PictureURL; p != nil && *p != "" {
		// Client pages show it, so nothing but a web address.
		if u, err := url.Parse(*p); err != nil || u.Scheme != "https" || u.Host == "" {
			faults = append(faults, fieldError("/picture", "invalid_format", "Must be an https address"))
		}
	}
	if b.Locale != nil {
		locale := string(*b.Locale)
		if locale != "en" && locale != "am" {
			faults = append(faults, fieldError("/locale", "invalid_value", "Must be en or am"))
		}
		change.Locale = &locale
	}
	if len(faults) > 0 {
		return change, invalid(faults...)
	}
	return change, nil
}

// ListMyIdentifiers lists the Account's Identifiers.
func (s *Server) ListMyIdentifiers(ctx context.Context, _ apigen.ListMyIdentifiersRequestObject) (apigen.ListMyIdentifiersResponseObject, error) {
	c, err := me(ctx)
	if err != nil {
		return nil, err
	}
	out := apigen.ListMyIdentifiers200JSONResponse{Data: []apigen.AccountIdentifier{}}
	err = s.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		all, err := identity.ListIdentifiers(ctx, tx, c.AccountID)
		for _, i := range all {
			out.Data = append(out.Data, accountIdentifier(i))
		}
		return err
	})
	return out, err
}

func accountIdentifier(i identity.Identifier) apigen.AccountIdentifier {
	return apigen.AccountIdentifier{Id: "idf_" + i.ID.String(), Kind: apigen.AccountIdentifierKind(i.Kind), Value: i.Value, Verified: i.Verified(), Primary: i.Primary}
}

// ListMySessions lists the Account's active IAM Sessions.
func (s *Server) ListMySessions(ctx context.Context, _ apigen.ListMySessionsRequestObject) (apigen.ListMySessionsResponseObject, error) {
	c, err := me(ctx)
	if err != nil {
		return nil, err
	}
	devices, err := s.Sessions.Devices(ctx, c.AccountID)
	if err != nil {
		return nil, err
	}
	out := apigen.ListMySessions200JSONResponse{Data: []apigen.MySession{}}
	for _, d := range devices {
		m := apigen.MySession{
			Id: "ses_" + d.SessionID.String(), Current: d.SessionID == c.SessionID, Label: nullableText(d.Label), UserAgent: d.UserAgent,
			Ip: nullable.NewNullNullable[string](), LastUsedAt: d.LastSeen.UTC(), CreatedAt: d.CreatedAt.UTC(), ExpiresAt: d.ExpiresAt.UTC(),
		}
		if d.IP != nil {
			m.Ip.Set(d.IP.String())
		}
		out.Data = append(out.Data, m)
	}
	return out, nil
}

// EndMySession signs one browser or device out.
func (s *Server) EndMySession(ctx context.Context, r apigen.EndMySessionRequestObject) (apigen.EndMySessionResponseObject, error) {
	c, err := me(ctx)
	if err != nil {
		return nil, err
	}
	id, err := pathID("ses_", r.Ses)
	if err != nil {
		return nil, err
	}
	ended, err := s.Sessions.End(ctx, []uuid.UUID{id}, c.AccountID, session.ReasonLogout, c.Actor)
	if err != nil {
		return nil, err
	}
	if len(ended) == 0 {
		return nil, ErrNotFound
	}
	return apigen.EndMySession204Response{}, nil
}

// ListMyMemberships lists the Tenants the Account belongs to or is invited to.
func (s *Server) ListMyMemberships(ctx context.Context, _ apigen.ListMyMembershipsRequestObject) (apigen.ListMyMembershipsResponseObject, error) {
	all, err := s.ownMemberships(ctx)
	if err != nil {
		return nil, err
	}
	out := apigen.ListMyMemberships200JSONResponse{Data: []apigen.MyMembership{}}
	for _, m := range all {
		out.Data = append(out.Data, ownMembership(m))
	}
	return out, nil
}

func (s *Server) ownMemberships(ctx context.Context) ([]tenancy.OwnMembership, error) {
	c, err := me(ctx)
	if err != nil {
		return nil, err
	}
	var all []tenancy.OwnMembership
	err = s.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		all, err = tenancy.OwnMemberships(ctx, tx, c.AccountID)
		return err
	})
	return all, err
}

// myMembership finds the caller's Membership that a path names.
func (s *Server) myMembership(ctx context.Context, mem string) (tenancy.OwnMembership, error) {
	id, err := pathID("mem_", mem)
	if err != nil {
		return tenancy.OwnMembership{}, err
	}
	all, err := s.ownMemberships(ctx)
	if err != nil {
		return tenancy.OwnMembership{}, err
	}
	i := slices.IndexFunc(all, func(m tenancy.OwnMembership) bool { return m.ID == id })
	if i < 0 {
		return tenancy.OwnMembership{}, ErrNotFound
	}
	return all[i], nil
}

func ownMembership(m tenancy.OwnMembership) apigen.MyMembership {
	out := apigen.MyMembership{
		Id: "mem_" + m.ID.String(), Status: apigen.MembershipStatus(m.Status), CreatedAt: m.CreatedAt.UTC(), Etag: etag(m.Version),
		Tenant: tenantSummary(m.Tenant), Roles: roleSummaries(m.Roles), Attributes: apigen.TenantAttributes{}, EditableAttributes: m.Editable,
	}
	for k, v := range m.Attributes {
		out.Attributes[k] = v
	}
	if m.InvitationID != uuid.Nil {
		id := "inv_" + m.InvitationID.String()
		out.InvitationId = &id
	}
	return out
}

func tenantSummary(t tenancy.Tenant) apigen.TenantSummary {
	return apigen.TenantSummary{Id: "ten_" + t.ID.String(), Name: t.Name, Slug: t.Slug}
}

// errMembershipPending: nothing to change or leave before it is accepted.
var errMembershipPending = &Error{Status: http.StatusConflict, Code: "invalid_state", Title: "The Membership is not active",
	Detail: "Accept or decline its Invitation first"}

// UpdateMyMembership changes the Tenant Attributes the Tenant lets its Members
// change.
func (s *Server) UpdateMyMembership(ctx context.Context, r apigen.UpdateMyMembershipRequestObject) (apigen.UpdateMyMembershipResponseObject, error) {
	c, err := me(ctx)
	if err != nil {
		return nil, err
	}
	version, err := versionOf(r.Params.IfMatch)
	if err != nil {
		return nil, err
	}
	m, err := s.myMembership(ctx, r.Mem)
	if err != nil {
		return nil, err
	}
	if m.Status != tenancy.MembershipActive {
		return nil, errMembershipPending
	}
	changes := tenancy.Attributes{}
	for key, v := range r.Body.Attributes {
		if changes[key] = nil; v != nil {
			changes[key] = *v
		}
	}
	err = s.Pool.InTenantTx(ctx, m.TenantID, func(tx pgx.Tx) error {
		var err error
		m.Membership, err = tenancy.UpdateOwnAttributes(ctx, tx, m.TenantID, c.AccountID, version, changes, c.Actor)
		return err
	})
	switch {
	case errors.Is(err, tenancy.ErrAttributeNotEditable):
		return nil, &Error{Status: http.StatusUnprocessableEntity, Code: "attribute_not_editable", Title: "Members cannot change this Tenant Attribute"}
	case errors.Is(err, tenancy.ErrMembershipNotFound): // ended since
		return nil, ErrNotFound
	case err != nil:
		return nil, memberError(err)
	}
	out := ownMembership(m)
	return apigen.UpdateMyMembership200JSONResponse{Body: out, Headers: apigen.UpdateMyMembership200ResponseHeaders{ETag: &out.Etag}}, nil
}

// LeaveMyMembership ends the caller's Membership.
func (s *Server) LeaveMyMembership(ctx context.Context, r apigen.LeaveMyMembershipRequestObject) (apigen.LeaveMyMembershipResponseObject, error) {
	c, err := me(ctx)
	if err != nil {
		return nil, err
	}
	m, err := s.myMembership(ctx, r.Mem)
	if err != nil {
		return nil, err
	}
	if m.Status != tenancy.MembershipActive {
		return nil, errMembershipPending
	}
	err = s.Pool.InTenantTx(ctx, m.TenantID, func(tx pgx.Tx) error {
		_, err := tenancy.LeaveTenant(ctx, tx, m.TenantID, c.AccountID, c.Actor)
		return err
	})
	if errors.Is(err, tenancy.ErrMembershipNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return apigen.LeaveMyMembership204Response{}, nil
}

// ActivityActions are the audit events the Account's own activity shows. The
// account portal has a text for each (locales, "activity.<action>"). Left out
// is what a sign-in writes on its way (login.tenant_resolved, mfa.verified,
// token.issued) and what others did about the Account before it was a Member.
var ActivityActions = []string{
	"account.activated", "account.created", "account.disabled", "account.updated",
	"consent.given", "consent.withdrawn", "credential.changed", "grants.revoked",
	"identifier.added", "identifier.primary_changed", "identifier.removed", "identifier.verified",
	"login.failed", "login.reauthenticated", "login.succeeded",
	"membership.created", "membership.removed", "membership.suspended", "membership.updated",
	"mfa.enrolled", "mfa.passkey_sign_count_regression", "mfa.removed", "mfa.reset",
	"password.reset_requested", "role.assigned", "role.unassigned", "session.revoked",
}

// ListMyActivity lists what happened to the Account, newest first.
func (s *Server) ListMyActivity(ctx context.Context, r apigen.ListMyActivityRequestObject) (apigen.ListMyActivityResponseObject, error) {
	c, err := me(ctx)
	if err != nil {
		return nil, err
	}
	limit, err := limitOf(r.Params.Limit)
	if err != nil {
		return nil, err
	}
	var before audit.Position
	if r.Params.Cursor != nil {
		if before, err = positionOf(*r.Params.Cursor); err != nil {
			return nil, err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, auditReadTimeout)
	defer cancel()
	out := apigen.ListMyActivity200JSONResponse{Data: []apigen.Activity{}, NextCursor: nullable.NewNullNullable[string]()}
	err = s.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		rows, err := audit.Activity(ctx, tx, c.AccountID, ActivityActions, before, int32(limit)+1) // #nosec G115 -- at most maxLimit
		if err != nil {
			return err
		}
		if len(rows) > limit {
			rows = rows[:limit]
			last := rows[limit-1]
			out.NextCursor = nullable.NewNullableWithValue(positionCursor(audit.Position{At: last.OccurredAt, ID: last.ID}))
		}
		tenants := map[uuid.UUID]tenancy.Tenant{}
		for _, e := range rows {
			if e.TenantID != nil {
				if _, seen := tenants[*e.TenantID]; !seen {
					t, err := tenancy.GetTenant(ctx, tx, *e.TenantID)
					if err != nil && !errors.Is(err, tenancy.ErrNotFound) {
						return err
					}
					tenants[*e.TenantID] = t
				}
			}
			out.Data = append(out.Data, activity(e, c.AccountID, tenants))
		}
		return nil
	})
	return out, err
}

func activity(e audit.Entry, self uuid.UUID, tenants map[uuid.UUID]tenancy.Tenant) apigen.Activity {
	out := apigen.Activity{
		Id: "evt_" + e.ID.String(), OccurredAt: e.OccurredAt, Action: e.Action, Result: apigen.ActivityResult(e.Result),
		ByYou: e.ActorType == audit.ActorAccount && e.ActorID != nil && *e.ActorID == self,
		Ip:    nullable.NewNullNullable[string](), UserAgent: nullable.NewNullNullable[string](), Tenant: nullable.NewNullNullable[apigen.TenantSummary](),
	}
	// Where an admin works from is not the Account's to know.
	if out.ByYou {
		out.UserAgent = nullableText(e.UserAgent)
		if e.IP != nil {
			out.Ip.Set(e.IP.String())
		}
	}
	if e.TenantID != nil && tenants[*e.TenantID].ID != uuid.Nil {
		out.Tenant.Set(tenantSummary(tenants[*e.TenantID]))
	}
	return out
}

// positionCursor and positionOf carry a place in a list ordered by time.
func positionCursor(p audit.Position) string {
	raw := binary.BigEndian.AppendUint64(nil, uint64(p.At.UnixMicro())) // #nosec G115 -- the clock is after 1970
	return base64.RawURLEncoding.EncodeToString(append(raw, p.ID[:]...))
}

func positionOf(cursor string) (audit.Position, error) {
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil || len(raw) != 24 {
		return audit.Position{}, errBadCursor
	}
	at := int64(binary.BigEndian.Uint64(raw)) // #nosec G115 -- checked next
	if at < 0 || at > 1<<55 {
		return audit.Position{}, errBadCursor
	}
	return audit.Position{At: time.UnixMicro(at), ID: uuid.UUID(raw[8:])}, nil
}
