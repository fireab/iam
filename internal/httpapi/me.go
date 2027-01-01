package httpapi

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/oapi-codegen/nullable"

	"github.com/fireab/iam/internal/account"
	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/httpapi/apigen"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/locale"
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
	out := meOf(acc)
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
	out := meOf(acc)
	return apigen.UpdateMe200JSONResponse{Body: out, Headers: apigen.UpdateMe200ResponseHeaders{ETag: &out.Etag}}, nil
}

func meOf(a identity.Account) apigen.Me {
	return apigen.Me{
		Id: "acc_" + a.ID.String(), Status: apigen.AccountStatus(a.Status), CreatedAt: a.CreatedAt.UTC(), Etag: etag(a.Version),
		Profile: apigen.Profile{Name: optionalText(a.DisplayName), GivenName: optionalText(a.GivenName), FamilyName: optionalText(a.FamilyName),
			Picture: optionalText(a.PictureURL), Locale: optionalLocale(a.Locale)},
	}
}

func optionalLocale(s string) *apigen.ProfileLocale {
	if s == "" {
		return nil
	}
	l := apigen.ProfileLocale(s)
	return &l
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
	if b.Locale.IsSpecified() {
		lang, _ := b.Locale.Get() // null clears it
		if lang != "" && !slices.Contains(locale.All, lang) || lang == "" && !b.Locale.IsNull() {
			faults = append(faults, fieldError("/locale", "invalid_value", "Must be en or am"))
		}
		change.Locale = &lang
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
	all, err := s.Account.Identifiers(ctx, c)
	for _, i := range all {
		out.Data = append(out.Data, accountIdentifier(i))
	}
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
	devices, err := s.Account.Sessions.Devices(ctx, c.AccountID)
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
	if err := s.Account.EndSession(ctx, c, id); errors.Is(err, session.ErrNotFound) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, err
	}
	return apigen.EndMySession204Response{}, nil
}

// EndMySessions signs out everywhere, here too.
func (s *Server) EndMySessions(ctx context.Context, _ apigen.EndMySessionsRequestObject) (apigen.EndMySessionsResponseObject, error) {
	c, err := me(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.Account.SignOutEverywhere(ctx, c); err != nil {
		return nil, err
	}
	return apigen.EndMySessions204Response{}, nil
}

// ListMyMemberships lists the Tenants the Account belongs to or is invited to.
func (s *Server) ListMyMemberships(ctx context.Context, _ apigen.ListMyMembershipsRequestObject) (apigen.ListMyMembershipsResponseObject, error) {
	c, err := me(ctx)
	if err != nil {
		return nil, err
	}
	all, err := s.Account.Memberships(ctx, c)
	if err != nil {
		return nil, err
	}
	out := apigen.ListMyMemberships200JSONResponse{Data: []apigen.MyMembership{}}
	for _, m := range all {
		out.Data = append(out.Data, ownMembership(m))
	}
	return out, nil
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
	id, err := pathID("mem_", r.Mem)
	if err != nil {
		return nil, err
	}
	m, err := s.Account.Membership(ctx, c, id)
	if errors.Is(err, tenancy.ErrMembershipNotFound) {
		return nil, ErrNotFound
	}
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
	id, err := pathID("mem_", r.Mem)
	if err != nil {
		return nil, err
	}
	switch err := s.Account.Leave(ctx, c, id); {
	case errors.Is(err, tenancy.ErrMembershipNotFound):
		return nil, ErrNotFound
	case errors.Is(err, tenancy.ErrMembershipPending):
		return nil, errMembershipPending
	case err != nil:
		return nil, err
	}
	return apigen.LeaveMyMembership204Response{}, nil
}

// ListMyConsents lists what the Account agreed that Third-party Clients may
// have.
func (s *Server) ListMyConsents(ctx context.Context, _ apigen.ListMyConsentsRequestObject) (apigen.ListMyConsentsResponseObject, error) {
	c, err := me(ctx)
	if err != nil {
		return nil, err
	}
	all, err := s.Account.Consents(ctx, c)
	if err != nil {
		return nil, err
	}
	out := apigen.ListMyConsents200JSONResponse{Data: []apigen.MyConsent{}}
	for _, one := range all {
		out.Data = append(out.Data, myConsent(one))
	}
	return out, nil
}

func myConsent(c account.Consent) apigen.MyConsent {
	out := apigen.MyConsent{
		Tenant:    tenantSummary(tenancy.Tenant{ID: c.Key.TenantID, Name: c.TenantName, Slug: c.TenantSlug}),
		Scopes:    make([]apigen.ConsentScope, len(c.Scopes)),
		GrantedAt: c.GrantedAt.UTC(),
	}
	out.Client.Id, out.Client.ClientId, out.Client.Name = "cli_"+c.Key.ClientID.String(), c.Key.ClientRef, c.ClientName
	for i, sc := range c.Scopes {
		out.Scopes[i] = apigen.ConsentScope{Name: sc.Name, Description: nullableText(sc.Description)}
	}
	return out
}

// WithdrawMyConsent takes a Consent back, which ends the Account's Grants for
// the Client in the Tenant.
func (s *Server) WithdrawMyConsent(ctx context.Context, r apigen.WithdrawMyConsentRequestObject) (apigen.WithdrawMyConsentResponseObject, error) {
	c, err := me(ctx)
	if err != nil {
		return nil, err
	}
	tenantID, err := pathID("ten_", r.Ten)
	if err != nil {
		return nil, err
	}
	clientID, err := pathID("cli_", r.Cli)
	if err != nil {
		return nil, err
	}
	if err := s.Account.WithdrawConsent(ctx, c, tenantID, clientID); errors.Is(err, session.ErrNoConsent) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, err
	}
	return apigen.WithdrawMyConsent204Response{}, nil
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
		if before, err = audit.ParseCursor(*r.Params.Cursor); err != nil {
			return nil, errBadCursor
		}
	}
	ctx, cancel := context.WithTimeout(ctx, auditReadTimeout)
	defer cancel()
	page, err := s.Account.Activity(ctx, c, before, limit)
	if err != nil {
		return nil, err
	}
	out := apigen.ListMyActivity200JSONResponse{Data: []apigen.Activity{}, NextCursor: nullable.NewNullNullable[string]()}
	if page.Next != nil {
		out.NextCursor.Set(page.Next.Cursor())
	}
	for _, e := range page.Entries {
		out.Data = append(out.Data, activity(e, c, page.Tenants))
	}
	return out, nil
}

func activity(e audit.Entry, c AccountCaller, tenants map[uuid.UUID]tenancy.Tenant) apigen.Activity {
	out := apigen.Activity{
		Id: "evt_" + e.ID.String(), OccurredAt: e.OccurredAt, Action: e.Action, Result: apigen.ActivityResult(e.Result),
		ByYou: c.ByCaller(e),
		Ip:    nullable.NewNullNullable[string](), UserAgent: nullable.NewNullNullable[string](), Tenant: nullable.NewNullNullable[apigen.TenantSummary](),
	}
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
