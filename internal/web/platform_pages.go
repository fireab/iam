package web

import (
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/platformadmin"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/tenancy"
	"github.com/fireab/iam/internal/token"
)

// The sections of the Platform console.

// consoleRows is how many rows a page of a list has.
const consoleRows = 50

// What a form asks for that nothing in the domain can refuse.
var (
	errBadID      = errors.New("web: not an ID")
	errMember     = errors.New("web: no such active account")
	errSlugTyped  = errors.New("web: the typed slug is not the Tenant's")
	errKeys       = errors.New("web: not a JWK Set")
	errAttributes = errors.New("web: not a JSON object")
)

// consoleID parses an ID as the console and the API show it, such as
// ten_<uuid>.
func consoleID(prefix, s string) (uuid.UUID, error) {
	raw, ok := strings.CutPrefix(strings.TrimSpace(s), prefix)
	id, err := uuid.Parse(raw)
	if !ok || err != nil || id == uuid.Nil {
		return uuid.Nil, errBadID
	}
	return id, nil
}

// pathID is the ID in the path.
func (v consoleView) pathID(prefix string) (uuid.UUID, error) {
	return consoleID(prefix, v.r.PathValue("id"))
}

// after is where the page of a list starts.
func (v consoleView) after() uuid.UUID {
	id, _ := uuid.Parse(v.r.URL.Query().Get("after")) // uuid.Nil: the first
	return id
}

// more cuts the extra row that shows there is another page, and returns the ID
// that page starts after.
func more[T any](rows []T, id func(T) uuid.UUID) ([]T, string) {
	if len(rows) <= consoleRows {
		return rows, ""
	}
	rows = rows[:consoleRows]
	return rows, id(rows[consoleRows-1]).String()
}

func shownTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(portalTime)
}

// Tenants.

type tenantInfo struct {
	ID, Slug, Name, Status string
	Version                int64
	Created                string
	Suspended, PurgeAfter  string // of a suspended one
}

func tenantInfoOf(t tenancy.Tenant) tenantInfo {
	return tenantInfo{ID: "ten_" + t.ID.String(), Slug: t.Slug, Name: t.Name, Status: string(t.Status), Version: t.Version,
		Created: shownTime(t.CreatedAt), Suspended: shownTime(t.SuspendedAt), PurgeAfter: shownTime(t.PurgeAfter)}
}

type tenantListData struct {
	Status   string
	Statuses []string
	Rows     []tenantInfo
	Next     string
}

func (l *Login) showTenantList(v consoleView, errText string) {
	d := tenantListData{Status: v.r.URL.Query().Get("status"),
		Statuses: []string{string(tenancy.TenantActive), string(tenancy.TenantSuspended), string(tenancy.TenantDeleted)}}
	if !slices.Contains(d.Statuses, d.Status) {
		d.Status = ""
	}
	rows, err := l.cfg.Admin.Tenants(v.r.Context(), v.c, tenancy.TenantStatus(d.Status), v.after(), consoleRows+1)
	if err != nil {
		l.consoleRefused(v, err, nil)
		return
	}
	rows, d.Next = more(rows, func(t tenancy.Tenant) uuid.UUID { return t.ID })
	for _, t := range rows {
		d.Rows = append(d.Rows, tenantInfoOf(t))
	}
	l.consoleSection(v, consoleTenants, "tenants", "platform.nav.tenants", errText, d)
}

type tenantData struct {
	tenantInfo
	Roles []clients.AssignableRole
}

func (l *Login) showTenant(v consoleView, errText string) {
	ctx := v.r.Context()
	id, err := v.pathID("ten_")
	var t tenancy.Tenant
	var d tenantData
	if err == nil {
		t, d.Roles, err = l.cfg.Admin.TenantAndRoles(ctx, v.c, id)
	}
	if err != nil {
		l.consoleRefused(v, err, nil)
		return
	}
	d.tenantInfo = tenantInfoOf(t)
	l.consoleSection(v, consoleTenants, "tenant", "platform.tenant.title", errText, d)
}

func tenantDone(id uuid.UUID, what string) string {
	return consoleURL(consoleTenants) + "/ten_" + id.String() + "?done=" + what
}

func (l *Login) tenantCreate(v consoleView, by platformadmin.Caller) (string, error) {
	t, err := l.cfg.Admin.CreateTenant(v.r.Context(), by, strings.TrimSpace(v.r.PostFormValue("slug")), strings.TrimSpace(v.r.PostFormValue("name")))
	return tenantDone(t.ID, "tenant_created"), err
}

// version is the one the form's page showed.
func (v consoleView) version() int64 {
	n, _ := strconv.ParseInt(v.r.PostFormValue("version"), 10, 64) // 0 is never the current one
	return n
}

func (l *Login) tenantUpdate(v consoleView, by platformadmin.Caller) (string, error) {
	id, err := v.pathID("ten_")
	if err != nil {
		return "", err
	}
	slug, name := strings.TrimSpace(v.r.PostFormValue("slug")), strings.TrimSpace(v.r.PostFormValue("name"))
	_, err = l.cfg.Admin.UpdateTenant(v.r.Context(), by, id, platformadmin.TenantChange{Version: v.version(), Slug: &slug, Name: &name})
	return tenantDone(id, "tenant_updated"), err
}

func (l *Login) tenantSuspend(v consoleView, by platformadmin.Caller) (string, error) {
	id, err := v.pathID("ten_")
	if err == nil {
		_, err = l.cfg.Admin.SuspendTenant(v.r.Context(), by, id)
	}
	return tenantDone(id, "tenant_suspended"), err
}

func (l *Login) tenantRestore(v consoleView, by platformadmin.Caller) (string, error) {
	id, err := v.pathID("ten_")
	if err == nil {
		_, err = l.cfg.Admin.RestoreTenant(v.r.Context(), by, id)
	}
	return tenantDone(id, "tenant_restored"), err
}

// tenantDelete deletes the Tenant whose slug was typed to confirm it.
func (l *Login) tenantDelete(v consoleView, by platformadmin.Caller) (string, error) {
	id, err := v.pathID("ten_")
	if err != nil {
		return "", err
	}
	t, err := l.cfg.Admin.Tenant(v.r.Context(), v.c, id)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(v.r.PostFormValue("slug")) != t.Slug {
		return "", errSlugTyped
	}
	_, err = l.cfg.Admin.DeleteTenant(v.r.Context(), by, id)
	return tenantDone(id, "tenant_deleted"), err
}

func (l *Login) memberAdd(v consoleView, by platformadmin.Caller) (string, error) {
	id, err := v.pathID("ten_")
	if err != nil {
		return "", err
	}
	in := platformadmin.DirectMember{TenantID: id, TenantAdmin: v.r.PostFormValue("tenant_admin") != ""}
	if in.AccountID, err = consoleID("acc_", v.r.PostFormValue("account")); err != nil {
		return "", errMember
	}
	for _, raw := range v.r.PostForm["role"] {
		role, err := uuid.Parse(raw)
		if err != nil {
			return "", clients.ErrRoleNotFound
		}
		in.Roles = append(in.Roles, role)
	}
	if raw := strings.TrimSpace(v.r.PostFormValue("attributes")); raw != "" {
		if err := json.Unmarshal([]byte(raw), &in.Attributes); err != nil {
			return "", errAttributes
		}
	}
	_, err = l.cfg.Admin.AddMember(v.r.Context(), by, in)
	if errors.Is(err, identity.ErrNotFound) || errors.Is(err, identity.ErrNotActive) {
		err = errMember
	}
	return tenantDone(id, "member_added"), err
}

// Accounts.

func (l *Login) showAccountSearch(v consoleView, errText string) {
	l.consoleSection(v, consoleAccounts, "accounts", "platform.nav.accounts", errText, nil)
}

// accountSearch finds one Account by an exact email address, phone or
// username, or by its ID. There is no list of Accounts to browse.
func (l *Login) accountSearch(v consoleView) {
	typed := strings.TrimSpace(v.r.PostFormValue("identifier"))
	id, err := consoleID("acc_", typed)
	if err != nil {
		var kind identity.Kind
		var value string
		if kind, value, err = identity.ParseLogin(typed, l.cfg.PhoneRegion); err == nil {
			id, err = l.cfg.Admin.FindAccount(v.r.Context(), v.c, kind, value)
		} else {
			err = identity.ErrNotFound
		}
	}
	switch {
	case errors.Is(err, identity.ErrNotFound):
		l.showAccountSearch(v, msg(v.lc, "platform.error.no_account", nil))
	case err != nil:
		l.consoleRefused(v, err, nil)
	default:
		seeOther(v.w, v.r, l.origin+consoleURL(consoleAccounts)+"/acc_"+id.String())
	}
}

type accountData struct {
	ID, Name, Status, DisabledReason string
	Created, LastLogin               string
	Admin, Self                      bool
	Identifiers                      []identity.Identifier
	Factors                          []string
	Memberships                      []accountMembership
}

type accountMembership struct{ TenantID, Tenant, Status, Roles string }

func (l *Login) showAccount(v consoleView, errText string) {
	id, err := v.pathID("acc_")
	var a platformadmin.AccountView
	if err == nil {
		a, err = l.cfg.Admin.Account(v.r.Context(), v.c, id)
	}
	if err != nil {
		l.consoleRefused(v, err, nil)
		return
	}
	d := accountData{ID: "acc_" + a.ID.String(), Name: a.DisplayName, Status: string(a.Status), DisabledReason: a.DisabledReason,
		Created: shownTime(a.CreatedAt), LastLogin: shownTime(a.LastLoginAt), Admin: a.PlatformAdmin, Self: a.ID == v.c.AccountID,
		Identifiers: a.Identifiers, Factors: a.Factors.Kinds()}
	for _, m := range a.Memberships {
		var roles []string
		for _, r := range m.Roles {
			roles = append(roles, r.Name)
		}
		d.Memberships = append(d.Memberships, accountMembership{TenantID: "ten_" + m.Tenant.ID.String(), Tenant: m.Tenant.Name,
			Status: string(m.Status), Roles: strings.Join(roles, ", ")})
	}
	l.consoleSection(v, consoleAccounts, "account", "platform.account.title", errText, d)
}

// onAccount runs a change of the Account in the path.
func (v consoleView) onAccount(what string, do func(uuid.UUID) error) (string, error) {
	id, err := v.pathID("acc_")
	if err == nil {
		err = do(id)
	}
	return consoleURL(consoleAccounts) + "/acc_" + id.String() + "?done=" + what, err
}

func (l *Login) accountDisable(v consoleView, by platformadmin.Caller) (string, error) {
	return v.onAccount("account_disabled", func(id uuid.UUID) error {
		_, err := l.cfg.Admin.DisableAccount(v.r.Context(), by, id)
		return err
	})
}

func (l *Login) accountEnable(v consoleView, by platformadmin.Caller) (string, error) {
	return v.onAccount("account_enabled", func(id uuid.UUID) error {
		_, err := l.cfg.Admin.EnableAccount(v.r.Context(), by, id)
		return err
	})
}

func (l *Login) accountResetMFA(v consoleView, by platformadmin.Caller) (string, error) {
	return v.onAccount("mfa_reset", func(id uuid.UUID) error {
		_, err := l.cfg.Admin.ResetMFA(v.r.Context(), by, id)
		return err
	})
}

func (l *Login) accountEndSessions(v consoleView, by platformadmin.Caller) (string, error) {
	return v.onAccount("sessions_ended", func(id uuid.UUID) error {
		_, err := l.cfg.Admin.RevokeSessions(v.r.Context(), by, id)
		return err
	})
}

// Clients.

type clientRow struct {
	ID string
	clients.Client
}

type clientListData struct {
	Rows []clientRow
	Next string
}

func (l *Login) showClientList(v consoleView, errText string) {
	rows, err := l.cfg.Admin.Clients(v.r.Context(), v.c, v.after(), consoleRows+1)
	if err != nil {
		l.consoleRefused(v, err, nil)
		return
	}
	var d clientListData
	rows, d.Next = more(rows, func(c clients.Client) uuid.UUID { return c.ID })
	for _, c := range rows {
		d.Rows = append(d.Rows, clientRow{ID: "cli_" + c.ID.String(), Client: c})
	}
	l.consoleSection(v, consoleClients, "clients", "platform.nav.clients", errText, d)
}

// clientFind opens any Client by its client_id, also one of a Tenant.
func (l *Login) clientFind(v consoleView) {
	c, err := l.cfg.Admin.ClientByPublicID(v.r.Context(), v.c, strings.TrimSpace(v.r.PostFormValue("client_id")))
	switch {
	case errors.Is(err, clients.ErrNotFound):
		l.showClientList(v, msg(v.lc, "platform.error.no_client", nil))
	case err != nil:
		l.consoleRefused(v, err, nil)
	default:
		seeOther(v.w, v.r, l.origin+consoleURL(consoleClients)+"/cli_"+c.ID.String())
	}
}

type clientData struct {
	clientRow
	Owner                    string // the Tenant that owns it; "": the Platform
	RedirectURIs, LogoutURIs string // one per line
	Scopes                   string
	KeyIDs                   []string
	TakesKeys                bool
}

func (l *Login) showClient(v consoleView, errText string) {
	id, err := v.pathID("cli_")
	var c clients.Client
	if err == nil {
		c, err = l.cfg.Admin.Client(v.r.Context(), v.c, id)
	}
	if err != nil {
		l.consoleRefused(v, err, nil)
		return
	}
	d := clientData{clientRow: clientRow{ID: "cli_" + c.ID.String(), Client: c}, RedirectURIs: strings.Join(c.RedirectURIs, "\n"),
		LogoutURIs: strings.Join(c.PostLogoutRedirectURIs, "\n"), Scopes: strings.Join(c.AllowedScopes, " "), TakesKeys: c.AuthMethod == clients.AuthPrivateKeyJWT}
	if c.OwnerTenantID != nil {
		d.Owner = "ten_" + c.OwnerTenantID.String()
	}
	for _, k := range c.Keys.Keys {
		d.KeyIDs = append(d.KeyIDs, k.KeyID)
	}
	l.consoleSection(v, consoleClients, "client", "platform.client.title", errText, d)
}

// words are the parts of a field: URIs one per line, scopes with spaces.
func (v consoleView) words(field string) []string { return strings.Fields(v.r.PostFormValue(field)) }

// keys are the public keys of a private_key_jwt Client, as a JWK Set.
func (v consoleView) keys() ([]json.RawMessage, error) {
	raw := strings.TrimSpace(v.r.PostFormValue("keys"))
	if raw == "" {
		return nil, nil
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal([]byte(raw), &set); err != nil || len(set.Keys) == 0 {
		return nil, errKeys
	}
	return set.Keys, nil
}

func (v consoleView) checked(field string) bool { return v.r.PostFormValue(field) != "" }

// clientCreate registers a Platform Client. Its secret is on the page that
// answers, and nowhere else.
func (l *Login) clientCreate(v consoleView, by platformadmin.Caller) (string, error) {
	keys, err := v.keys()
	if err != nil {
		return "", err
	}
	c, secret, err := l.cfg.Admin.CreateClient(v.r.Context(), by, clients.NewClient{
		Name: strings.TrimSpace(v.r.PostFormValue("name")), Type: clients.Type(v.r.PostFormValue("type")),
		AuthMethod: clients.AuthMethod(v.r.PostFormValue("auth_method")), Development: v.checked("development"), PKCEOptional: v.checked("pkce_optional"),
		RedirectURIs: v.words("redirect_uris"), PostLogoutRedirectURIs: v.words("post_logout_redirect_uris"), AllowedScopes: v.words("scopes"),
		BackchannelLogoutURI: strings.TrimSpace(v.r.PostFormValue("backchannel_logout_uri")), IntrospectionEnabled: v.checked("introspection"), Keys: keys,
	})
	if err != nil {
		return "", err
	}
	l.consoleSection(v, consoleClients, "secret", "platform.secret.title", "", struct{ ID, ClientID, Name, Secret string }{
		"cli_" + c.ID.String(), c.ClientID, c.Name, secret})
	return "", nil
}

func (l *Login) clientUpdate(v consoleView, by platformadmin.Caller) (string, error) {
	id, err := v.pathID("cli_")
	if err != nil {
		return "", err
	}
	keys, err := v.keys()
	if err != nil {
		return "", err
	}
	name, backchannel := strings.TrimSpace(v.r.PostFormValue("name")), strings.TrimSpace(v.r.PostFormValue("backchannel_logout_uri"))
	redirects, logouts, scopes := v.words("redirect_uris"), v.words("post_logout_redirect_uris"), v.words("scopes")
	introspection, pkce, enabled := v.checked("introspection"), v.checked("pkce_optional"), v.checked("enabled")
	ch := clients.Change{Name: &name, BackchannelLogoutURI: &backchannel, RedirectURIs: &redirects, PostLogoutRedirectURIs: &logouts, AllowedScopes: &scopes,
		IntrospectionEnabled: &introspection, PKCEOptional: &pkce, Enabled: &enabled}
	if keys != nil { // left empty they stay
		ch.Keys = &keys
	}
	_, err = l.cfg.Admin.UpdateClient(v.r.Context(), by, id, v.version(), ch)
	return consoleURL(consoleClients) + "/cli_" + id.String() + "?done=client_updated", err
}

func (l *Login) clientFirstParty(v consoleView, by platformadmin.Caller) (string, error) {
	id, err := v.pathID("cli_")
	if err == nil {
		_, err = l.cfg.Admin.SetFirstParty(v.r.Context(), by, id, v.version(), v.r.PostFormValue("first_party") == "yes")
	}
	return consoleURL(consoleClients) + "/cli_" + id.String() + "?done=client_updated", err
}

// Platform Admins.

type adminRow struct {
	ID, Email, Name, Status, Granted, GrantedBy string
}

type adminListData struct {
	Rows []adminRow
	Next string
}

func (l *Login) showAdmins(v consoleView, errText string) {
	rows, err := l.cfg.Admin.Admins(v.r.Context(), v.c, v.after(), consoleRows+1)
	if err != nil {
		l.consoleRefused(v, err, nil)
		return
	}
	var d adminListData
	rows, d.Next = more(rows, func(a platformadmin.Admin) uuid.UUID { return a.ID })
	for _, a := range rows {
		row := adminRow{ID: "acc_" + a.ID.String(), Email: a.Email, Name: a.DisplayName, Status: string(a.Status), Granted: shownTime(a.GrantedAt)}
		if a.GrantedBy != nil {
			row.GrantedBy = "acc_" + a.GrantedBy.String()
		}
		d.Rows = append(d.Rows, row)
	}
	l.consoleSection(v, consoleAdmins, "admins", "platform.nav.admins", errText, d)
}

func (l *Login) adminGrant(v consoleView, by platformadmin.Caller) (string, error) {
	id, err := consoleID("acc_", v.r.PostFormValue("account"))
	if err != nil {
		return "", platformadmin.ErrNotEligible
	}
	_, err = l.cfg.Admin.GrantAdmin(v.r.Context(), by, id)
	return consoleURL(consoleAdmins) + "?done=admin_granted", err
}

func (l *Login) adminRevoke(v consoleView, by platformadmin.Caller) (string, error) {
	id, err := v.pathID("acc_")
	if err == nil {
		err = l.cfg.Admin.RevokeAdmin(v.r.Context(), by, id)
	}
	return consoleURL(consoleAdmins) + "?done=admin_revoked", err
}

// Signing keys.

type keyRow struct{ KID, Alg, Status, Created, Activated, Retired string }

func (l *Login) showKeys(v consoleView, errText string) {
	keys, err := l.cfg.Admin.SigningKeys(v.r.Context(), v.c)
	if err != nil {
		l.consoleRefused(v, err, nil)
		return
	}
	var rows []keyRow
	for _, k := range keys {
		rows = append(rows, keyRowOf(k))
	}
	l.consoleSection(v, consoleKeys, "keys", "platform.nav.keys", errText, rows)
}

func keyRowOf(k token.KeyInfo) keyRow {
	return keyRow{KID: k.KID, Alg: k.Alg, Status: k.Status, Created: shownTime(k.CreatedAt), Activated: shownTime(k.ActivatedAt), Retired: shownTime(k.RetiredAt)}
}

func (l *Login) keysRotate(v consoleView, by platformadmin.Caller) (string, error) {
	_, err := l.cfg.Admin.RotateKeys(v.r.Context(), by)
	return consoleURL(consoleKeys) + "?done=keys_rotated", err
}

// The global audit log.

type auditData struct {
	Tenant, Actor, Subject, Action, Result, From, To string // the filters, as typed
	Rows                                             []auditRow
	Next                                             string // the query of the next page
}

type auditRow struct {
	At, Action, Actor, Subject, Tenant, Target, Reason, IP, Details string
	Failed                                                          bool
}

func (l *Login) showAudit(v consoleView, errText string) {
	f := v.r.URL.Query()
	d := auditData{Tenant: f.Get("tenant"), Actor: f.Get("actor"), Subject: f.Get("subject"), Action: f.Get("action"), Result: f.Get("result"),
		From: f.Get("from"), To: f.Get("to")}
	q, ok := d.query()
	if !ok {
		l.consoleSection(v, consoleAudit, "audit", "platform.nav.audit", msg(v.lc, "platform.error.filter", nil), d)
		return
	}
	if before, err := audit.ParseCursor(f.Get("before")); err == nil {
		q.Before = before
	}
	rows, err := l.cfg.Admin.AuditEvents(v.r.Context(), v.c, q)
	if err != nil {
		l.consoleRefused(v, err, nil)
		return
	}
	if len(rows) > consoleRows {
		rows = rows[:consoleRows]
		last := rows[consoleRows-1]
		f.Set("before", audit.Position{At: last.OccurredAt, ID: last.ID}.Cursor())
		d.Next = f.Encode()
	}
	for _, e := range rows {
		d.Rows = append(d.Rows, auditRowOf(e))
	}
	l.consoleSection(v, consoleAudit, "audit", "platform.nav.audit", errText, d)
}

// query is the filters; false if one cannot be understood.
func (d *auditData) query() (audit.GlobalQuery, bool) {
	q := audit.GlobalQuery{Action: strings.TrimSpace(d.Action), Result: audit.Result(d.Result), PageSize: consoleRows + 1}
	ok := d.Result == "" || q.Result == audit.Success || q.Result == audit.Failure
	id := func(prefix, typed string) uuid.UUID {
		if typed == "" {
			return uuid.Nil
		}
		id, err := consoleID(prefix, typed)
		ok = ok && err == nil
		return id
	}
	q.Tenant, q.About = id("ten_", d.Tenant), id("acc_", d.Subject)
	if strings.HasPrefix(d.Actor, "cli_") {
		q.ByClient = id("cli_", d.Actor)
	} else {
		q.ByAccount = id("acc_", d.Actor)
	}
	var okFrom, okTo bool
	q.From, okFrom = day(d.From)
	q.To, okTo = day(d.To)
	ok = ok && okFrom && okTo
	if !q.To.IsZero() {
		q.To = q.To.AddDate(0, 0, 1) // the last day too
	}
	return q, ok
}

// day is the start of a day typed in a filter, the zero time for none; false if
// it is not one.
func day(typed string) (time.Time, bool) {
	if typed == "" {
		return time.Time{}, true
	}
	t, err := time.Parse(time.DateOnly, typed)
	return t, err == nil && t.Year() > 1
}

// shownSecond is the time of an audit event on a page.
func shownSecond(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05 UTC") }

func auditRowOf(e audit.Entry) auditRow {
	actor := "acc_"
	if e.ActorType == audit.ActorServiceClient {
		actor = "cli_"
	}
	named := func(prefix string, id *uuid.UUID) string {
		if id == nil {
			return ""
		}
		return prefix + id.String()
	}
	out := auditRow{At: shownSecond(e.OccurredAt), Action: e.Action, Subject: named("acc_", e.SubjectAccountID),
		Tenant: named("ten_", e.TenantID), Target: strings.TrimSpace(e.TargetType + " " + named("", e.TargetID)), Reason: e.Reason, Failed: e.Result == audit.Failure}
	out.Actor = strings.TrimSpace(string(e.ActorType) + " " + named(actor, e.ActorID))
	if e.IP != nil {
		out.IP = e.IP.String()
	}
	if len(e.Details) > 0 {
		if raw, err := json.Marshal(e.Details); err == nil {
			out.Details = string(raw)
		}
	}
	return out
}

// Filter is the audit log's address for one filter, for links to it.
func (p consolePage) Filter(name, value string) string {
	return consoleURL(consoleAudit) + "?" + url.Values{name: {value}}.Encode()
}

// The Platform Admin's own passkeys. They are managed here and nowhere else
// (platformadmin.MayChangePasskeys).

func (l *Login) showOwnPasskeys(v consoleView, errText string) {
	passkeys, err := l.cfg.Admin.OwnPasskeys(v.r.Context(), v.c)
	if err != nil {
		l.consoleRefused(v, err, nil)
		return
	}
	p := l.consolePage(v, "platform.nav.passkeys", errText)
	p.Section, p.Data = consolePasskeys, passkeys
	p.Passkey = &passkeyForm{Action: consoleURL(consolePasskeys), Options: consoleURL(consolePasskeys) + passkeyOptionsSuffix, Button: p.T["passkey_create"], Only: true}
	l.showConsole(v, "platform_passkeys", p)
}

func (l *Login) ownPasskeyOptions(v consoleView) {
	o, err := l.cfg.Admin.BeginPasskey(v.r.Context(), v.c, v.name)
	if err != nil {
		l.consoleRefused(v, err, l.showOwnPasskeys)
		return
	}
	writeJSON(v.w, o)
}

func (l *Login) ownPasskeyAdd(v consoleView, by platformadmin.Caller) (string, error) {
	a := passkeyAnswer(v.r, "")
	return consoleURL(consolePasskeys) + "?done=passkey_added", l.cfg.Admin.AddPasskey(v.r.Context(), by, a.ID, a.JSON, session.DeviceLabel(v.r.UserAgent()))
}

func (l *Login) ownPasskeyRemove(v consoleView, by platformadmin.Caller) (string, error) {
	id, err := uuid.Parse(v.r.PathValue("id"))
	if err != nil {
		return "", errBadID
	}
	return consoleURL(consolePasskeys) + "?done=passkey_removed", l.cfg.Admin.RemovePasskey(v.r.Context(), by, id)
}
