package web_test

import (
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/fireab/iam/internal/mfa/passkeytest"
	"github.com/fireab/iam/internal/web"
)

const tenantHome = "/console/t/login"

// tenantAdmin makes the test Account a Tenant Admin and signs in to the console.
func (e *env) tenantAdmin(t *testing.T) *browser {
	t.Helper()
	e.exec(t, `UPDATE memberships SET tenant_admin = true WHERE tenant_id = $1 AND account_id = $2`, e.tenantID, e.acct.ID)
	b := e.browser(t)
	b.goes(t, b.openPortal(t, tenantHome+"/members", userPassword), tenantHome+"/members", userEmail)
	return b
}

// change posts a form of the Tenant console, given as pairs, with the ETag of
// its page if that has one.
func (b *browser) change(t *testing.T, path string, pairs ...string) response {
	t.Helper()
	form := url.Values{"csrf": {csrfOf(t, b.do(t, "GET", tenantHome+"/audit", nil, nil).body)}}
	for i := 0; i < len(pairs); i += 2 {
		form.Add(pairs[i], pairs[i+1])
	}
	return b.do(t, "POST", tenantHome+path, form, nil)
}

var etagRe = regexp.MustCompile(`name="etag" value="([^"]+)"`)

// etag is the first ETag on a page.
func (b *browser) etag(t *testing.T, path string) string {
	t.Helper()
	return b.etagOf(t, b.do(t, "GET", tenantHome+path, nil, nil))
}

func (b *browser) etagOf(t *testing.T, page response) string {
	t.Helper()
	m := etagRe.FindStringSubmatch(page.body)
	if m == nil {
		t.Fatalf("%d without an ETag\n%s", page.status, page.body)
	}
	return strings.NewReplacer("&#34;", `"`, "&quot;", `"`).Replace(m[1])
}

// did counts the events of an action by the Tenant Admin in their Tenant.
func (e *env) did(t *testing.T, action string) int {
	t.Helper()
	return e.count(t, `SELECT count(*) FROM audit_events WHERE action = $1 AND tenant_id = $2 AND actor_type = 'account' AND actor_id = $3 AND ip IS NOT NULL`, action, e.tenantID, e.acct.ID)
}

// one is the ID of the one row, with its prefix.
func (e *env) one(t *testing.T, prefix, table, where string, args ...any) string {
	t.Helper()
	return prefix + e.query(t, "SELECT id::text FROM "+table+" WHERE "+where, args...)
}

// TestTenantConsoleAccess: only an active Tenant Admin sees a console, and only
// that of their own Tenant.
func TestTenantConsoleAccess(t *testing.T) {
	e := newEnv(t, fastArgon2)
	b := e.browser(t)
	if r := b.do(t, "GET", tenantHome+"/members", nil, nil); r.status != http.StatusSeeOther || !strings.Contains(r.header.Get("Location"), "/account/sign-in?next=%2Fconsole%2Ft%2Flogin%2Fmembers") {
		t.Fatalf("signed out = %d %s", r.status, r.header.Get("Location"))
	}
	if r := b.openPortal(t, tenantHome+"/members", userPassword); !strings.HasSuffix(r.header.Get("Location"), tenantHome+"/members") {
		t.Fatalf("sign-in leads to %s", r.header.Get("Location"))
	}
	other, foreign := e.newTenant(t, "other")
	closed := func(name string, paths ...string) {
		t.Helper()
		for _, path := range paths {
			if r := b.do(t, "GET", path, nil, nil); r.status != 404 {
				t.Errorf("%s: %s = %d", name, path, r.status)
			}
		}
	}
	closed("a Member", tenantHome, tenantHome+"/members", "/console/t/other/members", "/console/t/nothing/members")
	if r := b.do(t, "GET", "/console", nil, nil); r.status != 200 || !strings.Contains(r.body, "not a Tenant Admin") {
		t.Errorf("home of a Member = %d", r.status)
	}

	e.exec(t, `UPDATE memberships SET tenant_admin = true WHERE tenant_id = $1 AND account_id = $2`, e.tenantID, e.acct.ID)
	b.goes(t, b.do(t, "GET", "/console", nil, nil), tenantHome+"/members", userEmail)
	if r := b.do(t, "GET", "/account/tenants", nil, nil); !strings.Contains(r.body, `href="`+tenantHome+`"`) {
		t.Error("the account portal does not lead to the console")
	}

	// IDs of the other Tenant do not exist here, for pages and forms.
	e.exec(t, `INSERT INTO webhook_endpoints (id, tenant_id, url, event_types, secret_enc, key_version) VALUES ($1, $2, 'https://example.com/x', '{membership.created}', '\x00', 1)`, uuid.New(), other)
	e.exec(t, `INSERT INTO clients (id, client_id, owner, owner_tenant_id, name, type, token_endpoint_auth) VALUES ($1, $2, 'tenant', $3, 'Foreign', 'public', 'none')`, uuid.New(), "foreign-"+uuid.NewString(), other)
	client := e.one(t, "cli_", "clients", "name = 'Foreign'")
	hook := e.one(t, "whk_", "webhook_endpoints", "tenant_id = $1", other)
	closed("another Tenant", "/console/t/other", "/console/t/other/members", tenantHome+"/members/"+foreign, tenantHome+"/members/x", tenantHome+"/clients/"+client,
		tenantHome+"/clients/"+client+"/roles", tenantHome+"/clients/"+client+"/claims", tenantHome+"/clients/"+client+"/policy", tenantHome+"/webhooks/"+hook)
	for _, form := range []string{"/members/" + foreign + "/remove", "/members/" + foreign + "/revoke", "/members/" + foreign + "/status", "/members/" + foreign + "/admin",
		"/clients/" + client, "/clients/" + client + "/secret", "/clients/" + client + "/delete", "/clients/" + client + "/roles", "/webhooks/" + hook + "/delete", "/webhooks/" + hook + "/test",
		"/invitations/inv_" + uuid.NewString() + "/cancel", "/attributes/atr_" + uuid.NewString() + "/delete"} {
		if r := b.change(t, form, "etag", `"1"`, "status", "suspended", "admin", "yes", "name", "x"); r.status != 404 {
			t.Errorf("POST %s = %d\n%s", form, r.status, r.body)
		}
	}
	if n := e.count(t, `SELECT count(*) FROM memberships WHERE tenant_id = $1 AND status = 'active' AND NOT tenant_admin`, other); n != 1 {
		t.Error("the other Tenant's Member changed")
	}
	if r := b.do(t, "GET", tenantHome+"/members", nil, nil); r.status != 200 || strings.Contains(r.body, foreign) {
		t.Errorf("members = %d\n%s", r.status, r.body)
	}

	// Without the token of the page nothing happens.
	if r := b.do(t, "POST", tenantHome+"/members/"+e.memberID(t, e.tenantID, e.acct.ID)+"/revoke", url.Values{"csrf": {"x"}}, nil); r.status != http.StatusForbidden {
		t.Errorf("without a token = %d", r.status)
	}
	// Suspended or without the marker: gone at once.
	e.exec(t, `UPDATE memberships SET status = 'suspended' WHERE tenant_id = $1 AND account_id = $2`, e.tenantID, e.acct.ID)
	closed("suspended", tenantHome+"/members")
}

// TestTenantConsoleMembers: everything done to a Member, and what a Tenant
// Admin cannot do to themselves.
func TestTenantConsoleMembers(t *testing.T) {
	e := newEnv(t, fastArgon2)
	b := e.tenantAdmin(t)
	abebe := e.newAccount(t, "abebe@example.com")
	member := e.memberID(t, e.tenantID, abebe)
	page := "/members/" + member
	at := tenantHome + page
	client := e.one(t, "cli_", "clients", "client_id = $1", e.clientID)
	b.goes(t, b.change(t, "/clients/"+client+"/roles", "name", "driver"), tenantHome+"/clients/"+client+"/roles?done=saved", "driver")
	role := e.one(t, "rol_", "roles", "name = 'driver'")
	b.goes(t, b.change(t, "/attributes", "key", "region", "type", "enum", "enum_values", "Oromia\r\nAddis Ababa"), tenantHome+"/attributes?done=saved", "Addis Ababa")
	b.change(t, "/attributes/"+e.one(t, "atr_", "tenant_attribute_defs", "key = 'region'"), "etag", b.etag(t, "/attributes"), "enum_values", "").refused(t, "choose at least one")
	if r := b.change(t, "/attributes", "key", "x\x00", "type", "string"); r.status != http.StatusBadRequest {
		t.Errorf("a NUL character = %d", r.status)
	}
	b.goes(t, b.change(t, "/attributes", "key", "age", "type", "number"), tenantHome+"/attributes?done=saved", "age")

	b.goes(t, b.change(t, page+"/roles", "role", role), at+"?done=member_updated", "driver")
	b.goes(t, b.change(t, page+"/attributes", "etag", b.etag(t, page), "attr.region", "Addis Ababa", "attr.age", "1500000"), at+"?done=member_updated", `value="1500000"`)
	b.change(t, page+"/attributes", "etag", b.etag(t, page), "form", "attributes", "attr.age", "old").refused(t, `value="old"`)
	b.goes(t, b.change(t, page+"/attributes", "etag", b.etag(t, page), "attr.age", ""), at+"?done=member_updated", "")
	if got := e.query(t, `SELECT attributes::text FROM memberships WHERE id = $1`, strings.TrimPrefix(member, "mem_")); got != `{"region": "Addis Ababa"}` {
		t.Errorf("attributes = %s", got)
	}
	for filter, found := range map[string]bool{"identifier=abebe@example.com": true, "attribute=region:Addis+Ababa": true, "role=" + role: true, "status=active": true, "status=suspended": false, "attribute=region:Oromia": false} {
		if r := b.do(t, "GET", tenantHome+"/members?"+filter, nil, nil); r.status != 200 || strings.Contains(r.body, member) != found {
			t.Errorf("members with %s = %d, found %v", filter, r.status, !found)
		}
	}
	b.goes(t, b.change(t, page+"/roles/remove", "role", role), at+"?done=member_updated", "")

	// F10: signed out of this Tenant.
	b.goes(t, b.change(t, page+"/revoke"), at+"?done=sessions_revoked", "signed out")
	stale := b.etag(t, page)
	b.goes(t, b.change(t, page+"/status", "etag", stale, "status", "suspended"), at+"?done=member_updated", "Reactivate the Member")
	if r := b.change(t, page+"/status", "etag", stale, "status", "active"); r.status != http.StatusUnprocessableEntity || !strings.Contains(r.body, "Somebody changed it") {
		t.Errorf("a stale form = %d", r.status)
	}
	b.goes(t, b.change(t, page+"/status", "etag", b.etag(t, page), "status", "active"), at+"?done=member_updated", "Suspend the Member")

	// The Tenant Admin marker.
	e.notices(t)
	b.goes(t, b.change(t, page+"/admin", "etag", b.etag(t, page), "admin", "yes"), at+"?done=admin_granted", "Remove as Tenant Admin")
	if got := e.notices(t); !slices.ContainsFunc(got, func(s string) bool { return strings.HasPrefix(s, "abebe@example.com: ") }) {
		t.Errorf("notices = %v", got)
	}
	b.goes(t, b.change(t, page+"/admin", "etag", b.etag(t, page), "admin", "no"), at+"?done=admin_revoked", "Make Tenant Admin")

	own := "/members/" + e.memberID(t, e.tenantID, e.acct.ID)
	if r := b.do(t, "GET", tenantHome+own, nil, nil); strings.Contains(r.body, own+"/admin") || strings.Contains(r.body, own+"/remove\"") || strings.Contains(r.body, own+"/status") {
		t.Error("the own page offers what is refused")
	}
	for _, do := range []response{b.change(t, own+"/admin", "etag", b.etag(t, own), "admin", "no"), b.change(t, own+"/status", "etag", b.etag(t, own), "status", "suspended"), b.change(t, own+"/remove")} {
		if do.status != http.StatusUnprocessableEntity || !strings.Contains(do.body, "Another Tenant Admin must do it") {
			t.Errorf("to themselves = %d", do.status)
		}
	}
	b.goes(t, b.change(t, page+"/remove"), tenantHome+"/members?done=member_removed", "The Member is removed")
	if e.query(t, `SELECT status FROM accounts WHERE id = $1`, abebe) != "active" {
		t.Error("the Account changed")
	}
	for action, want := range map[string]int{"role.defined": 1, "role.assigned": 1, "role.unassigned": 1, "attribute.defined": 2, "membership.updated": 5,
		"membership.suspended": 1, "membership.removed": 1, "grants.revoked": 1} {
		if n := e.did(t, action); n != want {
			t.Errorf("%s: %d events, want %d", action, n, want)
		}
	}
}

// TestTenantConsoleInvitations: creating a user says the same for a person who
// has an Account and one who has not (F7, ADR 0002).
func TestTenantConsoleInvitations(t *testing.T) {
	e := newEnv(t, fastArgon2)
	b := e.tenantAdmin(t)
	e.newTenant(t, "known")
	e.exec(t, `DELETE FROM memberships WHERE tenant_id = $1 AND account_id = (SELECT account_id FROM account_identifiers WHERE value_norm = 'known@example.com')`, e.tenantID)
	shown := map[string]string{}
	for _, email := range []string{"known@example.com", "fresh@example.com"} {
		b.goes(t, b.change(t, "/invitations", "identifier", " "+strings.ToUpper(email), "name", "Some Person"), tenantHome+"/invitations?done=invited", email)
		member := e.query(t, `SELECT m.id::text FROM memberships m JOIN account_identifiers i ON i.account_id = m.account_id WHERE i.value_norm = $1 AND m.tenant_id = $2`, email, e.tenantID)
		r := b.do(t, "GET", tenantHome+"/members/mem_"+member, nil, nil)
		account := e.query(t, `SELECT account_id::text FROM account_identifiers WHERE value_norm = $1`, email)
		shown[email] = regexp.MustCompile(`name="csrf" value="[^"]+"`).ReplaceAllString(strings.NewReplacer(email, "E", member, "M", account, "A").Replace(r.body), "")
	}
	if shown["known@example.com"] != shown["fresh@example.com"] {
		t.Errorf("the page tells who had an Account:\n%s\n---\n%s", shown["known@example.com"], shown["fresh@example.com"])
	}
	b.change(t, "/invitations", "form", "invite", "identifier", "nobody", "name", "Kept").refused(t, `value="Kept"`)
	if r := b.change(t, "/invitations", "identifier", "fresh@example.com"); r.status != http.StatusUnprocessableEntity || !strings.Contains(r.body, "already a Member or invited") {
		t.Errorf("twice = %d", r.status)
	}
	inv := e.one(t, "inv_", "invitations", "identifier = 'fresh@example.com'")
	b.goes(t, b.change(t, "/invitations/"+inv+"/resend"), tenantHome+"/invitations?done=resent", "sent again")
	b.goes(t, b.change(t, "/invitations/"+inv+"/cancel"), tenantHome+"/invitations?done=cancelled", "cancelled")
	for action, want := range map[string]int{"membership.invited": 2, "invitation.resent": 1, "membership.removed": 1} {
		if n := e.did(t, action); n != want {
			t.Errorf("%s: %d events, want %d", action, n, want)
		}
	}
}

var shownOnceRe = regexp.MustCompile(`class="secret">([^<]+)<`)

// secret is what a page shows the only time.
func (b *browser) secret(t *testing.T, r response, later ...string) string {
	t.Helper()
	m := shownOnceRe.FindStringSubmatch(r.body)
	if r.status != 200 || m == nil || !strings.Contains(r.body, "not shown again") || r.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("secret page = %d (%s)\n%s", r.status, r.header.Get("Cache-Control"), r.body)
	}
	for _, path := range later {
		if page := b.do(t, "GET", tenantHome+path, nil, nil); page.status != 200 || strings.Contains(page.body, m[1]) {
			t.Errorf("%s = %d, shows the secret again: %v", path, page.status, strings.Contains(page.body, m[1]))
		}
	}
	return strings.NewReplacer("&#34;", `"`, "&quot;", `"`).Replace(m[1])
}

// TestTenantConsoleClients: Clients with their Credentials, Roles, Permissions
// and Claim Mapping.
func TestTenantConsoleClients(t *testing.T) {
	e := newEnv(t, fastArgon2)
	b := e.tenantAdmin(t)
	id := func(name string) string { return e.one(t, "cli_", "clients", "name = $1", name) }

	b.change(t, "/clients", "form", "app", "name", "Shop", "type", "confidential", "auth_method", "client_secret_basic", "redirect_uris", "javascript:alert(1)", "scopes", "openid").refused(t, `value="Shop"`)
	r := b.change(t, "/clients", "name", "Shop", "type", "confidential", "auth_method", "client_secret_basic", "redirect_uris", "https://shop.example.com/cb\r\nhttps://shop.example.com/cb2", "scopes", "openid email")
	shop := "/clients/" + id("Shop")
	first := b.secret(t, r, "/clients", shop)
	r = b.change(t, shop+"/secret", "etag", b.etag(t, shop))
	if again := b.secret(t, r, shop); again == first {
		t.Error("the secret did not change")
	}
	b.change(t, shop+"/secret", "etag", `"1"`).refused(t, "Somebody changed it")
	b.goes(t, b.change(t, shop, "etag", b.etag(t, shop), "name", "Shop 2", "enabled", "1", "redirect_uris", "https://shop.example.com/cb", "scopes", "openid"), tenantHome+shop+"?done=client_updated", "Shop 2")

	// A Service Client with a key pair the console makes.
	r = b.change(t, "/clients", "name", "Sync", "type", "service", "auth_method", "private_key_jwt", "api_scopes", "users:read")
	sync := "/clients/" + id("Sync")
	var key map[string]string
	if err := json.Unmarshal([]byte(b.secret(t, r, sync)), &key); err != nil || key["d"] == "" || key["kid"] == "" {
		t.Fatalf("private key = %v %v", key, err)
	}
	if stored := e.query(t, `SELECT string_agg(to_jsonb(j)::text, ' ') FROM client_jwks j JOIN clients c ON c.id = j.client_id WHERE c.name = 'Sync'`); strings.Contains(stored, key["d"]) || !strings.Contains(stored, key["kid"]) {
		t.Errorf("stored keys = %s", stored)
	}
	b.change(t, sync+"/keys", "etag", b.etag(t, sync), "form", "keys", "keys", `{"keys":[{"kty":"EC","d":"secret"}]}`).refused(t, "Never enter a private key")
	if r := b.change(t, sync+"/keys", "etag", b.etag(t, sync), "form", "keys", "keys", `{"keys":[{"kty":"EC","d":"givenaway"}]}`); strings.Contains(r.body, "givenaway") {
		t.Error("the refused private key is shown again")
	}
	// No Onboarding Method is not every one.
	methods := func() string {
		return e.query(t, `SELECT coalesce(array_to_string(onboarding_methods, ','), 'all') FROM service_client_settings s JOIN clients c ON c.id = s.client_id WHERE c.name = 'Sync'`)
	}
	b.goes(t, b.change(t, sync, "etag", b.etag(t, sync), "name", "Sync", "enabled", "1", "api_scopes", "users:read"), tenantHome+sync+"?done=client_updated", "")
	if got := methods(); got != "" {
		t.Errorf("methods = %q, want none", got)
	}
	b.goes(t, b.change(t, sync, "etag", b.etag(t, sync), "name", "Sync", "enabled", "1", "api_scopes", "users:read", "all_methods", "1"), tenantHome+sync+"?done=client_updated", "")
	if got := methods(); got != "all" {
		t.Errorf("methods = %q, want all", got)
	}
	b.secret(t, b.change(t, sync+"/keys", "etag", b.etag(t, sync)))
	b.goes(t, b.change(t, sync+"/keys/remove", "etag", b.etag(t, sync), "kid", key["kid"]), tenantHome+sync+"?done=client_updated", "")
	if stored := e.query(t, `SELECT string_agg(to_jsonb(j)::text, ' ') FROM client_jwks j JOIN clients c ON c.id = j.client_id WHERE c.name = 'Sync'`); strings.Contains(stored, key["kid"]) || strings.Count(stored, `"crv"`) != 1 {
		t.Errorf("stored keys = %s", stored)
	}

	// Roles and Permissions.
	roles := tenantHome + shop + "/roles?done="
	b.goes(t, b.change(t, shop+"/permissions", "name", "orders:read"), roles+"saved", "orders:read")
	b.goes(t, b.change(t, shop+"/roles", "name", "clerk", "permissions", "orders:read"), roles+"saved", "clerk")
	role, permission := "/roles/"+e.one(t, "rol_", "roles", "name = 'clerk'"), "/permissions/"+e.one(t, "prm_", "permissions", "name = 'orders:read'")
	b.goes(t, b.change(t, shop+role, "etag", b.etag(t, shop+"/roles"), "description", "Counter staff"), roles+"saved", "Counter staff")
	b.goes(t, b.change(t, shop+permission+"/delete"), roles+"deleted", "")
	b.goes(t, b.change(t, shop+role+"/delete"), roles+"deleted", "")

	// Claim Mapping.
	claims := shop + "/claims"
	b.goes(t, b.change(t, claims, "etag", b.etag(t, claims), "claim", "tier", "source", "static", "value", "3", "required_scope", "openid", "in_userinfo", "1"), tenantHome+claims+"?done=saved", "static: 3")
	b.goes(t, b.change(t, claims, "etag", b.etag(t, claims), "claim", "short_name", "source", "profile", "value", "given_name", "required_scope", "profile", "in_id_token", "1"), tenantHome+claims+"?done=saved", "tier")
	b.change(t, claims, "etag", b.etag(t, claims), "claim", "sub", "source", "roles", "required_scope", "openid").refused(t, "")
	b.goes(t, b.change(t, claims+"/remove", "etag", b.etag(t, claims), "claim", "tier"), tenantHome+claims+"?done=saved", "short_name")

	b.goes(t, b.change(t, shop+"/delete"), tenantHome+"/clients?done=client_deleted", "Sync")
	for action, want := range map[string]int{"client.created": 2, "client.secret_reset": 1, "client.updated": 4, "client.deleted": 1, "role.defined": 1, "role.updated": 1,
		"role.deleted": 1, "permission.declared": 1, "permission.deleted": 1, "claim_mapping.set": 2, "claim_mapping.removed": 1} {
		if n := e.did(t, action); n != want {
			t.Errorf("%s: %d events, want %d", action, n, want)
		}
	}
}

// TestTenantConsolePlatformClient: a Platform Client can be enabled and gets a
// Policy, but its Roles are the Platform's.
func TestTenantConsolePlatformClient(t *testing.T) {
	e := newEnv(t, fastArgon2)
	b := e.tenantAdmin(t)
	e.exec(t, `INSERT INTO clients (id, client_id, owner, name, type, token_endpoint_auth) VALUES ($1, $2, 'platform', 'Portal', 'public', 'none')`, uuid.New(), "platform-"+uuid.NewString())
	client := "/clients/" + e.one(t, "cli_", "clients", "name = 'Portal'")
	if r := b.do(t, "GET", tenantHome+client+"/roles", nil, nil); r.status != 404 {
		t.Errorf("not enabled = %d", r.status)
	}
	b.goes(t, b.change(t, client+"/enablement", "etag", b.etag(t, "/clients"), "enabled", "yes"), tenantHome+"/clients?done=client_updated", "Disable")
	if r := b.do(t, "GET", tenantHome+client+"/roles", nil, nil); r.status != 200 || !strings.Contains(r.body, "The Platform defines") || strings.Contains(r.body, "Add a Role") {
		t.Errorf("roles of a Platform Client = %d", r.status)
	}
	if r := b.change(t, client+"/roles", "name", "mine"); r.status < 400 {
		t.Errorf("a Role for a Platform Client = %d", r.status)
	}
	b.goes(t, b.change(t, client+"/policy", "etag", b.etag(t, client+"/policy"), "mfa.required", "any"), tenantHome+client+"/policy?done=policy_saved", "")
	b.goes(t, b.change(t, client+"/enablement", "etag", b.etag(t, "/clients"), "enabled", "no"), tenantHome+"/clients?done=client_updated", "Not enabled")
	for _, action := range []string{"client.enabled", "client.disabled", "client_policy.updated"} {
		if n := e.did(t, action); n != 1 {
			t.Errorf("%s: %d events", action, n)
		}
	}
}

// TestTenantConsolePolicy: a bad or weaker Policy is refused with the setting
// named, and what the form does not have is kept.
func TestTenantConsolePolicy(t *testing.T) {
	e := newEnv(t, fastArgon2)
	b := e.tenantAdmin(t)
	at := tenantHome + "/policy?done=policy_saved"
	b.change(t, "/policy", "form", "policy", "etag", b.etag(t, "/policy"), "password.min_length", "4").refused(t, "Shortest password (characters): ")
	b.change(t, "/policy", "form", "policy", "etag", b.etag(t, "/policy"), "session.idle_timeout", "soon").refused(t, `value="soon"`)
	b.change(t, "/policy", "form", "policy", "etag", b.etag(t, "/policy"), "session.max_active", "many").refused(t, "Active sessions per Member: ")
	if n := e.did(t, "tenant_policy.updated"); n != 0 {
		t.Errorf("%d refused changes were made", n)
	}
	b.goes(t, b.change(t, "/policy", "etag", b.etag(t, "/policy"), "password.min_length", "12", "session.idle_timeout", "30m", "onboarding.allowed_methods", "email_link", "onboarding.default_method", "email_link"), at, `value="30m"`)
	if r := b.do(t, "GET", tenantHome+"/invitations", nil, nil); strings.Contains(r.body, `value="sms_code"`) || !strings.Contains(r.body, `value="email_link"`) {
		t.Error("the invitation form does not follow the Policy")
	}
	// Two at once: the later form shows what the earlier one saved, not what was
	// typed, and a form refused for another reason keeps its version.
	stale := b.etag(t, "/policy")
	b.goes(t, b.change(t, "/policy", "etag", stale, "password.min_length", "13"), at, `value="13"`)
	now := b.etag(t, "/policy")
	if r := b.change(t, "/policy", "form", "policy", "etag", now, "password.min_length", "4"); !strings.Contains(r.body, `value="4"`) || !strings.Contains(r.body, "must be between 8 and 128.") || b.etagOf(t, r) != now {
		t.Errorf("a refused form = %d\n%s", r.status, r.body)
	}
	if r := b.change(t, "/policy", "form", "policy", "etag", stale, "password.min_length", "11"); !strings.Contains(r.body, `value="13"`) || strings.Contains(r.body, `value="11"`) || b.etagOf(t, r) == stale {
		t.Errorf("an old form = %d\n%s", r.status, r.body)
	}
	b.goes(t, b.change(t, "/policy", "etag", b.etag(t, "/policy"), "password.min_length", "12"), at, "")
	if got := e.query(t, `SELECT policy::text FROM tenant_policies WHERE tenant_id = $1`, e.tenantID); !strings.Contains(got, `"min_length": 12`) || strings.Contains(got, "idle_timeout") || strings.Contains(got, "onboarding") {
		t.Errorf("policy = %s", got)
	}
	client := "/clients/" + e.one(t, "cli_", "clients", "client_id = $1", e.clientID) + "/policy"
	b.change(t, client, "form", "policy", "etag", b.etag(t, client), "password.min_length", "9").refused(t, "Shortest password (characters): ")
	b.goes(t, b.change(t, client, "etag", b.etag(t, client), "password.min_length", "14"), tenantHome+client+"?done=policy_saved", `value="14"`)
	b.goes(t, b.change(t, client, "etag", b.etag(t, client), "mfa.required", "any", "mfa.allowed_factors", "passkey"), tenantHome+client+"?done=policy_saved", "")
	b.change(t, "/policy", "form", "policy", "etag", b.etag(t, "/policy"), "mfa.allowed_factors", "totp").refused(t, "one of your Clients")
}

// TestTenantConsoleWebhooks: endpoints, the test event and a replay.
func TestTenantConsoleWebhooks(t *testing.T) {
	e := newEnv(t, fastArgon2)
	b := e.tenantAdmin(t)
	b.change(t, "/webhooks", "form", "create", "url", "ftp://example.com", "event_types", "membership.created").refused(t, `value="ftp://example.com"`)
	r := b.change(t, "/webhooks", "url", "https://example.com/hook", "event_types", "membership.created")
	hook := "/webhooks/" + e.one(t, "whk_", "webhook_endpoints", "tenant_id = $1", e.tenantID)
	b.secret(t, r, "/webhooks", hook)
	b.goes(t, b.change(t, hook+"/test"), tenantHome+hook+"?done=webhook_tested", "webhook.test")
	delivery := e.one(t, "whd_", "webhook_deliveries", "tenant_id = $1", e.tenantID)
	e.exec(t, `UPDATE webhook_deliveries SET status = 'failed', next_attempt_at = NULL WHERE tenant_id = $1`, e.tenantID)
	b.goes(t, b.change(t, hook+"/replay", "delivery", delivery), tenantHome+hook+"?done=replayed", "")
	b.goes(t, b.change(t, hook, "etag", b.etag(t, hook), "url", "https://example.com/new", "event_types", "membership.removed"), tenantHome+hook+"?done=saved", "Disabled")
	b.goes(t, b.change(t, hook+"/delete"), tenantHome+"/webhooks?done=deleted", "")
	for _, action := range []string{"webhook.created", "webhook.updated", "webhook.deleted"} {
		if n := e.did(t, action); n != 1 {
			t.Errorf("%s: %d events", action, n)
		}
	}
}

// TestTenantConsoleAudit: only this Tenant's events, on the page and as files.
func TestTenantConsoleAudit(t *testing.T) {
	e := newEnv(t, fastArgon2)
	b := e.tenantAdmin(t)
	other, _ := e.newTenant(t, "other")
	member := e.memberID(t, e.tenantID, e.newAccount(t, "abebe@example.com"))
	b.goes(t, b.change(t, "/members/"+member+"/revoke"), tenantHome+"/members/"+member+"?done=sessions_revoked", "")
	r := b.do(t, "GET", tenantHome+"/audit", nil, nil)
	if r.status != 200 || !strings.Contains(r.body, "acc_"+e.acct.ID.String()) || strings.Contains(r.body, other.String()) {
		t.Errorf("audit = %d\n%s", r.status, r.body)
	}
	if r := b.do(t, "GET", tenantHome+"/audit?action=nothing.here", nil, nil); r.status != 200 || strings.Contains(r.body, `class="device"`) {
		t.Errorf("filtered = %d", r.status)
	}
	for _, bad := range []string{"from=x", "to=2026-13-01", "actor=x"} {
		if r := b.do(t, "GET", tenantHome+"/audit?"+bad, nil, nil); r.status < 400 || r.status >= 500 || !strings.Contains(r.body, `role="alert"`) {
			t.Errorf("%s = %d", bad, r.status)
		}
	}
	file := b.do(t, "GET", tenantHome+"/audit/export?format=csv", nil, nil)
	rows, err := csv.NewReader(strings.NewReader(file.body)).ReadAll()
	if err != nil || file.status != 200 || len(rows) < 2 || !strings.Contains(file.header.Get("Content-Disposition"), "attachment") || strings.Contains(file.body, other.String()) {
		t.Errorf("CSV = %d, %d rows, %v, %v", file.status, len(rows), err, file.header)
	}
	if file := b.do(t, "GET", tenantHome+"/audit/export?format=json", nil, nil); file.status != 200 || !strings.Contains(file.body, `"tenant_id"`) {
		t.Errorf("JSON = %d", file.status)
	}
}

// TestTenantConsolePages: every page in both languages, with the strict CSP and
// no missing text.
func TestTenantConsolePages(t *testing.T) {
	e := newEnv(t, fastArgon2)
	b := e.tenantAdmin(t)
	client := "/clients/" + e.one(t, "cli_", "clients", "client_id = $1", e.clientID)
	b.change(t, "/clients", "name", "Sync", "type", "service", "auth_method", "private_key_jwt", "api_scopes", "users:read")
	b.change(t, client+"/permissions", "name", "orders:read")
	b.change(t, client+"/roles", "name", "clerk", "permissions", "orders:read")
	for _, kind := range []string{"string", "number", "bool", "date"} {
		b.change(t, "/attributes", "key", "a_"+kind, "type", kind)
	}
	b.change(t, "/attributes", "key", "a_enum", "type", "enum", "enum_values", "x")
	b.change(t, "/webhooks", "url", "https://example.com/hook", "event_types", "membership.created")
	hook := "/webhooks/" + e.one(t, "whk_", "webhook_endpoints", "tenant_id = $1", e.tenantID)
	b.change(t, hook+"/test")
	b.change(t, "/invitations", "identifier", "fresh@example.com")
	abebe := e.newAccount(t, "abebe@example.com")
	pages := []string{"/members", "/members/" + e.memberID(t, e.tenantID, abebe), "/members/" + e.memberID(t, e.tenantID, e.acct.ID), "/invitations", "/clients", client,
		"/clients/" + e.one(t, "cli_", "clients", "name = 'Sync'"), client + "/roles", client + "/claims", client + "/policy", "/attributes", "/policy", "/webhooks", hook, "/audit"}
	check := func(state string) {
		t.Helper()
		for lang, word := range map[string]string{"en": "Tenant console", "am": "የድርጅት መቆጣጠሪያ"} {
			b.form(t, "/account/profile", url.Values{"locale": {lang}})
			for _, path := range pages {
				page := b.do(t, "GET", tenantHome+path, nil, nil)
				if page.status != 200 || !strings.Contains(page.body, `<html lang="`+lang+`">`) || !strings.Contains(page.body, word) || !strings.HasSuffix(strings.TrimSpace(page.body), "</html>") {
					t.Errorf("%s: %s in %s = %d\n%s", state, path, lang, page.status, page.body)
				}
				if inlineScriptRe.MatchString(page.body) || strings.Contains(page.body, " style=") || strings.Contains(page.body, "ZgotmplZ") {
					t.Errorf("%s has inline script or style", path)
				}
				if m := regexp.MustCompile(`[>"]\s*(console|platform|account|login)\.[a-z_.]+`).FindString(page.body); m != "" && path != "/audit" { // it shows actions
					t.Errorf("%s: %s in %s misses a text: %s", state, path, lang, m)
				}
			}
		}
	}
	check("signed in now")
	e.age(t)
	check("signed in earlier")
}

// TestTenantConsoleTexts: every refusal, outcome, setting and state has its
// text in both languages.
func TestTenantConsoleTexts(t *testing.T) {
	for _, id := range web.MissingTenantConsoleTexts() {
		t.Error(id)
	}
}

// TestTenantConsoleConfirm: sensitive forms need a recent sign-in, and a Tenant
// that asks for a second factor asks for it on the way in, once.
func TestTenantConsoleConfirm(t *testing.T) {
	e := newEnv(t, fastArgon2)
	b := e.tenantAdmin(t)
	e.age(t)
	if r := b.do(t, "GET", tenantHome+"/policy", nil, nil); r.status != 200 || !strings.Contains(r.body, "/account/confirm?next=") || !strings.Contains(r.body, "<fieldset disabled>") {
		t.Errorf("policy without a recent sign-in = %d", r.status)
	}
	confirm := "/account/confirm?next=" + url.QueryEscape(tenantHome+"/policy")
	// Ending a Tenant Admin's Membership needs one too, another Member's not.
	abebe := e.newAccount(t, "abebe@example.com")
	member := "/members/" + e.memberID(t, e.tenantID, abebe)
	b.goes(t, b.change(t, member+"/status", "etag", b.etag(t, member), "status", "suspended"), tenantHome+member+"?done=member_updated", "")
	e.exec(t, `UPDATE memberships SET tenant_admin = true WHERE account_id = $1 AND tenant_id = $2`, abebe, e.tenantID)
	for _, form := range []string{"/status", "/remove"} {
		b.goes(t, b.change(t, member+form, "etag", `"2"`, "status", "active"), "/account/confirm?next="+url.QueryEscape(tenantHome+member), "")
	}
	b.goes(t, b.change(t, "/policy", "password.min_length", "12"), confirm, "")
	b.goes(t, b.form(t, "/account/confirm/password", url.Values{"next": {tenantHome + "/policy"}, "password": {userPassword}}), confirm, "")
	b.goes(t, b.do(t, "GET", confirm, nil, nil), tenantHome+"/policy?done=confirmed", "Confirmed.")
	b.goes(t, b.change(t, "/policy", "etag", b.etag(t, "/policy"), "mfa.required", "any"), tenantHome+"/policy?done=policy_saved", "")

	// The Account has no second factor: it is told where to add one.
	if r := b.do(t, "GET", tenantHome+"/members", nil, nil); r.status != http.StatusForbidden || !strings.Contains(r.body, `href="/account/security"`) {
		t.Fatalf("without a second factor = %d\n%s", r.status, r.body)
	}
	if r := b.change(t, "/members/x/remove"); r.status != http.StatusForbidden {
		t.Errorf("a form without the second factor = %d", r.status)
	}
	// With one, it is asked for on the way in, and then no more.
	key := passkeytest.New(e.srv.URL, rpID)
	e.givePasskey(t, e.acct.ID, key)
	back := "/account/confirm?next=" + url.QueryEscape(tenantHome+"/members")
	b.goes(t, b.do(t, "GET", tenantHome+"/members", nil, nil), back, "")
	csrf := csrfOf(t, b.do(t, "GET", back, nil, nil).body)
	id, o := b.passkeyOptions(t, "/account/confirm/passkey/options", "", csrf)
	b.goes(t, b.do(t, "POST", "/account/confirm/passkey", url.Values{"csrf": {csrf}, "next": {tenantHome + "/members"}, "ceremony": {id}, "credential": {string(key.Get(t, o))}}, nil), back, "")
	b.goes(t, b.do(t, "GET", back, nil, nil), tenantHome+"/members?done=confirmed", userEmail)
}

// TestTenantConsoleRevoked: signing out of the Tenant asks a Tenant Admin to
// sign in again, once.
func TestTenantConsoleRevoked(t *testing.T) {
	e := newEnv(t, fastArgon2)
	b := e.tenantAdmin(t)
	own := "/members/" + e.memberID(t, e.tenantID, e.acct.ID)
	confirm := "/account/confirm?next=" + url.QueryEscape(tenantHome+own)
	b.goes(t, b.change(t, own+"/revoke"), tenantHome+own+"?done=sessions_revoked", "")
	b.goes(t, b.do(t, "GET", tenantHome+own, nil, nil), confirm, "Enter your password")
	b.goes(t, b.form(t, "/account/confirm/password", url.Values{"next": {tenantHome + own}, "password": {userPassword}}), confirm, "")
	b.goes(t, b.do(t, "GET", confirm, nil, nil), tenantHome+own+"?done=confirmed", "Confirmed.")
}
