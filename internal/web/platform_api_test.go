package web_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/httpapi"
	"github.com/fireab/iam/internal/mfa/passkeytest"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/token"
)

// platformAPI calls /api/v1/platform as a page of the Platform console does.
type platformAPI struct {
	console
	h http.Handler
}

const apiReason = "TICKET-3 ጥያቄ"

func (p platformAPI) request(t *testing.T, method, path, body, etag string) *http.Request {
	t.Helper()
	r := httptest.NewRequest(method, "/api/v1/platform"+path, strings.NewReader(body))
	u, _ := url.Parse(p.e.srv.URL)
	for _, c := range p.c.Jar.Cookies(u) {
		r.AddCookie(c)
	}
	r.Header.Set("X-IAM-Reason", url.PathEscape(apiReason))
	if method != http.MethodGet {
		sess, err := p.e.login.PlatformSession(r)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Origin", p.e.srv.URL)
		r.Header.Set("X-CSRF-Token", p.e.login.PlatformCSRF(r, sess.ID))
	}
	if method == http.MethodPost {
		r.Header.Set("Idempotency-Key", uuid.NewString())
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	if etag != "" {
		r.Header.Set("If-Match", etag)
	}
	return r
}

func (p platformAPI) want(t *testing.T, status int, code, method, path, body, etag string) map[string]any {
	t.Helper()
	got, gotCode, answer := serveAPI(p.h, p.request(t, method, path, body, etag))
	if got < 400 {
		gotCode = "" // a Client has a type too
	}
	if got != status || gotCode != code {
		t.Fatalf("%s %s %s = %d %s, want %d %s", method, path, body, got, answer, status, code)
	}
	m := map[string]any{}
	if answer != "" {
		if err := json.Unmarshal([]byte(answer), &m); err != nil {
			t.Fatal(err)
		}
	}
	return m
}

// filled is an operation's path with these IDs.
func filled(path, ten, acc, cli string) string {
	return strings.NewReplacer("{ten}", ten, "{acc}", acc, "{cli}", cli).Replace(path)
}

// TestIsolationPlatform: no Tenant reaches the Platform's operations. A
// Service Client's token opens none of them, whatever scopes it asks for, nor
// does the IAM Session of a Member; the console's session needs a reason for
// each, and the CSRF token to change something.
func TestIsolationPlatform(t *testing.T) {
	e := newEnv(t, fastArgon2)
	p := platformAPI{console: e.console(t), h: e.api(t)}
	member := e.browser(t)
	member.signedIn(t)
	tok := e.newBackend(t, e.tenantID, nil).token(t, "users:read")
	ten, acc := "ten_"+e.tenantID.String(), "acc_"+e.acct.ID.String()
	cli := "cli_" + e.query(t, `SELECT id::text FROM clients WHERE client_id = $1`, e.clientID)

	for _, s := range clients.APIScopes {
		if strings.HasPrefix(s, "platform:") {
			t.Errorf("a Service Client can be given %s", s)
		}
	}
	ops, err := httpapi.ContractOperations()
	if err != nil {
		t.Fatal(err)
	}
	state := func() string {
		return e.query(t, `SELECT concat((SELECT count(*) FROM audit_events), ' ', (SELECT count(*) FROM outbox_events))`)
	}
	before, n := state(), 0
	for name := range ops {
		method, path, _ := strings.Cut(name, " ")
		path, ok := strings.CutPrefix(path, "/api/v1/platform")
		if !ok || !strings.HasPrefix(path, "/") {
			continue
		}
		n++
		path = filled(path, ten, acc, cli)
		try := func(who string, status int, code string, change func(*http.Request)) {
			t.Helper()
			r := p.request(t, method, path, "", "")
			change(r)
			if got, gotCode, answer := serveAPI(p.h, r); got != status || gotCode != code {
				t.Errorf("%s %s %s = %d %s, want %d %s", method, path, who, got, answer, status, code)
			}
		}
		try("with a token", 401, "unauthenticated", func(r *http.Request) {
			r.Header.Del("Cookie")
			r.Header.Set("Authorization", "Bearer "+tok)
		})
		try("as a Member", 401, "unauthenticated", func(r *http.Request) {
			r.Header.Del("Cookie")
			u, _ := url.Parse(e.srv.URL)
			for _, c := range member.c.Jar.Cookies(u) {
				r.AddCookie(c)
				r.AddCookie(&http.Cookie{Name: session.PlatformCookieName, Value: c.Value})
			}
		})
		for _, reason := range []string{"", "%zz", "%20", "a%0Ab", strings.Repeat("x", 501), "%ff"} {
			code := "invalid_request"
			if reason == "" {
				code = "reason_missing"
			}
			try("with reason "+reason, 400, code, func(r *http.Request) { r.Header.Set("X-IAM-Reason", reason) })
		}
		if method != http.MethodGet {
			try("without the CSRF token", 403, "csrf_invalid", func(r *http.Request) { r.Header.Del("X-CSRF-Token") })
			try("from another origin", 403, "csrf_invalid", func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") })
		}
	}
	if after := state(); after != before || n != 24 {
		t.Errorf("%d operations; events and messages went from %s to %s", n, before, after)
	}
}

// TestPlatformAPI calls every operation as a Platform Admin. The answers are
// checked against the contract.
func TestPlatformAPI(t *testing.T) {
	e := newEnv(t, fastArgon2)
	p := platformAPI{console: e.console(t), h: e.api(t)}
	acc := "acc_" + e.acct.ID.String()

	// Tenants.
	made := p.want(t, 201, "", "POST", "/tenants", `{"slug":"selam","name":"Selam"}`, "")
	ten := "/tenants/" + made["id"].(string)
	p.want(t, 409, "already_exists", "POST", "/tenants", `{"slug":"selam","name":"Selam"}`, "")
	p.want(t, 422, "validation_failed", "POST", "/tenants", `{"slug":"No Slug","name":"Selam"}`, "")
	if got := p.want(t, 200, "", "GET", "/tenants?limit=1", "", ""); got["next_cursor"] == nil {
		t.Error("no second page of Tenants")
	} else if next := p.want(t, 200, "", "GET", "/tenants?limit=1&cursor="+got["next_cursor"].(string), "", ""); next["next_cursor"] != nil {
		t.Errorf("a third page: %v", next)
	}
	if got := p.want(t, 200, "", "GET", "/tenants?status=suspended", "", ""); len(got["data"].([]any)) != 0 {
		t.Errorf("suspended = %v", got)
	}
	p.want(t, 400, "invalid_request", "GET", "/tenants?status=x", "", "")
	tag := p.want(t, 200, "", "GET", ten, "", "")["etag"].(string)
	p.want(t, 404, "not_found", "GET", "/tenants/ten_"+uuid.NewString(), "", "")
	p.want(t, 400, "if_match_missing", "PATCH", ten, `{"name":"Selam Bank"}`, "")
	p.want(t, 200, "", "PATCH", ten, `{"name":"Selam Bank"}`, tag)
	p.want(t, 412, "precondition_failed", "PATCH", ten, `{"name":"Selam Bank"}`, tag)
	p.want(t, 201, "", "POST", ten+"/members", `{"account_id":"`+acc+`","tenant_admin":true}`, "")
	p.want(t, 409, "already_member", "POST", ten+"/members", `{"account_id":"`+acc+`"}`, "")
	p.want(t, 422, "account_not_eligible", "POST", ten+"/members", `{"account_id":"acc_`+uuid.NewString()+`"}`, "")
	p.want(t, 422, "role_not_assignable", "POST", ten+"/members", `{"account_id":"acc_`+p.id.String()+`","roles":["rol_`+uuid.NewString()+`"]}`, "")
	p.want(t, 409, "invalid_state", "POST", ten+":restore", "", "")
	p.want(t, 409, "invalid_state", "POST", ten+":delete", "", "")
	p.want(t, 200, "", "POST", ten+":suspend", "", "")
	p.want(t, 409, "invalid_state", "POST", ten+":suspend", "", "")
	p.want(t, 409, "invalid_state", "POST", ten+"/members", `{"account_id":"acc_`+p.id.String()+`"}`, "")
	p.want(t, 200, "", "POST", ten+":restore", "", "")
	p.want(t, 200, "", "POST", ten+":suspend", "", "")

	// Accounts.
	view := p.want(t, 200, "", "GET", "/accounts/"+acc, "", "")
	if view["status"] != "active" || len(view["memberships"].([]any)) != 1 || len(view["identifiers"].([]any)) != 1 {
		t.Errorf("Account = %v", view)
	}
	e.browser(t).openPortal(t, "", userPassword)
	if got := p.want(t, 200, "", "POST", "/accounts/"+acc+":revoke-sessions", "", ""); got["revoked_sessions"] != 1.0 {
		t.Errorf("revoked = %v", got)
	}
	p.want(t, 422, "account_not_eligible", "POST", "/admins", `{"account_id":"`+acc+`"}`, "")
	e.givePasskey(t, e.acct.ID, passkeytest.New(e.srv.URL, rpID))
	if got := p.want(t, 200, "", "GET", "/accounts/"+acc, "", ""); got["mfa_factors"].([]any)[0] != "passkey" {
		t.Errorf("factors = %v", got)
	}
	p.want(t, 200, "", "POST", "/accounts/"+acc+":reset-mfa", "", "")
	p.want(t, 409, "invalid_state", "POST", "/accounts/"+acc+":enable", "", "")
	if got := p.want(t, 200, "", "POST", "/accounts/"+acc+":disable", "", ""); got["disabled_reason"] != apiReason {
		t.Errorf("disabled = %v", got)
	}
	p.want(t, 409, "invalid_state", "POST", "/accounts/"+acc+":disable", "", "")
	p.want(t, 200, "", "POST", "/accounts/"+acc+":enable", "", "")
	p.want(t, 409, "invalid_state", "POST", "/accounts/acc_"+p.id.String()+":disable", "", "")

	// Platform Admins.
	e.givePasskey(t, e.acct.ID, passkeytest.New(e.srv.URL, rpID))
	p.want(t, 409, "last_platform_admin", "DELETE", "/admins/acc_"+p.id.String(), "", "")
	p.want(t, 201, "", "POST", "/admins", `{"account_id":"`+acc+`"}`, "")
	p.want(t, 409, "already_exists", "POST", "/admins", `{"account_id":"`+acc+`"}`, "")
	if got := p.want(t, 200, "", "GET", "/admins", "", ""); len(got["data"].([]any)) != 2 {
		t.Errorf("admins = %v", got)
	}
	p.want(t, 204, "", "DELETE", "/admins/"+acc, "", "")
	p.want(t, 404, "not_found", "DELETE", "/admins/"+acc, "", "")

	// Platform Clients.
	client := p.want(t, 201, "", "POST", "/clients", `{"name":"Ledger","type":"confidential","auth_method":"client_secret_basic","redirect_uris":["https://a.example/cb"],"allowed_scopes":["openid"]}`, "")
	if client["secret"] == nil || client["first_party"] != false {
		t.Errorf("created = %v", client)
	}
	p.want(t, 422, "validation_failed", "POST", "/clients", `{"name":"S","type":"service","auth_method":"private_key_jwt"}`, "")
	cli := "/clients/" + client["id"].(string)
	p.want(t, 200, "", "PATCH", cli, `{"name":"Ledger 2","pkce_optional":true}`, client["etag"].(string))
	p.want(t, 412, "precondition_failed", "PATCH", cli+"/first-party", `{"first_party":true}`, client["etag"].(string))
	client = p.want(t, 200, "", "GET", cli, "", "")
	p.want(t, 422, "validation_failed", "PATCH", cli+"/first-party", `{}`, client["etag"].(string))
	if got := p.want(t, 200, "", "PATCH", cli+"/first-party", `{"first_party":true}`, client["etag"].(string)); got["first_party"] != true {
		t.Errorf("first-party = %v", got)
	}
	p.want(t, 200, "", "GET", "/clients", "", "")

	// Signing keys.
	if got := p.want(t, 200, "", "GET", "/keys", "", ""); len(got["data"].([]any)) != 2 {
		t.Errorf("keys = %v", got)
	}
	p.want(t, 409, "invalid_state", "POST", "/keys:rotate", "", "")
	e.exec(t, `UPDATE signing_keys SET created_at = now() - interval '11 minutes' WHERE status = 'next'`)
	p.want(t, 200, "", "POST", "/keys:rotate", "", "")

	// The global audit log, and that reading it is in it.
	before := p.events(t, "platform.audit.viewed", apiReason)
	page := p.want(t, 200, "", "GET", "/audit-events?limit=2&tenant="+token.TenantClaim(e.tenantID), "", "")
	if len(page["data"].([]any)) != 2 || page["next_cursor"] == nil {
		t.Fatalf("audit = %v", page)
	}
	seen := map[string]bool{}
	for path := "/audit-events?limit=50"; ; {
		page := p.want(t, 200, "", "GET", path, "", "")
		for _, ev := range page["data"].([]any) {
			id := ev.(map[string]any)["id"].(string)
			if seen[id] {
				t.Errorf("event %s comes twice", id)
			}
			seen[id] = true
		}
		if page["next_cursor"] == nil {
			break
		}
		path = "/audit-events?limit=50&cursor=" + page["next_cursor"].(string)
	}
	reads := p.events(t, "platform.audit.viewed", apiReason) - before
	if total := e.count(t, `SELECT count(*) FROM audit_events`); reads < 2 || len(seen)+reads-1 != total {
		t.Errorf("read %d events in %d reads, there are %d", len(seen), reads-1, total)
	}
	p.want(t, 400, "invalid_request", "GET", "/audit-events?tenant=x", "", "")
	p.want(t, 400, "invalid_request", "GET", "/audit-events?cursor=x", "", "")

	// Ten minutes after the sign-in, what gives access or cannot be undone
	// needs the passkey again.
	e.exec(t, `UPDATE iam_sessions SET auth_time = now() - interval '11 minutes' WHERE platform_reason IS NOT NULL`)
	p.want(t, 403, "reauthentication_required", "POST", "/admins", `{"account_id":"`+acc+`"}`, "")
	p.want(t, 403, "reauthentication_required", "POST", ten+"/members", `{"account_id":"`+acc+`"}`, "")
	p.want(t, 403, "reauthentication_required", "POST", ten+":delete", "", "")
	e.exec(t, `UPDATE iam_sessions SET auth_time = now() WHERE platform_reason IS NOT NULL`)
	if got := p.want(t, 200, "", "POST", ten+":delete", "", ""); got["status"] != "deleted" {
		t.Errorf("deleted = %v", got)
	}
}
