package web_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"image"
	"image/jpeg"
	"image/png"
	"math/rand"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/oidcprovider"
	"github.com/fireab/iam/internal/policy"
	"github.com/fireab/iam/internal/session"
)

const configScopes = "policy:manage attributes:write clients:manage branding:manage"

// configAPI is a Service Client that configures a Tenant.
type configAPI struct {
	svc backend
	h   http.Handler
	tok string
}

func (e *env) configAPI(t *testing.T, tenantID uuid.UUID) configAPI {
	t.Helper()
	svc := e.newBackend(t, tenantID, func(n *clients.NewClient) { n.Service.APIScopes = strings.Fields(configScopes) })
	return configAPI{svc: svc, h: e.api(t), tok: svc.token(t, configScopes)}
}

func (a configAPI) want(t *testing.T, status int, code, method, path, body string, header ...string) answered {
	t.Helper()
	got := sendAPI(a.h, a.tok, method, "/api/v1"+path, body, header...)
	if got.status != status || got.code != code {
		t.Errorf("%s %s %.200s = %d %.600s, want %d %s", method, path, body, got.status, got.body, status, code)
	}
	return got
}

// refused wants a 422 whose first field error points to pointer.
func (a configAPI) refused(t *testing.T, code, pointer, method, path, body string, header ...string) {
	t.Helper()
	got := a.want(t, 422, code, method, path, body, header...)
	var p struct {
		Errors []struct{ Pointer string }
	}
	_ = json.Unmarshal([]byte(got.body), &p)
	if len(p.Errors) == 0 || p.Errors[0].Pointer != pointer {
		t.Errorf("%s %s: errors %+v, want one at %q", path, body, p.Errors, pointer)
	}
}

// object reads an answer; its etag is the header's.
func object(t *testing.T, a answered) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(a.body), &m); err != nil {
		t.Fatalf("%v: %s", err, a.body)
	}
	if a.etag == "" || m["etag"] != a.etag {
		t.Errorf("ETag %q, etag %v", a.etag, m["etag"])
	}
	return m
}

// made creates something and returns its path below /api/v1.
func (a configAPI) made(t *testing.T, path, body string) (string, map[string]any) {
	t.Helper()
	got := a.want(t, 201, "", "POST", path, body)
	m := object(t, got)
	at := path + "/" + fmt.Sprint(m["id"])
	if got.location != "/api/v1"+at {
		t.Errorf("Location %q, want %s", got.location, at)
	}
	return at, m
}

func (e *env) audited(t *testing.T, tenantID uuid.UUID, action string) int {
	t.Helper()
	return e.count(t, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = $2 AND actor_type = 'service_client'`, tenantID, action)
}

func (e *env) published(t *testing.T, tenantID uuid.UUID, typ string) int {
	t.Helper()
	return e.count(t, `SELECT count(*) FROM outbox_events WHERE tenant_id = $1 AND type = $2`, tenantID, typ)
}

// TestTenantPolicyEndpoints: an invalid Tenant Policy is refused with the
// settings at fault, and a valid one is answered with what changed.
func TestTenantPolicyEndpoints(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.configAPI(t, e.tenantID)
	first := object(t, a.want(t, 200, "", "GET", "/policy", ""))
	tag := fmt.Sprint(first["etag"])

	for _, c := range [][2]string{
		{`{"tokens":{"access_token_ttl":"1h"}}`, "/tokens/access_token_ttl"},
		{`{"tokens":{"pkce":"plain"}}`, "/tokens/pkce"},
		{`{"mfa":{"allowed_factors":["totp",null]}}`, "/mfa/allowed_factors/1"},
		{`{"branding":{"logo_asset_id":"ast_` + uuid.NewString() + `"}}`, "/branding/logo_asset_id"},
		{`{"a/b":1}`, "/a~1b"},
		{`{"tenant_id":"ten_` + uuid.NewString() + `"}`, "/tenant_id"},
		{`null`, ""}, {`[]`, ""},
	} {
		a.refused(t, "policy_invalid", c[1], "PUT", "/policy", c[0], "If-Match", tag)
	}
	if got := a.want(t, 200, "", "GET", "/policy", ""); got.etag != tag {
		t.Error("a refused policy was saved")
	}

	const doc = `{"mfa":{"required":"any"},"tokens":{"access_token_ttl":"5m"}}`
	a.want(t, 400, "if_match_missing", "PUT", "/policy", doc)
	for _, bad := range []string{"*", "7", `"1", "2"`, `W/"1"`} {
		if got := sendAPI(a.h, a.tok, "PUT", "/api/v1/policy", doc, "If-Match", bad); got.status != 400 && got.status != 412 {
			t.Errorf("If-Match %s = %d", bad, got.status)
		}
	}
	a.want(t, 412, "precondition_failed", "PUT", "/policy", doc, "If-Match", `"99"`)
	a.want(t, 400, "invalid_request", "PUT", "/policy", " ", "If-Match", tag) // not a policy without settings
	saved := object(t, a.want(t, 200, "", "PUT", "/policy", doc, "If-Match", tag))
	diff, _ := json.Marshal(saved["diff"])
	if want := `[{"after":"any","before":null,"path":"mfa.required"},{"after":"5m","before":null,"path":"tokens.access_token_ttl"}]`; string(diff) != want {
		t.Errorf("diff = %s, want %s", diff, want)
	}
	a.want(t, 412, "precondition_failed", "PUT", "/policy", `{}`, "If-Match", tag)
	again := object(t, a.want(t, 200, "", "PUT", "/policy", doc, "If-Match", fmt.Sprint(saved["etag"])))
	if d, _ := again["diff"].([]any); len(d) != 0 || again["diff"] == nil || again["etag"] != saved["etag"] {
		t.Errorf("the same policy again: %v", again)
	}
	if n, m := e.audited(t, e.tenantID, policy.ActionTenantPolicyUpdated), e.published(t, e.tenantID, policy.ActionTenantPolicyUpdated); n != 1 || m != 1 {
		t.Errorf("%d audit, %d outbox events, want 1 each", n, m)
	}
}

// TestClientPolicyOnlyStricter: a Client Policy looser than the Tenant
// Policy is refused, and so is a Tenant Policy that would make one looser.
func TestClientPolicyOnlyStricter(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.configAPI(t, e.tenantID)
	app, _ := a.made(t, "/clients", publicApp)
	path := app + "/policy"
	if m := object(t, a.want(t, 200, "", "GET", path, "")); m["etag"] != `"0"` || m["updated_at"] != nil {
		t.Errorf("without a policy: %v", m)
	}
	for _, c := range [][2]string{
		{`{"tokens":{"access_token_ttl":"15m"}}`, "/tokens/access_token_ttl"},
		{`{"password":{"min_length":8}}`, "/password/min_length"},
	} {
		a.refused(t, "policy_looser", c[1], "PUT", path, c[0], "If-Match", `"0"`)
	}
	a.refused(t, "policy_invalid", "/tokens/access_token_ttl", "PUT", path, `{"tokens":{"access_token_ttl":"1s"}}`, "If-Match", `"0"`)
	a.want(t, 412, "precondition_failed", "PUT", path, `{}`, "If-Match", `"1"`)
	saved := object(t, a.want(t, 200, "", "PUT", path, `{"session":{"idle_timeout":"10m"}}`, "If-Match", `"0"`))
	if d, _ := saved["diff"].([]any); len(d) != 1 || saved["etag"] == `"0"` {
		t.Errorf("saved %v", saved)
	}
	// Shorter in the Tenant than the Client's idle timeout allows.
	tag := a.want(t, 200, "", "GET", "/policy", "").etag
	a.want(t, 200, "", "PUT", "/policy", `{"session":{"idle_timeout":"20m"}}`, "If-Match", tag)

	// A Platform Client has one per Tenant that uses it, and none before.
	p := e.newAPI(t, false, true)
	pl := "/clients/cli_" + p.client.ID.String() + "/policy"
	a.want(t, 200, "", "PUT", pl, `{"mfa":{"required":"any"}}`, "If-Match", `"0"`)
	p.enable(t, false)
	a.want(t, 404, "not_found", "GET", pl, "")
	a.want(t, 404, "not_found", "PUT", pl, `{}`, "If-Match", `"1"`)
}

const publicApp = `{"name":"App","type":"public","auth_method":"none","redirect_uris":["https://app.example.com/cb"],"allowed_scopes":["openid"]}`

// TestClientSecretShownOnce: the secret is in the answers that make it and
// nowhere else, and it works until the next one.
func TestClientSecretShownOnce(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.configAPI(t, e.tenantID)
	path, m := a.made(t, "/clients", `{"name":"Site","type":"confidential","auth_method":"client_secret_post","redirect_uris":["https://site.example.com/cb"],"allowed_scopes":["openid"]}`)
	secret, _ := m["secret"].(string)
	if len(secret) < 32 {
		t.Fatalf("secret %q", secret)
	}
	if m["first_party"] != false || m["owner"] != "tenant" || m["tenant_id"] != "ten_"+e.tenantID.String() || m["enabled"] != true {
		t.Errorf("created %v", m)
	}
	works := func(s string) bool {
		_, body, _ := e.sendForm(t, "POST", oidcprovider.TokenPath, url.Values{
			"grant_type": {"refresh_token"}, "refresh_token": {"x"}, "client_id": {fmt.Sprint(m["client_id"])}, "client_secret": {s}})
		return body["error"] == "invalid_grant" // the Client itself was accepted
	}
	if !works(secret) || works("x"+secret) {
		t.Error("the new secret does not work, or a wrong one does")
	}
	tag := a.want(t, 200, "", "GET", path, "").etag
	shown := []string{
		a.want(t, 200, "", "GET", path, "").body, a.want(t, 200, "", "GET", "/clients?type=confidential", "").body,
		a.want(t, 200, "", "PATCH", path, `{"name":"Site 2"}`, "If-Match", tag).body,
	}
	key := uuid.NewString()
	reset := a.want(t, 200, "", "POST", path+":reset-secret", "", "Idempotency-Key", key)
	var second struct{ Secret string }
	_ = json.Unmarshal([]byte(reset.body), &second)
	if second.Secret == "" || second.Secret == secret || !works(second.Secret) || works(secret) {
		t.Errorf("after the reset: new works %v, old works %v", works(second.Secret), works(secret))
	}
	if again := a.want(t, 200, "", "POST", path+":reset-secret", "", "Idempotency-Key", key); again != reset {
		t.Errorf("the same request again: %+v", again)
	}
	shown = append(shown, a.want(t, 200, "", "GET", path, "").body)
	for _, table := range []string{"clients", "audit_events", "outbox_events", "client_jwks"} {
		shown = append(shown, e.queryString(t, `SELECT coalesce(string_agg(x::text, ' '), '') FROM `+table+` x`))
	}
	for i, s := range shown {
		if strings.Contains(s, secret) || strings.Contains(s, second.Secret) || strings.Contains(s, `"secret"`) {
			t.Errorf("%d shows the secret: %.300s", i, s)
		}
	}
	none, _ := a.made(t, "/clients", publicApp)
	if _, m := a.made(t, "/clients", publicApp); m["secret"] != nil {
		t.Error("a public Client has a secret")
	}
	a.want(t, 409, "invalid_state", "POST", none+":reset-secret", "")
}

// TestClientCreateReplay: the same request with its key makes one Client and
// answers the same, Location included.
func TestClientCreateReplay(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.configAPI(t, e.tenantID)
	key := uuid.NewString()
	first := a.want(t, 201, "", "POST", "/clients", publicApp, "Idempotency-Key", key)
	if again := a.want(t, 201, "", "POST", "/clients", publicApp, "Idempotency-Key", key); again != first || first.location == "" {
		t.Errorf("replayed %+v, want %+v", again, first)
	}
	if n := e.count(t, `SELECT count(*) FROM clients WHERE name = 'App' AND owner_tenant_id = $1`, e.tenantID); n != 1 {
		t.Errorf("%d Clients, want 1", n)
	}
}

// TestClientSettingsRefused: first_party cannot be set by a Tenant, and what
// is wrong is named.
func TestClientSettingsRefused(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.configAPI(t, e.tenantID)
	path, m := a.made(t, "/clients", publicApp)
	tag := fmt.Sprint(m["etag"])
	for _, member := range []string{`"first_party":true`, `"pkce_optional":true`, `"tenant_id":"ten_` + uuid.NewString() + `"`, `"owner":"platform"`, `"client_id":"mine"`, `"secret":"x"`} {
		a.want(t, 400, "invalid_request", "POST", "/clients", strings.Replace(publicApp, `{`, `{`+member+`,`, 1))
		a.want(t, 400, "invalid_request", "PATCH", path, `{`+member+`}`, "If-Match", tag)
	}
	for _, member := range []string{`"type":"service"`, `"auth_method":"none"`, `"development":true`} {
		a.want(t, 400, "invalid_request", "PATCH", path, `{`+member+`}`, "If-Match", tag)
	}
	for _, c := range [][2]string{
		{`{"redirect_uris":["https://app.example.com/cb","http://app.example.com/cb"]}`, "/redirect_uris/1"},
		{`{"redirect_uris":["https://*.example.com/cb"]}`, "/redirect_uris/0"},
		{`{"redirect_uris":["javascript:alert(1)"]}`, "/redirect_uris/0"},
		{`{"post_logout_redirect_uris":["https://a.example.com/#x"]}`, "/post_logout_redirect_uris/0"},
		{`{"backchannel_logout_uri":"https://169.254.169.254/x"}`, "/backchannel_logout_uri"},
		{`{"introspection_enabled":true}`, "/introspection_enabled"},
		{`{"name":""}`, "/name"}, {`{"name":"` + strings.Repeat("é", 201) + `"}`, "/name"},
		{`{"service":{"api_scopes":["users:read"]}}`, "/service"},
		{`{}`, ""},
	} {
		a.refused(t, "validation_failed", c[1], "PATCH", path, c[0], "If-Match", tag)
	}
	private := `{"kty":"EC","alg":"ES256","crv":"P-256","kid":"a","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0","d":"jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI"}`
	service := `{"name":"S","type":"service","auth_method":"private_key_jwt","service":{"api_scopes":[%s]},"keys":[%s]}`
	a.refused(t, "validation_failed", "/keys/0", "POST", "/clients", fmt.Sprintf(service, "", private))
	public := strings.Replace(private, `,"d":"jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI"`, "", 1)
	a.refused(t, "validation_failed", "/service/api_scopes/0", "POST", "/clients", fmt.Sprintf(service, `"platform:tenants"`, public))
	if _, m := a.made(t, "/clients", fmt.Sprintf(service, `"policy:manage"`, public)); m["secret"] != nil {
		t.Errorf("made %v", m)
	}
	if n := e.count(t, `SELECT count(*) FROM clients WHERE owner_tenant_id = $1 AND (first_party OR pkce_optional) AND name = 'App'`, e.tenantID); n != 0 {
		t.Error("a Tenant set what is the Platform's")
	}
	a.want(t, 400, "invalid_request", "GET", "/clients?type=x", "")

	for name, k := range map[string]string{
		"an EC key for RS256": strings.Replace(public, "ES256", "RS256", 1),
		"an OKP key":          `{"kty":"OKP","crv":"Ed25519","alg":"ES256","kid":"a","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}`,
	} {
		t.Log(name)
		a.refused(t, "validation_failed", "/keys/0", "POST", "/clients", fmt.Sprintf(service, "", k))
	}
}

// TestBodiesPostgresOrTheContractRefuse: a NUL character, and null where the
// contract does not allow it, are the caller's mistakes, not a 500 or
// something left out.
func TestBodiesPostgresOrTheContractRefuse(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.configAPI(t, e.tenantID)
	app, _ := a.made(t, "/clients", publicApp)
	const nul = `\u0000`
	tag := a.want(t, 200, "", "GET", "/policy", "").etag
	for _, c := range [][3]string{
		{"POST", app + "/roles", `{"name":"r","permissions":["a` + nul + `"]}`},
		{"POST", app + "/roles", `{"name":"r","description":"\\` + nul + `"}`},
		{"PUT", "/policy", `{"branding":{"display_name":"a` + nul + `"}}`}, {"PUT", "/branding", `{"display_name":"a` + nul + `"}`},
		{"PATCH", app, `{"name":"a` + nul + `"}`},
	} {
		a.want(t, 400, "invalid_request", c[0], c[1], c[2], "If-Match", tag)
	}
	a.made(t, app+"/roles", `{"name":"r","description":"\\u0000 is not one"}`)
	a.want(t, 200, "", "PUT", "/branding", `{"display_name":"Acme"}`, "If-Match", tag)
	tag = a.want(t, 200, "", "GET", "/branding", "").etag
	a.want(t, 400, "invalid_request", "PUT", "/branding", `null`, "If-Match", tag)
	a.refused(t, "validation_failed", "/display_name", "PUT", "/branding", `{"display_name":null}`, "If-Match", tag)
	a.refused(t, "validation_failed", "/redirect_uris", "PATCH", app, `{"name":"x","redirect_uris":null}`, "If-Match", `"1"`)
	if !strings.Contains(a.want(t, 200, "", "GET", "/branding", "").body, "Acme") {
		t.Error("null cleared the branding")
	}
}

// TestServiceSettingsLeftOut: a member of service that is left out neither
// takes rights away nor gives more.
func TestServiceSettingsLeftOut(t *testing.T) {
	e := newEnv(t, fastArgon2)
	svc := e.newBackend(t, e.tenantID, func(n *clients.NewClient) {
		n.Service.APIScopes = []string{"clients:manage", "users:create", "users:read"}
	})
	a := configAPI{svc: svc, h: e.api(t), tok: svc.token(t, "clients:manage users:create users:read")}
	path, m := a.made(t, "/clients", `{"name":"S","type":"service","auth_method":"client_secret_basic","service":{"api_scopes":["users:create"],"onboarding_methods":["email_link"]}}`)
	a.refused(t, "validation_failed", "/service/api_scopes", "PATCH", path, `{"service":{"onboarding_methods":["email_link"]}}`, "If-Match", fmt.Sprint(m["etag"]))
	a.refused(t, "validation_failed", "/service/api_scopes", "POST", "/clients", `{"name":"S","type":"service","auth_method":"client_secret_basic","service":{}}`)
	kept := object(t, a.want(t, 200, "", "PATCH", path, `{"service":{"api_scopes":["users:create","users:read"]}}`, "If-Match", fmt.Sprint(m["etag"])))
	if got := fmt.Sprint(kept["service"]); got != "map[api_scopes:[users:create users:read] onboarding_methods:[email_link]]" {
		t.Errorf("service %s", got)
	}
	all := object(t, a.want(t, 200, "", "PATCH", path, `{"service":{"api_scopes":["users:create"],"onboarding_methods":null}}`, "If-Match", fmt.Sprint(kept["etag"])))
	if got := fmt.Sprint(all["service"]); got != "map[api_scopes:[users:create] onboarding_methods:<nil>]" {
		t.Errorf("service %s", got)
	}
}

// TestHeldClient: disabling and deleting a Client wait for a code exchange
// that has begun, and take its Grant with them.
func TestHeldClient(t *testing.T) {
	se := newStepUpEnv(t)
	a := se.configAPI(t, se.login.ID)
	for _, c := range [][2]string{{"PATCH", `{"enabled":false}`}, {"DELETE", ""}} {
		s := se.signIn(t, "login")
		path, m := a.made(t, "/clients", publicApp)
		id := uuid.MustParse(strings.TrimPrefix(fmt.Sprint(m["id"]), "cli_"))
		held, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
		go func() {
			_, err := se.store().Authorize(context.Background(), session.GrantInput{
				SessionID: s.sid, AccountID: se.acct.ID, TenantID: se.login.ID, Scopes: []string{"openid"}, ClientID: id, ClientRef: fmt.Sprint(m["client_id"]),
				Hold: func(ctx context.Context, tx pgx.Tx) (bool, error) {
					err := clients.Hold(ctx, tx, se.login.ID, clients.Client{ID: id, OwnerTenantID: &se.login.ID})
					close(held)
					<-release
					return err == nil, err
				},
			}, true)
			done <- err
		}()
		<-held
		ended := make(chan answered, 1)
		go func() { ended <- sendAPI(a.h, a.tok, c[0], "/api/v1"+path, c[1], "If-Match", fmt.Sprint(m["etag"])) }()
		select {
		case got := <-ended:
			t.Errorf("%s did not wait: %+v", c[0], got)
		case <-time.After(200 * time.Millisecond):
		}
		close(release)
		if err := <-done; err != nil {
			t.Errorf("%s: the exchange: %v", c[0], err)
		}
		if got := <-ended; got.status >= 300 {
			t.Errorf("%s = %+v", c[0], got)
		}
		if n := se.count(t, `SELECT count(*) FROM grants WHERE client_id = $1 AND status = 'active'`, id); n != 0 {
			t.Errorf("%s: %d Grants left", c[0], n)
		}
		if n := se.count(t, `SELECT count(*) FROM outbox_events WHERE type = 'grant.revoked' AND payload::text LIKE '%' || $1 || '%'`, fmt.Sprint(m["client_id"])); n != 1 {
			t.Errorf("%s: %d grant.revoked, want 1", c[0], n)
		}
		// And a Client that has gone gives no Grant.
		se.inTenantID(t, se.login.ID, func(ctx context.Context, tx pgx.Tx) error {
			if err := clients.Hold(ctx, tx, se.login.ID, clients.Client{ID: id, OwnerTenantID: &se.login.ID}); !errors.Is(err, clients.ErrNotFound) {
				t.Errorf("%s: held afterwards: %v", c[0], err)
			}
			return nil
		})
	}
}

// TestPoliciesChangedAtOnce: a Tenant Policy and a Client Policy that would
// contradict each other are never both saved, and a deletion of the Client
// meanwhile fails no request with a 500.
func TestPoliciesChangedAtOnce(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.configAPI(t, e.tenantID)
	for i := range 12 {
		app, _ := a.made(t, "/clients", publicApp)
		tag := a.want(t, 200, "", "GET", "/policy", "").etag
		tag = a.want(t, 200, "", "PUT", "/policy", `{}`, "If-Match", tag).etag
		var wg sync.WaitGroup
		var tenant, client, gone answered
		wg.Go(func() {
			tenant = sendAPI(a.h, a.tok, "PUT", "/api/v1/policy", `{"mfa":{"required":"phishing_resistant"}}`, "If-Match", tag)
		})
		wg.Go(func() {
			client = sendAPI(a.h, a.tok, "PUT", "/api/v1"+app+"/policy", `{"mfa":{"allowed_factors":["totp"]}}`, "If-Match", `"0"`)
		})
		if i%2 == 1 {
			wg.Go(func() { gone = sendAPI(a.h, a.tok, "DELETE", "/api/v1"+app, "") })
		}
		wg.Wait()
		if tenant.status >= 500 || client.status >= 500 || gone.status >= 500 {
			t.Errorf("%+v\n%+v\n%+v", tenant, client, gone)
		}
		if i%2 == 0 && (tenant.status == 200) == (client.status == 200) {
			t.Errorf("both or none saved: %+v, %+v", tenant, client)
		}
	}
}

// TestClientLifecycle: disabling and deleting a Client end its Grants, and
// each change is recorded once.
func TestClientLifecycle(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.configAPI(t, e.tenantID)
	app := e.newAPI(t, true, false)
	path := "/clients/cli_" + app.client.ID.String()
	grants := func() int {
		return e.count(t, `SELECT count(*) FROM grants WHERE client_id = $1 AND status = 'active'`, app.client.ID)
	}
	app.signIn(t, e.browser(t))
	if grants() != 1 {
		t.Fatal("no Grant")
	}
	tag := a.want(t, 200, "", "GET", path, "").etag
	a.want(t, 412, "precondition_failed", "PATCH", path, `{"enabled":false}`, "If-Match", `"0"`)
	off := object(t, a.want(t, 200, "", "PATCH", path, `{"enabled":false}`, "If-Match", tag))
	if off["enabled"] != false || off["etag"] == tag || grants() != 0 {
		t.Errorf("disabled %v, %d Grants", off, grants())
	}
	a.want(t, 200, "", "PATCH", path, `{"enabled":false}`, "If-Match", fmt.Sprint(off["etag"])) // already so
	on := object(t, a.want(t, 200, "", "PATCH", path, `{"enabled":true,"name":"New","backchannel_logout_uri":"https://app.example.com/logout"}`, "If-Match", fmt.Sprint(off["etag"])))
	if cleared := object(t, a.want(t, 200, "", "PATCH", path, `{"backchannel_logout_uri":null}`, "If-Match", fmt.Sprint(on["etag"]))); cleared["backchannel_logout_uri"] != nil || cleared["name"] != "New" {
		t.Errorf("cleared %v", cleared)
	}
	app.signIn(t, e.browser(t))
	member := e.memberID(t, e.tenantID, e.acct.ID)
	rolePath, role := a.made(t, path+"/roles", `{"name":"clerk"}`)
	e.memberAPI(t, e.tenantID).want(t, 200, "", "POST", "/"+member+"/roles", `{"role_id":"`+fmt.Sprint(role["id"])+`"}`)
	version := e.count(t, `SELECT version FROM memberships WHERE id = $1`, strings.TrimPrefix(member, "mem_"))
	a.want(t, 204, "", "DELETE", path, "")
	for _, p := range []string{path, path + "/roles", rolePath, path + "/policy"} {
		a.want(t, 404, "not_found", "GET", p, "")
	}
	a.want(t, 404, "not_found", "DELETE", path, "")
	if e.count(t, `SELECT count(*) FROM grants WHERE client_id = $1`, app.client.ID) != 0 ||
		e.count(t, `SELECT version FROM memberships WHERE id = $1`, strings.TrimPrefix(member, "mem_")) != version+1 {
		t.Error("the Client left a Grant, or its Member is at the same version")
	}
	for action, want := range map[string][2]int{
		"client.updated": {2, 0}, "client.disabled": {1, 1}, "client.enabled": {1, 0}, "client.deleted": {1, 1},
	} {
		n, m := e.audited(t, e.tenantID, action), e.published(t, e.tenantID, action)
		if n != want[0] || (want[1] > 0 && m != want[1]) {
			t.Errorf("%s: %d audit, %d outbox events, want %v", action, n, m, want)
		}
	}
	if n := e.count(t, `SELECT count(*) FROM outbox_events WHERE type = 'grant.revoked' AND payload->>'reason' = $1`, session.ReasonClientDisabled); n != 2 {
		t.Errorf("%d grant.revoked, want 2", n)
	}
}

// TestServiceClientCannotGainRights: clients:manage is no way to the scopes
// a token does not have.
func TestServiceClientCannotGainRights(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.configAPI(t, e.tenantID)
	strong := e.newBackend(t, e.tenantID, func(n *clients.NewClient) {
		n.AuthMethod, n.Keys, n.Service.APIScopes = clients.AuthClientSecretBasic, nil, []string{"users:read", "audit:read"}
	})
	path := "/clients/cli_" + strong.client.ID.String()
	tag := a.want(t, 200, "", "GET", path, "").etag
	const service = `{"name":"S","type":"service","auth_method":"client_secret_basic","service":{"api_scopes":["policy:manage"%s]}}`
	self := "/clients/cli_" + a.svc.client.ID.String()
	selfTag := a.want(t, 200, "", "GET", self, "").etag
	for _, c := range [][4]string{
		{"POST", "/clients", fmt.Sprintf(service, `,"users:create"`), ""},
		{"POST", path + ":reset-secret", "", ""},
		{"PATCH", path, `{"service":{"api_scopes":["policy:manage"]}}`, tag},
		{"PATCH", path, `{"keys":[]}`, tag},
		{"PATCH", self, `{"service":{"api_scopes":["users:create","clients:manage"]}}`, selfTag},
	} {
		h := []string{}
		if c[3] != "" {
			h = []string{"If-Match", c[3]}
		}
		a.want(t, 403, "insufficient_scope", c[0], c[1], c[2], h...)
	}
	if n := e.count(t, `SELECT count(*) FROM clients WHERE name = 'S'`); n != 0 {
		t.Error("a refused Client was made")
	}
	own, _ := a.made(t, "/clients", fmt.Sprintf(service, ""))
	a.want(t, 200, "", "POST", own+":reset-secret", "")
	a.want(t, 200, "", "PATCH", path, `{"enabled":false}`, "If-Match", tag) // stopping one is no gain
	a.want(t, 204, "", "DELETE", path, "")

	// Onboarding Methods are rights too.
	limited := e.newBackend(t, e.tenantID, func(n *clients.NewClient) {
		n.Service = &clients.ServiceSettings{APIScopes: []string{"clients:manage", "users:create"}, OnboardingMethods: []string{"email_link"}}
	})
	l := configAPI{svc: limited, h: a.h, tok: limited.token(t, "clients:manage users:create")}
	const creator = `{"name":"C","type":"service","auth_method":"client_secret_basic","service":{"api_scopes":["users:create"],"onboarding_methods":%s}}`
	l.want(t, 403, "insufficient_scope", "POST", "/clients", fmt.Sprintf(creator, `["temp_password"]`))
	l.want(t, 403, "insufficient_scope", "POST", "/clients", fmt.Sprintf(creator, `null`))
	l.made(t, "/clients", fmt.Sprintf(creator, `["email_link"]`))
}

// TestRoleAndPermissionEndpoints covers their whole life, and that a
// Platform Client's are the Platform's.
func TestRoleAndPermissionEndpoints(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.configAPI(t, e.tenantID)
	app, _ := a.made(t, "/clients", publicApp)
	read, _ := a.made(t, app+"/permissions", `{"name":"stock:read","description":"See the stock"}`)
	write, _ := a.made(t, app+"/permissions", `{"name":"stock:write"}`)
	a.want(t, 409, "already_exists", "POST", app+"/permissions", `{"name":"stock:read"}`)
	for body, at := range map[string]string{`{"name":"x"}`: "/name", `{"name":"openid"}`: "/name", `{"name":"a:b","description":"` + strings.Repeat("x", 501) + `"}`: "/description"} {
		a.refused(t, "validation_failed", at, "POST", app+"/permissions", body)
	}
	role, m := a.made(t, app+"/roles", `{"name":"clerk","description":"Works","permissions":["stock:write","stock:read"]}`)
	if got := fmt.Sprint(m["permissions"]); got != "[stock:read stock:write]" {
		t.Errorf("permissions %s", got)
	}
	a.want(t, 409, "already_exists", "POST", app+"/roles", `{"name":"clerk"}`)
	a.refused(t, "validation_failed", "/permissions/1", "POST", app+"/roles", `{"name":"other","permissions":["stock:read","nope:x"]}`)
	if n := e.count(t, `SELECT count(*) FROM roles WHERE name = 'other'`); n != 0 {
		t.Error("a refused Role was made")
	}

	member := e.memberID(t, e.tenantID, e.acct.ID)
	members := e.memberAPI(t, e.tenantID)
	members.want(t, 200, "", "POST", "/"+member+"/roles", `{"role_id":"`+fmt.Sprint(m["id"])+`"}`)
	// Losing a Permission is a new version of the Role, and no Claim Mapping
	// is left that needs it.
	mappings := a.want(t, 200, "", "GET", app+"/claim-mappings", "").etag
	a.want(t, 200, "", "PUT", app+"/claim-mappings", `{"data":[{"claim":"tier","source":"static","static_value":1,"required_scope":"stock:write"}]}`, "If-Match", mappings)
	a.want(t, 204, "", "DELETE", write, "")
	if got := a.want(t, 200, "", "GET", app+"/claim-mappings", ""); got.etag != mappings {
		t.Errorf("mappings left: %s", got.body)
	}
	now := object(t, a.want(t, 200, "", "GET", role, ""))
	if fmt.Sprint(now["permissions"]) != "[stock:read]" || now["etag"] == m["etag"] {
		t.Errorf("after the Permission went: %v", now)
	}
	a.want(t, 412, "precondition_failed", "PATCH", role, `{"permissions":[]}`, "If-Match", fmt.Sprint(m["etag"]))
	a.refused(t, "validation_failed", "", "PATCH", role, `{}`, "If-Match", fmt.Sprint(now["etag"]))
	changed := object(t, a.want(t, 200, "", "PATCH", role, `{"description":null}`, "If-Match", fmt.Sprint(now["etag"])))
	if changed["description"] != nil || fmt.Sprint(changed["permissions"]) != "[stock:read]" {
		t.Errorf("changed %v", changed)
	}
	changed = object(t, a.want(t, 200, "", "PATCH", role, `{"permissions":[]}`, "If-Match", fmt.Sprint(changed["etag"])))
	if p, _ := changed["permissions"].([]any); p == nil || len(p) != 0 {
		t.Errorf("changed %v", changed)
	}
	tag := a.want(t, 200, "", "GET", read, "").etag
	a.want(t, 422, "validation_failed", "PATCH", read, `{}`, "If-Match", tag)
	if p := object(t, a.want(t, 200, "", "PATCH", read, `{"description":"New"}`, "If-Match", tag)); p["description"] != "New" || p["etag"] == tag {
		t.Errorf("permission %v", p)
	}

	version := e.count(t, `SELECT version FROM memberships WHERE id = $1`, strings.TrimPrefix(member, "mem_"))
	a.want(t, 204, "", "DELETE", role, "")
	a.want(t, 404, "not_found", "GET", role, "")
	if m := memberOf(t, members.want(t, 200, "", "GET", "/"+member, "")); len(m.Roles) != 0 {
		t.Errorf("the Member has %v", m.Roles)
	}
	if got := e.count(t, `SELECT version FROM memberships WHERE id = $1`, strings.TrimPrefix(member, "mem_")); got != version+1 {
		t.Errorf("the Member is at version %d, want %d", got, version+1)
	}
	for action, n := range map[string]int{"permission.declared": 2, "permission.deleted": 1, "permission.updated": 1, "role.defined": 1, "role.updated": 2, "role.deleted": 1} {
		if got := e.audited(t, e.tenantID, action); got != n {
			t.Errorf("%s: %d audit events, want %d", action, got, n)
		}
	}
	if n := e.published(t, e.tenantID, "role.deleted"); n != 1 {
		t.Errorf("%d role.deleted published", n)
	}

	// A Platform Client.
	p := e.newAPI(t, false, true)
	var platformRole clients.Role
	var platformPermission clients.Permission
	if err := e.d.Pool.InPlatformTx(context.Background(), func(tx pgx.Tx) (err error) {
		if platformPermission, err = clients.DeclarePermission(context.Background(), tx, p.client, "report:read", "", system); err != nil {
			return err
		}
		platformRole, err = clients.DefineRole(context.Background(), tx, p.client, clients.NewRole{Name: "viewer", Permissions: []string{"report:read"}}, system)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	at := "/clients/cli_" + p.client.ID.String()
	rol, prm := at+"/roles/rol_"+platformRole.ID.String(), at+"/permissions/prm_"+platformPermission.ID.String()
	object(t, a.want(t, 200, "", "GET", rol, ""))
	object(t, a.want(t, 200, "", "GET", prm, ""))
	for _, c := range [][3]string{
		{"POST", at + "/roles", `{"name":"x"}`}, {"POST", at + "/permissions", `{"name":"a:b"}`},
		{"PATCH", rol, `{"permissions":[]}`}, {"DELETE", rol, ""}, {"PATCH", prm, `{"description":"x"}`}, {"DELETE", prm, ""},
	} {
		a.want(t, 403, "not_owner", c[0], c[1], c[2], "If-Match", `"1"`)
	}
}

// TestClaimMappingEndpoints: the list replaces the stored one, and a
// Platform Client's applies in the Tenant only.
func TestClaimMappingEndpoints(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.configAPI(t, e.tenantID)
	app, _ := a.made(t, "/clients", publicApp)
	p := e.newAPI(t, false, true)
	const region = `{"claim":"region","source":"attribute","source_key":"region","required_scope":"tenant:attributes"}`
	const tier = `{"claim":"tier","source":"static","static_value":{"a":[1,2]},"required_scope":"openid","in_id_token":true,"in_userinfo":false}`
	for _, path := range []string{app + "/claim-mappings", "/clients/cli_" + p.client.ID.String() + "/claim-mappings"} {
		empty := a.want(t, 200, "", "GET", path, "").etag
		for _, c := range [][3]string{
			{"claim_reserved", "/data/0/claim", `{"data":[{"claim":"sub","source":"static","static_value":"x","required_scope":"openid"}]}`},
			{"claim_reserved", "/data/1/claim", `{"data":[` + region + `,{"claim":"tenant_id","source":"static","static_value":"x","required_scope":"openid"}]}`},
			{"validation_failed", "/data/0/claim", `{"data":[{"claim":"email","source":"static","static_value":"x","required_scope":"openid"}]}`},
			{"validation_failed", "/data/1/claim", `{"data":[` + region + `,` + region + `]}`},
			{"validation_failed", "/data/0/required_scope", `{"data":[{"claim":"x","source":"roles","required_scope":"nope"}]}`},
			{"validation_failed", "/data", `{}`}, {"validation_failed", "/data", `{"data":null}`},
		} {
			a.refused(t, c[0], c[1], "PUT", path, c[2], "If-Match", empty)
		}
		a.want(t, 412, "precondition_failed", "PUT", path, `{"data":[]}`, "If-Match", `"0"`)
		one := object(t, a.want(t, 200, "", "PUT", path, `{"data":[`+tier+`,`+region+`]}`, "If-Match", empty))
		got, _ := json.Marshal(one["data"])
		if want := `[{"claim":"region","in_access_token":true,"in_id_token":false,"in_userinfo":true,"required_scope":"tenant:attributes","source":"attribute","source_key":"region"},` +
			`{"claim":"tier","in_access_token":true,"in_id_token":true,"in_userinfo":false,"required_scope":"openid","source":"static","static_value":{"a":[1,2]}}]`; string(got) != want {
			t.Errorf("mappings\n%s, want\n%s", got, want)
		}
		if got := a.want(t, 200, "", "GET", path, ""); got.etag != one["etag"] {
			t.Error("another ETag when read")
		}
		a.want(t, 412, "precondition_failed", "PUT", path, `{"data":[]}`, "If-Match", empty)
		two := object(t, a.want(t, 200, "", "PUT", path, `{"data":[`+region+`]}`, "If-Match", fmt.Sprint(one["etag"])))
		if d, _ := two["data"].([]any); len(d) != 1 {
			t.Errorf("replaced: %v", two)
		}
	}
	if n := e.count(t, `SELECT count(*) FROM claim_mappings WHERE client_id = $1 AND tenant_id IS NULL`, p.client.ID); n != 0 {
		t.Error("the Tenant wrote a mapping for every Tenant")
	}
}

// TestAttributeDefinitionEndpoints covers their whole life.
func TestAttributeDefinitionEndpoints(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.configAPI(t, e.tenantID)
	path, m := a.made(t, "/attribute-definitions", `{"key":"region","type":"enum","enum_values":["north","south"]}`)
	if m["required"] != false || m["user_editable"] != false || m["etag"] != `"1"` {
		t.Errorf("made %v", m)
	}
	a.want(t, 409, "already_exists", "POST", "/attribute-definitions", `{"key":"region","type":"string"}`)
	for body, at := range map[string]string{
		`{"key":"Region","type":"string"}`: "/key", `{"key":"a","type":"text"}`: "/type", `{"key":"a","type":"enum"}`: "/enum_values",
		`{"key":"a","type":"string","enum_values":["x"]}`: "/enum_values", `{"key":"a","type":"enum","enum_values":["x","x"]}`: "/enum_values",
	} {
		a.refused(t, "validation_failed", at, "POST", "/attribute-definitions", body)
	}
	a.want(t, 400, "invalid_request", "PATCH", path, `{"key":"other"}`, "If-Match", `"1"`)
	a.refused(t, "validation_failed", "", "PATCH", path, `{}`, "If-Match", `"1"`)
	two := object(t, a.want(t, 200, "", "PATCH", path, `{"user_editable":true}`, "If-Match", `"1"`))
	if two["user_editable"] != true || fmt.Sprint(two["enum_values"]) != "[north south]" || two["etag"] != `"2"` {
		t.Errorf("changed %v", two)
	}
	a.want(t, 412, "precondition_failed", "PATCH", path, `{"required":true}`, "If-Match", `"1"`)
	member := e.memberID(t, e.tenantID, e.acct.ID)
	members := e.memberAPI(t, e.tenantID)
	tag := members.want(t, 200, "", "GET", "/"+member, "").etag
	tag = members.want(t, 200, "", "PATCH", "/"+member, `{"attributes":{"region":"north"}}`, "If-Match", tag).etag
	a.want(t, 409, "in_use", "DELETE", path, "")
	members.want(t, 200, "", "PATCH", "/"+member, `{"attributes":{"region":null}}`, "If-Match", tag)
	if three := object(t, a.want(t, 200, "", "PATCH", path, `{"type":"string"}`, "If-Match", `"2"`)); three["enum_values"] != nil || three["type"] != "string" {
		t.Errorf("changed %v", three)
	}
	a.want(t, 204, "", "DELETE", path, "")
	a.want(t, 404, "not_found", "GET", path, "")
}

func pngOf(t *testing.T, w, h int, noise bool) string {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	r := rand.New(rand.NewSource(1)) // #nosec G404 -- pixels
	for i := range img.Pix {
		if noise {
			img.Pix[i] = byte(r.Intn(256))
		}
	}
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// bomb is a PNG header that claims a huge image.
func bomb(t *testing.T) string {
	t.Helper()
	b := []byte(pngOf(t, 1, 1, false))
	binary.BigEndian.PutUint32(b[16:], 60000)
	binary.BigEndian.PutUint32(b[20:], 60000)
	binary.BigEndian.PutUint32(b[29:], crc32.ChecksumIEEE(b[12:29]))
	return string(b)
}

// TestAssetUpload: only a whole PNG or JPEG of the right size is taken, and
// only its pixels are kept.
func TestAssetUpload(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.configAPI(t, e.tenantID)
	small := pngOf(t, 16, 16, false)
	var j bytes.Buffer
	if err := jpeg.Encode(&j, image.NewGray(image.Rect(0, 0, 16, 16)), nil); err != nil {
		t.Fatal(err)
	}
	const script = `<script>alert(1)</script>`
	for _, c := range []struct {
		name, body, contentType string
		status                  int
		code                    string
	}{
		{"png", small, "image/png", 201, ""}, {"jpeg", j.String(), "image/jpeg", 201, ""},
		{"png with a tail", small + script, "image/png", 201, ""},
		{"svg", `<svg xmlns="http://www.w3.org/2000/svg">` + script + `</svg>`, "image/svg+xml", 415, "unsupported_media_type"},
		{"svg as png", `<svg xmlns="http://www.w3.org/2000/svg"/>`, "image/png", 422, "validation_failed"},
		{"jpeg as png", j.String(), "image/png", 422, "validation_failed"},
		{"half a png", small[:len(small)/2], "image/png", 422, "validation_failed"},
		{"nothing", "", "image/png", 422, "validation_failed"},
		{"json", `{}`, "application/json", 415, "unsupported_media_type"},
		{"too large", pngOf(t, 300, 300, true), "image/png", 413, "payload_too_large"},
		{"over the body limit", strings.Repeat("x", 1<<20+1), "image/png", 413, "payload_too_large"},
		{"too wide", pngOf(t, 2049, 1, false), "image/png", 422, "validation_failed"},
		{"a bomb", bomb(t), "image/png", 422, "validation_failed"},
	} {
		if got := a.want(t, c.status, c.code, "POST", "/assets", c.body, "Content-Type", c.contentType); c.status == 201 && !strings.Contains(got.body, `"ast_`) {
			t.Errorf("%s: %s", c.name, got.body)
		}
	}
	if n := e.count(t, `SELECT count(*) FROM assets WHERE tenant_id = $1`, e.tenantID); n != 3 || e.audited(t, e.tenantID, "asset.uploaded") != 3 {
		t.Errorf("%d images stored, want 3", n)
	}
	if n := e.count(t, `SELECT count(*) FROM assets WHERE position('script'::bytea IN bytes) > 0`); n != 0 {
		t.Error("what followed the image was kept")
	}
}

// TestBrandingEndpoints: branding is a section of the Tenant Policy, and a
// logo must be the Tenant's own.
func TestBrandingEndpoints(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.configAPI(t, e.tenantID)
	tag := a.want(t, 200, "", "GET", "/policy", "").etag
	tag = a.want(t, 200, "", "PUT", "/policy", `{"mfa":{"required":"any"}}`, "If-Match", tag).etag
	var asset struct{ ID string }
	_ = json.Unmarshal([]byte(a.want(t, 201, "", "POST", "/assets", pngOf(t, 4, 4, false), "Content-Type", "image/png").body), &asset)
	other, _ := e.newTenant(t, "other")
	var theirs struct{ ID string }
	_ = json.Unmarshal([]byte(e.configAPI(t, other).want(t, 201, "", "POST", "/assets", pngOf(t, 4, 4, false), "Content-Type", "image/png").body), &theirs)

	for body, at := range map[string]string{
		`{"logo_asset_id":"` + theirs.ID + `"}`: "/logo_asset_id", `{"primary_color":"red;}</style><script>"}`: "/primary_color",
		`{"default_locale":"x"}`: "/default_locale", `{"display_name":""}`: "/display_name",
	} {
		a.refused(t, "validation_failed", at, "PUT", "/branding", body, "If-Match", tag)
	}
	a.want(t, 412, "precondition_failed", "PUT", "/branding", `{}`, "If-Match", `"0"`)
	m := object(t, a.want(t, 200, "", "PUT", "/branding", `{"display_name":"Acme","logo_asset_id":"`+asset.ID+`","primary_color":"#1F7A4D"}`, "If-Match", tag))
	if b, _ := m["branding"].(map[string]any); b["display_name"] != "Acme" || b["logo_asset_id"] != asset.ID {
		t.Errorf("branding %v", m)
	}
	p := a.want(t, 200, "", "GET", "/policy", "")
	if p.etag != m["etag"] || !strings.Contains(p.body, `"required":"any"`) || !strings.Contains(p.body, asset.ID) {
		t.Errorf("the policy is now %s", p.body)
	}
	a.want(t, 200, "", "PUT", "/branding", `{}`, "If-Match", p.etag)
	if p := a.want(t, 200, "", "GET", "/policy", ""); strings.Contains(p.body, "branding") || !strings.Contains(p.body, `"required":"any"`) {
		t.Errorf("cleared, the policy is %s", p.body)
	}
}

// TestTemplateEndpoints: a Tenant's own text replaces the platform's, and
// one that cannot be sent is refused.
func TestTemplateEndpoints(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.configAPI(t, e.tenantID)
	const path = "/templates/code/email/en"
	m := object(t, a.want(t, 200, "", "GET", path, ""))
	if m["customized"] != false || m["etag"] != `"0"` || m["updated_at"] != nil || m["subject"] == "" {
		t.Errorf("the platform's: %v", m)
	}
	for _, body := range []string{
		`{"subject":"S","body":"no code"}`, `{"subject":"S","body":"{{.Code}} {{.Password}}"}`, `{"subject":"S","body":"{{.Code"}`,
		`{"body":"{{.Code}}"}`, `{"subject":"S\r\nBcc: x@example.com","body":"{{.Code}}"}`, `{"subject":"S","body":"{{range .Code}}x{{end}}{{.Code}}"}`,
	} {
		a.want(t, 422, "template_invalid", "PUT", path, body, "If-Match", `"0"`)
	}
	a.refused(t, "validation_failed", "/subject", "PUT", path, `{"subject":"`+strings.Repeat("x", 201)+`","body":"{{.Code}}"}`, "If-Match", `"0"`)
	a.refused(t, "validation_failed", "/body", "PUT", path, `{"subject":"S"}`, "If-Match", `"0"`)
	a.want(t, 422, "template_invalid", "PUT", "/templates/code/sms/en", `{"body":"{{.Code}}`+strings.Repeat("x", 320)+`"}`, "If-Match", `"0"`)
	mine := object(t, a.want(t, 200, "", "PUT", path, `{"subject":"Your code","body":"It is {{.Code}}"}`, "If-Match", `"0"`))
	if mine["customized"] != true || mine["etag"] != `"1"` || mine["updated_at"] == nil {
		t.Errorf("own: %v", mine)
	}
	a.want(t, 412, "precondition_failed", "PUT", path, `{"subject":"S","body":"{{.Code}}"}`, "If-Match", `"0"`)
	for _, p := range []string{"/templates/nope/email/en", "/templates/code/fax/en", "/templates/code/email/xx"} {
		a.want(t, 404, "not_found", "GET", p, "")
		a.want(t, 404, "not_found", "PUT", p, `{"subject":"S","body":"{{.Code}}"}`, "If-Match", `"0"`)
	}
	if n := e.audited(t, e.tenantID, "template.updated"); n != 1 {
		t.Errorf("%d audit events, want 1", n)
	}
}

// TestPlatformClientEnablementEndpoints: a Tenant turns Platform Clients on
// and off for itself; turning one off ends the Grants there.
func TestPlatformClientEnablementEndpoints(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.configAPI(t, e.tenantID)
	p := e.newAPI(t, false, true)
	p.signIn(t, e.browser(t))
	path := "/platform-clients/cli_" + p.client.ID.String() + "/enablement"
	var list struct {
		Data []struct {
			ID, Etag string
			Enabled  bool
		}
	}
	_ = json.Unmarshal([]byte(a.want(t, 200, "", "GET", "/platform-clients", "").body), &list)
	tag := ""
	for _, c := range list.Data {
		if c.ID == "cli_"+p.client.ID.String() && c.Enabled {
			tag = c.Etag
		}
	}
	if tag == "" {
		t.Fatalf("not in the list: %+v", list)
	}
	a.refused(t, "validation_failed", "/enabled", "PUT", path, `{}`, "If-Match", tag)
	a.want(t, 412, "precondition_failed", "PUT", path, `{"enabled":false}`, "If-Match", `"99"`)
	off := object(t, a.want(t, 200, "", "PUT", path, `{"enabled":false}`, "If-Match", tag))
	if off["enabled"] != false || off["etag"] == tag {
		t.Errorf("off: %v", off)
	}
	if n := e.count(t, `SELECT count(*) FROM grants WHERE client_id = $1 AND status = 'active'`, p.client.ID); n != 0 {
		t.Errorf("%d Grants left", n)
	}
	a.want(t, 412, "precondition_failed", "PUT", path, `{"enabled":true}`, "If-Match", tag)
	a.want(t, 200, "", "PUT", path, `{"enabled":true}`, "If-Match", fmt.Sprint(off["etag"]))
	own, _ := a.made(t, "/clients", publicApp)
	a.want(t, 404, "not_found", "PUT", "/platform-clients/"+strings.TrimPrefix(own, "/clients/")+"/enablement", `{"enabled":true}`, "If-Match", `"0"`)
	// It is not a Client of the Tenant's.
	at := "/clients/cli_" + p.client.ID.String()
	a.want(t, 404, "not_found", "GET", at, "")
	a.want(t, 404, "not_found", "PATCH", at, `{"name":"Mine"}`, "If-Match", `"1"`)
	a.want(t, 404, "not_found", "DELETE", at, "")
	a.want(t, 404, "not_found", "POST", at+":reset-secret", "")
	if strings.Contains(a.want(t, 200, "", "GET", "/clients", "").body, p.client.ID.String()) {
		t.Error("a Platform Client is in the Tenant's list")
	}
}

// TestConfigurationNeedsItsScope: every operation refuses a token without
// its scope.
func TestConfigurationNeedsItsScope(t *testing.T) {
	e := newEnv(t, fastArgon2)
	svc := e.newBackend(t, e.tenantID, nil)
	a := configAPI{svc: svc, h: e.api(t), tok: svc.token(t, "users:read")}
	for _, p := range []string{"/policy", "/attribute-definitions", "/clients", "/platform-clients", "/branding", "/templates/code/email/en"} {
		a.want(t, 403, "insufficient_scope", "GET", p, "")
	}
	a.want(t, 403, "insufficient_scope", "POST", "/templates/code/email/en/preview", `{"body":"x"}`)
	a.want(t, 403, "insufficient_scope", "POST", "/templates/code/email/en/test", `{"member_id":"x"}`)
	a.want(t, 403, "insufficient_scope", "POST", "/assets", "x", "Content-Type", "image/png")
}

// TestConfigurationChangedAtOnce: of two changes based on the same version
// one is refused, also when there was nothing stored yet.
func TestConfigurationChangedAtOnce(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.configAPI(t, e.tenantID)
	app, _ := a.made(t, "/clients", publicApp)
	role, _ := a.made(t, app+"/roles", `{"name":"clerk"}`)
	attr, _ := a.made(t, "/attribute-definitions", `{"key":"region","type":"string"}`)
	p := e.newAPI(t, false, true)
	platform := "/clients/cli_" + p.client.ID.String()
	for _, c := range [][3]string{
		{"PUT", "/policy", `{"password":{"min_length":%d}}`},
		{"PUT", app + "/policy", `{"session":{"idle_timeout":"%dm"}}`},
		{"PUT", platform + "/policy", `{"session":{"idle_timeout":"%dm"}}`},
		{"PATCH", app, `{"name":"N%d"}`}, {"PATCH", role, `{"description":"D%d"}`},
		{"PUT", app + "/claim-mappings", `{"data":[{"claim":"tier","source":"static","static_value":%d,"required_scope":"openid"}]}`},
		{"PUT", platform + "/claim-mappings", `{"data":[{"claim":"tier","source":"static","static_value":%d,"required_scope":"openid"}]}`},
		{"PUT", "/templates/code/email/en", `{"subject":"S%d","body":"{{.Code}}"}`},
		{"PATCH", attr, `{"type":"enum","enum_values":["v%d"]}`},
	} {
		tag := a.want(t, 200, "", "GET", c[1], "").etag
		var wg sync.WaitGroup
		got := make([]int, 6)
		for i := range got {
			wg.Go(func() {
				got[i] = sendAPI(a.h, a.tok, c[0], "/api/v1"+c[1], fmt.Sprintf(c[2], 14+i), "If-Match", tag).status
			})
		}
		wg.Wait()
		ok, stale := 0, 0
		for _, s := range got {
			switch s {
			case 200:
				ok++
			case 412:
				stale++
			}
		}
		if ok != 1 || stale != len(got)-1 {
			t.Errorf("%s %s at once = %v, want one 200 and the rest 412", c[0], c[1], got)
		}
	}
}

// TestRoleDeletedWhileAssigned: a Role that goes while it is given to a
// Member leaves nobody with it, and neither request fails with a 500.
func TestRoleDeletedWhileAssigned(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.configAPI(t, e.tenantID)
	members := e.memberAPI(t, e.tenantID)
	member := e.memberID(t, e.tenantID, e.acct.ID)
	app, _ := a.made(t, "/clients", publicApp)
	for i := range 12 {
		role, m := a.made(t, app+"/roles", fmt.Sprintf(`{"name":"r%d"}`, i))
		var wg sync.WaitGroup
		var gave, gone answered
		wg.Go(func() { gave = members.call(t, "POST", "/"+member+"/roles", `{"role_id":"`+fmt.Sprint(m["id"])+`"}`) })
		wg.Go(func() { gone = sendAPI(a.h, a.tok, "DELETE", "/api/v1"+role, "") })
		wg.Wait()
		if gone.status != 204 || (gave.status != 200 && gave.code != "role_not_assignable") {
			t.Errorf("deleted %d, assigned %d %s", gone.status, gave.status, gave.body)
		}
	}
	if n := e.count(t, `SELECT count(*) FROM membership_roles WHERE tenant_id = $1`, e.tenantID); n != 0 {
		t.Errorf("%d assignments left", n)
	}
}

// TestIsolationTenantConfiguration: what another Tenant configured cannot be
// seen or changed, and answers like what does not exist.
func TestIsolationTenantConfiguration(t *testing.T) {
	e := newEnv(t, fastArgon2)
	other, _ := e.newTenant(t, "other")
	a, o := e.configAPI(t, e.tenantID), e.configAPI(t, other)
	app, _ := o.made(t, "/clients", publicApp)
	role, _ := o.made(t, app+"/roles", `{"name":"clerk"}`)
	perm, _ := o.made(t, app+"/permissions", `{"name":"stock:read"}`)
	attr, _ := o.made(t, "/attribute-definitions", `{"key":"region","type":"string"}`)
	o.want(t, 200, "", "PUT", app+"/policy", `{"mfa":{"required":"any"}}`, "If-Match", `"0"`)
	o.want(t, 200, "", "PUT", "/templates/code/email/en", `{"subject":"Theirs","body":"{{.Code}}"}`, "If-Match", `"0"`)
	o.want(t, 200, "", "PUT", "/branding", `{"display_name":"Theirs"}`, "If-Match", o.want(t, 200, "", "GET", "/branding", "").etag)
	o.want(t, 201, "", "POST", "/assets", pngOf(t, 2, 2, false), "Content-Type", "image/png")
	platform := e.newAPI(t, false, true) // enabled for the env's Tenant only
	pl := "/clients/cli_" + platform.client.ID.String()
	a.want(t, 200, "", "PUT", pl+"/claim-mappings", `{"data":[{"claim":"tier","source":"static","static_value":"mine","required_scope":"openid"}]}`,
		"If-Match", a.want(t, 200, "", "GET", pl+"/claim-mappings", "").etag)
	mine, _ := a.made(t, "/clients", publicApp)

	state := func() string {
		var all []string
		for _, table := range []string{"tenant_policies", "client_policies", "tenant_attribute_defs", "roles", "permissions", "claim_mappings", "notification_templates", "assets", "tenant_client_enablements"} {
			all = append(all, e.queryString(t, `SELECT coalesce(string_agg(x::text, ' ' ORDER BY x::text), '') FROM `+table+` x WHERE tenant_id = '`+other.String()+`'`))
		}
		return strings.Join(append(all, e.queryString(t, `SELECT coalesce(string_agg(x::text, ' ' ORDER BY x::text), '') FROM clients x WHERE owner_tenant_id = '`+other.String()+`'`)), "\n")
	}
	theirAdmin := e.query(t, `UPDATE memberships SET tenant_admin = true WHERE tenant_id = $1 RETURNING 'mem_' || id`, other)
	before := state()
	none := uuid.NewString()
	swap := func(p, id string) string { return p[:strings.LastIndex(p, "_")+1] + id }
	for _, c := range [][4]string{
		{"GET", app, "", swap(app, none)}, {"PATCH", app, `{"name":"Mine"}`, swap(app, none)}, {"DELETE", app, "", swap(app, none)},
		{"POST", app + ":reset-secret", "", swap(app, none) + ":reset-secret"},
		{"GET", app + "/claim-mappings", "", swap(app, none) + "/claim-mappings"}, {"PUT", app + "/claim-mappings", `{"data":[]}`, swap(app, none) + "/claim-mappings"},
		{"GET", app + "/policy", "", swap(app, none) + "/policy"}, {"PUT", app + "/policy", `{}`, swap(app, none) + "/policy"},
		{"GET", app + "/roles", "", swap(app, none) + "/roles"}, {"POST", app + "/roles", `{"name":"x"}`, swap(app, none) + "/roles"},
		{"GET", app + "/permissions", "", swap(app, none) + "/permissions"}, {"POST", app + "/permissions", `{"name":"a:b"}`, swap(app, none) + "/permissions"},
		{"GET", role, "", swap(role, none)}, {"PATCH", role, `{"permissions":[]}`, swap(role, none)}, {"DELETE", role, "", swap(role, none)},
		{"GET", perm, "", swap(perm, none)}, {"PATCH", perm, `{"description":"x"}`, swap(perm, none)}, {"DELETE", perm, "", swap(perm, none)},
		{"GET", attr, "", swap(attr, none)}, {"PATCH", attr, `{"required":true}`, swap(attr, none)}, {"DELETE", attr, "", swap(attr, none)},
		// Their Role and Permission below a Client of the caller's.
		{"GET", mine + role[len(app):], "", swap(mine+role[len(app):], none)}, {"DELETE", mine + role[len(app):], "", swap(mine+role[len(app):], none)},
		{"DELETE", mine + perm[len(app):], "", swap(mine+perm[len(app):], none)},
		{"PUT", "/platform-clients" + app[len("/clients"):] + "/enablement", `{"enabled":true}`, "/platform-clients/cli_" + none + "/enablement"},
	} {
		got := a.want(t, 404, "not_found", c[0], c[1], c[2], "If-Match", `"1"`)
		if want := a.want(t, 404, "not_found", c[0], c[3], c[2], "If-Match", `"1"`); got != want {
			t.Errorf("%s %s: another Tenant's %+v, one that does not exist %+v", c[0], c[1], got, want)
		}
	}
	for _, p := range []string{"/policy", "/branding", "/clients", "/attribute-definitions", "/templates/code/email/en", "/platform-clients"} {
		if b := a.want(t, 200, "", "GET", p, "").body; strings.Contains(b, "Theirs") || strings.Contains(b, app[len("/clients/"):]) || strings.Contains(b, "region") {
			t.Errorf("GET %s shows the other Tenant's: %s", p, b)
		}
	}
	// Writes of the caller's own configuration stay in its Tenant.
	a.want(t, 200, "", "PUT", "/policy", `{"mfa":{"required":"none"}}`, "If-Match", a.want(t, 200, "", "GET", "/policy", "").etag)
	if b := a.want(t, 200, "", "POST", "/templates/invitation/email/en/preview", `{"subject":"{{.Tenant}}","body":"{{.URL}}"}`).body; strings.Contains(b, "Theirs") {
		t.Errorf("a preview shows the other Tenant's name: %s", b)
	}
	for _, m := range []string{theirAdmin, "mem_" + uuid.NewString()} {
		a.refused(t, "validation_failed", "/member_id", "POST", "/templates/code/email/en/test", `{"member_id":"`+m+`"}`)
	}
	a.want(t, 200, "", "PUT", "/branding", `{"display_name":"Mine"}`, "If-Match", a.want(t, 200, "", "GET", "/branding", "").etag)
	a.want(t, 200, "", "PUT", "/templates/code/email/en", `{"subject":"Mine","body":"{{.Code}}"}`, "If-Match", `"0"`)
	a.want(t, 201, "", "POST", "/assets", pngOf(t, 2, 2, false), "Content-Type", "image/png")
	a.made(t, "/attribute-definitions", `{"key":"region","type":"string"}`)
	tag := object(t, a.want(t, 200, "", "PUT", "/platform-clients/cli_"+platform.client.ID.String()+"/enablement", `{"enabled":false}`, "If-Match", `"1"`))["etag"]
	a.want(t, 200, "", "PUT", "/platform-clients/cli_"+platform.client.ID.String()+"/enablement", `{"enabled":true}`, "If-Match", fmt.Sprint(tag))
	if after := state(); after != before {
		t.Errorf("the other Tenant changed:\n%s\n%s", before, after)
	}
	// A Platform Client the other Tenant enables shows nothing of the first.
	e.inTenantID(t, other, func(ctx context.Context, tx pgx.Tx) error {
		return clients.SetEnablement(ctx, tx, other, platform.client, true, system)
	})
	if b := o.want(t, 200, "", "GET", pl+"/claim-mappings", "").body; strings.Contains(b, "mine") {
		t.Errorf("the other Tenant sees %s", b)
	}
	if n := e.count(t, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND actor_id = $2`, other, a.svc.client.ID); n != 0 {
		t.Errorf("%d audit events in the other Tenant", n)
	}
}
