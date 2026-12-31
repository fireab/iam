package web_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/oidcprovider"
	"github.com/fireab/iam/internal/ratelimit"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/tenancy"
	"github.com/fireab/iam/internal/token"
)

// api is a confidential Client (client_secret_post) that signs users in
// and introspects its tokens.
type api struct {
	e          *env
	client     clients.Client
	id, secret string
}

// newAPI registers an api; platform makes it a Platform Client enabled for
// the login Tenant.
func (e *env) newAPI(t *testing.T, optIn, platform bool) api {
	t.Helper()
	ctx := context.Background()
	a := api{e: e, id: "api-" + uuid.NewString()[:8]}
	owner := &e.tenantID
	if platform {
		owner = nil
	}
	if err := e.d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		var err error
		a.client, a.secret, err = clients.Create(ctx, tx, clients.NewClient{
			ClientID: a.id, Name: "API", Type: clients.TypeConfidential, AuthMethod: clients.AuthClientSecretPost,
			OwnerTenantID: owner, Development: true, FirstParty: true, RedirectURIs: []string{redirectURI},
			PostLogoutRedirectURIs: []string{postLogoutURI},
			AllowedScopes:          []string{"openid", "email", "offline_access"}, IntrospectionEnabled: optIn,
		}, system)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if platform {
		a.enable(t, true)
	}
	return a
}

func (a api) inAccount(t *testing.T, fn func(pgx.Tx) error) {
	t.Helper()
	if err := a.e.d.Pool.InAccountTx(context.Background(), fn); err != nil {
		t.Fatal(err)
	}
}

func (a api) enable(t *testing.T, on bool) {
	t.Helper()
	a.e.inTenant(t, func(ctx context.Context, tx pgx.Tx) error {
		return clients.SetEnablement(ctx, tx, a.e.tenantID, a.client, on, system)
	})
}

func (e *env) inTenant(t *testing.T, fn func(context.Context, pgx.Tx) error) {
	t.Helper()
	e.inTenantID(t, e.tenantID, fn)
}

func (e *env) inTenantID(t *testing.T, id uuid.UUID, fn func(context.Context, pgx.Tx) error) {
	t.Helper()
	ctx := context.Background()
	if err := e.d.Pool.InTenantTx(ctx, id, func(tx pgx.Tx) error { return fn(ctx, tx) }); err != nil {
		t.Fatal(err)
	}
}

// signIn signs the browser in to the API and returns its tokens.
func (a api) signIn(t *testing.T, b *browser) tokenResponse {
	t.Helper()
	ba := b.as(a.id)
	tr := ba.token(t, url.Values{
		"grant_type": {"authorization_code"}, "code": {ba.code(t, "openid email offline_access")},
		"redirect_uri": {redirectURI}, "code_verifier": {codeVerifier}, "client_secret": {a.secret},
	})
	if tr.status != http.StatusOK {
		t.Fatalf("sign in: %+v", tr)
	}
	return tr
}

// revoke has the API revoke its refresh token (RFC 7009).
func (a api) revoke(t *testing.T, rt string) {
	t.Helper()
	resp, err := a.e.srv.Client().PostForm(a.e.srv.URL+oidcprovider.RevokePath, url.Values{
		"token": {rt}, "client_id": {a.id}, "client_secret": {a.secret},
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("revoke = %d", resp.StatusCode)
	}
}

// introspect posts form (with the API's credentials unless it has its own
// client_id) and returns the status, body and headers.
func (a api) introspect(t *testing.T, form url.Values) (int, map[string]any, http.Header) {
	t.Helper()
	if !form.Has("client_id") {
		form.Set("client_id", a.id)
		form.Set("client_secret", a.secret)
	}
	return a.e.sendForm(t, http.MethodPost, oidcprovider.IntrospectPath, form)
}

// sendForm sends a form request (edited by change) and decodes the JSON
// answer.
func (e *env) sendForm(t *testing.T, method, path string, form url.Values, change ...func(*http.Request)) (int, map[string]any, http.Header) {
	t.Helper()
	req, err := http.NewRequest(method, e.srv.URL+path, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range change {
		c(req)
	}
	resp, err := e.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatalf("%d body %q: %v", resp.StatusCode, raw, err)
	}
	return resp.StatusCode, body, resp.Header
}

// active introspects a token and reports whether it is active. An inactive
// answer must say nothing else (RFC 7662 §2.2).
func (a api) active(t *testing.T, tok string) bool {
	t.Helper()
	status, body, _ := a.introspect(t, url.Values{"token": {tok}})
	live, ok := body["active"].(bool)
	if status != http.StatusOK || !ok || (!live && len(body) != 1) {
		t.Fatalf("introspection = %d %v", status, body)
	}
	return live
}

func TestIntrospection(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a, other, optedOut := e.newAPI(t, true, false), e.newAPI(t, true, false), e.newAPI(t, false, false)
	b := e.browser(t)
	tr := a.signIn(t, b)
	claims := unverifiedClaims(t, tr.AccessToken)

	status, body, h := a.introspect(t, url.Values{"token": {tr.AccessToken}, "token_type_hint": {"access_token"}})
	if status != http.StatusOK || h.Get("Content-Type") != "application/json" || h.Get("Cache-Control") != "no-store" {
		t.Fatalf("introspection = %d %v", status, h)
	}
	if body["active"] != true || body["token_type"] != "Bearer" || body["sub"] != identity.Subject(e.acct.ID) ||
		body["client_id"] != a.id || body["tenant_id"] != token.TenantClaim(e.tenantID) || body["iss"] != e.srv.URL {
		t.Errorf("response %v", body)
	}
	for _, k := range []string{"scope", "exp", "iat", "jti", "sid"} {
		if body[k] == nil || body[k] != claims[k] {
			t.Errorf("%s = %v, token has %v", k, body[k], claims[k])
		}
	}
	if aud, _ := body["aud"].([]any); len(aud) != 1 || aud[0] != a.id {
		t.Errorf("aud = %v", body["aud"])
	}

	t.Run("inactive", func(t *testing.T) {
		if other.active(t, tr.AccessToken) {
			t.Error("a token for another audience is active")
		}
		mint := func(typ string, change map[string]any) string {
			c := map[string]any{}
			for k, v := range claims {
				c[k] = v
			}
			for k, v := range change {
				c[k] = v
			}
			return e.mint(t, typ, c)
		}
		if !a.active(t, mint(token.TypeAccessToken, nil)) {
			t.Fatal("the control token is not active")
		}
		now := time.Now().Unix()
		for name, tok := range map[string]string{
			"garbage":                "not-a-token",
			"refresh token":          tr.RefreshToken,
			"ID token":               tr.IDToken,
			"typ JWT":                mint(token.TypeJWT, nil),
			"just expired":           mint(token.TypeAccessToken, map[string]any{"exp": now - 5}), // inside userinfo's leeway
			"other issuer":           mint(token.TypeAccessToken, map[string]any{"iss": "https://evil.example.com"}),
			"other Tenant":           mint(token.TypeAccessToken, map[string]any{"tenant_id": token.TenantClaim(uuid.New())}),
			"bad Tenant":             mint(token.TypeAccessToken, map[string]any{"tenant_id": "ten_x"}),
			"other Account":          mint(token.TypeAccessToken, map[string]any{"sub": identity.Subject(uuid.New())}),
			"other session":          mint(token.TypeAccessToken, map[string]any{"sid": uuid.NewString()}),
			"unknown Client":         mint(token.TypeAccessToken, map[string]any{"client_id": "nobody"}),
			"Client without a Grant": mint(token.TypeAccessToken, map[string]any{"client_id": other.id}),
		} {
			if a.active(t, tok) {
				t.Errorf("%s is active", name)
			}
		}
	})

	t.Run("refused", func(t *testing.T) {
		tok := tr.AccessToken
		for name, c := range map[string]struct {
			form   url.Values
			status int
			code   string
		}{
			"no credentials": {url.Values{"token": {tok}, "client_id": {""}}, 401, "invalid_client"},
			"no secret":      {url.Values{"token": {tok}, "client_id": {a.id}}, 401, "invalid_client"},
			"wrong secret":   {url.Values{"token": {tok}, "client_id": {a.id}, "client_secret": {"no"}}, 401, "invalid_client"},
			"public Client":  {url.Values{"token": {tok}, "client_id": {e.clientID}}, 401, "invalid_client"},
			"not opted in":   {url.Values{"token": {tok}, "client_id": {optedOut.id}, "client_secret": {optedOut.secret}}, 403, "unauthorized_client"},
			"no token":       {url.Values{}, 400, "invalid_request"},
			"secret and assertion": {url.Values{"token": {tok}, "client_id": {a.id}, "client_secret": {a.secret},
				"client_assertion": {"x"}, "client_assertion_type": {clients.AssertionType}}, 400, "invalid_request"},
			"oversized body": {url.Values{"token": {strings.Repeat("a", 70<<10)}}, 400, "invalid_request"},
		} {
			status, body, h := a.introspect(t, c.form)
			if status != c.status || body["error"] != c.code || body["active"] != nil || h.Get("Cache-Control") != "no-store" {
				t.Errorf("%s = %d %v", name, status, body)
			}
			if (status == 401) != (h.Get("WWW-Authenticate") != "") {
				t.Errorf("%s: WWW-Authenticate %q", name, h.Get("WWW-Authenticate"))
			}
		}
		if status, _, _ := e.sendForm(t, http.MethodPost, oidcprovider.IntrospectPath, nil, func(r *http.Request) {
			body := "token=%zz&client_id=" + a.id + "&client_secret=" + a.secret
			r.Body, r.ContentLength = io.NopCloser(strings.NewReader(body)), int64(len(body))
		}); status != 400 {
			t.Errorf("malformed body = %d, want 400", status)
		}
		// Credentials and token in the query string are not read.
		q := url.Values{"token": {tok}, "client_id": {a.id}, "client_secret": {a.secret}}
		if status, body, _ := e.sendForm(t, http.MethodPost, oidcprovider.IntrospectPath+"?"+q.Encode(), nil); status != 401 {
			t.Errorf("query credentials = %d %v", status, body)
		}
		if status, body, h := e.sendForm(t, http.MethodGet, oidcprovider.IntrospectPath+"?"+q.Encode(), nil); status != 405 || h.Get("Allow") != "POST" {
			t.Errorf("GET = %d %v", status, body)
		}
	})

	t.Run("basic", func(t *testing.T) {
		id, secret := e.newClient(t, clients.TypeConfidential, clients.AuthClientSecretBasic)
		e.exec(t, `UPDATE clients SET introspection_enabled = true WHERE client_id = $1`, id)
		send := func(form url.Values) (int, map[string]any, http.Header) {
			return e.sendForm(t, http.MethodPost, oidcprovider.IntrospectPath, form, func(r *http.Request) {
				r.SetBasicAuth(url.QueryEscape(id), url.QueryEscape(secret))
			})
		}
		if status, body, _ := send(url.Values{"token": {tr.AccessToken}}); status != 200 || body["active"] != false {
			t.Errorf("basic = %d %v", status, body)
		}
		if status, _, _ := send(url.Values{"token": {tr.AccessToken}, "client_secret": {secret}}); status != 400 {
			t.Errorf("two methods at once = %d, want 400", status)
		}
		if status, _, _ := send(url.Values{"token": {tr.AccessToken}, "client_id": {a.id}}); status != 400 {
			t.Errorf("another client_id = %d, want 400", status)
		}
	})
}

// TestIntrospectionOfAnotherClientsToken: a token another Client got for
// this API (the API in aud) is active while that Client may be used, and
// the API may authenticate with an assertion alone.
func TestIntrospectionOfAnotherClientsToken(t *testing.T) {
	e := newEnv(t, fastArgon2, envLimits{provider: oidcprovider.RateLimits{
		TokenIP: roomy, TokenClient: roomy, AuthorizeIP: roomy, RevokeIP: roomy,
		IntrospectIP: roomy, IntrospectClient: ratelimit.Rule{Limit: 3, Window: time.Minute},
	}})
	app := e.newAPI(t, false, false)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := json.Marshal(jose.JSONWebKey{Key: &key.PublicKey, KeyID: "k1", Algorithm: "ES256"})
	id := "jwt-" + uuid.NewString()[:8]
	e.inTenant(t, func(ctx context.Context, tx pgx.Tx) error {
		_, _, err := clients.Create(ctx, tx, clients.NewClient{
			ClientID: id, Name: "JWT API", Type: clients.TypeConfidential, AuthMethod: clients.AuthPrivateKeyJWT,
			OwnerTenantID: &e.tenantID, Development: true, RedirectURIs: []string{redirectURI},
			Keys: []json.RawMessage{pub}, IntrospectionEnabled: true,
		}, system)
		return err
	})
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: key, KeyID: "k1"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	claims := unverifiedClaims(t, app.signIn(t, e.browser(t)).AccessToken)
	claims["aud"] = []string{id}
	tok := e.mint(t, token.TypeAccessToken, claims)
	ask := func() (int, map[string]any) {
		assertion, err := jwt.Signed(signer).Claims(jwt.Claims{
			Issuer: id, Subject: id, Audience: jwt.Audience{e.srv.URL}, ID: uuid.NewString(),
			Expiry: jwt.NewNumericDate(time.Now().Add(time.Minute)),
		}).Serialize()
		if err != nil {
			t.Fatal(err)
		}
		status, body, _ := e.sendForm(t, http.MethodPost, oidcprovider.IntrospectPath, url.Values{
			"token": {tok}, "client_assertion": {assertion}, "client_assertion_type": {clients.AssertionType},
		})
		return status, body
	}
	if status, body := ask(); status != 200 || body["active"] != true || body["client_id"] != app.id {
		t.Fatalf("another Client's token = %d %v", status, body)
	}
	e.exec(t, `UPDATE clients SET enabled = false WHERE client_id = $1`, app.id)
	if status, body := ask(); status != 200 || body["active"] != false {
		t.Fatalf("its Client disabled = %d %v", status, body)
	}
	// The limit counts the assertion's Client though client_id was not sent.
	_, _ = ask()
	if status, _ := ask(); status != 429 {
		t.Fatalf("over the limit = %d", status)
	}
}

// TestIntrospectionFailsClosed: when the state cannot be read there is no
// answer, not an inactive (or active) one.
func TestIntrospectionFailsClosed(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.newAPI(t, true, false)
	at := a.signIn(t, e.browser(t)).AccessToken
	admin, err := pgx.Connect(context.Background(), e.d.AdminURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = admin.Close(context.Background()) }()
	if _, err := admin.Exec(context.Background(), `ALTER TABLE grants RENAME TO grants_gone`); err != nil {
		t.Fatal(err)
	}
	status, body, _ := a.introspect(t, url.Values{"token": {at}})
	if status != 500 || body["error"] != "server_error" || len(body) != 1 {
		t.Fatalf("grants unreadable = %d %v", status, body)
	}
	userinfoFails := func(what string) {
		t.Helper()
		status, body, h := e.browser(t).userinfo(t, http.MethodGet, at)
		if status != 500 || body["error"] != "server_error" || len(body) != 1 || h.Get("Cache-Control") != "no-store" || h.Get("Access-Control-Allow-Origin") != "*" {
			t.Errorf("userinfo, %s unreadable = %d %v %v", what, status, body, h)
		}
	}
	userinfoFails("grants")
	if _, err := admin.Exec(context.Background(), `ALTER TABLE grants_gone RENAME TO grants; ALTER TABLE account_identifiers RENAME TO identifiers_gone`); err != nil {
		t.Fatal(err)
	}
	userinfoFails("identifiers")
}

func (e *env) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	ctx := context.Background()
	if err := e.d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err }); err != nil {
		t.Fatal(err)
	}
}

// TestIntrospectionFollowsRevocation: whatever ends a token's right to
// enter the Tenant turns it inactive in the very next answer, and userinfo
// refuses it.
func TestIntrospectionFollowsRevocation(t *testing.T) {
	ctx := context.Background()
	for name, revoke := range map[string]func(t *testing.T, a api, b *browser, tr tokenResponse){
		"refresh token revoked": func(t *testing.T, a api, _ *browser, tr tokenResponse) { a.revoke(t, tr.RefreshToken) },
		"logout": func(t *testing.T, _ api, b *browser, tr tokenResponse) {
			b.logout(t, url.Values{"id_token_hint": {tr.IDToken}})
		},
		"revoked in the Tenant": func(t *testing.T, a api, _ *browser, _ tokenResponse) {
			if _, err := a.e.revokeIn(a.e.tenantID, a.e.acct.ID, system); err != nil {
				t.Fatal(err)
			}
		},
		"Membership suspended": func(t *testing.T, a api, _ *browser, _ tokenResponse) {
			a.e.inTenant(t, func(ctx context.Context, tx pgx.Tx) error {
				_, err := tenancy.SuspendMember(ctx, tx, a.e.tenantID, a.e.acct.ID, system)
				return err
			})
		},
		// The state alone counts too, however it came about.
		"Membership row suspended": func(t *testing.T, a api, _ *browser, _ tokenResponse) {
			a.e.exec(t, `UPDATE memberships SET status = 'suspended' WHERE account_id = $1`, a.e.acct.ID)
		},
		"Membership removed": func(t *testing.T, a api, _ *browser, _ tokenResponse) {
			a.e.inTenant(t, func(ctx context.Context, tx pgx.Tx) error {
				_, err := tenancy.RemoveMember(ctx, tx, a.e.tenantID, a.e.acct.ID, system)
				return err
			})
		},
		"Account disabled": func(t *testing.T, a api, _ *browser, _ tokenResponse) {
			a.inAccount(t, func(tx pgx.Tx) error {
				_, err := identity.DisableAccount(ctx, tx, a.e.acct.ID, "fraud", session.NewStore(a.e.d.Pool, a.e.rdb), system)
				return err
			})
		},
		"Account row disabled": func(t *testing.T, a api, _ *browser, _ tokenResponse) {
			a.e.exec(t, `UPDATE accounts SET status = 'disabled' WHERE id = $1`, a.e.acct.ID)
		},
		"sessions ended": func(t *testing.T, a api, _ *browser, _ tokenResponse) {
			a.inAccount(t, func(tx pgx.Tx) error {
				_, err := session.NewStore(a.e.d.Pool, a.e.rdb).EndAccountSessions(ctx, tx, a.e.acct.ID, uuid.Nil, session.ReasonPasswordChanged, system)
				return err
			})
		},
		"Tenant suspended": func(t *testing.T, a api, _ *browser, _ tokenResponse) {
			a.e.exec(t, `UPDATE tenants SET status = 'suspended' WHERE id = $1`, a.e.tenantID)
		},
		"Client disabled for the Tenant": func(t *testing.T, a api, _ *browser, _ tokenResponse) { a.enable(t, false) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, fastArgon2)
			a := e.newAPI(t, true, true)
			b := e.browser(t)
			tr := a.signIn(t, b)
			if !a.active(t, tr.AccessToken) {
				t.Fatal("a fresh token is not active")
			}
			if status, body, _ := b.userinfo(t, http.MethodGet, tr.AccessToken); status != http.StatusOK {
				t.Fatalf("userinfo with a fresh token = %d %v", status, body)
			}
			revoke(t, a, b, tr)
			if a.active(t, tr.AccessToken) {
				t.Error("still active after the revocation")
			}
			status, body, h := b.userinfo(t, http.MethodGet, tr.AccessToken)
			if status != http.StatusUnauthorized || body["error"] != "invalid_token" || len(body) != 1 || !strings.Contains(h.Get("WWW-Authenticate"), "invalid_token") {
				t.Errorf("userinfo after the revocation = %d %v", status, body)
			}
		})
	}
}

// TestAccessOutlivesSessionTimeout: with offline_access a token works on
// after the browser's IAM Session timed out; only a revocation ends it.
func TestAccessOutlivesSessionTimeout(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.newAPI(t, true, false)
	b := e.browser(t)
	at := a.signIn(t, b).AccessToken
	e.exec(t, `UPDATE iam_sessions SET idle_expires_at = now() - interval '1 minute', expires_at = now() - interval '1 minute'`)
	if !a.active(t, at) {
		t.Error("introspection: not active")
	}
	if status, body, _ := b.userinfo(t, http.MethodGet, at); status != http.StatusOK {
		t.Errorf("userinfo = %d %v", status, body)
	}
}

// TestIntrospectionAfterGrantRenewal: signing in again renews the revoked
// Grant's row, which must not bring back the tokens cut off before.
func TestIntrospectionAfterGrantRenewal(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.newAPI(t, true, false)
	b := e.browser(t)
	before := a.signIn(t, b)
	if e.count(t, `SELECT count(*) FROM grants WHERE renewed_at IS NOT NULL`) != 0 {
		t.Fatal("a new Grant counts as renewed")
	}
	a.revoke(t, before.RefreshToken)
	time.Sleep(1100 * time.Millisecond) // iat has whole seconds
	after := a.signIn(t, b)
	if n := e.count(t, `SELECT count(*) FROM grants WHERE status = 'active' AND renewed_at IS NOT NULL`); n != 1 {
		t.Fatalf("%d renewed Grants, want 1", n)
	}
	if a.active(t, before.AccessToken) {
		t.Error("the revoked token came back with the renewed Grant")
	}
	if status, _, _ := b.userinfo(t, http.MethodGet, before.AccessToken); status != http.StatusUnauthorized {
		t.Errorf("userinfo with the revoked token = %d", status)
	}
	if !a.active(t, after.AccessToken) {
		t.Error("the new token is not active")
	}
	if status, _, _ := b.userinfo(t, http.MethodGet, after.AccessToken); status != http.StatusOK {
		t.Errorf("userinfo with the new token = %d", status)
	}
	// An ordinary renewal of a live Grant cuts nothing off.
	time.Sleep(1100 * time.Millisecond)
	a.signIn(t, b)
	if !a.active(t, after.AccessToken) {
		t.Error("signing in again cut off a live token")
	}
}

func TestIntrospectionClientLimit(t *testing.T) {
	e := newEnv(t, fastArgon2, envLimits{provider: oidcprovider.RateLimits{
		TokenIP: roomy, TokenClient: roomy, AuthorizeIP: roomy, RevokeIP: roomy,
		IntrospectIP: roomy, IntrospectClient: ratelimit.Rule{Limit: 2, Window: time.Minute},
	}})
	a := e.newAPI(t, true, false)
	bad := func() url.Values { return url.Values{"token": {"x"}, "client_id": {a.id}, "client_secret": {"no"}} }
	for range 3 { // failed authentication does not use up the allowance
		if status, _, _ := a.introspect(t, bad()); status != 401 {
			t.Fatalf("wrong secret = %d", status)
		}
	}
	for range 3 { // nor does a request refused before it
		form := bad()
		form.Set("client_assertion", "x")
		if status, _, _ := a.introspect(t, form); status != 400 {
			t.Fatalf("two methods = %d", status)
		}
	}
	for range 2 {
		a.active(t, "x")
	}
	if status, _, h := a.introspect(t, url.Values{"token": {"x"}}); status != 429 || h.Get("Retry-After") == "" {
		t.Fatalf("over the limit = %d, Retry-After %q", status, h.Get("Retry-After"))
	}
}

func TestIntrospectionIsFast(t *testing.T) {
	if testing.Short() || raceEnabled || os.Getenv("CI") != "" {
		t.Skip("timing test: run with make perf (no race detector, idle machine)")
	}
	e := newEnv(t, fastArgon2)
	a := e.newAPI(t, true, false)
	at := a.signIn(t, e.browser(t)).AccessToken
	var took []time.Duration
	for range 200 {
		start := time.Now()
		if !a.active(t, at) {
			t.Fatal("not active")
		}
		took = append(took, time.Since(start))
	}
	slices.Sort(took)
	t.Logf("introspection p50 %v, p99 %v", took[100], took[197])
	if took[197] > 20*time.Millisecond {
		t.Errorf("introspection p99 %v, want < 20 ms (docs/02 §4)", took[197])
	}
}
