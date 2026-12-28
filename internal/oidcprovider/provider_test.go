package oidcprovider

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/identity"
	iamcrypto "github.com/fireab/iam/internal/platform/crypto"
	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/platform/db/dbtest"
	"github.com/fireab/iam/internal/platform/redis"
	"github.com/fireab/iam/internal/platform/telemetry"
	"github.com/fireab/iam/internal/server"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/tenancy"
	"github.com/fireab/iam/internal/token"
)

type testOP struct {
	server   *httptest.Server
	provider *Provider
	storage  *Storage
	rdb      *redis.Client
	clientID string
	signer   token.Signer
	pool     *db.Pool
	tenant   tenancy.Tenant // owns the Client
	account  uuid.UUID      // an active Member of tenant
	session  uuid.UUID      // a real IAM Session of account (Grants need one)
	cookie   string         // its token
}

// newTestOP runs the provider on real PostgreSQL and Redis with one public
// development Client of a Tenant, and one Account that is an active Member
// of it.
func newTestOP(t *testing.T) *testOP {
	t.Helper()
	rdb := testRedis(t)
	d := dbtest.New(t)
	ctx := context.Background()
	system := audit.Actor{Type: audit.ActorSystem}
	clientID := "e2e-" + uuid.NewString()[:8]
	var ten tenancy.Tenant
	var accountID uuid.UUID
	err := d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		var err error
		if ten, err = tenancy.CreateTenant(ctx, tx, "e2e", "E2E", system); err != nil {
			return err
		}
		if accountID, err = newMember(ctx, tx, "member@example.com", ten.ID); err != nil {
			return err
		}
		_, _, err = clients.Create(ctx, tx, clients.NewClient{
			ClientID: clientID, Name: "E2E SPA", Type: clients.TypePublic, AuthMethod: clients.AuthNone,
			OwnerTenantID: &ten.ID, Development: true, FirstParty: true,
			RedirectURIs:  []string{"http://localhost:3000/callback"},
			AllowedScopes: []string{"openid", "email"},
		}, system)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}

	line, _ := iamcrypto.GenerateKeyLine(1)
	keyring, _ := iamcrypto.ParseKeyring([]byte(line))
	keys := token.NewKeyStore(d.Pool, keyring)
	if _, err := keys.EnsureActiveKey(ctx); err != nil {
		t.Fatal(err)
	}
	signer, err := keys.LoadSigner(ctx)
	if err != nil {
		t.Fatal(err)
	}

	var handler http.Handler
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	t.Cleanup(srv.Close)

	registry := clients.NewRegistry(d.Pool, rdb)
	auth, _ := clients.NewAuthenticator(registry, d.Pool, srv.URL+TokenPath, srv.URL)
	storage := NewStorage(StorageDeps{Pool: d.Pool, Redis: rdb, Registry: registry, Auth: auth, Signer: signer, Sessions: session.NewStore(d.Pool, rdb), JWKS: token.NewJWKSCache(keys, nil)})
	cfg := ProviderConfig{Issuer: srv.URL, AllowInsecure: true}
	key, _ := keyring.DeriveKey(iamcrypto.PurposeOIDCCode)
	copy(cfg.CryptoKey[:], key)
	provider, err := NewProvider(cfg, storage)
	if err != nil {
		t.Fatal(err)
	}
	// The real public handler: server routing and security headers too.
	handler = server.NewHandler(server.Deps{
		Metrics:   telemetry.NewMetrics(),
		Readiness: telemetry.NewReadiness(time.Second),
		OIDC:      provider.Handler(),
		// The login UI (package web) imports this package; a stub stands in
		// for routing here, and web's own tests drive the real pages.
		Login: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }),
	})
	o := &testOP{server: srv, provider: provider, storage: storage, rdb: rdb, clientID: clientID, signer: signer,
		pool: d.Pool, tenant: ten, account: accountID}
	if err := o.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		sess, cookie, err := storage.sessions.Create(ctx, tx, session.New{
			AccountID: accountID, AuthTime: time.Now(), AMR: []string{"pwd"}, ACR: "urn:iam:acr:pwd",
		})
		o.session, o.cookie = sess.ID, cookie
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return o
}

// callback fetches the provider's callback as the browser that holds the
// session, and returns the Location of its redirect.
func (o *testOP) callback(t *testing.T, raw string) *url.URL {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Cookie", session.CookieName+"="+o.cookie)
	status, loc := send(t, req)
	if status != http.StatusFound || loc == nil {
		t.Fatalf("callback = %d %v, want a redirect", status, loc)
	}
	return loc
}

// newMember creates an active Account and, for each Tenant given, an
// active Membership.
func newMember(ctx context.Context, tx pgx.Tx, email string, tenants ...uuid.UUID) (uuid.UUID, error) {
	system := audit.Actor{Type: audit.ActorSystem}
	acc, ident, err := identity.CreateAccount(ctx, tx, identity.NewAccount{Email: email, Status: identity.StatusActive}, system)
	if err != nil {
		return uuid.Nil, err
	}
	// Signing in needs a verified email (and the default Policy requires one).
	if _, err := identity.MarkVerified(ctx, tx, ident.ID, system); err != nil {
		return uuid.Nil, err
	}
	for _, t := range tenants {
		if _, err := tenancy.AddMember(ctx, tx, tenancy.NewMembership{
			TenantID: t, AccountID: acc.ID, Status: tenancy.MembershipActive, AddedVia: tenancy.AddedViaSeed,
		}, system); err != nil {
			return uuid.Nil, err
		}
	}
	return acc.ID, nil
}

// get fetches a URL without following redirects and returns the Location.
func get(t *testing.T, raw string) (int, *url.URL) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	return send(t, req)
}

func send(t *testing.T, req *http.Request) (int, *url.URL) {
	t.Helper()
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	loc, _ := resp.Location()
	return resp.StatusCode, loc
}

func (o *testOP) authorizeURL(mutate func(url.Values)) string {
	v := url.Values{
		"response_type": {"code"}, "client_id": {o.clientID},
		"redirect_uri": {"http://localhost:3000/callback"}, "scope": {"openid email"},
		"state": {"xyz"}, "nonce": {"n-1"},
		"code_challenge": {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"}, "code_challenge_method": {"S256"},
	}
	if mutate != nil {
		mutate(v)
	}
	return o.server.URL + AuthorizePath + "?" + v.Encode()
}

func TestAuthorizeLoginCallbackCode(t *testing.T) {
	o := newTestOP(t)
	ctx := context.Background()

	// 1. /oauth/authorize sends the browser to the login page.
	status, loc := get(t, o.authorizeURL(nil))
	if status != http.StatusFound || loc.Path != LoginPath {
		t.Fatalf("authorize = %d %v, want a redirect to %s", status, loc, LoginPath)
	}
	id := loc.Query().Get("authRequest")
	if len(id) < 22 {
		t.Fatalf("auth request id %q", id)
	}

	// The callback issues nothing before the login is done.
	early, _ := url.Parse(o.server.URL + callbackPath + "?id=" + url.QueryEscape(id))
	if status, l := get(t, early.String()); status != http.StatusBadRequest || l != nil {
		t.Fatalf("callback before login = %d %v, want an error page", status, l)
	}

	// 2. The login UI completes the request and redirects to the callback.
	accountID := identity.Subject(o.account)
	next, err := o.provider.CompleteLogin(ctx, id, Login{Subject: accountID, SessionID: o.session, AuthTime: time.Now(), AMR: []string{"pwd"}})
	if err != nil {
		t.Fatal(err)
	}
	callback := next.URL
	if next.Step != NextCallback || !strings.HasPrefix(callback, o.server.URL+callbackPath) {
		t.Fatalf("next = %+v", next)
	}

	// 3. The callback redirects to the Client with a code and the state.
	loc = o.callback(t, callback)
	if loc.Host != "localhost:3000" || loc.Path != "/callback" {
		t.Fatalf("callback = %v", loc)
	}
	code, state := loc.Query().Get("code"), loc.Query().Get("state")
	if code == "" || state != "xyz" {
		t.Fatalf("redirect %v: want a code and state=xyz", loc)
	}
	if ttl := o.rdb.TTL(ctx, redis.CodeKey(codeHash(code))).Val(); ttl <= 0 || ttl > redis.CodeTTL {
		t.Fatalf("code ttl = %v, want at most 60s", ttl)
	}

	// A replayed callback cannot mint a second code.
	if l := o.callback(t, callback); l.Query().Get("code") != "" || l.Query().Get("error") == "" {
		t.Fatalf("second callback = %v, want an error and no code", l)
	}

	// 4. The code resolves once to the request, bound to Client and PKCE.
	ar, err := o.storage.AuthRequestByCode(ctx, code)
	if err != nil {
		t.Fatal(err)
	}
	if ar.GetSubject() != accountID || ar.GetClientID() != o.clientID || ar.GetNonce() != "n-1" ||
		ar.GetCodeChallenge() == nil || ar.GetCodeChallenge().Challenge != "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" {
		t.Fatalf("auth request by code = %+v", ar)
	}
	if _, err := o.storage.AuthRequestByCode(ctx, code); err == nil {
		t.Fatal("code worked twice")
	}
}

func TestAuthorizeRejectsOutsideBaseline(t *testing.T) {
	o := newTestOP(t)
	cases := map[string]func(url.Values){
		"no PKCE":                func(v url.Values) { v.Del("code_challenge"); v.Del("code_challenge_method") },
		"plain PKCE":             func(v url.Values) { v.Set("code_challenge_method", "plain") },
		"no state":               func(v url.Values) { v.Del("state") },
		"openid, no nonce":       func(v url.Values) { v.Del("nonce") },
		"implicit":               func(v url.Values) { v.Set("response_type", "token") },
		"scope not allowed only": func(v url.Values) { v.Set("scope", "profile") },
	}
	for name, mutate := range cases {
		status, loc := get(t, o.authorizeURL(mutate))
		if status != http.StatusFound || loc == nil || loc.Host != "localhost:3000" {
			t.Errorf("%s: %d %v, want an error redirect to the Client", name, status, loc)
			continue
		}
		q := loc.Query()
		if q.Get("error") == "" || q.Get("code") != "" {
			t.Errorf("%s: redirect %v, want error and no code", name, loc)
		}
	}
	// response_type=token is refused by the library before our checks: the
	// Client is registered for code only (RFC 6749 unauthorized_client).
	if _, loc := get(t, o.authorizeURL(func(v url.Values) { v.Set("response_type", "token") })); loc.Query().Get("error") != "unauthorized_client" {
		t.Errorf("implicit: %v, want unauthorized_client", loc)
	}
	// request_uri is refused, not ignored.
	if status, _ := get(t, o.authorizeURL(func(v url.Values) { v.Set("request_uri", "https://evil.example.com/r") })); status != http.StatusBadRequest {
		t.Errorf("request_uri: status %d, want 400", status)
	}
	// A wrong redirect URI or Client is never redirected to.
	for name, mutate := range map[string]func(url.Values){
		"trailing slash": func(v url.Values) { v.Set("redirect_uri", "http://localhost:3000/callback/") },
		"other port":     func(v url.Values) { v.Set("redirect_uri", "http://localhost:3001/callback") },
		"unknown client": func(v url.Values) { v.Set("client_id", "nobody") },
	} {
		if status, loc := get(t, o.authorizeURL(mutate)); status == http.StatusFound {
			t.Errorf("%s: redirected to %v", name, loc)
		}
	}
	// Scopes the Client is not registered for are dropped, not granted.
	_, loc := get(t, o.authorizeURL(func(v url.Values) { v.Set("scope", "openid email profile") }))
	ar, err := o.storage.AuthRequestByID(context.Background(), loc.Query().Get("authRequest"))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(ar.GetScopes(), " "); got != "openid email" {
		t.Errorf("scopes = %q, want only the allowed ones", got)
	}
}

func TestErrorsDoNotLeakInternals(t *testing.T) {
	o := newTestOP(t)
	// An unknown request ID on the callback: a fixed message, nothing from
	// our code or Redis.
	resp, err := http.Get(o.server.URL + callbackPath + "?id=nope")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if strings.Contains(string(body), "oidcprovider") || strings.Contains(strings.ToLower(string(body)), "redis") {
		t.Errorf("callback body leaks internals: %q", body)
	}
	if !strings.Contains(string(body), "unknown or expired") {
		t.Errorf("callback body = %q", body)
	}
}

func TestDiscoveryAndJWKS(t *testing.T) {
	o := newTestOP(t)
	for _, p := range []string{DiscoveryPath, ASMetadataPath} {
		resp, err := http.Get(o.server.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		var d map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&d)
		_ = resp.Body.Close()
		if d["issuer"] != o.server.URL || d["authorization_endpoint"] != o.server.URL+AuthorizePath || d["jwks_uri"] != o.server.URL+JWKSPath {
			t.Errorf("%s endpoints: %v", p, d)
		}
		if rt, _ := json.Marshal(d["response_types_supported"]); string(rt) != `["code"]` {
			t.Errorf("%s response types %s", p, rt)
		}
		if gt, _ := json.Marshal(d["grant_types_supported"]); string(gt) != `["authorization_code","refresh_token","client_credentials"]` {
			t.Errorf("%s grant types %s", p, gt)
		}
		if pk, _ := json.Marshal(d["code_challenge_methods_supported"]); string(pk) != `["S256"]` || d["request_uri_parameter_supported"] != false {
			t.Errorf("%s PKCE %s, request_uri %v", p, pk, d["request_uri_parameter_supported"])
		}
		if methods, _ := json.Marshal(d["introspection_endpoint_auth_methods_supported"]); d["introspection_endpoint"] != o.server.URL+IntrospectPath ||
			string(methods) != `["client_secret_basic","client_secret_post","private_key_jwt"]` {
			t.Errorf("%s introspection %v with %s", p, d["introspection_endpoint"], methods)
		}
		if d["revocation_endpoint"] != o.server.URL+RevokePath || d["end_session_endpoint"] != o.server.URL+LogoutPath {
			t.Errorf("%s revocation %v, end session %v", p, d["revocation_endpoint"], d["end_session_endpoint"])
		}
		if d["backchannel_logout_supported"] != true || d["backchannel_logout_session_supported"] != true {
			t.Errorf("%s back-channel logout %v, with sid %v", p, d["backchannel_logout_supported"], d["backchannel_logout_session_supported"])
		}
		if d["userinfo_endpoint"] != o.server.URL+UserinfoPath {
			t.Errorf("%s userinfo_endpoint = %v", p, d["userinfo_endpoint"])
		}
		if c, _ := json.Marshal(d["claims_supported"]); !strings.Contains(string(c), `"email_verified"`) || !strings.Contains(string(c), `"sid"`) {
			t.Errorf("%s claims_supported = %s", p, c)
		}
		if a, _ := json.Marshal(d["acr_values_supported"]); string(a) != `["urn:iam:acr:pwd","urn:iam:acr:mfa","urn:iam:acr:phr"]` {
			t.Errorf("%s acr_values_supported = %s", p, a)
		}
	}
	resp, err := http.Get(o.server.URL + JWKSPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var jwks struct {
		Keys []struct {
			Kid string `json:"kid"`
			D   string `json:"d"`
		} `json:"keys"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&jwks)
	if len(jwks.Keys) != 1 || jwks.Keys[0].Kid != o.signer.KeyID() || jwks.Keys[0].D != "" {
		t.Errorf("jwks = %+v", jwks)
	}
}
