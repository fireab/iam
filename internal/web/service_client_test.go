package web_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/httpapi"
	"github.com/fireab/iam/internal/httpapi/apigen"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/isolation/isolationtest"
	"github.com/fireab/iam/internal/oidcprovider"
	"github.com/fireab/iam/internal/onboarding"
	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/tenancy"
	"github.com/fireab/iam/internal/token"
)

// backend is a Client that authenticates with private_key_jwt.
type backend struct {
	e      *env
	client clients.Client
	key    *ecdsa.PrivateKey
}

// newBackend registers a private_key_jwt Client of the Tenant; change turns
// the default, a Service Client with users:read and users:create, into
// another.
func (e *env) newBackend(t *testing.T, tenantID uuid.UUID, change func(*clients.NewClient)) backend {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := json.Marshal(jose.JSONWebKey{Key: &key.PublicKey, KeyID: "k1", Algorithm: "ES256"})
	if err != nil {
		t.Fatal(err)
	}
	in := clients.NewClient{
		ClientID: "svc-" + uuid.NewString()[:8], Name: "Backend", Type: clients.TypeService, AuthMethod: clients.AuthPrivateKeyJWT,
		OwnerTenantID: &tenantID, Keys: []json.RawMessage{pub},
		Service: &clients.ServiceSettings{APIScopes: []string{"users:read", "users:create"}},
	}
	if change != nil {
		change(&in)
	}
	s := backend{e: e, key: key}
	ctx := context.Background()
	if err := e.d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error { // first_party needs it
		var err error
		s.client, _, err = clients.Create(ctx, tx, in, system)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return s
}

// assertion signs a client assertion; change edits its claims.
func (s backend) assertion(t *testing.T, change func(*jwt.Claims)) string {
	t.Helper()
	return signAssertion(t, s.key, "k1", s.client.ClientID, s.e.srv.URL+oidcprovider.TokenPath, change)
}

func signAssertion(t *testing.T, key *ecdsa.PrivateKey, kid, id, aud string, change func(*jwt.Claims)) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: key, KeyID: kid}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := jwt.Claims{Issuer: id, Subject: id, Audience: jwt.Audience{aud}, ID: uuid.NewString(), Expiry: jwt.NewNumericDate(time.Now().Add(time.Minute))}
	if change != nil {
		change(&c)
	}
	raw, err := jwt.Signed(signer).Claims(c).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func withAssertion(form url.Values, assertion string) url.Values {
	out := maps.Clone(form)
	out.Set("client_assertion", assertion)
	out.Set("client_assertion_type", clients.AssertionType)
	return out
}

func grantForm(scope string) url.Values {
	return url.Values{"grant_type": {"client_credentials"}, "scope": {scope}}
}

// token gets an access token with the scope.
func (s backend) token(t *testing.T, scope string) string {
	t.Helper()
	status, body, h := s.e.sendForm(t, http.MethodPost, oidcprovider.TokenPath, withAssertion(grantForm(scope), s.assertion(t, nil)))
	at, _ := body["access_token"].(string)
	if status != http.StatusOK || at == "" || body["token_type"] != "Bearer" || body["scope"] != scope || h.Get("Cache-Control") != "no-store" {
		t.Fatalf("token = %d %v %v", status, body, h)
	}
	if len(body) != 4 { // no refresh or ID token
		t.Errorf("token response has more than it should: %v", slices.Collect(maps.Keys(body)))
	}
	return at
}

// wantRefused posts the form to the token endpoint and wants the error.
func (e *env) wantRefused(t *testing.T, name string, form url.Values, status int, code string, change ...func(*http.Request)) {
	t.Helper()
	got, body, _ := e.sendForm(t, http.MethodPost, oidcprovider.TokenPath, form, change...)
	if got != status || body["error"] != code || body["access_token"] != nil {
		t.Errorf("%s = %d %v, want %d %s", name, got, body, status, code)
	}
}

// memberAPI serves GET /members/{mem} as its ticket will: a lookup in the
// caller's Tenant.
type memberAPI struct {
	apigen.StrictServerInterface
	pool *db.Pool
}

type memberFound struct{ id string }

func (m memberFound) VisitGetMemberResponse(w http.ResponseWriter) error {
	w.WriteHeader(http.StatusOK)
	_, err := w.Write([]byte(m.id))
	return err
}

func (a memberAPI) GetMember(ctx context.Context, r apigen.GetMemberRequestObject) (apigen.GetMemberResponseObject, error) {
	var found bool
	err := httpapi.InTenant(ctx, a.pool, func(tx pgx.Tx) error {
		// No tenant_id in the query on purpose: the transaction's scope is
		// what keeps other Tenants out.
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM memberships WHERE 'mem_' || id = $1)`, r.Mem).Scan(&found)
	})
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, httpapi.ErrNotFound
	}
	return memberFound{r.Mem}, nil
}

// api is the Management API with GET and DELETE /members/{mem} served.
func (e *env) api(t *testing.T) http.Handler {
	t.Helper()
	ops, err := httpapi.ContractOperations()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"GET /api/v1/members/{mem}", "DELETE /api/v1/members/{mem}"} {
		op := ops[name]
		op.Served = true
		ops[name] = op
	}
	h, err := httpapi.NewHandler(httpapi.Config{Issuer: e.srv.URL, Verify: e.provider.VerifyServiceToken, Operations: ops,
		Server:      memberAPI{StrictServerInterface: &httpapi.Server{Onboarding: onboarding.New(e.d.Pool, e.passwords, e.contact.Sends)}, pool: e.d.Pool},
		Idempotency: httpapi.NewIdempotency(e.d.Pool, e.keyring),
		Session:     e.login.RequestSession, CSRF: e.login.CheckAPICSRF,
	})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func bearer(tok string) http.Header { return http.Header{"Authorization": {"Bearer " + tok}} }

// callAPI returns the status of a Management API call.
func callAPI(t *testing.T, h http.Handler, method, path, tok string) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, path, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	req.Header = bearer(tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func (e *env) memberID(t *testing.T, tenantID, accountID uuid.UUID) string {
	t.Helper()
	var id uuid.UUID
	e.inTenantID(t, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		m, err := tenancy.GetMembership(ctx, tx, tenantID, accountID)
		id = m.ID
		return err
	})
	return "mem_" + id.String()
}

// newTenant creates another Tenant with one Member.
func (e *env) newTenant(t *testing.T, slug string) (tenantID uuid.UUID, member string) {
	t.Helper()
	acc := e.newAccount(t, slug+"@example.com")
	ctx := context.Background()
	if err := e.d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		ten, err := tenancy.CreateTenant(ctx, tx, slug, "Tenant "+slug, system)
		tenantID = ten.ID
		if err != nil {
			return err
		}
		return addMember(ctx, tx, ten.ID, acc)
	}); err != nil {
		t.Fatal(err)
	}
	return tenantID, e.memberID(t, tenantID, acc)
}

// TestIsolationServiceClient is F6 end to end: an assertion gives a token
// for the Service Client's Tenant, which opens that Tenant's Members on the
// Management API and nothing of another's.
func TestIsolationServiceClient(t *testing.T) {
	e := newEnv(t, fastArgon2)
	h := e.api(t)
	own := e.memberID(t, e.tenantID, e.acct.ID)
	otherTenant, foreign := e.newTenant(t, "other")
	svc := e.newBackend(t, e.tenantID, nil)
	at := svc.token(t, "users:read")

	if status, body := callAPI(t, h, "GET", "/api/v1/members/"+own, at); status != 200 || body != own {
		t.Fatalf("own Member = %d %s", status, body)
	}
	isolationtest.ExpectNotFound(t, h, []string{foreign, otherTenant.String()}, isolationtest.Request{
		Method: "GET", Path: "/api/v1/members/" + foreign, Header: bearer(at),
	}, isolationtest.Request{
		Method: "GET", Path: "/api/v1/members/" + foreign + "?tenant_id=" + token.TenantClaim(otherTenant), Header: bearer(at),
	})
	// The other Tenant's Service Client sees exactly the reverse.
	theirs := e.newBackend(t, otherTenant, nil).token(t, "users:read")
	if status, _ := callAPI(t, h, "GET", "/api/v1/members/"+foreign, theirs); status != 200 {
		t.Errorf("the other Tenant's own Member = %d", status)
	}
	isolationtest.ExpectNotFound(t, h, []string{own}, isolationtest.Request{Method: "GET", Path: "/api/v1/members/" + own, Header: bearer(theirs)})

	// The scope that was not asked for is missing, though the Client may have it.
	status, body := callAPI(t, h, "GET", "/api/v1/members/"+own, svc.token(t, "users:create"))
	if status != 403 || !strings.Contains(body, "/errors/insufficient_scope") {
		t.Errorf("scope not asked for = %d %s", status, body)
	}
	if status, _ := callAPI(t, h, "DELETE", "/api/v1/members/"+own, at); status != 403 {
		t.Errorf("an operation of another scope = %d", status)
	}
}

// TestTokenMatrixServiceClient: the exact claims of a Service Client's token
// (docs/03 §7).
func TestTokenMatrixServiceClient(t *testing.T) {
	e := newEnv(t, fastArgon2)
	svc := e.newBackend(t, e.tenantID, nil)
	typ, claims := e.verify(t, svc.token(t, "users:create users:read"))
	id := svc.client.ClientID
	want := map[string]any{
		"iss": e.srv.URL, "sub": id, "client_id": id, "tenant_id": token.TenantClaim(e.tenantID), "scope": "users:create users:read",
	}
	for k, v := range want {
		if claims[k] != v {
			t.Errorf("%s = %v, want %v", k, claims[k], v)
		}
	}
	if aud := toStrings(claims["aud"]); typ != token.TypeAccessToken || !slices.Equal(aud, []string{e.srv.URL}) {
		t.Errorf("typ %q, aud %v", typ, aud)
	}
	exp, _ := claims["exp"].(float64)
	iat, _ := claims["iat"].(float64)
	if exp-iat != 600 || claims["nbf"] != claims["iat"] || claims["jti"] == "" {
		t.Errorf("exp-iat = %v, nbf %v, jti %v", exp-iat, claims["nbf"], claims["jti"])
	}
	if got := slices.Sorted(maps.Keys(claims)); !slices.Equal(got, []string{"aud", "client_id", "exp", "iat", "iss", "jti", "nbf", "scope", "sub", "tenant_id"}) {
		t.Errorf("claims = %v", got)
	}
	var n int
	e.inTenant(t, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action = 'token.issued' AND actor_type = 'service_client'
			AND actor_id = $1 AND tenant_id = $2 AND details->>'jti' = $3`, svc.client.ID, e.tenantID, claims["jti"]).Scan(&n)
	})
	if n != 1 {
		t.Errorf("%d audit events for the token", n)
	}
}

func TestClientCredentialsRefusals(t *testing.T) {
	e := newEnv(t, fastArgon2)
	svc := e.newBackend(t, e.tenantID, nil)
	form := grantForm("users:read")
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	id, endpoint := svc.client.ClientID, e.srv.URL+oidcprovider.TokenPath
	hour := jwt.NewNumericDate(time.Now().Add(time.Hour))

	for name, assertion := range map[string]string{
		"wrong aud":      svc.assertion(t, func(c *jwt.Claims) { c.Audience = jwt.Audience{"https://other.example.com/oauth/token"} }),
		"two aud":        svc.assertion(t, func(c *jwt.Claims) { c.Audience = append(c.Audience, "https://other.example.com") }),
		"exp too far":    svc.assertion(t, func(c *jwt.Claims) { c.Expiry = hour }),
		"expired":        svc.assertion(t, func(c *jwt.Claims) { c.Expiry = jwt.NewNumericDate(time.Now().Add(-time.Minute)) }),
		"no exp":         svc.assertion(t, func(c *jwt.Claims) { c.Expiry = nil }),
		"no jti":         svc.assertion(t, func(c *jwt.Claims) { c.ID = "" }),
		"another iss":    svc.assertion(t, func(c *jwt.Claims) { c.Issuer = "someone" }),
		"unknown Client": svc.assertion(t, func(c *jwt.Claims) { c.Issuer, c.Subject = "nobody", "nobody" }),
		"unknown kid":    signAssertion(t, svc.key, "k2", id, endpoint, nil),
		"another key":    signAssertion(t, other, "k1", id, endpoint, nil),
		"not a JWT":      "x.y.z",
	} {
		e.wantRefused(t, name, withAssertion(form, assertion), 401, "invalid_client")
	}
	used := withAssertion(form, svc.assertion(t, nil))
	if status, _, _ := e.sendForm(t, http.MethodPost, oidcprovider.TokenPath, used); status != 200 {
		t.Fatalf("first use = %d", status)
	}
	e.wantRefused(t, "replayed jti", used, 401, "invalid_client")
	e.wantRefused(t, "no authentication", url.Values{"grant_type": {"client_credentials"}, "client_id": {id}, "scope": {"users:read"}}, 401, "invalid_client")
	e.wantRefused(t, "two methods", withAssertion(form, svc.assertion(t, nil)), 400, "invalid_request",
		func(r *http.Request) { r.SetBasicAuth(id, "x") })

	unreadable := grantForm("users:read").Encode() + "&x=%zz"
	e.wantRefused(t, "unreadable body", nil, 400, "invalid_request", func(r *http.Request) {
		r.Body, r.ContentLength = io.NopCloser(strings.NewReader(unreadable)), int64(len(unreadable))
	})
	tooLarge := grantForm("users:read")
	tooLarge.Set("x", strings.Repeat("x", 65<<10))
	e.wantRefused(t, "too large", withAssertion(tooLarge, svc.assertion(t, nil)), 400, "invalid_request")

	for _, scope := range []string{"", "users:read users:update", "platform:tenants", "openid", "nonsense"} {
		e.wantRefused(t, "scope "+scope, withAssertion(grantForm(scope), svc.assertion(t, nil)), 400, "invalid_scope")
	}
	// Other Clients have no client_credentials.
	postID, secret := e.newClient(t, clients.TypeConfidential, clients.AuthClientSecretPost)
	asPost := url.Values{"client_id": {postID}, "client_secret": {secret}}
	for k, v := range grantForm("users:read") {
		asPost[k] = v
	}
	e.wantRefused(t, "confidential Client", asPost, 400, "unauthorized_client")
	asPublic := grantForm("users:read")
	asPublic.Set("client_id", e.clientID)
	e.wantRefused(t, "public Client", asPublic, 400, "unauthorized_client")
	// A Service Client has nothing else.
	for _, f := range []url.Values{
		{"grant_type": {"refresh_token"}, "refresh_token": {"rt1.x.y"}},
		{"grant_type": {"authorization_code"}, "code": {"x"}, "redirect_uri": {redirectURI}},
	} {
		status, body, _ := e.sendForm(t, http.MethodPost, oidcprovider.TokenPath, withAssertion(f, svc.assertion(t, nil)))
		if status == 200 || body["access_token"] != nil {
			t.Errorf("%s = %d %v", f.Get("grant_type"), status, body)
		}
	}
	// The grant in the query string is not read.
	e.wantTokenPathRefused(t, "?grant_type=client_credentials&scope=users:read", withAssertion(url.Values{}, svc.assertion(t, nil)))
}

func (e *env) wantTokenPathRefused(t *testing.T, query string, form url.Values) {
	t.Helper()
	if status, body, _ := e.sendForm(t, http.MethodPost, oidcprovider.TokenPath+query, form); status == 200 || body["access_token"] != nil {
		t.Errorf("%s = %d %v", query, status, body)
	}
}

// TestServiceClientSecret: client_secret_basic works, in the header only.
func TestServiceClientSecret(t *testing.T) {
	e := newEnv(t, fastArgon2)
	var id, secret string
	e.inTenant(t, func(ctx context.Context, tx pgx.Tx) error {
		c, s, err := clients.Create(ctx, tx, clients.NewClient{
			Name: "Cron", Type: clients.TypeService, AuthMethod: clients.AuthClientSecretBasic, OwnerTenantID: &e.tenantID,
			Service: &clients.ServiceSettings{APIScopes: []string{"audit:read"}},
		}, system)
		id, secret = c.ClientID, s
		return err
	})
	basic := func(secret string) func(*http.Request) { return func(r *http.Request) { r.SetBasicAuth(id, secret) } }
	if status, body, _ := e.sendForm(t, http.MethodPost, oidcprovider.TokenPath, grantForm("audit:read"), basic(secret)); status != 200 {
		t.Fatalf("Basic = %d %v", status, body)
	}
	e.wantRefused(t, "wrong secret", grantForm("audit:read"), 401, "invalid_client", basic("nope"))
	inForm := grantForm("audit:read")
	inForm.Set("client_id", id)
	inForm.Set("client_secret", secret)
	e.wantRefused(t, "secret in the form", inForm, 401, "invalid_client")
}

// TestServiceTokenIsOnlyForTheAPI: a Service Client's token opens nothing
// else, and nobody else's token opens the API.
func TestServiceTokenIsOnlyForTheAPI(t *testing.T) {
	e := newEnv(t, fastArgon2)
	h := e.api(t)
	path := "/api/v1/members/" + e.memberID(t, e.tenantID, e.acct.ID)
	svc := e.newBackend(t, e.tenantID, nil)
	at := svc.token(t, "users:read")
	_, claims := e.verify(t, at)

	b := e.browser(t)
	if status, _, _ := b.userinfo(t, http.MethodGet, at); status != 401 {
		t.Errorf("userinfo with a Service Client's token = %d", status)
	}
	a := e.newAPI(t, true, false)
	if a.active(t, at) {
		t.Error("introspection reports a Service Client's token to another Client")
	}
	user := a.signIn(t, b)
	forged := func(typ string, change map[string]any) string {
		c := maps.Clone(claims)
		maps.Copy(c, change)
		return e.mint(t, typ, c)
	}
	otherTenant, _ := e.newTenant(t, "other")
	for name, tok := range map[string]string{
		"an Account's access token": user.AccessToken,
		"an ID token":               user.IDToken,
		"typ JWT":                   forged(token.TypeJWT, nil),
		"with a sid":                forged(token.TypeAccessToken, map[string]any{"sid": uuid.NewString()}),
		"an Account's sub":          forged(token.TypeAccessToken, map[string]any{"sub": identity.Subject(e.acct.ID)}),
		"another Tenant":            forged(token.TypeAccessToken, map[string]any{"tenant_id": token.TenantClaim(otherTenant)}),
		"another aud":               forged(token.TypeAccessToken, map[string]any{"aud": []string{"https://api.example.com"}}),
		"one aud too many":          forged(token.TypeAccessToken, map[string]any{"aud": []string{e.srv.URL, "https://api.example.com"}}),
		"another issuer":            forged(token.TypeAccessToken, map[string]any{"iss": "https://other.example.com"}),
		"expired":                   forged(token.TypeAccessToken, map[string]any{"exp": time.Now().Add(-time.Minute).Unix()}),
		"a sign-in Client":          forged(token.TypeAccessToken, map[string]any{"sub": e.clientID, "client_id": e.clientID}),
	} {
		if status, body := callAPI(t, h, "GET", path, tok); status != 401 {
			t.Errorf("%s = %d %s", name, status, body)
		}
	}
	if status, _ := callAPI(t, h, "GET", path, forged(token.TypeAccessToken, nil)); status != 200 {
		t.Errorf("control = %d", status) // the forgeries fail for their one change
	}
}

// TestServiceClientChangesCountAtOnce: tokens already issued stop working,
// and no new one is issued.
func TestServiceClientChangesCountAtOnce(t *testing.T) {
	for name, c := range map[string]struct {
		sql    string
		tenant bool
		api    int // the API's answer to the token from before
		status int // the token endpoint's
		code   string
	}{
		"Client disabled":  {sql: `UPDATE clients SET enabled = false WHERE id = $1`, api: 401, status: 401, code: "invalid_client"},
		"scope taken away": {sql: `UPDATE service_client_settings SET api_scopes = '{users:create}' WHERE client_id = $1`, api: 403, status: 400, code: "invalid_scope"},
		"Tenant suspended": {sql: `UPDATE tenants SET status = 'suspended' WHERE id = $1`, tenant: true, api: 401, status: 400, code: "unauthorized_client"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, fastArgon2)
			h := e.api(t)
			path := "/api/v1/members/" + e.memberID(t, e.tenantID, e.acct.ID)
			svc := e.newBackend(t, e.tenantID, nil)
			at := svc.token(t, "users:read")
			if status, _ := callAPI(t, h, "GET", path, at); status != 200 {
				t.Fatalf("before = %d", status)
			}
			id := svc.client.ID
			if c.tenant {
				id = e.tenantID
			}
			e.exec(t, c.sql, id)
			if status, _ := callAPI(t, h, "GET", path, at); status != c.api {
				t.Errorf("token from before = %d, want %d", status, c.api)
			}
			e.wantRefused(t, "new token", withAssertion(grantForm("users:read"), svc.assertion(t, nil)), c.status, c.code)
		})
	}
}

// TestAPIFailsClosed: when the state cannot be read the API answers 500,
// not a refusal or an answer.
func TestAPIFailsClosed(t *testing.T) {
	e := newEnv(t, fastArgon2)
	svc := e.newBackend(t, e.tenantID, nil)
	at := svc.token(t, "users:read")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := e.provider.VerifyServiceToken(ctx, at); err == nil || errors.Is(err, oidcprovider.ErrTokenRefused) {
		t.Errorf("without a database: %v", err)
	}
}

// TestAssertionOnSignInGrants: a Confidential Client's assertion follows the
// same rules at the code exchange, the refresh and the revocation as at
// client_credentials (docs/08 §1.7).
func TestAssertionOnSignInGrants(t *testing.T) {
	e := newEnv(t, fastArgon2)
	web := e.newBackend(t, e.tenantID, func(c *clients.NewClient) {
		c.Type, c.Service, c.Development, c.FirstParty = clients.TypeConfidential, nil, true, true
		c.RedirectURIs, c.AllowedScopes = []string{redirectURI}, []string{"openid", "offline_access"}
	})
	b := e.browser(t).as(web.client.ClientID)
	post := func(path string, form url.Values) (int, map[string]any) {
		t.Helper()
		status, body, _ := e.sendForm(t, http.MethodPost, path, form)
		return status, body
	}
	exchange := func() url.Values {
		return url.Values{"grant_type": {"authorization_code"}, "code": {b.code(t, "openid offline_access")}, "redirect_uri": {redirectURI}, "code_verifier": {codeVerifier}}
	}
	used := web.assertion(t, nil)
	status, body := post(oidcprovider.TokenPath, withAssertion(exchange(), used))
	rt, _ := body["refresh_token"].(string)
	if status != 200 || rt == "" {
		t.Fatalf("code exchange = %d %v", status, body)
	}
	refresh := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}

	// Refused before the code or refresh token is looked at.
	e.wantRefused(t, "replayed assertion, code", withAssertion(exchange(), used), 401, "invalid_client")
	e.wantRefused(t, "replayed assertion, refresh", withAssertion(refresh, used), 401, "invalid_client")
	e.wantRefused(t, "assertion valid for an hour", withAssertion(refresh, web.assertion(t, func(c *jwt.Claims) {
		c.Expiry = jwt.NewNumericDate(time.Now().Add(time.Hour))
	})), 401, "invalid_client")
	// What the handler passes on inside is no credential from outside.
	fake := maps.Clone(refresh)
	fake.Set("client_id", web.client.ClientID)
	fake.Set("client_secret", "asserted")
	e.wantRefused(t, "the internal secret", fake, 401, "invalid_client")
	// In the query string it is no credential at all.
	q := url.Values{"client_assertion": {web.assertion(t, nil)}, "client_assertion_type": {clients.AssertionType}}
	e.wantTokenPathRefused(t, "?"+q.Encode(), refresh)

	// Empty parameters are no assertion: they prove nothing, and do not get
	// in the way of another method.
	empty := withAssertion(refresh, "")
	empty.Set("client_assertion_type", "")
	empty.Set("client_id", web.client.ClientID)
	e.wantRefused(t, "empty assertion", empty, 401, "invalid_client")
	basicID, secret := e.newClient(t, clients.TypeConfidential, clients.AuthClientSecretBasic)
	empty.Del("client_id")
	e.wantRefused(t, "Basic beside an empty assertion", empty, 400, "invalid_grant", func(r *http.Request) { r.SetBasicAuth(basicID, secret) })

	for _, aud := range []string{e.srv.URL, e.srv.URL + oidcprovider.TokenPath} {
		status, body = post(oidcprovider.TokenPath, withAssertion(refresh, web.assertion(t, func(c *jwt.Claims) { c.Audience = jwt.Audience{aud} })))
		rt, _ = body["refresh_token"].(string)
		if status != 200 || rt == "" {
			t.Fatalf("refresh, aud %s = %d %v", aud, status, body)
		}
		refresh.Set("refresh_token", rt)
	}

	revoke := url.Values{"token": {rt}}
	if status, body := post(oidcprovider.RevokePath, withAssertion(revoke, used)); status != 401 || body["error"] != "invalid_client" {
		t.Errorf("revoke with a replayed assertion = %d %v", status, body)
	}
	resp, err := e.srv.Client().PostForm(e.srv.URL+oidcprovider.RevokePath, withAssertion(revoke, web.assertion(t, nil)))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Errorf("revoke = %d", resp.StatusCode)
	}
	e.wantRefused(t, "refresh after the revocation", withAssertion(refresh, web.assertion(t, nil)), 400, "invalid_grant")
}
