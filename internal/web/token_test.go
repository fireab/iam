package web_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/oidcprovider"
	"github.com/fireab/iam/internal/tenancy"
	"github.com/fireab/iam/internal/token"
)

// RFC 7636 appendix B: this verifier matches the challenge start() sends.
const codeVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

var fastArgon2 = identity.Argon2Params{Memory: 8 * 1024, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32}

func (b *browser) clientID(_ *testing.T) string { return b.e.clientID }

// code runs authorize + login + callback and returns the code.
func (b *browser) code(t *testing.T, scope string) string {
	t.Helper()
	id := b.start(t, url.Values{"scope": {scope}})
	// A browser that is already signed in skips the forms (session reuse).
	ok := b.do(t, "GET", "/login?authRequest="+id, nil, nil)
	if ok.status == http.StatusOK {
		pw := b.toPassword(t, id, userEmail)
		ok = b.submitPassword(t, id, pw, userEmail, userPassword)
	}
	if ok.status != http.StatusSeeOther {
		t.Fatalf("login = %d", ok.status)
	}
	cb := b.do(t, "GET", ok.header.Get("Location"), nil, nil)
	loc, _ := url.Parse(cb.header.Get("Location"))
	code := loc.Query().Get("code")
	if code == "" {
		t.Fatalf("no code: %s", cb.header.Get("Location"))
	}
	return code
}

type tokenResponse struct {
	status       int
	cacheControl string
	Error        string `json:"error"`
	AccessToken  string `json:"access_token"`
	IDToken      string `json:"id_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	Scope        string `json:"scope"`
}

func (b *browser) token(t *testing.T, form url.Values) tokenResponse {
	t.Helper()
	tr, err := b.tokenAs(b.e.clientID, form)
	if err != nil {
		t.Fatal(err)
	}
	if tr.status == http.StatusOK && tr.cacheControl != "no-store" {
		t.Errorf("token response Cache-Control = %q", tr.cacheControl)
	}
	return tr
}

// tokenAs posts to the token endpoint as clientID. It never calls t.Fatal,
// so goroutines can use it.
func (b *browser) tokenAs(clientID string, form url.Values) (tokenResponse, error) {
	form.Set("client_id", clientID)
	req, _ := http.NewRequest("POST", b.e.srv.URL+oidcprovider.TokenPath, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := b.c.Do(req)
	if err != nil {
		return tokenResponse{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	var tr tokenResponse
	_ = json.NewDecoder(resp.Body).Decode(&tr)
	tr.status, tr.cacheControl = resp.StatusCode, resp.Header.Get("Cache-Control")
	return tr, nil
}

func (b *browser) exchange(t *testing.T, code string) tokenResponse {
	return b.token(t, url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirectURI}, "code_verifier": {codeVerifier},
	})
}

func (b *browser) refresh(t *testing.T, rt string) tokenResponse {
	return b.token(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}})
}

func (e *env) jwks(t *testing.T) jose.JSONWebKeySet {
	t.Helper()
	resp, err := e.srv.Client().Get(e.srv.URL + oidcprovider.JWKSPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var set jose.JSONWebKeySet
	if err := json.NewDecoder(resp.Body).Decode(&set); err != nil {
		t.Fatal(err)
	}
	return set
}

// verify checks a JWT against the published JWKS and returns its typ and
// claims.
func (e *env) verify(t *testing.T, raw string) (string, map[string]any) {
	t.Helper()
	tok, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	set := e.jwks(t)
	keys := set.Key(tok.Headers[0].KeyID)
	if len(keys) != 1 {
		t.Fatalf("kid %q not in JWKS", tok.Headers[0].KeyID)
	}
	var claims map[string]any
	if err := tok.Claims(keys[0].Key, &claims); err != nil {
		t.Fatalf("signature: %v", err)
	}
	typ, _ := tok.Headers[0].ExtraHeaders["typ"].(string)
	// docs/03 §7: every token carries tenant_id; any test that sees one
	// without it fails here.
	if s, _ := claims["tenant_id"].(string); !strings.HasPrefix(s, "ten_") {
		t.Fatalf("token (typ %q) without tenant_id: %v", typ, claims)
	}
	return typ, claims
}

func TestCodeExchange(t *testing.T) {
	e := newEnv(t, fastArgon2)
	b := e.browser(t)
	tr := b.exchange(t, b.code(t, "openid email offline_access"))
	if tr.status != http.StatusOK || tr.AccessToken == "" || tr.IDToken == "" || tr.RefreshToken == "" || tr.TokenType != "Bearer" {
		t.Fatalf("exchange = %+v", tr)
	}
	if tr.ExpiresIn < 500 || tr.ExpiresIn > 900 {
		t.Errorf("expires_in = %d, want about 10 minutes", tr.ExpiresIn)
	}
	sub := identity.Subject(e.acct.ID)

	// docs/03 §7, RFC 9068: typ at+jwt, an aud, scope, sid; verifies with JWKS.
	typ, at := e.verify(t, tr.AccessToken)
	if typ != "at+jwt" {
		t.Errorf("access token typ = %q, want at+jwt", typ)
	}
	if at["sub"] != sub || at["client_id"] != b.clientID(t) || at["aud"] == nil || at["jti"] == "" ||
		at["scope"] != "openid email offline_access" || at["sid"] == nil || at["auth_time"] == nil || at["iss"] != e.srv.URL {
		t.Errorf("access token claims = %v", at)
	}
	// ID token: audience = client_id, nonce, auth_time, amr, 5 minutes.
	idTyp, id := e.verify(t, tr.IDToken)
	if idTyp == "at+jwt" || id["aud"] != b.clientID(t) && !slices.Contains(toStrings(id["aud"]), b.clientID(t)) ||
		id["nonce"] != "n-1" || id["sub"] != sub || id["auth_time"] == nil || !slices.Contains(toStrings(id["amr"]), "pwd") {
		t.Errorf("id token (typ %q) claims = %v", idTyp, id)
	}
	if _, ok := id["client_id"]; ok || id["acr"] != "urn:iam:acr:pwd" || at["acr"] != "urn:iam:acr:pwd" {
		t.Errorf("id token client_id %v (want none), acr %v / access token acr %v (want urn:iam:acr:pwd)", id["client_id"], id["acr"], at["acr"])
	}
	if id["at_hash"] != token.AccessTokenHash(tr.AccessToken) {
		t.Errorf("id token at_hash %v does not match the returned access token", id["at_hash"])
	}
	if id["sid"] == nil || id["sid"] != at["sid"] {
		t.Errorf("id token sid %v, access token sid %v", id["sid"], at["sid"])
	}
	// tenant_id is mandatory in every access token (docs/03 §7, ADR 0003).
	if want := token.TenantClaim(e.tenantID); at["tenant_id"] != want || id["tenant_id"] != want {
		t.Errorf("tenant_id: access token %v, id token %v, want %s", at["tenant_id"], id["tenant_id"], want)
	}
	if exp, iat := id["exp"].(float64), id["iat"].(float64); exp-iat > 5*60+5 {
		t.Errorf("id token lifetime %v s, want 5 min", exp-iat)
	}
	if !strings.HasPrefix(tr.RefreshToken, "rt1.") {
		t.Errorf("refresh token format %q", tr.RefreshToken)
	}

	// Without offline_access there is no refresh token.
	plain := b.exchange(t, b.code(t, "openid email"))
	if plain.status != http.StatusOK || plain.RefreshToken != "" {
		t.Errorf("without offline_access: %+v", plain)
	}
}

func toStrings(v any) []string {
	var out []string
	if list, ok := v.([]any); ok {
		for _, x := range list {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
	}
	return out
}

func TestCodeExchangeRefusals(t *testing.T) {
	e := newEnv(t, fastArgon2)
	b := e.browser(t)

	code := b.code(t, "openid email")
	if r := b.token(t, url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirectURI},
		"code_verifier": {"wrong-verifier-wrong-verifier-wrong-verifier-x"}}); r.Error != "invalid_grant" {
		t.Errorf("wrong PKCE verifier: %d %q", r.status, r.Error)
	}
	// The failed attempt used the code up.
	if r := b.exchange(t, code); r.Error != "invalid_grant" {
		t.Errorf("code after a failed exchange: %d %q", r.status, r.Error)
	}

	code = b.code(t, "openid email")
	if r := b.token(t, url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirectURI + "/"},
		"code_verifier": {codeVerifier}}); r.Error != "invalid_grant" {
		t.Errorf("mismatched redirect_uri: %d %q", r.status, r.Error)
	}

	code = b.code(t, "openid email")
	if r := b.exchange(t, code); r.status != http.StatusOK {
		t.Fatalf("exchange: %+v", r)
	}
	if r := b.exchange(t, code); r.Error != "invalid_grant" {
		t.Errorf("reused code: %d %q", r.status, r.Error)
	}
	if r := b.token(t, url.Values{"grant_type": {"password"}, "username": {userEmail}, "password": {userPassword}}); r.status == http.StatusOK {
		t.Error("password grant accepted")
	}
}

func TestRefreshRotationAndReuse(t *testing.T) {
	e := newEnv(t, fastArgon2)
	b := e.browser(t)
	first := b.exchange(t, b.code(t, "openid email offline_access"))

	second := b.refresh(t, first.RefreshToken)
	if second.status != http.StatusOK || second.RefreshToken == "" || second.RefreshToken == first.RefreshToken {
		t.Fatalf("refresh = %+v", second)
	}
	if typ, at := e.verify(t, second.AccessToken); typ != "at+jwt" || at["sub"] != identity.Subject(e.acct.ID) ||
		at["tenant_id"] != token.TenantClaim(e.tenantID) {
		t.Errorf("refreshed access token typ %q claims %v", typ, at)
	}
	if _, id := e.verify(t, second.IDToken); id["sid"] == nil || id["auth_time"] == nil || id["at_hash"] != token.AccessTokenHash(second.AccessToken) ||
		id["tenant_id"] != token.TenantClaim(e.tenantID) {
		t.Errorf("refreshed id token claims %v", id)
	}
	third := b.refresh(t, second.RefreshToken)
	if third.status != http.StatusOK {
		t.Fatalf("second refresh = %+v", third)
	}

	// Another Client presenting this Grant's used token is refused before
	// anything happens: replay detection runs only after client binding.
	otherID := e.otherClient(t)
	if r, err := b.tokenAs(otherID, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {first.RefreshToken}}); err != nil || r.status == http.StatusOK {
		t.Fatalf("other client's refresh = %+v %v", r, err)
	}
	if r := b.refresh(t, third.RefreshToken); r.status != http.StatusOK {
		t.Fatalf("family revoked by another client's attempt: %+v", r)
	} else {
		third = r
	}

	// docs/04 F5: presenting a used token (after the concurrency leeway)
	// revokes the whole family, the Grant and the IAM Session.
	time.Sleep(2100 * time.Millisecond)
	if r := b.refresh(t, first.RefreshToken); r.Error != "invalid_grant" {
		t.Fatalf("reused token: %d %q", r.status, r.Error)
	}
	if r := b.refresh(t, third.RefreshToken); r.Error != "invalid_grant" {
		t.Errorf("newest token after reuse: %d %q, want the family revoked", r.status, r.Error)
	}
	ctx := context.Background()
	_ = e.d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		var grants, live, audits, events int
		_ = tx.QueryRow(ctx, `SELECT count(*) FROM grants WHERE account_id = $1 AND status = 'revoked' AND revoked_reason = 'refresh_token_reuse'`, e.acct.ID).Scan(&grants)
		_ = tx.QueryRow(ctx, `SELECT count(*) FROM refresh_tokens rt JOIN grants g ON g.id = rt.grant_id WHERE g.account_id = $1 AND rt.revoked_at IS NULL`, e.acct.ID).Scan(&live)
		_ = tx.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action = 'security.refresh_reuse_detected' AND subject_account_id = $1`, e.acct.ID).Scan(&audits)
		_ = tx.QueryRow(ctx, `SELECT count(*) FROM outbox_events WHERE type = 'security.refresh_reuse_detected'`).Scan(&events)
		if grants != 1 || live != 0 || audits != 1 || events != 1 {
			t.Errorf("revoked grants=%d live tokens=%d audit=%d outbox=%d", grants, live, audits, events)
		}
		var sessions int
		_ = tx.QueryRow(ctx, `SELECT count(*) FROM iam_sessions WHERE account_id = $1 AND status = 'revoked' AND revoked_reason = 'refresh_token_reuse'`, e.acct.ID).Scan(&sessions)
		if sessions != 1 {
			t.Errorf("%d revoked sessions, want 1", sessions)
		}
		var hashes int
		_ = tx.QueryRow(ctx, `SELECT count(*) FROM refresh_tokens WHERE strpos(encode(token_hash, 'escape'), $1) > 0`, first.RefreshToken).Scan(&hashes)
		if hashes != 0 {
			t.Error("a refresh token is stored in clear")
		}
		return nil
	})
	// The revoked session is not reused: the browser signs in again, and
	// the new session gets a new Grant.
	id := b.start(t, nil)
	if r := b.do(t, "GET", "/login?authRequest="+id, nil, nil); r.status != http.StatusOK {
		t.Fatalf("login after reuse revocation = %d, want the form", r.status)
	}
	if r := b.exchange(t, b.code(t, "openid email offline_access")); r.status != http.StatusOK {
		t.Fatalf("new login after revocation: %+v", r)
	}
}

func TestConcurrentRefreshOneWinner(t *testing.T) {
	e := newEnv(t, fastArgon2)
	b := e.browser(t)
	rt := b.exchange(t, b.code(t, "openid email offline_access")).RefreshToken

	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	var winner string
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := b.tokenAs(e.clientID, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}})
			if err != nil {
				t.Error(err)
				return
			}
			if r.status == http.StatusOK {
				mu.Lock()
				ok++
				winner = r.RefreshToken
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if ok != 1 {
		t.Fatalf("%d concurrent refreshes of one token succeeded, want exactly 1", ok)
	}
	// Losing a race is not a replay: nothing was revoked.
	if r := b.refresh(t, winner); r.status != http.StatusOK {
		t.Fatalf("winner's token after the race = %+v", r)
	}
	ctx := context.Background()
	_ = e.d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		var n int
		_ = tx.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action = 'security.refresh_reuse_detected'`).Scan(&n)
		if n != 0 {
			t.Errorf("%d reuse detections for a concurrent race", n)
		}
		return nil
	})
}

func TestTokenLatency(t *testing.T) {
	if testing.Short() || raceEnabled || os.Getenv("CI") != "" {
		t.Skip("timing test: run with make perf (no race detector, idle machine)")
	}
	e := newEnv(t, fastArgon2)
	b := e.browser(t)
	rt := b.exchange(t, b.code(t, "openid email offline_access")).RefreshToken
	var took []time.Duration
	for range 100 {
		start := time.Now()
		r := b.refresh(t, rt)
		took = append(took, time.Since(start))
		if r.status != http.StatusOK {
			t.Fatalf("refresh = %+v", r)
		}
		rt = r.RefreshToken
	}
	slices.Sort(took)
	p50, p99 := took[49], took[98]
	t.Logf("refresh token request: p50 %v, p99 %v", p50, p99)
	if p99 > 50*time.Millisecond {
		t.Errorf("p99 %v, want < 50 ms", p99)
	}
}

// otherClient registers a second public Client in the test Tenant.
func (e *env) otherClient(t *testing.T) string {
	t.Helper()
	id, _ := e.newClient(t, clients.TypePublic, clients.AuthNone)
	return id
}

// newClient registers another Client of the login Tenant and returns its
// ID and secret (empty unless it has one).
func (e *env) newClient(t *testing.T, typ clients.Type, method clients.AuthMethod) (id, secret string) {
	t.Helper()
	ctx := context.Background()
	id = "other-" + uuid.NewString()[:8]
	err := e.d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		ten, err := tenancy.GetBySlug(ctx, tx, "login")
		if err != nil {
			return err
		}
		_, secret, err = clients.Create(ctx, tx, clients.NewClient{
			ClientID: id, Name: "Other", Type: typ, AuthMethod: method, OwnerTenantID: &ten.ID,
			Development: true, FirstParty: true, RedirectURIs: []string{redirectURI}, AllowedScopes: []string{"openid", "offline_access"},
		}, audit.Actor{Type: audit.ActorSystem})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return id, secret
}

// TestClientSecretTransport holds each secret Client to its registered
// method (docs/08 §1.7): client_secret_post in the urlencoded form body,
// client_secret_basic in the Basic header, nothing else.
func TestClientSecretTransport(t *testing.T) {
	e := newEnv(t, fastArgon2)
	b := e.browser(t)
	postID, postSecret := e.newClient(t, clients.TypeConfidential, clients.AuthClientSecretPost)
	basicID, basicSecret := e.newClient(t, clients.TypeConfidential, clients.AuthClientSecretBasic)
	send := func(body io.Reader, contentType string, basic *[2]string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest("POST", e.srv.URL+oidcprovider.TokenPath, body)
		req.Header.Set("Content-Type", contentType)
		if basic != nil {
			req.SetBasicAuth(url.QueryEscape(basic[0]), url.QueryEscape(basic[1]))
		}
		resp, err := b.c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		var e struct{ Error string }
		_ = json.NewDecoder(resp.Body).Decode(&e)
		return resp.StatusCode, e.Error
	}
	form := func(extra url.Values) io.Reader {
		v := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"rt1.nope"}}
		for k, x := range extra {
			v[k] = x
		}
		return strings.NewReader(v.Encode())
	}
	const urlencoded = "application/x-www-form-urlencoded"
	// Authenticated: the refresh token is then what fails (invalid_grant).
	authenticated := func(name string, status int, code string) {
		t.Helper()
		if status != http.StatusBadRequest || code != "invalid_grant" {
			t.Errorf("%s = %d %s, want 400 invalid_grant (client authenticated)", name, status, code)
		}
	}
	refused := func(name string, status int, code string) {
		t.Helper()
		if code == "invalid_grant" || status < 400 {
			t.Errorf("%s = %d %s, want the client refused", name, status, code)
		}
	}
	s1, c1 := send(form(url.Values{"client_id": {postID}, "client_secret": {postSecret}}), urlencoded, nil)
	authenticated("post client, secret in the form", s1, c1)
	s2, c2 := send(form(nil), urlencoded, &[2]string{basicID, basicSecret})
	authenticated("basic client, Basic header", s2, c2)
	// The wrong place is refused.
	s3, c3 := send(form(nil), urlencoded, &[2]string{postID, postSecret})
	refused("post client, Basic header", s3, c3)
	s4, c4 := send(form(url.Values{"client_id": {basicID}, "client_secret": {basicSecret}}), urlencoded, nil)
	refused("basic client, secret in the form", s4, c4)
	// A multipart body is not a token request form.
	var mp bytes.Buffer
	w := multipart.NewWriter(&mp)
	for k, v := range map[string]string{"grant_type": "refresh_token", "refresh_token": "rt1.nope", "client_id": postID, "client_secret": postSecret} {
		_ = w.WriteField(k, v)
	}
	_ = w.Close()
	s5, c5 := send(&mp, w.FormDataContentType(), nil)
	refused("multipart body", s5, c5)
}
