package web_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/oidcprovider"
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
	Error        string `json:"error"`
	AccessToken  string `json:"access_token"`
	IDToken      string `json:"id_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
}

func (b *browser) token(t *testing.T, form url.Values) tokenResponse {
	t.Helper()
	form.Set("client_id", b.clientID(t))
	r := b.do(t, "POST", oidcprovider.TokenPath, form, func(r *http.Request) { r.Header.Del("Origin") })
	var tr tokenResponse
	_ = json.Unmarshal([]byte(r.body), &tr)
	tr.status = r.status
	if r.status == http.StatusOK && r.header.Get("Cache-Control") != "no-store" {
		t.Errorf("token response Cache-Control = %q", r.header.Get("Cache-Control"))
	}
	return tr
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
	if typ, at := e.verify(t, second.AccessToken); typ != "at+jwt" || at["sub"] != identity.Subject(e.acct.ID) {
		t.Errorf("refreshed access token typ %q claims %v", typ, at)
	}
	third := b.refresh(t, second.RefreshToken)
	if third.status != http.StatusOK {
		t.Fatalf("second refresh = %+v", third)
	}

	// docs/04 F5: presenting a used token revokes the whole family.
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
		var hashes int
		_ = tx.QueryRow(ctx, `SELECT count(*) FROM refresh_tokens WHERE strpos(encode(token_hash, 'escape'), $1) > 0`, first.RefreshToken).Scan(&hashes)
		if hashes != 0 {
			t.Error("a refresh token is stored in clear")
		}
		return nil
	})
}

func TestConcurrentRefreshOneWinner(t *testing.T) {
	e := newEnv(t, fastArgon2)
	b := e.browser(t)
	rt := b.exchange(t, b.code(t, "openid email offline_access")).RefreshToken

	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if r := b.refresh(t, rt); r.status == http.StatusOK {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if ok != 1 {
		t.Fatalf("%d concurrent refreshes of one token succeeded, want exactly 1", ok)
	}
}

func TestTokenLatency(t *testing.T) {
	if testing.Short() {
		t.Skip("timing test")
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
