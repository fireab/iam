package web_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/oidcprovider"
	"github.com/fireab/iam/internal/token"
)

func (b *browser) userinfo(t *testing.T, method, accessToken string) (int, map[string]any, http.Header) {
	t.Helper()
	var req *http.Request
	if method == http.MethodPost {
		req, _ = http.NewRequest(method, b.e.srv.URL+oidcprovider.UserinfoPath, strings.NewReader(url.Values{"access_token": {accessToken}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		req, _ = http.NewRequest(method, b.e.srv.URL+oidcprovider.UserinfoPath, nil)
		req.Header.Set("Authorization", "Bearer "+accessToken)
	}
	resp, err := b.c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	return resp.StatusCode, body, resp.Header
}

// mint signs an access token with the real key, for the refusal cases.
func (e *env) mint(t *testing.T, typ string, claims map[string]any) string {
	t.Helper()
	b, _ := json.Marshal(claims)
	s, err := token.SignWithType(context.Background(), e.signer, typ, b)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestUserinfo(t *testing.T) {
	e := newEnv(t, fastArgon2)
	b := e.browser(t)
	tr := b.exchange(t, b.code(t, "openid email"))
	sub := identity.Subject(e.acct.ID)

	for _, m := range []string{http.MethodGet, http.MethodPost} {
		status, body, _ := b.userinfo(t, m, tr.AccessToken)
		if status != http.StatusOK || body["sub"] != sub || body["email"] != userEmail || body["email_verified"] != true {
			t.Errorf("%s userinfo = %d %v", m, status, body)
		}
		if _, hasName := body["name"]; hasName {
			t.Errorf("%s: profile claims without the profile scope: %v", m, body)
		}
	}

	// Refusals: each answers 401 invalid_token with WWW-Authenticate.
	_, at := e.verify(t, tr.AccessToken)
	valid := func() map[string]any {
		c := map[string]any{}
		for k, v := range at {
			c[k] = v
		}
		return c
	}
	now := time.Now().Unix()
	cases := map[string]string{
		"id token as access token": tr.IDToken,
		"garbage":                  "not-a-token",
		"expired": e.mint(t, token.TypeAccessToken, func() map[string]any {
			c := valid()
			c["exp"], c["iat"], c["nbf"] = now-60, now-700, now-700
			return c
		}()),
		"wrong audience": e.mint(t, token.TypeAccessToken, func() map[string]any {
			c := valid()
			c["aud"] = []string{"https://inventory.example.com"}
			return c
		}()),
		"wrong issuer": e.mint(t, token.TypeAccessToken, func() map[string]any {
			c := valid()
			c["iss"] = "https://evil.example.com"
			return c
		}()),
		"typ JWT": e.mint(t, token.TypeJWT, valid()),
		"no sid": e.mint(t, token.TypeAccessToken, func() map[string]any {
			c := valid()
			delete(c, "sid")
			return c
		}()),
	}
	for name, tok := range cases {
		status, body, h := b.userinfo(t, http.MethodGet, tok)
		if status != http.StatusUnauthorized || body["error"] != "invalid_token" || !strings.Contains(h.Get("WWW-Authenticate"), `error="invalid_token"`) {
			t.Errorf("%s: %d %v %q", name, status, body, h.Get("WWW-Authenticate"))
		}
	}
	if status, body, h := b.userinfo(t, http.MethodGet, ""); status != http.StatusUnauthorized || h.Get("WWW-Authenticate") != `Bearer realm="iam"` || body["error"] != "invalid_request" {
		t.Errorf("no token: %d %v %q", status, body, h.Get("WWW-Authenticate"))
	}

	// The issuer as audience (tokens for other APIs that name us) is fine.
	if status, _, _ := b.userinfo(t, http.MethodGet, e.mint(t, token.TypeAccessToken, func() map[string]any {
		c := valid()
		c["aud"] = []string{"https://inventory.example.com", e.srv.URL}
		return c
	}())); status != http.StatusOK {
		t.Errorf("issuer audience: %d", status)
	}
	// The scheme is case-insensitive; responses are not cached.
	req, _ := http.NewRequest(http.MethodGet, e.srv.URL+oidcprovider.UserinfoPath, nil)
	req.Header.Set("Authorization", "bearer "+tr.AccessToken)
	if resp, err := b.c.Do(req); err != nil || resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("lowercase bearer: %v %v", resp, err)
	} else {
		_ = resp.Body.Close()
	}
	// CORS preflight is answered, not refused for lack of a token.
	pre, _ := http.NewRequest(http.MethodOptions, e.srv.URL+oidcprovider.UserinfoPath, nil)
	pre.Header.Set("Origin", "https://spa.example.com")
	pre.Header.Set("Access-Control-Request-Method", "GET")
	pre.Header.Set("Access-Control-Request-Headers", "authorization")
	if resp, err := b.c.Do(pre); err != nil || resp.StatusCode == http.StatusUnauthorized {
		t.Errorf("preflight: %v %v", resp, err)
	} else {
		_ = resp.Body.Close()
	}

	ctx := context.Background()
	exec := func(sql string, args ...any) {
		t.Helper()
		if err := e.d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, sql, args...)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	// A disabled Client's tokens stop working at once.
	exec(`UPDATE clients SET enabled = false WHERE client_id = $1`, e.clientID)
	if status, _, _ := b.userinfo(t, http.MethodGet, tr.AccessToken); status != http.StatusUnauthorized {
		t.Errorf("disabled client: %d", status)
	}
	exec(`UPDATE clients SET enabled = true WHERE client_id = $1`, e.clientID)

	// A revoked IAM Session stops userinfo at once.
	exec(`UPDATE iam_sessions SET status = 'revoked' WHERE account_id = $1`, e.acct.ID)
	if status, _, _ := b.userinfo(t, http.MethodGet, tr.AccessToken); status != http.StatusUnauthorized {
		t.Errorf("revoked session: %d", status)
	}
}

func TestUserinfoProfileScope(t *testing.T) {
	e := newEnv(t, fastArgon2)
	ctx := context.Background()
	if err := e.d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE accounts SET display_name = 'Ana Bekele', given_name = 'Ana', family_name = 'Bekele', locale = 'am' WHERE id = $1`, e.acct.ID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE clients SET allowed_scopes = array_append(allowed_scopes, 'profile') WHERE client_id = $1`, e.clientID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	b := e.browser(t)
	tr := b.exchange(t, b.code(t, "openid profile"))
	status, body, _ := b.userinfo(t, http.MethodGet, tr.AccessToken)
	if status != http.StatusOK || body["name"] != "Ana Bekele" || body["given_name"] != "Ana" || body["family_name"] != "Bekele" || body["locale"] != "am" {
		t.Fatalf("profile userinfo = %d %v", status, body)
	}
	if _, hasEmail := body["email"]; hasEmail {
		t.Errorf("email claims without the email scope: %v", body)
	}
}

func TestUserinfoIsFast(t *testing.T) {
	if testing.Short() || raceEnabled || os.Getenv("CI") != "" {
		t.Skip("timing test: run with make perf (no race detector, idle machine)")
	}
	e := newEnv(t, fastArgon2)
	b := e.browser(t)
	at := b.exchange(t, b.code(t, "openid email")).AccessToken
	var took []time.Duration
	for range 200 {
		start := time.Now()
		if status, _, _ := b.userinfo(t, http.MethodGet, at); status != http.StatusOK {
			t.Fatalf("userinfo = %d", status)
		}
		took = append(took, time.Since(start))
	}
	slices.Sort(took)
	t.Logf("userinfo p50 %v, p99 %v", took[100], took[197])
	if took[197] > 20*time.Millisecond {
		t.Errorf("userinfo p99 %v, want < 20 ms (docs/02 §4)", took[197])
	}
}

func TestDiscoveryAndJWKSAreFast(t *testing.T) {
	if testing.Short() || raceEnabled || os.Getenv("CI") != "" {
		t.Skip("timing test: run with make perf (no race detector, idle machine)")
	}
	e := newEnv(t, fastArgon2)
	c := e.srv.Client()
	for _, path := range []string{oidcprovider.DiscoveryPath, oidcprovider.ASMetadataPath, oidcprovider.JWKSPath} {
		var took []time.Duration
		for range 300 {
			start := time.Now()
			resp, err := c.Get(e.srv.URL + path)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			took = append(took, time.Since(start))
			if !strings.HasPrefix(resp.Header.Get("Cache-Control"), "public, max-age=") {
				t.Fatalf("%s Cache-Control = %q", path, resp.Header.Get("Cache-Control"))
			}
		}
		slices.Sort(took)
		p99 := took[296]
		t.Logf("%s p50 %v, p99 %v", path, took[150], p99)
		if p99 > 5*time.Millisecond {
			t.Errorf("%s p99 %v, want < 5 ms", path, p99)
		}
	}
}
