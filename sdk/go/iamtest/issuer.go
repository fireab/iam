package iamtest

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/fireab/iam/sdk/go/iammw"
)

// Issuer is a stand-in for the IAM: a [Minter] that also serves discovery,
// the JWKS and introspection over HTTP, so a verifier can be pointed at it
// like at the real thing. It listens on localhost only.
type Issuer struct {
	*Minter
	handler http.Handler
	srv     *httptest.Server

	down       atomic.Bool
	introCalls atomic.Int32

	mu      sync.Mutex
	revoked map[string]bool
}

// NewIssuer starts an Issuer on a free localhost port for the test and stops
// it when the test ends. Its issuer URL is the server's URL.
func NewIssuer(t testing.TB, opts ...MinterOption) *Issuer {
	t.Helper()
	i := NewIssuerHandler(opts...)
	i.srv = httptest.NewServer(i.handler)
	i.setIssuer(i.srv.URL)
	t.Cleanup(i.srv.Close)
	return i
}

// NewIssuerHandler returns an Issuer that is not listening: Handler serves
// it, and the issuer URL is the one given with [WithIssuer], which must be
// the address it will be reached at. [Issuer.Serve] starts it. It is a test
// double: it accepts any client credentials and signs with throwaway keys,
// so it must never be exposed where a real service might trust it.
func NewIssuerHandler(opts ...MinterOption) *Issuer {
	i := &Issuer{Minter: NewMinter(opts...), revoked: map[string]bool{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", i.discovery)
	mux.HandleFunc("GET /jwks", i.jwks)
	mux.HandleFunc("POST /introspect", i.introspect)
	i.handler = mux
	return i
}

// Handler serves discovery, /jwks and /introspect.
func (i *Issuer) Handler() http.Handler { return i.handler }

// URL is the issuer URL.
func (i *Issuer) URL() string { return i.Issuer() }

// Serve serves the Issuer on l until ctx ends. For test tools such as the
// iam-conformance CLI only: see [NewIssuerHandler].
func (i *Issuer) Serve(ctx context.Context, l net.Listener) error {
	srv := &http.Server{Handler: i.handler, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	if err := srv.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// SetDown makes the Issuer answer 503 to everything, as an IAM that is
// unreachable or failing, until it is set up again.
func (i *Issuer) SetDown(down bool) { i.down.Store(down) }

// Revoke makes introspection report the token with this jti as inactive.
func (i *Issuer) Revoke(jti string) {
	i.mu.Lock()
	i.revoked[jti] = true
	i.mu.Unlock()
}

// IntrospectionCalls counts the introspection requests received.
func (i *Issuer) IntrospectionCalls() int { return int(i.introCalls.Load()) }

// Verifier returns an [iammw.Verifier] pointed at this Issuer: cfg.Issuer is
// its URL, cfg.Audience defaults to the Minter's and cfg.Clock to its clock.
// A test rotates keys at will, so MinRefetchInterval defaults to one
// nanosecond here (an unknown kid is always looked up) instead of the
// production minute. The test fails if the configuration is refused.
func (i *Issuer) Verifier(t testing.TB, cfg iammw.Config) *iammw.Verifier {
	t.Helper()
	cfg.Issuer = i.URL()
	if cfg.Audience == "" {
		cfg.Audience = i.Audience()
	}
	if cfg.MinRefetchInterval == 0 {
		cfg.MinRefetchInterval = time.Nanosecond
	}
	if cfg.Clock == nil {
		cfg.Clock = i.Now
	}
	v, err := iammw.New(context.Background(), cfg)
	if err != nil {
		t.Fatalf("iamtest: %v", err)
	}
	return v
}

func (i *Issuer) discovery(w http.ResponseWriter, _ *http.Request) {
	if i.unavailable(w) {
		return
	}
	u := i.URL()
	writeJSON(w, http.StatusOK, map[string]string{
		"issuer": u, "jwks_uri": u + "/jwks", "introspection_endpoint": u + "/introspect",
	})
}

func (i *Issuer) jwks(w http.ResponseWriter, _ *http.Request) {
	if i.unavailable(w) {
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeJSON(w, http.StatusOK, i.JWKS())
}

// introspect answers RFC 7662 for the tokens this Issuer made. It is
// stricter than a plain signature check and looser than the real IAM: a token
// is active while it is an access token (typ at+jwt) of this issuer that
// verifies, has not expired, has not been revoked ([Issuer.Revoke]) and, when
// the caller names itself (Basic user name or client_id), has the caller in
// aud. The real IAM also checks the Grant, the IAM Session, the Account, the
// Membership and that the Client may introspect; none of that exists here, so
// test those cases against the real IAM. The caller must authenticate (any
// credentials are accepted: the point is that a service sends some). A
// request without a token is 400, as at the IAM.
func (i *Issuer) introspect(w http.ResponseWriter, r *http.Request) {
	if i.unavailable(w) {
		return
	}
	i.introCalls.Add(1)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if _, _, basic := r.BasicAuth(); !basic && r.PostForm.Get("client_id") == "" && r.PostForm.Get("client_assertion") == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client"})
		return
	}
	if r.PostForm.Get("token") == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	caller := r.PostForm.Get("client_id")
	if user, _, ok := r.BasicAuth(); ok {
		caller, _ = url.QueryUnescape(user)
	}
	claims, ok := i.verified(r.PostForm.Get("token"))
	if !ok || (caller != "" && !audienceHas(claims["aud"], caller)) {
		writeJSON(w, http.StatusOK, map[string]any{"active": false})
		return
	}
	jti, _ := claims["jti"].(string)
	i.mu.Lock()
	revoked := i.revoked[jti]
	i.mu.Unlock()
	if revoked {
		writeJSON(w, http.StatusOK, map[string]any{"active": false})
		return
	}
	ans := map[string]any{"active": true, "token_type": "Bearer"}
	for _, k := range []string{"iss", "sub", "aud", "client_id", "tenant_id", "sid", "scope", "jti", "exp", "iat", "roles", "permissions"} {
		if v, ok := claims[k]; ok {
			ans[k] = v
		}
	}
	writeJSON(w, http.StatusOK, ans)
}

// verified checks a token against the published keys and its expiry.
func (i *Issuer) verified(token string) (map[string]any, bool) {
	jws, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil || len(jws.Signatures) == 0 || jws.Signatures[0].Protected.ExtraHeaders[jose.HeaderType] != "at+jwt" {
		return nil, false
	}
	var payload []byte
	for _, k := range i.JWKS().Keys {
		if p, err := jws.Verify(k.Key); err == nil {
			payload = p
			break
		}
	}
	if payload == nil {
		return nil, false
	}
	var claims map[string]any
	if json.Unmarshal(payload, &claims) != nil {
		return nil, false
	}
	exp, _ := claims["exp"].(float64)
	if iss, _ := claims["iss"].(string); iss != i.URL() || i.Now().Unix() > int64(exp) {
		return nil, false
	}
	return claims, true
}

// audienceHas reports whether the aud claim (a string or an array) contains want.
func audienceHas(aud any, want string) bool {
	switch a := aud.(type) {
	case string:
		return a == want
	case []any:
		for _, v := range a {
			if s, ok := v.(string); ok && s == want {
				return true
			}
		}
	}
	return false
}

func (i *Issuer) unavailable(w http.ResponseWriter) bool {
	if i.down.Load() {
		http.Error(w, strings.ToLower(http.StatusText(http.StatusServiceUnavailable)), http.StatusServiceUnavailable)
		return true
	}
	return false
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
