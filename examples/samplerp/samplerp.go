// Package samplerp is a small server-rendered relying party that signs in
// through the IAM (docs/12-plan.md, M1 exit criterion; docs/04 F1, F9). It
// is written against the protocol only (standard library and go-jose, no
// OIDC client library), so it doubles as a black-box check of the provider
// and as a reference for integrators:
//
//   - authorization code flow with PKCE S256, state and nonce;
//   - the ID token is verified by hand: ES256 signature against the
//     published JWKS, iss, aud/azp, exp/iat, nonce, at_hash and tenant_id;
//   - the access token is used once, at the userinfo endpoint;
//   - logout is RP-initiated, with id_token_hint.
//
// It keeps sessions in memory and is for development only.
package samplerp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// Config configures the relying party.
type Config struct {
	Issuer       string // the IAM issuer, e.g. http://localhost:8080
	ClientID     string
	ClientSecret string // empty for a public Client (PKCE only)
	BaseURL      string // where this app is served, e.g. http://localhost:4000
	Scopes       []string
	// TenantID, when set, is the tenant_id the tokens must carry (ten_...).
	// Otherwise any tenant_id is accepted, but one must be present.
	TenantID   string
	HTTPClient *http.Client // nil: http.DefaultClient
}

// Paths served by the app; the Client's redirect URIs are BaseURL+Callback
// and BaseURL+"/".
const (
	LoginPath    = "/login"
	CallbackPath = "/callback"
	LogoutPath   = "/logout"
)

const (
	cookieName = "sample_rp"
	leeway     = 30 * time.Second
	pendingTTL = 10 * time.Minute
)

//go:embed page.html
var pageFS embed.FS

var page = template.Must(template.ParseFS(pageFS, "page.html"))

// metadata is the part of the discovery document the app uses.
type metadata struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserinfoEndpoint      string `json:"userinfo_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
	EndSessionEndpoint    string `json:"end_session_endpoint"`
}

// App is the relying party.
type App struct {
	cfg  Config
	meta metadata
	hc   *http.Client

	mu       sync.Mutex
	sessions map[string]*browserSession
}

// browserSession is one browser's state: a pending login, then the signed-in
// user.
type browserSession struct {
	state, nonce, verifier string
	started                time.Time

	idToken  string
	claims   map[string]any
	userinfo map[string]any
}

// New reads the provider's discovery document and returns the app.
func New(ctx context.Context, cfg Config) (*App, error) {
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = http.DefaultClient
	}
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{"openid", "profile", "email"}
	}
	cfg.BaseURL = strings.TrimSuffix(cfg.BaseURL, "/")
	a := &App{cfg: cfg, hc: cfg.HTTPClient, sessions: map[string]*browserSession{}}
	if err := a.getJSON(ctx, strings.TrimSuffix(cfg.Issuer, "/")+"/.well-known/openid-configuration", "", &a.meta); err != nil {
		return nil, fmt.Errorf("samplerp: discovery: %w", err)
	}
	if a.meta.Issuer != cfg.Issuer {
		return nil, fmt.Errorf("samplerp: discovery issuer %q, want %q", a.meta.Issuer, cfg.Issuer)
	}
	return a, nil
}

// Handler serves the app.
func (a *App) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", a.home)
	mux.HandleFunc("GET "+LoginPath, a.login)
	mux.HandleFunc("GET "+CallbackPath, a.callback)
	mux.HandleFunc("POST "+LogoutPath, a.logout)
	return mux
}

func (a *App) home(w http.ResponseWriter, r *http.Request) {
	data := map[string]any{"Issuer": a.cfg.Issuer}
	if s := a.session(r); s != nil {
		a.mu.Lock()
		if s.idToken != "" {
			data["Claims"], data["Userinfo"] = pretty(s.claims), pretty(s.userinfo)
		}
		a.mu.Unlock()
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := page.Execute(w, data); err != nil {
		slog.ErrorContext(r.Context(), "render", "err", err)
	}
}

// login starts the authorization code flow.
func (a *App) login(w http.ResponseWriter, r *http.Request) {
	s := &browserSession{state: random(), nonce: random(), verifier: random() + random(), started: time.Now()}
	a.put(w, s)
	challenge := sha256.Sum256([]byte(s.verifier))
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {a.cfg.ClientID},
		"redirect_uri":          {a.cfg.BaseURL + CallbackPath},
		"scope":                 {strings.Join(a.cfg.Scopes, " ")},
		"state":                 {s.state},
		"nonce":                 {s.nonce},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(challenge[:])},
		"code_challenge_method": {"S256"},
	}
	http.Redirect(w, r, a.meta.AuthorizationEndpoint+"?"+q.Encode(), http.StatusFound)
}

// callback finishes the flow: state, code exchange, ID token, userinfo.
func (a *App) callback(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	s, nonce, verifier, ok := a.claimPending(r, q.Get("state"))
	switch {
	case !ok:
		a.fail(w, r, "no pending login for this state", nil)
		return
	case q.Get("error") != "":
		a.fail(w, r, "authorization failed: "+q.Get("error"), errors.New(q.Get("error_description")))
		return
	}

	tok, err := a.exchange(ctx, q.Get("code"), verifier)
	if err != nil {
		a.fail(w, r, "code exchange failed", err)
		return
	}
	claims, err := a.verifyIDToken(ctx, tok.IDToken, nonce, tok.AccessToken)
	if err != nil {
		a.fail(w, r, "ID token rejected", err)
		return
	}
	var info map[string]any
	if err := a.getJSON(ctx, a.meta.UserinfoEndpoint, tok.AccessToken, &info); err != nil {
		a.fail(w, r, "userinfo failed", err)
		return
	}
	if info["sub"] != claims["sub"] {
		a.fail(w, r, "userinfo sub does not match the ID token", nil)
		return
	}
	a.mu.Lock()
	s.idToken, s.claims, s.userinfo = tok.IDToken, claims, info
	a.mu.Unlock()
	http.Redirect(w, r, a.cfg.BaseURL+"/", http.StatusFound)
}

// logout forgets the local session and asks the provider to end its one.
func (a *App) logout(w http.ResponseWriter, r *http.Request) {
	var idToken string
	if s := a.session(r); s != nil {
		a.mu.Lock()
		idToken = s.idToken
		a.mu.Unlock()
	}
	a.drop(w, r)
	if idToken == "" {
		http.Redirect(w, r, a.cfg.BaseURL+"/", http.StatusSeeOther)
		return
	}
	q := url.Values{
		"id_token_hint":            {idToken},
		"client_id":                {a.cfg.ClientID},
		"post_logout_redirect_uri": {a.cfg.BaseURL + "/"},
	}
	http.Redirect(w, r, a.meta.EndSessionEndpoint+"?"+q.Encode(), http.StatusSeeOther)
}

type tokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	IDToken     string `json:"id_token"`
}

func (a *App) exchange(ctx context.Context, code, verifier string) (tokenResponse, error) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {a.cfg.BaseURL + CallbackPath},
		"code_verifier": {verifier},
	}
	if a.cfg.ClientSecret == "" {
		form.Set("client_id", a.cfg.ClientID)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.meta.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return tokenResponse{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if a.cfg.ClientSecret != "" {
		// RFC 6749 §2.3.1: both parts form-urlencoded first.
		req.SetBasicAuth(url.QueryEscape(a.cfg.ClientID), url.QueryEscape(a.cfg.ClientSecret))
	}
	var tok tokenResponse
	if err := a.do(req, &tok); err != nil {
		return tokenResponse{}, err
	}
	if !strings.EqualFold(tok.TokenType, "Bearer") || tok.AccessToken == "" || tok.IDToken == "" {
		return tokenResponse{}, fmt.Errorf("unexpected token response (type %q)", tok.TokenType)
	}
	return tok, nil
}

// verifyIDToken checks the ID token as OIDC Core §3.1.3.7 requires and
// returns its claims.
func (a *App) verifyIDToken(ctx context.Context, raw, nonce, accessToken string) (map[string]any, error) {
	jws, err := jose.ParseSignedCompact(raw, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		return nil, fmt.Errorf("parse: %w", err)
	}
	var keys jose.JSONWebKeySet
	if err := a.getJSON(ctx, a.meta.JWKSURI, "", &keys); err != nil {
		return nil, fmt.Errorf("jwks: %w", err)
	}
	kid := jws.Signatures[0].Header.KeyID
	found := keys.Key(kid)
	if len(found) != 1 {
		return nil, fmt.Errorf("unknown signing key %q", kid)
	}
	payload, err := jws.Verify(found[0])
	if err != nil {
		return nil, fmt.Errorf("signature: %w", err)
	}
	var c map[string]any
	if err := json.Unmarshal(payload, &c); err != nil {
		return nil, fmt.Errorf("claims: %w", err)
	}
	now := time.Now()
	aud := audience(c["aud"])
	switch {
	case c["iss"] != a.cfg.Issuer:
		return nil, fmt.Errorf("iss %v", c["iss"])
	case !slices.Contains(aud, a.cfg.ClientID):
		return nil, fmt.Errorf("aud %v does not include %s", aud, a.cfg.ClientID)
	case len(aud) > 1 && c["azp"] != a.cfg.ClientID:
		return nil, fmt.Errorf("azp %v", c["azp"])
	case !now.Before(unix(c["exp"]).Add(leeway)):
		return nil, errors.New("expired")
	case unix(c["iat"]).After(now.Add(leeway)):
		return nil, errors.New("issued in the future")
	case c["nonce"] != nonce:
		return nil, errors.New("nonce mismatch")
	case c["sub"] == nil || c["sub"] == "":
		return nil, errors.New("no sub")
	}
	if h, ok := c["at_hash"].(string); ok {
		sum := sha256.Sum256([]byte(accessToken))
		if h != base64.RawURLEncoding.EncodeToString(sum[:16]) {
			return nil, errors.New("at_hash does not match the access token")
		}
	}
	// ADR 0003: one issuer for all Tenants; the Tenant is in the token.
	tid, _ := c["tenant_id"].(string)
	if !strings.HasPrefix(tid, "ten_") || a.cfg.TenantID != "" && tid != a.cfg.TenantID {
		return nil, fmt.Errorf("tenant_id %q", tid)
	}
	return c, nil
}

func (a *App) getJSON(ctx context.Context, u, bearer string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	return a.do(req, out)
}

func (a *App) do(req *http.Request, out any) error {
	req.Header.Set("Accept", "application/json")
	resp, err := a.hc.Do(req) // #nosec G704 -- URLs come from the configured issuer's discovery document
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %d %s", req.URL.Path, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return json.Unmarshal(body, out)
}

func (a *App) fail(w http.ResponseWriter, r *http.Request, msg string, err error) {
	slog.WarnContext(r.Context(), "sample rp: "+msg, "err", err) // #nosec G706 -- structured attribute, msg is one of our constants
	http.Error(w, msg, http.StatusBadRequest)
}

// claimPending checks the callback's state against the browser's pending
// login and consumes it (one use), under the lock so two callbacks cannot
// both pass. It returns the nonce and PKCE verifier of that login.
func (a *App) claimPending(r *http.Request, state string) (s *browserSession, nonce, verifier string, ok bool) {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return nil, "", "", false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s = a.sessions[c.Value]
	if s == nil || s.state == "" || state != s.state || time.Since(s.started) > pendingTTL {
		return nil, "", "", false
	}
	nonce, verifier = s.nonce, s.verifier
	s.state, s.nonce, s.verifier = "", "", ""
	return s, nonce, verifier, true
}

// session returns the browser's session. Read its fields under a.mu.
func (a *App) session(r *http.Request) *browserSession {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.sessions[c.Value]
}

func (a *App) put(w http.ResponseWriter, s *browserSession) {
	id := random()
	a.mu.Lock()
	for k, old := range a.sessions { // abandoned logins
		if old.idToken == "" && time.Since(old.started) > pendingTTL {
			delete(a.sessions, k)
		}
	}
	a.sessions[id] = s
	a.mu.Unlock()
	// #nosec G124 -- Secure whenever the app is served over https; plain http only on localhost in development
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: id, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: a.secure(),
	})
}

func (a *App) drop(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(cookieName); err == nil {
		a.mu.Lock()
		delete(a.sessions, c.Value)
		a.mu.Unlock()
	}
	// #nosec G124 -- as in put
	http.SetCookie(w, &http.Cookie{Name: cookieName, Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: a.secure()})
}

func (a *App) secure() bool { return strings.HasPrefix(a.cfg.BaseURL, "https://") }

func random() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // never fails (Go 1.24+)
	return base64.RawURLEncoding.EncodeToString(b)
}

// audience reads a claim that is a string or an array of strings.
func audience(v any) []string {
	switch v := v.(type) {
	case string:
		return []string{v}
	case []any:
		out := make([]string, 0, len(v))
		for _, s := range v {
			if s, ok := s.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func unix(v any) time.Time {
	f, _ := v.(float64)
	return time.Unix(int64(f), 0)
}

func pretty(v any) string {
	b, _ := json.MarshalIndent(v, "", "  ")
	return string(b)
}
