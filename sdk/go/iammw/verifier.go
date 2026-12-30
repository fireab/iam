package iammw

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// maxSkew is the clock skew the contract allows (docs/13 §3).
const maxSkew = 60 * time.Second

const defaultMaxTokenSize = 8 << 10

// Config configures a [Verifier].
type Config struct {
	// Issuer is the IAM's issuer URL, compared with iss exactly. Required.
	Issuer string
	// Audience is the audience of this API: the value its tokens carry in
	// aud (today the client_id the API is registered under). Required.
	Audience string

	// TenantOf returns the Tenant (ten_<uuid>) that owns the data the
	// request touches, from the service's own routing or data, never from
	// something the caller can set freely. Authenticate refuses the request
	// with 403 when it differs from the token's Tenant. An error that is
	// [ErrNotFound] gives 404 (a foreign object looks like a missing one);
	// any other error gives 500. An empty answer is a mismatch.
	TenantOf func(r *http.Request) (string, error)
	// AcceptAnyTenant is the explicit opt-out for services whose endpoints
	// take no Tenant from the request: every query must then be scoped to
	// PrincipalFrom(ctx).TenantID. Exactly one of TenantOf and
	// AcceptAnyTenant must be set.
	AcceptAnyTenant bool

	// Realm is the realm of WWW-Authenticate. Default "api".
	Realm string
	// HTTPClient fetches discovery, the JWKS and introspection answers.
	// Default: a client with a 5 s timeout. The IAM must be reached over
	// HTTPS (plain HTTP only on loopback, for development).
	HTTPClient *http.Client
	// JWKS, if set, are the issuer's keys, used as they are: no discovery,
	// no refetch. For tests and for closed networks.
	JWKS *jose.JSONWebKeySet
	// Skew is the clock skew allowed for exp and nbf. Zero means 60 s, the
	// most the contract allows; a larger value is refused.
	Skew time.Duration
	// MinRefetchInterval is the least time between two refetches of the
	// keys caused by an unknown kid. Zero means one minute.
	MinRefetchInterval time.Duration
	// MaxTokenSize refuses longer tokens. Zero means 8 KiB.
	MaxTokenSize int
	// Introspection turns on introspection mode (docs/13 §6).
	Introspection *Introspection
	// Logger, if set, gets one debug line per refused request: the reason
	// and the token ID, never the token.
	Logger *slog.Logger
	// Clock is the verifier's clock. Default time.Now; tests set it.
	Clock func() time.Time
}

// Verifier verifies IAM access tokens. Create one with [New] and share it.
type Verifier struct {
	cfg   Config
	keys  *keySet
	skew  time.Duration
	maxSz int
}

// Principal is the authenticated caller (docs/13 §3.2).
type Principal struct {
	AccountID string // sub
	TenantID  string // tenant_id
	ClientID  string // client_id
	SessionID string // sid, "" for tokens without one
	TokenID   string // jti
	ACR       string
	AMR       []string
	Roles     []string // [] when the token has none
	// Permissions are exactly what the token (or introspection) grants.
	Permissions []string
	Scopes      []string
	AuthTime    time.Time // zero when absent
	IssuedAt    time.Time // zero when absent
	ExpiresAt   time.Time
}

// HasPermission reports whether the exact Permission is granted: case
// sensitive, no wildcards, no prefixes.
func (p *Principal) HasPermission(name string) bool { return contains(p.Permissions, name) }

// HasRole reports whether the exact Role is held.
func (p *Principal) HasRole(name string) bool { return contains(p.Roles, name) }

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// Reason says why a request was refused. It is for logs and tests; clients
// only see the status and the RFC 6750 error.
type Reason string

// The reasons a request is refused.
const (
	ReasonNoCredentials                     Reason = "no_credentials"
	ReasonMalformed                         Reason = "malformed_token"
	ReasonHeader                            Reason = "bad_header"
	ReasonUnknownKey                        Reason = "unknown_key"
	ReasonSignature                         Reason = "bad_signature"
	ReasonIssuer                            Reason = "wrong_issuer"
	ReasonAudience                          Reason = "wrong_audience"
	ReasonExpired                           Reason = "expired"
	ReasonNotYetValid                       Reason = "not_yet_valid"
	ReasonClaims                            Reason = "bad_claims"
	ReasonTenantClaim                       Reason = "bad_tenant_id"
	ReasonInactive                          Reason = "inactive"
	ReasonKeysUnavailable                   Reason = "keys_unavailable"
	ReasonIntrospectionUnavailable          Reason = "introspection_unavailable"
	ReasonWrongTenant                       Reason = "wrong_tenant"
	ReasonMissingPermission                 Reason = "missing_permission"
	ReasonMissingRole                       Reason = "missing_role"
	ReasonAssurance                         Reason = "assurance_too_low"
	ReasonNoPrincipal                       Reason = "no_principal"
	ReasonTenantUnresolved                  Reason = "tenant_unresolved"
	ReasonTenantNotFound                    Reason = "tenant_not_found"
	errorCodeInvalidToken                          = "invalid_token"
	errorCodeInsufficientScope                     = "insufficient_scope"
	errorCodeInsufficientUserAuthentication        = "insufficient_user_authentication"
)

// Error is a refusal. Status and Code are what the client is told (RFC
// 6750); Reason is for logs.
type Error struct {
	Status int
	// Code is the WWW-Authenticate error: "invalid_token",
	// "insufficient_scope", "insufficient_user_authentication", or "" for a
	// request without credentials or an outage.
	Code string
	// ACRValues is the acr the endpoint needs, with insufficient_user_authentication.
	ACRValues string
	Reason    Reason
	// TokenID is the jti, when the token got far enough to have one.
	TokenID string
}

func (e *Error) Error() string {
	return fmt.Sprintf("iammw: request refused (%d %s)", e.Status, e.Reason)
}

func invalid(r Reason) *Error {
	return &Error{Status: http.StatusUnauthorized, Code: errorCodeInvalidToken, Reason: r}
}

func unavailable(r Reason) *Error {
	return &Error{Status: http.StatusServiceUnavailable, Reason: r}
}

// ErrNotFound is what TenantOf returns when the object the request names
// does not exist or belongs to another Tenant: the answer is 404, the same
// as for a missing object, so IDs cannot be probed across Tenants.
var ErrNotFound = errors.New("iammw: not found")

// New returns a Verifier. It checks the configuration and, unless Config.JWKS
// is set, reads the issuer's discovery document and keys. A discovery
// document that names another issuer is an error. If the IAM cannot be
// reached, New still succeeds: until the keys arrive, every request is
// answered 503 and the verifier retries (docs/13 §3.1).
func New(ctx context.Context, cfg Config) (*Verifier, error) {
	if cfg.Issuer == "" || cfg.Audience == "" {
		return nil, errors.New("iammw: Issuer and Audience are required")
	}
	if (cfg.TenantOf == nil) == !cfg.AcceptAnyTenant {
		return nil, errors.New("iammw: set exactly one of TenantOf and AcceptAnyTenant")
	}
	if cfg.Skew == 0 {
		cfg.Skew = maxSkew
	}
	if cfg.Skew < 0 || cfg.Skew > maxSkew {
		return nil, errors.New("iammw: Skew must be between 0 and 60 s")
	}
	if cfg.Realm == "" {
		cfg.Realm = "api"
	}
	if strings.ContainsAny(cfg.Realm, "\"\\\r\n") {
		return nil, errors.New("iammw: Realm may not contain quotes, backslashes or line breaks")
	}
	if cfg.MinRefetchInterval == 0 {
		cfg.MinRefetchInterval = time.Minute
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 5 * time.Second}
	}
	// Discovery, keys and introspection are fetched from the places they are
	// configured at; a redirect (to another host, or from https to http, with
	// credentials) is never followed. A copy, so the caller's client is not changed.
	noRedirect := *cfg.HTTPClient
	noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	cfg.HTTPClient = &noRedirect
	if err := checkURL("Issuer", cfg.Issuer); err != nil && cfg.JWKS == nil {
		return nil, err
	}
	if cfg.Introspection != nil {
		if err := cfg.Introspection.check(); err != nil {
			return nil, err
		}
		if cfg.JWKS != nil && cfg.Introspection.Endpoint == "" {
			return nil, errors.New("iammw: with Config.JWKS (no discovery), Introspection.Endpoint is required")
		}
	}
	v := &Verifier{cfg: cfg, skew: cfg.Skew, maxSz: cfg.MaxTokenSize}
	if v.maxSz <= 0 {
		v.maxSz = defaultMaxTokenSize
	}
	ks, err := newKeySet(ctx, &v.cfg)
	if err != nil {
		return nil, err
	}
	v.keys = ks
	return v, nil
}

// Ready reports whether the verifier holds keys. A service MAY use it for a
// readiness probe; until it is true every request is answered 503.
func (v *Verifier) Ready() bool { return v.keys.ready() }

// checkURL requires https, or http on a loopback host (development).
func checkURL(what, raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("iammw: %s %q is not a URL", what, raw)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		switch u.Hostname() {
		case "localhost", "127.0.0.1", "::1":
			return nil
		}
	}
	return fmt.Errorf("iammw: %s must use https (http only on localhost), got %q", what, raw)
}

var tenantPattern = regexp.MustCompile(`^ten_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// ValidTenantID reports whether s is a well formed tenant_id: "ten_" and a
// lowercase UUID (docs/13 §4).
func ValidTenantID(s string) bool { return tenantPattern.MatchString(s) }

// forbiddenHeaders name keys the token itself carries or points at: never used.
var forbiddenHeaders = []string{"jku", "jwk", "x5u", "x5c"}

// Verify checks a token as the contract demands (§3 steps 2–9, and
// introspection when it is configured) and returns the Principal. It does
// not look at the Tenant of a request: that is [Verifier.Authenticate]'s job.
// The error is an *[Error].
func (v *Verifier) Verify(ctx context.Context, token string) (*Principal, error) {
	p, err := v.verify(ctx, token)
	if err != nil {
		return nil, err
	}
	if v.cfg.Introspection != nil {
		if err := v.introspect(ctx, token, p); err != nil {
			return nil, err
		}
	}
	return p, nil
}

// verifySigned is steps 2–5 of the contract for a token of the given typ: the
// form, the header, the key and the signature. It returns the claims and
// the jti (when there is one).
func (v *Verifier) verifySigned(ctx context.Context, token, wantTyp string) (map[string]json.RawMessage, string, *Error) {
	// Step 2: three dot-separated base64url parts.
	if len(token) > v.maxSz {
		return nil, "", invalid(ReasonMalformed)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" {
		return nil, "", invalid(ReasonMalformed)
	}
	// Step 3: the header.
	hb, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, "", invalid(ReasonMalformed)
	}
	var hdr map[string]json.RawMessage
	if json.Unmarshal(hb, &hdr) != nil {
		return nil, "", invalid(ReasonMalformed)
	}
	typ, alg, kid := headerString(hdr, "typ"), headerString(hdr, "alg"), headerString(hdr, "kid")
	if typ != wantTyp || kid == "" || (alg != string(jose.ES256) && alg != string(jose.RS256)) {
		return nil, "", invalid(ReasonHeader)
	}
	for _, name := range forbiddenHeaders {
		if _, ok := hdr[name]; ok {
			return nil, "", invalid(ReasonHeader)
		}
	}
	if _, ok := hdr["crit"]; ok { // we understand no critical extension
		return nil, "", invalid(ReasonHeader)
	}
	// Step 4: the key, by kid, and its type must fit the algorithm.
	key, kerr := v.keys.lookup(ctx, kid)
	if kerr != nil {
		return nil, "", kerr
	}
	if !fitsAlg(key, alg) {
		return nil, "", invalid(ReasonHeader)
	}
	// Step 5: the signature. go-jose parses with an algorithm allow-list of its own.
	jws, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{jose.ES256, jose.RS256})
	if err != nil {
		return nil, "", invalid(ReasonMalformed)
	}
	payload, err := jws.Verify(key.Key)
	if err != nil {
		return nil, "", invalid(ReasonSignature)
	}
	var claims map[string]json.RawMessage
	if json.Unmarshal(payload, &claims) != nil {
		return nil, "", invalid(ReasonMalformed)
	}
	jti, _ := stringClaim(claims, "jti")
	return claims, jti, nil
}

func (v *Verifier) verify(ctx context.Context, token string) (*Principal, *Error) {
	claims, jti, serr := v.verifySigned(ctx, token, "at+jwt")
	if serr != nil {
		return nil, serr
	}
	// Steps 6–9: iss, aud, time, sub.
	if iss, ok := stringClaim(claims, "iss"); !ok || iss != v.cfg.Issuer {
		return nil, withID(invalid(ReasonIssuer), jti)
	}
	if !audienceHas(claims["aud"], v.cfg.Audience) {
		return nil, withID(invalid(ReasonAudience), jti)
	}
	now := v.cfg.Clock()
	exp, ok := numberClaim(claims, "exp")
	if !ok {
		return nil, withID(invalid(ReasonClaims), jti)
	}
	if now.After(exp.Add(v.skew)) {
		return nil, withID(invalid(ReasonExpired), jti)
	}
	if raw, present := claims["nbf"]; present {
		nbf, ok := numberValue(raw)
		if !ok {
			return nil, withID(invalid(ReasonClaims), jti)
		}
		if now.Before(nbf.Add(-v.skew)) {
			return nil, withID(invalid(ReasonNotYetValid), jti)
		}
	}
	sub, ok := stringClaim(claims, "sub")
	if !ok || sub == "" {
		return nil, withID(invalid(ReasonClaims), jti)
	}
	// The Tenant claim must be present and well formed (docs/13 §4.1).
	tid, ok := stringClaim(claims, "tenant_id")
	if !ok || !ValidTenantID(tid) {
		return nil, withID(invalid(ReasonTenantClaim), jti)
	}

	p := &Principal{
		AccountID: sub, TenantID: tid, TokenID: jti, ExpiresAt: exp,
		Roles: []string{}, Permissions: []string{},
	}
	p.ClientID, _ = stringClaim(claims, "client_id")
	p.SessionID, _ = stringClaim(claims, "sid")
	p.ACR, _ = stringClaim(claims, "acr")
	if s, ok := stringClaim(claims, "scope"); ok {
		p.Scopes = strings.Fields(s)
	}
	p.AMR = stringList(claims["amr"])
	if l := stringList(claims["roles"]); l != nil {
		p.Roles = l
	}
	if l := stringList(claims["permissions"]); l != nil {
		p.Permissions = l
	}
	if t, ok := numberClaim(claims, "auth_time"); ok {
		p.AuthTime = t
	}
	if t, ok := numberClaim(claims, "iat"); ok {
		p.IssuedAt = t
	}
	return p, nil
}

func withID(e *Error, jti string) *Error {
	e.TokenID = jti
	return e
}

func headerString(h map[string]json.RawMessage, name string) string {
	var s string
	if raw, ok := h[name]; ok && json.Unmarshal(raw, &s) == nil {
		return s
	}
	return ""
}

func stringClaim(c map[string]json.RawMessage, name string) (string, bool) {
	raw, ok := c[name]
	if !ok {
		return "", false
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return "", false
	}
	return s, true
}

func numberClaim(c map[string]json.RawMessage, name string) (time.Time, bool) {
	raw, ok := c[name]
	if !ok {
		return time.Time{}, false
	}
	return numberValue(raw)
}

func numberValue(raw json.RawMessage) (time.Time, bool) {
	var f float64
	if json.Unmarshal(raw, &f) != nil || f < 0 || f > 1<<42 {
		return time.Time{}, false
	}
	sec := int64(f)
	return time.Unix(sec, int64((f-float64(sec))*1e9)), true
}

// stringList reads a JSON array of strings; anything else is nil (a claim
// that is not an array grants nothing).
func stringList(raw json.RawMessage) []string {
	if raw == nil {
		return nil
	}
	var l []string
	if json.Unmarshal(raw, &l) != nil {
		return nil
	}
	return l
}

// audienceHas reports whether the aud claim, a string or an array of
// strings, contains want.
func audienceHas(raw json.RawMessage, want string) bool {
	if raw == nil {
		return false
	}
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return one == want
	}
	var many []any
	if json.Unmarshal(raw, &many) != nil {
		return false
	}
	for _, a := range many {
		if s, ok := a.(string); ok && s == want {
			return true
		}
	}
	return false
}

// fitsAlg reports whether the published key may verify alg: its type fits
// (ES256: EC P-256; RS256: RSA of at least 2048 bits), it is meant for
// signatures, and any algorithm it names is this one.
func fitsAlg(k jose.JSONWebKey, alg string) bool {
	if (k.Use != "" && k.Use != "sig") || (k.Algorithm != "" && k.Algorithm != alg) {
		return false
	}
	switch alg {
	case string(jose.ES256):
		pub, ok := k.Key.(*ecdsa.PublicKey)
		return ok && pub.Curve == elliptic.P256()
	case string(jose.RS256):
		pub, ok := k.Key.(*rsa.PublicKey)
		return ok && pub.N.BitLen() >= 2048
	}
	return false
}

func (v *Verifier) logRefusal(r *http.Request, e *Error) {
	if v.cfg.Logger == nil {
		return
	}
	v.cfg.Logger.DebugContext(r.Context(), "iammw: request refused", "status", e.Status, "reason", string(e.Reason), "jti", e.TokenID)
}
