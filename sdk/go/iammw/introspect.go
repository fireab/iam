package iammw

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// Introspection turns on introspection mode (docs/13 §6): after the checks
// of §3, every token is also put to the IAM's introspection endpoint, so a
// revoked token stops working at once. It needs a confidential Client with
// introspection enabled, the one this API is registered as.
//
// The answer is never cached. A request is served only if the IAM answers
// 200 with "active": true; "active": false is 401 invalid_token, and any
// other outcome (network error, timeout, 429, 5xx, a refusal of the Client's
// own authentication) is 503: an error is never a yes.
type Introspection struct {
	// Auth authenticates this API to the IAM: [ClientSecretBasic],
	// [ClientSecretPost] or [PrivateKeyJWT], the method the Client is
	// registered with.
	Auth ClientAuth
	// Endpoint is the introspection endpoint. Default: the one in discovery.
	Endpoint string
	// Timeout bounds one call. Default 2 s.
	Timeout time.Duration
}

func (i *Introspection) check() error {
	if i.Auth == nil {
		return errors.New("iammw: Introspection.Auth is required")
	}
	if i.Endpoint != "" {
		return checkURL("Introspection.Endpoint", i.Endpoint)
	}
	return nil
}

// ClientAuth is how this API authenticates to the IAM.
type ClientAuth interface {
	apply(req *http.Request, form url.Values, issuer string, now time.Time) error
}

type secretBasic struct{ id, secret string }

// ClientSecretBasic authenticates with the Basic header (client_secret_basic).
func ClientSecretBasic(clientID, secret string) ClientAuth { return secretBasic{clientID, secret} }

func (a secretBasic) apply(req *http.Request, _ url.Values, _ string, _ time.Time) error {
	// RFC 6749 §2.3.1: both parts form-urlencoded first.
	req.SetBasicAuth(url.QueryEscape(a.id), url.QueryEscape(a.secret))
	return nil
}

type secretPost struct{ id, secret string }

// ClientSecretPost authenticates with the form body (client_secret_post).
func ClientSecretPost(clientID, secret string) ClientAuth { return secretPost{clientID, secret} }

func (a secretPost) apply(_ *http.Request, form url.Values, _ string, _ time.Time) error {
	form.Set("client_id", a.id)
	form.Set("client_secret", a.secret)
	return nil
}

type keyJWT struct {
	id, kid string
	key     any
}

// PrivateKeyJWT authenticates with a signed assertion (RFC 7523): key is an
// *ecdsa.PrivateKey on P-256 (ES256) or an *rsa.PrivateKey (RS256), kid names
// its public half as registered. A new assertion is made for every call,
// because each one works once.
func PrivateKeyJWT(clientID, kid string, key any) ClientAuth { return keyJWT{clientID, kid, key} }

func (a keyJWT) apply(_ *http.Request, form url.Values, issuer string, now time.Time) error {
	var alg jose.SignatureAlgorithm
	switch k := a.key.(type) {
	case *ecdsa.PrivateKey:
		alg = jose.ES256
		_ = k
	case *rsa.PrivateKey:
		alg = jose.RS256
	default:
		return errors.New("iammw: PrivateKeyJWT needs an *ecdsa.PrivateKey or an *rsa.PrivateKey")
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: jose.JSONWebKey{Key: a.key, KeyID: a.kid}},
		(&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		return err
	}
	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		return err
	}
	claims, err := json.Marshal(map[string]any{
		"iss": a.id, "sub": a.id, "aud": issuer,
		"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": base64.RawURLEncoding.EncodeToString(jti),
	})
	if err != nil {
		return err
	}
	jws, err := signer.Sign(claims)
	if err != nil {
		return err
	}
	assertion, err := jws.CompactSerialize()
	if err != nil {
		return err
	}
	form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
	form.Set("client_assertion", assertion)
	return nil
}

// introspect asks the IAM about token and applies docs/13 §6 to the answer.
func (v *Verifier) introspect(ctx context.Context, token string, p *Principal) *Error {
	in := v.cfg.Introspection
	endpoint := in.Endpoint
	if endpoint == "" {
		endpoint = v.keys.introspectionEndpoint()
	}
	if endpoint == "" {
		return unavailable(ReasonIntrospectionUnavailable)
	}
	timeout := in.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	form := url.Values{"token": {token}, "token_type_hint": {"access_token"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, nil)
	if err != nil {
		return unavailable(ReasonIntrospectionUnavailable)
	}
	if err := in.Auth.apply(req, form, v.cfg.Issuer, v.cfg.Clock()); err != nil {
		return unavailable(ReasonIntrospectionUnavailable)
	}
	body := form.Encode()
	req.Body = io.NopCloser(strings.NewReader(body))
	req.ContentLength = int64(len(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := v.cfg.HTTPClient.Do(req) // #nosec G704 -- the endpoint is the issuer's, https or loopback
	if err != nil {
		return unavailable(ReasonIntrospectionUnavailable)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return unavailable(ReasonIntrospectionUnavailable)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxFetchedSize))
	if err != nil {
		return unavailable(ReasonIntrospectionUnavailable)
	}
	var ans struct {
		Active      *bool           `json:"active"`
		Issuer      string          `json:"iss"`
		Subject     string          `json:"sub"`
		Audience    json.RawMessage `json:"aud"`
		TenantID    string          `json:"tenant_id"`
		Roles       *[]string       `json:"roles"`
		Permissions *[]string       `json:"permissions"`
	}
	if json.Unmarshal(raw, &ans) != nil || ans.Active == nil {
		return unavailable(ReasonIntrospectionUnavailable)
	}
	if !*ans.Active {
		return withID(invalid(ReasonInactive), p.TokenID)
	}
	// The answer must describe this very token (docs/13 §6).
	if ans.Issuer != v.cfg.Issuer || ans.Subject != p.AccountID || ans.TenantID != p.TenantID || !audienceHas(ans.Audience, v.cfg.Audience) {
		return withID(invalid(ReasonClaims), p.TokenID)
	}
	// What the Member holds now replaces what the token was issued with.
	if ans.Roles != nil {
		p.Roles = *ans.Roles
	}
	if ans.Permissions != nil {
		p.Permissions = *ans.Permissions
	}
	return nil
}
