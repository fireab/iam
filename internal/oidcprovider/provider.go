package oidcprovider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	goredis "github.com/redis/go-redis/v9"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/fireab/iam/internal/platform/redis"
	"github.com/fireab/iam/internal/token"
)

// Protocol endpoint paths (docs/03 §2), relative to the issuer.
const (
	AuthorizePath  = "/oauth/authorize"
	TokenPath      = "/oauth/token" // #nosec G101 -- a URL path, not a credential
	JWKSPath       = "/oauth/jwks"
	UserinfoPath   = "/oidc/userinfo"
	RevokePath     = "/oauth/revoke"
	IntrospectPath = "/oauth/introspect"
	LogoutPath     = "/oidc/logout"
)

// ProviderConfig configures the OpenID Provider.
type ProviderConfig struct {
	// Issuer is IAM_ISSUER (ADR 0003: one issuer).
	Issuer string
	// AllowInsecure permits an http issuer; only for IAM_ENV=dev.
	AllowInsecure bool
	// CryptoKey keys zitadel/oidc's code construction (AES-GCM over the
	// AuthRequest ID). Derive it from the master key.
	CryptoKey [32]byte
	// RateLimits throttle the protocol endpoints; zero value: none.
	RateLimits RateLimits
}

// Provider is the zitadel/oidc OpenID Provider on our Storage.
type Provider struct {
	op      *op.Provider
	storage *Storage
	issuer  string

	discoveryDoc []byte // built once in NewProvider: it depends only on the configuration
	limits       RateLimits
}

// NewProvider builds the provider with our endpoint paths and the M1
// feature set: authorization code with PKCE S256, client_secret_basic and
// private_key_jwt, refresh tokens; no request objects, no form-post client
// secrets, no device flow.
func NewProvider(cfg ProviderConfig, s *Storage) (*Provider, error) {
	if cfg.Issuer == "" {
		return nil, errors.New("oidcprovider: issuer is required")
	}
	if cfg.CryptoKey == [32]byte{} {
		return nil, errors.New("oidcprovider: crypto key is required")
	}
	opts := []op.Option{
		op.WithCustomAuthEndpoint(op.NewEndpoint(strings.TrimPrefix(AuthorizePath, "/"))),
		op.WithCustomTokenEndpoint(op.NewEndpoint(strings.TrimPrefix(TokenPath, "/"))),
		op.WithCustomKeysEndpoint(op.NewEndpoint(strings.TrimPrefix(JWKSPath, "/"))),
		op.WithCustomUserinfoEndpoint(op.NewEndpoint(strings.TrimPrefix(UserinfoPath, "/"))),
		op.WithCustomRevocationEndpoint(op.NewEndpoint(strings.TrimPrefix(RevokePath, "/"))),
		op.WithCustomIntrospectionEndpoint(op.NewEndpoint(strings.TrimPrefix(IntrospectPath, "/"))),
		op.WithCustomEndSessionEndpoint(op.NewEndpoint(strings.TrimPrefix(LogoutPath, "/"))),
	}
	if cfg.AllowInsecure {
		opts = append(opts, op.WithAllowInsecure())
	}
	p, err := op.NewProvider(&op.Config{
		CryptoKey:                cfg.CryptoKey,
		DefaultLogoutRedirectURI: LoggedOutPath,
		CodeMethodS256:           true,
		AuthMethodPost:           true, // docs/08 §1.7; each Client is held to its registered method
		AuthMethodPrivateKeyJWT:  true,
		GrantTypeRefreshToken:    true,
		RequestObjectSupported:   false,
		SupportedScopes:          []string{oidc.ScopeOpenID, oidc.ScopeProfile, oidc.ScopeEmail, oidc.ScopeOfflineAccess},
	}, s, op.StaticIssuer(cfg.Issuer), opts...)
	if err != nil {
		return nil, fmt.Errorf("oidcprovider: %w", err)
	}
	if s.jwks == nil {
		return nil, errors.New("oidcprovider: storage needs a JWKS cache")
	}
	pr := &Provider{op: p, storage: s, issuer: cfg.Issuer, limits: cfg.RateLimits}
	if pr.discoveryDoc, err = json.Marshal(pr.discoveryConfig(context.Background())); err != nil {
		return nil, fmt.Errorf("oidcprovider: discovery document: %w", err)
	}
	return pr, nil
}

// Discovery paths (docs/03 §2).
const (
	DiscoveryPath  = "/.well-known/openid-configuration"
	ASMetadataPath = "/.well-known/oauth-authorization-server"
)

// Handler serves the protocol endpoints and discovery. Mount it for
// /.well-known/, /oauth/ and /oidc/.
func (p *Provider) Handler() http.Handler {
	mux := http.NewServeMux()
	discovery := cacheFor(discoveryMaxAge, http.HandlerFunc(p.discovery))
	mux.Handle("GET "+DiscoveryPath, discovery)
	mux.Handle("GET "+ASMetadataPath, discovery)
	rl := p.limits
	mux.Handle(AuthorizePath, p.perIP("authorize", rl.AuthorizeIP, tooManyText, refuseRequestURI(p.op)))
	mux.Handle(TokenPath, p.perIP("token", rl.TokenIP, tooManyJSON,
		p.perClient("token", rl.TokenClient, tooManyJSON, p.accessTokenType(p.op))))
	mux.Handle(UserinfoPath, p.userinfoAuth(p.op))
	mux.Handle(RevokePath, p.perIP("revoke", rl.RevokeIP, tooManyJSON, withActor(p.op)))
	mux.Handle(LogoutPath, p.logout(p.op))
	mux.Handle(JWKSPath, cacheFor(jwksMaxAge, p.op))
	mux.Handle("/", p.op)
	return mux
}

// Cache lifetimes of the public metadata. JWKS changes are announced ahead
// (next keys), so verifiers can cache it; they refetch on an unknown kid.
const (
	discoveryMaxAge = time.Hour
	jwksMaxAge      = 5 * time.Minute
)

// cacheFor lets clients and proxies cache a public, credential-free
// response.
func cacheFor(d time.Duration, next http.Handler) http.Handler {
	value := fmt.Sprintf("public, max-age=%d", int(d.Seconds()))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", value)
		next.ServeHTTP(w, r)
	})
}

// refuseRequestURI answers request_uri_not_supported (OIDC Core §6.2):
// zitadel/oidc does not parse request_uri and would otherwise go on with the
// plain parameters as if it had not been sent.
func refuseRequestURI(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err == nil && r.Form.Has("request_uri") {
			http.Error(w, "request_uri_not_supported", http.StatusBadRequest)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// discovery serves zitadel/oidc's metadata corrected to what this provider
// accepts: the library hard-codes implicit and hybrid response types and
// the implicit and jwt-bearer grants, all of which we refuse (docs/03 §3,
// docs/08 §1.1). Clients must not be told otherwise.
func (p *Provider) discovery(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(p.discoveryDoc) // #nosec G705 -- our own static JSON document
}

// claimsSupported are the claims this provider can return (docs/03 §7).
var claimsSupported = []string{
	"sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "acr", "amr", "sid", "azp", "at_hash", "tenant_id",
	"name", "given_name", "family_name", "locale", "picture", "updated_at", "email", "email_verified",
}

// discoveryConfig is the document, built once: it depends only on the
// issuer and the configuration (docs/02 §4: served from memory).
func (p *Provider) discoveryConfig(ctx context.Context) *oidc.DiscoveryConfiguration {
	ctx = op.ContextWithIssuer(ctx, p.issuer)
	d := op.CreateDiscoveryConfig(ctx, p.op, p.storage)
	d.ClaimsSupported = claimsSupported
	// Only what a login can achieve today: password (docs/03 §7); mfa and
	// phr arrive with the second factors (M4).
	d.ACRValuesSupported = []string{token.ACRPassword}
	d.ResponseTypesSupported = []string{string(oidc.ResponseTypeCode)}
	d.ResponseModesSupported = []string{string(oidc.ResponseModeQuery)}
	d.GrantTypesSupported = []oidc.GrantType{oidc.GrantTypeCode, oidc.GrantTypeRefreshToken}
	d.CodeChallengeMethodsSupported = []oidc.CodeChallengeMethod{oidc.CodeChallengeMethodS256}
	d.RequestParameterSupported = false
	d.RequestURIParameterSupported = false
	d.CheckSessionIframe = ""
	d.DeviceAuthorizationEndpoint = ""
	// Introspection is opt-in and comes later: not advertised.
	d.IntrospectionEndpoint = ""
	d.IntrospectionEndpointAuthMethodsSupported, d.IntrospectionEndpointAuthSigningAlgValuesSupported = nil, nil
	return d
}

// CompleteLogin records a finished login on the AuthRequest and returns the
// URL to send the browser to: the provider's callback, which issues the
// code and redirects to the Client. The login UI calls it.
func (p *Provider) CompleteLogin(ctx context.Context, authRequestID string, l Login) (string, error) {
	if err := p.storage.CompleteAuthRequest(ctx, authRequestID, l); err != nil {
		if errors.Is(err, errAuthRequestNotFound) || errors.Is(err, errAlreadyCompleted) {
			return "", ErrLoginRequestNotFound
		}
		return "", err
	}
	return op.AuthCallbackURL(p.op)(op.ContextWithIssuer(ctx, p.issuer), authRequestID), nil
}

// pendingOnly maps a lookup of an AuthRequest for the login UI: unknown,
// expired and completed ones are all ErrLoginRequestNotFound.
func pendingOnly(ar *authRequest, err error) error {
	switch {
	case errors.Is(err, errAuthRequestNotFound), errors.Is(err, ErrLoginRequestNotFound):
		return ErrLoginRequestNotFound
	case err != nil:
		return err
	case ar.Done():
		return ErrLoginRequestNotFound
	}
	return nil
}

// ErrLoginRequestNotFound is returned for an unknown, expired or already
// completed AuthRequest.
var ErrLoginRequestNotFound = errors.New("oidcprovider: sign-in request not found, expired or already used")

// LoginRequest is what the login UI needs to know about an AuthRequest.
type LoginRequest struct {
	ID        string
	ClientID  string
	LoginHint string
	UILocales []string
	Prompt    []string
	MaxAge    *uint // seconds; 0 when prompt=login asks for a fresh login
	// HintSubject is the sub of the request's id_token_hint, if any: only
	// that Account's session may answer it.
	HintSubject string
}

// PromptNone reports whether the request forbids any interaction.
func (l LoginRequest) PromptNone() bool { return slices.Contains(l.Prompt, oidc.PromptNone) }

// PromptLogin reports whether the request asks for credentials even when
// the browser has an IAM Session.
func (l LoginRequest) PromptLogin() bool { return slices.Contains(l.Prompt, oidc.PromptLogin) }

// LoginRequest returns a pending AuthRequest for the login UI. A completed
// one is not offered again.
func (p *Provider) LoginRequest(ctx context.Context, id string) (LoginRequest, error) {
	ar, err := p.storage.requests.get(ctx, id)
	if err = pendingOnly(ar, err); err != nil {
		return LoginRequest{}, err
	}
	return LoginRequest{ID: ar.ID, ClientID: ar.ClientID, LoginHint: ar.LoginHint, UILocales: ar.UILocales,
		Prompt: ar.Prompt, MaxAge: ar.MaxAge, HintSubject: ar.HintSubject}, nil
}

// LoginRequired ends a prompt=none request that no IAM Session can answer
// (OIDC Core §3.1.2.6): the request is discarded and the browser goes back
// to the Client's (already validated) redirect URI with login_required.
func (p *Provider) LoginRequired(ctx context.Context, id string) (string, error) {
	// Read and delete in one transaction, so a login completing at the same
	// moment cannot lose its request after issuing a code.
	var ar authRequest
	err := p.storage.requests.update(ctx, id, func(cur *authRequest, remaining time.Duration) (time.Duration, error) {
		if cur.Done() {
			return 0, errAlreadyCompleted
		}
		ar = *cur
		return remaining, nil
	}, func(pipe goredis.Pipeliner) { pipe.Del(ctx, redis.AuthRequestKey(id)) })
	if errors.Is(err, errAlreadyCompleted) {
		err = ErrLoginRequestNotFound
	}
	if err = pendingOnly(&ar, err); err != nil {
		return "", err
	}
	u, err := url.Parse(ar.RedirectURI)
	if err != nil {
		return "", fmt.Errorf("oidcprovider: stored redirect URI: %w", err)
	}
	q := u.Query()
	q.Set("error", string(oidc.LoginRequired))
	q.Set("error_description", "the user must sign in")
	if ar.State != "" {
		q.Set("state", ar.State)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}
