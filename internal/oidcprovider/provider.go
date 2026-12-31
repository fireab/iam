package oidcprovider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/fireab/iam/internal/clients"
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
		SupportedScopes:          clients.StandardScopes,
		// Back-channel logout tokens carry sid (docs/04 F9).
		BackChannelLogoutSupported:        true,
		BackChannelLogoutSessionSupported: true,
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
	mux.Handle(AuthorizePath, p.perIP("authorize", rl.AuthorizeIP, tooManyText, authorizeParams(p.op)))
	mux.Handle(callbackPath, p.ownCallback(p.op))
	mux.Handle(TokenPath, p.perIP("token", rl.TokenIP, tooManyJSON, readForm(
		p.perClient("token", rl.TokenClient, tooManyJSON, p.serviceTokens(p.accessTokenType(p.clientAssertion(p.op)))))))
	mux.Handle(UserinfoPath, p.userinfoAuth(p.op))
	mux.Handle(RevokePath, p.perIP("revoke", rl.RevokeIP, tooManyJSON, readForm(withActor(p.clientAssertion(p.op)))))
	mux.Handle(IntrospectPath, p.perIP("introspect", rl.IntrospectIP, tooManyJSON, http.HandlerFunc(p.introspect)))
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

// authorizeParams handles what zitadel/oidc leaves out of the authorization
// request: it answers request_uri_not_supported (OIDC Core §6.2; the library
// would otherwise go on with the plain parameters as if it had not been
// sent), and passes the tenant parameter on to CreateAuthRequest.
func authorizeParams(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err == nil {
			if r.Form.Has("request_uri") {
				http.Error(w, "request_uri_not_supported", http.StatusBadRequest)
				return
			}
			if h := r.Form.Get(tenantParam); h != "" {
				r = r.WithContext(context.WithValue(r.Context(), tenantHintKey{}, h))
			}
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
	"sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "acr", "amr", "sid", "azp", "at_hash", "tenant_id", "tenant",
	"name", "given_name", "family_name", "locale", "picture", "updated_at", "email", "email_verified", "phone_number", "phone_number_verified",
	"roles", "permissions",
}

// discoveryConfig is the document, built once: it depends only on the
// issuer and the configuration (docs/02 §4: served from memory).
func (p *Provider) discoveryConfig(ctx context.Context) *oidc.DiscoveryConfiguration {
	ctx = op.ContextWithIssuer(ctx, p.issuer)
	d := op.CreateDiscoveryConfig(ctx, p.op, p.storage)
	d.ClaimsSupported = claimsSupported
	d.ACRValuesSupported = []string{token.ACRPassword, token.ACRMFA, token.ACRPhishingResistant}
	d.ResponseTypesSupported = []string{string(oidc.ResponseTypeCode)}
	d.ResponseModesSupported = []string{string(oidc.ResponseModeQuery)}
	d.GrantTypesSupported = []oidc.GrantType{oidc.GrantTypeCode, oidc.GrantTypeRefreshToken, oidc.GrantTypeClientCredentials}
	d.CodeChallengeMethodsSupported = []oidc.CodeChallengeMethod{oidc.CodeChallengeMethodS256}
	d.RequestParameterSupported = false
	d.RequestURIParameterSupported = false
	d.CheckSessionIframe = ""
	d.DeviceAuthorizationEndpoint = ""
	// Introspection needs an authenticated Client (and its opt-in): no
	// "none" here, unlike the token endpoint.
	d.IntrospectionEndpoint = p.issuer + IntrospectPath
	d.IntrospectionEndpointAuthMethodsSupported = []oidc.AuthMethod{oidc.AuthMethodBasic, oidc.AuthMethodPost, oidc.AuthMethodPrivateKeyJWT}
	d.IntrospectionEndpointAuthSigningAlgValuesSupported = nil
	for _, alg := range clients.AssertionAlgorithms {
		d.IntrospectionEndpointAuthSigningAlgValuesSupported = append(d.IntrospectionEndpointAuthSigningAlgValuesSupported, string(alg))
	}
	return d
}

// pendingOnly maps a lookup of an AuthRequest for the login UI: unknown,
// expired and completed ones are all ErrLoginRequestNotFound.
func pendingOnly(ar *authRequest, err error) error {
	switch {
	case errors.Is(err, errAuthRequestNotFound), errors.Is(err, ErrLoginRequestNotFound):
		return ErrLoginRequestNotFound
	case err != nil:
		return err
	case ar.authenticated():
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
	// TenantID is the only Tenant the request can end in, that of a Tenant
	// Client; else uuid.Nil. A tenant parameter does not count: a page that
	// showed its Tenant would tell anyone which Tenants exist.
	TenantID uuid.UUID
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
	out := LoginRequest{ID: ar.ID, ClientID: ar.ClientID, LoginHint: ar.LoginHint, UILocales: ar.UILocales,
		Prompt: ar.Prompt, MaxAge: ar.MaxAge, HintSubject: ar.HintSubject}
	// Only the look of the page depends on it: completing the login checks
	// the Client again.
	c, err := p.storage.registry.Get(ctx, ar.ClientID)
	if err != nil {
		slog.WarnContext(ctx, "login request: the client's tenant", "client_id", ar.ClientID, "err", err)
	} else if c.OwnerTenantID != nil {
		out.TenantID = *c.OwnerTenantID
	}
	return out, nil
}

// LoginRequired ends a prompt=none request that no IAM Session can answer
// (OIDC Core §3.1.2.6): the request is discarded and the browser goes back
// to the Client's (already validated) redirect URI with login_required.
func (p *Provider) LoginRequired(ctx context.Context, id string) (string, error) {
	// Read and delete in one transaction, so a login completing at the same
	// moment (authenticated, its Tenant being resolved) keeps its request.
	ar, err := p.storage.requests.abandon(ctx, id, (*authRequest).authenticated)
	if errors.Is(err, errAlreadyCompleted) {
		err = ErrLoginRequestNotFound
	}
	if err = pendingOnly(ar, err); err != nil {
		return "", err
	}
	return errorRedirect(ar, string(oidc.LoginRequired), "the user must sign in")
}

// errorRedirect is the Client's redirect URI (validated at authorize)
// carrying an OAuth error and the request's state (RFC 6749 §4.1.2.1).
func errorRedirect(ar *authRequest, errType, description string) (string, error) {
	u, err := url.Parse(ar.RedirectURI)
	if err != nil {
		return "", fmt.Errorf("oidcprovider: stored redirect URI: %w", err)
	}
	q := u.Query()
	q.Set("error", errType)
	q.Set("error_description", description)
	if ar.State != "" {
		q.Set("state", ar.State)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}
