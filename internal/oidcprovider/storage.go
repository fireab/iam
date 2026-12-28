package oidcprovider

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"

	"github.com/go-jose/go-jose/v4"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/platform/redis"
	"github.com/fireab/iam/internal/policy"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/tenancy"
	"github.com/fireab/iam/internal/token"
)

// serverError logs an internal failure and returns a bare server_error.
// The library can write an error's full text, wrapped causes included, into
// the response (docs/08: no internals in responses), so the cause stays in
// our logs only.
func serverError(ctx context.Context, op string, err error) *oidc.Error {
	slog.ErrorContext(ctx, "oidc storage failure", "op", op, "err", err)
	return oidc.ErrServerError()
}

// clientError maps the AuthRequest store's expected refusals to fixed
// client-facing errors, and anything else to serverError.
func clientError(ctx context.Context, op string, err error) error {
	switch {
	case errors.Is(err, errAuthRequestNotFound), errors.Is(err, ErrLoginRequestNotFound):
		return oidc.ErrInvalidRequest().WithDescription("the authorization request is unknown or expired")
	case errors.Is(err, errCodeNotFound):
		return oidc.ErrInvalidGrant().WithDescription("the authorization code is invalid, expired or already used")
	case errors.Is(err, errCodeAlreadyIssued), errors.Is(err, errNotDone):
		return oidc.ErrInvalidRequest().WithDescription("the authorization request cannot issue a code")
	default:
		return serverError(ctx, op, err)
	}
}

// Storage implements op.Storage on top of the domain modules (ADR 0001,
// docs/02 §3). This ticket covers the authorization side: Clients,
// AuthRequests, codes and signing keys.
type Storage struct {
	registry *clients.Registry
	auth     *clients.Authenticator
	requests *authRequests
	signer   token.Signer
	sessions *session.Store
	jwks     *token.JWKSCache
	pool     *db.Pool
	rdb      *redis.Client
	policies *policy.Resolver
	sends    func(identity.Kind) bool
}

// StorageDeps are the modules the adapter delegates to.
type StorageDeps struct {
	Pool     *db.Pool
	Redis    *redis.Client
	Registry *clients.Registry
	Auth     *clients.Authenticator
	Signer   token.Signer
	Sessions *session.Store
	// JWKS serves the published keys (required).
	JWKS *token.JWKSCache
	// Sends reports whether codes can be sent to an Identifier kind
	// (contact.Service.Sends); nil means none can.
	Sends func(identity.Kind) bool
}

var _ op.Storage = (*Storage)(nil)

// NewStorage returns the adapter.
func NewStorage(d StorageDeps) *Storage {
	if d.Sends == nil {
		d.Sends = func(identity.Kind) bool { return false }
	}
	return &Storage{
		sends:    d.Sends,
		registry: d.Registry, auth: d.Auth, requests: newAuthRequests(d.Redis), signer: d.Signer,
		sessions: d.Sessions, jwks: d.JWKS, pool: d.Pool, rdb: d.Redis,
		policies: policy.NewResolver(d.Pool, d.Redis),
	}
}

// --- Clients ---

// GetClientByClientID returns an enabled Client. Unknown and disabled
// Clients are plain errors (the library answers invalid_request).
func (s *Storage) GetClientByClientID(ctx context.Context, clientID string) (op.Client, error) {
	c, err := s.registry.Get(ctx, clientID)
	switch {
	case errors.Is(err, clients.ErrNotFound):
		return nil, err
	case err != nil:
		return nil, serverError(ctx, "get client", err)
	case !c.Enabled:
		return nil, errors.New("oidcprovider: client disabled")
	}
	return client{c: c, asserted: assertedClient(ctx) == clientID}, nil
}

// AuthorizeClientIDSecret checks client_secret_basic and client_secret_post
// credentials; where the secret came from is in the context
// (withRequestActor), and must match the Client's method. A Client whose
// assertion was verified has nothing more to prove.
func (s *Storage) AuthorizeClientIDSecret(ctx context.Context, clientID, secret string) error {
	if clientID != "" && assertedClient(ctx) == clientID {
		return nil
	}
	_, err := s.auth.Authenticate(ctx, clients.Credentials{ClientID: clientID, Secret: secret, SecretVia: secretTransport(ctx)})
	if err != nil && !errors.Is(err, clients.ErrInvalidClient) {
		return serverError(ctx, "authorize client", err)
	}
	return err
}

// GetKeyByIDAndClientID always refuses: the library's own check of a client
// assertion accepts a jti again and again. Provider.clientAssertion checks
// assertions before the library sees the request.
func (s *Storage) GetKeyByIDAndClientID(context.Context, string, string) (*jose.JSONWebKey, error) {
	return nil, errors.New("oidcprovider: the library's client assertion check is not used")
}

// --- Authorization requests ---

// CreateAuthRequest applies the hard baseline (docs/08 §1) that the library
// leaves to us, then stores the request. The library has already checked
// the Client, the exact redirect URI, response_type against the Client's
// (code only) and the PKCE method if one was sent. Errors here are sent to
// the redirect URI with the request's state.
func (s *Storage) CreateAuthRequest(ctx context.Context, r *oidc.AuthRequest, hintSubject string) (op.AuthRequest, error) {
	c, err := s.GetClientByClientID(ctx, r.ClientID)
	if err != nil {
		return nil, err
	}
	registered, ok := c.(client)
	if !ok {
		return nil, serverError(ctx, "client type", errors.New("unexpected client implementation"))
	}
	if err := checkBaseline(r, registered.c.PKCEOptional); err != nil {
		return nil, err
	}
	// Only scopes the Client is registered for, standard ones included (the
	// library lets standard scopes through on its own).
	r.Scopes = slices.DeleteFunc(r.Scopes, func(sc string) bool { return !c.IsScopeAllowed(sc) })
	if !slices.Contains(r.Scopes, oidc.ScopeOpenID) {
		return nil, oidc.ErrInvalidScope().WithDescription("openid is required and must be allowed for this client")
	}
	// The tenant parameter is kept for Active Tenant resolution after the
	// login (docs/03 §5). Only its shape is checked here: whether it names
	// a Tenant the Account may enter is decided, and refused alike for
	// every reason, once the Account is known.
	hint, err := tenancy.ParseTenantHint(tenantHint(ctx))
	if err != nil {
		return nil, oidc.ErrInvalidRequest().WithDescription("tenant must be a tenant slug or ID")
	}
	// prompt=none goes on to the login UI too: it answers with the
	// browser's IAM Session or sends login_required back (Provider.LoginRequired).
	ar, err := s.requests.create(ctx, r, hintSubject, hint.String())
	if err != nil {
		return nil, serverError(ctx, "create auth request", err)
	}
	return ar, nil
}

// checkBaseline enforces docs/08 §1 items 1 and 3: authorization code with
// PKCE S256 (optional only for a confidential Client registered so), state
// always, nonce whenever openid is asked.
func checkBaseline(r *oidc.AuthRequest, pkceOptional bool) error {
	switch {
	case r.ResponseType != oidc.ResponseTypeCode:
		// Second guard: the library already refuses response types the
		// Client lacks (unauthorized_client), and Clients have only code.
		// RFC 6749 §4.1.2.1; zitadel/oidc has no helper for this code.
		return &oidc.Error{ErrorType: "unsupported_response_type", Description: "only response_type=code is supported"}
	case r.CodeChallenge == "" && !pkceOptional, r.CodeChallenge != "" && r.CodeChallengeMethod != oidc.CodeChallengeMethodS256:
		return oidc.ErrInvalidRequest().WithDescription("PKCE with code_challenge_method=S256 is required")
	case r.State == "":
		return oidc.ErrInvalidRequest().WithDescription("state is required")
	case slices.Contains(r.Scopes, oidc.ScopeOpenID) && r.Nonce == "":
		return oidc.ErrInvalidRequest().WithDescription("nonce is required with the openid scope")
	case r.ResponseMode != "" && r.ResponseMode != oidc.ResponseModeQuery:
		return oidc.ErrInvalidRequest().WithDescription("only response_mode=query is supported")
	}
	return nil
}

// AuthRequestByID returns a stored AuthRequest.
func (s *Storage) AuthRequestByID(ctx context.Context, id string) (op.AuthRequest, error) {
	ar, err := s.requests.get(ctx, id)
	if err != nil {
		return nil, clientError(ctx, "get auth request", err)
	}
	return ar, nil
}

// AuthRequestByCode consumes the code: it works once (docs/08 §1.3).
func (s *Storage) AuthRequestByCode(ctx context.Context, code string) (op.AuthRequest, error) {
	ar, err := s.requests.byCode(ctx, code)
	if err != nil {
		return nil, clientError(ctx, "auth request by code", err)
	}
	return ar, nil
}

// SaveAuthCode binds the code the library issued to an authenticated AuthRequest (one code per request, 60 s).
func (s *Storage) SaveAuthCode(ctx context.Context, id, code string) error {
	if err := s.requests.saveCode(ctx, id, code); err != nil {
		return clientError(ctx, "save code", err)
	}
	return nil
}

// DeleteAuthRequest removes an AuthRequest once its code was exchanged.
func (s *Storage) DeleteAuthRequest(ctx context.Context, id string) error {
	if err := s.requests.delete(ctx, id); err != nil {
		return serverError(ctx, "delete auth request", err)
	}
	return nil
}

// --- Keys ---

// SigningKey returns the active key as an opaque signer over our Signer.
func (s *Storage) SigningKey(context.Context) (op.SigningKey, error) {
	return signingKey{s.signer}, nil
}

// SignatureAlgorithms lists the algorithms tokens are signed with.
func (s *Storage) SignatureAlgorithms(context.Context) ([]jose.SignatureAlgorithm, error) {
	return []jose.SignatureAlgorithm{s.signer.Algorithm()}, nil
}

// KeySet returns the published public keys (JWKS).
func (s *Storage) KeySet(ctx context.Context) ([]op.Key, error) {
	set, err := s.keys(ctx)
	if err != nil {
		return nil, serverError(ctx, "jwks", err)
	}
	return keySet(set), nil
}

// keys returns the published public keys, always including the key this
// instance signs with: until a running instance reloads its Signer after a
// rotation (123ru7v3kbd), its key may already be retired, or past the
// retired window, in the database, and its tokens must still verify.
func (s *Storage) keys(ctx context.Context) (jose.JSONWebKeySet, error) {
	set, err := s.jwks.Get(ctx)
	if err != nil {
		return jose.JSONWebKeySet{}, err
	}
	if own := s.signer.PublicKey(); len(set.Key(own.KeyID)) == 0 {
		set.Keys = append(slices.Clone(set.Keys), own)
	}
	return set, nil
}

// Health reports whether PostgreSQL and Redis answer.
func (s *Storage) Health(ctx context.Context) error {
	if err := s.pool.Ping(ctx); err != nil {
		return err
	}
	return s.rdb.Ping(ctx)
}

// --- Not offered ---

// SetUserinfoFromScopes is deprecated in zitadel/oidc and stays empty.
func (s *Storage) SetUserinfoFromScopes(context.Context, *oidc.UserInfo, string, string, []string) error {
	return nil
}

// SetIntrospectionFromToken always refuses: introspection is answered by
// Provider.introspect, never by the library's handler.
func (s *Storage) SetIntrospectionFromToken(context.Context, *oidc.IntrospectionResponse, string, string, string) error {
	return errors.New("oidcprovider: the library's introspection handler is not used")
}

// ValidateJWTProfileScopes never succeeds: the JWT profile grant is not
// offered (docs/03 §3).
func (s *Storage) ValidateJWTProfileScopes(context.Context, string, []string) ([]string, error) {
	return nil, fmt.Errorf("oidcprovider: jwt-bearer grant not supported")
}
