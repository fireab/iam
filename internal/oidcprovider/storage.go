package oidcprovider

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/platform/redis"
	"github.com/fireab/iam/internal/token"
)

// notYet marks the parts of op.Storage that later M1 tickets implement:
// the token endpoint (123ru7v3ck0), userinfo (123ru7v3ck1), revocation and
// logout (123ru7v3ck2). Until then those endpoints answer server_error. A
// new error each time: the library writes the request's state into it.
func notYet() *oidc.Error { return oidc.ErrServerError().WithDescription("not implemented yet") }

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
	case errors.Is(err, errAuthRequestNotFound):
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
	pool     *db.Pool
	rdb      *redis.Client
}

var _ op.Storage = (*Storage)(nil)

// NewStorage returns the adapter.
func NewStorage(pool *db.Pool, rdb *redis.Client, registry *clients.Registry, auth *clients.Authenticator, signer token.Signer) *Storage {
	return &Storage{registry: registry, auth: auth, requests: newAuthRequests(rdb), signer: signer, pool: pool, rdb: rdb}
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
	return client{c}, nil
}

// AuthorizeClientIDSecret checks client_secret_basic credentials.
func (s *Storage) AuthorizeClientIDSecret(ctx context.Context, clientID, secret string) error {
	_, err := s.auth.Authenticate(ctx, clients.Credentials{ClientID: clientID, Secret: secret})
	if err != nil && !errors.Is(err, clients.ErrInvalidClient) {
		return serverError(ctx, "authorize client", err)
	}
	return err
}

// GetKeyByIDAndClientID returns a private_key_jwt Client's public key.
func (s *Storage) GetKeyByIDAndClientID(ctx context.Context, keyID, clientID string) (*jose.JSONWebKey, error) {
	c, err := s.registry.Get(ctx, clientID)
	if err != nil {
		return nil, err
	}
	if !c.Enabled || c.AuthMethod != clients.AuthPrivateKeyJWT {
		return nil, errors.New("oidcprovider: client has no keys")
	}
	keys := c.Keys.Key(keyID)
	if len(keys) != 1 {
		return nil, errors.New("oidcprovider: unknown key")
	}
	return &keys[0], nil
}

// --- Authorization requests ---

// CreateAuthRequest applies the hard baseline (docs/08 §1) that the library
// leaves to us, then stores the request. The library has already checked
// the Client, the exact redirect URI, response_type against the Client's
// (code only) and the PKCE method if one was sent. Errors here are sent to
// the redirect URI with the request's state.
func (s *Storage) CreateAuthRequest(ctx context.Context, r *oidc.AuthRequest, _ string) (op.AuthRequest, error) {
	if err := checkBaseline(r); err != nil {
		return nil, err
	}
	c, err := s.GetClientByClientID(ctx, r.ClientID)
	if err != nil {
		return nil, err
	}
	// Only scopes the Client is registered for, standard ones included (the
	// library lets standard scopes through on its own).
	r.Scopes = slices.DeleteFunc(r.Scopes, func(sc string) bool { return !c.IsScopeAllowed(sc) })
	if !slices.Contains(r.Scopes, oidc.ScopeOpenID) {
		return nil, oidc.ErrInvalidScope().WithDescription("openid is required and must be allowed for this client")
	}
	// No IAM Session exists yet (sessions arrive with the login flow), so a
	// request that forbids the login page cannot succeed.
	if slices.Contains(r.Prompt, oidc.PromptNone) {
		return nil, oidc.ErrLoginRequired()
	}
	ar, err := s.requests.create(ctx, r)
	if err != nil {
		return nil, serverError(ctx, "create auth request", err)
	}
	return ar, nil
}

// checkBaseline enforces docs/08 §1 items 1 and 3: authorization code with
// PKCE S256 for every Client, state always, nonce whenever openid is asked.
func checkBaseline(r *oidc.AuthRequest) error {
	switch {
	case r.ResponseType != oidc.ResponseTypeCode:
		// Second guard: the library already refuses response types the
		// Client lacks (unauthorized_client), and Clients have only code.
		// RFC 6749 §4.1.2.1; zitadel/oidc has no helper for this code.
		return &oidc.Error{ErrorType: "unsupported_response_type", Description: "only response_type=code is supported"}
	case r.CodeChallenge == "" || r.CodeChallengeMethod != oidc.CodeChallengeMethodS256:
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

// CompleteAuthRequest records a finished login on the authRequest; the
// login UI calls it before redirecting to the provider's callback.
func (s *Storage) CompleteAuthRequest(ctx context.Context, id string, l Login) error {
	return s.requests.complete(ctx, id, l)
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
func (s *Storage) KeySet(context.Context) ([]op.Key, error) {
	return keySet(s.signer), nil
}

// Health reports whether PostgreSQL and Redis answer.
func (s *Storage) Health(ctx context.Context) error {
	if err := s.pool.Ping(ctx); err != nil {
		return err
	}
	return s.rdb.Ping(ctx)
}

// --- Later M1 tickets (token, userinfo, revocation, logout) ---

// CreateAccessToken is implemented by the token endpoint ticket.
func (s *Storage) CreateAccessToken(context.Context, op.TokenRequest) (string, time.Time, error) {
	return "", time.Time{}, notYet()
}

// CreateAccessAndRefreshTokens is implemented by the token endpoint ticket.
func (s *Storage) CreateAccessAndRefreshTokens(context.Context, op.TokenRequest, string) (string, string, time.Time, error) {
	return "", "", time.Time{}, notYet()
}

// TokenRequestByRefreshToken is implemented by the token endpoint ticket.
func (s *Storage) TokenRequestByRefreshToken(context.Context, string) (op.RefreshTokenRequest, error) {
	return nil, notYet()
}

// TerminateSession is implemented by the logout ticket.
func (s *Storage) TerminateSession(context.Context, string, string) error { return notYet() }

// RevokeToken is implemented by the revocation ticket.
func (s *Storage) RevokeToken(context.Context, string, string, string) *oidc.Error { return notYet() }

// GetRefreshTokenInfo knows no refresh tokens until the token endpoint ticket.
func (s *Storage) GetRefreshTokenInfo(context.Context, string, string) (string, string, error) {
	return "", "", op.ErrInvalidRefreshToken
}

// SetUserinfoFromScopes is deprecated in zitadel/oidc and stays empty.
func (s *Storage) SetUserinfoFromScopes(context.Context, *oidc.UserInfo, string, string, []string) error {
	return nil
}

// SetUserinfoFromToken is implemented by the userinfo ticket.
func (s *Storage) SetUserinfoFromToken(context.Context, *oidc.UserInfo, string, string, string) error {
	return notYet()
}

// SetIntrospectionFromToken is implemented with introspection (opt-in, later).
func (s *Storage) SetIntrospectionFromToken(context.Context, *oidc.IntrospectionResponse, string, string, string) error {
	return notYet()
}

// GetPrivateClaimsFromScopes is implemented with the token claims.
func (s *Storage) GetPrivateClaimsFromScopes(context.Context, string, string, []string) (map[string]any, error) {
	return nil, notYet()
}

// ValidateJWTProfileScopes never succeeds: the JWT profile grant is not
// offered (docs/03 §3).
func (s *Storage) ValidateJWTProfileScopes(context.Context, string, []string) ([]string, error) {
	return nil, fmt.Errorf("oidcprovider: jwt-bearer grant not supported")
}
