package oidcprovider

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/token"
)

// AccessTokenTTL is the access token lifetime (docs/03 §7: 5–15 min, set by
// policy later).
const AccessTokenTTL = 10 * time.Minute

// refreshRequest is a validated refresh token, handed back by zitadel/oidc
// to CreateAccessAndRefreshTokens.
type refreshRequest struct {
	info   session.RefreshInfo
	scopes []string
}

var _ op.RefreshTokenRequest = (*refreshRequest)(nil)

func (r *refreshRequest) GetAMR() []string            { return r.info.AMR }
func (r *refreshRequest) GetAudience() []string       { return []string{r.info.ClientID} }
func (r *refreshRequest) GetAuthTime() time.Time      { return r.info.AuthTime }
func (r *refreshRequest) GetClientID() string         { return r.info.ClientID }
func (r *refreshRequest) GetScopes() []string         { return r.scopes }
func (r *refreshRequest) GetSubject() string          { return identity.Subject(r.info.AccountID) }
func (r *refreshRequest) SetCurrentScopes(s []string) { r.scopes = s }

// sessionBound is a token request that knows its login.
type sessionBound interface {
	sessionClaims() token.SessionClaims
}

func (r *refreshRequest) sessionClaims() token.SessionClaims {
	return token.SessionClaims{TenantID: r.info.TenantID, SessionID: r.info.SessionID, AuthTime: r.info.AuthTime, AMR: r.info.AMR, ACR: r.info.ACR}
}

func (a *authRequest) sessionClaims() token.SessionClaims {
	return token.SessionClaims{TenantID: a.TenantID, SessionID: a.SessionID, AuthTime: a.AuthTime, AMR: a.AMR, ACR: a.ACR}
}

// CreateAccessToken handles a code exchange without offline_access: the
// Grant is recorded, no refresh token is issued.
func (s *Storage) CreateAccessToken(ctx context.Context, req op.TokenRequest) (string, time.Time, error) {
	ar, ok := req.(*authRequest)
	if !ok {
		return "", time.Time{}, oidc.ErrUnsupportedGrantType()
	}
	if _, err := s.authorize(ctx, ar, false); err != nil {
		return "", time.Time{}, err
	}
	return newTokenID(), time.Now().Add(AccessTokenTTL), nil
}

// CreateAccessAndRefreshTokens handles a code exchange with offline_access
// (a new refresh token family) and a refresh (rotation, docs/04 F5).
func (s *Storage) CreateAccessAndRefreshTokens(ctx context.Context, req op.TokenRequest, current string) (string, string, time.Time, error) {
	switch r := req.(type) {
	case *authRequest:
		refresh, err := s.authorize(ctx, r, true)
		if err != nil {
			return "", "", time.Time{}, err
		}
		return newTokenID(), refresh, time.Now().Add(AccessTokenTTL), nil
	case *refreshRequest:
		next, err := s.sessions.Rotate(ctx, current, requestActor(ctx))
		if err != nil {
			return "", "", time.Time{}, refreshError(ctx, err)
		}
		return newTokenID(), next, time.Now().Add(AccessTokenTTL), nil
	default:
		return "", "", time.Time{}, oidc.ErrUnsupportedGrantType()
	}
}

// TokenRequestByRefreshToken reads a refresh token without changing
// anything: the library has not yet checked that the authenticated Client
// owns it. Replay detection happens in Rotate, after that check.
func (s *Storage) TokenRequestByRefreshToken(ctx context.Context, rt string) (op.RefreshTokenRequest, error) {
	info, err := s.sessions.LookupRefresh(ctx, rt)
	if err != nil {
		return nil, refreshError(ctx, err)
	}
	return &refreshRequest{info: info, scopes: info.Scopes}, nil
}

// authorize records the Grant of a code exchange in the request's Active
// Tenant and returns the first refresh token when withRefresh is set.
func (s *Storage) authorize(ctx context.Context, ar *authRequest, withRefresh bool) (string, error) {
	c, err := s.registry.Get(ctx, ar.ClientID)
	if err != nil {
		return "", serverError(ctx, "get client", err)
	}
	accountID, err := identity.ParseSubject(ar.Subject)
	if err != nil || ar.SessionID == uuid.Nil || ar.TenantID == uuid.Nil {
		return "", serverError(ctx, "auth request subject", errors.New("auth request has no account, session or tenant"))
	}
	// Resolved at the login, up to ten minutes ago: a Membership suspended
	// or the Client disabled for the Tenant since then ends here.
	ok, err := s.stillEligible(ctx, accountID, c.ID, ar.TenantID, c.OwnerTenantID)
	if err != nil {
		return "", serverError(ctx, "check tenant", err)
	}
	if !ok {
		return "", oidc.ErrInvalidGrant().WithDescription("the account can no longer use this client in the tenant")
	}
	refresh, err := s.sessions.Authorize(ctx, session.GrantInput{
		SessionID: ar.SessionID, AccountID: accountID, ClientID: c.ID, ClientRef: c.ClientID,
		TenantID: ar.TenantID, Scopes: ar.Scopes, Actor: requestActor(ctx),
	}, withRefresh)
	if errors.Is(err, session.ErrGrantRevoked) {
		return "", oidc.ErrInvalidGrant().WithDescription("the session was revoked; sign in again")
	}
	if err != nil {
		return "", serverError(ctx, "authorize grant", err)
	}
	return refresh, nil
}

// refreshError maps the session module's refresh errors to invalid_grant.
func refreshError(ctx context.Context, err error) error {
	switch {
	case errors.Is(err, session.ErrRefreshReuse):
		slog.WarnContext(ctx, "refresh token reuse detected; grant revoked")
		return oidc.ErrInvalidGrant().WithDescription("the refresh token is invalid")
	case errors.Is(err, session.ErrInvalidRefresh):
		return oidc.ErrInvalidGrant().WithDescription("the refresh token is invalid")
	default:
		return serverError(ctx, "refresh", err)
	}
}

// GetPrivateClaimsFromRequest adds the access token claims the library
// does not set (token.AccessTokenClaims).
func (s *Storage) GetPrivateClaimsFromRequest(ctx context.Context, req op.TokenRequest, _ []string) (map[string]any, error) {
	var sc token.SessionClaims
	if sb, ok := req.(sessionBound); ok {
		sc = sb.sessionClaims()
		// tenant_id is mandatory (docs/03 §7): an AuthRequest gets it from
		// authorize() during the code exchange, a refresh from its Grant.
		if sc.TenantID == uuid.Nil {
			return nil, serverError(ctx, "token claims", errors.New("no tenant for the token"))
		}
	}
	return token.AccessTokenClaims(sc, req.GetScopes()), nil
}

// GetPrivateClaimsFromScopes is the library's fallback when it has no
// request; the scope claim is all it can know.
func (s *Storage) GetPrivateClaimsFromScopes(_ context.Context, _, _ string, scopes []string) (map[string]any, error) {
	return token.AccessTokenClaims(token.SessionClaims{}, scopes), nil
}

func newTokenID() string { return uuid.Must(uuid.NewV7()).String() }

// SetUserinfoFromRequest fills the userinfo part of an ID token. The
// library copies it over the ID token's claims, so the subject must be set
// here or the ID token loses its sub. Profile and email claims are served
// by the userinfo endpoint (123ru7v3ck1), not put in the ID token.
//
// It also adds the ID token claims the library leaves out (sid; and
// auth_time, amr, acr after a refresh, see token.IDTokenClaims).
func (s *Storage) SetUserinfoFromRequest(_ context.Context, userinfo *oidc.UserInfo, req op.IDTokenRequest, _ []string) error {
	userinfo.Subject = req.GetSubject()
	if sb, ok := req.(sessionBound); ok {
		_, fromRefresh := req.(*refreshRequest)
		for k, v := range token.IDTokenClaims(sb.sessionClaims(), fromRefresh) {
			userinfo.AppendClaims(k, v)
		}
	}
	return nil
}
