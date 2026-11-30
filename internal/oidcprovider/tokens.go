package oidcprovider

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/session"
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

// CreateAccessToken handles a code exchange without offline_access: the
// Grant is recorded, no refresh token is issued.
func (s *Storage) CreateAccessToken(ctx context.Context, req op.TokenRequest) (string, time.Time, error) {
	ar, ok := req.(*authRequest)
	if !ok {
		return "", time.Time{}, oidc.ErrUnsupportedGrantType()
	}
	if _, _, err := s.authorize(ctx, ar, false); err != nil {
		return "", time.Time{}, err
	}
	return newTokenID(), time.Now().Add(AccessTokenTTL), nil
}

// CreateAccessAndRefreshTokens handles a code exchange with offline_access
// (a new refresh token family) and a refresh (rotation, docs/04 F5).
func (s *Storage) CreateAccessAndRefreshTokens(ctx context.Context, req op.TokenRequest, current string) (string, string, time.Time, error) {
	switch r := req.(type) {
	case *authRequest:
		_, refresh, err := s.authorize(ctx, r, true)
		if err != nil {
			return "", "", time.Time{}, err
		}
		return newTokenID(), refresh, time.Now().Add(AccessTokenTTL), nil
	case *refreshRequest:
		_, next, err := s.sessions.Rotate(ctx, current, audit.Actor{Type: audit.ActorAccount})
		if err != nil {
			return "", "", time.Time{}, refreshError(ctx, err)
		}
		return newTokenID(), next, time.Now().Add(AccessTokenTTL), nil
	default:
		return "", "", time.Time{}, oidc.ErrUnsupportedGrantType()
	}
}

// TokenRequestByRefreshToken validates a refresh token without using it. A
// replayed token revokes its Grant here already (docs/04 F5).
func (s *Storage) TokenRequestByRefreshToken(ctx context.Context, token string) (op.RefreshTokenRequest, error) {
	info, err := s.sessions.Peek(ctx, token)
	if err != nil {
		return nil, refreshError(ctx, err)
	}
	return &refreshRequest{info: info, scopes: info.Scopes}, nil
}

// authorize records the Grant of a code exchange in the Client's Tenant.
func (s *Storage) authorize(ctx context.Context, ar *authRequest, withRefresh bool) (session.Grant, string, error) {
	c, err := s.registry.Get(ctx, ar.ClientID)
	if err != nil {
		return session.Grant{}, "", serverError(ctx, "get client", err)
	}
	if c.OwnerTenantID == nil {
		// Platform Clients need Active Tenant resolution (M2).
		return session.Grant{}, "", oidc.ErrUnauthorizedClient().WithDescription("platform clients are not supported yet")
	}
	accountID, err := identity.ParseSubject(ar.Subject)
	if err != nil || ar.SessionID == uuid.Nil {
		return session.Grant{}, "", serverError(ctx, "auth request subject", errors.New("auth request has no account or session"))
	}
	g, refresh, err := s.sessions.Authorize(ctx, session.GrantInput{
		SessionID: ar.SessionID, AccountID: accountID, ClientID: c.ID, TenantID: *c.OwnerTenantID,
		Scopes: ar.Scopes, ClientRef: c.ClientID,
	}, withRefresh)
	if err != nil {
		return session.Grant{}, "", serverError(ctx, "authorize grant", err)
	}
	return g, refresh, nil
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

// GetPrivateClaimsFromRequest adds the access token claims beyond the
// library's (iss, sub, aud, exp, iat, nbf, jti, client_id): scope (RFC 9068),
// sid (the IAM Session), auth_time, amr and acr.
func (s *Storage) GetPrivateClaimsFromRequest(_ context.Context, req op.TokenRequest, _ []string) (map[string]any, error) {
	claims := map[string]any{"scope": strings.Join(req.GetScopes(), " ")}
	var sid uuid.UUID
	var authTime time.Time
	var amr []string
	var acr string
	switch r := req.(type) {
	case *authRequest:
		sid, authTime, amr, acr = r.SessionID, r.AuthTime, r.AMR, r.ACR
	case *refreshRequest:
		sid, authTime, amr, acr = r.info.SessionID, r.info.AuthTime, r.info.AMR, r.info.ACR
	}
	if sid != uuid.Nil {
		claims["sid"] = sid.String()
	}
	if !authTime.IsZero() {
		claims["auth_time"] = authTime.Unix()
	}
	if len(amr) > 0 {
		claims["amr"] = amr
	}
	if acr != "" {
		claims["acr"] = acr
	}
	return claims, nil
}

// GetPrivateClaimsFromScopes is the library's fallback when it has no
// request; the scope claim is all it can know.
func (s *Storage) GetPrivateClaimsFromScopes(_ context.Context, _, _ string, scopes []string) (map[string]any, error) {
	return map[string]any{"scope": strings.Join(scopes, " ")}, nil
}

func newTokenID() string { return uuid.Must(uuid.NewV7()).String() }

// SetUserinfoFromRequest fills the userinfo part of an ID token. The
// library copies it over the ID token's claims, so the subject must be set
// here or the ID token loses its sub. Profile and email claims are served
// by the userinfo endpoint (123ru7v3ck1), not put in the ID token.
func (s *Storage) SetUserinfoFromRequest(_ context.Context, userinfo *oidc.UserInfo, req op.IDTokenRequest, _ []string) error {
	userinfo.Subject = req.GetSubject()
	return nil
}
