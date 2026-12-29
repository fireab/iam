package oidcprovider

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/policy"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/tenancy"
	"github.com/fireab/iam/internal/token"
)

// refreshRequest is a validated refresh token, handed back by zitadel/oidc
// to CreateAccessAndRefreshTokens.
type refreshRequest struct {
	member memberClaims // set by the refresh's eligibility check
	info   session.RefreshInfo
	scopes []string
}

var _ op.RefreshTokenRequest = (*refreshRequest)(nil)

func (r *refreshRequest) GetAMR() []string       { return r.info.AMR }
func (r *refreshRequest) GetAudience() []string  { return []string{r.info.ClientID} }
func (r *refreshRequest) GetAuthTime() time.Time { return r.info.AuthTime }
func (r *refreshRequest) GetClientID() string    { return r.info.ClientID }
func (r *refreshRequest) GetScopes() []string    { return r.scopes }
func (r *refreshRequest) GetSubject() string     { return identity.Subject(r.info.AccountID) }

// SetCurrentScopes narrows the scopes to those the refresh asks for (the
// library has checked them against the Grant's). openid always stays: the
// response has an ID token, and without the scope the library would leave
// tenant_id and sid out of it.
func (r *refreshRequest) SetCurrentScopes(s []string) {
	if !slices.Contains(s, oidc.ScopeOpenID) {
		s = append([]string{oidc.ScopeOpenID}, s...)
	}
	r.scopes = s
}

// sessionBound is a token request that knows its login.
type sessionBound interface {
	sessionClaims() token.SessionClaims
	aboutMember() memberClaims
}

func (r *refreshRequest) aboutMember() memberClaims { return r.member }
func (a *authRequest) aboutMember() memberClaims    { return a.member }

func (r *refreshRequest) sessionClaims() token.SessionClaims {
	return token.SessionClaims{TenantID: r.info.TenantID, TenantSlug: r.member.tenantSlug, SessionID: r.info.SessionID, AuthTime: r.info.AuthTime, AMR: r.info.AMR, ACR: r.info.ACR}
}

func (a *authRequest) sessionClaims() token.SessionClaims {
	return token.SessionClaims{TenantID: a.TenantID, TenantSlug: a.member.tenantSlug, SessionID: a.SessionID, AuthTime: a.AuthTime, AMR: a.AMR, ACR: a.ACR}
}

// CreateAccessToken handles a code exchange without offline_access: the
// Grant is recorded, no refresh token is issued.
func (s *Storage) CreateAccessToken(ctx context.Context, req op.TokenRequest) (string, time.Time, error) {
	ar, ok := req.(*authRequest)
	if !ok {
		return "", time.Time{}, oidc.ErrUnsupportedGrantType()
	}
	_, ttl, err := s.authorize(ctx, ar, false)
	if err != nil {
		return "", time.Time{}, err
	}
	return newTokenID(), time.Now().Add(ttl), nil
}

// CreateAccessAndRefreshTokens handles a code exchange with offline_access
// (a new refresh token family) and a refresh (rotation, docs/04 F5).
func (s *Storage) CreateAccessAndRefreshTokens(ctx context.Context, req op.TokenRequest, current string) (string, string, time.Time, error) {
	switch r := req.(type) {
	case *authRequest:
		refresh, ttl, err := s.authorize(ctx, r, true)
		if err != nil {
			return "", "", time.Time{}, err
		}
		return newTokenID(), refresh, time.Now().Add(ttl), nil
	case *refreshRequest:
		c, err := s.registry.Get(ctx, r.info.ClientID)
		if err != nil {
			return "", "", time.Time{}, serverError(ctx, "get client", err)
		}
		// The policy in force now: a change since the last refresh applies
		// here (docs/06 §5).
		p, err := s.policies.Effective(ctx, r.info.TenantID, c.ID)
		if errors.Is(err, policy.ErrNotFound) { // the Tenant is gone
			return "", "", time.Time{}, oidc.ErrInvalidGrant().WithDescription(notEligibleText)
		}
		if err != nil {
			return "", "", time.Time{}, serverError(ctx, "effective policy", err)
		}
		next, err := s.sessions.Rotate(ctx, current, requestActor(ctx), refreshCheck(r, c), lifetimes(p))
		if err != nil {
			return "", "", time.Time{}, refreshError(ctx, err)
		}
		return newTokenID(), next, time.Now().Add(p.Tokens.AccessTokenTTL.D()), nil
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

// refreshCheck is the F5 re-check of a refresh token's Grant: Membership
// active, Tenant active, Client owned by or enabled for the Tenant, and for
// a Third-party Client a Consent that covers the Grant's scopes. It runs
// inside the rotation, after replay detection (a replayed token still
// revokes everything) and before the token is marked used (a refusal
// changes nothing). It records what the tokens say about the Member now and
// narrows the request to the scopes in effect; the Grant keeps the scopes
// it was given, so a Permission gained later counts at the next refresh.
// Reading them here, a failure leaves the refresh token usable.
func refreshCheck(r *refreshRequest, c clients.Client) session.RotateCheck {
	return func(ctx context.Context, tx pgx.Tx, info session.RefreshInfo) (bool, error) {
		if ok, err := consentCovers(ctx, tx, c, info.AccountID, info.TenantID, info.Scopes); err != nil || !ok {
			return false, err
		}
		member, scopes, err := resolveMember(ctx, tx, c, info.TenantID, info.AccountID, r.scopes)
		if errors.Is(err, errNotEligible) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		r.member, r.scopes = member, scopes
		return true, nil
	}
}

// lifetimes are the refresh token lifetimes of an effective policy.
func lifetimes(p policy.Policy) session.Lifetimes {
	return session.Lifetimes{Refresh: p.Tokens.RefreshTokenLifetime.D(), RefreshIdle: p.Tokens.RefreshTokenIdle.D()}
}

// authorize records the Grant of a code exchange in the request's Active
// Tenant and returns the first refresh token when withRefresh is set, and
// the access token lifetime of the effective policy.
func (s *Storage) authorize(ctx context.Context, ar *authRequest, withRefresh bool) (string, time.Duration, error) {
	c, err := s.registry.Get(ctx, ar.ClientID)
	if err != nil {
		return "", 0, serverError(ctx, "get client", err)
	}
	accountID, err := identity.ParseSubject(ar.Subject)
	if err != nil || ar.SessionID == uuid.Nil || ar.TenantID == uuid.Nil {
		return "", 0, serverError(ctx, "auth request subject", errors.New("auth request has no account, session or tenant"))
	}
	// Resolved at the login, up to ten minutes ago: a Membership suspended
	// or the Client disabled for the Tenant since then ends here.
	// What the tokens say about the Member is read in the same transaction.
	// The Grant records the scopes asked for, the tokens carry those in
	// effect (refreshCheck).
	requested := ar.Scopes
	err = s.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		var err error
		ar.member, ar.Scopes, err = resolveMember(ctx, tx, c, ar.TenantID, accountID, requested)
		return err
	})
	if errors.Is(err, errNotEligible) {
		return "", 0, oidc.ErrInvalidGrant().WithDescription(notEligibleText)
	}
	if err != nil {
		return "", 0, serverError(ctx, "check tenant", err)
	}
	p, err := s.policies.Effective(ctx, ar.TenantID, c.ID)
	if errors.Is(err, policy.ErrNotFound) { // the Tenant is gone
		return "", 0, oidc.ErrInvalidGrant().WithDescription(notEligibleText)
	}
	if err != nil {
		return "", 0, serverError(ctx, "effective policy", err)
	}
	limits, err := s.sessionLimits(ctx, p, accountID, ar.TenantID, c.ID)
	if err != nil {
		return "", 0, serverError(ctx, "session limit", err)
	}
	refresh, err := s.sessions.Authorize(ctx, session.GrantInput{
		SessionID: ar.SessionID, AccountID: accountID, ClientID: c.ID, ClientRef: c.ClientID,
		TenantID: ar.TenantID, Scopes: requested, Actor: requestActor(ctx), Lifetimes: lifetimes(p), Limits: limits,
		NeedsConsent: !c.FirstParty,
		// Checked above, but it may have ended since.
		Hold: func(ctx context.Context, tx pgx.Tx) (bool, error) {
			err := clients.Hold(ctx, tx, ar.TenantID, c)
			if err == nil {
				err = tenancy.HoldMembership(ctx, tx, ar.TenantID, accountID)
			}
			if errors.Is(err, clients.ErrNotFound) || errors.Is(err, tenancy.ErrMembershipNotFound) {
				return false, nil
			}
			return err == nil, err
		},
	}, withRefresh)
	switch {
	case errors.Is(err, session.ErrNotEligible):
		return "", 0, oidc.ErrInvalidGrant().WithDescription(notEligibleText)
	case errors.Is(err, session.ErrGrantRevoked):
		return "", 0, oidc.ErrInvalidGrant().WithDescription("the session was revoked; sign in again")
	case errors.Is(err, session.ErrNoConsent):
		return "", 0, oidc.ErrInvalidGrant().WithDescription("the user withdrew consent; sign in again")
	case errors.Is(err, session.ErrSessionLimit):
		// Another device signed in since the login checked (deny_new).
		return "", 0, oidc.ErrInvalidGrant().WithDescription("too many active sessions; sign out a device and sign in again")
	}
	if err != nil {
		return "", 0, serverError(ctx, "authorize grant", err)
	}
	return refresh, p.Tokens.AccessTokenTTL.D(), nil
}

// refreshError maps the session module's refresh errors to invalid_grant.
func refreshError(ctx context.Context, err error) error {
	switch {
	case errors.Is(err, session.ErrRefreshReuse):
		slog.WarnContext(ctx, "refresh token reuse detected; grant revoked")
		return oidc.ErrInvalidGrant().WithDescription("the refresh token is invalid")
	case errors.Is(err, session.ErrInvalidRefresh):
		return oidc.ErrInvalidGrant().WithDescription("the refresh token is invalid")
	case errors.Is(err, session.ErrNotEligible):
		return oidc.ErrInvalidGrant().WithDescription(notEligibleText)
	default:
		return serverError(ctx, "refresh", err)
	}
}

// GetPrivateClaimsFromRequest adds the access token claims the library
// does not set (token.AccessTokenClaims).
func (s *Storage) GetPrivateClaimsFromRequest(ctx context.Context, req op.TokenRequest, _ []string) (map[string]any, error) {
	// tenant_id is mandatory (docs/03 §7): an AuthRequest gets it at the
	// login, a refresh from its Grant. Any other request has none, so no
	// access token is signed for it.
	var sc token.SessionClaims
	var member memberClaims
	if sb, ok := req.(sessionBound); ok {
		sc, member = sb.sessionClaims(), sb.aboutMember()
	}
	claims, err := token.AccessTokenClaims(sc, req.GetScopes(), member.authority, member.mapped.accessToken)
	if err != nil {
		return nil, serverError(ctx, "token claims", err)
	}
	return claims, nil
}

// GetPrivateClaimsFromScopes is the library's fallback when it has no
// request. Without a request there is no Tenant, so it refuses: no access
// token without tenant_id.
func (s *Storage) GetPrivateClaimsFromScopes(ctx context.Context, _, _ string, _ []string) (map[string]any, error) {
	return nil, serverError(ctx, "token claims", token.ErrNoTenant)
}

func newTokenID() string { return uuid.Must(uuid.NewV7()).String() }

// SetUserinfoFromRequest fills the userinfo part of an ID token. The
// library copies it over the ID token's claims, so the subject must be set
// here or the ID token loses its sub. Profile and email claims are served
// by the userinfo endpoint (123ru7v3ck1), not put in the ID token unless
// the Client's Claim Mapping does.
//
// It also adds the ID token claims the library leaves out (sid; and
// auth_time, amr, acr after a refresh, see token.IDTokenClaims).
func (s *Storage) SetUserinfoFromRequest(ctx context.Context, userinfo *oidc.UserInfo, req op.IDTokenRequest, _ []string) error {
	userinfo.Subject = req.GetSubject()
	sb, ok := req.(sessionBound)
	if !ok {
		return serverError(ctx, "id token claims", token.ErrNoTenant)
	}
	_, fromRefresh := req.(*refreshRequest)
	claims, err := token.IDTokenClaims(sb.sessionClaims(), fromRefresh, sb.aboutMember().mapped.idToken)
	if err != nil {
		return serverError(ctx, "id token claims", err)
	}
	for k, v := range claims {
		userinfo.AppendClaims(k, v)
	}
	return nil
}
