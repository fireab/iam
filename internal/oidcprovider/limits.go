package oidcprovider

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/policy"
	"github.com/fireab/iam/internal/session"
)

// sessionLimits are the Policy's session limits for an Account entering a
// Tenant with a Client (F11), each in its own scope: the Tenant layer's
// max_active counts the Account's sessions across the Tenant, the Client
// layers' (the stricter of the two) only those with this Client. on_limit
// is the effective Policy's (deny_new wins over evict_oldest). None when
// the effective Policy has no limit.
func (s *Storage) sessionLimits(ctx context.Context, pol policy.Policy, accountID, tenantID, clientID uuid.UUID) ([]session.Limit, error) {
	if pol.Session == nil || pol.Session.MaxActive == nil {
		return nil, nil
	}
	layers, err := s.policies.SessionLimits(ctx, tenantID, clientID)
	if err != nil {
		return nil, fmt.Errorf("oidcprovider: session limits: %w", err)
	}
	onLimit := policy.OnLimitEvictOldest
	if pol.Session.OnLimit != nil {
		onLimit = *pol.Session.OnLimit
	}
	var out []session.Limit
	if layers.Tenant != nil {
		out = append(out, session.Limit{Max: *layers.Tenant, OnLimit: onLimit,
			Scope: session.Scope{AccountID: accountID, TenantID: tenantID}})
	}
	if layers.Client != nil {
		out = append(out, session.Limit{Max: *layers.Client, OnLimit: onLimit,
			Scope: session.Scope{AccountID: accountID, TenantID: tenantID, ClientID: clientID, PerClient: true}})
	}
	return out, nil
}

// exceededLimit is the first of the limits that sessionID entering would
// exceed, with the Account's other sessions in its scope (oldest first),
// for the "too many active sessions" page. Nil when none is exceeded.
func (s *Storage) exceededLimit(ctx context.Context, limits []session.Limit, sessionID uuid.UUID) (*session.Limit, []session.Device, error) {
	for i := range limits {
		others, err := s.sessions.InScope(ctx, limits[i].Scope)
		if err != nil {
			return nil, nil, err
		}
		if limits[i].Over(sessionID, others) {
			return &limits[i], others, nil
		}
	}
	return nil, nil, nil
}

// denyNew reports whether the limits stop the login at Step-up rule 7
// (deny_new); evict_oldest limits are applied at the code exchange.
func denyNew(limits []session.Limit) bool {
	return len(limits) > 0 && limits[0].OnLimit == policy.OnLimitDenyNew
}

// SignOutDevice ends another of the Account's sessions in the scope of the
// session limit the login exceeds, from the "too many active sessions"
// Step-up page (F11, deny_new): its Grants in that scope are revoked. sessionID is the
// browser's IAM Session, which must be the request's. Then the login UI
// re-evaluates the Step-up. ErrLoginRequestNotFound when the request is not
// this browser's or not waiting; session.ErrNotFound when target holds no
// Grant in the scope, or no limit is exceeded any more.
func (p *Provider) SignOutDevice(ctx context.Context, id string, sessionID, target uuid.UUID, by audit.Actor) error {
	ar, err := p.storage.requests.get(ctx, id)
	if err != nil {
		return loginGone(err)
	}
	if !ar.waitingForStepUp() || sessionID == uuid.Nil || ar.SessionID != sessionID {
		return ErrLoginRequestNotFound
	}
	if target == sessionID {
		return session.ErrNotFound // this browser is the new session, not one to sign out
	}
	accountID, err := identity.ParseSubject(ar.Subject)
	if err != nil {
		return fmt.Errorf("oidcprovider: auth request subject: %w", err)
	}
	c, err := p.storage.registry.Get(ctx, ar.ClientID)
	if err != nil {
		return fmt.Errorf("oidcprovider: get client: %w", err)
	}
	pol, err := p.storage.policies.Effective(ctx, ar.TenantID, c.ID)
	if errors.Is(err, policy.ErrNotFound) {
		return ErrLoginRequestNotFound
	}
	if err != nil {
		return fmt.Errorf("oidcprovider: effective policy: %w", err)
	}
	limits, err := p.storage.sessionLimits(ctx, pol, accountID, ar.TenantID, c.ID)
	if err != nil {
		return err
	}
	lim, _, err := p.storage.exceededLimit(ctx, limits, sessionID)
	if err != nil {
		return err
	}
	if lim == nil {
		return session.ErrNotFound
	}
	return p.storage.sessions.SignOutInScope(ctx, lim.Scope, target, by)
}
