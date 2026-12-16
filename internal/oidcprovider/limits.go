package oidcprovider

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/google/uuid"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/policy"
	"github.com/fireab/iam/internal/session"
)

// sessionLimit is the effective Policy's session limit for an Account
// entering a Tenant with a Client, and its scope (F11): the Client in the
// Tenant when the Client's own Policy sets session.max_active, else the
// whole Tenant. Max 0: no limit.
func (s *Storage) sessionLimit(ctx context.Context, pol policy.Policy, accountID, tenantID, clientID uuid.UUID) (session.Limit, session.Scope, error) {
	sc := session.Scope{AccountID: accountID, TenantID: tenantID}
	if pol.Session == nil || pol.Session.MaxActive == nil {
		return session.Limit{}, sc, nil
	}
	perClient, err := s.policies.ClientSetsSessionLimit(ctx, tenantID, clientID)
	if err != nil {
		return session.Limit{}, sc, fmt.Errorf("oidcprovider: session limit scope: %w", err)
	}
	lim := session.Limit{Max: *pol.Session.MaxActive, OnLimit: policy.OnLimitEvictOldest, PerClient: perClient}
	if pol.Session.OnLimit != nil {
		lim.OnLimit = *pol.Session.OnLimit
	}
	if perClient {
		sc.ClientID, sc.PerClient = clientID, true
	}
	return lim, sc, nil
}

// activeSessions is the Step-up input for rule 7 (F11): how many of the
// Account's sessions would hold Grants in the scope once this one enters,
// or -1 when this session already holds one there (no new Grant counts),
// and the other sessions in the scope, for the deny_new page.
func (s *Storage) activeSessions(ctx context.Context, sc session.Scope, sessionID uuid.UUID) (int, []session.Device, error) {
	devices, err := s.sessions.InScope(ctx, sc)
	if err != nil {
		return 0, nil, err
	}
	if slices.ContainsFunc(devices, func(d session.Device) bool { return d.SessionID == sessionID }) {
		return -1, nil, nil
	}
	return len(devices) + 1, devices, nil
}

// SignOutDevice ends another of the Account's sessions in the session
// limit's scope, from the "too many active sessions" Step-up page (F11,
// deny_new): its Grants in the scope are revoked. sessionID is the
// browser's IAM Session, which must be the request's. Then the login UI
// re-evaluates the Step-up. ErrLoginRequestNotFound when the request is not
// this browser's or not waiting; session.ErrNotFound when target holds no
// Grant in the scope.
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
	_, sc, err := p.storage.sessionLimit(ctx, pol, accountID, ar.TenantID, c.ID)
	if err != nil {
		return err
	}
	return p.storage.sessions.SignOutInScope(ctx, sc, target, by)
}
