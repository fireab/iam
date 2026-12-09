package oidcprovider

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/tenancy"
)

// ErrTenantNotEligible is returned by ChooseTenant for a Tenant the Account
// may not enter with the Client (not offered, or no longer eligible). The
// request stays open: the user can choose again.
var ErrTenantNotEligible = errors.New("oidcprovider: the tenant cannot be chosen")

// TenantChoice is what the tenant chooser (F4) shows for a request whose
// login is recorded and whose Active Tenant is still open.
type TenantChoice struct {
	ID        string // the AuthRequest
	UILocales []string
	Tenants   []tenancy.Tenant // eligible, by slug
	// Denied is set when no Tenant is eligible any more: the request is
	// gone and the browser goes back to the Client (Next.Step NextClient).
	Denied *Next
}

// waitingForTenant returns the request if it waits for the chooser, was
// authenticated with the browser's IAM Session, and still exists. Anything
// else is ErrLoginRequestNotFound: a request ID alone (it travels in URLs)
// must not let another browser pick the Tenant.
func (p *Provider) waitingForTenant(ctx context.Context, id string, sessionID uuid.UUID) (*authRequest, uuid.UUID, error) {
	ar, err := p.storage.requests.get(ctx, id)
	if err != nil {
		return nil, uuid.Nil, loginGone(err)
	}
	if !ar.authenticated() || ar.TenantID != uuid.Nil || sessionID == uuid.Nil || ar.SessionID != sessionID {
		return nil, uuid.Nil, ErrLoginRequestNotFound
	}
	accountID, err := identity.ParseSubject(ar.Subject)
	if err != nil {
		return nil, uuid.Nil, fmt.Errorf("oidcprovider: auth request subject: %w", err)
	}
	return ar, accountID, nil
}

// TenantChoices lists the Tenants the chooser offers: only eligible ones
// (active Membership, active Tenant, Client owned or enabled), computed
// now, not when the login finished. sessionID is the browser's IAM Session.
func (p *Provider) TenantChoices(ctx context.Context, id string, sessionID uuid.UUID) (TenantChoice, error) {
	ar, accountID, err := p.waitingForTenant(ctx, id, sessionID)
	if err != nil {
		return TenantChoice{}, err
	}
	c, err := p.storage.registry.Get(ctx, ar.ClientID)
	if err != nil {
		return TenantChoice{}, fmt.Errorf("oidcprovider: get client: %w", err)
	}
	var eligible []tenancy.Tenant
	if err := p.storage.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		eligible, err = tenancy.EligibleTenants(ctx, tx, accountID, c.ID, c.OwnerTenantID)
		return err
	}); err != nil {
		return TenantChoice{}, fmt.Errorf("oidcprovider: tenant choices: %w", err)
	}
	out := TenantChoice{ID: ar.ID, UILocales: ar.UILocales, Tenants: eligible}
	if len(eligible) == 0 {
		// Suspended or disabled everywhere since the login.
		next, err := p.endRequest(ctx, ar.ID, string(oidc.AccessDenied), "the user cannot use this client in the requested tenant")
		if err != nil {
			return TenantChoice{}, err
		}
		out.Denied = &next
	}
	return out, nil
}

// ChooseTenant records the user's pick in the tenant chooser (F4). The
// Tenant must be eligible now, whatever the page offered: a tampered form
// gets ErrTenantNotEligible, audited, and the request stays open. The pick
// becomes the last-used Tenant for the Account and Client.
func (p *Provider) ChooseTenant(ctx context.Context, id string, sessionID, tenantID uuid.UUID, actor audit.Actor) (Next, error) {
	ar, accountID, err := p.waitingForTenant(ctx, id, sessionID)
	if err != nil {
		return Next{}, err
	}
	c, err := p.storage.registry.Get(ctx, ar.ClientID)
	if err != nil {
		return Next{}, fmt.Errorf("oidcprovider: get client: %w", err)
	}
	actor.Type, actor.ID = audit.ActorAccount, &accountID
	details := map[string]any{"client_id": c.ClientID, "via": string(tenancy.ViaChooser)}
	ok := false
	err = p.storage.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		eligible, err := tenancy.EligibleTenants(ctx, tx, accountID, c.ID, c.OwnerTenantID)
		if err != nil {
			return err
		}
		if ok = slices.ContainsFunc(eligible, func(t tenancy.Tenant) bool { return t.ID == tenantID }); ok {
			return recordResolved(ctx, tx, actor, accountID, c.ID, tenantID, details)
		}
		return recordDenied(ctx, tx, actor, accountID, c.ID, details)
	})
	if err != nil {
		return Next{}, fmt.Errorf("oidcprovider: choose tenant: %w", err)
	}
	if !ok {
		return Next{}, ErrTenantNotEligible
	}
	return p.tenantSet(ctx, ar.ID, tenantID)
}
