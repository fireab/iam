package oidcprovider

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/clients"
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
	Tenants   []tenancy.Tenant // eligible, in slug order
	// Denied is set when no Tenant is eligible any more: the request is
	// gone and the browser goes back to the Client (Next.Step NextClient).
	Denied *Next
}

// waitingForTenant returns the request if it waits for the chooser, was
// authenticated with the browser's IAM Session, and still exists. Anything
// else is ErrLoginRequestNotFound: a request ID alone (it travels in URLs)
// must not let another browser pick the Tenant.
func (p *Provider) waitingForTenant(ctx context.Context, id string, sessionID uuid.UUID) (*authRequest, uuid.UUID, error) {
	return p.waiting(ctx, id, sessionID, func(ar *authRequest) bool { return ar.authenticated() && ar.TenantID == uuid.Nil })
}

// waiting returns the request and its Account if it is in the state the
// caller serves (is) and was authenticated with the browser's IAM Session.
func (p *Provider) waiting(ctx context.Context, id string, sessionID uuid.UUID, is func(*authRequest) bool) (*authRequest, uuid.UUID, error) {
	ar, err := p.storage.requests.get(ctx, id)
	if err != nil {
		return nil, uuid.Nil, loginGone(err)
	}
	if !is(ar) || sessionID == uuid.Nil || ar.SessionID != sessionID {
		return nil, uuid.Nil, ErrLoginRequestNotFound
	}
	accountID, err := identity.ParseSubject(ar.Subject)
	if err != nil {
		return nil, uuid.Nil, fmt.Errorf("oidcprovider: auth request subject: %w", err)
	}
	return ar, accountID, nil
}

// eligibleFor returns the request's Client and the Tenants the Account may
// enter with it now, inside an account-scoped transaction; then calls fn in
// the same transaction (for the audit records).
func (p *Provider) eligibleFor(ctx context.Context, ar *authRequest, accountID uuid.UUID, fn func(tx pgx.Tx, c clients.Client, eligible []tenancy.Tenant) error) error {
	c, err := p.storage.registry.Get(ctx, ar.ClientID)
	if err != nil {
		return fmt.Errorf("oidcprovider: get client: %w", err)
	}
	return p.storage.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		eligible, err := tenancy.EligibleTenants(ctx, tx, accountID, c.ID, c.OwnerTenantID)
		if err != nil {
			return err
		}
		return fn(tx, c, eligible)
	})
}

// TenantChoices lists the Tenants the chooser offers: only eligible ones
// (active Membership, active Tenant, Client owned or enabled), computed
// now, not when the login finished, in slug order. sessionID is the
// browser's IAM Session. When none is eligible any more, the refusal is
// audited and the request ends (TenantChoice.Denied).
func (p *Provider) TenantChoices(ctx context.Context, id string, sessionID uuid.UUID, actor audit.Actor) (TenantChoice, error) {
	ar, accountID, err := p.waitingForTenant(ctx, id, sessionID)
	if err != nil {
		return TenantChoice{}, err
	}
	out := TenantChoice{ID: ar.ID, UILocales: ar.UILocales}
	actor.Type, actor.ID = audit.ActorAccount, &accountID
	if err := p.eligibleFor(ctx, ar, accountID, func(tx pgx.Tx, c clients.Client, eligible []tenancy.Tenant) error {
		out.Tenants = eligible
		if len(eligible) > 0 {
			return nil
		}
		// Suspended or disabled everywhere since the login.
		return recordDenied(ctx, tx, actor, accountID, c.ID, map[string]any{"client_id": c.ClientID, "via": string(tenancy.ViaChooser)})
	}); err != nil {
		return TenantChoice{}, fmt.Errorf("oidcprovider: tenant choices: %w", err)
	}
	if len(out.Tenants) == 0 {
		next, err := p.endRequest(ctx, ar.ID, string(oidc.AccessDenied), accessDeniedText)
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
// is claimed on the request first, so of two concurrent picks only the
// winner is recorded: as the last-used Tenant for the Account and Client,
// and in the audit log.
func (p *Provider) ChooseTenant(ctx context.Context, id string, sessionID, tenantID uuid.UUID, actor audit.Actor) (Next, error) {
	ar, accountID, err := p.waitingForTenant(ctx, id, sessionID)
	if err != nil {
		return Next{}, err
	}
	actor.Type, actor.ID = audit.ActorAccount, &accountID
	var client clients.Client
	ok := false
	if err := p.eligibleFor(ctx, ar, accountID, func(tx pgx.Tx, c clients.Client, eligible []tenancy.Tenant) error {
		client = c
		if ok = slices.ContainsFunc(eligible, func(t tenancy.Tenant) bool { return t.ID == tenantID }); ok {
			return nil
		}
		return recordDenied(ctx, tx, actor, accountID, c.ID, map[string]any{"client_id": c.ClientID, "via": string(tenancy.ViaChooser)})
	}); err != nil {
		return Next{}, fmt.Errorf("oidcprovider: choose tenant: %w", err)
	}
	if !ok {
		return Next{}, ErrTenantNotEligible
	}
	next, err := p.tenantSet(ctx, ar.ID, tenantID, false)
	if err != nil {
		return Next{}, err
	}
	// No code before the browser follows next.URL, so a failure here can
	// still end the request instead of letting it log in unrecorded.
	if err := p.storage.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		return recordResolved(ctx, tx, actor, accountID, client.ID, tenantID, map[string]any{"client_id": client.ClientID, "via": string(tenancy.ViaChooser)})
	}); err != nil {
		slog.ErrorContext(ctx, "record chosen tenant", "err", err)
		if _, abErr := p.storage.requests.abandon(ctx, ar.ID, func(*authRequest) bool { return false }); abErr != nil {
			slog.ErrorContext(ctx, "end request after failed record", "err", abErr)
		}
		return Next{}, fmt.Errorf("oidcprovider: record chosen tenant: %w", err)
	}
	return next, nil
}
