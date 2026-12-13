package clients

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/events"
	"github.com/fireab/iam/internal/platform/db/dbgen"
	"github.com/fireab/iam/internal/session"
)

// ErrNotPlatformClient is returned when a per-Tenant enablement is asked
// for a Tenant Client: those belong to one Tenant and are not enabled
// anywhere else (docs/03 §4).
var ErrNotPlatformClient = errors.New("clients: not a platform client")

// ErrWrongScope is returned when an enablement call's transaction is not
// scoped to the Tenant it names: RLS would hide that Tenant's rows and the
// call would quietly change nothing.
var ErrWrongScope = errors.New("clients: transaction is not scoped to the tenant")

// IsPlatform reports whether c is a Platform Client (no owner Tenant).
func (c *Client) IsPlatform() bool { return c.OwnerTenantID == nil }

// VisibleIn reports whether c may be read or used in the Tenant: a Tenant
// Client only in its owner Tenant; a Platform Client anywhere (where it is
// usable depends on its enablement, see Eligible Tenants, docs/03 §5).
func (c *Client) VisibleIn(tenantID uuid.UUID) bool {
	return c.IsPlatform() || *c.OwnerTenantID == tenantID
}

// GetForTenant is Lookup as seen from one Tenant: another Tenant's Tenant
// Client is ErrNotFound, as if it did not exist. clients has no tenant RLS
// (docs/05 §3), so this is the read rule for tenant-scoped callers (the
// Management API, M5).
func GetForTenant(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, clientID string) (Client, error) {
	c, err := Lookup(ctx, tx, clientID)
	if err != nil {
		return Client{}, err
	}
	if !c.VisibleIn(tenantID) {
		return Client{}, ErrNotFound
	}
	return c, nil
}

// PlatformClientState is a Platform Client with its enablement in one
// Tenant (GET /platform-clients, docs/07 §3).
type PlatformClientState struct {
	ClientID string
	Enabled  bool
}

// ListPlatformClients lists the globally enabled Platform Clients and
// whether each is enabled in tx's Tenant. tx must be scoped to tenantID.
func ListPlatformClients(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID) ([]PlatformClientState, error) {
	if err := inTenantScope(ctx, tx, tenantID); err != nil {
		return nil, err
	}
	rows, err := dbgen.New(tx).ListPlatformClients(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("clients: list platform clients: %w", err)
	}
	out := make([]PlatformClientState, len(rows))
	for i, r := range rows {
		out[i] = PlatformClientState{ClientID: r.ClientID, Enabled: r.TenantEnabled}
	}
	return out, nil
}

// SetEnablement enables or disables a Platform Client for one Tenant
// (PUT /platform-clients/{cli}/enablement, docs/07 §3), in tx, which must
// be scoped to tenantID: the enablement table's RLS refuses any other
// Tenant. The change bumps the Client's version (trigger), so cached
// copies are not used again. Disabling revokes the Tenant's active Grants
// for the Client with their refresh tokens, and writes client.disabled
// (audit and outbox) and grant.revoked, all in tx. Setting the state it
// already has changes nothing.
func SetEnablement(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, c Client, enabled bool, by audit.Actor) error {
	if !c.IsPlatform() {
		return ErrNotPlatformClient
	}
	if err := inTenantScope(ctx, tx, tenantID); err != nil {
		return err
	}
	q := dbgen.New(tx)
	current, err := q.GetEnablement(ctx, dbgen.GetEnablementParams{TenantID: tenantID, ClientID: c.ID})
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("clients: get enablement: %w", err)
	}
	if err == nil && current == enabled {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) && !enabled {
		return nil // never enabled: nothing to disable
	}
	if err := q.UpsertEnablement(ctx, dbgen.UpsertEnablementParams{TenantID: tenantID, ClientID: c.ID, Enabled: enabled}); err != nil {
		return fmt.Errorf("clients: set enablement: %w", err)
	}
	details := map[string]any{"client_id": c.ClientID}
	action := "client.enabled"
	if !enabled {
		action = "client.disabled"
		revoked, err := session.RevokeClientGrants(ctx, tx, tenantID, c.ID, c.ClientID, "client_disabled")
		if err != nil {
			return err
		}
		details["grants_revoked"] = len(revoked)
	}
	if _, err := audit.AppendBy(ctx, tx, by, audit.Event{
		TenantID: &tenantID, Action: action, TargetType: "client", TargetID: &c.ID,
		Result: audit.Success, Details: details,
	}); err != nil {
		return fmt.Errorf("clients: %w", err)
	}
	if enabled {
		return nil // client.enabled is not a webhook event (docs/03 §9)
	}
	version, err := q.GetClientVersion(ctx, c.ClientID) // bumped by the enablement
	if err != nil {
		return fmt.Errorf("clients: get version: %w", err)
	}
	if _, err := events.Publish(ctx, tx, events.Event{TenantID: &tenantID, Type: action, Payload: clientEvent{
		ID: c.ID, ClientID: c.ClientID, Version: version,
	}}); err != nil {
		return fmt.Errorf("clients: %w", err)
	}
	return nil
}

// inTenantScope checks that tx is a tenant-scoped transaction for tenantID.
func inTenantScope(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID) error {
	var scope *string
	var current *uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT public.app_scope(), public.app_tenant_id()`).Scan(&scope, &current); err != nil {
		return fmt.Errorf("clients: read scope: %w", err)
	}
	if scope == nil || *scope != "tenant" || current == nil || *current != tenantID {
		return ErrWrongScope
	}
	return nil
}
