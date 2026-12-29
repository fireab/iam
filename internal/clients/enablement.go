package clients

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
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
	ID       uuid.UUID
	ClientID string
	Name     string
	Type     Type
	Enabled  bool
	Version  int64 // of the enablement; 0: never enabled
}

// ListPlatformClients lists a page of the globally enabled Platform Clients
// by ID and whether each is enabled in tx's Tenant. tx must be scoped to
// tenantID.
func ListPlatformClients(ctx context.Context, tx pgx.Tx, tenantID, after uuid.UUID, limit int32) ([]PlatformClientState, error) {
	q := dbgen.New(tx)
	if err := inTenantScope(ctx, q, tenantID); err != nil {
		return nil, err
	}
	rows, err := q.ListPlatformClients(ctx, dbgen.ListPlatformClientsParams{TenantID: tenantID, After: after, PageSize: limit})
	if err != nil {
		return nil, fmt.Errorf("clients: list platform clients: %w", err)
	}
	out := make([]PlatformClientState, len(rows))
	for i, r := range rows {
		out[i] = PlatformClientState{ID: r.ID, ClientID: r.ClientID, Name: r.Name, Type: r.Type, Enabled: r.TenantEnabled, Version: r.EnablementVersion}
	}
	return out, nil
}

// LockEnablement returns a Platform Client's enablement in the Tenant for a
// change, or ErrNotFound for a Client that is not one the Tenant can enable.
func LockEnablement(ctx context.Context, tx pgx.Tx, tenantID, id uuid.UUID) (Client, PlatformClientState, error) {
	c, err := LookupByID(ctx, tx, id)
	if err != nil {
		return Client{}, PlatformClientState{}, err
	}
	if !c.IsPlatform() || !c.Enabled {
		return Client{}, PlatformClientState{}, ErrNotFound
	}
	st := PlatformClientState{ID: c.ID, ClientID: c.ClientID, Name: c.Name, Type: c.Type}
	r, err := dbgen.New(tx).LockEnablement(ctx, dbgen.LockEnablementParams{TenantID: tenantID, ClientID: id})
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return Client{}, PlatformClientState{}, fmt.Errorf("clients: lock enablement: %w", err)
	}
	st.Enabled, st.Version = r.Enabled, r.Version // zero without a row
	return c, st, nil
}

// Hold keeps a Client the Tenant uses from being disabled or deleted until
// tx, scoped to the Tenant, ends. ErrNotFound if the Tenant does not use it.
// Take it before any other lock (docs/04 F10).
func Hold(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, c Client) error {
	q := dbgen.New(tx)
	var err error
	if c.IsPlatform() {
		_, err = q.HoldEnablement(ctx, dbgen.HoldEnablementParams{TenantID: tenantID, ClientID: c.ID})
	} else {
		_, err = q.HoldTenantClient(ctx, dbgen.HoldTenantClientParams{ID: c.ID, TenantID: tenantID})
	}
	if err != nil {
		return dbErr("hold", err)
	}
	return nil
}

// GetUsable returns a Client the Tenant uses: its own, or a Platform Client
// it has enabled. Any other is ErrNotFound.
func GetUsable(ctx context.Context, tx pgx.Tx, tenantID, id uuid.UUID) (Client, error) {
	c, err := LookupByID(ctx, tx, id)
	if err != nil {
		return Client{}, err
	}
	if !c.VisibleIn(tenantID) {
		return Client{}, ErrNotFound
	}
	if !c.IsPlatform() {
		return c, nil
	}
	e, err := dbgen.New(tx).GetEnablement(ctx, dbgen.GetEnablementParams{TenantID: tenantID, ClientID: id})
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return Client{}, fmt.Errorf("clients: get enablement: %w", err)
	}
	if !e.Enabled || !c.Enabled {
		return Client{}, ErrNotFound
	}
	return c, nil
}

// Audit actions of SetEnablement; client.disabled is also a webhook event
// (docs/03 §9), client.enabled is not.
const (
	actionEnabled  = "client.enabled"
	actionDisabled = "client.disabled"
)

// SetEnablement enables or disables a Platform Client for one Tenant
// (PUT /platform-clients/{cli}/enablement, docs/07 §3), in tx, which must
// be scoped to tenantID (ErrWrongScope otherwise). The change is one
// statement, so of concurrent calls only one changes the state; setting
// the state it already has changes nothing. A change bumps the Client's
// version (trigger), so cached copies are not used again. Disabling
// revokes the Tenant's active Grants for the Client with their refresh
// tokens, and writes client.disabled (audit and outbox) and grant.revoked,
// all in tx.
func SetEnablement(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, c Client, enabled bool, by audit.Actor) error {
	if !c.IsPlatform() {
		return ErrNotPlatformClient
	}
	q := dbgen.New(tx)
	if err := inTenantScope(ctx, q, tenantID); err != nil {
		return err
	}
	var n int64
	var err error
	action := actionDisabled
	if enabled {
		action = actionEnabled
		n, err = q.EnableClientInTenant(ctx, dbgen.EnableClientInTenantParams{TenantID: tenantID, ClientID: c.ID})
	} else {
		n, err = q.DisableClientInTenant(ctx, dbgen.DisableClientInTenantParams{TenantID: tenantID, ClientID: c.ID})
	}
	if err != nil {
		return fmt.Errorf("clients: set enablement: %w", err)
	}
	if n == 0 {
		return nil // already in that state
	}
	details := map[string]any{}
	if !enabled {
		revoked, err := session.RevokeClientGrants(ctx, tx, tenantID, c.ID, c.ClientID, session.ReasonClientDisabled)
		if err != nil {
			return err
		}
		details["grants_revoked"] = len(revoked)
	}
	version, err := q.GetClientVersion(ctx, c.ClientID) // bumped by the enablement
	if err != nil {
		return fmt.Errorf("clients: get version: %w", err)
	}
	c.Version = version
	return recordIn(ctx, tx, by, &tenantID, c, action, details, !enabled)
}

// inTenantScope checks that the transaction is scoped to tenantID: RLS
// would otherwise hide that Tenant's rows and a call would quietly change
// nothing.
func inTenantScope(ctx context.Context, q *dbgen.Queries, tenantID uuid.UUID) error {
	sc, err := q.CurrentScope(ctx)
	if err != nil {
		return fmt.Errorf("clients: read scope: %w", err)
	}
	if sc.Scope != "tenant" || sc.TenantID != tenantID.String() {
		return ErrWrongScope
	}
	return nil
}
