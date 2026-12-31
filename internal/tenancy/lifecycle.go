package tenancy

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/events"
	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/platform/db/dbgen"
	"github.com/fireab/iam/internal/session"
)

// SuspensionGrace is how long a suspended Tenant can be restored (docs/04
// F15). After it the Tenant's data is purged.
const SuspensionGrace = 30 * 24 * time.Hour

var (
	// ErrNotActive means the Tenant is suspended or deleted already.
	ErrNotActive = errors.New("tenancy: tenant not active")
	// ErrNotRestorable means the Tenant is not suspended, or its
	// SuspensionGrace is over.
	ErrNotRestorable = errors.New("tenancy: tenant cannot be restored")
)

// SuspendTenant suspends an active Tenant at now, inside a platform-scoped tx,
// and returns when its data is purged unless it is restored before. Nobody can
// sign in to it and its Service Clients stop working, since both need an
// active Tenant; the Grants there are revoked. Audited and published as
// tenant.suspended. A Platform Admin must give a reason
// (session.ErrReasonRequired). ErrNotFound, ErrNotActive.
func SuspendTenant(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, now time.Time, by audit.Actor) (time.Time, error) {
	if err := session.RequireReason(by); err != nil {
		return time.Time{}, err
	}
	purge := now.Add(SuspensionGrace)
	if _, err := dbgen.New(tx).SuspendTenant(ctx, dbgen.SuspendTenantParams{ID: tenantID, Now: db.At(now), PurgeAfter: db.At(purge)}); err != nil {
		return time.Time{}, statusUnchanged(ctx, tx, tenantID, err, ErrNotActive)
	}
	n, err := session.RevokeTenantGrants(ctx, tx, tenantID)
	if err != nil {
		return time.Time{}, err
	}
	until := purge.UTC().Format(time.RFC3339)
	if err := recordTenant(ctx, tx, tenantID, "tenant.suspended", map[string]any{"grants_revoked": n, "purge_after": until}, by); err != nil {
		return time.Time{}, err
	}
	if _, err := events.Publish(ctx, tx, events.Event{TenantID: &tenantID, Type: "tenant.suspended", Payload: map[string]any{"purge_after": until}}); err != nil {
		return time.Time{}, fmt.Errorf("tenancy: %w", err)
	}
	return purge, nil
}

// RestoreTenant makes a suspended Tenant active again, with all it had, as
// long as its SuspensionGrace is not over at now. The revoked Grants stay
// revoked: its Members sign in again. Audited as tenant.restored.
// ErrNotFound, ErrNotRestorable.
func RestoreTenant(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, now time.Time, by audit.Actor) error {
	if err := session.RequireReason(by); err != nil {
		return err
	}
	if _, err := dbgen.New(tx).RestoreTenant(ctx, dbgen.RestoreTenantParams{ID: tenantID, Now: db.At(now)}); err != nil {
		return statusUnchanged(ctx, tx, tenantID, err, ErrNotRestorable)
	}
	return recordTenant(ctx, tx, tenantID, "tenant.restored", nil, by)
}

// statusUnchanged is the error for a status change that failed with err: when
// no row matched, ErrNotFound or, if the Tenant exists, refused.
func statusUnchanged(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, err, refused error) error {
	if !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("tenancy: change status: %w", err)
	}
	if _, err := GetTenant(ctx, tx, tenantID); err != nil {
		return err
	}
	return refused
}

// TenantsToPurge lists suspended Tenants whose SuspensionGrace is over at now.
func TenantsToPurge(ctx context.Context, tx pgx.Tx, now time.Time, limit int32) ([]uuid.UUID, error) {
	ids, err := dbgen.New(tx).ListTenantsToPurge(ctx, dbgen.ListTenantsToPurgeParams{Now: db.At(now), Batch: limit})
	if err != nil {
		return nil, fmt.Errorf("tenancy: list tenants to purge: %w", err)
	}
	return ids, nil
}

// PurgeTenant deletes everything a suspended Tenant has: Memberships, Attributes, Roles, its Clients,
// policies, webhooks. What stays, with status deleted, is its ID, name and
// slug, which its audit log needs and no other Tenant can take. Accounts are
// never deleted with a Tenant (ADR 0002). tx is platform-scoped. Audited as
// tenant.purged.
//
// The system purges at now only what is due: a Tenant whose SuspensionGrace is
// not over is left (false). A Platform Admin, with a reason, need not wait for
// that. false also stands for a Tenant that is not suspended.
func PurgeTenant(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, now time.Time, by audit.Actor) (bool, error) {
	if err := session.RequireReason(by); err != nil {
		return false, err
	}
	q := dbgen.New(tx)
	t, err := q.LockSuspendedTenant(ctx, tenantID)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("tenancy: lock tenant: %w", err)
	}
	if by.Type != audit.ActorPlatformAdmin && t.PurgeAfter.Time.After(now) {
		return false, nil
	}
	members, err := q.CountMembers(ctx, tenantID)
	if err != nil {
		return false, fmt.Errorf("tenancy: count members: %w", err)
	}
	// Deleting the row deletes whatever refers to it, also in tables that are
	// added later.
	if err := q.DeleteTenant(ctx, tenantID); err != nil {
		return false, fmt.Errorf("tenancy: purge tenant: %w", err)
	}
	if err := q.InsertDeletedTenant(ctx, dbgen.InsertDeletedTenantParams{
		ID: t.ID, Slug: t.Slug, Name: t.Name, SuspendedAt: t.SuspendedAt, PurgeAfter: t.PurgeAfter, CreatedAt: t.CreatedAt, Version: t.Version + 1,
	}); err != nil {
		return false, fmt.Errorf("tenancy: keep deleted tenant: %w", err)
	}
	return true, recordTenant(ctx, tx, tenantID, "tenant.purged", map[string]any{"members": members}, by)
}

func recordTenant(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, action string, details map[string]any, by audit.Actor) error {
	if _, err := audit.AppendBy(ctx, tx, by, audit.Event{
		TenantID: &tenantID, Action: action, TargetType: "tenant", TargetID: &tenantID, Result: audit.Success, Details: details,
	}); err != nil {
		return fmt.Errorf("tenancy: %w", err)
	}
	return nil
}

// LastTenant returns the active Tenant the Account signed in to last, or
// uuid.Nil. tx has account or platform scope.
func LastTenant(ctx context.Context, tx pgx.Tx, accountID uuid.UUID) (uuid.UUID, error) {
	id, err := dbgen.New(tx).LastTenantOf(ctx, accountID)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, fmt.Errorf("tenancy: last tenant: %w", err)
	}
	return id, nil
}
