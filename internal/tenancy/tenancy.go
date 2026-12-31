package tenancy

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/events"
	"github.com/fireab/iam/internal/platform/db/dbgen"
)

// ErrNotFound is returned when no Tenant matches.
var ErrNotFound = errors.New("tenancy: tenant not found")

// Tenant is a customer organization. Accounts are global and reach a
// Tenant through a Membership (ADR 0002); every tenant table is isolated
// by row-level security (docs/05 §3).
type Tenant struct {
	ID          uuid.UUID
	Slug        string
	Name        string
	Status      TenantStatus
	SuspendedAt time.Time // zero unless suspended
	PurgeAfter  time.Time // when its data is deleted; zero unless suspended
	Version     int64
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// TenantStatus is where a Tenant is in its lifecycle (docs/04 F15).
type TenantStatus = dbgen.TenantStatus

// The Tenant statuses.
const (
	TenantActive    = dbgen.TenantStatusActive
	TenantSuspended = dbgen.TenantStatusSuspended
	TenantDeleted   = dbgen.TenantStatusDeleted
)

var (
	// ErrInvalidTenant means a slug or name a Tenant cannot have.
	ErrInvalidTenant = errors.New("tenancy: slug must be lowercase letters, digits and inner hyphens (1–63), not a UUID; name must have 1–200 characters")
	// ErrSlugTaken means another Tenant has the slug, or had it.
	ErrSlugTaken = errors.New("tenancy: slug is taken")
)

func validTenant(slug, name string) bool {
	// A slug shaped like a UUID would be read as a Tenant ID by the tenant
	// parameter (ParseTenantHint).
	n := utf8.RuneCountInString(name)
	return slugPattern.MatchString(slug) && !uuidPattern.MatchString(slug) && strings.TrimSpace(name) != "" && n <= 200
}

// slugErr tells a slug that is taken from other failures.
func slugErr(op string, err error) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "23505" {
		return ErrSlugTaken
	}
	return fmt.Errorf("tenancy: %s: %w", op, err)
}

var slugPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// CreateTenant creates a Tenant and its (empty) Policy row in tx, which
// must be platform-scoped, and writes the tenant.created audit event on the
// new Tenant's chain.
func CreateTenant(ctx context.Context, tx pgx.Tx, slug, name string, by audit.Actor) (Tenant, error) {
	if !validTenant(slug, name) {
		return Tenant{}, ErrInvalidTenant
	}
	row, err := dbgen.New(tx).InsertTenant(ctx, dbgen.InsertTenantParams{ID: uuid.Must(uuid.NewV7()), Slug: slug, Name: name})
	if err != nil {
		return Tenant{}, slugErr("insert", err)
	}
	if err := dbgen.New(tx).InsertTenantPolicy(ctx, row.ID); err != nil {
		return Tenant{}, fmt.Errorf("tenancy: insert policy: %w", err)
	}
	if _, err := audit.AppendBy(ctx, tx, by, audit.Event{
		TenantID: &row.ID, Action: "tenant.created", TargetType: "tenant", TargetID: &row.ID, Result: audit.Success,
		Details: map[string]any{"slug": slug},
	}); err != nil {
		return Tenant{}, fmt.Errorf("tenancy: %w", err)
	}
	if _, err := events.Publish(ctx, tx, events.Event{TenantID: &row.ID, Type: "tenant.created", Payload: struct {
		ID   uuid.UUID `json:"id"`
		Slug string    `json:"slug"`
	}{row.ID, row.Slug}}); err != nil {
		return Tenant{}, fmt.Errorf("tenancy: %w", err)
	}
	return tenantFrom(row, nil)
}

// IsActive reports whether the Tenant exists and is active (docs/04 F15).
func IsActive(ctx context.Context, tx pgx.Tx, id uuid.UUID) (bool, error) {
	row, err := dbgen.New(tx).GetTenant(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("tenancy: get: %w", err)
	}
	return row.Status == dbgen.TenantStatusActive, nil
}

// GetBySlug returns the Tenant with this slug.
func GetBySlug(ctx context.Context, tx pgx.Tx, slug string) (Tenant, error) {
	return tenantFrom(dbgen.New(tx).GetTenantBySlug(ctx, slug))
}

// GetTenant returns the Tenant with this ID.
func GetTenant(ctx context.Context, tx pgx.Tx, id uuid.UUID) (Tenant, error) {
	return tenantFrom(dbgen.New(tx).GetTenant(ctx, id))
}

func tenantFrom(row dbgen.Tenant, err error) (Tenant, error) {
	if errors.Is(err, pgx.ErrNoRows) {
		return Tenant{}, ErrNotFound
	}
	if err != nil {
		return Tenant{}, fmt.Errorf("tenancy: get: %w", err)
	}
	return Tenant{
		ID: row.ID, Slug: row.Slug, Name: row.Name, Status: row.Status, SuspendedAt: row.SuspendedAt.Time, PurgeAfter: row.PurgeAfter.Time,
		Version: row.Version, CreatedAt: row.CreatedAt.Time, UpdatedAt: row.UpdatedAt.Time,
	}, nil
}

// ListTenants lists a page of all Tenants by ID, of any status if status is
// empty. tx is platform-scoped.
func ListTenants(ctx context.Context, tx pgx.Tx, status TenantStatus, after uuid.UUID, limit int32) ([]Tenant, error) {
	rows, err := dbgen.New(tx).ListTenants(ctx, dbgen.ListTenantsParams{
		After: after, Status: dbgen.NullTenantStatus{TenantStatus: status, Valid: status != ""}, PageSize: limit,
	})
	if err != nil {
		return nil, fmt.Errorf("tenancy: list: %w", err)
	}
	out := make([]Tenant, len(rows))
	for i, r := range rows {
		out[i], _ = tenantFrom(r, nil)
	}
	return out, nil
}

// LockTenant is GetTenant for a change: until tx ends nobody else changes it.
func LockTenant(ctx context.Context, tx pgx.Tx, id uuid.UUID) (Tenant, error) {
	return tenantFrom(dbgen.New(tx).LockTenant(ctx, id))
}

// RenameTenant gives a Tenant that tx has locked (LockTenant) a slug and a
// name, audited as tenant.updated with what it was before. What is already so
// changes nothing. ErrInvalidTenant, ErrSlugTaken.
func RenameTenant(ctx context.Context, tx pgx.Tx, t Tenant, slug, name string, by audit.Actor) (Tenant, error) {
	if !validTenant(slug, name) {
		return Tenant{}, ErrInvalidTenant
	}
	changed := map[string]any{}
	if slug != t.Slug {
		changed["slug"] = map[string]string{"from": t.Slug, "to": slug}
	}
	if name != t.Name {
		changed["name"] = map[string]string{"from": t.Name, "to": name}
	}
	if len(changed) == 0 {
		return t, nil
	}
	row, err := dbgen.New(tx).UpdateTenant(ctx, dbgen.UpdateTenantParams{ID: t.ID, Slug: slug, Name: name})
	if err != nil {
		return Tenant{}, slugErr("update", err)
	}
	if err := recordTenant(ctx, tx, t.ID, "tenant.updated", changed, by); err != nil {
		return Tenant{}, err
	}
	return tenantFrom(row, nil)
}

// HoldActiveTenant returns ErrNotActive unless the Tenant is active, which it
// then stays until tx ends.
func HoldActiveTenant(ctx context.Context, tx pgx.Tx, id uuid.UUID) error {
	_, err := dbgen.New(tx).HoldActiveTenant(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotActive
	}
	if err != nil {
		return fmt.Errorf("tenancy: hold tenant: %w", err)
	}
	return nil
}

// TenantAdmins lists the Accounts of the Tenant's active Tenant Admins.
func TenantAdmins(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID) ([]uuid.UUID, error) {
	ids, err := dbgen.New(tx).ListTenantAdmins(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("tenancy: list tenant admins: %w", err)
	}
	return ids, nil
}
