package tenancy

import (
	"context"
	"errors"
	"fmt"
	"regexp"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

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
	ID   uuid.UUID
	Slug string
	Name string
}

var slugPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// CreateTenant creates a Tenant and its (empty) Policy row in tx, which
// must be platform-scoped, and writes the tenant.created audit event on the
// new Tenant's chain.
func CreateTenant(ctx context.Context, tx pgx.Tx, slug, name string, by audit.Actor) (Tenant, error) {
	// A slug shaped like a UUID would be read as a Tenant ID by the tenant
	// parameter (ParseTenantHint).
	if !slugPattern.MatchString(slug) || uuidPattern.MatchString(slug) || name == "" {
		return Tenant{}, fmt.Errorf("tenancy: slug must be lowercase letters, digits and inner hyphens (1–63), not a UUID; name is required")
	}
	row, err := dbgen.New(tx).InsertTenant(ctx, dbgen.InsertTenantParams{ID: uuid.Must(uuid.NewV7()), Slug: slug, Name: name})
	if err != nil {
		return Tenant{}, fmt.Errorf("tenancy: insert: %w", err)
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
	return Tenant{ID: row.ID, Slug: row.Slug, Name: row.Name}, nil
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
	return Tenant{ID: row.ID, Slug: row.Slug, Name: row.Name}, nil
}
