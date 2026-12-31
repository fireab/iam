package tenancy

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/events"
	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/platform/db/dbgen"
)

// MembershipStatus is the state of an Account's access to a Tenant (ADR 0002).
type MembershipStatus = dbgen.MembershipStatus

// Membership states.
const (
	MembershipPending   MembershipStatus = dbgen.MembershipStatusPending
	MembershipActive    MembershipStatus = dbgen.MembershipStatusActive
	MembershipSuspended MembershipStatus = dbgen.MembershipStatusSuspended
)

// AddedVia records how a Membership was created (docs/05 §2.2).
type AddedVia string

// The ways a Membership is created.
const (
	AddedViaInvitation    AddedVia = "invitation"
	AddedViaAPI           AddedVia = "api"
	AddedViaPlatformAdmin AddedVia = "platform_admin"
	AddedViaSeed          AddedVia = "seed"
	AddedViaMigration     AddedVia = "migration" // M1 data moved in by migration 00012
)

// Errors returned for Memberships.
var (
	ErrMembershipNotFound = errors.New("tenancy: membership not found")
	ErrAlreadyMember      = errors.New("tenancy: the account is already a member of this tenant")
)

// Membership is an Account's access to one Tenant.
type Membership struct {
	ID        uuid.UUID
	TenantID  uuid.UUID
	AccountID uuid.UUID
	Status    MembershipStatus
	AddedVia  AddedVia
	// Attributes are the Tenant Attribute values.
	Attributes Attributes
	// TenantAdmin: the Member runs the Tenant in the Tenant console.
	TenantAdmin bool
	Version     int64 // grows with every change of status, Attributes or Roles
	// SessionsRevokedAt is when the Member's sessions were last revoked in the Tenant (F10),
	// also by a suspension, or zero. Grants end by themselves; it is for the Tenant
	// console, which has none.
	SessionsRevokedAt time.Time
	CreatedAt         time.Time
	UpdatedAt         time.Time
}

// NewMembership describes a Membership to create.
type NewMembership struct {
	TenantID  uuid.UUID
	AccountID uuid.UUID
	Status    MembershipStatus // default pending
	AddedVia  AddedVia
	AddedBy   *uuid.UUID // the Account or Client that added it, if any
	// Attributes are checked against the Tenant's definitions: a required
	// one must be there, whatever adds the Membership.
	Attributes Attributes
	// TenantAdmin makes the Member a Tenant Admin. Only the Platform console
	// sets it here; SetTenantAdmin does later.
	TenantAdmin bool
}

// AddMember creates a Membership in tx, which must be scoped to the Tenant
// (InTenantTx) or the platform, and writes membership.created, or
// membership.invited while it is pending, to the audit log and the outbox. It returns ErrAlreadyMember, leaving tx usable, if
// the Account is one already, and the errors of Attributes for its values.
func AddMember(ctx context.Context, tx pgx.Tx, in NewMembership, by audit.Actor) (Membership, error) {
	if in.Status == "" {
		in.Status = MembershipPending
	}
	q := dbgen.New(tx)
	// Before the values are checked: for a Member they do not matter.
	switch _, err := q.GetMembership(ctx, dbgen.GetMembershipParams{TenantID: in.TenantID, AccountID: in.AccountID}); {
	case err == nil:
		return Membership{}, ErrAlreadyMember
	case !errors.Is(err, pgx.ErrNoRows):
		return Membership{}, fmt.Errorf("tenancy: get membership: %w", err)
	}
	attributes, err := newAttributes(ctx, q, in.TenantID, in.Attributes)
	if err != nil {
		return Membership{}, err
	}
	row, err := q.InsertMembership(ctx, dbgen.InsertMembershipParams{
		ID: uuid.Must(uuid.NewV7()), TenantID: in.TenantID, AccountID: in.AccountID,
		Status: in.Status, AddedBy: nullUUID(in.AddedBy), AddedVia: string(in.AddedVia),
		Attributes: attributes, TenantAdmin: in.TenantAdmin,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Membership{}, ErrAlreadyMember
	}
	if err != nil {
		return Membership{}, fmt.Errorf("tenancy: insert membership: %w", err)
	}
	m, err := membershipFromRow(row)
	if err != nil {
		return Membership{}, err
	}
	if m.Status != MembershipPending {
		return m, membershipCreated(ctx, tx, m, map[string]any{}, by)
	}
	if _, err := audit.AppendBy(ctx, tx, by, membershipAudit(m, "membership.invited", map[string]any{})); err != nil {
		return Membership{}, fmt.Errorf("tenancy: %w", err)
	}
	// Without the Account: the same one twice would tell the Tenant that it
	// existed before (docs/07 §3).
	if _, err := events.Publish(ctx, tx, events.Event{TenantID: &m.TenantID, Type: "membership.invited",
		Payload: map[string]any{"membership_id": m.ID, "status": m.Status}}); err != nil {
		return Membership{}, fmt.Errorf("tenancy: %w", err)
	}
	return m, nil
}

// membershipCreated audits and publishes membership.created: the Account is
// a Member now, added directly or by accepting an Invitation.
func membershipCreated(ctx context.Context, tx pgx.Tx, m Membership, details map[string]any, by audit.Actor) error {
	if _, err := audit.AppendBy(ctx, tx, by, membershipAudit(m, "membership.created", details)); err != nil {
		return fmt.Errorf("tenancy: %w", err)
	}
	if _, err := events.Publish(ctx, tx, events.Event{TenantID: &m.TenantID, Type: "membership.created",
		Payload: map[string]any{"membership_id": m.ID, "account_id": m.AccountID, "status": m.Status}}); err != nil {
		return fmt.Errorf("tenancy: %w", err)
	}
	return nil
}

// membershipAudit is the audit event of a new Membership, with details added.
func membershipAudit(m Membership, action string, details map[string]any) audit.Event {
	details["status"], details["added_via"] = string(m.Status), string(m.AddedVia)
	details["attributes"] = slices.Sorted(maps.Keys(m.Attributes)) // the keys only
	return audit.Event{
		TenantID: &m.TenantID, Action: action, TargetType: "membership", TargetID: &m.ID,
		SubjectAccountID: &m.AccountID, Result: audit.Success, Details: details,
	}
}

// GetMembership returns the Account's Membership in the Tenant. Under
// tenant scope, a Tenant can only see its own Memberships.
func GetMembership(ctx context.Context, tx pgx.Tx, tenantID, accountID uuid.UUID) (Membership, error) {
	row, err := dbgen.New(tx).GetMembership(ctx, dbgen.GetMembershipParams{TenantID: tenantID, AccountID: accountID})
	if errors.Is(err, pgx.ErrNoRows) {
		return Membership{}, ErrMembershipNotFound
	}
	if err != nil {
		return Membership{}, fmt.Errorf("tenancy: get membership: %w", err)
	}
	return membershipFromRow(row)
}

// AccountTenant is one Tenant an Account belongs to.
type AccountTenant struct {
	MembershipID     uuid.UUID
	MembershipStatus MembershipStatus
	Tenant           Tenant
	TenantStatus     string
}

// AccountMemberships lists the Tenants an Account is a Member of, in any
// state (the tenant chooser filters, F4). tx is account-scoped, where RLS
// hides no Membership: the account filter in the query is what limits it.
func AccountMemberships(ctx context.Context, tx pgx.Tx, accountID uuid.UUID) ([]AccountTenant, error) {
	rows, err := dbgen.New(tx).ListAccountMemberships(ctx, accountID)
	if err != nil {
		return nil, fmt.Errorf("tenancy: list account memberships: %w", err)
	}
	out := make([]AccountTenant, len(rows))
	for i, r := range rows {
		out[i] = AccountTenant{
			MembershipID: r.MembershipID, MembershipStatus: r.MembershipStatus,
			Tenant: Tenant{ID: r.TenantID, Slug: r.Slug, Name: r.Name}, TenantStatus: string(r.TenantStatus),
		}
	}
	return out, nil
}

func membershipFromRow(r dbgen.Membership) (Membership, error) {
	attributes, err := decodeAttributes(r.Attributes)
	if err != nil {
		return Membership{}, err
	}
	return Membership{
		ID: r.ID, TenantID: r.TenantID, AccountID: r.AccountID, Status: r.Status,
		AddedVia: AddedVia(r.AddedVia), Attributes: attributes, TenantAdmin: r.TenantAdmin, Version: r.Version, SessionsRevokedAt: r.SessionsRevokedAt.Time,
		CreatedAt: r.CreatedAt.Time, UpdatedAt: r.UpdatedAt.Time,
	}, nil
}

func nullUUID(id *uuid.UUID) uuid.NullUUID {
	if id == nil {
		return uuid.NullUUID{}
	}
	return uuid.NullUUID{UUID: *id, Valid: true}
}

// optional is NULL for uuid.Nil.
func optional(id uuid.UUID) uuid.NullUUID { return uuid.NullUUID{UUID: id, Valid: id != uuid.Nil} }

func nullBool(b *bool) pgtype.Bool {
	if b == nil {
		return pgtype.Bool{}
	}
	return pgtype.Bool{Bool: *b, Valid: true}
}

// ActiveTenants are the active Tenants an Account is an active Member of,
// by slug.
func ActiveTenants(ctx context.Context, pool *db.Pool, accountID uuid.UUID) ([]uuid.UUID, error) {
	var out []uuid.UUID
	err := pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		ms, err := AccountMemberships(ctx, tx, accountID)
		for _, m := range ms {
			if m.MembershipStatus == MembershipActive && m.TenantStatus == string(dbgen.TenantStatusActive) {
				out = append(out, m.Tenant.ID)
			}
		}
		return err
	})
	return out, err
}
