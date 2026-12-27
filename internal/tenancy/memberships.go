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
	CreatedAt time.Time
}

// NewMembership describes a Membership to create.
type NewMembership struct {
	TenantID  uuid.UUID
	AccountID uuid.UUID
	Status    MembershipStatus // default pending
	AddedVia  AddedVia
	AddedBy   *uuid.UUID // the Account or Client that added it, if any
}

// AddMember creates a Membership in tx, which must be scoped to the Tenant
// (InTenantTx) or the platform, and writes membership.created to the audit
// log and the outbox. It returns ErrAlreadyMember, leaving tx usable, if
// the Account is one already.
func AddMember(ctx context.Context, tx pgx.Tx, in NewMembership, by audit.Actor) (Membership, error) {
	if in.Status == "" {
		in.Status = MembershipPending
	}
	row, err := dbgen.New(tx).InsertMembership(ctx, dbgen.InsertMembershipParams{
		ID: uuid.Must(uuid.NewV7()), TenantID: in.TenantID, AccountID: in.AccountID,
		Status: in.Status, AddedBy: nullUUID(in.AddedBy), AddedVia: string(in.AddedVia),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Membership{}, ErrAlreadyMember
	}
	if err != nil {
		return Membership{}, fmt.Errorf("tenancy: insert membership: %w", err)
	}
	m := membershipFromRow(row)
	if _, err := audit.AppendBy(ctx, tx, by, audit.Event{
		TenantID: &m.TenantID, Action: "membership.created", TargetType: "membership", TargetID: &m.ID,
		SubjectAccountID: &m.AccountID, Result: audit.Success,
		Details: map[string]any{"status": string(m.Status), "added_via": string(m.AddedVia)},
	}); err != nil {
		return Membership{}, fmt.Errorf("tenancy: %w", err)
	}
	if _, err := events.Publish(ctx, tx, events.Event{TenantID: &m.TenantID, Type: "membership.created", Payload: map[string]any{
		"membership_id": m.ID, "account_id": m.AccountID, "status": m.Status,
	}}); err != nil {
		return Membership{}, fmt.Errorf("tenancy: %w", err)
	}
	return m, nil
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
	return membershipFromRow(row), nil
}

// Member is one row of a Tenant's user listing.
type Member struct {
	MembershipID     uuid.UUID
	MembershipStatus MembershipStatus
	MemberSince      time.Time
	AccountID        uuid.UUID
	AccountStatus    string
	DisplayName      string
	Email            string // primary email, "" if none
}

// ListMembers returns a page of the Tenant's Members, after the given
// Membership ID (uuid.Nil for the first page). The listing joins through
// memberships (docs/05 §3) and filters by the Tenant itself; in tenant scope
// (InTenantTx) row-level security also limits it to that Tenant.
func ListMembers(ctx context.Context, tx pgx.Tx, tenantID, after uuid.UUID, pageSize int32) ([]Member, error) {
	if pageSize < 1 || pageSize > 200 {
		return nil, fmt.Errorf("tenancy: page size must be 1–200")
	}
	rows, err := dbgen.New(tx).ListTenantMembers(ctx, dbgen.ListTenantMembersParams{TenantID: tenantID, After: after, PageSize: pageSize})
	if err != nil {
		return nil, fmt.Errorf("tenancy: list members: %w", err)
	}
	out := make([]Member, len(rows))
	for i, r := range rows {
		out[i] = Member{
			MembershipID: r.MembershipID, MembershipStatus: r.MembershipStatus, MemberSince: r.MemberSince.Time,
			AccountID: r.AccountID, AccountStatus: string(r.AccountStatus), DisplayName: r.DisplayName.String, Email: r.Email,
		}
	}
	return out, nil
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

func membershipFromRow(r dbgen.Membership) Membership {
	return Membership{
		ID: r.ID, TenantID: r.TenantID, AccountID: r.AccountID, Status: r.Status,
		AddedVia: AddedVia(r.AddedVia), CreatedAt: r.CreatedAt.Time,
	}
}

func nullUUID(id *uuid.UUID) uuid.NullUUID {
	if id == nil {
		return uuid.NullUUID{}
	}
	return uuid.NullUUID{UUID: *id, Valid: true}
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
