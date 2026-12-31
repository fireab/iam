package tenancy

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/platform/db/dbgen"
	"github.com/fireab/iam/internal/session"
)

// Refusals of SetTenantAdmin.
var (
	// ErrNotTenantAdmin: whoever asks is not one any more.
	ErrNotTenantAdmin = errors.New("tenancy: not a tenant admin")
	// ErrOwnMembership: a Tenant Admin cannot stop being one by themselves.
	ErrOwnMembership = errors.New("tenancy: the membership is the tenant admin's own")
)

// HoldTenantAdmin keeps by a Tenant Admin, and the others as they are, until tx,
// scoped to the Tenant, ends: two of them cannot end each other's Membership at
// the same time. ErrNotTenantAdmin if by is not one any more.
func HoldTenantAdmin(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, by audit.Actor) error {
	admins, err := dbgen.New(tx).LockTenantAdmins(ctx, tenantID)
	if err != nil {
		return fmt.Errorf("tenancy: lock tenant admins: %w", err)
	}
	if by.ID == nil || !slices.Contains(admins, *by.ID) {
		return ErrNotTenantAdmin
	}
	return nil
}

// SetTenantAdmin makes a Member a Tenant Admin, or takes that away, for by,
// who is one, and tells the Member's Account. tx is scoped to the Tenant. The
// Tenant's Tenant Admins are locked, so two cannot remove each other.
// ErrVersionConflict if the Membership is not at version, ErrMembershipPending
// while it is pending, ErrOwnMembership and ErrNotTenantAdmin.
func SetTenantAdmin(ctx context.Context, tx pgx.Tx, tenantID, membershipID uuid.UUID, version int64, admin bool, by audit.Actor) error {
	if err := HoldTenantAdmin(ctx, tx, tenantID, by); err != nil {
		return err
	}
	q := dbgen.New(tx)
	m, err := lockedMembership(q.LockMembershipByID(ctx, dbgen.LockMembershipByIDParams{ID: membershipID, TenantID: tenantID}))
	switch {
	case err != nil:
		return err
	case m.AccountID == *by.ID:
		return ErrOwnMembership
	case m.Version != version:
		return ErrVersionConflict
	case m.Status == MembershipPending:
		return ErrMembershipPending
	case m.TenantAdmin == admin:
		return nil
	}
	if err := q.SetTenantAdmin(ctx, dbgen.SetTenantAdminParams{ID: m.ID, TenantID: tenantID, TenantAdmin: admin}); err != nil {
		return fmt.Errorf("tenancy: set tenant admin: %w", err)
	}
	if err := membershipUpdated(ctx, tx, m, "tenant_admin", admin, by); err != nil {
		return err
	}
	notice := session.NoticeTenantAdminGranted
	if !admin {
		notice = session.NoticeTenantAdminRevoked
	}
	return session.PublishNotice(ctx, tx, &tenantID, m.AccountID, notice, "", nil)
}
