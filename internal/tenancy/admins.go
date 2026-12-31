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
	// ErrOwnMembership: a Tenant Admin cannot give up the role themselves, so
	// the last one stays.
	ErrOwnMembership = errors.New("tenancy: the membership is the tenant admin's own")
)

// SetTenantAdmin makes a Member a Tenant Admin, or takes that away, for by,
// who is one, and tells the Member's Account. tx is scoped to the Tenant. The
// Tenant's Tenant Admins are locked, so two cannot remove each other.
// ErrVersionConflict if the Membership is not at version, ErrMembershipPending
// while it is pending, ErrOwnMembership and ErrNotTenantAdmin.
func SetTenantAdmin(ctx context.Context, tx pgx.Tx, tenantID, membershipID uuid.UUID, version int64, admin bool, by audit.Actor) error {
	q := dbgen.New(tx)
	admins, err := q.LockTenantAdmins(ctx, tenantID)
	if err != nil {
		return fmt.Errorf("tenancy: lock tenant admins: %w", err)
	}
	if by.ID == nil || !slices.Contains(admins, *by.ID) {
		return ErrNotTenantAdmin
	}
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
