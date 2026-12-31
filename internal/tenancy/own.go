package tenancy

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/platform/db/dbgen"
)

// OwnMembership is a Membership as its Account sees it.
type OwnMembership struct {
	Membership
	Tenant       Tenant
	Roles        []RoleRef
	InvitationID uuid.UUID // to answer while pending; uuid.Nil: none is open
	Editable     []string  // keys of the Tenant Attributes the Member may change
}

// OwnMemberships lists the Account's active Memberships and those waiting for
// an answer, in active Tenants, by the Tenant's name. tx is account-scoped.
func OwnMemberships(ctx context.Context, tx pgx.Tx, accountID uuid.UUID) ([]OwnMembership, error) {
	rows, err := dbgen.New(tx).ListOwnMemberships(ctx, accountID)
	if err != nil {
		return nil, fmt.Errorf("tenancy: list own memberships: %w", err)
	}
	out := make([]OwnMembership, len(rows))
	for i, r := range rows {
		attributes, err := decodeAttributes(r.Attributes)
		if err != nil {
			return nil, err
		}
		roles, err := MembershipRoles(ctx, tx, r.TenantID, r.ID)
		if err != nil {
			return nil, err
		}
		out[i] = OwnMembership{
			Membership: Membership{ID: r.ID, TenantID: r.TenantID, AccountID: accountID, Status: r.Status,
				Attributes: attributes, TenantAdmin: r.TenantAdmin, Version: r.Version, CreatedAt: r.CreatedAt.Time},
			Tenant: Tenant{ID: r.TenantID, Slug: r.Slug, Name: r.Name}, Roles: roles,
			InvitationID: r.InvitationID, Editable: r.Editable,
		}
	}
	return out, nil
}

// EndMemberships removes every Membership of an Account that is being deleted,
// also those that wait for an answer (docs/04 F15). tx is account-scoped. Each
// Tenant gets membership.removed with the reason account_deleted.
func EndMemberships(ctx context.Context, tx pgx.Tx, accountID uuid.UUID, by audit.Actor) error {
	tenants, err := dbgen.New(tx).ListAccountTenants(ctx, accountID)
	if err != nil {
		return fmt.Errorf("tenancy: list tenants of account: %w", err)
	}
	for _, id := range tenants {
		if _, err := removeMember(ctx, tx, id, accountID, removedAccountDeleted, map[string]any{}, by); err != nil && !errors.Is(err, ErrMembershipNotFound) {
			return err
		}
	}
	return nil
}
