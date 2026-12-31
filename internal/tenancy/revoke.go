package tenancy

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

// SuspendMember suspends an Account's Membership inside tx (scoped to the
// Tenant) and revokes its Grants in that Tenant (docs/04 F10): its IAM
// Session and its access to other Tenants stay. Audited and published as
// membership.suspended, with grant.revoked for each Grant. A suspended
// Membership is returned as it is, with nothing written.
// ErrMembershipNotFound if there is none.
func SuspendMember(ctx context.Context, tx pgx.Tx, tenantID, accountID uuid.UUID, by audit.Actor) (Membership, error) {
	if err := session.RequireReason(by); err != nil {
		return Membership{}, err
	}
	row, err := dbgen.New(tx).SetMembershipStatus(ctx, dbgen.SetMembershipStatusParams{
		Status: MembershipSuspended, TenantID: tenantID, AccountID: accountID,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return GetMembership(ctx, tx, tenantID, accountID) // already suspended, or ErrMembershipNotFound
	}
	if err != nil {
		return Membership{}, fmt.Errorf("tenancy: suspend membership: %w", err)
	}
	m, err := membershipFromRow(row)
	if err != nil {
		return Membership{}, err
	}
	if err := revokeSessions(ctx, tx, m); err != nil {
		return Membership{}, err
	}
	return m, membershipEnded(ctx, tx, m, "membership.suspended", session.ReasonMembershipSuspended, by, map[string]any{})
}

// RemoveMember deletes an Account's Membership inside tx (scoped to the
// Tenant) and revokes its Grants in that Tenant, like SuspendMember.
// Its Role assignments go with it: the membership.removed audit event lists
// them (roles_unassigned, as client_id/role) and the status it had; no
// role.unassigned is written.
// Published as membership.removed. ErrMembershipNotFound if there is none.
func RemoveMember(ctx context.Context, tx pgx.Tx, tenantID, accountID uuid.UUID, by audit.Actor) (Membership, error) {
	return removeMember(ctx, tx, tenantID, accountID, removedByAdmin, map[string]any{}, by)
}

// LeaveTenant is RemoveMember for the Member's own decision.
func LeaveTenant(ctx context.Context, tx pgx.Tx, tenantID, accountID uuid.UUID, by audit.Actor) (Membership, error) {
	return removeMember(ctx, tx, tenantID, accountID, removedLeft, map[string]any{}, by)
}

// removeMember is RemoveMember with the reason that goes in the event and
// the audit log, and details for the latter. An Invitation goes with it.
func removeMember(ctx context.Context, tx pgx.Tx, tenantID, accountID uuid.UUID, reason string, details map[string]any, by audit.Actor) (Membership, error) {
	if err := session.RequireReason(by); err != nil {
		return Membership{}, err
	}
	q := dbgen.New(tx)
	id, err := q.LockMembership(ctx, dbgen.LockMembershipParams{TenantID: tenantID, AccountID: accountID})
	if errors.Is(err, pgx.ErrNoRows) {
		return Membership{}, ErrMembershipNotFound
	}
	if err != nil {
		return Membership{}, fmt.Errorf("tenancy: lock membership: %w", err)
	}
	roles, err := q.ListMembershipRoleNames(ctx, dbgen.ListMembershipRoleNamesParams{MembershipID: id, TenantID: tenantID})
	if err != nil {
		return Membership{}, fmt.Errorf("tenancy: list membership roles: %w", err)
	}
	row, err := q.DeleteMembership(ctx, dbgen.DeleteMembershipParams{TenantID: tenantID, AccountID: accountID})
	if err != nil {
		return Membership{}, fmt.Errorf("tenancy: remove membership: %w", err)
	}
	m, err := membershipFromRow(row)
	if err != nil {
		return Membership{}, err
	}
	details["roles_unassigned"], details["reason"], details["status"] = roles, reason, m.Status
	return m, membershipEnded(ctx, tx, m, actionMembershipRemoved, session.ReasonMembershipRemoved, by, details)
}

// membershipEnded revokes the Account's Grants in the Tenant, then audits
// and publishes the Membership change (action) with how many were revoked
// and the given audit details (a "reason" goes into the event too), and notifies the Account when a Platform Admin did it.
func membershipEnded(ctx context.Context, tx pgx.Tx, m Membership, action, reason string, by audit.Actor, details map[string]any) error {
	n, err := session.RevokeAccountGrantsInTenant(ctx, tx, m.TenantID, m.AccountID, reason)
	if err != nil {
		return err
	}
	details["grants_revoked"] = n
	if _, err := audit.AppendBy(ctx, tx, by, audit.Event{
		TenantID: &m.TenantID, Action: action, TargetType: "membership", TargetID: &m.ID,
		SubjectAccountID: &m.AccountID, Result: audit.Success, Details: details,
	}); err != nil {
		return fmt.Errorf("tenancy: %w", err)
	}
	payload := map[string]any{"membership_id": m.ID}
	if m.Status != MembershipPending { // see AddMember
		payload["account_id"] = m.AccountID
	}
	if r, ok := details["reason"]; ok {
		payload["reason"] = r
	}
	if _, err := events.Publish(ctx, tx, events.Event{TenantID: &m.TenantID, Type: action, Payload: payload}); err != nil {
		return fmt.Errorf("tenancy: %w", err)
	}
	return session.NotifyAccount(ctx, tx, &m.TenantID, m.AccountID, action, by, nil)
}
