package tenancy

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/events"
	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/platform/db/dbgen"
)

// Errors returned for Invitations.
var (
	// ErrInvitationNotFound also stands for another Tenant's or Account's.
	ErrInvitationNotFound = errors.New("tenancy: invitation not found")
	// ErrResendLimit means the Invitation was sent too often today.
	ErrResendLimit = errors.New("tenancy: the invitation was sent too often today")
)

// Reasons in the membership.removed event.
const (
	removedByAdmin             = "removed"
	removedLeft                = "left"
	removedAccountDeleted      = "account_deleted"
	removedDeclined            = "declined"
	removedInvitationCancelled = "invitation_cancelled"
)

// OpenedInvitation is what a link's token leads to.
type OpenedInvitation struct {
	ID         uuid.UUID
	TenantID   uuid.UUID
	TenantName string
	Inviter    string // the name of the Client or Account; may be empty
	Roles      []RoleRef
	Identifier string // the invited one, normalised
	Channel    string // email or sms
	AccountID  uuid.UUID
	// AccountStatus tells whether the Account must be activated first.
	AccountStatus string
	// AsksTemporary: activating needs the temporary password this
	// Invitation came with.
	AsksTemporary bool
}

// RoleRef names a Role of a Membership.
type RoleRef struct {
	ID       uuid.UUID
	ClientID uuid.UUID
	Name     string
}

// OpenInvitation finds the Invitation of a link's token in tx, in account
// scope. ErrInvitationNotFound if it leads nowhere: the link was used, replaced
// or cancelled, or the Tenant is not active. For an expired Invitation it
// returns ErrInvitationClosed with the ID and TenantID.
func OpenInvitation(ctx context.Context, tx pgx.Tx, token string) (OpenedInvitation, error) {
	q := dbgen.New(tx)
	sum := sha256.Sum256([]byte(token))
	r, err := q.GetInvitationByToken(ctx, sum[:])
	if errors.Is(err, pgx.ErrNoRows) {
		return OpenedInvitation{}, ErrInvitationNotFound
	}
	if err != nil {
		return OpenedInvitation{}, fmt.Errorf("tenancy: open invitation: %w", err)
	}
	inv := OpenedInvitation{ID: r.ID, TenantID: r.TenantID}
	if r.TenantStatus != dbgen.TenantStatusActive || r.MembershipStatus != MembershipPending {
		return OpenedInvitation{}, ErrInvitationNotFound
	}
	if r.Status != dbgen.InvitationStatusPending || r.Past {
		return inv, ErrInvitationClosed
	}
	inv.TenantName, inv.Inviter, inv.Identifier, inv.Channel = r.TenantName, r.Inviter, r.Identifier, r.Channel
	inv.AccountID, inv.AccountStatus, inv.AsksTemporary = r.AccountID, string(r.AccountStatus), r.AsksTemporary
	roles, err := rolesOf(ctx, q, r.TenantID, r.MembershipID)
	inv.Roles = roles[r.MembershipID]
	return inv, err
}

// rolesOf returns the Roles of Memberships of a Tenant.
func rolesOf(ctx context.Context, q *dbgen.Queries, tenantID uuid.UUID, memberships ...uuid.UUID) (map[uuid.UUID][]RoleRef, error) {
	rows, err := q.ListRolesOfMemberships(ctx, dbgen.ListRolesOfMembershipsParams{TenantID: tenantID, MembershipIds: memberships})
	if err != nil {
		return nil, fmt.Errorf("tenancy: list roles: %w", err)
	}
	out := map[uuid.UUID][]RoleRef{}
	for _, r := range rows {
		out[r.MembershipID] = append(out[r.MembershipID], RoleRef{ID: r.ID, ClientID: r.ClientID, Name: r.Name})
	}
	return out, nil
}

// MembershipRoles returns the Roles a Membership of the Tenant has.
func MembershipRoles(ctx context.Context, tx pgx.Tx, tenantID, membershipID uuid.UUID) ([]RoleRef, error) {
	roles, err := rolesOf(ctx, dbgen.New(tx), tenantID, membershipID)
	return roles[membershipID], err
}

// AccountInvitationTenant returns the Tenant of an Invitation addressed to
// the Account, in tx of account scope. ErrInvitationNotFound for any other.
func AccountInvitationTenant(ctx context.Context, tx pgx.Tx, id, accountID uuid.UUID) (uuid.UUID, error) {
	tenantID, err := dbgen.New(tx).GetAccountInvitationTenant(ctx, dbgen.GetAccountInvitationTenantParams{ID: id, AccountID: accountID})
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, ErrInvitationNotFound
	}
	if err != nil {
		return uuid.Nil, fmt.Errorf("tenancy: get invitation: %w", err)
	}
	return tenantID, nil
}

// HoldInvitation locks an open Invitation and its pending Membership until
// tx ends, so nobody can answer, cancel or replace it meanwhile. accountID
// must be the invited Account (ErrInvitationNotFound); uuid.Nil skips that
// check and is for the Tenant's side only, which may hold an expired one.
// ErrInvitationClosed if it is not open.
func HoldInvitation(ctx context.Context, tx pgx.Tx, tenantID, id, accountID uuid.UUID) (Membership, string, error) {
	q := dbgen.New(tx)
	row, err := q.LockInvitedMembership(ctx, dbgen.LockInvitedMembershipParams{ID: id, TenantID: tenantID})
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && accountID != uuid.Nil && row.AccountID != accountID) {
		return Membership{}, "", ErrInvitationNotFound
	}
	if err != nil {
		return Membership{}, "", fmt.Errorf("tenancy: lock invited membership: %w", err)
	}
	inv, err := q.LockInvitation(ctx, dbgen.LockInvitationParams{ID: id, TenantID: tenantID})
	if errors.Is(err, pgx.ErrNoRows) {
		return Membership{}, "", ErrInvitationNotFound
	}
	if err != nil {
		return Membership{}, "", fmt.Errorf("tenancy: lock invitation: %w", err)
	}
	// A pending Invitation that is not open is expired and not marked yet.
	expired := !inv.Open && (inv.Status == dbgen.InvitationStatusExpired || inv.Status == dbgen.InvitationStatusPending)
	if row.Status != MembershipPending || (!inv.Open && (accountID != uuid.Nil || !expired)) {
		return Membership{}, "", ErrInvitationClosed
	}
	m, err := membershipFromRow(row)
	return m, inv.Identifier, err
}

// AcceptInvitation makes the Membership of the Account's Invitation active
// in tx, scoped to the Tenant, and publishes membership.created: from now on
// the Tenant knows the Account. ErrInvitationNotFound unless the Invitation
// is addressed to this Account, ErrInvitationClosed if it is not open or the
// Account has not verified the invited Identifier.
func AcceptInvitation(ctx context.Context, tx pgx.Tx, tenantID, id, accountID uuid.UUID, by audit.Actor) (Membership, error) {
	if accountID == uuid.Nil {
		return Membership{}, ErrInvitationNotFound
	}
	_, identifier, err := HoldInvitation(ctx, tx, tenantID, id, accountID)
	if err != nil {
		return Membership{}, err
	}
	q := dbgen.New(tx)
	verified, err := q.HasVerifiedIdentifier(ctx, dbgen.HasVerifiedIdentifierParams{AccountID: accountID, ValueNorm: identifier})
	if err != nil {
		return Membership{}, fmt.Errorf("tenancy: check invited identifier: %w", err)
	}
	if !verified {
		return Membership{}, ErrInvitationClosed
	}
	row, err := q.SetMembershipStatus(ctx, dbgen.SetMembershipStatusParams{Status: MembershipActive, TenantID: tenantID, AccountID: accountID})
	if err != nil {
		return Membership{}, fmt.Errorf("tenancy: activate membership: %w", err)
	}
	if err := q.AcceptInvitation(ctx, dbgen.AcceptInvitationParams{ID: id, TenantID: tenantID}); err != nil {
		return Membership{}, fmt.Errorf("tenancy: accept invitation: %w", err)
	}
	m, err := membershipFromRow(row)
	if err != nil {
		return Membership{}, err
	}
	return m, membershipCreated(ctx, tx, m, map[string]any{"invitation_id": id}, by)
}

// DeclineInvitation removes the pending Membership of the Account's
// Invitation, and the Invitation with it, in tx, scoped to the Tenant.
func DeclineInvitation(ctx context.Context, tx pgx.Tx, tenantID, id, accountID uuid.UUID, by audit.Actor) error {
	if accountID == uuid.Nil {
		return ErrInvitationNotFound
	}
	return endInvitation(ctx, tx, tenantID, id, accountID, removedDeclined, by)
}

// CancelInvitation removes an open or expired Invitation and its pending
// Membership in tx, scoped to the Tenant. ErrInvitationNotFound if it was
// answered already.
func CancelInvitation(ctx context.Context, tx pgx.Tx, tenantID, id uuid.UUID, by audit.Actor) error {
	err := endInvitation(ctx, tx, tenantID, id, uuid.Nil, removedInvitationCancelled, by)
	if errors.Is(err, ErrInvitationClosed) {
		return ErrInvitationNotFound
	}
	return err
}

func endInvitation(ctx context.Context, tx pgx.Tx, tenantID, id, accountID uuid.UUID, reason string, by audit.Actor) error {
	m, _, err := HoldInvitation(ctx, tx, tenantID, id, accountID)
	if err != nil {
		return err
	}
	_, err = removeMember(ctx, tx, tenantID, m.AccountID, reason, map[string]any{"invitation_id": id}, by)
	return err
}

// InvitationDetails is an Invitation as its Tenant sees it: what the request
// gave, nothing of the Account.
type InvitationDetails struct {
	ID           uuid.UUID
	MembershipID uuid.UUID
	Identifier   string
	Channel      string // email or sms
	Method       string
	Expired      bool
	Roles        []RoleRef
	CreatedAt    time.Time
	LastSentAt   *time.Time // nil until sent
	ExpiresAt    time.Time
}

// InvitationQuery selects a page of a Tenant's Invitations.
type InvitationQuery struct {
	ID       uuid.UUID // only this one, if set
	Before   uuid.UUID // the last ID of the page before; uuid.Nil for the first
	PageSize int32
	Expired  *bool // only expired ones, or only open ones
}

// ListInvitations returns the Tenant's open and expired Invitations, newest
// first.
func ListInvitations(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, page InvitationQuery) ([]InvitationDetails, error) {
	q := dbgen.New(tx)
	rows, err := q.ListInvitations(ctx, dbgen.ListInvitationsParams{
		TenantID: tenantID, ID: optional(page.ID), Before: optional(page.Before), PageSize: page.PageSize, Expired: nullBool(page.Expired),
	})
	if err != nil {
		return nil, fmt.Errorf("tenancy: list invitations: %w", err)
	}
	members := make([]uuid.UUID, len(rows))
	for i, r := range rows {
		members[i] = r.MembershipID
	}
	roles, err := rolesOf(ctx, q, tenantID, members...)
	if err != nil {
		return nil, err
	}
	out := make([]InvitationDetails, len(rows))
	for i, r := range rows {
		out[i] = InvitationDetails{
			ID: r.ID, MembershipID: r.MembershipID, Identifier: r.Identifier, Channel: r.Channel, Method: r.OnboardingMethod,
			Expired: r.Expired, Roles: roles[r.MembershipID], CreatedAt: r.CreatedAt.Time, ExpiresAt: r.ExpiresAt.Time,
		}
		if r.LastSentAt.Valid {
			out[i].LastSentAt = &r.LastSentAt.Time
		}
	}
	return out, nil
}

// ResendInvitation gives an open or expired Invitation a new lifetime and
// queues its message, in tx, scoped to the Tenant. The earlier link stops
// working at once. ErrResendLimit after dailyLimit times in a UTC day.
func ResendInvitation(ctx context.Context, tx pgx.Tx, tenantID, id uuid.UUID, ttl time.Duration, dailyLimit int, by audit.Actor) (InvitationDetails, error) {
	if _, _, err := HoldInvitation(ctx, tx, tenantID, id, uuid.Nil); err != nil {
		if errors.Is(err, ErrInvitationClosed) {
			err = ErrInvitationNotFound
		}
		return InvitationDetails{}, err
	}
	n, err := dbgen.New(tx).ReopenInvitation(ctx, dbgen.ReopenInvitationParams{
		ID: id, TenantID: tenantID, TtlSeconds: ttl.Seconds(), DailyLimit: int32(dailyLimit), // #nosec G115 -- a Policy value, at most 10
	})
	if err != nil {
		return InvitationDetails{}, fmt.Errorf("tenancy: reopen invitation: %w", err)
	}
	if n == 0 {
		return InvitationDetails{}, ErrResendLimit
	}
	if _, err := audit.AppendBy(ctx, tx, by, audit.Event{
		TenantID: &tenantID, Action: "invitation.resent", TargetType: "invitation", TargetID: &id, Result: audit.Success,
	}); err != nil {
		return InvitationDetails{}, fmt.Errorf("tenancy: %w", err)
	}
	if err := queueInvitation(ctx, tx, tenantID, id); err != nil {
		return InvitationDetails{}, err
	}
	found, err := ListInvitations(ctx, tx, tenantID, InvitationQuery{ID: id, PageSize: 1})
	if err != nil {
		return InvitationDetails{}, err
	}
	if len(found) != 1 {
		return InvitationDetails{}, ErrInvitationNotFound
	}
	return found[0], nil
}

// expireBatch bounds one run of ExpireInvitations: it holds the audit chain
// of every Tenant it touches.
const expireBatch = 500

// ExpireInvitations marks Invitations whose link stopped working and audits
// each in its Tenant (invitation.expired), in tx of platform scope. The
// Membership stays pending: the Tenant can send the Invitation again, or
// cancel it. It returns how many it marked.
func ExpireInvitations(ctx context.Context, tx pgx.Tx, now time.Time) (int, error) {
	rows, err := dbgen.New(tx).ExpireInvitations(ctx, dbgen.ExpireInvitationsParams{Now: db.At(now), Batch: expireBatch})
	if err != nil {
		return 0, fmt.Errorf("tenancy: expire invitations: %w", err)
	}
	// Always the same order of audit chains, so two transactions cannot
	// wait for each other's.
	slices.SortFunc(rows, func(a, b dbgen.ExpireInvitationsRow) int {
		return strings.Compare(a.TenantID.String()+a.ID.String(), b.TenantID.String()+b.ID.String())
	})
	for _, r := range rows {
		if _, err := audit.AppendBy(ctx, tx, audit.Actor{Type: audit.ActorSystem}, audit.Event{
			TenantID: &r.TenantID, Action: "invitation.expired", TargetType: "invitation", TargetID: &r.ID, Result: audit.Success,
		}); err != nil {
			return 0, fmt.Errorf("tenancy: %w", err)
		}
	}
	return len(rows), nil
}

// RecordExpiredLink audits that the link of an expired Invitation was
// opened, in tx scoped to the Tenant.
func RecordExpiredLink(ctx context.Context, tx pgx.Tx, tenantID, id uuid.UUID, by audit.Actor) error {
	if _, err := audit.AppendBy(ctx, tx, by, audit.Event{
		TenantID: &tenantID, Action: "invitation.refused", TargetType: "invitation", TargetID: &id,
		Result: audit.Failure, Details: map[string]any{"reason": "expired"},
	}); err != nil {
		return fmt.Errorf("tenancy: %w", err)
	}
	return nil
}

// queueInvitation asks the worker to send the Invitation's message.
func queueInvitation(ctx context.Context, tx pgx.Tx, tenantID, id uuid.UUID) error {
	if _, err := events.Publish(ctx, tx, events.Event{TenantID: &tenantID, Type: EventInvitationSend,
		Payload: map[string]any{"invitation_id": id}}); err != nil {
		return fmt.Errorf("tenancy: %w", err)
	}
	return nil
}
