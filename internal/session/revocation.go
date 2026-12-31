package session

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/events"
	"github.com/fireab/iam/internal/platform/db/dbgen"
)

// ErrReasonRequired is a Platform Admin action without a reason (F10,
// ADR 0005).
var ErrReasonRequired = errors.New("session: a Platform Admin action needs a reason")

// RequireReason refuses a Platform Admin actor without a reason
// (ErrReasonRequired), before any work; the audit log refuses one too.
func RequireReason(by audit.Actor) error {
	if by.Type == audit.ActorPlatformAdmin && by.Reason == "" {
		return ErrReasonRequired
	}
	return nil
}

// NotifyAccount tells the Account, through the outbox in tx, that a
// Platform Admin acted on it (docs/08: affected Accounts are notified):
// account.security_notice with what happened (notice) and the admin's
// reason. tenantID is the Tenant the action was in, required when tx is
// scoped to it (the outbox's RLS), nil otherwise. It is not a webhook: the
// notice goes to the Account. Other actors notify nobody here.
func NotifyAccount(ctx context.Context, tx pgx.Tx, tenantID *uuid.UUID, accountID uuid.UUID, notice string, by audit.Actor, details map[string]any) error {
	if by.Type != audit.ActorPlatformAdmin {
		return nil
	}
	return PublishNotice(ctx, tx, tenantID, accountID, notice, by.Reason, details)
}

// EventSecurityNotice is a message to an Account about its own security. The
// worker sends it (internal/notice); it is never a webhook.
const EventSecurityNotice = "account.security_notice"

// What an Account is told about. Each has its message texts in
// internal/notify/templates (notice.<name>).
const (
	NoticePasswordReset       = "password_reset"
	NoticeMFAReset            = "mfa_reset"
	NoticePasskeyAdded        = "passkey_added"
	NoticeIdentifierAdded     = "identifier_added"
	NoticeDeletionRequested   = "deletion_requested"
	NoticeOrphanWarning       = "orphan_warning"
	NoticeSessionRevoked      = "session_revoked"
	NoticeAccountDisabled     = "account_disabled"
	NoticeTenantAccessRevoked = "tenant_access_revoked"
	NoticeMembershipSuspended = "membership.suspended" // the membership actions, as audited
	NoticeMembershipRemoved   = "membership.removed"
	NoticeMembershipAssigned  = "membership.assigned"
	NoticeAccountEnabled      = "account_enabled"
	NoticeAdminGranted        = "platform_admin_granted"
	NoticeAdminRevoked        = "platform_admin_revoked"
	NoticeTenantAdminGranted  = "tenant_admin_granted" // by another Tenant Admin
	NoticeTenantAdminRevoked  = "tenant_admin_revoked"

	// These tell a Tenant Admin what a Platform Admin did to the Tenant.
	NoticeTenantUpdated       = "tenant.updated"
	NoticeTenantSuspended     = "tenant.suspended"
	NoticeTenantRestored      = "tenant.restored"
	NoticeTenantDeleted       = "tenant.deleted"
	NoticeTenantMemberAdded   = "tenant.member_added"
	NoticeTenantClientChanged = "tenant.client_changed"
)

// Notices lists every notice.
var Notices = []string{
	NoticePasswordReset, NoticeMFAReset, NoticePasskeyAdded, NoticeIdentifierAdded, NoticeDeletionRequested, NoticeOrphanWarning,
	NoticeSessionRevoked, NoticeAccountDisabled,
	NoticeTenantAccessRevoked, NoticeMembershipSuspended, NoticeMembershipRemoved, NoticeMembershipAssigned,
	NoticeAccountEnabled, NoticeAdminGranted, NoticeAdminRevoked, NoticeTenantAdminGranted, NoticeTenantAdminRevoked,
	NoticeTenantUpdated, NoticeTenantSuspended, NoticeTenantRestored, NoticeTenantDeleted, NoticeTenantMemberAdded, NoticeTenantClientChanged,
}

// PublishNotice tells the Account of notice whoever caused it; see
// NotifyAccount for tenantID.
func PublishNotice(ctx context.Context, tx pgx.Tx, tenantID *uuid.UUID, accountID uuid.UUID, notice, reason string, details map[string]any) error {
	payload := map[string]any{"account_id": accountID, "notice": notice, "reason": reason}
	for k, v := range details {
		payload[k] = v
	}
	if _, err := events.Publish(ctx, tx, events.Event{TenantID: tenantID, Type: EventSecurityNotice, Payload: payload}); err != nil {
		return fmt.Errorf("session: %w", err)
	}
	return nil
}

// RevokeAccountGrantsInTenant revokes every active Grant of an Account in
// one Tenant and their refresh tokens, inside tx (a transaction scoped to
// that Tenant), and publishes grant.revoked for each, which back-channel
// logout (F9) consumes. The Account's IAM Sessions and its Grants in other
// Tenants stay (ADR 0002). Used by admin revocation and when the
// Membership is suspended or removed. The caller audits its own action. It
// returns how many Grants were revoked.
func RevokeAccountGrantsInTenant(ctx context.Context, tx pgx.Tx, tenantID, accountID uuid.UUID, reason string) (int, error) {
	q := dbgen.New(tx)
	rows, err := q.RevokeAccountGrantsInTenant(ctx, dbgen.RevokeAccountGrantsInTenantParams{
		Reason: pgtype.Text{String: reason, Valid: true}, TenantID: tenantID, AccountID: accountID,
	})
	if err != nil {
		return 0, fmt.Errorf("session: revoke grants in tenant: %w", err)
	}
	revoked := make([]grantRevoked, len(rows))
	for i, g := range rows {
		revoked[i] = grantRevoked{
			tenantID: tenantID, grantID: g.ID, accountID: accountID, sessionID: g.SessionID, clientRowID: g.ClientID, clientRef: g.ClientRef, reason: reason,
		}
	}
	return len(rows), finishRevoke(ctx, tx, revoked)
}

// RevokeTenantGrants is RevokeAccountGrantsInTenant for every Account: the
// Tenant is being suspended (F15).
func RevokeTenantGrants(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID) (int, error) {
	rows, err := dbgen.New(tx).RevokeTenantGrants(ctx, dbgen.RevokeTenantGrantsParams{
		Reason: pgtype.Text{String: ReasonTenantSuspended, Valid: true}, TenantID: tenantID,
	})
	if err != nil {
		return 0, fmt.Errorf("session: revoke grants of tenant: %w", err)
	}
	revoked := make([]grantRevoked, len(rows))
	for i, g := range rows {
		revoked[i] = grantRevoked{
			tenantID: tenantID, grantID: g.ID, accountID: g.AccountID, sessionID: g.SessionID, clientRowID: g.ClientID,
			clientRef: g.ClientRef, reason: ReasonTenantSuspended,
		}
	}
	return len(rows), finishRevoke(ctx, tx, revoked)
}

// RevokeInTenant is admin revocation in one Tenant (F10): a Tenant Admin,
// a Service Client with sessions:revoke or a Platform Admin (by, with its
// reason) cuts the Account off in the Tenant. Its Grants there are revoked
// (RevokeAccountGrantsInTenant), audited as grants.revoked on the Tenant's
// chain, in one transaction. It returns how many Grants were revoked.
func RevokeInTenant(ctx context.Context, tx pgx.Tx, tenantID, accountID uuid.UUID, by audit.Actor) (int, error) {
	if err := RequireReason(by); err != nil {
		return 0, err
	}
	n, err := RevokeAccountGrantsInTenant(ctx, tx, tenantID, accountID, ReasonRevokedByAdmin)
	if err != nil {
		return 0, err
	}
	if _, err := audit.AppendBy(ctx, tx, by, audit.Event{
		TenantID: &tenantID, Action: "grants.revoked", TargetType: "account", TargetID: &accountID,
		SubjectAccountID: &accountID, Result: audit.Success,
		Details: map[string]any{"reason": ReasonRevokedByAdmin, "grants": n},
	}); err != nil {
		return 0, fmt.Errorf("session: %w", err)
	}
	return n, NotifyAccount(ctx, tx, &tenantID, accountID, NoticeTenantAccessRevoked, by, nil)
}

// TenantGrant is an active Grant as its Tenant sees it: nothing of the IAM
// Session, which spans Tenants.
type TenantGrant struct {
	ID         uuid.UUID
	ClientID   uuid.UUID // clients.id
	ClientName string
	Scopes     []string
	CreatedAt  time.Time
	LastUsedAt time.Time
	ExpiresAt  time.Time
}

// GrantsInTenant returns a page of the Account's active Grants in the
// Tenant tx is scoped to, oldest first. after is the last ID of the page
// before, uuid.Nil for the first.
func GrantsInTenant(ctx context.Context, tx pgx.Tx, tenantID, accountID, after uuid.UUID, pageSize int32) ([]TenantGrant, error) {
	rows, err := dbgen.New(tx).ListAccountGrantsInTenant(ctx, dbgen.ListAccountGrantsInTenantParams{
		TenantID: tenantID, AccountID: accountID, After: after, PageSize: pageSize,
	})
	if err != nil {
		return nil, fmt.Errorf("session: list grants in tenant: %w", err)
	}
	out := make([]TenantGrant, len(rows))
	for i, r := range rows {
		out[i] = TenantGrant{
			ID: r.ID, ClientID: r.ClientID, ClientName: r.ClientName, Scopes: r.Scopes,
			CreatedAt: r.CreatedAt.Time, LastUsedAt: r.LastUsedAt.Time, ExpiresAt: r.ExpiresAt.Time,
		}
	}
	return out, nil
}

// EndAccountSessions ends every active IAM Session of an Account except
// keep (uuid.Nil ends them all), inside tx (account or platform scope):
// password change and MFA reset keep the session that made the change,
// a disabled Account keeps none (F10). Each session's Grants in every
// Tenant and their refresh tokens are revoked, and session.revoked and
// grant.revoked are audited and published in tx. by is the actor of the
// change. It returns the IDs of the sessions it ended.
//
// The ended sessions' cache entries are deleted here, before the caller
// commits tx; a lookup between now and the commit may cache the old state
// again, for at most the cache's one-minute lifetime.
func (s *Store) EndAccountSessions(ctx context.Context, tx pgx.Tx, accountID, keep uuid.UUID, reason string, by audit.Actor) ([]uuid.UUID, error) {
	rows, err := dbgen.New(tx).EndAccountSessions(ctx, dbgen.EndAccountSessionsParams{
		Reason: pgtype.Text{String: reason, Valid: true}, AccountID: accountID, Keep: keep,
	})
	if err != nil {
		return nil, fmt.Errorf("session: end account sessions: %w", err)
	}
	ended := make([]endedSession, len(rows))
	for i, r := range rows {
		ended[i] = endedSession{id: r.ID, tokenHash: r.TokenHash}
	}
	if err := finishEnd(ctx, tx, accountID, ended, reason, by); err != nil {
		return nil, err
	}
	s.forget(ctx, ended)
	return idsOf(ended), nil
}

// RevokeSession is a Platform Admin's global revocation of one IAM Session
// (F10, ADR 0005): the session and its Grants in every Tenant end, as at
// logout. by must be a Platform Admin with a reason (ErrReasonRequired).
// The Account is told through the outbox (account.security_notice), in the
// same transaction. ErrNotFound for an unknown session; one already ended
// changes nothing.
func (s *Store) RevokeSession(ctx context.Context, sessionID uuid.UUID, by audit.Actor) error {
	if by.Type != audit.ActorPlatformAdmin || by.Reason == "" {
		return ErrReasonRequired
	}
	var ended []endedSession
	err := s.pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		accountID, err := q.GetSessionAccount(ctx, sessionID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("session: get session: %w", err)
		}
		rows, err := q.EndSessions(ctx, dbgen.EndSessionsParams{
			Ids: []uuid.UUID{sessionID}, AccountID: accountID, Reason: pgtype.Text{String: ReasonRevokedByAdmin, Valid: true},
		})
		if err != nil {
			return fmt.Errorf("session: end: %w", err)
		}
		for _, r := range rows {
			ended = append(ended, endedSession{id: r.ID, tokenHash: r.TokenHash})
		}
		if len(ended) == 0 {
			return nil
		}
		if err := finishEnd(ctx, tx, accountID, ended, ReasonRevokedByAdmin, by); err != nil {
			return err
		}
		return NotifyAccount(ctx, tx, nil, accountID, NoticeSessionRevoked, by, map[string]any{"session_id": sessionID})
	})
	if err != nil {
		return err
	}
	s.forget(ctx, ended)
	return nil
}

// TenantRevocation is the latest time any of the session's Grants in the
// Tenant, for any Client, was revoked in that Tenant (an admin, the
// Membership, the Client disabled: F10), or the zero time. Step-up then
// asks the session to authenticate again before it enters the Tenant with
// any Client (rule 1).
func (s *Store) TenantRevocation(ctx context.Context, sessionID, tenantID uuid.UUID) (time.Time, error) {
	var at time.Time
	err := s.pool.InTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		row, err := dbgen.New(tx).GetTenantRevocation(ctx, dbgen.GetTenantRevocationParams{SessionID: sessionID, TenantID: tenantID})
		if err != nil {
			return fmt.Errorf("session: tenant revocation: %w", err)
		}
		at = row.Time // zero when not Valid: never revoked there
		return nil
	})
	return at, err
}
