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

// ErrReasonRequired is a Platform Admin revocation without a reason (F10,
// ADR 0005).
var ErrReasonRequired = errors.New("session: a Platform Admin revocation needs a reason")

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
	if len(rows) == 0 {
		return 0, nil
	}
	ids := make([]uuid.UUID, len(rows))
	for i, g := range rows {
		ids[i] = g.ID
	}
	if _, err := q.RevokeGrantsRefreshTokens(ctx, ids); err != nil {
		return 0, fmt.Errorf("session: revoke refresh tokens: %w", err)
	}
	for _, g := range rows {
		if err := publishGrantRevoked(ctx, tx, grantRevoked{
			tenantID: tenantID, grantID: g.ID, accountID: accountID, clientID: g.ClientRef, reason: reason,
		}); err != nil {
			return 0, err
		}
	}
	return len(rows), nil
}

// RevokeInTenant is admin revocation in one Tenant (F10): a Tenant Admin,
// a Service Client with sessions:revoke or a Platform Admin (by, with its
// reason) cuts the Account off in the Tenant. Its Grants there are revoked
// (RevokeAccountGrantsInTenant), audited as grants.revoked on the Tenant's
// chain, in one transaction. It returns how many Grants were revoked.
func (s *Store) RevokeInTenant(ctx context.Context, tenantID, accountID uuid.UUID, by audit.Actor) (int, error) {
	if by.Type == audit.ActorPlatformAdmin && by.Reason == "" {
		return 0, ErrReasonRequired
	}
	var n int
	err := s.pool.InTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		if n, err = RevokeAccountGrantsInTenant(ctx, tx, tenantID, accountID, ReasonRevokedByAdmin); err != nil {
			return err
		}
		if _, err := audit.AppendBy(ctx, tx, by, audit.Event{
			TenantID: &tenantID, Action: "grants.revoked", TargetType: "account", TargetID: &accountID,
			SubjectAccountID: &accountID, Result: audit.Success,
			Details: map[string]any{"reason": ReasonRevokedByAdmin, "grants": n},
		}); err != nil {
			return fmt.Errorf("session: %w", err)
		}
		return nil
	})
	return n, err
}

// EndAccountSessions ends every active IAM Session of an Account except
// keep (uuid.Nil ends them all), inside tx (account or platform scope):
// password change and MFA reset keep the session that made the change,
// a disabled Account keeps none (F10). Each session's Grants in every
// Tenant and their refresh tokens are revoked, and session.revoked and
// grant.revoked are audited and published in tx. by is the actor of the
// change. It returns the IDs of the sessions it ended.
//
// The ended sessions' cache entries are deleted before tx commits; a
// lookup racing the commit may cache the old state again, for at most the
// cache's one-minute lifetime.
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
// logout. by must carry a reason (ErrReasonRequired). The Account is told
// through the outbox (account.security_notice), in the same transaction.
// ErrNotFound for an unknown session; one already ended changes nothing.
func (s *Store) RevokeSession(ctx context.Context, sessionID uuid.UUID, by audit.Actor) error {
	if by.Reason == "" {
		return ErrReasonRequired
	}
	var ended []endedSession
	err := s.pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		row, err := q.GetSessionAccount(ctx, sessionID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("session: get session: %w", err)
		}
		rows, err := q.EndSessions(ctx, dbgen.EndSessionsParams{
			Ids: []uuid.UUID{sessionID}, AccountID: row.AccountID, Reason: pgtype.Text{String: ReasonRevokedByAdmin, Valid: true},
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
		if err := finishEnd(ctx, tx, row.AccountID, ended, ReasonRevokedByAdmin, by); err != nil {
			return err
		}
		if _, err := events.Publish(ctx, tx, events.Event{Type: "account.security_notice", Payload: map[string]any{
			"account_id": row.AccountID, "notice": "session_revoked", "session_id": sessionID, "reason": by.Reason,
		}}); err != nil {
			return fmt.Errorf("session: %w", err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.forget(ctx, ended)
	return nil
}

// TenantRevocation is when the session's Grant for the Client in the Tenant
// was revoked in its Tenant (an admin, the Membership, the Client
// disabled: F10), or the zero time if it was not. Step-up then asks the
// session to authenticate again before it enters (rule 1).
func (s *Store) TenantRevocation(ctx context.Context, sessionID, clientID, tenantID uuid.UUID) (time.Time, error) {
	var at time.Time
	err := s.pool.InTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		row, err := dbgen.New(tx).GetTenantRevocation(ctx, dbgen.GetTenantRevocationParams{
			SessionID: sessionID, ClientID: clientID, TenantID: tenantID,
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("session: tenant revocation: %w", err)
		}
		at = row.Time
		return nil
	})
	return at, err
}
