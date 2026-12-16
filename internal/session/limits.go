package session

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/platform/db/dbgen"
)

// ErrSessionLimit means the Account already has session.max_active sessions in
// the scope and the Policy says deny_new (F11).
var ErrSessionLimit = errors.New("session: too many active sessions")

// Session-limit outcomes (F11), audited on the Tenant's chain.
const (
	actionLimitEvicted   = "session.limit_evicted"
	actionLimitDenied    = "session.limit_denied"
	actionLimitSignedOut = "session.limit_signed_out"

	// ReasonSessionLimit is the revoked_reason of Grants ended by a session
	// limit, by eviction or by the user signing a device out.
	ReasonSessionLimit = "session_limit"

	// OnLimitEvictOldest is policy.OnLimitEvictOldest (this package cannot
	// import policy: policy imports clients, which imports session). A
	// test keeps them equal.
	OnLimitEvictOldest = "evict_oldest"
)

// Limit is the effective Policy's session limit for a Grant (F11): at most
// Max active IAM Sessions of the Account may hold Grants in the scope, the
// Tenant, or the Client in that Tenant when PerClient (the Client Policy
// sets its own limit). Max 0 means no limit. OnLimit is the Policy's
// session.on_limit.
type Limit struct {
	Max       int
	OnLimit   string
	PerClient bool
}

// Scope is where a session limit counts: an Account's Grants in a Tenant,
// or for one Client in it.
type Scope struct {
	AccountID uuid.UUID
	TenantID  uuid.UUID
	ClientID  uuid.UUID // only when PerClient
	PerClient bool
}

// InScope lists the Account's active IAM Sessions holding a Grant in the
// scope, oldest first. Sessions in other Tenants are not listed.
func (s *Store) InScope(ctx context.Context, sc Scope) ([]Device, error) {
	var out []Device
	err := s.pool.InTenantTx(ctx, sc.TenantID, func(tx pgx.Tx) error {
		var err error
		out, err = inScope(ctx, dbgen.New(tx), sc)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("session: sessions in scope: %w", err)
	}
	return out, nil
}

func inScope(ctx context.Context, q *dbgen.Queries, sc Scope) ([]Device, error) {
	rows, err := q.ListSessionsInScope(ctx, dbgen.ListSessionsInScopeParams{
		AccountID: sc.AccountID, TenantID: sc.TenantID, PerClient: sc.PerClient, ClientID: sc.ClientID,
	})
	if err != nil {
		return nil, err
	}
	out := make([]Device, len(rows))
	for i, r := range rows {
		out[i] = Device{
			SessionID: r.ID, Label: r.DeviceLabel.String, UserAgent: r.UserAgent.String, IP: r.Ip,
			LastSeen: r.LastSeenAt.Time, CreatedAt: r.CreatedAt.Time,
		}
	}
	return out, nil
}

// SignOutInScope ends another of the Account's sessions in the scope, as
// the user asked on the "too many active sessions" page (F11, deny_new):
// its Grants in the scope are revoked with their refresh tokens, its Grants
// elsewhere stay. by is the signed-in browser. ErrNotFound if that session
// holds no Grant in the scope (any more).
func (s *Store) SignOutInScope(ctx context.Context, sc Scope, sessionID uuid.UUID, by audit.Actor) error {
	err := s.pool.InTenantTx(ctx, sc.TenantID, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		n, err := revokeInScope(ctx, tx, q, sc, []uuid.UUID{sessionID})
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		return limitAudit(ctx, tx, by, sc, actionLimitSignedOut, sessionID, nil)
	})
	if err != nil && !errors.Is(err, ErrNotFound) {
		return fmt.Errorf("session: sign out in scope: %w", err)
	}
	return err
}

// enforceLimit applies the session limit to a Grant about to be created
// for sessionID, inside the code exchange's transaction (F11). A session
// that already holds a Grant in the scope is not a new one. Otherwise, if
// the Account would have more than Max sessions there: evict_oldest
// revokes the oldest sessions' Grants in the scope; deny_new writes the
// refusal's audit record and returns ErrSessionLimit, and the caller must
// commit the transaction (so the record stays) without creating the Grant.
func enforceLimit(ctx context.Context, tx pgx.Tx, q *dbgen.Queries, sc Scope, sessionID uuid.UUID, lim Limit, by audit.Actor) error {
	if lim.Max <= 0 {
		return nil
	}
	if err := q.LockSessionLimit(ctx, sc.AccountID.String()+"/"+sc.TenantID.String()); err != nil {
		return fmt.Errorf("session: lock session limit: %w", err)
	}
	sessions, err := inScope(ctx, q, sc)
	if err != nil {
		return fmt.Errorf("session: sessions in scope: %w", err)
	}
	if slices.ContainsFunc(sessions, func(d Device) bool { return d.SessionID == sessionID }) {
		return nil
	}
	over := len(sessions) + 1 - lim.Max
	if over <= 0 {
		return nil
	}
	if lim.OnLimit != OnLimitEvictOldest {
		if err := limitAudit(ctx, tx, by, sc, actionLimitDenied, sessionID, nil); err != nil {
			return err
		}
		return ErrSessionLimit
	}
	evicted := make([]uuid.UUID, over)
	for i := range over {
		evicted[i] = sessions[i].SessionID
	}
	if _, err := revokeInScope(ctx, tx, q, sc, evicted); err != nil {
		return err
	}
	for _, id := range evicted {
		if err := limitAudit(ctx, tx, by, sc, actionLimitEvicted, id, &sessionID); err != nil {
			return err
		}
	}
	return nil
}

// revokeInScope revokes the sessions' Grants in the scope and their refresh
// tokens, and publishes grant.revoked for each (back-channel logout, F9,
// consumes it). It returns how many Grants were revoked.
func revokeInScope(ctx context.Context, tx pgx.Tx, q *dbgen.Queries, sc Scope, sessionIDs []uuid.UUID) (int, error) {
	rows, err := q.RevokeSessionGrantsInScope(ctx, dbgen.RevokeSessionGrantsInScopeParams{
		Reason: pgtype.Text{String: ReasonSessionLimit, Valid: true}, SessionIds: sessionIDs,
		AccountID: sc.AccountID, TenantID: sc.TenantID, PerClient: sc.PerClient, ClientID: sc.ClientID,
	})
	if err != nil {
		return 0, fmt.Errorf("session: revoke grants in scope: %w", err)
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
			tenantID: sc.TenantID, grantID: g.ID, accountID: sc.AccountID, reason: ReasonSessionLimit,
		}); err != nil {
			return 0, err
		}
	}
	return len(rows), nil
}

// limitAudit records a session-limit outcome on the Tenant's chain: target
// is the session ended (or refused), newSession the one that caused it.
func limitAudit(ctx context.Context, tx pgx.Tx, by audit.Actor, sc Scope, action string, target uuid.UUID, newSession *uuid.UUID) error {
	by.Type, by.ID = audit.ActorAccount, &sc.AccountID
	details := map[string]any{"per_client": sc.PerClient}
	if sc.PerClient {
		details["client"] = sc.ClientID
	}
	if newSession != nil {
		details["new_session"] = *newSession
	}
	result := audit.Success
	if action == actionLimitDenied {
		result = audit.Failure
	}
	if _, err := audit.AppendBy(ctx, tx, by, audit.Event{
		TenantID: &sc.TenantID, Action: action, TargetType: "session", TargetID: &target,
		SubjectAccountID: &sc.AccountID, Result: result, Details: details,
	}); err != nil {
		return fmt.Errorf("session: %w", err)
	}
	return nil
}
