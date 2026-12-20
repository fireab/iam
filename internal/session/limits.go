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

// Limit is one session limit of the Policy for a Grant (F11): at most Max
// active IAM Sessions of the Account may hold Grants in Scope. The Tenant
// layer's limit counts in the Tenant, the Client layers' limit for the
// Client only, so a Grant may be under two. OnLimit is the effective
// Policy's session.on_limit.
type Limit struct {
	Max     int
	OnLimit string
	Scope   Scope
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
		return limitAudit(ctx, tx, by, sc, actionLimitSignedOut, audit.Success, sessionID, nil)
	})
	if err != nil && !errors.Is(err, ErrNotFound) {
		return fmt.Errorf("session: sign out in scope: %w", err)
	}
	return err
}

// Over reports whether sessionID entering would put the Account above the
// limit: it does not hold a Grant in the scope yet, and others (the
// Account's sessions there, oldest first) already fill it.
func (l Limit) Over(sessionID uuid.UUID, others []Device) bool {
	if l.Max <= 0 || slices.ContainsFunc(others, func(d Device) bool { return d.SessionID == sessionID }) {
		return false
	}
	return len(others)+1 > l.Max
}

// enforceLimits applies the session limits to a Grant about to be created
// for sessionID in a Tenant, inside the code exchange's transaction (F11).
// Every Grant creation for the Account in the Tenant takes the same lock,
// limited or not, since each one counts towards the Tenant's limit. If any
// limit is deny_new and would be exceeded, nothing is evicted: the refusal
// is audited and ErrSessionLimit returned, and the caller must commit the
// transaction (so the record stays) without creating the Grant. Otherwise
// each evict_oldest limit that would be exceeded revokes the oldest
// sessions' Grants in its scope until the new one fits.
func enforceLimits(ctx context.Context, tx pgx.Tx, q *dbgen.Queries, accountID, tenantID, sessionID uuid.UUID, limits []Limit, by audit.Actor) error {
	if err := q.LockSessionLimit(ctx, accountID.String()+"/"+tenantID.String()); err != nil {
		return fmt.Errorf("session: lock session limit: %w", err)
	}
	type over struct {
		lim    Limit
		others []Device
	}
	var exceeded []over
	for _, lim := range limits {
		if lim.Max <= 0 {
			continue
		}
		others, err := inScope(ctx, q, lim.Scope)
		if err != nil {
			return fmt.Errorf("session: sessions in scope: %w", err)
		}
		if lim.Over(sessionID, others) {
			exceeded = append(exceeded, over{lim, others})
		}
	}
	for _, o := range exceeded {
		if o.lim.OnLimit != OnLimitEvictOldest {
			if err := limitAudit(ctx, tx, by, o.lim.Scope, actionLimitDenied, audit.Failure, sessionID, nil); err != nil {
				return err
			}
			return ErrSessionLimit
		}
	}
	for _, o := range exceeded {
		evicted := make([]uuid.UUID, len(o.others)+1-o.lim.Max)
		for i := range evicted {
			evicted[i] = o.others[i].SessionID
		}
		if _, err := revokeInScope(ctx, tx, q, o.lim.Scope, evicted); err != nil {
			return err
		}
		for _, id := range evicted {
			if err := limitAudit(ctx, tx, by, o.lim.Scope, actionLimitEvicted, audit.Success, id, &sessionID); err != nil {
				return err
			}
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
			tenantID: sc.TenantID, grantID: g.ID, accountID: sc.AccountID, sessionID: g.SessionID, clientRowID: g.ClientID, reason: ReasonSessionLimit,
		}); err != nil {
			return 0, err
		}
	}
	return len(rows), nil
}

// limitAudit records a session-limit outcome on the Tenant's chain: target
// is the session ended (or refused), newSession the one that caused it.
func limitAudit(ctx context.Context, tx pgx.Tx, by audit.Actor, sc Scope, action string, result audit.Result, target uuid.UUID, newSession *uuid.UUID) error {
	by.Type, by.ID = audit.ActorAccount, &sc.AccountID
	details := map[string]any{"per_client": sc.PerClient}
	if sc.PerClient {
		details["client"] = sc.ClientID
	}
	if newSession != nil {
		details["new_session"] = *newSession
	}
	if _, err := audit.AppendBy(ctx, tx, by, audit.Event{
		TenantID: &sc.TenantID, Action: action, TargetType: "session", TargetID: &target,
		SubjectAccountID: &sc.AccountID, Result: result, Details: details,
	}); err != nil {
		return fmt.Errorf("session: %w", err)
	}
	return nil
}
