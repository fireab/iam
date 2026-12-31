package session

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/events"
	"github.com/fireab/iam/internal/platform/db/dbgen"
	"github.com/fireab/iam/internal/platform/redis"
)

// CookieName is the browser's IAM Session cookie (docs/08 §4): Secure,
// HttpOnly, SameSite=Lax, Path=/, a random token whose SHA-256 is stored.
const CookieName = "__Host-iam_session"

// Cookie returns the session cookie for a token, until expires.
func Cookie(token string, expires time.Time) *http.Cookie {
	return &http.Cookie{
		Name: CookieName, Value: token, Path: "/", Expires: expires,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	}
}

// PlatformCookieName is the cookie of a session of the Platform console.
const PlatformCookieName = "__Host-iam_platform"

// PlatformCookie returns the console's session cookie for a token; an empty
// one deletes it. No other site's link or form carries it, and it goes when
// the browser closes: how long it works is decided by the session.
func PlatformCookie(token string) *http.Cookie {
	c := &http.Cookie{
		Name: PlatformCookieName, Value: token, Path: "/",
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	}
	if token == "" {
		c.MaxAge = -1
	}
	return c
}

// ClearCookie returns the cookie that deletes the session cookie.
func ClearCookie() *http.Cookie {
	c := Cookie("", time.Time{}) // #nosec G124 -- Cookie sets Secure, HttpOnly and SameSite=Lax
	c.MaxAge = -1
	return c
}

// Revocation reasons stored on sessions and Grants, and sent in
// session.revoked and grant.revoked (docs/04 F10).
const (
	ReasonLogout              = "logout"
	ReasonClientRevoked       = "revoked_by_client"
	ReasonRevokedByAdmin      = "revoked_by_admin" // a Tenant Admin, Service Client or Platform Admin
	ReasonPasswordChanged     = "password_changed"
	ReasonMFAReset            = "mfa_reset"
	ReasonMembershipSuspended = "membership_suspended"
	ReasonMembershipRemoved   = "membership_removed"
	ReasonAccountDisabled     = "account_disabled"
	ReasonAccountDeleted      = "account_deleted"
	ReasonClientDisabled      = "client_disabled"
	ReasonTenantSuspended     = "tenant_suspended"
)

// RefreshOwner reports which Client and Account a refresh token belongs to,
// whatever its state, for revocation (RFC 7009). ok is false for anything
// that is not one of our refresh tokens.
func (s *Store) RefreshOwner(ctx context.Context, token string) (clientID string, accountID uuid.UUID, ok bool, err error) {
	tenantID, valid := parseRefresh(token)
	if !valid {
		return "", uuid.Nil, false, nil
	}
	err = s.pool.InTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		row, err := dbgen.New(tx).GetRefreshToken(ctx, tokenHash(token))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("session: read refresh token: %w", err)
		}
		clientID, accountID, ok = row.ClientPublicID, row.AccountID, true
		return nil
	})
	return clientID, accountID, ok, err
}

// RevokeRefresh revokes the Grant of a refresh token and all its tokens
// (RFC 7009 §2.1: the whole family), if the token belongs to clientID. A
// token of another Client, an unknown one or an already revoked Grant
// changes nothing and is not an error (RFC 7009 §2.2).
func (s *Store) RevokeRefresh(ctx context.Context, token, clientID string, actor audit.Actor) error {
	tenantID, valid := parseRefresh(token)
	if !valid {
		return nil
	}
	return s.pool.InTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		if err := q.LockRefreshTokenGrant(ctx, tokenHash(token)); err != nil {
			return fmt.Errorf("session: lock grant: %w", err)
		}
		row, err := q.GetRefreshTokenForUpdate(ctx, tokenHash(token))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("session: lock refresh token: %w", err)
		}
		if row.ClientPublicID != clientID || row.GrantStatus != dbgen.SessionStatusActive {
			return nil
		}
		reason := pgtype.Text{String: ReasonClientRevoked, Valid: true}
		if err := q.RevokeGrant(ctx, dbgen.RevokeGrantParams{ID: row.GrantID, Reason: reason}); err != nil {
			return fmt.Errorf("session: revoke grant: %w", err)
		}
		if _, err := q.RevokeGrantRefreshTokens(ctx, row.GrantID); err != nil {
			return fmt.Errorf("session: revoke refresh tokens: %w", err)
		}
		actor.Type, actor.ID = audit.ActorAccount, &row.AccountID
		if _, err := audit.AppendBy(ctx, tx, actor, audit.Event{
			TenantID: &row.TenantID, Action: "token.revoked", TargetType: "grant", TargetID: &row.GrantID,
			SubjectAccountID: &row.AccountID, Result: audit.Success,
			Details: map[string]any{"client_id": clientID, "token_type": "refresh_token"},
		}); err != nil {
			return fmt.Errorf("session: %w", err)
		}
		return publishGrantRevoked(ctx, tx, grantRevoked{
			tenantID: row.TenantID, grantID: row.GrantID, accountID: row.AccountID, clientRef: clientID, reason: ReasonClientRevoked,
		})
	})
}

// End ends an Account's IAM Sessions (logout) in one transaction: the
// sessions, every Grant they hold in any Tenant and their refresh tokens
// are revoked, audited (session.revoked) and published, and their cache
// entries deleted. Sessions that are not active, or not this Account's, are
// skipped. It returns the IDs of the sessions it ended.
func (s *Store) End(ctx context.Context, sessionIDs []uuid.UUID, accountID uuid.UUID, reason string, actor audit.Actor) ([]uuid.UUID, error) {
	var ended []endedSession
	err := s.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		rows, err := q.EndSessions(ctx, dbgen.EndSessionsParams{Ids: sessionIDs, AccountID: accountID, Reason: pgtype.Text{String: reason, Valid: true}})
		if err != nil {
			return fmt.Errorf("session: end: %w", err)
		}
		for _, r := range rows {
			ended = append(ended, endedSession{id: r.ID, tokenHash: r.TokenHash})
		}
		actor.Type, actor.ID = audit.ActorAccount, &accountID
		return finishEnd(ctx, tx, accountID, ended, reason, actor)
	})
	if err != nil {
		return nil, err
	}
	s.forget(ctx, ended)
	return idsOf(ended), nil
}

// endedSession is a session just set to revoked.
type endedSession struct {
	id        uuid.UUID
	tokenHash []byte
}

func idsOf(ended []endedSession) []uuid.UUID {
	out := make([]uuid.UUID, len(ended))
	for i, e := range ended {
		out[i] = e.id
	}
	return out
}

// finishEnd revokes every Grant the ended sessions hold, in any Tenant, and
// their refresh tokens, then audits and publishes session.revoked for each
// session and grant.revoked for each Grant, all in tx (account or platform
// scope). by is recorded as is.
func finishEnd(ctx context.Context, tx pgx.Tx, accountID uuid.UUID, ended []endedSession, reason string, by audit.Actor) error {
	if len(ended) == 0 {
		return nil
	}
	q := dbgen.New(tx)
	ids := idsOf(ended)
	r := pgtype.Text{String: reason, Valid: true}
	grants, err := q.RevokeSessionGrants(ctx, dbgen.RevokeSessionGrantsParams{SessionIds: ids, AccountID: accountID, Reason: r})
	if err != nil {
		return fmt.Errorf("session: revoke grants: %w", err)
	}
	if _, err := q.RevokeSessionRefreshTokens(ctx, dbgen.RevokeSessionRefreshTokensParams{SessionIds: ids, AccountID: accountID}); err != nil {
		return fmt.Errorf("session: revoke refresh tokens: %w", err)
	}
	for _, id := range ids {
		if _, err := audit.AppendBy(ctx, tx, by, audit.Event{
			Action: "session.revoked", TargetType: "session", TargetID: &id, SubjectAccountID: &accountID,
			Result: audit.Success, Details: map[string]any{"reason": reason},
		}); err != nil {
			return fmt.Errorf("session: %w", err)
		}
		if _, err := events.Publish(ctx, tx, events.Event{Type: "session.revoked", Payload: map[string]any{
			"session_id": id, "account_id": accountID, "reason": reason,
		}}); err != nil {
			return fmt.Errorf("session: %w", err)
		}
	}
	for _, g := range grants {
		if err := publishGrantRevoked(ctx, tx, grantRevoked{
			tenantID: g.TenantID, grantID: g.ID, accountID: accountID, sessionID: g.SessionID, clientRowID: g.ClientID, reason: reason,
		}); err != nil {
			return err
		}
	}
	return nil
}

// forget deletes the ended sessions' cache entries.
func (s *Store) forget(ctx context.Context, ended []endedSession) {
	if s.rdb == nil {
		return
	}
	for _, e := range ended {
		if err := s.rdb.Del(ctx, redis.SessionKey(hex.EncodeToString(e.tokenHash))).Err(); err != nil {
			slog.WarnContext(ctx, "ended session still cached until its cache entry expires", "err", err)
		}
	}
}

// grantRevoked is one revoked Grant, for its events.
type grantRevoked struct {
	tenantID, grantID, accountID uuid.UUID
	sessionID, clientRowID       uuid.UUID // the IAM Session and clients.id
	clientRef                    string    // the public client_id; empty when not known here
	reason                       string
}

// EventBackchannelLogout is the internal outbox event that has the worker
// send the Client a logout token (docs/04 F9): one per revoked Grant.
const EventBackchannelLogout = "logout.backchannel"

// BackchannelLogout is the logout.backchannel event payload.
type BackchannelLogout struct {
	GrantID     uuid.UUID `json:"grant_id"`
	SessionID   uuid.UUID `json:"session_id"`
	AccountID   uuid.UUID `json:"account_id"`
	ClientRowID uuid.UUID `json:"client_row_id"` // clients.id, not the public client_id
	Reason      string    `json:"reason"`
}

// ReasonSessionEnded is what grant.revoked gives a Tenant for a reason that
// is about the Account, not about the Tenant.
const ReasonSessionEnded = "session_ended"

// tenantReason is the reason a Tenant may read in a webhook. An Account can
// be a Member of several Tenants: that its password changed, its factors
// were reset or it was disabled is not told to each of them (docs/03 §9).
// Only the reasons listed are passed on, so a new one is not told by mistake.
func tenantReason(reason string) string {
	switch reason {
	case ReasonLogout, ReasonClientRevoked, ReasonRevokedByAdmin, ReasonMembershipSuspended, ReasonMembershipRemoved,
		ReasonClientDisabled, ReasonTenantSuspended, ReasonConsentWithdrawn, ReasonSessionLimit:
		return reason
	}
	return ReasonSessionEnded
}

// publishGrantRevoked emits grant.revoked to the Grant's Tenant (docs/03
// webhook event types) and, unless the Client revoked the Grant itself,
// logout.backchannel, so the Client hears that the session ended for it
// (F9, F10). The worker skips Clients without a backchannel_logout_uri.
func publishGrantRevoked(ctx context.Context, tx pgx.Tx, g grantRevoked) error {
	payload := map[string]any{"grant_id": g.grantID, "account_id": g.accountID, "reason": tenantReason(g.reason)}
	if g.clientRef != "" {
		payload["client_id"] = g.clientRef
	}
	if _, err := events.Publish(ctx, tx, events.Event{TenantID: &g.tenantID, Type: "grant.revoked", Payload: payload}); err != nil {
		return fmt.Errorf("session: %w", err)
	}
	if g.reason == ReasonClientRevoked {
		return nil
	}
	if _, err := events.Publish(ctx, tx, events.Event{TenantID: &g.tenantID, Type: EventBackchannelLogout, Payload: BackchannelLogout{
		GrantID: g.grantID, SessionID: g.sessionID, AccountID: g.accountID, ClientRowID: g.clientRowID, Reason: g.reason,
	}}); err != nil {
		return fmt.Errorf("session: %w", err)
	}
	return nil
}

// RevokeClientGrants revokes every active Grant of a Client in one Tenant
// and their refresh tokens, inside tx (a transaction scoped to that
// Tenant), and publishes grant.revoked for each. Used when the Client is
// disabled for the Tenant (docs/03 §4). It returns the revoked Grants.
func RevokeClientGrants(ctx context.Context, tx pgx.Tx, tenantID, clientID uuid.UUID, clientRef, reason string) ([]uuid.UUID, error) {
	q := dbgen.New(tx)
	rows, err := q.RevokeTenantClientGrants(ctx, dbgen.RevokeTenantClientGrantsParams{
		TenantID: tenantID, ClientID: clientID, Reason: pgtype.Text{String: reason, Valid: true},
	})
	if err != nil {
		return nil, fmt.Errorf("session: revoke client grants: %w", err)
	}
	ids := make([]uuid.UUID, len(rows))
	revoked := make([]grantRevoked, len(rows))
	for i, g := range rows {
		ids[i] = g.ID
		revoked[i] = grantRevoked{
			tenantID: tenantID, grantID: g.ID, accountID: g.AccountID, sessionID: g.SessionID, clientRowID: clientID, clientRef: clientRef, reason: reason,
		}
	}
	if err := finishRevoke(ctx, tx, revoked); err != nil {
		return nil, err
	}
	return ids, nil
}

// finishRevoke revokes the refresh tokens of Grants just revoked in tx and
// publishes grant.revoked for each.
func finishRevoke(ctx context.Context, tx pgx.Tx, grants []grantRevoked) error {
	if len(grants) == 0 {
		return nil
	}
	ids := make([]uuid.UUID, len(grants))
	for i, g := range grants {
		ids[i] = g.grantID
	}
	if _, err := dbgen.New(tx).RevokeGrantsRefreshTokens(ctx, ids); err != nil {
		return fmt.Errorf("session: revoke refresh tokens: %w", err)
	}
	for _, g := range grants {
		if err := publishGrantRevoked(ctx, tx, g); err != nil {
			return err
		}
	}
	return nil
}

// TenantsWithGrants lists the Tenants in which a Client has an active Grant;
// tx must be platform-scoped to see more than one.
func TenantsWithGrants(ctx context.Context, tx pgx.Tx, clientID uuid.UUID) ([]uuid.UUID, error) {
	ids, err := dbgen.New(tx).ListTenantsWithGrants(ctx, clientID)
	if err != nil {
		return nil, fmt.Errorf("session: list tenants with grants: %w", err)
	}
	return ids, nil
}
