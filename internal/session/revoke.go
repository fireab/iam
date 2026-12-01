package session

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"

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

// Revocation reasons stored on sessions and Grants.
const (
	ReasonLogout        = "logout"
	ReasonClientRevoked = "revoked_by_client"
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
		return publishGrantRevoked(ctx, tx, row.TenantID, row.GrantID, row.AccountID, clientID, ReasonClientRevoked)
	})
}

// End ends an Account's IAM Session (logout): the session, every Grant it
// holds in any Tenant and their refresh tokens are revoked, audited
// (session.revoked) and published, and its cache entry deleted. It reports
// whether an active session was ended.
func (s *Store) End(ctx context.Context, sessionID, accountID uuid.UUID, reason string, actor audit.Actor) (bool, error) {
	var tokenHash []byte
	err := s.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		r := pgtype.Text{String: reason, Valid: true}
		var err error
		tokenHash, err = q.EndSession(ctx, dbgen.EndSessionParams{ID: sessionID, AccountID: accountID, Reason: r})
		if errors.Is(err, pgx.ErrNoRows) {
			tokenHash = nil
			return nil // not active, or not this Account's
		}
		if err != nil {
			return fmt.Errorf("session: end: %w", err)
		}
		grants, err := q.RevokeSessionGrants(ctx, dbgen.RevokeSessionGrantsParams{SessionID: sessionID, AccountID: accountID, Reason: r})
		if err != nil {
			return fmt.Errorf("session: revoke grants: %w", err)
		}
		if _, err := q.RevokeSessionRefreshTokens(ctx, dbgen.RevokeSessionRefreshTokensParams{SessionID: sessionID, AccountID: accountID}); err != nil {
			return fmt.Errorf("session: revoke refresh tokens: %w", err)
		}
		actor.Type, actor.ID = audit.ActorAccount, &accountID
		if _, err := audit.AppendBy(ctx, tx, actor, audit.Event{
			Action: "session.revoked", TargetType: "session", TargetID: &sessionID, SubjectAccountID: &accountID,
			Result: audit.Success, Details: map[string]any{"reason": reason, "grants": len(grants)},
		}); err != nil {
			return fmt.Errorf("session: %w", err)
		}
		if _, err := events.Publish(ctx, tx, events.Event{Type: "session.revoked", Payload: map[string]any{
			"session_id": sessionID, "account_id": accountID, "reason": reason,
		}}); err != nil {
			return fmt.Errorf("session: %w", err)
		}
		for _, g := range grants {
			if err := publishGrantRevoked(ctx, tx, g.TenantID, g.ID, accountID, "", reason); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil || tokenHash == nil {
		return false, err
	}
	if s.rdb != nil {
		if err := s.rdb.Del(ctx, redis.SessionKey(hex.EncodeToString(tokenHash))).Err(); err != nil {
			slog.WarnContext(ctx, "ended session still cached until its idle expiry", "err", err)
		}
	}
	return true, nil
}

// publishGrantRevoked emits grant.revoked to the Grant's Tenant (docs/03
// webhook event types).
func publishGrantRevoked(ctx context.Context, tx pgx.Tx, tenantID, grantID, accountID uuid.UUID, clientID, reason string) error {
	payload := map[string]any{"grant_id": grantID, "account_id": accountID, "reason": reason}
	if clientID != "" {
		payload["client_id"] = clientID
	}
	if _, err := events.Publish(ctx, tx, events.Event{TenantID: &tenantID, Type: "grant.revoked", Payload: payload}); err != nil {
		return fmt.Errorf("session: %w", err)
	}
	return nil
}
