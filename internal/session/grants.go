package session

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/events"
	"github.com/fireab/iam/internal/platform/db/dbgen"
)

// Grant and refresh token lifetimes (docs/06 defaults: refresh tokens 30 d
// absolute, 7 d idle; policy-driven later).
const (
	RefreshLifetime = 30 * 24 * time.Hour
	RefreshIdle     = 7 * 24 * time.Hour
)

// Refresh token errors. ErrInvalidRefresh covers unknown, expired and
// revoked tokens alike; ErrRefreshReuse means a used token came back and
// its Grant was revoked (docs/04 F5).
var (
	ErrInvalidRefresh = errors.New("session: refresh token is invalid or expired")
	ErrRefreshReuse   = errors.New("session: refresh token reused; grant revoked")
)

// refreshPrefix versions the refresh token format: rt1.<tenant>.<secret>.
const refreshPrefix = "rt1"

// GrantInput describes a Grant to create or refresh at a code exchange.
type GrantInput struct {
	SessionID uuid.UUID
	AccountID uuid.UUID
	ClientID  uuid.UUID // the Client's row ID
	TenantID  uuid.UUID
	Scopes    []string
	Actor     audit.Actor
	ClientRef string // the public client_id, for audit details
}

// Grant is an IAM Session's authorization of one Client in one Tenant.
type Grant struct {
	ID       uuid.UUID
	TenantID uuid.UUID
}

// Authorize creates (or renews) the Grant for a code exchange and, when
// withRefresh is set (offline_access), issues the first refresh token of a
// new family. It audits token.issued. The refresh token is returned once;
// only its SHA-256 is stored.
func (s *Store) Authorize(ctx context.Context, in GrantInput, withRefresh bool) (Grant, string, error) {
	now := s.now()
	var g Grant
	var token string
	err := s.pool.InTenantTx(ctx, in.TenantID, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		row, err := q.UpsertGrant(ctx, dbgen.UpsertGrantParams{
			ID: uuid.Must(uuid.NewV7()), SessionID: in.SessionID, AccountID: in.AccountID,
			ClientID: in.ClientID, TenantID: in.TenantID, Scopes: in.Scopes, ExpiresAt: ts(now.Add(RefreshLifetime)),
		})
		if err != nil {
			return fmt.Errorf("session: upsert grant: %w", err)
		}
		g = Grant{ID: row.ID, TenantID: row.TenantID}
		if withRefresh {
			if token, err = s.insertRefresh(ctx, q, row.ID, in.TenantID, nil, now.Add(RefreshLifetime)); err != nil {
				return err
			}
		}
		return issued(ctx, tx, in.Actor, in.TenantID, in.AccountID, row.ID, in.ClientRef, "authorization_code", withRefresh)
	})
	if err != nil {
		return Grant{}, "", err
	}
	return g, token, nil
}

// RefreshInfo is what a refresh token stands for.
type RefreshInfo struct {
	GrantID   uuid.UUID
	TenantID  uuid.UUID
	AccountID uuid.UUID
	SessionID uuid.UUID
	ClientID  string // public client_id
	Scopes    []string
	AuthTime  time.Time
	AMR       []string
	ACR       string
}

// Peek returns what a refresh token stands for, without using it. A token
// that was already used is a replay: its Grant is revoked (committed) and
// ErrRefreshReuse returned (docs/04 F5).
func (s *Store) Peek(ctx context.Context, token string) (RefreshInfo, error) {
	return s.withRefresh(ctx, token, nil)
}

// Rotate uses a refresh token: under a row lock it is marked used and a new
// token of the same family replaces it (same absolute end, fresh idle
// window). Two concurrent rotations of one token: the first wins, the
// second sees a used token and revokes the family, as any replay does.
func (s *Store) Rotate(ctx context.Context, token string, actor audit.Actor) (RefreshInfo, string, error) {
	var next string
	info, err := s.withRefresh(ctx, token, func(tx pgx.Tx, q *dbgen.Queries, row dbgen.GetRefreshTokenForUpdateRow) error {
		if err := q.MarkRefreshTokenUsed(ctx, row.ID); err != nil {
			return fmt.Errorf("session: mark refresh token used: %w", err)
		}
		var err error
		if next, err = s.insertRefresh(ctx, q, row.GrantID, row.TenantID, &row.ID, row.ExpiresAt.Time); err != nil {
			return err
		}
		return issued(ctx, tx, actor, row.TenantID, row.AccountID, row.GrantID, row.ClientPublicID, "refresh_token", true)
	})
	if err != nil {
		return RefreshInfo{}, "", err
	}
	return info, next, nil
}

// withRefresh loads and locks a refresh token in its Tenant, applies the
// replay and validity rules, and runs use (nil to only look).
func (s *Store) withRefresh(ctx context.Context, token string, use func(pgx.Tx, *dbgen.Queries, dbgen.GetRefreshTokenForUpdateRow) error) (RefreshInfo, error) {
	tenantID, ok := parseRefresh(token)
	if !ok {
		return RefreshInfo{}, ErrInvalidRefresh
	}
	var info RefreshInfo
	var result error
	err := s.pool.InTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		row, err := q.GetRefreshTokenForUpdate(ctx, tokenHash(token))
		if errors.Is(err, pgx.ErrNoRows) {
			result = ErrInvalidRefresh
			return nil
		}
		if err != nil {
			return fmt.Errorf("session: read refresh token: %w", err)
		}
		now := s.now()
		switch {
		case row.RevokedAt.Valid:
			result = ErrInvalidRefresh
			return nil
		case row.UsedAt.Valid:
			// A replay: revoke the Grant and every token of it, and let
			// that commit (docs/04 F5).
			result = ErrRefreshReuse
			return revokeForReuse(ctx, tx, q, row)
		case row.GrantStatus != dbgen.SessionStatusActive || row.SessionStatus != dbgen.SessionStatusActive,
			!now.Before(row.ExpiresAt.Time), !now.Before(row.IdleExpiresAt.Time):
			result = ErrInvalidRefresh
			return nil
		}
		info = RefreshInfo{
			GrantID: row.GrantID, TenantID: row.TenantID, AccountID: row.AccountID, SessionID: row.SessionID,
			ClientID: row.ClientPublicID, Scopes: row.Scopes, AuthTime: row.AuthTime.Time, AMR: row.Amr, ACR: row.Acr,
		}
		if use != nil {
			return use(tx, q, row)
		}
		return nil
	})
	if err != nil {
		return RefreshInfo{}, err
	}
	if result != nil {
		return RefreshInfo{}, result
	}
	return info, nil
}

// revokeForReuse revokes the Grant and all its refresh tokens and records
// security.refresh_reuse_detected (audit and outbox) in tx.
func revokeForReuse(ctx context.Context, tx pgx.Tx, q *dbgen.Queries, row dbgen.GetRefreshTokenForUpdateRow) error {
	if err := q.RevokeGrant(ctx, dbgen.RevokeGrantParams{ID: row.GrantID, Reason: pgTextReuse}); err != nil {
		return fmt.Errorf("session: revoke grant: %w", err)
	}
	if _, err := q.RevokeGrantRefreshTokens(ctx, row.GrantID); err != nil {
		return fmt.Errorf("session: revoke refresh tokens: %w", err)
	}
	const action = "security.refresh_reuse_detected"
	if _, err := audit.Append(ctx, tx, audit.Event{
		TenantID: &row.TenantID, ActorType: audit.ActorSystem, Action: action,
		TargetType: "grant", TargetID: &row.GrantID, SubjectAccountID: &row.AccountID, Result: audit.Success,
		Details: map[string]any{"client_id": row.ClientPublicID, "session_id": row.SessionID},
	}); err != nil {
		return fmt.Errorf("session: %w", err)
	}
	if _, err := events.Publish(ctx, tx, events.Event{TenantID: &row.TenantID, Type: action, Payload: map[string]any{
		"grant_id": row.GrantID, "account_id": row.AccountID, "client_id": row.ClientPublicID,
	}}); err != nil {
		return fmt.Errorf("session: %w", err)
	}
	return nil
}

// insertRefresh stores a new refresh token of a Grant and returns its value.
func (s *Store) insertRefresh(ctx context.Context, q *dbgen.Queries, grantID, tenantID uuid.UUID, parent *uuid.UUID, familyEnd time.Time) (string, error) {
	token := newRefresh(tenantID)
	idleEnd := s.now().Add(RefreshIdle)
	if familyEnd.Before(idleEnd) {
		idleEnd = familyEnd
	}
	parentID := uuid.NullUUID{}
	if parent != nil {
		parentID = uuid.NullUUID{UUID: *parent, Valid: true}
	}
	if err := q.InsertRefreshToken(ctx, dbgen.InsertRefreshTokenParams{
		ID: uuid.Must(uuid.NewV7()), GrantID: grantID, TenantID: tenantID, TokenHash: tokenHash(token),
		ParentID: parentID, ExpiresAt: ts(familyEnd), IdleExpiresAt: ts(idleEnd),
	}); err != nil {
		return "", fmt.Errorf("session: insert refresh token: %w", err)
	}
	return token, nil
}

// issued audits a token issuance (docs/08 §1.9). Issuance is not published:
// there is no webhook for it, and it is the highest-volume operation.
func issued(ctx context.Context, tx pgx.Tx, actor audit.Actor, tenantID, accountID, grantID uuid.UUID, clientRef, grantType string, refresh bool) error {
	actor.Type, actor.ID = audit.ActorAccount, &accountID
	if _, err := audit.AppendBy(ctx, tx, actor, audit.Event{
		TenantID: &tenantID, Action: "token.issued", TargetType: "grant", TargetID: &grantID,
		SubjectAccountID: &accountID, Result: audit.Success,
		Details: map[string]any{"client_id": clientRef, "grant_type": grantType, "refresh_token": refresh},
	}); err != nil {
		return fmt.Errorf("session: %w", err)
	}
	return nil
}

// newRefresh returns rt1.<tenant>.<256 random bits>. The Tenant lets a
// refresh find its row under row-level security without a platform-wide
// read; it is not secret, and only the whole value's SHA-256 is stored.
func newRefresh(tenantID uuid.UUID) string {
	secret := make([]byte, 32)
	_, _ = rand.Read(secret) // crypto/rand.Read never fails (Go 1.24+)
	return refreshPrefix + "." + base64.RawURLEncoding.EncodeToString(tenantID[:]) + "." +
		base64.RawURLEncoding.EncodeToString(secret)
}

func parseRefresh(token string) (uuid.UUID, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != refreshPrefix || len(parts[2]) != 43 {
		return uuid.Nil, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return uuid.Nil, false
	}
	id, err := uuid.FromBytes(raw)
	return id, err == nil
}
