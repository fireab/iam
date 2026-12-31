package session

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/events"
	"github.com/fireab/iam/internal/platform/db/dbgen"
	"github.com/fireab/iam/internal/platform/redis"
)

// Default Grant and refresh token lifetimes (the platform defaults of
// docs/06 §2: refresh tokens 30 d absolute, 7 d idle), used where a caller
// passes no Lifetimes. With offline_access a Grant outlives the browser
// session's idle and absolute timeouts; revoking the IAM Session ends it.
const (
	RefreshLifetime = 30 * 24 * time.Hour
	RefreshIdle     = 7 * 24 * time.Hour
)

// Lifetimes are the refresh token lifetimes of the effective policy for the
// Grant's Tenant and Client (tokens.refresh_token_lifetime and
// tokens.refresh_token_idle). Zero values take the defaults above.
type Lifetimes struct {
	Refresh     time.Duration // a new family's absolute lifetime
	RefreshIdle time.Duration // each token's idle window
}

func (l Lifetimes) orDefaults() Lifetimes {
	if l.Refresh <= 0 {
		l.Refresh = RefreshLifetime
	}
	if l.RefreshIdle <= 0 {
		l.RefreshIdle = RefreshIdle
	}
	return l
}

// reuseLeeway is how long after its use a refresh token presented again is
// refused without revoking anything: two tabs or a client retry refreshing
// at once must not end the session. Later, it is a replay (docs/04 F5).
const reuseLeeway = 2 * time.Second

// Refresh and Grant errors. ErrInvalidRefresh covers unknown, expired and
// revoked tokens alike; ErrRefreshReuse means a used token came back and
// its Grant and IAM Session were revoked (docs/04 F5).
var (
	ErrInvalidRefresh = errors.New("session: refresh token is invalid or expired")
	ErrRefreshReuse   = errors.New("session: refresh token reused; grant and session revoked")
	ErrGrantRevoked   = errors.New("session: the session or its grant for this client was revoked")
)

// refreshPrefix versions the refresh token format: rt1.<tenant>.<secret>.
const refreshPrefix = "rt1"

// GrantInput describes a Grant to create or renew at a code exchange.
type GrantInput struct {
	SessionID uuid.UUID
	AccountID uuid.UUID
	ClientID  uuid.UUID // the Client's row ID
	ClientRef string    // the public client_id, for audit details
	TenantID  uuid.UUID
	Scopes    []string
	Actor     audit.Actor // the request's IP and user agent
	Lifetimes Lifetimes   // from the effective policy
	Limits    []Limit     // the Policy's session limits (F11)
	// NeedsConsent: a Third-party Client, whose Scopes the Account's
	// Consent must cover.
	NeedsConsent bool
	// Hold, if set, runs first in the Grant's transaction. It keeps what the
	// Grant rests on in the Tenant (the Client, the Membership) from ending before the
	// Grant is there to be revoked with it; false is ErrNotEligible.
	Hold func(ctx context.Context, tx pgx.Tx) (bool, error)
}

// Authorize creates (or renews) the Grant for a code exchange and, when
// withRefresh is set (offline_access), issues the first refresh token of a
// new family, returned once (only its SHA-256 is stored). A Grant revoked by
// its own Client is renewed (UpsertGrant lists the other cases); one
// revoked otherwise, or any Grant of a session that is no longer active, is
// refused: ErrGrantRevoked. A Third-party Client needs the Account's
// Consent (ErrNoConsent), and the session limit applies before the Grant
// (F11): ErrSessionLimit under deny_new.
func (s *Store) Authorize(ctx context.Context, in GrantInput, withRefresh bool) (string, error) {
	now := s.now()
	lt := in.Lifetimes.orDefaults()
	var token string
	denied := false
	err := s.pool.InTenantTx(ctx, in.TenantID, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		if in.Hold != nil {
			switch ok, err := in.Hold(ctx, tx); {
			case err != nil:
				return err
			case !ok:
				return ErrNotEligible
			}
		}
		// A code must not outlive a revocation in the Tenant (F10), for any
		// Client: the session has to authenticate again first.
		revoked, err := q.RevokedInTenantSinceAuth(ctx, dbgen.RevokedInTenantSinceAuthParams{SessionID: in.SessionID, TenantID: in.TenantID})
		if err != nil {
			return fmt.Errorf("session: revocations in tenant: %w", err)
		}
		if revoked {
			return ErrGrantRevoked
		}
		// Nor may a code issued just before a logout outlive it.
		status, err := q.GetSessionStatus(ctx, in.SessionID)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && status != dbgen.SessionStatusActive) {
			return ErrGrantRevoked
		}
		if err != nil {
			return fmt.Errorf("session: session status: %w", err)
		}
		// Nor may a code outlive a Consent withdrawn since the login.
		if in.NeedsConsent {
			k := ConsentKey{AccountID: in.AccountID, ClientID: in.ClientID, ClientRef: in.ClientRef, TenantID: in.TenantID}
			if err := holdConsent(ctx, q, k, in.Scopes); err != nil {
				return err
			}
		}
		switch err := enforceLimits(ctx, tx, q, in.AccountID, in.TenantID, in.SessionID, in.Limits, in.Actor); {
		case errors.Is(err, ErrSessionLimit):
			denied = true
			return nil // commit the refusal's audit record, nothing else
		case err != nil:
			return err
		}
		row, err := q.UpsertGrant(ctx, dbgen.UpsertGrantParams{
			ID: uuid.Must(uuid.NewV7()), SessionID: in.SessionID, AccountID: in.AccountID,
			ClientID: in.ClientID, TenantID: in.TenantID, Scopes: in.Scopes, ExpiresAt: ts(now.Add(lt.Refresh)),
			RenewedAt: ts(s.now()), // this instance's clock, as the new token's iat
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrGrantRevoked
		}
		if err != nil {
			return fmt.Errorf("session: upsert grant: %w", err)
		}
		if withRefresh {
			if token, err = s.insertRefresh(ctx, q, row.ID, in.TenantID, nil, now.Add(lt.Refresh), lt.RefreshIdle); err != nil {
				return err
			}
		}
		return issued(ctx, tx, issuance{
			actor: in.Actor, tenantID: in.TenantID, accountID: in.AccountID, grantID: row.ID,
			clientRef: in.ClientRef, grantType: "authorization_code", refresh: withRefresh,
		})
	})
	if err != nil {
		return "", err
	}
	if denied {
		return "", ErrSessionLimit
	}
	return token, nil
}

// AccessGrant identifies the Grant an access token was issued under.
type AccessGrant struct {
	SessionID uuid.UUID
	AccountID uuid.UUID
	ClientID  uuid.UUID // the Client's row ID
	TenantID  uuid.UUID
	IssuedAt  time.Time // the token's iat
}

// GrantIsLive reports whether the Grant of an access token still stands:
// active, its IAM Session not revoked, and not revoked and renewed since
// the token was issued. tx is account-scoped.
//
// Timeouts are not checked: with offline_access, tokens outlive the browser
// session's idle and absolute limits.
func GrantIsLive(ctx context.Context, tx pgx.Tx, g AccessGrant) (bool, error) {
	live, err := dbgen.New(tx).GrantIsLive(ctx, dbgen.GrantIsLiveParams{
		SessionID: g.SessionID, AccountID: g.AccountID, ClientID: g.ClientID, TenantID: g.TenantID, IssuedAt: ts(g.IssuedAt),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("session: grant status: %w", err)
	}
	return live, nil
}

// RefreshInfo is what a refresh token stands for.
type RefreshInfo struct {
	TenantID  uuid.UUID
	AccountID uuid.UUID
	SessionID uuid.UUID
	ClientID  string // public client_id
	Scopes    []string
	AuthTime  time.Time
	AMR       []string
	ACR       string
}

// LookupRefresh returns what a refresh token stands for, read only. It runs before
// the library has checked that the authenticated Client owns the token, so
// it changes nothing; a used token is reported by Rotate, after that check.
func (s *Store) LookupRefresh(ctx context.Context, token string) (RefreshInfo, error) {
	tenantID, ok := parseRefresh(token)
	if !ok {
		return RefreshInfo{}, ErrInvalidRefresh
	}
	var info RefreshInfo
	err := s.pool.InTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		row, err := dbgen.New(tx).GetRefreshToken(ctx, tokenHash(token))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrInvalidRefresh
		}
		if err != nil {
			return fmt.Errorf("session: read refresh token: %w", err)
		}
		r := refreshRow(row)
		if !r.UsedAt.Valid && !s.usable(r) {
			return ErrInvalidRefresh
		}
		info = r.info()
		return nil
	})
	return info, err
}

// ErrNotEligible is returned when the Grant's Tenant is no longer open to
// the Account and Client (RotateCheck or GrantInput.Hold said no). Nothing changed.
var ErrNotEligible = errors.New("session: grant no longer eligible in its tenant")

// RotateCheck is the caller's re-check of a refresh token's Grant (F5: the
// Membership, the Tenant and the Client's enablement for it). It runs in
// the rotation's transaction, after replay detection and before anything
// is written; false refuses the refresh with ErrNotEligible.
type RotateCheck func(ctx context.Context, tx pgx.Tx, info RefreshInfo) (bool, error)

// Rotate uses a refresh token (after the Client was bound to it): under a
// row lock it is marked used and a new token of the same family replaces it
// (same absolute end, fresh idle window), and the Grant is touched. A token
// used more than reuseLeeway ago is a replay: the Grant, all its tokens and
// the IAM Session are revoked (committed) and ErrRefreshReuse returned.
// Then check, if set, re-checks the Grant's Tenant (ErrNotEligible). The
// new token's idle window comes from lifetimes, the effective policy now;
// the family keeps the absolute end it was issued with, so a policy change
// never ends a session early (docs/06 §5).
func (s *Store) Rotate(ctx context.Context, token string, actor audit.Actor, check RotateCheck, lifetimes Lifetimes) (string, error) {
	lt := lifetimes.orDefaults()
	tenantID, ok := parseRefresh(token)
	if !ok {
		return "", ErrInvalidRefresh
	}
	var next string
	var result error
	var evict string // session cache key to delete after a reuse revocation
	err := s.pool.InTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		if err := q.LockRefreshTokenGrant(ctx, tokenHash(token)); err != nil {
			return fmt.Errorf("session: lock grant: %w", err)
		}
		row, err := q.GetRefreshTokenForUpdate(ctx, tokenHash(token))
		if errors.Is(err, pgx.ErrNoRows) {
			result = ErrInvalidRefresh
			return nil
		}
		if err != nil {
			return fmt.Errorf("session: lock refresh token: %w", err)
		}
		r := refreshRow(row)
		switch {
		case r.RevokedAt.Valid:
			result = ErrInvalidRefresh
			return nil
		case r.UsedAt.Valid && s.now().Sub(r.UsedAt.Time) < reuseLeeway:
			result = ErrInvalidRefresh // a concurrent use, not a replay
			return nil
		case r.UsedAt.Valid:
			result = ErrRefreshReuse
			evict = redis.SessionKey(hex.EncodeToString(r.SessionTokenHash))
			return revokeForReuse(ctx, tx, q, r)
		case !s.usable(r):
			result = ErrInvalidRefresh
			return nil
		}
		if check != nil {
			ok, err := check(ctx, tx, r.info())
			if err != nil {
				return err
			}
			if !ok {
				result = ErrNotEligible
				return nil
			}
		}
		if err := q.MarkRefreshTokenUsed(ctx, r.ID); err != nil {
			return fmt.Errorf("session: mark refresh token used: %w", err)
		}
		if next, err = s.insertRefresh(ctx, q, r.GrantID, r.TenantID, &r.ID, r.ExpiresAt.Time, lt.RefreshIdle); err != nil {
			return err
		}
		if err := q.TouchGrant(ctx, r.GrantID); err != nil {
			return fmt.Errorf("session: touch grant: %w", err)
		}
		return issued(ctx, tx, issuance{
			actor: actor, tenantID: r.TenantID, accountID: r.AccountID, grantID: r.GrantID,
			clientRef: r.ClientPublicID, grantType: "refresh_token", refresh: true,
		})
	})
	if err != nil {
		return "", err
	}
	if evict != "" && s.rdb != nil {
		if err := s.rdb.Del(ctx, evict).Err(); err != nil {
			slog.WarnContext(ctx, "revoked session still cached until its idle expiry", "err", err)
		}
	}
	if result != nil {
		return "", result
	}
	return next, nil
}

// refreshRow is one refresh token with its Grant, Client and IAM Session.
type refreshRow dbgen.GetRefreshTokenForUpdateRow

func (r refreshRow) info() RefreshInfo {
	return RefreshInfo{
		TenantID: r.TenantID, AccountID: r.AccountID, SessionID: r.SessionID, ClientID: r.ClientPublicID,
		Scopes: r.Scopes, AuthTime: r.AuthTime.Time, AMR: r.Amr, ACR: r.Acr,
	}
}

// usable applies the F5 re-checks: the token is neither revoked nor
// expired, and its Grant, Client and IAM Session are still active.
// Memberships and per-Tenant enablement are the caller's RotateCheck;
// policy lifetimes join in M3.
func (s *Store) usable(r refreshRow) bool {
	now := s.now()
	return !r.RevokedAt.Valid &&
		now.Before(r.ExpiresAt.Time) && now.Before(r.IdleExpiresAt.Time) &&
		r.GrantStatus == dbgen.SessionStatusActive && now.Before(r.GrantExpiresAt.Time) &&
		r.ClientEnabled && r.SessionStatus == dbgen.SessionStatusActive
}

// revokeForReuse revokes the Grant, all its refresh tokens and the IAM
// Session, and records security.refresh_reuse_detected (audit and outbox),
// in tx. A stolen token means the session itself may be compromised: its
// owner signs in again (docs/04 F5, F10).
func revokeForReuse(ctx context.Context, tx pgx.Tx, q *dbgen.Queries, r refreshRow) error {
	reason := pgTextReuse
	if err := q.RevokeGrant(ctx, dbgen.RevokeGrantParams{ID: r.GrantID, Reason: reason}); err != nil {
		return fmt.Errorf("session: revoke grant: %w", err)
	}
	if _, err := q.RevokeGrantRefreshTokens(ctx, r.GrantID); err != nil {
		return fmt.Errorf("session: revoke refresh tokens: %w", err)
	}
	if err := q.RevokeSession(ctx, dbgen.RevokeSessionParams{ID: r.SessionID, Reason: reason}); err != nil {
		return fmt.Errorf("session: revoke session: %w", err)
	}
	const action = "security.refresh_reuse_detected"
	if _, err := audit.Append(ctx, tx, audit.Event{
		TenantID: &r.TenantID, ActorType: audit.ActorSystem, Action: action,
		TargetType: "grant", TargetID: &r.GrantID, SubjectAccountID: &r.AccountID, Result: audit.Success,
		Details: map[string]any{"client_id": r.ClientPublicID, "session_id": r.SessionID},
	}); err != nil {
		return fmt.Errorf("session: %w", err)
	}
	if _, err := events.Publish(ctx, tx, events.Event{TenantID: &r.TenantID, Type: action, Payload: map[string]any{
		"grant_id": r.GrantID, "session_id": r.SessionID, "account_id": r.AccountID, "client_id": r.ClientPublicID,
	}}); err != nil {
		return fmt.Errorf("session: %w", err)
	}
	return nil
}

// insertRefresh stores a new refresh token of a Grant and returns its value.
func (s *Store) insertRefresh(ctx context.Context, q *dbgen.Queries, grantID, tenantID uuid.UUID, parent *uuid.UUID, familyEnd time.Time, idle time.Duration) (string, error) {
	token := newRefresh(tenantID)
	idleEnd := s.now().Add(idle)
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

// issuance is one token issuance to audit.
type issuance struct {
	actor                        audit.Actor
	tenantID, accountID, grantID uuid.UUID
	clientRef, grantType         string
	refresh                      bool
}

// issued audits a token issuance (docs/08 §1.9). Issuance is not published:
// there is no webhook for it, and it is the highest-volume operation.
func issued(ctx context.Context, tx pgx.Tx, in issuance) error {
	in.actor.Type, in.actor.ID = audit.ActorAccount, &in.accountID
	if _, err := audit.AppendBy(ctx, tx, in.actor, audit.Event{
		TenantID: &in.tenantID, Action: "token.issued", TargetType: "grant", TargetID: &in.grantID,
		SubjectAccountID: &in.accountID, Result: audit.Success,
		Details: map[string]any{"client_id": in.clientRef, "grant_type": in.grantType, "refresh_token": in.refresh},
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
