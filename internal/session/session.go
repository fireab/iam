package session

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/platform/db/dbgen"
	"github.com/fireab/iam/internal/platform/redis"
	"github.com/fireab/iam/internal/token"
)

// ErrNotFound is returned for an unknown, revoked or expired session.
var ErrNotFound = errors.New("session: not found or expired")

// Default lifetimes (docs/06: session.idle_timeout 30m, absolute 12h). The
// effective Policy can shorten them once policies exist (M3).
const (
	IdleTimeout      = 30 * time.Minute
	AbsoluteLifetime = 12 * time.Hour
)

// Session is an IAM Session: one browser login, shared by every Client and
// Tenant the Account uses in that browser.
type Session struct {
	ID        uuid.UUID `json:"id"`
	AccountID uuid.UUID `json:"account_id"`
	AuthTime  time.Time `json:"auth_time"`
	AMR       []string  `json:"amr"`
	ACR       string    `json:"acr"`
	IdleUntil time.Time `json:"idle_until"`
	ExpiresAt time.Time `json:"expires_at"`
}

// New describes a session to create after a successful login.
type New struct {
	ID        uuid.UUID // optional: chosen by the caller so it can be referenced first
	AccountID uuid.UUID
	AuthTime  time.Time
	AMR       []string // e.g. ["pwd"]
	ACR       string
	UserAgent string
	IP        *netip.Addr
}

// Store creates and finds IAM Sessions: the durable row in PostgreSQL and a
// cache in Redis (ses:{sha256 of the token}, docs/05 §4). Losing Redis does
// not log anyone out (ADR 0006).
type Store struct {
	pool *db.Pool
	rdb  *redis.Client // nil disables the cache
	now  func() time.Time
}

// NewStore returns a Store. rdb may be nil.
func NewStore(pool *db.Pool, rdb *redis.Client) *Store {
	return &Store{pool: pool, rdb: rdb, now: time.Now}
}

// Create inserts a session in tx, the login's transaction, and returns it
// with the token for the cookie. Only the token's SHA-256 is stored. Call
// Cache after the transaction commits.
func (s *Store) Create(ctx context.Context, tx pgx.Tx, in New) (Session, string, error) {
	raw := make([]byte, 32)
	_, _ = rand.Read(raw) // crypto/rand.Read never fails (Go 1.24+)
	token := base64.RawURLEncoding.EncodeToString(raw)
	now := s.now()
	if in.ID == uuid.Nil {
		in.ID = uuid.Must(uuid.NewV7())
	}
	row, err := dbgen.New(tx).InsertSession(ctx, dbgen.InsertSessionParams{
		ID: in.ID, TokenHash: tokenHash(token), AccountID: in.AccountID,
		AuthTime: ts(in.AuthTime), Amr: in.AMR, Acr: in.ACR,
		UserAgent: pgtype.Text{String: in.UserAgent, Valid: in.UserAgent != ""}, Ip: in.IP,
		IdleExpiresAt: ts(now.Add(IdleTimeout)), ExpiresAt: ts(now.Add(AbsoluteLifetime)),
	})
	if err != nil {
		return Session{}, "", fmt.Errorf("session: insert: %w", err)
	}
	return fromRow(row), token, nil
}

// uncache drops a session's cache entry after its row changed; the next
// Lookup reads the row. Rewriting it instead could race with another
// change and leave the older state cached.
func (s *Store) uncache(ctx context.Context, sessionToken string) {
	if s.rdb == nil {
		return
	}
	if err := s.rdb.Del(ctx, cacheKey(sessionToken)).Err(); err != nil {
		// A stale entry lasts until its idle expiry at most.
		slog.WarnContext(ctx, "session cache delete failed", "err", err)
	}
}

// Cache stores the session in Redis until its idle expiry. Best effort:
// without the cache, Lookup reads PostgreSQL.
func (s *Store) Cache(ctx context.Context, token string, sess Session) {
	if s.rdb == nil {
		return
	}
	b, err := json.Marshal(sess)
	if err == nil {
		err = s.rdb.Set(ctx, cacheKey(token), b, min(sess.IdleUntil.Sub(s.now()), sess.ExpiresAt.Sub(s.now()))).Err()
	}
	if err != nil {
		slog.DebugContext(ctx, "session cache write failed", "err", err)
	}
}

// ErrUnknownMethod is returned by AddFactor for an amr value the IAM does
// not issue.
var ErrUnknownMethod = errors.New("session: unknown amr method")

// AddFactor records a factor that accountID just proved in the session of
// a cookie token (Step-up, docs/06 §4): the amr method is added once and
// acr set to what the amr values now reach (token.ACRFor). The caller must
// have verified the factor for accountID itself (mfa.Service.VerifyTOTP or
// UseRecoveryCode); a session of another Account is ErrNotFound.
// auth_time stays the time of the primary login. The row is locked, so
// concurrent calls build on each other. The cache entry is dropped rather
// than rewritten (concurrent writes could land out of order); the next
// Lookup reads the row and the caller may Cache it.
func (s *Store) AddFactor(ctx context.Context, sessionToken string, accountID uuid.UUID, method string) (Session, error) {
	if !token.KnownAMR(method) {
		return Session{}, fmt.Errorf("%w: %q", ErrUnknownMethod, method)
	}
	var sess Session
	err := s.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		cur, err := q.LockActiveSessionOfAccount(ctx, dbgen.LockActiveSessionOfAccountParams{TokenHash: tokenHash(sessionToken), AccountID: accountID})
		if err != nil {
			return err
		}
		amr := cur.Amr
		if !slices.Contains(amr, method) {
			amr = append(slices.Clone(amr), method)
		}
		row, err := q.SetSessionFactors(ctx, dbgen.SetSessionFactorsParams{ID: cur.ID, Amr: amr, Acr: token.ACRFor(amr)})
		if err != nil {
			return err
		}
		sess = fromRow(row)
		return nil
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Session{}, ErrNotFound
	}
	if err != nil {
		return Session{}, fmt.Errorf("session: add factor: %w", err)
	}
	s.uncache(ctx, sessionToken)
	return sess, nil
}

// Get returns the active session with this ID, read from PostgreSQL (the
// provider knows sessions by ID, not by cookie token), or ErrNotFound.
func (s *Store) Get(ctx context.Context, id uuid.UUID) (Session, error) {
	var sess Session
	err := s.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		row, err := dbgen.New(tx).GetActiveSession(ctx, id)
		sess = fromRow(row)
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Session{}, ErrNotFound
	}
	if err != nil {
		return Session{}, fmt.Errorf("session: get: %w", err)
	}
	return sess, nil
}

// Reauthenticate records a fresh password authentication of accountID in
// the session of a cookie token (Step-up rule 1, docs/06 §4): auth_time
// becomes at. The factors (amr, acr) stay, so the session's Grants in other
// Tenants keep the level they reached. The caller must have checked the
// password. record runs in the same transaction (the audit record). The
// cache entry is dropped.
func (s *Store) Reauthenticate(ctx context.Context, sessionToken string, accountID uuid.UUID, at time.Time, record func(pgx.Tx, Session) error) (Session, error) {
	var sess Session
	err := s.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		row, err := dbgen.New(tx).ReauthenticateSession(ctx, dbgen.ReauthenticateSessionParams{
			AuthTime: ts(at), TokenHash: tokenHash(sessionToken), AccountID: accountID,
		})
		if err != nil {
			return err
		}
		sess = fromRow(row)
		return record(tx, sess)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Session{}, ErrNotFound
	}
	if err != nil {
		return Session{}, fmt.Errorf("session: reauthenticate: %w", err)
	}
	s.uncache(ctx, sessionToken)
	return sess, nil
}

// Lookup returns the active session for a cookie token, or ErrNotFound.
// It trusts the Redis copy until the idle expiry, so revoking a session
// (M3) must delete its ses: key as well as mark the row.
func (s *Store) Lookup(ctx context.Context, token string) (Session, error) {
	if token == "" {
		return Session{}, ErrNotFound
	}
	if s.rdb != nil {
		if b, err := s.rdb.Get(ctx, cacheKey(token)).Bytes(); err == nil {
			var sess Session
			if json.Unmarshal(b, &sess) == nil && s.now().Before(sess.IdleUntil) && s.now().Before(sess.ExpiresAt) {
				return sess, nil
			}
		}
	}
	var sess Session
	err := s.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		row, err := dbgen.New(tx).GetActiveSessionByTokenHash(ctx, tokenHash(token))
		if err != nil {
			return err
		}
		sess = fromRow(row)
		return nil
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Session{}, ErrNotFound
	}
	if err != nil {
		return Session{}, fmt.Errorf("session: lookup: %w", err)
	}
	return sess, nil
}

func tokenHash(token string) []byte {
	h := sha256.Sum256([]byte(token))
	return h[:]
}

func cacheKey(token string) string { return redis.SessionKey(hex.EncodeToString(tokenHash(token))) }

func ts(t time.Time) pgtype.Timestamptz { return pgtype.Timestamptz{Time: t, Valid: true} }

func fromRow(r dbgen.IamSession) Session {
	return Session{
		ID: r.ID, AccountID: r.AccountID, AuthTime: r.AuthTime.Time, AMR: r.Amr, ACR: r.Acr,
		IdleUntil: r.IdleExpiresAt.Time, ExpiresAt: r.ExpiresAt.Time,
	}
}

// pgTextReuse is the revoked_reason of a Grant revoked for refresh reuse.
var pgTextReuse = pgtype.Text{String: "refresh_token_reuse", Valid: true}

// Revoked reports whether the IAM Session was revoked (or no longer
// exists). Timeouts are not checked: with offline_access, tokens outlive
// the browser session's idle and absolute limits.
func (s *Store) Revoked(ctx context.Context, id uuid.UUID) (bool, error) {
	var status dbgen.SessionStatus
	err := s.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		var err error
		status, err = dbgen.New(tx).GetSessionStatus(ctx, id)
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("session: status: %w", err)
	}
	return status == dbgen.SessionStatusRevoked, nil
}
