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

// Default lifetimes (docs/06: session.idle_timeout 30m, absolute 12h),
// used until the session enters a Tenant: then the effective Policy's apply
// (Touch). The bounds are a Policy's (docs/06 §5) and the row's CHECKs.
const (
	IdleTimeout      = 30 * time.Minute
	AbsoluteLifetime = 12 * time.Hour
	MinIdle          = time.Minute
	MaxIdle          = 24 * time.Hour
	MinLifetime      = 5 * time.Minute
	MaxLifetime      = 30 * 24 * time.Hour
)

// lookupCacheTTL bounds how long Lookup caches a session it read from
// PostgreSQL. A revocation deletes the cache entry, but a Lookup that read
// the row just before can write it back afterwards: it is then believed
// for at most this long.
const lookupCacheTTL = time.Minute

// Timeouts are an effective Policy's session.idle_timeout and
// session.absolute_lifetime. Zero fields mean the defaults.
type Timeouts struct {
	Idle     time.Duration
	Absolute time.Duration
}

func (l Timeouts) orDefaults() Timeouts {
	if l.Idle <= 0 {
		l.Idle = IdleTimeout
	}
	if l.Absolute <= 0 {
		l.Absolute = AbsoluteLifetime
	}
	return l
}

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
	LastSeen  time.Time `json:"last_seen"`  // its last use: entering a Tenant, a factor, a re-authentication
	CreatedAt time.Time `json:"created_at"` // the sign-in that created it
	// LoginKind is the Identifier kind it signed in with; Verified are the
	// Identifiers proved with a code during it (Step-up rule 5).
	LoginKind string      `json:"login_kind"`
	Verified  []uuid.UUID `json:"verified,omitempty"`
	// PlatformReason is why the Platform Admin opened the Platform console;
	// empty for every other session.
	PlatformReason string `json:"-"`
}

// New describes a session to create after a successful login.
type New struct {
	ID        uuid.UUID // optional: chosen by the caller so it can be referenced first
	AccountID uuid.UUID
	AuthTime  time.Time
	AMR       []string // e.g. ["pwd"]
	ACR       string
	LoginKind string // the Identifier kind signed in with; default email
	UserAgent string
	IP        *netip.Addr
	// Timeouts of the effective Policy, when the Active Tenant is known
	// at sign-in; zero means the defaults until the first Touch.
	Timeouts Timeouts
	// PlatformReason makes it a session of the Platform console, which
	// LookupPlatform finds and Lookup does not.
	PlatformReason string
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
	if in.LoginKind == "" {
		in.LoginKind = string(dbgen.IdentifierKindEmail)
	}
	lt := in.Timeouts.orDefaults()
	label := DeviceLabel(in.UserAgent)
	row, err := dbgen.New(tx).InsertSession(ctx, dbgen.InsertSessionParams{
		ID: in.ID, TokenHash: tokenHash(token), AccountID: in.AccountID,
		AuthTime: ts(in.AuthTime), Amr: in.AMR, Acr: in.ACR,
		UserAgent: pgtype.Text{String: cleanUserAgent(in.UserAgent), Valid: in.UserAgent != ""}, Ip: in.IP,
		DeviceLabel:  pgtype.Text{String: label, Valid: label != ""},
		IdleTimeoutS: lt.idleSeconds(), AbsoluteS: lt.absoluteSeconds(),
		IdleExpiresAt: ts(now.Add(min(lt.Idle, lt.Absolute))), ExpiresAt: ts(in.AuthTime.Add(lt.Absolute)),
		LoginKind:      dbgen.IdentifierKind(in.LoginKind),
		PlatformReason: pgtype.Text{String: in.PlatformReason, Valid: in.PlatformReason != ""},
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
	s.uncacheHash(ctx, tokenHash(sessionToken))
}

// uncacheHash is uncache by the token's SHA-256, as the row stores it.
func (s *Store) uncacheHash(ctx context.Context, hash []byte) {
	if s.rdb == nil {
		return
	}
	if err := s.rdb.Del(ctx, redis.SessionKey(hex.EncodeToString(hash))).Err(); err != nil {
		// A stale entry lasts until its idle expiry at most.
		slog.WarnContext(ctx, "session cache delete failed", "err", err)
	}
}

// Cache stores the session in Redis until its idle expiry. Best effort:
// without the cache, Lookup reads PostgreSQL.
func (s *Store) Cache(ctx context.Context, token string, sess Session) {
	s.cacheFor(ctx, token, sess, min(sess.IdleUntil.Sub(s.now()), sess.ExpiresAt.Sub(s.now())))
}

func (s *Store) cacheFor(ctx context.Context, token string, sess Session, ttl time.Duration) {
	if s.rdb == nil || ttl <= 0 {
		return
	}
	b, err := json.Marshal(sess)
	if err == nil {
		err = s.rdb.Set(ctx, cacheKey(token), b, ttl).Err()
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

// AddVerified records that accountID just proved one of its Identifiers
// with a code in the session of a cookie token (Step-up rules 4 and 5).
// The cache entry is dropped.
func (s *Store) AddVerified(ctx context.Context, sessionToken string, accountID, identifierID uuid.UUID) error {
	err := s.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		_, err := dbgen.New(tx).AddVerifiedIdentifier(ctx, dbgen.AddVerifiedIdentifierParams{
			IdentifierID: identifierID, TokenHash: tokenHash(sessionToken), AccountID: accountID,
		})
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("session: add verified identifier: %w", err)
	}
	s.uncache(ctx, sessionToken)
	return nil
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

// Reauthenticate records a fresh password or passkey login of accountID in
// the session of a cookie token (Step-up rule 1, docs/06 §4): auth_time
// becomes at. The factors (amr, acr) stay, so the session's Grants in other
// Tenants keep the level they reached. The caller must have checked the
// Credential. record runs in the same transaction (the audit record). The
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

// LookupPlatform returns the active session of the Platform console for its
// cookie token, or ErrNotFound. This is a use, so its idle window starts over.
// It is never read from the cache: a revocation counts at once.
func (s *Store) LookupPlatform(ctx context.Context, token string) (Session, error) {
	if token == "" {
		return Session{}, ErrNotFound
	}
	var row dbgen.IamSession
	err := s.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		var err error
		row, err = dbgen.New(tx).UsePlatformSession(ctx, tokenHash(token))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Session{}, ErrNotFound
	}
	if err != nil {
		return Session{}, fmt.Errorf("session: lookup platform session: %w", err)
	}
	return fromRow(row), nil
}

// Lookup returns the active session for a cookie token, or ErrNotFound. One
// of the Platform console is not found.
// It reads through the Redis cache: a copy it finds is trusted until the
// idle expiry, so revoking a session must delete its ses: key as well as
// mark the row; a row it reads is cached for lookupCacheTTL at most.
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
	s.cacheFor(ctx, token, sess, min(lookupCacheTTL, sess.IdleUntil.Sub(s.now()), sess.ExpiresAt.Sub(s.now())))
	return sess, nil
}

func tokenHash(token string) []byte {
	h := sha256.Sum256([]byte(token))
	return h[:]
}

func cacheKey(token string) string { return redis.SessionKey(hex.EncodeToString(tokenHash(token))) }

// idleSeconds and absoluteSeconds are the row's idle_timeout_s and
// absolute_s, clamped to the columns' ranges (the Policy bounds, which
// policy validation already enforces).
func (l Timeouts) idleSeconds() int32 {
	return int32(min(max(l.Idle, MinIdle), MaxIdle) / time.Second) // #nosec G115 -- at most 86400
}

func (l Timeouts) absoluteSeconds() int32 {
	return int32(min(max(l.Absolute, MinLifetime), MaxLifetime) / time.Second) // #nosec G115 -- at most 30 days
}

func ts(t time.Time) pgtype.Timestamptz { return pgtype.Timestamptz{Time: t, Valid: true} }

func fromRow(r dbgen.IamSession) Session {
	return Session{
		ID: r.ID, AccountID: r.AccountID, AuthTime: r.AuthTime.Time, AMR: r.Amr, ACR: r.Acr,
		IdleUntil: r.IdleExpiresAt.Time, ExpiresAt: r.ExpiresAt.Time,
		LastSeen: r.LastSeenAt.Time, CreatedAt: r.CreatedAt.Time,
		LoginKind: string(r.LoginKind), Verified: r.VerifiedIdentifiers, PlatformReason: r.PlatformReason.String,
	}
}

// pgTextReuse is the revoked_reason of a Grant revoked for refresh reuse.
var pgTextReuse = pgtype.Text{String: "refresh_token_reuse", Valid: true}
