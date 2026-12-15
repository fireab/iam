package session_test

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/platform/config"
	"github.com/fireab/iam/internal/platform/db/dbtest"
	"github.com/fireab/iam/internal/platform/redis"
	"github.com/fireab/iam/internal/platform/testenv"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/token"
)

const firefoxLinux = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"

type lifetimeEnv struct {
	d       *dbtest.DB
	rdb     *redis.Client
	store   *session.Store
	account uuid.UUID
}

func newLifetimeEnv(t *testing.T) lifetimeEnv {
	t.Helper()
	d := dbtest.New(t)
	rdb, err := redis.Open(config.Secret(testenv.Get(t, "IAM_TEST_REDIS_URL")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rdb.Close() })
	e := lifetimeEnv{d: d, rdb: rdb, store: session.NewStore(d.Pool, rdb), account: uuid.Must(uuid.NewV7())}
	if err := d.Pool.InPlatformTx(context.Background(), func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `INSERT INTO accounts (id, status) VALUES ($1, 'active')`, e.account)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e lifetimeEnv) create(t *testing.T, in session.New) (session.Session, string) {
	t.Helper()
	in.AccountID, in.AuthTime, in.AMR, in.ACR = e.account, time.Now(), []string{"pwd"}, token.ACRPassword
	var sess session.Session
	var tok string
	if err := e.d.Pool.InPlatformTx(context.Background(), func(tx pgx.Tx) error {
		var err error
		sess, tok, err = e.store.Create(context.Background(), tx, in)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	e.store.Cache(context.Background(), tok, sess)
	return sess, tok
}

func (e lifetimeEnv) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if err := e.d.Pool.InPlatformTx(context.Background(), func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), sql, args...)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// TestSessionsSurviveRedisFlush: losing Redis logs nobody out (ADR 0006).
func TestSessionsSurviveRedisFlush(t *testing.T) {
	e := newLifetimeEnv(t)
	ctx := context.Background()
	sess, tok := e.create(t, session.New{})
	// Every cached session goes (not FLUSHDB: other packages' tests share
	// this Redis).
	keys, err := e.rdb.Keys(ctx, redis.SessionKey("*")).Result()
	if err != nil || len(keys) == 0 {
		t.Fatalf("cached sessions: %v %v", keys, err)
	}
	if err := e.rdb.Del(ctx, keys...).Err(); err != nil {
		t.Fatal(err)
	}
	got, err := e.store.Lookup(ctx, tok)
	if err != nil || got.ID != sess.ID {
		t.Fatalf("after dropping the cache: %v %v, want the session from PostgreSQL", got.ID, err)
	}
	// Without Redis at all, too.
	if got, err := session.NewStore(e.d.Pool, nil).Lookup(ctx, tok); err != nil || got.ID != sess.ID {
		t.Fatalf("without Redis: %v %v", got.ID, err)
	}
}

// TestSessionTokenNotStored: only the SHA-256 of the cookie value is kept,
// in PostgreSQL and in the Redis key and value.
func TestSessionTokenNotStored(t *testing.T) {
	e := newLifetimeEnv(t)
	ctx := context.Background()
	sess, tok := e.create(t, session.New{UserAgent: firefoxLinux})
	var row []byte
	if err := e.d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT convert_to(row_to_json(s)::text, 'UTF8') FROM iam_sessions s WHERE id = $1`, sess.ID).Scan(&row)
	}); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(row, []byte(tok)) {
		t.Fatal("the session row contains the cookie value")
	}
	keys, err := e.rdb.Keys(ctx, "*").Result()
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range keys {
		v, _ := e.rdb.Get(ctx, k).Result()
		if bytes.Contains([]byte(k+v), []byte(tok)) {
			t.Fatalf("Redis key %s holds the cookie value", k)
		}
	}
}

// TestSessionLifetimes: a session starts with the sign-in Policy's
// lifetimes; each Touch starts its idle time over and grows (never shrinks)
// its lifetimes to the Tenant's Policy (docs/06 §4 "Session lifetimes").
func TestSessionLifetimes(t *testing.T) {
	e := newLifetimeEnv(t)
	ctx := context.Background()
	sess, tok := e.create(t, session.New{Timeouts: session.Timeouts{Idle: 10 * time.Minute, Absolute: time.Hour}})
	if d := sess.IdleUntil.Sub(sess.CreatedAt); d < 9*time.Minute || d > 11*time.Minute {
		t.Fatalf("idle window %v, want the Policy's 10m", d)
	}
	if d := sess.ExpiresAt.Sub(sess.CreatedAt); d < 59*time.Minute || d > 61*time.Minute {
		t.Fatalf("absolute %v, want the Policy's 1h", d)
	}
	if exp := sess.CookieExpires(); exp.Sub(sess.CreatedAt) != session.MaxLifetime {
		t.Fatalf("cookie expires %v after creation, want MaxLifetime", exp.Sub(sess.CreatedAt))
	}

	// Idle for 8 minutes, then used: the idle window starts over.
	e.exec(t, `UPDATE iam_sessions SET last_seen_at = now() - interval '8 minutes', idle_expires_at = now() + interval '2 minutes' WHERE id = $1`, sess.ID)
	got, err := e.store.Touch(ctx, sess.ID, session.Timeouts{Idle: 10 * time.Minute, Absolute: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Until(got.IdleUntil); d < 9*time.Minute {
		t.Fatalf("after Touch the idle window ends in %v, want ~10m", d)
	}
	if time.Since(got.LastSeen) > time.Minute {
		t.Fatalf("last seen %v, want now", got.LastSeen)
	}
	// The cached copy was dropped: Lookup sees the new row.
	if l, err := e.store.Lookup(ctx, tok); err != nil || !l.IdleUntil.Equal(got.IdleUntil) {
		t.Fatalf("lookup after Touch: %v %v, want %v", l.IdleUntil, err, got.IdleUntil)
	}

	// A looser Tenant grows both; a tighter one shrinks neither.
	loose, err := e.store.Touch(ctx, sess.ID, session.Timeouts{Idle: 2 * time.Hour, Absolute: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Until(loose.IdleUntil); d < 119*time.Minute {
		t.Fatalf("looser Tenant: idle ends in %v, want ~2h", d)
	}
	if d := loose.ExpiresAt.Sub(sess.CreatedAt); d < 23*time.Hour {
		t.Fatalf("looser Tenant: absolute %v, want 24h", d)
	}
	tight, err := e.store.Touch(ctx, sess.ID, session.Timeouts{Idle: time.Minute, Absolute: 5 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if tight.ExpiresAt.Before(loose.ExpiresAt) || time.Until(tight.IdleUntil) < 119*time.Minute {
		t.Fatalf("tighter Tenant shrank the session: idle %v, expires %v", tight.IdleUntil, tight.ExpiresAt)
	}

	// The idle window never runs past the absolute end.
	e.exec(t, `UPDATE iam_sessions SET expires_at = now() + interval '30 minutes' WHERE id = $1`, sess.ID)
	capped, err := e.store.Touch(ctx, sess.ID, session.Timeouts{Idle: 2 * time.Hour, Absolute: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if capped.IdleUntil.After(capped.ExpiresAt) {
		t.Fatalf("idle until %v is after the absolute end %v", capped.IdleUntil, capped.ExpiresAt)
	}

	// Idle past its window: gone, and Touch cannot revive it.
	e.exec(t, `UPDATE iam_sessions SET idle_expires_at = now() - interval '1 second' WHERE id = $1`, sess.ID)
	if _, err := session.NewStore(e.d.Pool, nil).Lookup(ctx, tok); !errors.Is(err, session.ErrNotFound) {
		t.Fatalf("idle-expired lookup: %v, want ErrNotFound", err)
	}
	if _, err := e.store.Touch(ctx, sess.ID, session.Timeouts{}); !errors.Is(err, session.ErrNotFound) {
		t.Fatalf("touch of an expired session: %v, want ErrNotFound", err)
	}
}

// TestDevices: the device list shows each active session's label, user
// agent, IP and last use, most recent first, without ended sessions.
func TestDevices(t *testing.T) {
	e := newLifetimeEnv(t)
	ctx := context.Background()
	ip := netip.MustParseAddr("203.0.113.7")
	older, _ := e.create(t, session.New{UserAgent: firefoxLinux, IP: &ip})
	newer, _ := e.create(t, session.New{UserAgent: "curl/8.0"})
	ended, _ := e.create(t, session.New{})
	e.exec(t, `UPDATE iam_sessions SET last_seen_at = now() - interval '5 minutes' WHERE id = $1`, older.ID)
	e.exec(t, `UPDATE iam_sessions SET status = 'revoked', revoked_at = now() WHERE id = $1`, ended.ID)

	got, err := e.store.Devices(ctx, e.account)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].SessionID != newer.ID || got[1].SessionID != older.ID {
		t.Fatalf("devices = %+v, want the two active sessions, newest first", got)
	}
	d := got[1]
	if d.Label != "Firefox on Linux" || d.UserAgent != firefoxLinux || d.IP == nil || *d.IP != ip || time.Since(d.LastSeen) < 4*time.Minute {
		t.Fatalf("device = %+v", d)
	}
	if got[0].Label != "" {
		t.Fatalf("unknown browser label = %q, want empty", got[0].Label)
	}
	if other, err := e.store.Devices(ctx, uuid.Must(uuid.NewV7())); err != nil || len(other) != 0 {
		t.Fatalf("another Account's devices = %v %v", other, err)
	}
}
