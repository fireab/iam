package session_test

import (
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

// TestReauthenticateAndFactorsSlide: re-entering the password starts the
// absolute lifetime over (it counts from auth_time); a re-authentication
// or a new factor is a use, so the idle window starts over too.
func TestReauthenticateAndFactorsSlide(t *testing.T) {
	e := newLifetimeEnv(t)
	ctx := context.Background()
	sess, tok := e.create(t, session.New{Timeouts: session.Timeouts{Idle: 10 * time.Minute, Absolute: time.Hour}})
	// 55 minutes in, 5 minutes left; idle 9 minutes.
	e.exec(t, `UPDATE iam_sessions SET auth_time = now() - interval '55 minutes', created_at = now() - interval '55 minutes',
		expires_at = now() + interval '5 minutes', last_seen_at = now() - interval '9 minutes', idle_expires_at = now() + interval '1 minute' WHERE id = $1`, sess.ID)
	got, err := e.store.Reauthenticate(ctx, tok, e.account, time.Now(), func(pgx.Tx, session.Session) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Until(got.ExpiresAt); d < 59*time.Minute {
		t.Fatalf("after re-authenticating the session ends in %v, want ~1h", d)
	}
	if d := time.Until(got.IdleUntil); d < 9*time.Minute {
		t.Fatalf("after re-authenticating the idle window ends in %v, want ~10m", d)
	}
	e.exec(t, `UPDATE iam_sessions SET last_seen_at = now() - interval '9 minutes', idle_expires_at = now() + interval '1 minute' WHERE id = $1`, sess.ID)
	got, err = e.store.AddFactor(ctx, tok, e.account, token.AMRTOTP)
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Until(got.IdleUntil); d < 9*time.Minute || time.Since(got.LastSeen) > time.Minute {
		t.Fatalf("after a factor: idle ends in %v, last seen %v; want ~10m and now", d, got.LastSeen)
	}
}
