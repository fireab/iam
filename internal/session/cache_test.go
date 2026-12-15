package session_test

import (
	"bytes"
	"context"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/platform/redis"
	"github.com/fireab/iam/internal/session"
)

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

// TestLookupReadsThrough: a session read from PostgreSQL is cached again
// (briefly: a racing revocation is believed for at most a minute).
func TestLookupReadsThrough(t *testing.T) {
	e := newLifetimeEnv(t)
	ctx := context.Background()
	_, tok := e.create(t, session.New{})
	keys, err := e.rdb.Keys(ctx, redis.SessionKey("*")).Result()
	if err != nil || len(keys) == 0 {
		t.Fatalf("cached sessions: %v %v", keys, err)
	}
	if err := e.rdb.Del(ctx, keys...).Err(); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.Lookup(ctx, tok); err != nil {
		t.Fatal(err)
	}
	after, err := e.rdb.Keys(ctx, redis.SessionKey("*")).Result()
	if err != nil || len(after) == 0 {
		t.Fatalf("after Lookup: %v %v, want the session cached again", after, err)
	}
	for _, k := range after {
		if ttl := e.rdb.TTL(ctx, k).Val(); ttl > time.Minute {
			t.Fatalf("read-through TTL %v, want at most a minute", ttl)
		}
	}
}

// TestUserAgentStoredAsValidUTF8: a header may carry any byte; the stored
// User-Agent is valid UTF-8, so the sign-in does not fail.
func TestUserAgentStoredAsValidUTF8(t *testing.T) {
	e := newLifetimeEnv(t)
	e.create(t, session.New{UserAgent: "Mozilla/5.0 caf\xe9"})
	devices, err := e.store.Devices(context.Background(), e.account)
	if err != nil || len(devices) != 1 || !utf8.ValidString(devices[0].UserAgent) {
		t.Fatalf("devices = %+v %v", devices, err)
	}
}
