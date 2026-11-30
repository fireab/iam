package token

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/platform/config"
	"github.com/fireab/iam/internal/platform/db/dbgen"
	"github.com/fireab/iam/internal/platform/db/dbtest"
	"github.com/fireab/iam/internal/platform/redis"
)

func kids(t *testing.T, c *JWKSCache) map[string]bool {
	t.Helper()
	set, err := c.Get(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, k := range set.Keys {
		if !k.IsPublic() || k.Use != "sig" {
			t.Fatalf("key %s is not a public signing key", k.KeyID)
		}
		out[k.KeyID] = true
	}
	return out
}

func TestJWKSFollowsKeyLifecycle(t *testing.T) {
	d := dbtest.New(t)
	ctx := context.Background()
	store := NewKeyStore(d.Pool, testKeyring(t))
	if _, err := store.EnsureActiveKey(ctx); err != nil {
		t.Fatal(err)
	}
	cache := NewJWKSCache(store, nil)
	now := time.Now()
	cache.now = func() time.Time { return now }
	first := kids(t, cache)
	if len(first) != 1 {
		t.Fatalf("jwks = %v, want the active key", first)
	}
	var activeKid string
	for k := range first {
		activeKid = k
	}

	// Announce a next key: it is published once the cache expires.
	next, err := store.newKey(dbgen.KeyStatusNext)
	if err != nil {
		t.Fatal(err)
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if err := d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
			if sql == "" {
				return dbgen.New(tx).InsertSigningKey(ctx, next)
			}
			_, err := tx.Exec(ctx, sql, args...)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	exec("")
	if got := kids(t, cache); len(got) != 1 {
		t.Fatalf("served %v before the cache expired", got)
	}
	now = now.Add(JWKSTTL + time.Second)
	// A due cache answers with its copy at once and refreshes once.
	if got := kids(t, cache); len(got) != 1 {
		t.Fatalf("due cache did not answer with its copy: %v", got)
	}
	refreshed := func() map[string]bool {
		t.Helper()
		if err := cache.refresh(ctx); err != nil {
			t.Fatal(err)
		}
		return kids(t, cache)
	}
	if got := refreshed(); !got[activeKid] || !got[next.Kid] {
		t.Fatalf("after announcing a next key: %v", got)
	}

	// next → active, old → retired: both stay published.
	exec(`UPDATE signing_keys SET status = 'retired', retired_at = now() WHERE kid = $1`, activeKid)
	exec(`UPDATE signing_keys SET status = 'active', activated_at = now() WHERE kid = $1`, next.Kid)
	if got := refreshed(); !got[activeKid] || !got[next.Kid] {
		t.Fatalf("after promotion: %v, want the retired key kept", got)
	}

	// After the retired-key window the old key goes.
	exec(`UPDATE signing_keys SET retired_at = now() - $1::interval WHERE kid = $2`, (RetiredKeyWindow + time.Hour).String(), activeKid)
	if got := refreshed(); got[activeKid] || !got[next.Kid] {
		t.Fatalf("after the retired window: %v", got)
	}
}

func TestJWKSRejectsBadRedisCopy(t *testing.T) {
	bad := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{KeyID: "x", Algorithm: "HS256", Use: "sig", Key: []byte("secret")}}}
	if checkPublicSet(bad) == nil {
		t.Error("symmetric key accepted")
	}
	if checkPublicSet(jose.JSONWebKeySet{}) == nil {
		t.Error("empty set accepted")
	}
}

func TestJWKSRedisLayer(t *testing.T) {
	url := os.Getenv("IAM_TEST_REDIS_URL")
	if url == "" {
		t.Skip("IAM_TEST_REDIS_URL not set (run `make test-integration` with the dev stack up)")
	}
	rdb, err := redis.Open(config.Secret(url))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rdb.Close() }()
	d := dbtest.New(t)
	ctx := context.Background()
	store := NewKeyStore(d.Pool, testKeyring(t))
	if _, err := store.EnsureActiveKey(ctx); err != nil {
		t.Fatal(err)
	}
	_ = rdb.Del(ctx, redis.JWKSKey()).Err()
	t.Cleanup(func() { _ = rdb.Del(context.Background(), redis.JWKSKey()).Err() })
	if got := kids(t, NewJWKSCache(store, rdb)); len(got) != 1 {
		t.Fatalf("jwks = %v", got)
	}
	if ttl := rdb.TTL(ctx, redis.JWKSKey()).Val(); ttl <= 0 || ttl > JWKSTTL {
		t.Fatalf("redis jwks ttl = %v", ttl)
	}
}
