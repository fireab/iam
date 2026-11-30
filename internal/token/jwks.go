package token

import (
	"context"
	"encoding/json"
	"log/slog"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/fireab/iam/internal/platform/redis"
)

// JWKSTTL is how long a JWKS copy is reused, in memory and in Redis. A key
// moving next → active or being retired shows up within about twice this.
// Keys are announced (next) well ahead of use, so verifiers that cache
// JWKS for minutes still know a key before it signs anything.
const JWKSTTL = time.Minute

// JWKSCache serves the published keys from memory, then Redis (jwks), then
// PostgreSQL (docs/02 §4: JWKS from memory, p99 < 5 ms). Redis is
// optional (ADR 0006).
type JWKSCache struct {
	store *KeyStore
	rdb   *redis.Client // nil: memory and PostgreSQL only
	now   func() time.Time

	mu      sync.Mutex
	set     jose.JSONWebKeySet
	fetched time.Time
}

// NewJWKSCache returns the cache. rdb may be nil.
func NewJWKSCache(store *KeyStore, rdb *redis.Client) *JWKSCache {
	return &JWKSCache{store: store, rdb: rdb, now: time.Now}
}

// Get returns the published keys. If the stored keys cannot be read, it
// keeps serving the last copy it had rather than an empty set.
func (c *JWKSCache) Get(ctx context.Context) (jose.JSONWebKeySet, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.fetched.IsZero() && c.now().Sub(c.fetched) < JWKSTTL {
		return c.set, nil
	}
	set, err := c.load(ctx)
	if err != nil {
		if !c.fetched.IsZero() {
			slog.WarnContext(ctx, "jwks refresh failed; serving the previous keys", "err", err)
			return c.set, nil
		}
		return jose.JSONWebKeySet{}, err
	}
	c.set, c.fetched = set, c.now()
	return set, nil
}

func (c *JWKSCache) load(ctx context.Context) (jose.JSONWebKeySet, error) {
	if c.rdb != nil {
		if b, err := c.rdb.Get(ctx, redis.JWKSKey()).Bytes(); err == nil {
			var set jose.JSONWebKeySet
			if json.Unmarshal(b, &set) == nil && len(set.Keys) > 0 {
				return set, nil
			}
		}
	}
	set, err := c.store.PublishedJWKS(ctx)
	if err != nil {
		return jose.JSONWebKeySet{}, err
	}
	if c.rdb != nil {
		if b, err := json.Marshal(set); err == nil {
			if err := c.rdb.Set(ctx, redis.JWKSKey(), b, JWKSTTL).Err(); err != nil {
				slog.DebugContext(ctx, "jwks cache write failed", "err", err)
			}
		}
	}
	return set, nil
}
