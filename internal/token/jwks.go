package token

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"golang.org/x/sync/singleflight"

	"github.com/fireab/iam/internal/platform/redis"
)

// JWKSTTL is how long a JWKS copy is reused, in memory and in Redis. A key
// moving next → active or being retired shows up within about twice this
// on this side (plus the verifiers' own HTTP caching). Keys are announced
// (next) well ahead of use, so verifiers know a key before it signs.
const JWKSTTL = time.Minute

// jwksRetryAfter is how long a failed refresh waits before the next try,
// serving the previous copy meanwhile.
const jwksRetryAfter = 10 * time.Second

// JWKSCache serves the published keys from memory, then Redis (jwks), then
// PostgreSQL (docs/02 §4: JWKS from memory, p99 < 5 ms). Redis is
// optional (ADR 0006). Only one refresh runs at a time; while it runs, and
// after it fails, callers get the previous copy without waiting.
type JWKSCache struct {
	store *KeyStore
	rdb   *redis.Client // nil: memory and PostgreSQL only
	now   func() time.Time
	group singleflight.Group

	mu        sync.Mutex
	set       jose.JSONWebKeySet
	have      bool
	nextFetch time.Time
}

// NewJWKSCache returns the cache. rdb may be nil.
func NewJWKSCache(store *KeyStore, rdb *redis.Client) *JWKSCache {
	return &JWKSCache{store: store, rdb: rdb, now: time.Now}
}

// Get returns the published keys.
func (c *JWKSCache) Get(ctx context.Context) (jose.JSONWebKeySet, error) {
	c.mu.Lock()
	set, have, due := c.set, c.have, !c.now().Before(c.nextFetch)
	c.mu.Unlock()
	if have && !due {
		return set, nil
	}
	if have {
		// Refresh in the background of this request's caller; everyone
		// else keeps the current copy.
		go func() { _ = c.refresh(context.WithoutCancel(ctx)) }() // failures are logged and retried
		return set, nil
	}
	// First use: wait for the one load in flight.
	if err := c.refresh(ctx); err != nil {
		return jose.JSONWebKeySet{}, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.set, nil
}

// refresh loads the keys once for all concurrent callers.
func (c *JWKSCache) refresh(ctx context.Context) error {
	_, err, _ := c.group.Do("jwks", func() (any, error) {
		set, err := c.load(ctx)
		c.mu.Lock()
		defer c.mu.Unlock()
		if err != nil {
			c.nextFetch = c.now().Add(jwksRetryAfter)
			if c.have {
				slog.WarnContext(ctx, "jwks refresh failed; serving the previous keys", "err", err)
			}
			return nil, err
		}
		c.set, c.have, c.nextFetch = set, true, c.now().Add(JWKSTTL)
		return nil, nil
	})
	return err
}

func (c *JWKSCache) load(ctx context.Context) (jose.JSONWebKeySet, error) {
	if c.rdb != nil {
		b, err := c.rdb.Get(ctx, redis.JWKSKey()).Bytes()
		switch {
		case err == nil:
			var set jose.JSONWebKeySet
			if err := json.Unmarshal(b, &set); err == nil && checkPublicSet(set) == nil {
				return set, nil
			}
			// Redis is not trusted with keys: anything unexpected is
			// ignored and the keys are read from PostgreSQL.
			slog.WarnContext(ctx, "jwks cache entry rejected")
		case !redis.IsNil(err):
			slog.DebugContext(ctx, "jwks cache read failed", "err", err)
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

// checkPublicSet accepts only valid public signing keys with an allowed alg
// and a kid.
func checkPublicSet(set jose.JSONWebKeySet) error {
	if len(set.Keys) == 0 {
		return errors.New("empty key set")
	}
	for _, k := range set.Keys {
		if !k.IsPublic() || !k.Valid() || k.Use != "sig" || k.KeyID == "" || k.Algorithm != string(jose.ES256) {
			return fmt.Errorf("key %q is not a public ES256 signing key", k.KeyID)
		}
	}
	return nil
}
