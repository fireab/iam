package clients

import (
	"context"
	"encoding/json"
	"log/slog"

	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/platform/db/dbgen"
	"github.com/fireab/iam/internal/platform/redis"
)

// Registry looks Clients up by client_id with a Redis cache. The cache key
// includes the Client's version (redis.ClientKey), and every change bumps
// the version, so a changed Client is never served from a stale entry; old
// entries simply expire. Each lookup still reads the version from
// PostgreSQL (one indexed row), which keeps the cache safe without
// invalidation messages. Redis is optional (ADR 0006): without it, or when
// it fails, lookups go to PostgreSQL.
type Registry struct {
	pool *db.Pool
	rdb  *redis.Client // nil disables the cache
}

// NewRegistry returns a Registry. rdb may be nil.
func NewRegistry(pool *db.Pool, rdb *redis.Client) *Registry {
	return &Registry{pool: pool, rdb: rdb}
}

// Get returns the Client with this client_id, or ErrNotFound. Disabled
// Clients are returned too; callers check Enabled.
func (r *Registry) Get(ctx context.Context, clientID string) (Client, error) {
	if !clientIDPattern.MatchString(clientID) {
		return Client{}, ErrNotFound // never reaches the database or a key
	}
	var c Client
	err := r.pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		v, err := q.GetClientVersion(ctx, clientID)
		if err != nil {
			return dbErr("get version", err)
		}
		key := redis.ClientKey(clientID, v.Version)
		if cached, ok := r.cached(ctx, key); ok {
			c = cached
			return nil
		}
		row, err := q.GetClient(ctx, clientID)
		if err != nil {
			return dbErr("get", err)
		}
		if c, err = load(ctx, q, row); err != nil {
			return err
		}
		r.store(ctx, key, c)
		return nil
	})
	return c, err
}

func (r *Registry) cached(ctx context.Context, key string) (Client, bool) {
	if r.rdb == nil {
		return Client{}, false
	}
	b, err := r.rdb.Get(ctx, key).Bytes()
	if err != nil {
		if !redis.IsNil(err) {
			slog.DebugContext(ctx, "client cache read failed", "err", err)
		}
		return Client{}, false
	}
	var c Client
	if err := json.Unmarshal(b, &c); err != nil {
		slog.WarnContext(ctx, "client cache entry unreadable", "err", err)
		return Client{}, false
	}
	return c, true
}

func (r *Registry) store(ctx context.Context, key string, c Client) {
	if r.rdb == nil {
		return
	}
	b, err := json.Marshal(c)
	if err == nil {
		err = r.rdb.Set(ctx, key, b, redis.ClientTTL).Err()
	}
	if err != nil {
		slog.DebugContext(ctx, "client cache write failed", "err", err)
	}
}
