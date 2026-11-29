// Package redis owns the Redis/Valkey client and the key conventions for
// disposable hot state (ADR 0006, docs/05-data-model.md §4). Nothing stored
// here may be the only copy of anything: losing Redis must only interrupt
// logins in progress.
package redis

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	goredis "github.com/redis/go-redis/v9"

	"github.com/fireab/iam/internal/platform/config"
)

// Client wraps the go-redis client.
type Client struct {
	*goredis.Client
}

// Open creates the client. It does not require Redis to be up: Redis holds
// only disposable state (ADR 0006), so the IAM starts and serves without it
// and reconnects when it returns. Errors never include the URL, which may
// carry a password.
func Open(url config.Secret) (*Client, error) {
	if !url.IsSet() {
		return nil, errors.New("redis: IAM_REDIS_URL (or IAM_REDIS_URL_FILE) is required")
	}
	opts, err := goredis.ParseURL(url.Reveal())
	if err != nil {
		return nil, errors.New("redis: invalid IAM_REDIS_URL")
	}
	opts.ClientName = "iam"
	opts.DialTimeout = 3 * time.Second
	opts.ReadTimeout = time.Second
	opts.WriteTimeout = time.Second

	return &Client{Client: goredis.NewClient(opts)}, nil
}

// Ping is the readiness check.
func (c *Client) Ping(ctx context.Context) error {
	if err := c.Client.Ping(ctx).Err(); err != nil {
		return fmt.Errorf("redis: ping: %w", err)
	}
	return nil
}

// Collectors returns gauges and counters for the connection pool
// (docs/11-operations.md §6: Redis pool stats).
func (c *Client) Collectors() []prometheus.Collector {
	gauge := func(name, help string, value func(*goredis.PoolStats) float64) prometheus.Collector {
		return prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: name, Help: help},
			func() float64 { return value(c.PoolStats()) })
	}
	counter := func(name, help string, value func(*goredis.PoolStats) float64) prometheus.Collector {
		return prometheus.NewCounterFunc(prometheus.CounterOpts{Name: name, Help: help},
			func() float64 { return value(c.PoolStats()) })
	}
	return []prometheus.Collector{
		gauge("iam_redis_pool_connections_open", "Open connections in the Redis pool.",
			func(s *goredis.PoolStats) float64 { return float64(s.TotalConns) }),
		gauge("iam_redis_pool_connections_idle", "Idle Redis pool connections.",
			func(s *goredis.PoolStats) float64 { return float64(s.IdleConns) }),
		counter("iam_redis_pool_timeouts_total", "Times a Redis connection could not be obtained in time.",
			func(s *goredis.PoolStats) float64 { return float64(s.Timeouts) }),
	}
}

// IsNil reports whether err means "no such key".
func IsNil(err error) bool { return errors.Is(err, goredis.Nil) }
