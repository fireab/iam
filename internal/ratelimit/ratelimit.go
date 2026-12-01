// Package ratelimit throttles credential guessing and endpoint abuse with
// Redis sliding windows (docs/08-security.md §1.8 and §5): fixed limits per
// IP and per Client, and a back-off and temporary lock per Identifier after
// failed passwords. Redis is optional (ADR 0006): when it is unavailable
// every check allows the request, counts the failure and logs a warning.
package ratelimit

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	goredis "github.com/redis/go-redis/v9"

	"github.com/fireab/iam/internal/platform/redis"
)

// Rule is a limit: at most Limit events per Window.
type Rule struct {
	Limit  int
	Window time.Duration
}

func (r Rule) String() string { return fmt.Sprintf("%d/%s", r.Limit, r.Window) }

// callTimeout bounds one Redis call: a slow or missing Redis must not slow
// every login (the check then fails open).
const callTimeout = 200 * time.Millisecond

// Decision is the result of a check.
type Decision struct {
	Allowed    bool
	RetryAfter time.Duration // when not allowed
}

// Limiter checks and records events in Redis.
type Limiter struct {
	rdb *redis.Client
	now func() time.Time

	limited     *prometheus.CounterVec
	unavailable prometheus.Counter
}

// New returns a Limiter. rdb may be nil: every check then allows.
func New(rdb *redis.Client) *Limiter {
	return &Limiter{
		rdb: rdb, now: time.Now,
		limited: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "iam_rate_limited_total",
			Help: "Requests refused by a rate limit, by scope.",
		}, []string{"scope"}),
		unavailable: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "iam_rate_limit_unavailable_total",
			Help: "Rate-limit checks that could not reach Redis and allowed the request (fail open, ADR 0006).",
		}),
	}
}

// Collectors returns the limiter's metrics.
func (l *Limiter) Collectors() []prometheus.Collector {
	return []prometheus.Collector{l.limited, l.unavailable}
}

// slidingWindow records an event if the window has room. KEYS[1] the
// sorted set; ARGV now (ms), window (ms), limit, member. Returns 0 when
// allowed, else the milliseconds until the oldest event leaves the window.
var slidingWindow = goredis.NewScript(`
local now, window, limit = tonumber(ARGV[1]), tonumber(ARGV[2]), tonumber(ARGV[3])
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now - window)
if redis.call('ZCARD', KEYS[1]) < limit then
  redis.call('ZADD', KEYS[1], now, ARGV[4])
  redis.call('PEXPIRE', KEYS[1], window)
  return 0
end
local oldest = redis.call('ZRANGE', KEYS[1], 0, 0, 'WITHSCORES')
local wait = tonumber(oldest[2]) + window - now
if wait < 1 then wait = 1 end
return wait
`)

// Allow records one event for (scope, name, subject) under rule and reports
// whether it fits. name separates rules sharing a scope ("token", "login").
func (l *Limiter) Allow(ctx context.Context, scope redis.RateLimitScope, name, subject string, rule Rule) Decision {
	if l.rdb == nil {
		return Decision{Allowed: true}
	}
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	key := redis.RateLimitKey(scope, name+":"+subject)
	now := l.now().UnixMilli()
	wait, err := slidingWindow.Run(ctx, l.rdb, []string{key}, now, rule.Window.Milliseconds(), rule.Limit, member(now)).Int64()
	if err != nil {
		l.failOpen(ctx, err)
		return Decision{Allowed: true}
	}
	if wait > 0 {
		l.limited.WithLabelValues(string(scope)).Inc()
		return Decision{RetryAfter: time.Duration(wait) * time.Millisecond}
	}
	return Decision{Allowed: true}
}

func (l *Limiter) failOpen(ctx context.Context, err error) {
	l.unavailable.Inc()
	slog.WarnContext(ctx, "rate limit unavailable; request allowed", "err", err)
}

// member makes each event unique within one millisecond.
func member(now int64) string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return strconv.FormatInt(now, 10) + "-" + hex.EncodeToString(b)
}

// FailurePolicy is the per-Identifier back-off and lock after failed
// passwords (docs/08 §5): from BackoffAfter failures within Window, each
// next attempt waits BackoffBase·2^(failures−BackoffAfter), at most
// BackoffMax, after the last failure; from LockAfter failures the
// Identifier is locked until LockFor after the last failure.
type FailurePolicy struct {
	Window       time.Duration
	BackoffAfter int
	BackoffBase  time.Duration
	BackoffMax   time.Duration
	LockAfter    int
	LockFor      time.Duration
}

// DefaultFailurePolicy backs off from the 5th failure and locks from the 10th
// within 15 minutes, for 15 minutes.
var DefaultFailurePolicy = FailurePolicy{
	Window: 15 * time.Minute, BackoffAfter: 5, BackoffBase: time.Second, BackoffMax: 5 * time.Minute,
	LockAfter: 10, LockFor: 15 * time.Minute,
}

// ErrLocked reports a lock (as opposed to a back-off wait).
var ErrLocked = errors.New("ratelimit: locked")

// CheckFailures reports whether a password attempt for subject (an
// Identifier pseudonym) may go ahead now. Locked is set when the lock, not
// the back-off, applies.
func (l *Limiter) CheckFailures(ctx context.Context, subject string, p FailurePolicy) (d Decision, locked bool) {
	if l.rdb == nil {
		return Decision{Allowed: true}, false
	}
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	key := redis.RateLimitKey(redis.RateLimitIdentifier, "fail:"+subject)
	now := l.now()
	pipe := l.rdb.TxPipeline()
	pipe.ZRemRangeByScore(ctx, key, "-inf", strconv.FormatInt(now.Add(-p.Window).UnixMilli(), 10))
	count := pipe.ZCard(ctx, key)
	last := pipe.ZRevRangeWithScores(ctx, key, 0, 0)
	if _, err := pipe.Exec(ctx); err != nil {
		l.failOpen(ctx, err)
		return Decision{Allowed: true}, false
	}
	f := int(count.Val())
	if f < p.BackoffAfter || len(last.Val()) == 0 {
		return Decision{Allowed: true}, false
	}
	lastAt := time.UnixMilli(int64(last.Val()[0].Score))
	var until time.Time
	if f >= p.LockAfter {
		until, locked = lastAt.Add(p.LockFor), true
	} else {
		wait := p.BackoffBase << min(f-p.BackoffAfter, 30)
		if wait > p.BackoffMax || wait <= 0 {
			wait = p.BackoffMax
		}
		until = lastAt.Add(wait)
	}
	if now.Before(until) {
		scope := "identifier_backoff"
		if locked {
			scope = "identifier_lock"
		}
		l.limited.WithLabelValues(scope).Inc()
		return Decision{RetryAfter: until.Sub(now)}, locked
	}
	return Decision{Allowed: true}, false
}

// RecordFailure counts a failed password for subject.
func (l *Limiter) RecordFailure(ctx context.Context, subject string, p FailurePolicy) {
	if l.rdb == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	key := redis.RateLimitKey(redis.RateLimitIdentifier, "fail:"+subject)
	now := l.now().UnixMilli()
	pipe := l.rdb.TxPipeline()
	pipe.ZAdd(ctx, key, goredis.Z{Score: float64(now), Member: member(now)})
	pipe.PExpire(ctx, key, max(p.Window, p.LockFor))
	if _, err := pipe.Exec(ctx); err != nil {
		l.failOpen(ctx, err)
	}
}

// ResetFailures clears subject's failures after a successful login.
func (l *Limiter) ResetFailures(ctx context.Context, subject string) {
	if l.rdb == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	if err := l.rdb.Del(ctx, redis.RateLimitKey(redis.RateLimitIdentifier, "fail:"+subject)).Err(); err != nil {
		l.failOpen(ctx, err)
	}
}
