// Package ratelimit throttles credential guessing and endpoint abuse with
// Redis sliding windows (docs/08-security.md §1.8 and §5): fixed limits per
// IP, Client, Account and other subjects, and a back-off and temporary lock per Identifier after
// failed passwords. Redis is optional (ADR 0006): when it is unavailable
// every check allows the request, counts the failure and logs a warning.
//
// A nil *Limiter is valid and allows everything, so callers need no checks.
package ratelimit

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net"
	"net/http"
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
	// Limit is the rule's, and Remaining what is left of it after this event;
	// Reset is when the oldest counted event leaves the window, which frees
	// one more. Allow and Check set them; Limit is 0 when nothing was counted
	// (no limiter, a rule without a limit, or Redis unavailable).
	Limit     int
	Remaining int
	Reset     time.Duration
}

var allowed = Decision{Allowed: true}

// Limiter checks and records events in Redis. Scores are the app servers'
// clock (kept in sync by NTP); a skew between instances only shifts a
// window by that much.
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
			Help: "Rate-limit checks that could not be made (Redis unavailable) and allowed the request (fail open, ADR 0006).",
		}),
	}
}

// Collectors returns the limiter's metrics.
func (l *Limiter) Collectors() []prometheus.Collector {
	return []prometheus.Collector{l.limited, l.unavailable}
}

func (l *Limiter) off() bool { return l == nil || l.rdb == nil }

// window runs the sliding-window script. KEYS[1] the sorted set; ARGV now
// (ms), window (ms), limit, member ("" = only check, do not record).
// Returns {refused, remaining, reset}: refused is 0 when there is room (and
// the member is recorded if given), reset the milliseconds until the oldest
// event leaves the window (0: there is none). Refused events are not added,
// so a set never holds more than limit members.
var window = goredis.NewScript(`
local now, win, limit = tonumber(ARGV[1]), tonumber(ARGV[2]), tonumber(ARGV[3])
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now - win)
local n, refused = redis.call('ZCARD', KEYS[1]), 1
if n < limit then
  refused = 0
  if ARGV[4] ~= '' then
    redis.call('ZADD', KEYS[1], now, ARGV[4])
    redis.call('PEXPIRE', KEYS[1], win)
    n = n + 1
  end
end
local oldest, reset = redis.call('ZRANGE', KEYS[1], 0, 0, 'WITHSCORES'), 0
if oldest[2] then reset = math.max(tonumber(oldest[2]) + win - now, 1) end
return {refused, math.max(limit - n, 0), reset}
`)

// Allow records one event for (scope, name, subject) under rule and reports
// whether it fits. name separates rules sharing a scope ("token", "login").
func (l *Limiter) Allow(ctx context.Context, scope redis.RateLimitScope, name, subject string, rule Rule) Decision {
	return l.run(ctx, scope, name, subject, rule, true)
}

// AllowStrict is Allow for events that cost money: when Redis cannot be
// asked it returns the error instead of allowing the event.
func (l *Limiter) AllowStrict(ctx context.Context, scope redis.RateLimitScope, name, subject string, rule Rule) (Decision, error) {
	if l.off() {
		return allowed, nil
	}
	d, err := l.ask(ctx, scope, name, subject, rule, true)
	if err != nil {
		l.unavailable.Inc()
	}
	return d, err
}

// Check reports whether an event would fit, without recording it; Record
// counts it afterwards. Together they count only events that turn out to
// matter (a per-Client limit counts authenticated requests only, so
// requests merely naming a Client cannot use up its allowance).
func (l *Limiter) Check(ctx context.Context, scope redis.RateLimitScope, name, subject string, rule Rule) Decision {
	return l.run(ctx, scope, name, subject, rule, false)
}

// Record counts one event without refusing anything.
func (l *Limiter) Record(ctx context.Context, scope redis.RateLimitScope, name, subject string, rule Rule) {
	if l.off() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	key := redis.RateLimitKey(scope, name, subject)
	now := l.now().UnixMilli()
	pipe := l.rdb.TxPipeline()
	pipe.ZAdd(ctx, key, goredis.Z{Score: float64(now), Member: member(now)})
	pipe.PExpire(ctx, key, rule.Window)
	if _, err := pipe.Exec(ctx); err != nil {
		l.failOpen(ctx, err)
	}
}

func (l *Limiter) run(ctx context.Context, scope redis.RateLimitScope, name, subject string, rule Rule, record bool) Decision {
	if l.off() {
		return allowed
	}
	d, err := l.ask(ctx, scope, name, subject, rule, record)
	if err != nil {
		l.failOpen(ctx, err)
		return allowed
	}
	return d
}

func (l *Limiter) ask(ctx context.Context, scope redis.RateLimitScope, name, subject string, rule Rule, record bool) (Decision, error) {
	if rule.Limit <= 0 { // not configured: as when Redis cannot be asked
		return Decision{}, fmt.Errorf("the rule %q has no limit", name)
	}
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	now := l.now().UnixMilli()
	m := ""
	if record {
		m = member(now)
	}
	res, err := window.Run(ctx, l.rdb, []string{redis.RateLimitKey(scope, name, subject)},
		now, rule.Window.Milliseconds(), rule.Limit, m).Int64Slice()
	if err == nil && len(res) != 3 {
		err = fmt.Errorf("unexpected reply %v", res)
	}
	if err != nil {
		return Decision{}, err
	}
	d := Decision{Allowed: res[0] == 0, Limit: rule.Limit, Remaining: int(res[1]), Reset: time.Duration(res[2]) * time.Millisecond}
	if !d.Allowed {
		l.limited.WithLabelValues(string(scope)).Inc()
		d.RetryAfter = d.Reset
	}
	return d, nil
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
// passwords (docs/08 §5): counting failures within Window, from
// BackoffAfter failures each next attempt waits BackoffBase·2^(n−BackoffAfter),
// at most BackoffMax, after the last one; from LockAfter failures the
// Identifier is locked until LockFor after the last one.
type FailurePolicy struct {
	Window       time.Duration
	BackoffAfter int
	BackoffBase  time.Duration
	BackoffMax   time.Duration
	LockAfter    int
	LockFor      time.Duration
}

// DefaultFailurePolicy backs off from the 5th failure within 15 minutes
// (1 s doubling, at most 5 min) and locks from the 10th, for 15 minutes.
var DefaultFailurePolicy = FailurePolicy{
	Window: 15 * time.Minute, BackoffAfter: 5, BackoffBase: time.Second, BackoffMax: 5 * time.Minute,
	LockAfter: 10, LockFor: 15 * time.Minute,
}

// attempt checks and reserves a password attempt in one step. KEYS[1] the
// failure set; ARGV now, window, backoffAfter, base, max, lockAfter,
// lockFor (ms), member. The attempt is added as a failure before the
// password is checked (a success clears the set), so parallel guesses
// cannot all pass at the same count. Returns {wait ms, locked}.
var attempt = goredis.NewScript(`
local now, win = tonumber(ARGV[1]), tonumber(ARGV[2])
local after, base, max = tonumber(ARGV[3]), tonumber(ARGV[4]), tonumber(ARGV[5])
local lockAfter, lockFor = tonumber(ARGV[6]), tonumber(ARGV[7])
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now - win)
local n = redis.call('ZCARD', KEYS[1])
if n >= after then
  local last = tonumber(redis.call('ZRANGE', KEYS[1], -1, -1, 'WITHSCORES')[2])
  local wait, locked
  if n >= lockAfter then
    wait, locked = last + lockFor - now, 1
  else
    wait, locked = math.min(base * 2 ^ math.min(n - after, 30), max) + last - now, 0
  end
  if wait > 0 then return {math.ceil(wait), locked} end
end
redis.call('ZADD', KEYS[1], now, ARGV[8])
redis.call('PEXPIRE', KEYS[1], math.max(win, lockFor))
return {0, 0}
`)

// Attempt reports whether a password attempt for subject (an Identifier
// pseudonym) may go ahead, and if so counts it as a failure until
// Succeeded clears it.
func (l *Limiter) Attempt(ctx context.Context, subject string, p FailurePolicy) Decision {
	if l.off() {
		return allowed
	}
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	now := l.now().UnixMilli()
	res, err := attempt.Run(ctx, l.rdb, []string{redis.RateLimitKey(redis.RateLimitIdentifier, "fail", subject)},
		now, p.Window.Milliseconds(), p.BackoffAfter, p.BackoffBase.Milliseconds(), p.BackoffMax.Milliseconds(),
		p.LockAfter, p.LockFor.Milliseconds(), member(now)).Int64Slice()
	if err == nil && len(res) != 2 {
		err = fmt.Errorf("unexpected reply %v", res)
	}
	if err != nil {
		l.failOpen(ctx, fmt.Errorf("attempt: %w", err))
		return allowed
	}
	if res[0] > 0 {
		scope := "identifier_backoff"
		if res[1] == 1 {
			scope = "identifier_lock"
		}
		l.limited.WithLabelValues(scope).Inc()
		return Decision{RetryAfter: time.Duration(res[0]) * time.Millisecond}
	}
	return allowed
}

// Succeeded clears subject's failures after a successful login.
func (l *Limiter) Succeeded(ctx context.Context, subject string) {
	if l.off() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	if err := l.rdb.Del(ctx, redis.RateLimitKey(redis.RateLimitIdentifier, "fail", subject)).Err(); err != nil {
		l.failOpen(ctx, err)
	}
}

// PeerIP is the TCP peer address, the per-IP subject. Behind the load
// balancer (M8) it must come from the trusted proxy header instead, or
// every user shares one limit.
func PeerIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
