package ratelimit

import (
	"context"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/fireab/iam/internal/platform/config"
	"github.com/fireab/iam/internal/platform/redis"
)

func testLimiter(t *testing.T) (*Limiter, *redis.Client) {
	t.Helper()
	url := os.Getenv("IAM_TEST_REDIS_URL")
	if url == "" {
		t.Skip("IAM_TEST_REDIS_URL not set (run `make test-integration` with the dev stack up)")
	}
	rdb, err := redis.Open(config.Secret(url))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rdb.Close() })
	return New(rdb), rdb
}

func unique(t *testing.T) string { return fmt.Sprintf("%s-%d", t.Name(), time.Now().UnixNano()) }

func TestSlidingWindow(t *testing.T) {
	l, rdb := testLimiter(t)
	ctx := context.Background()
	now := time.Now()
	l.now = func() time.Time { return now }
	who := unique(t)
	rule := Rule{Limit: 3, Window: 10 * time.Second}

	for i := range 3 {
		want := Decision{Allowed: true, Limit: 3, Remaining: 2 - i, Reset: time.Duration(10-2*i) * time.Second}
		if d := l.Allow(ctx, redis.RateLimitIP, "test", who, rule); d != want {
			t.Fatalf("event %d = %+v, want %+v", i+1, d, want)
		}
		now = now.Add(2 * time.Second)
	}
	// 4th at t=6s: the oldest (t=0) leaves the window at t=10s.
	d := l.Allow(ctx, redis.RateLimitIP, "test", who, rule)
	if d.Allowed || d.RetryAfter <= 3*time.Second || d.RetryAfter > 4*time.Second || d.Limit != 3 || d.Remaining != 0 || d.Reset != d.RetryAfter {
		t.Fatalf("4th event = %+v, want refused for about 4 s", d)
	}
	if ttl := rdb.PTTL(ctx, redis.RateLimitKey(redis.RateLimitIP, "test", who)).Val(); ttl <= 0 || ttl > rule.Window {
		t.Fatalf("key ttl = %v, want at most the window", ttl)
	}
	// The window slides: at t=10.5s one slot is free again, not three.
	now = now.Add(4500 * time.Millisecond)
	if d := l.Allow(ctx, redis.RateLimitIP, "test", who, rule); !d.Allowed {
		t.Fatal("refused after the oldest event left the window")
	}
	if d := l.Allow(ctx, redis.RateLimitIP, "test", who, rule); d.Allowed {
		t.Fatal("window did not slide: a second slot opened")
	}
	// Refusals are counted by scope; other subjects are independent.
	if testutil.ToFloat64(l.limited.WithLabelValues("ip")) != 2 {
		t.Errorf("iam_rate_limited_total{scope=ip} = %v", testutil.ToFloat64(l.limited.WithLabelValues("ip")))
	}
	if d := l.Allow(ctx, redis.RateLimitIP, "test", who+"-other", rule); !d.Allowed {
		t.Error("another subject was limited")
	}
}

func TestCheckThenRecord(t *testing.T) {
	l, _ := testLimiter(t)
	ctx := context.Background()
	who := unique(t)
	rule := Rule{Limit: 2, Window: time.Minute}
	// Checks alone never use up the allowance.
	for range 5 {
		if d := l.Check(ctx, redis.RateLimitClient, "test", who, rule); d != (Decision{Allowed: true, Limit: 2, Remaining: 2}) {
			t.Fatal("a check counted as an event")
		}
	}
	l.Record(ctx, redis.RateLimitClient, "test", who, rule)
	l.Record(ctx, redis.RateLimitClient, "test", who, rule)
	if d := l.Check(ctx, redis.RateLimitClient, "test", who, rule); d.Allowed || d.RetryAfter <= 0 {
		t.Fatalf("after two records = %+v, want refused", d)
	}
}

func TestWindowExpires(t *testing.T) {
	// Real clock: the key expires in Redis and the subject is allowed again.
	l, rdb := testLimiter(t)
	ctx := context.Background()
	who := unique(t)
	rule := Rule{Limit: 1, Window: 300 * time.Millisecond}
	if !l.Allow(ctx, redis.RateLimitIP, "test", who, rule).Allowed {
		t.Fatal("first event refused")
	}
	if l.Allow(ctx, redis.RateLimitIP, "test", who, rule).Allowed {
		t.Fatal("second event allowed")
	}
	time.Sleep(400 * time.Millisecond)
	if n := rdb.Exists(ctx, redis.RateLimitKey(redis.RateLimitIP, "test", who)).Val(); n != 0 {
		t.Error("key outlived its window")
	}
	if !l.Allow(ctx, redis.RateLimitIP, "test", who, rule).Allowed {
		t.Fatal("still refused after the window")
	}
}

func TestAttemptBackoffAndLock(t *testing.T) {
	l, _ := testLimiter(t)
	ctx := context.Background()
	now := time.Now()
	l.now = func() time.Time { return now }
	who := unique(t)
	p := FailurePolicy{Window: 15 * time.Minute, BackoffAfter: 3, BackoffBase: time.Second, BackoffMax: time.Minute, LockAfter: 5, LockFor: 15 * time.Minute}

	attempt := func() {
		t.Helper()
		if d := l.Attempt(ctx, who, p); !d.Allowed {
			t.Fatalf("attempt refused early: %+v", d)
		}
	}
	attempt()
	attempt()
	attempt() // 3 failed attempts: back-off 1 s from the last
	if d := l.Attempt(ctx, who, p); d.Allowed || d.RetryAfter != time.Second {
		t.Fatalf("after 3 failures = %+v, want a 1 s back-off", d)
	}
	now = now.Add(time.Second)
	attempt() // 4: back-off 2 s
	if d := l.Attempt(ctx, who, p); d.Allowed || d.RetryAfter != 2*time.Second {
		t.Fatalf("after 4 failures = %+v, want a 2 s back-off", d)
	}
	now = now.Add(2 * time.Second)
	attempt() // 5: locked for 15 minutes
	if d := l.Attempt(ctx, who, p); d.Allowed || d.RetryAfter != 15*time.Minute {
		t.Fatalf("after 5 failures = %+v, want a 15 min lock", d)
	}
	if n := testutil.ToFloat64(l.limited.WithLabelValues("identifier_lock")); n != 1 {
		t.Errorf("identifier_lock refusals = %v, want 1", n)
	}
	// Refused attempts are not counted: the lock does not extend itself.
	now = now.Add(15*time.Minute + time.Second)
	attempt()
	// A success clears the count.
	l.Succeeded(ctx, who)
	for range 3 {
		attempt()
	}
}

func TestBackoffCapped(t *testing.T) {
	l, _ := testLimiter(t)
	ctx := context.Background()
	now := time.Now()
	l.now = func() time.Time { return now }
	who := unique(t)
	p := FailurePolicy{Window: time.Hour, BackoffAfter: 1, BackoffBase: time.Second, BackoffMax: 3 * time.Second, LockAfter: 100, LockFor: time.Hour}
	for i := range 6 {
		if d := l.Attempt(ctx, who, p); !d.Allowed {
			t.Fatalf("attempt %d refused: %+v", i+1, d)
		}
		d := l.Attempt(ctx, who, p)
		if d.Allowed || d.RetryAfter > p.BackoffMax {
			t.Fatalf("back-off after %d = %+v, want at most %v", i+1, d, p.BackoffMax)
		}
		now = now.Add(d.RetryAfter)
	}
}

func TestParallelAttemptsCountedOnce(t *testing.T) {
	// Concurrent guesses cannot all pass at the same count.
	l, _ := testLimiter(t)
	ctx := context.Background()
	who := unique(t)
	p := FailurePolicy{Window: time.Hour, BackoffAfter: 3, BackoffBase: time.Minute, BackoffMax: time.Hour, LockAfter: 100, LockFor: time.Hour}
	var mu sync.Mutex
	passed := 0
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if l.Attempt(ctx, who, p).Allowed {
				mu.Lock()
				passed++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if passed != p.BackoffAfter {
		t.Fatalf("%d of 20 parallel attempts passed, want %d", passed, p.BackoffAfter)
	}
}

func TestFailsOpenWithoutRedis(t *testing.T) {
	// A client for a port nothing listens on.
	rdb, err := redis.Open(config.Secret("redis://127.0.0.1:1/0"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rdb.Close() }()
	l := New(rdb)
	ctx := context.Background()
	start := time.Now()
	if d := l.Allow(ctx, redis.RateLimitIP, "test", "x", Rule{Limit: 1, Window: time.Minute}); !d.Allowed {
		t.Fatal("refused while Redis is down")
	}
	if d := l.Attempt(ctx, "x", DefaultFailurePolicy); !d.Allowed {
		t.Fatal("identifier check refused while Redis is down")
	}
	l.Succeeded(ctx, "x")
	if n := testutil.ToFloat64(l.unavailable); n != 3 {
		t.Errorf("iam_rate_limit_unavailable_total = %v, want 3", n)
	}
	if took := time.Since(start); took > 3*callTimeout+300*time.Millisecond {
		t.Errorf("three calls with Redis down took %v, want each bounded by %v", took, callTimeout)
	}
	// A nil Limiter, or one without Redis, allows everything.
	var none *Limiter
	for _, off := range []*Limiter{none, New(nil)} {
		if !off.Allow(ctx, redis.RateLimitIP, "test", "x", Rule{Limit: 0, Window: time.Minute}).Allowed ||
			!off.Attempt(ctx, "x", DefaultFailurePolicy).Allowed {
			t.Error("a disabled limiter refused")
		}
		off.Succeeded(ctx, "x")
		off.Record(ctx, redis.RateLimitIP, "test", "x", Rule{Limit: 1, Window: time.Minute})
	}
}

// TestRuleWithoutLimit: a rule nobody configured does not lock everyone out,
// but events that cost money are refused.
func TestRuleWithoutLimit(t *testing.T) {
	l, _ := testLimiter(t)
	who := unique(t)
	if d := l.Allow(context.Background(), redis.RateLimitIP, "test", who, Rule{}); d != allowed {
		t.Errorf("Allow = %+v", d)
	}
	if d, err := l.AllowStrict(context.Background(), redis.RateLimitIP, "test", who, Rule{}); err == nil || d.Allowed {
		t.Errorf("AllowStrict = %+v, %v", d, err)
	}
}
