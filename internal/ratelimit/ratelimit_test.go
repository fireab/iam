package ratelimit

import (
	"context"
	"fmt"
	"os"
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
		if d := l.Allow(ctx, redis.RateLimitIP, "test", who, rule); !d.Allowed {
			t.Fatalf("event %d refused", i+1)
		}
		now = now.Add(2 * time.Second)
	}
	// 4th at t=6s: the oldest (t=0) leaves the window at t=10s.
	d := l.Allow(ctx, redis.RateLimitIP, "test", who, rule)
	if d.Allowed || d.RetryAfter <= 3*time.Second || d.RetryAfter > 4*time.Second {
		t.Fatalf("4th event = %+v, want refused for about 4 s", d)
	}
	if ttl := rdb.PTTL(ctx, redis.RateLimitKey(redis.RateLimitIP, "test:"+who)).Val(); ttl <= 0 || ttl > rule.Window {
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

func TestFailureBackoffAndLock(t *testing.T) {
	l, _ := testLimiter(t)
	ctx := context.Background()
	now := time.Now()
	l.now = func() time.Time { return now }
	who := unique(t)
	p := FailurePolicy{Window: 15 * time.Minute, BackoffAfter: 3, BackoffBase: time.Second, BackoffMax: time.Minute, LockAfter: 5, LockFor: 15 * time.Minute}

	fail := func() {
		t.Helper()
		if d, _ := l.CheckFailures(ctx, who, p); !d.Allowed {
			t.Fatalf("attempt refused early: %+v", d)
		}
		l.RecordFailure(ctx, who, p)
	}
	fail()
	fail()
	fail() // 3 failures: back-off 1 s from now
	if d, locked := l.CheckFailures(ctx, who, p); d.Allowed || locked || d.RetryAfter > time.Second {
		t.Fatalf("after 3 failures = %+v locked=%v, want a 1 s back-off", d, locked)
	}
	now = now.Add(time.Second)
	fail() // 4 failures: back-off 2 s
	if d, _ := l.CheckFailures(ctx, who, p); d.Allowed || d.RetryAfter > 2*time.Second || d.RetryAfter <= time.Second {
		t.Fatalf("after 4 failures = %+v, want a 2 s back-off", d)
	}
	now = now.Add(2 * time.Second)
	fail() // 5 failures: locked for 15 minutes
	d, locked := l.CheckFailures(ctx, who, p)
	if d.Allowed || !locked || d.RetryAfter < 14*time.Minute {
		t.Fatalf("after 5 failures = %+v locked=%v, want a 15 min lock", d, locked)
	}
	now = now.Add(15*time.Minute + time.Second)
	if d, _ := l.CheckFailures(ctx, who, p); !d.Allowed {
		t.Fatalf("still refused after the lock: %+v", d)
	}
	// A success clears the count.
	l.RecordFailure(ctx, who, p)
	l.RecordFailure(ctx, who, p)
	l.RecordFailure(ctx, who, p)
	l.ResetFailures(ctx, who)
	if d, _ := l.CheckFailures(ctx, who, p); !d.Allowed {
		t.Fatalf("refused after a reset: %+v", d)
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
	if d := l.Allow(ctx, redis.RateLimitIP, "test", "x", Rule{Limit: 1, Window: time.Minute}); !d.Allowed {
		t.Fatal("refused while Redis is down")
	}
	if d, _ := l.CheckFailures(ctx, "x", DefaultFailurePolicy); !d.Allowed {
		t.Fatal("identifier check refused while Redis is down")
	}
	l.RecordFailure(ctx, "x", DefaultFailurePolicy)
	if n := testutil.ToFloat64(l.unavailable); n != 3 {
		t.Errorf("iam_rate_limit_unavailable_total = %v, want 3", n)
	}
	if d := New(nil).Allow(ctx, redis.RateLimitIP, "test", "x", Rule{Limit: 1, Window: time.Minute}); !d.Allowed {
		t.Error("nil Redis refused")
	}
}
