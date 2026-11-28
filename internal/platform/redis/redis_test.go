package redis

import (
	"context"
	"crypto/sha256"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/fireab/iam/internal/platform/config"
)

func TestKeys(t *testing.T) {
	code := sha256.Sum256([]byte("raw-code"))
	tests := map[string]string{
		AuthRequestKey("ar1"):                    "iam:ar:ar1",
		SessionKey("s1"):                         "iam:ses:s1",
		RateLimitKey(RateLimitIP, "203.0.113.7"): "iam:rl:ip:203.0.113.7",
		PolicyKey("ten1", "cli1", 7):             "iam:pol:ten1:cli1:7",
		ClientKey("cli1", 3):                     "iam:cli:cli1:3",
		WebAuthnKey("w1"):                        "iam:wa:w1",
		JWKSKey():                                "iam:jwks",
	}
	for got, want := range tests {
		if got != want {
			t.Errorf("key = %q, want %q", got, want)
		}
	}
	if ck := CodeKey(code[:]); !strings.HasPrefix(ck, "iam:code:") || len(ck) != len("iam:code:")+64 || strings.Contains(ck, "raw-code") {
		t.Errorf("code key = %q, want iam:code:<64 hex chars of the hash>", ck)
	}
}

func TestOTPKeyHidesIdentifier(t *testing.T) {
	k := OTPKey(OTPLogin, "Alice@Example.com ")
	if strings.Contains(strings.ToLower(k), "alice") || strings.Contains(k, "example") {
		t.Errorf("OTP key leaks the identifier: %s", k)
	}
	if !strings.HasPrefix(k, "iam:otp:login:") {
		t.Errorf("OTP key = %s", k)
	}
	if OTPKey(OTPLogin, "alice@example.com") != k {
		t.Error("OTP key must not depend on case or surrounding spaces")
	}
}

func TestOpenRejectsBadURLWithoutEchoing(t *testing.T) {
	_, err := Open(config.Secret("notredis://user:topsecret@host"))
	if err == nil || strings.Contains(err.Error(), "topsecret") {
		t.Fatalf("err = %v, want an error without the URL", err)
	}
	if _, err := Open(""); err == nil {
		t.Fatal("empty URL accepted")
	}
}

// Integration: needs IAM_TEST_REDIS_URL (the dev stack's redis://localhost:6379/0).
func TestRedisRoundTrip(t *testing.T) {
	url := os.Getenv("IAM_TEST_REDIS_URL")
	if url == "" {
		t.Skip("IAM_TEST_REDIS_URL not set (run `make test-integration` with the dev stack up)")
	}
	ctx := context.Background()
	c, err := Open(config.Secret(url))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()

	key := AuthRequestKey("test-" + time.Now().Format("150405.000000000"))
	if err := c.Set(ctx, key, "v", AuthRequestTTL).Err(); err != nil {
		t.Fatal(err)
	}
	ttl, err := c.TTL(ctx, key).Result()
	if err != nil || ttl <= 0 || ttl > AuthRequestTTL {
		t.Fatalf("ttl = %v, %v", ttl, err)
	}
	// GETDEL makes a code single-use.
	if v, err := c.GetDel(ctx, key).Result(); err != nil || v != "v" {
		t.Fatalf("getdel = %q, %v", v, err)
	}
	if err := c.Get(ctx, key).Err(); err == nil {
		t.Fatal("key still present after GETDEL")
	}
	if err := c.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	if n := len(c.Collectors()); n == 0 {
		t.Fatal("no collectors")
	}
}
