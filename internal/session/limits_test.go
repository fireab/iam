package session_test

import (
	"testing"

	"github.com/fireab/iam/internal/policy"
	"github.com/fireab/iam/internal/session"
)

// TestOnLimitMatchesPolicy: session keeps its own copy of the on_limit
// value (it cannot import policy); they must not drift.
func TestOnLimitMatchesPolicy(t *testing.T) {
	if session.OnLimitEvictOldest != policy.OnLimitEvictOldest {
		t.Fatalf("session.OnLimitEvictOldest = %q, policy says %q", session.OnLimitEvictOldest, policy.OnLimitEvictOldest)
	}
}
