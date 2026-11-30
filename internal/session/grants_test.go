package session

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestRefreshTokenFormat(t *testing.T) {
	tenant := uuid.New()
	a, b := newRefresh(tenant), newRefresh(tenant)
	if a == b || !strings.HasPrefix(a, "rt1.") || len(strings.Split(a, ".")[2]) != 43 {
		t.Fatalf("tokens %q %q", a, b)
	}
	if got, ok := parseRefresh(a); !ok || got != tenant {
		t.Fatalf("parse = %v %v", got, ok)
	}
	// Malformed tokens are refused before any database work.
	s := &Store{}
	for _, bad := range []string{"", "rt1", "rt2." + strings.SplitN(a, ".", 2)[1], "rt1.!!!.x", "rt1.AAAA." + strings.Repeat("a", 43), a + "x"} {
		if _, err := s.LookupRefresh(context.Background(), bad); !errors.Is(err, ErrInvalidRefresh) {
			t.Errorf("LookupRefresh(%q) = %v", bad, err)
		}
	}
}
