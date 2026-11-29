package identity

import (
	"strings"
	"testing"
)

func TestNormalizeEmail(t *testing.T) {
	good := map[string]string{
		"ana@example.com":           "ana@example.com",
		"  Ana.Bekele@Example.COM ": "ana.bekele@example.com",
		"a+tag@sub.example.et":      "a+tag@sub.example.et",
	}
	for in, want := range good {
		if got, err := NormalizeEmail(in); err != nil || got != want {
			t.Errorf("NormalizeEmail(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	bad := []string{
		"", "ana", "@example.com", "ana@", "Ana <ana@example.com>", "<ana@example.com>",
		"ana@example.com, bob@example.com", "ana @example.com", "ana@example.com\r\nBcc: x@y.z",
		"ana@.example.com", "ana@example.com.", "ana@[127.0.0.1]", "a@b@c.com", "\"a b\"@example.com",
		strings.Repeat("a", 250) + "@x.com", "ana@exa\xffmple.com",
	}
	for _, in := range bad {
		if got, err := NormalizeEmail(in); err == nil {
			t.Errorf("NormalizeEmail(%q) = %q, want an error", in, got)
		}
	}
}
