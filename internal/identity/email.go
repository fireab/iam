package identity

import (
	"errors"
	"net/mail"
	"strings"
	"unicode/utf8"
)

// ErrInvalidEmail is returned for a value that is not a plain email address.
var ErrInvalidEmail = errors.New("identity: invalid email address")

// maxEmailLen is the longest address SMTP can carry (RFC 5321 §4.5.3.1).
const maxEmailLen = 254

// NormalizeEmail returns the stored form of an email Identifier: trimmed and
// lowercased (docs/05 §2.1), so "Ana@Example.com" and "ana@example.com" are
// one Identifier. It accepts a bare address only: no display name, comments
// or angle brackets. Provider-specific rules (dots or "+tags" in Gmail) are
// not applied: they are different addresses for everyone else.
func NormalizeEmail(raw string) (string, error) {
	// Check UTF-8 first: ToLower would silently replace invalid bytes.
	if !utf8.ValidString(raw) {
		return "", ErrInvalidEmail
	}
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" || len(s) > maxEmailLen || strings.ContainsAny(s, " \t\r\n<>\"(),;") {
		return "", ErrInvalidEmail
	}
	addr, err := mail.ParseAddress(s)
	if err != nil || addr.Name != "" || addr.Address != s {
		return "", ErrInvalidEmail
	}
	local, domain, ok := strings.Cut(s, "@")
	if !ok || local == "" || domain == "" || strings.Contains(domain, "@") ||
		strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") || strings.HasPrefix(domain, "[") {
		return "", ErrInvalidEmail
	}
	return s, nil
}
