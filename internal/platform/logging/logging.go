// Package logging builds the process logger: log/slog, JSON in production,
// with a redaction layer so tokens, codes, passwords and OTPs never reach the
// logs (docs/11-operations.md §6, docs/08-security.md).
package logging

import (
	"fmt"
	"io"
	"log/slog"
	"strings"
)

const redacted = "[REDACTED]"

// sensitiveFragments redact an attribute when its key contains them anywhere,
// compared case-insensitively with separators (_ - .) removed, so
// "refresh_token", "Authorization", "clientSecret" and "api-key" all match.
var sensitiveFragments = []string{
	"password", "passwd", "secret", "token", "authorization", "cookie",
	"assertion", "privatekey", "apikey", "masterkey", "credential",
}

// sensitiveWords redact only as a whole word of the key (split on _ - .),
// because as fragments they would hit unrelated keys ("pin" in "mapping").
// "otp", "otp_code" and "auth.code" match; known harmless "...code" keys are
// exempted below.
var sensitiveWords = map[string]bool{
	"otp": true, "pin": true, "code": true, "pwd": true,
}

// harmlessCodeKeys are common keys ending in "code" that are never secrets.
var harmlessCodeKeys = map[string]bool{
	"status_code": true, "statuscode": true, "http.status_code": true,
	"http.response.status_code": true, "error_code": true, "country_code": true,
}

// New returns a logger writing to w in the given format ("json" or "text")
// at the given level ("debug", "info", "warn", "error").
func New(w io.Writer, format, level string) (*slog.Logger, error) {
	var lvl slog.Level
	if err := lvl.UnmarshalText([]byte(level)); err != nil {
		return nil, fmt.Errorf("log level: %w", err)
	}
	opts := &slog.HandlerOptions{Level: lvl, ReplaceAttr: redact}

	var h slog.Handler
	switch format {
	case "json":
		h = slog.NewJSONHandler(w, opts)
	case "text":
		h = slog.NewTextHandler(w, opts)
	default:
		return nil, fmt.Errorf("log format must be json or text, got %q", format)
	}
	return slog.New(h), nil
}

// redact replaces the value of any attribute whose key looks sensitive.
// Groups are left alone so their members are checked one by one.
func redact(_ []string, a slog.Attr) slog.Attr {
	if a.Value.Kind() == slog.KindGroup {
		return a
	}
	if isSensitive(a.Key) {
		return slog.String(a.Key, redacted)
	}
	return a
}

func isSensitive(key string) bool {
	k := strings.ToLower(key)
	if harmlessCodeKeys[k] {
		return false
	}
	compact := strings.NewReplacer("_", "", "-", "", ".", "").Replace(k)
	for _, s := range sensitiveFragments {
		if strings.Contains(compact, s) {
			return true
		}
	}
	for _, w := range strings.FieldsFunc(k, func(r rune) bool { return r == '_' || r == '-' || r == '.' }) {
		if sensitiveWords[w] {
			return true
		}
	}
	return false
}
