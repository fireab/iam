// Package logging builds the process logger: log/slog, JSON in production,
// with a redaction layer so tokens, codes, passwords and OTPs do not reach
// the logs (docs/11-operations.md §6, docs/08-security.md).
//
// Redaction is a safety net, not a licence: it catches sensitive attribute
// keys, header and map values, credentials embedded in URLs/DSNs and token or
// code query parameters (in messages, string values and errors). It cannot see
// inside arbitrary structs, so never log request bodies, credentials structs
// or whole requests; log the fields you need instead.
package logging

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strings"

	"go.opentelemetry.io/otel/trace"
)

// Redacted replaces every sensitive value.
const Redacted = "[REDACTED]"

// Formats and levels accepted by New.
var (
	formats = map[string]bool{"json": true, "text": true}
	levels  = map[string]bool{"debug": true, "info": true, "warn": true, "error": true}
)

// Check reports whether format and level are accepted by New. Config
// validation uses it so the valid sets live in one place.
func Check(format, level string) error {
	var errs []error
	if !formats[format] {
		errs = append(errs, fmt.Errorf("log format must be json or text, got %q", format))
	}
	if !levels[level] {
		errs = append(errs, fmt.Errorf("log level must be debug, info, warn or error, got %q", level))
	}
	return errors.Join(errs...)
}

// New returns a logger writing to w in the given format ("json" or "text")
// at the given level ("debug", "info", "warn", "error").
func New(w io.Writer, format, level string) (*slog.Logger, error) {
	if err := Check(format, level); err != nil {
		return nil, err
	}
	var lvl slog.Level
	if err := lvl.UnmarshalText([]byte(level)); err != nil {
		return nil, fmt.Errorf("log level: %w", err)
	}
	opts := &slog.HandlerOptions{Level: lvl, ReplaceAttr: redact}
	var h slog.Handler
	if format == "text" {
		h = slog.NewTextHandler(w, opts)
	} else {
		h = slog.NewJSONHandler(w, opts)
	}
	return slog.New(traceHandler{h}), nil
}

// traceHandler adds trace_id and span_id to records logged with a context
// that carries a span, so log lines can be joined to traces.
type traceHandler struct{ slog.Handler }

func (h traceHandler) Handle(ctx context.Context, r slog.Record) error {
	if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
		r.AddAttrs(slog.String("trace_id", sc.TraceID().String()), slog.String("span_id", sc.SpanID().String()))
	}
	return h.Handler.Handle(ctx, r)
}

func (h traceHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return traceHandler{h.Handler.WithAttrs(attrs)}
}

func (h traceHandler) WithGroup(name string) slog.Handler {
	return traceHandler{h.Handler.WithGroup(name)}
}

// redact is the slog ReplaceAttr hook. It also runs for the built-in message
// attribute, so secrets embedded in messages are scrubbed too.
func redact(_ []string, a slog.Attr) slog.Attr {
	if a.Value.Kind() == slog.KindGroup {
		return a // members are visited one by one
	}
	if isSensitive(a.Key) {
		return slog.String(a.Key, Redacted)
	}
	switch a.Value.Kind() {
	case slog.KindString:
		return slog.String(a.Key, scrub(a.Value.String()))
	case slog.KindAny:
		return slog.Any(a.Key, redactValue(a.Value.Any()))
	default:
		return a
	}
}

// redactValue handles the structured values most likely to carry secrets.
func redactValue(v any) any {
	switch t := v.(type) {
	case error:
		return scrub(t.Error())
	case http.Header:
		return redactHeader(t)
	case map[string][]string:
		return redactHeader(t)
	case map[string]string:
		out := make(map[string]string, len(t))
		for k, val := range t {
			if isSensitive(k) {
				out[k] = Redacted
			} else {
				out[k] = scrub(val)
			}
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			if isSensitive(k) {
				out[k] = Redacted
			} else {
				out[k] = redactValue(val)
			}
		}
		return out
	case string:
		return scrub(t)
	case fmt.Stringer:
		return scrub(t.String())
	default:
		return v
	}
}

func redactHeader(h map[string][]string) map[string][]string {
	out := make(map[string][]string, len(h))
	for k, vals := range h {
		if isSensitive(k) {
			out[k] = []string{Redacted}
			continue
		}
		cp := make([]string, len(vals))
		for i, val := range vals {
			cp[i] = scrub(val)
		}
		out[k] = cp
	}
	return out
}

var (
	// userinfoRE matches credentials in URLs and DSNs: scheme://user:pass@host.
	userinfoRE = regexp.MustCompile(`(://[^/\s:@]*):[^@\s/]*@`)
	// queryRE matches sensitive query or form parameters.
	queryRE = regexp.MustCompile(`(?i)([?&;\s](?:code|token|access_token|refresh_token|id_token|password|client_secret|state|otp|client_assertion|logout_token)=)[^&\s"]+`)
	// bearerRE matches bearer/basic credentials written into text.
	bearerRE = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9\-._~+/]+=*`)
)

// Scrub removes credentials embedded in free text (URL userinfo, token and
// code parameters, bearer values). Use it before storing text that may
// contain them, such as errors from outbound calls.
func Scrub(s string) string { return scrub(s) }

// scrub removes credentials embedded in free text.
func scrub(s string) string {
	s = userinfoRE.ReplaceAllString(s, "$1:"+Redacted+"@")
	s = queryRE.ReplaceAllString(s, "${1}"+Redacted)
	s = bearerRE.ReplaceAllString(s, "$1 "+Redacted)
	return s
}

// sensitiveFragments redact an attribute when its key contains them anywhere,
// compared case-insensitively with separators (_ - .) removed, so
// "refresh_token", "Authorization", "clientSecret" and "api-key" all match.
var sensitiveFragments = []string{
	"password", "passwd", "passcode", "secret", "token", "authorization", "cookie",
	"assertion", "privatekey", "apikey", "masterkey", "signingkey", "hmackey",
	"credential", "creds", "totp", "dsn", "dburl", "databaseurl", "redisurl",
	"sessionid", "recoverycode",
}

// sensitiveWords redact only as a whole word of the key (split on _ - .),
// because as fragments they would hit unrelated keys ("pin" in "mapping",
// "pass" in "passkey_count").
var sensitiveWords = map[string]bool{
	"otp": true, "pin": true, "code": true, "codes": true, "pwd": true,
	"pass": true, "sid": true, "seed": true,
}

// harmlessCodeKeys are common keys with "code" in them that are never secrets.
var harmlessCodeKeys = map[string]bool{
	"status_code": true, "statuscode": true, "http.status_code": true,
	"http.response.status_code": true, "error_code": true, "country_code": true,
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
