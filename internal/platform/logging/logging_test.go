package logging

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

func TestNewRejectsBadInput(t *testing.T) {
	if _, err := New(&bytes.Buffer{}, "xml", "info"); err == nil {
		t.Error("want error for unknown format")
	}
	if _, err := New(&bytes.Buffer{}, "json", "loud"); err == nil {
		t.Error("want error for unknown level")
	}
}

func TestJSONOutputAndLevel(t *testing.T) {
	var buf bytes.Buffer
	logger, err := New(&buf, "json", "warn")
	if err != nil {
		t.Fatal(err)
	}
	logger.Info("hidden")
	logger.Warn("shown", "tenant_id", "t-1")

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("got %d lines, want 1 (info must be filtered at warn level): %q", len(lines), buf.String())
	}
	var entry map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &entry); err != nil {
		t.Fatalf("output is not JSON: %v", err)
	}
	if entry["msg"] != "shown" || entry["tenant_id"] != "t-1" {
		t.Errorf("unexpected entry %v", entry)
	}
}

func TestRedaction(t *testing.T) {
	var buf bytes.Buffer
	logger, err := New(&buf, "json", "debug")
	if err != nil {
		t.Fatal(err)
	}
	logger.Info("login",
		"password", "hunter2",
		"refresh_token", "rt-abc",
		"Authorization", "Bearer xyz",
		"client_secret", "cs-123",
		"otp", "123456",
		"auth.code", "code-789",
		"status_code", 200,
		"tenant_id", "t-1",
	)
	logger.WithGroup("req").Info("nested", "id_token", "eyJ-leak")

	out := buf.String()
	for _, leaked := range []string{"hunter2", "rt-abc", "Bearer xyz", "cs-123", "123456", "code-789", "eyJ-leak"} {
		if strings.Contains(out, leaked) {
			t.Errorf("secret %q leaked: %s", leaked, out)
		}
	}
	for _, kept := range []string{`"status_code":200`, `"tenant_id":"t-1"`} {
		if !strings.Contains(out, kept) {
			t.Errorf("harmless attribute %s was redacted or dropped: %s", kept, out)
		}
	}
}

func TestIsSensitive(t *testing.T) {
	sensitive := []string{"password", "new_password", "accessToken", "Cookie", "otp_code", "code", "pin", "private_key", "MasterKey", "api-key"}
	harmless := []string{"status_code", "tenant_id", "mapping", "account_id", "country_code", "duration_ms", "passkey_count", "issuer"}
	for _, k := range sensitive {
		if !isSensitive(k) {
			t.Errorf("isSensitive(%q) = false, want true", k)
		}
	}
	for _, k := range harmless {
		if isSensitive(k) {
			t.Errorf("isSensitive(%q) = true, want false", k)
		}
	}
}

func TestRedactsStructuredValuesAndText(t *testing.T) {
	var buf bytes.Buffer
	logger, err := New(&buf, "json", "debug")
	if err != nil {
		t.Fatal(err)
	}
	h := http.Header{}
	h.Set("Authorization", "Bearer hdr-leak")
	h.Set("Cookie", "__Host-iam_session=cookie-leak")
	h.Set("Accept", "text/html")

	dsnErr := fmt.Errorf("connect: failed to connect to postgres://iam:dsn-leak@db:5432/iam: refused")
	logger.Info("request", "headers", h)
	logger.Error("db connect", "err", dsnErr)
	logger.Info("callback", "url", "https://app.example.com/cb?code=qcode-leak&state=st-leak&x=1")
	logger.Info("auth header was Bearer msg-leak and token=msgtok-leak")
	logger.Info("form", "body", map[string]string{"username": "alice", "password": "map-leak"})
	logger.Info("nested", "data", map[string]any{"client_secret": "any-leak", "n": 1})
	logger.Info("creds", "recovery_codes", "rc-leak", "sms_creds", "sms-leak", "totp_seed", "seed-leak", "session_id", "sid-leak", "dsn", "dsnkey-leak")

	out := buf.String()
	for _, leaked := range []string{"hdr-leak", "cookie-leak", "dsn-leak", "qcode-leak", "st-leak", "msg-leak", "msgtok-leak", "map-leak", "any-leak", "rc-leak", "sms-leak", "seed-leak", "sid-leak", "dsnkey-leak"} {
		if strings.Contains(out, leaked) {
			t.Errorf("secret %q leaked:\n%s", leaked, out)
		}
	}
	for _, kept := range []string{"text/html", "alice", "x=1", "db:5432"} {
		if !strings.Contains(out, kept) {
			t.Errorf("harmless value %q was lost:\n%s", kept, out)
		}
	}
}

func TestTraceIDsInLogs(t *testing.T) {
	var buf bytes.Buffer
	logger, err := New(&buf, "json", "info")
	if err != nil {
		t.Fatal(err)
	}
	tp := sdktrace.NewTracerProvider()
	ctx, span := tp.Tracer("test").Start(context.Background(), "op")
	logger.InfoContext(ctx, "inside span")
	span.End()
	logger.Info("outside span")

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	want := span.SpanContext().TraceID().String()
	if !strings.Contains(lines[0], `"trace_id":"`+want+`"`) || !strings.Contains(lines[0], `"span_id":"`) {
		t.Errorf("line inside span lacks trace ids: %s", lines[0])
	}
	if strings.Contains(lines[1], "trace_id") {
		t.Errorf("line outside span has trace ids: %s", lines[1])
	}
}
