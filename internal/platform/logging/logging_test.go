package logging

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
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
	harmless := []string{"status_code", "tenant_id", "mapping", "account_id", "country_code", "duration_ms"}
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
