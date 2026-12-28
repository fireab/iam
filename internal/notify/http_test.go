package notify

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/fireab/iam/internal/session"
)

func TestHTTPAdapter(t *testing.T) {
	var got struct {
		body   map[string]any
		header http.Header
	}
	status := http.StatusAccepted
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.header, got.body = r.Header, nil
		_ = json.NewDecoder(r.Body).Decode(&got.body)
		if status == http.StatusFound {
			w.Header().Set("Location", "/elsewhere")
		}
		w.WriteHeader(status)
	}))
	defer srv.Close()
	ctx := context.Background()

	// A provider with its own field names and header, by configuration only.
	h, err := NewHTTP(HTTPConfig{URL: srv.URL, Key: "s3cret", Auth: "X-Api-Key: {key}", From: "IAM", AllowPlaintext: true,
		Body: `{"sender": "{from}", "messages": [{"msisdn": "{to}", "message": "{text}"}], "flash": false}`})
	if err != nil {
		t.Fatal(err)
	}
	// Quotes and placeholders in a value stay text.
	text := `code "1" {to}` + "\n"
	if err := h.SendSMS(ctx, SMS{To: "+251911234567", Text: text}); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"sender": "IAM", "flash": false, "messages": []any{map[string]any{"msisdn": "+251911234567", "message": text}}}
	if !reflect.DeepEqual(got.body, want) || got.header.Get("X-Api-Key") != "s3cret" || got.header.Get("Authorization") != "" {
		t.Errorf("request = %v %v", got.body, got.header)
	}

	e, err := NewHTTP(HTTPConfig{URL: srv.URL, Key: "s3cret", From: "a@b.c", Body: DefaultEmailBody, AllowPlaintext: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.SendEmail(ctx, Email{To: "ana@example.com", Subject: "S", Text: "T"}); err != nil {
		t.Fatal(err)
	}
	if got.body["subject"] != "S" || got.header.Get("Authorization") != "Bearer s3cret" {
		t.Errorf("email request = %v %v", got.body, got.header)
	}

	for _, status = range []int{http.StatusFound, http.StatusUnauthorized, http.StatusInternalServerError} {
		if err := h.SendSMS(ctx, SMS{To: "+251911234567", Text: "x"}); err == nil || strings.Contains(err.Error(), "+251") {
			t.Errorf("status %d: %v", status, err)
		}
	}
}

// TestEveryNoticeHasTexts, in every language and channel, and each filled in.
func TestEveryNoticeHasTexts(t *testing.T) {
	kinds := map[Kind]any{
		KindReset:      CodeData{Code: "04213312", Minutes: 15},
		KindInvitation: InvitationData{Tenant: "Acme", URL: "https://iam.test/invite/x", Expires: "2026-12-31 10:00 UTC"},
	}
	for _, n := range session.Notices {
		kinds[NoticeKind(n)] = NoticeData{Reason: "R", Tenant: "Acme"}
	}
	for kind, data := range kinds {
		for _, locale := range []string{"en", "am"} {
			for _, ch := range []Channel{ChannelEmail, ChannelSMS} {
				m, ok := DefaultIn(kind, ch, locale)
				if !ok {
					t.Errorf("no %s %s text in %s", kind, ch, locale)
					continue
				}
				if _, body, err := m.Render(data); err != nil || body == "" {
					t.Errorf("%s %s %s: %v", kind, ch, locale, err)
				}
			}
		}
	}
}

func TestHTTPAdapterRefusesBadConfig(t *testing.T) {
	ok := HTTPConfig{URL: "https://sms.example.com/send", Key: "s3cret", Body: DefaultSMSBody}
	if _, err := NewHTTP(ok); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*HTTPConfig){
		"http":           func(c *HTTPConfig) { c.URL = "http://sms.example.com" },
		"credentials":    func(c *HTTPConfig) { c.URL = "https://u:s3cret@sms.example.com" },
		"no URL":         func(c *HTTPConfig) { c.URL = "" },
		"not JSON":       func(c *HTTPConfig) { c.Body = "to={to}&text={text}" },
		"no text":        func(c *HTTPConfig) { c.Body = `{"to": "{to}"}` },
		"no key in auth": func(c *HTTPConfig) { c.Auth = "Authorization: Bearer" },
		"line break":     func(c *HTTPConfig) { c.Key = "s3cret\r\nX: y" },
	} {
		cfg := ok
		change(&cfg)
		if _, err := NewHTTP(cfg); err == nil || strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestTemplates(t *testing.T) {
	data := CodeData{Code: "042133", Minutes: 10}
	for _, locale := range []string{"en", "am", "am-ET"} {
		for _, ch := range []Channel{ChannelEmail, ChannelSMS} {
			m, err := Default(KindCode, ch, locale)
			if err != nil {
				t.Fatal(err)
			}
			subject, body, err := m.Render(data)
			if err != nil || !strings.Contains(body, "042133") || !strings.Contains(body, "10") || strings.Contains(subject, "042133") || (subject != "") != (ch == ChannelEmail) {
				t.Errorf("%s %s: %q %q %v", locale, ch, subject, body, err)
			}
			if am := strings.ContainsRune(body, 'ኮ'); am != strings.HasPrefix(locale, "am") {
				t.Errorf("%s %s is in the wrong language: %q", locale, ch, body)
			}
			// One SMS segment: 160 GSM characters, or 70 in Amharic.
			if n := len([]rune(body)); ch == ChannelSMS && (n > 160 || (locale != "en" && n > 70)) {
				t.Errorf("%s SMS is %d characters", locale, n)
			}
		}
	}
	if m, _ := Default(KindCode, ChannelSMS, "fr"); !strings.Contains(m.Body, "code") {
		t.Errorf("fallback = %q", m.Body)
	}
	// A Tenant's text: placeholders only, never template code.
	for body, ok := range map[string]bool{
		"Acme: {{.Code}}": true, "{{.Code}} for {{ .Minutes }} min": true,
		"no code": false, "{{.Code}} {{.Secret}}": false, "{{range .Code}}x{{end}}": false,
		`{{define "x"}}{{template "x"}}{{end}}{{.Code}}`: false, "{{.Code | printf \"%s\"}}": false, "{{.Code": false,
	} {
		_, got, err := (Message{Body: body}).Render(data)
		if (err == nil) != ok || (ok && !strings.Contains(got, "042133")) {
			t.Errorf("%q = %q, %v", body, got, err)
		}
	}
}
