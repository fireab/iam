package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// The request bodies used when the configuration gives none.
const (
	DefaultEmailBody = `{"from": "{from}", "to": ["{to}"], "subject": "{subject}", "text": "{text}"}`
	DefaultSMSBody   = `{"from": "{from}", "to": "{to}", "text": "{text}"}`
	defaultAuth      = "Authorization: Bearer {key}"
)

// HTTPConfig configures the HTTP adapter for a transactional email API or
// an SMS gateway: one JSON POST per message.
type HTTPConfig struct {
	// URL is the provider's send endpoint: https, or http if AllowPlaintext.
	URL string
	// Key is the API key.
	Key string
	// Auth is the header that carries it, with {key} in it. Default
	// "Authorization: Bearer {key}".
	Auth string
	// From is the sender: an address, a phone number or a sender name.
	From string
	// Body is the JSON request body. In its string values {from}, {to},
	// {subject} and {text} stand for the message, so a provider with other
	// field names needs configuration only.
	Body string
	// AllowPlaintext permits an http URL. Only for dev.
	AllowPlaintext bool
	// Timeout bounds one delivery. Default 10 s.
	Timeout time.Duration
}

// HTTP sends email or SMS through a provider's HTTP API. Any 2xx answer
// means accepted.
type HTTP struct {
	url, from        string
	header, headerIs string
	body             any
	client           *http.Client
}

// NewHTTP validates cfg and returns the adapter. Errors never include the
// key.
func NewHTTP(cfg HTTPConfig) (*HTTP, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "https" && (u.Scheme != "http" || !cfg.AllowPlaintext)) {
		return nil, errors.New("notify: provider URL must be an absolute https URL without user information")
	}
	if cfg.Auth == "" {
		cfg.Auth = defaultAuth
	}
	name, value, ok := strings.Cut(cfg.Auth, ":")
	if !ok || strings.TrimSpace(name) == "" || !strings.Contains(value, "{key}") || strings.ContainsAny(cfg.Auth+cfg.Key, "\r\n") {
		return nil, errors.New(`notify: provider auth must be a header such as "Authorization: Bearer {key}"`)
	}
	h := &HTTP{url: cfg.URL, from: cfg.From, header: strings.TrimSpace(name),
		headerIs: strings.ReplaceAll(strings.TrimSpace(value), "{key}", cfg.Key)}
	if err := json.Unmarshal([]byte(cfg.Body), &h.body); err != nil {
		return nil, errors.New("notify: provider body must be JSON")
	}
	if !strings.Contains(cfg.Body, "{to}") || !strings.Contains(cfg.Body, "{text}") {
		return nil, errors.New("notify: provider body must use {to} and {text}")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	h.client = &http.Client{Timeout: cfg.Timeout,
		// A redirect would carry the message, and maybe the key, elsewhere.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return h, nil
}

// SendEmail implements EmailSender.
func (h *HTTP) SendEmail(ctx context.Context, e Email) error {
	return h.send(ctx, e.To, e.Subject, e.Text)
}

// SendSMS implements SMSSender.
func (h *HTTP) SendSMS(ctx context.Context, m SMS) error { return h.send(ctx, m.To, "", m.Text) }

func (h *HTTP) send(ctx context.Context, to, subject, text string) error {
	// One pass: a placeholder inside a value is not replaced again.
	r := strings.NewReplacer("{from}", h.from, "{to}", to, "{subject}", subject, "{text}", text)
	b, err := json.Marshal(fill(h.body, r))
	if err != nil {
		return fmt.Errorf("notify: provider body: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.url, bytes.NewReader(b))
	if err != nil {
		return errors.New("notify: provider request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(h.header, h.headerIs)
	resp, err := h.client.Do(req)
	if err != nil {
		return fmt.Errorf("notify: provider: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10)) // reuse the connection
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		// The answer's body may repeat the recipient or the text: not logged.
		return fmt.Errorf("notify: provider answered %d", resp.StatusCode)
	}
	return nil
}

// fill copies a JSON value with the placeholders of its strings replaced.
func fill(v any, r *strings.Replacer) any {
	switch v := v.(type) {
	case string:
		return r.Replace(v)
	case []any:
		out := make([]any, len(v))
		for i, e := range v {
			out[i] = fill(e, r)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, e := range v {
			out[k] = fill(e, r)
		}
		return out
	default:
		return v
	}
}

// SMSSink is the development SMS gateway: it emails each SMS to
// <digits>@sms.invalid, so Mailpit shows them next to the email. Never
// configure it outside dev.
type SMSSink struct{ Email EmailSender }

// SendSMS implements SMSSender.
func (s SMSSink) SendSMS(ctx context.Context, m SMS) error {
	return s.Email.SendEmail(ctx, Email{To: strings.TrimPrefix(m.To, "+") + "@sms.invalid", Subject: "SMS to " + m.To, Text: m.Text})
}
