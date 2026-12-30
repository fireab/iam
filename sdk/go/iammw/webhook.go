package iammw

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Webhook errors. A receiver answers any of them with 400 or 401 and does
// not process the request.
var (
	// ErrWebhookMalformed: a header is missing or unreadable, the body is too
	// large or not an envelope, or the event ID or type header differs from
	// the signed body's.
	ErrWebhookMalformed = errors.New("iammw: webhook request is malformed")
	// ErrWebhookSignature: the signature does not match, or is not a v1 one.
	ErrWebhookSignature = errors.New("iammw: webhook signature does not match")
	// ErrWebhookTimestamp: the timestamp is more than the tolerance (5 minutes)
	// from the receiver's clock, in either direction.
	ErrWebhookTimestamp = errors.New("iammw: webhook timestamp is outside the allowed window")
)

const (
	defaultWebhookTolerance = 5 * time.Minute
	defaultWebhookMaxBody   = 1 << 20
)

// WebhookEvent is a verified webhook delivery.
type WebhookEvent struct {
	ID        string    // X-IAM-Event-Id: deduplicate on it, for at least 72 hours
	Type      string    // X-IAM-Event-Type
	Timestamp time.Time // X-IAM-Timestamp
	Body      []byte    // the raw body, as signed
}

// WebhookBody is the envelope every delivery has (docs/03 §9).
type WebhookBody struct {
	ID         string          `json:"id"`
	Type       string          `json:"type"`
	TenantID   string          `json:"tenant_id"`
	OccurredAt time.Time       `json:"occurred_at"`
	Data       json.RawMessage `json:"data"`
}

// Payload decodes the envelope. Treat it as data; compare its TenantID with
// the Tenant of the endpoint that received it (docs/13 §9.5).
func (e *WebhookEvent) Payload() (WebhookBody, error) {
	var b WebhookBody
	err := json.Unmarshal(e.Body, &b)
	return b, err
}

// WebhookOption changes how [VerifyWebhook] works.
type WebhookOption func(*webhookConfig)

type webhookConfig struct {
	tolerance time.Duration
	maxBody   int64
	clock     func() time.Time
}

// WithWebhookTolerance sets the window around the receiver's clock
// (default 5 minutes, the most the contract allows).
func WithWebhookTolerance(d time.Duration) WebhookOption {
	return func(c *webhookConfig) { c.tolerance = d }
}

// WithWebhookMaxBody limits the body size (default 1 MiB).
func WithWebhookMaxBody(n int64) WebhookOption { return func(c *webhookConfig) { c.maxBody = n } }

// WithWebhookClock sets the receiver's clock (for tests).
func WithWebhookClock(f func() time.Time) WebhookOption {
	return func(c *webhookConfig) { c.clock = f }
}

// VerifyWebhook verifies a webhook delivery (docs/13 §9): it reads the raw
// body, checks X-IAM-Signature = "v1=" + hex(HMAC-SHA256(secret,
// X-IAM-Timestamp + "." + body)) in constant time, and the timestamp window.
// secret is the whole text shown at registration, "whsec_" included. The
// body is put back, so the handler can read it again. Deduplicating on
// [WebhookEvent.ID] is the caller's job (see [Deduper]).
func VerifyWebhook(secret string, r *http.Request, opts ...WebhookOption) (*WebhookEvent, error) {
	cfg := webhookConfig{tolerance: defaultWebhookTolerance, maxBody: defaultWebhookMaxBody, clock: time.Now}
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.tolerance > defaultWebhookTolerance || cfg.tolerance <= 0 {
		cfg.tolerance = defaultWebhookTolerance
	}
	if cfg.maxBody <= 0 {
		cfg.maxBody = defaultWebhookMaxBody
	}
	if secret == "" {
		return nil, ErrWebhookSignature
	}
	id, typ := r.Header.Get("X-IAM-Event-Id"), r.Header.Get("X-IAM-Event-Type")
	tsRaw, sigRaw := r.Header.Get("X-IAM-Timestamp"), r.Header.Get("X-IAM-Signature")
	if id == "" || typ == "" || tsRaw == "" || sigRaw == "" {
		return nil, ErrWebhookMalformed
	}
	secs, err := strconv.ParseInt(tsRaw, 10, 64)
	if err != nil {
		return nil, ErrWebhookMalformed
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, cfg.maxBody+1))
	if err != nil || int64(len(body)) > cfg.maxBody {
		return nil, ErrWebhookMalformed
	}
	r.Body = io.NopCloser(bytes.NewReader(body))

	// Exactly one signature, of version v1; no other version is accepted.
	hexSig, ok := strings.CutPrefix(sigRaw, "v1=")
	if !ok || strings.ContainsAny(hexSig, ", ") {
		return nil, ErrWebhookSignature
	}
	got, err := hex.DecodeString(hexSig)
	if err != nil {
		return nil, ErrWebhookSignature
	}
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(tsRaw))
	m.Write([]byte("."))
	m.Write(body)
	if !hmac.Equal(got, m.Sum(nil)) {
		return nil, ErrWebhookSignature
	}
	ts := time.Unix(secs, 0)
	if d := cfg.clock().Sub(ts); d > cfg.tolerance || d < -cfg.tolerance {
		return nil, ErrWebhookTimestamp
	}
	// The ID and type headers are not signed; the body is. Whoever captured
	// one delivery could replay it with a fresh X-IAM-Event-Id and slip past a
	// deduplication keyed on it. So the headers must agree with the signed
	// envelope, and the values returned are the signed ones.
	var env struct {
		ID   string `json:"id"`
		Type string `json:"type"`
	}
	if json.Unmarshal(body, &env) != nil || env.ID == "" || env.ID != id || env.Type != typ {
		return nil, ErrWebhookMalformed
	}
	return &WebhookEvent{ID: env.ID, Type: env.Type, Timestamp: ts, Body: body}, nil
}
