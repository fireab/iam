package iamtest

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"time"
)

// ---- webhooks --------------------------------------------------------------

// WebhookDefect is one way a webhook delivery can be wrong.
type WebhookDefect string

// The webhook defects a receiver must refuse (docs/13 §9).
const (
	WebhookWrongSecret   WebhookDefect = "wrong_secret"    // signed with another secret
	WebhookStale         WebhookDefect = "stale"           // a timestamp six minutes old
	WebhookFuture        WebhookDefect = "future"          // a timestamp six minutes ahead
	WebhookTamperedBody  WebhookDefect = "tampered_body"   // the body changed after signing
	WebhookSignatureV2   WebhookDefect = "signature_v2"    // a v2= signature
	WebhookNoSignature   WebhookDefect = "no_signature"    // no X-IAM-Signature header
	WebhookFreshIDHeader WebhookDefect = "fresh_id_header" // a signed delivery replayed under a new event ID header
)

type webhookSpec struct {
	id, typ, tenant string
	data            any
	at              time.Time
	url             string
}

// WebhookOption changes a webhook delivery from the defaults.
type WebhookOption func(*webhookSpec)

// WebhookType sets the event type (default membership.created).
func WebhookType(t string) WebhookOption { return func(s *webhookSpec) { s.typ = t } }

// WebhookID sets the event ID, "evt_…" (default evt_iamtest).
func WebhookID(id string) WebhookOption { return func(s *webhookSpec) { s.id = id } }

// WebhookTenant sets the envelope's tenant_id (default TenantA).
func WebhookTenant(id string) WebhookOption { return func(s *webhookSpec) { s.tenant = id } }

// WebhookData sets the envelope's data.
func WebhookData(v any) WebhookOption { return func(s *webhookSpec) { s.data = v } }

// WebhookTime sets the timestamp the delivery is signed at (default now).
func WebhookTime(t time.Time) WebhookOption { return func(s *webhookSpec) { s.at = t } }

// WebhookURL sets the request URL (default /hooks).
func WebhookURL(u string) WebhookOption { return func(s *webhookSpec) { s.url = u } }

func newWebhookSpec(opts []WebhookOption) *webhookSpec {
	s := &webhookSpec{id: "evt_iamtest", typ: "membership.created", tenant: TenantA, data: map[string]any{"membership_id": "mem_iamtest"}, at: time.Now(), url: "/hooks"}
	for _, o := range opts {
		o(s)
	}
	return s
}

func envelope(s *webhookSpec) string {
	b, err := json.Marshal(map[string]any{
		"id": s.id, "type": s.typ, "tenant_id": s.tenant, "occurred_at": s.at.UTC().Format(time.RFC3339), "data": s.data,
	})
	if err != nil {
		panic(fmt.Sprintf("iamtest: %v", err))
	}
	return string(b)
}

// sign is the IAM's signature: "v1=" and hex of HMAC-SHA256(secret,
// timestamp + "." + body).
func sign(secret, ts, body string) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(ts + "." + body))
	return "v1=" + hex.EncodeToString(m.Sum(nil))
}

// SignedWebhook returns a POST request that is a good webhook delivery:
// the envelope the IAM sends, signed with secret (the whole "whsec_…" text).
func SignedWebhook(secret string, opts ...WebhookOption) *http.Request {
	s := newWebhookSpec(opts)
	body := envelope(s)
	ts := strconv.FormatInt(s.at.Unix(), 10)
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, s.url, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-IAM-Event-Id", s.id)
	req.Header.Set("X-IAM-Event-Type", s.typ)
	req.Header.Set("X-IAM-Timestamp", ts)
	req.Header.Set("X-IAM-Signature", sign(secret, ts, body))
	return req
}

// BadWebhook returns a delivery with exactly one defect.
func BadWebhook(secret string, d WebhookDefect, opts ...WebhookOption) *http.Request {
	s := newWebhookSpec(opts)
	switch d {
	case WebhookWrongSecret:
		return SignedWebhook("whsec_not-the-secret", opts...)
	case WebhookStale: // relative to the delivery's own time (WebhookTime), now by default
		return SignedWebhook(secret, append(opts, WebhookTime(s.at.Add(-6*time.Minute)))...)
	case WebhookFuture:
		return SignedWebhook(secret, append(opts, WebhookTime(s.at.Add(6*time.Minute)))...)
	case WebhookTamperedBody:
		req := SignedWebhook(secret, opts...)
		other := TenantB // the signed envelope's Tenant is swapped for another one
		if s.tenant == TenantB {
			other = TenantA
		}
		body := strings.Replace(envelope(s), s.tenant, other, 1)
		req.Body = io.NopCloser(strings.NewReader(body))
		req.ContentLength = int64(len(body))
		return req
	case WebhookSignatureV2:
		req := SignedWebhook(secret, opts...)
		req.Header.Set("X-IAM-Signature", "v2="+strings.TrimPrefix(req.Header.Get("X-IAM-Signature"), "v1="))
		return req
	case WebhookNoSignature:
		req := SignedWebhook(secret, opts...)
		req.Header.Del("X-IAM-Signature")
		return req
	case WebhookFreshIDHeader:
		req := SignedWebhook(secret, opts...)
		req.Header.Set("X-IAM-Event-Id", "evt_replayed_under_a_new_id")
		return req
	}
	panic(fmt.Sprintf("iamtest: unknown webhook defect %q", string(d)))
}

// ---- back-channel logout -----------------------------------------------------

// LogoutDefect is one way a logout token can be wrong.
type LogoutDefect string

// The logout token defects a receiver must refuse (docs/13 §8.2).
const (
	LogoutWrongTyp      LogoutDefect = "wrong_typ"      // typ JWT, as an ID token
	LogoutWrongAudience LogoutDefect = "wrong_audience" // aud is another application
	LogoutWrongIssuer   LogoutDefect = "wrong_issuer"
	LogoutHasNonce      LogoutDefect = "has_nonce"     // a nonce, which a logout token never has
	LogoutNoEvents      LogoutDefect = "no_events"     // no events claim
	LogoutWrongEvent    LogoutDefect = "wrong_event"   // another event
	LogoutNoSession     LogoutDefect = "no_session"    // no sid
	LogoutNoJTI         LogoutDefect = "no_jti"        // no jti
	LogoutExpired       LogoutDefect = "expired"       // exp five minutes ago
	LogoutIssuedAhead   LogoutDefect = "issued_ahead"  // iat five minutes ahead
	LogoutBadSignature  LogoutDefect = "bad_signature" // signed by an unpublished key
)

// LogoutOption changes a logout token from the defaults.
type LogoutOption func(claims map[string]any)

// LogoutSession sets sid (default SessionID).
func LogoutSession(sid string) LogoutOption { return func(c map[string]any) { c["sid"] = sid } }

// LogoutSubject sets sub (default Account).
func LogoutSubject(sub string) LogoutOption { return func(c map[string]any) { c["sub"] = sub } }

// LogoutJTI sets jti.
func LogoutJTI(jti string) LogoutOption { return func(c map[string]any) { c["jti"] = jti } }

func (m *Minter) logoutClaims(clientID string, opts []LogoutOption) map[string]any {
	now := m.now()
	c := map[string]any{
		"iss": m.Issuer(), "aud": clientID, "sub": Account, "sid": SessionID, "jti": nextJTI("iamtest-logout"),
		"iat": now.Unix(), "exp": now.Add(2 * time.Minute).Unix(),
		"events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}},
	}
	for _, o := range opts {
		o(c)
	}
	return c
}

// LogoutToken returns a good logout token for the application registered as
// clientID: what the IAM POSTs to a backchannel_logout_uri.
func (m *Minter) LogoutToken(clientID string, opts ...LogoutOption) string {
	m.mu.Lock()
	kid, key := m.signKid, m.signKey
	m.mu.Unlock()
	return es256(kid, key, "logout+jwt", m.logoutClaims(clientID, opts))
}

// BadLogoutToken returns a logout token with exactly one defect.
func (m *Minter) BadLogoutToken(d LogoutDefect, clientID string, opts ...LogoutOption) string {
	m.mu.Lock()
	kid, key, outsider := m.signKid, m.signKey, m.outsider
	m.mu.Unlock()
	c := m.logoutClaims(clientID, opts)
	now := m.now()
	typ, signer := "logout+jwt", key
	switch d {
	case LogoutWrongTyp:
		typ = "JWT"
	case LogoutWrongAudience:
		c["aud"] = "another-app"
	case LogoutWrongIssuer:
		c["iss"] = "https://evil.example.test"
	case LogoutHasNonce:
		c["nonce"] = "n"
	case LogoutNoEvents:
		delete(c, "events")
	case LogoutWrongEvent:
		c["events"] = map[string]any{"http://example.com/other": map[string]any{}}
	case LogoutNoSession:
		delete(c, "sid")
	case LogoutNoJTI:
		delete(c, "jti")
	case LogoutExpired:
		c["exp"] = now.Add(-5 * time.Minute).Unix()
	case LogoutIssuedAhead:
		c["iat"] = now.Add(5 * time.Minute).Unix()
	case LogoutBadSignature:
		signer = outsider
	default:
		panic(fmt.Sprintf("iamtest: unknown logout defect %q", string(d)))
	}
	return es256(kid, signer, typ, c)
}
