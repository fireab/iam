// Package backchannel sends OIDC Back-Channel Logout 1.0 logout tokens
// (docs/04 F9, F10): when a Grant ends because its IAM Session ended or was
// cut off, the worker POSTs a signed logout_token to the Client's
// backchannel_logout_uri, retried by the outbox.
package backchannel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/events"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/platform/safehttp"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/token"
)

// Audit actions of deliveries, on the Grant's Tenant chain.
const (
	ActionSent   = "logout.backchannel_sent"
	ActionFailed = "logout.backchannel_failed"
)

// timeout bounds one delivery; the dispatcher's handler timeout is longer.
const timeout = 5 * time.Second

// SignerSource gives the active signing key (token.KeyStore). It is read
// for every delivery, so a rotated key is used at once.
type SignerSource interface {
	LoadSigner(ctx context.Context) (token.Signer, error)
}

// Sender delivers logout.backchannel events.
type Sender struct {
	pool   *db.Pool
	keys   SignerSource
	issuer string
	strict *http.Client // registered URLs: no private, loopback or link-local addresses
	dev    *http.Client // development Clients whose URI names loopback itself
	now    func() time.Time
}

// New returns a Sender signing with keys as issuer.
func New(pool *db.Pool, keys SignerSource, issuer string) *Sender {
	return &Sender{
		pool: pool, keys: keys, issuer: strings.TrimSuffix(issuer, "/"),
		strict: safehttp.NewClient(timeout, false), dev: safehttp.NewClient(timeout, true), now: time.Now,
	}
}

// Handle is the outbox handler for session.EventBackchannelLogout. A Client
// that is gone or has no backchannel_logout_uri is skipped. Otherwise the
// logout token is POSTed (form-encoded, §2.5); a 2xx answer is a delivery,
// anything else an error, so the outbox retries it with backoff. Both
// outcomes are audited, each in its own transaction: a failed handler's
// writes are discarded, and the dispatch transaction holds no audit lock
// a second transaction could wait on (docs/02 §3 notes this exception). If
// the audit of a delivery fails, the event is retried and the Client gets
// a second token (new jti, same sid); logout is idempotent for it.
func (s *Sender) Handle(ctx context.Context, tx pgx.Tx, d events.Delivery) error {
	var p session.BackchannelLogout
	if err := json.Unmarshal(d.Payload, &p); err != nil {
		return fmt.Errorf("backchannel: malformed event: %w", err)
	}
	if d.TenantID == nil {
		return errors.New("backchannel: event without a Tenant")
	}
	c, err := clients.LookupByID(ctx, tx, p.ClientRowID)
	if errors.Is(err, clients.ErrNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("backchannel: get client: %w", err)
	}
	if c.BackchannelLogoutURI == "" {
		return nil
	}
	status, err := s.send(ctx, c, p)
	details := map[string]any{"client_id": c.ClientID, "attempt": d.Attempt, "reason": p.Reason}
	if err != nil {
		details["error"] = err.Error()
		if status != 0 {
			details["status"] = status
		}
		if aerr := s.record(ctx, *d.TenantID, p, ActionFailed, audit.Failure, details); aerr != nil {
			return errors.Join(err, aerr)
		}
		return err
	}
	return s.record(ctx, *d.TenantID, p, ActionSent, audit.Success, details)
}

// send signs the logout token and POSTs it; it returns the HTTP status (0
// when there was no answer). Errors never contain the token.
func (s *Sender) send(ctx context.Context, c clients.Client, p session.BackchannelLogout) (int, error) {
	signer, err := s.keys.LoadSigner(ctx)
	if err != nil {
		return 0, fmt.Errorf("backchannel: signing key: %w", err)
	}
	tok, err := token.LogoutToken(ctx, signer, token.Logout{
		Issuer: s.issuer, ClientID: c.ClientID, Subject: identity.Subject(p.AccountID), SessionID: p.SessionID.String(),
	}, s.now())
	if err != nil {
		return 0, fmt.Errorf("backchannel: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BackchannelLogoutURI,
		strings.NewReader(url.Values{"logout_token": {tok}}.Encode()))
	if err != nil {
		return 0, fmt.Errorf("backchannel: request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	httpClient := s.strict
	if c.Development && safehttp.LoopbackHost(req.URL.Hostname()) {
		httpClient = s.dev
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return 0, fmt.Errorf("backchannel: post: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return resp.StatusCode, fmt.Errorf("backchannel: the Client answered %d", resp.StatusCode)
	}
	return resp.StatusCode, nil
}

func (s *Sender) record(ctx context.Context, tenantID uuid.UUID, p session.BackchannelLogout, action string, result audit.Result, details map[string]any) error {
	return s.pool.InTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		if _, err := audit.AppendBy(ctx, tx, audit.Actor{Type: audit.ActorSystem}, audit.Event{
			TenantID: &tenantID, Action: action, TargetType: "session", TargetID: &p.SessionID,
			SubjectAccountID: &p.AccountID, Result: result, Details: details,
		}); err != nil {
			return fmt.Errorf("backchannel: %w", err)
		}
		return nil
	})
}
