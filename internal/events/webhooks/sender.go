package webhooks

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/fireab/iam/internal/events"
	"github.com/fireab/iam/internal/platform/crypto"
	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/platform/db/dbgen"
	"github.com/fireab/iam/internal/platform/safehttp"
)

// FanOut is the outbox handler of the EventTypes: it writes one delivery for
// each enabled endpoint of the event's Tenant that subscribes to it. The
// Sender sends them. An event without a Tenant (of a Platform Client) goes
// to no one.
func FanOut(ctx context.Context, tx pgx.Tx, d events.Delivery) error {
	if d.TenantID == nil {
		return nil
	}
	q := dbgen.New(tx)
	endpoints, err := q.ListSubscribedEndpoints(ctx, dbgen.ListSubscribedEndpointsParams{TenantID: *d.TenantID, EventType: d.Type})
	if err != nil {
		return fmt.Errorf("webhooks: subscribed endpoints: %w", err)
	}
	for _, e := range endpoints {
		if err := q.InsertWebhookDelivery(ctx, dbgen.InsertWebhookDeliveryParams{
			ID: uuid.Must(uuid.NewV7()), EndpointID: e, TenantID: *d.TenantID, EventID: d.ID,
		}); err != nil {
			return fmt.Errorf("webhooks: queue delivery: %w", err)
		}
	}
	return nil
}

const (
	// maxRunning attempts run at once in one worker. A Tenant's and an
	// endpoint's share of them bound what a slow receiver can hold.
	maxRunning  = 200
	perTenant   = 10
	perEndpoint = 5
	timeout     = 10 * time.Second // one attempt
	// lease is how long an attempt may take before it counts as lost. It
	// covers the attempt and recording it.
	lease       = time.Minute
	dbTimeout   = 10 * time.Second
	retryWindow = 24 * time.Hour
	interval    = time.Second
	// pause is the least time between two claims, so that quick receivers
	// do not make the worker claim one delivery at a time.
	pause = 50 * time.Millisecond
)

// Sender sends the queued deliveries.
type Sender struct {
	pool    *db.Pool
	keyring *crypto.Keyring
	dev     bool
	strict  *http.Client // no private, loopback or link-local addresses
	local   *http.Client // dev only: URLs that name loopback itself
	sent    *prometheus.CounterVec

	wg    sync.WaitGroup
	ended chan struct{} // an attempt ended: its share is free
	mu    sync.Mutex
	// running are the attempts of this worker, by delivery.
	running map[uuid.UUID]dbgen.ListClaimedDeliveriesRow
}

// NewSender returns a Sender. dev is as in New.
func NewSender(pool *db.Pool, keyring *crypto.Keyring, dev bool) *Sender {
	return &Sender{
		pool: pool, keyring: keyring, dev: dev,
		ended: make(chan struct{}, 1), running: map[uuid.UUID]dbgen.ListClaimedDeliveriesRow{},
		strict: safehttp.NewClient(timeout, false), local: safehttp.NewClient(timeout, true),
		sent: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "iam_webhook_delivery_total",
			Help: "Webhook delivery attempts, by result (delivered, retry, failed: no more retries).",
		}, []string{"result"}),
	}
}

// Collectors returns the metrics.
func (s *Sender) Collectors() []prometheus.Collector { return []prometheus.Collector{s.sent} }

// Run sends until ctx is cancelled; attempts that have started finish.
// Whenever one ends its share goes to the next due delivery, so a receiver
// that is slow holds up only its own.
func (s *Sender) Run(ctx context.Context) {
	defer s.wg.Wait()
	for ctx.Err() == nil {
		if _, err := s.start(ctx); err != nil {
			slog.ErrorContext(ctx, "webhook deliveries not claimed", "err", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(interval):
		case <-s.ended:
			time.Sleep(pause)
		}
	}
}

// start claims the due deliveries there is room for and starts one attempt
// at each. No transaction is open while they wait for the receivers. It
// returns how many it claimed.
func (s *Sender) start(ctx context.Context) (int, error) {
	ctx = context.WithoutCancel(ctx)
	in := dbgen.ClaimWebhookDeliveriesParams{
		PerTenant: perTenant, PerEndpoint: perEndpoint, LeaseSeconds: lease.Seconds(),
		BusyTenants: []uuid.UUID{}, BusyEndpoints: []uuid.UUID{},
	}
	s.mu.Lock()
	for _, r := range s.running {
		in.BusyTenants = append(in.BusyTenants, r.TenantID)
		in.BusyEndpoints = append(in.BusyEndpoints, r.EndpointID)
	}
	s.mu.Unlock()
	in.BatchSize = int32(maxRunning - len(in.BusyTenants)) // #nosec G115 -- at most maxRunning
	if in.BatchSize <= 0 {
		return 0, nil
	}
	var claimed []uuid.UUID
	var rows []dbgen.ListClaimedDeliveriesRow
	dctx, cancel := context.WithTimeout(ctx, dbTimeout)
	defer cancel()
	if err := s.pool.InPlatformTx(dctx, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		var err error
		if claimed, err = q.ClaimWebhookDeliveries(dctx, in); err != nil || len(claimed) == 0 {
			return err
		}
		if rows, err = q.ListClaimedDeliveries(dctx, claimed); err != nil {
			return err
		}
		return q.DropWebhookDeliveries(dctx, orphans(claimed, rows))
	}); err != nil {
		return 0, fmt.Errorf("webhooks: claim: %w", err)
	}
	s.mu.Lock()
	for _, r := range rows {
		s.running[r.ID] = r
	}
	s.mu.Unlock()
	for _, r := range rows {
		s.wg.Go(func() {
			defer s.finished(r.ID)
			s.attempt(ctx, r)
		})
	}
	return len(claimed), nil
}

func (s *Sender) finished(id uuid.UUID) {
	s.mu.Lock()
	delete(s.running, id)
	s.mu.Unlock()
	select {
	case s.ended <- struct{}{}:
	default: // Run knows already
	}
}

// orphans are the claimed deliveries whose endpoint is gone: they have no row.
func orphans(claimed []uuid.UUID, rows []dbgen.ListClaimedDeliveriesRow) []uuid.UUID {
	return slices.DeleteFunc(slices.Clone(claimed), func(id uuid.UUID) bool {
		return slices.ContainsFunc(rows, func(r dbgen.ListClaimedDeliveriesRow) bool { return r.ID == id })
	})
}

// attempt sends one delivery once and records the outcome. If that fails
// the lease runs out and it is sent again: the receiver deduplicates.
func (s *Sender) attempt(ctx context.Context, r dbgen.ListClaimedDeliveriesRow) {
	out := dbgen.RecordWebhookAttemptParams{ID: r.ID, Attempt: r.Attempt, QueuedAt: r.QueuedAt, Status: string(Delivered)}
	result := "delivered"
	code, problem := 0, whyDisabled
	if r.Enabled {
		code, problem = s.post(ctx, r)
	}
	if code != 0 {
		out.LastStatusCode = pgtype.Int4{Int32: int32(code), Valid: true} // #nosec G115 -- an HTTP status
	}
	if problem != "" {
		out.LastError = pgtype.Text{String: problem, Valid: true}
		wait := events.Backoff(int(r.Attempt))
		out.RetryAfterSeconds, out.Status, result = wait.Seconds(), string(Pending), "retry"
		if !r.Enabled || time.Since(r.QueuedAt.Time)+wait > retryWindow {
			out.Status, result = string(Failed), "failed"
		}
	}
	ctx, cancel := context.WithTimeout(ctx, dbTimeout)
	defer cancel()
	var n int64
	if err := s.pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		var err error
		n, err = dbgen.New(tx).RecordWebhookAttempt(ctx, out)
		return err
	}); err != nil {
		slog.ErrorContext(ctx, "webhook attempt not recorded; it will be sent again", "delivery_id", r.ID, "err", err)
		return
	}
	if n == 1 { // else its endpoint was deleted, or its lease ran out
		s.sent.WithLabelValues(result).Inc()
	}
}

// What a Tenant reads about a failed attempt. They are fixed texts: the
// error itself could tell what a name resolves to, or which ports answer,
// inside the IAM's network.
const (
	whyDisabled = "the endpoint was disabled"
	whySecret   = "the signing secret could not be read"
	whyEvent    = "the event could not be read"
	whyAddress  = "the host does not resolve to a public address"
	whyTimeout  = "the endpoint did not answer in time"
	whyConnect  = "the connection failed"
)

// post sends one signed request. It returns the HTTP status (0: no answer)
// and what went wrong, empty for a 2xx.
func (s *Sender) post(ctx context.Context, r dbgen.ListClaimedDeliveriesRow) (int, string) {
	secret, err := s.keyring.Open(r.SecretEnc, int(r.KeyVersion), secretAAD(r.EndpointID))
	if err != nil {
		slog.ErrorContext(ctx, "webhook secret not readable", "webhook_id", r.EndpointID, "err", err)
		return 0, whySecret
	}
	body, err := envelope(r)
	if err != nil {
		slog.ErrorContext(ctx, "webhook event not readable", "event_id", r.EventID, "err", err)
		return 0, whyEvent
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.Url, bytes.NewReader(body))
	if err != nil {
		return 0, whyConnect
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Central-IAM-Webhooks/1")
	req.Header.Set("X-IAM-Event-Id", "evt_"+r.EventID.String())
	req.Header.Set("X-IAM-Event-Type", r.EventType)
	req.Header.Set("X-IAM-Timestamp", ts)
	req.Header.Set("X-IAM-Signature", sign(secret, ts, body))
	client := s.strict
	if s.dev && safehttp.LoopbackHost(req.URL.Hostname()) {
		client = s.local
	}
	resp, err := client.Do(req) // #nosec G704 -- the Tenant's URL: safehttp checks every address it connects to
	if err != nil {
		return 0, explain(err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return resp.StatusCode, "the endpoint answered " + strconv.Itoa(resp.StatusCode)
	}
	return resp.StatusCode, ""
}

func explain(err error) string {
	var failed *url.Error
	var lookup *net.DNSError
	switch {
	case errors.Is(err, safehttp.ErrBlockedAddress), errors.As(err, &lookup) && lookup.IsNotFound:
		return whyAddress
	case errors.As(err, &failed) && failed.Timeout():
		return whyTimeout
	}
	return whyConnect
}

// sign is the X-IAM-Signature of a body sent at timestamp ts.
func sign(secret []byte, ts string, body []byte) string {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(ts + "."))
	m.Write(body)
	return "v1=" + hex.EncodeToString(m.Sum(nil))
}

// prefixes are the ID kinds of the Management API (docs/07 §1), by the
// member of a payload that holds one. client_id is the public one, as is.
var prefixes = map[string]string{
	"account_id": "acc_", "membership_id": "mem_", "role_id": "rol_", "grant_id": "grt_", "session_id": "ses_", "webhook_id": "whk_",
}

// envelope is the request body of an event. It is the same at each attempt.
func envelope(r dbgen.ListClaimedDeliveriesRow) ([]byte, error) {
	var data map[string]any
	dec := json.NewDecoder(bytes.NewReader(r.Payload))
	dec.UseNumber()
	if err := dec.Decode(&data); err != nil {
		return nil, fmt.Errorf("webhooks: event payload: %w", err)
	}
	for member, prefix := range prefixes {
		if id, ok := data[member].(string); ok {
			data[member] = prefix + id
		}
	}
	if id, ok := data["id"].(string); ok && strings.HasPrefix(r.EventType, "client.") {
		data["id"] = "cli_" + id
	}
	return json.Marshal(struct {
		ID         string         `json:"id"`
		Type       string         `json:"type"`
		TenantID   string         `json:"tenant_id"`
		OccurredAt time.Time      `json:"occurred_at"`
		Data       map[string]any `json:"data"`
	}{"evt_" + r.EventID.String(), r.EventType, "ten_" + r.TenantID.String(), r.OccurredAt.Time.UTC(), data})
}

// retention of the delivery log (docs/05 §5).
const retention = 30 * 24 * time.Hour

// Purge deletes the deliveries that ended and whose retention is over at now,
// and returns how many.
func Purge(ctx context.Context, tx pgx.Tx, now time.Time) (int64, error) {
	n, err := dbgen.New(tx).PurgeWebhookDeliveries(ctx, pgtype.Timestamptz{Time: now.Add(-retention), Valid: true})
	if err != nil {
		return 0, fmt.Errorf("webhooks: purge: %w", err)
	}
	return n, nil
}
