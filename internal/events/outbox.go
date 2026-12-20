// Package events owns the transactional outbox (docs/02-architecture.md §3):
// a state change and the event announcing it commit in one transaction, and
// the worker delivers events afterwards, at least once. Handlers must be
// idempotent (webhook receivers deduplicate on the event ID). Ordering is
// best effort: retries and parallel workers can reorder events.
package events

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/platform/db/dbgen"
	"github.com/fireab/iam/internal/platform/logging"
)

// Event is something that happened, to be delivered after commit.
type Event struct {
	TenantID *uuid.UUID // nil for platform events
	Type     string     // e.g. "membership.created"
	Payload  any        // JSON-encoded
}

// Publish writes e to the outbox inside tx, the caller's transaction, so it
// is delivered only if the change it announces commits. Write the audit
// event in the same transaction.
func Publish(ctx context.Context, tx pgx.Tx, e Event) (uuid.UUID, error) {
	if e.Type == "" {
		return uuid.Nil, errors.New("events: type is required")
	}
	payload, err := json.Marshal(e.Payload)
	if err != nil {
		return uuid.Nil, fmt.Errorf("events: encode payload: %w", err)
	}
	id := uuid.Must(uuid.NewV7())
	tenant := uuid.NullUUID{}
	if e.TenantID != nil {
		tenant = uuid.NullUUID{UUID: *e.TenantID, Valid: true}
	}
	if err := dbgen.New(tx).InsertOutboxEvent(ctx, dbgen.InsertOutboxEventParams{
		ID: id, TenantID: tenant, Type: e.Type, Payload: payload,
	}); err != nil {
		return uuid.Nil, fmt.Errorf("events: insert: %w", err)
	}
	return id, nil
}

// Replay puts a dead-lettered event back in the queue with a fresh retry
// window. It reports whether the event was dead-lettered.
func Replay(ctx context.Context, tx pgx.Tx, id uuid.UUID) (bool, error) {
	n, err := dbgen.New(tx).ReplayOutboxEvent(ctx, id)
	if err != nil {
		return false, fmt.Errorf("events: replay: %w", err)
	}
	return n == 1, nil
}

// Delivery is an event handed to a handler.
type Delivery struct {
	ID        uuid.UUID
	TenantID  *uuid.UUID
	Type      string
	Payload   json.RawMessage
	Attempt   int // 1 on the first try
	CreatedAt time.Time
}

// Handler delivers one event. tx is a savepoint inside the dispatch
// transaction (platform scope): a fan-out written with it (for example one
// webhook_deliveries row per endpoint) commits atomically with the event
// being marked processed. Returning an error discards those writes and
// schedules a retry. ctx carries the per-handler timeout. A handler that
// writes in its own transaction (backchannel audits each attempt that way)
// must not wait on locks tx holds: so no handler appends audit through tx.
type Handler func(ctx context.Context, tx pgx.Tx, d Delivery) error

// Dispatcher drains the outbox. It claims due events with FOR UPDATE SKIP
// LOCKED, so several workers never handle the same event at once, calls the
// handler for each event's type and records the outcome. A failed event is
// retried with exponential backoff until the retry window after it was
// published, then dead-lettered (03 §9: "exponential backoff for up to 24 h").
type Dispatcher struct {
	pool     *db.Pool
	handlers map[string]Handler

	batchSize      int32
	retryWindow    time.Duration
	handlerTimeout time.Duration
	batchTimeout   time.Duration
	interval       time.Duration

	dispatched *prometheus.CounterVec
	errors     prometheus.Counter
	lag        prometheus.Gauge
	dead       prometheus.Gauge
}

// Option changes a Dispatcher setting.
type Option func(*Dispatcher)

// WithBatchSize sets how many events one transaction claims.
func WithBatchSize(n int32) Option { return func(d *Dispatcher) { d.batchSize = n } }

// WithRetryWindow sets how long failed events are retried before dead-lettering.
func WithRetryWindow(w time.Duration) Option { return func(d *Dispatcher) { d.retryWindow = w } }

// WithHandlerTimeout bounds one handler call.
func WithHandlerTimeout(t time.Duration) Option { return func(d *Dispatcher) { d.handlerTimeout = t } }

// NewDispatcher returns a dispatcher with production defaults. Register every
// handler before Run.
func NewDispatcher(pool *db.Pool, opts ...Option) *Dispatcher {
	d := &Dispatcher{
		pool:           pool,
		handlers:       map[string]Handler{},
		batchSize:      20,
		retryWindow:    24 * time.Hour,
		handlerTimeout: 10 * time.Second,
		batchTimeout:   time.Minute,
		interval:       time.Second,
		dispatched: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "iam_outbox_dispatched_total",
			Help: "Outbox events handled, by result (delivered, retry, dead). Counted after commit.",
		}, []string{"result"}),
		errors: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "iam_outbox_dispatch_errors_total",
			Help: "Dispatch batches that failed (database errors); their events are retried.",
		}),
		lag: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "iam_outbox_lag_seconds",
			Help: "Age of the oldest undelivered (not dead-lettered) outbox event.",
		}),
		dead: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "iam_outbox_dead_events",
			Help: "Dead-lettered outbox events awaiting replay or purge.",
		}),
	}
	for _, o := range opts {
		o(d)
	}
	return d
}

// Collectors returns the dispatcher's metrics.
func (d *Dispatcher) Collectors() []prometheus.Collector {
	return []prometheus.Collector{d.dispatched, d.errors, d.lag, d.dead}
}

// Handle registers the handler for an event type. Not safe to call while Run
// is running.
func (d *Dispatcher) Handle(eventType string, h Handler) { d.handlers[eventType] = h }

// Run dispatches until ctx is cancelled. A batch that has started is allowed
// to finish (within its own timeout), so shutdown does not roll it back. A
// full batch is followed at once by the next one; otherwise it waits.
func (d *Dispatcher) Run(ctx context.Context) {
	for ctx.Err() == nil {
		n, err := d.DispatchOnce(ctx)
		if err != nil {
			d.errors.Inc()
			slog.ErrorContext(ctx, "outbox dispatch failed", "err", err)
		}
		d.refreshGauges(ctx)
		if n >= int(d.batchSize) {
			continue
		}
		select {
		case <-ctx.Done():
		case <-time.After(d.interval):
		}
	}
}

// recordMargin is the time kept after a handler's timeout for recording its
// outcome and committing the batch.
const recordMargin = 5 * time.Second

// outcome is the result of one event, applied to metrics after commit.
type outcome string

// DispatchOnce handles one batch and returns how many events it handled. It
// runs detached from ctx's cancellation (bounded by its own timeout) so a
// shutdown never interrupts a batch halfway.
func (d *Dispatcher) DispatchOnce(ctx context.Context) (int, error) {
	bctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), d.batchTimeout)
	defer cancel()

	var outcomes []outcome
	err := d.pool.InPlatformTx(bctx, func(tx pgx.Tx) error {
		outcomes = outcomes[:0]
		q := dbgen.New(tx)
		rows, err := q.ClaimOutboxEvents(bctx, d.batchSize)
		if err != nil {
			return fmt.Errorf("claim: %w", err)
		}
		for _, r := range rows {
			// Stop before a slow handler could run past the batch deadline
			// and roll back the events already handled; the rest are
			// released at commit and claimed by the next batch. The first
			// event always runs, so a batch always makes progress.
			if deadline, _ := bctx.Deadline(); len(outcomes) > 0 && time.Until(deadline) < d.handlerTimeout+recordMargin {
				break
			}
			o, err := d.handleOne(bctx, tx, q, r)
			if err != nil {
				return err
			}
			outcomes = append(outcomes, o)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	for _, o := range outcomes {
		d.dispatched.WithLabelValues(string(o)).Inc()
	}
	return len(outcomes), nil
}

// handleOne delivers one claimed event and records the result in tx.
func (d *Dispatcher) handleOne(ctx context.Context, tx pgx.Tx, q *dbgen.Queries, r dbgen.ClaimOutboxEventsRow) (outcome, error) {
	delivery := Delivery{ID: r.ID, Type: r.Type, Payload: r.Payload, Attempt: int(r.Attempts) + 1, CreatedAt: r.CreatedAt.Time}
	if r.TenantID.Valid {
		t := r.TenantID.UUID
		delivery.TenantID = &t
	}

	herr := d.deliver(ctx, tx, delivery)
	if herr == nil {
		if err := q.MarkOutboxProcessed(ctx, r.ID); err != nil {
			return "", fmt.Errorf("record delivery: %w", err)
		}
		return "delivered", nil
	}

	retryAfter := Backoff(delivery.Attempt)
	dead := time.Since(delivery.CreatedAt)+retryAfter > d.retryWindow
	msg := safeError(herr)
	if err := q.MarkOutboxFailed(ctx, dbgen.MarkOutboxFailedParams{
		ID: r.ID, LastError: pgtype.Text{String: msg, Valid: true},
		RetryAfterSeconds: retryAfter.Seconds(), Dead: dead,
	}); err != nil {
		return "", fmt.Errorf("record failure: %w", err)
	}
	if dead {
		slog.ErrorContext(ctx, "outbox event dead-lettered", "event_id", r.ID, "type", r.Type, "attempts", delivery.Attempt, "error", msg)
		return "dead", nil
	}
	return "retry", nil
}

// deliver calls the handler in a savepoint with a timeout, turning a missing
// handler or a panic into an error so one bad event cannot stop the worker;
// a failing handler loses only its own writes.
func (d *Dispatcher) deliver(ctx context.Context, tx pgx.Tx, delivery Delivery) (err error) {
	h, ok := d.handlers[delivery.Type]
	if !ok {
		return fmt.Errorf("no handler for event type %q", delivery.Type)
	}
	sp, err := tx.Begin(ctx)
	if err != nil {
		return fmt.Errorf("savepoint: %w", err)
	}
	hctx, cancel := context.WithTimeout(ctx, d.handlerTimeout)
	defer cancel()
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("handler panic: %v", p)
		}
		if err != nil {
			_ = sp.Rollback(ctx)
		} else if cerr := sp.Commit(ctx); cerr != nil {
			err = fmt.Errorf("release savepoint: %w", cerr)
		}
	}()
	return h(hctx, sp, delivery)
}

// refreshGauges measures lag and dead events in their own short transaction,
// so the gauges keep moving even when dispatch fails.
func (d *Dispatcher) refreshGauges(ctx context.Context) {
	gctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	err := d.pool.InPlatformTx(gctx, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		lag, err := q.OutboxLagSeconds(gctx)
		if err != nil {
			return err
		}
		dead, err := q.CountDeadOutbox(gctx)
		if err != nil {
			return err
		}
		d.lag.Set(lag)
		d.dead.Set(float64(dead))
		return nil
	})
	if err != nil && ctx.Err() == nil {
		slog.WarnContext(ctx, "outbox gauges not refreshed", "err", err)
	}
}

// maxErrorLen bounds the stored last_error.
const maxErrorLen = 500

// safeError prepares a handler error for storage and logs: credentials
// scrubbed, valid UTF-8 (PostgreSQL rejects invalid text, which would roll
// back the whole batch), bounded length cut on a character boundary.
func safeError(err error) string {
	s := strings.ToValidUTF8(logging.Scrub(err.Error()), "�")
	if len(s) <= maxErrorLen {
		return s
	}
	return strings.ToValidUTF8(s[:maxErrorLen], "")
}

// Backoff is the wait before the next attempt after attempt number attempt:
// 2^attempt seconds, capped at six hours.
func Backoff(attempt int) time.Duration {
	secs := math.Min(math.Pow(2, float64(attempt)), (6 * time.Hour).Seconds())
	return time.Duration(secs) * time.Second
}
