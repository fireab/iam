// Package events owns the transactional outbox (docs/02-architecture.md §3):
// a state change and the event announcing it commit in one transaction, and
// the worker delivers events afterwards, at least once. Handlers must
// therefore be idempotent (webhook receivers deduplicate on the event ID).
package events

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/platform/db/dbgen"
)

// Event is something that happened, to be delivered after commit.
type Event struct {
	TenantID *uuid.UUID // nil for platform events
	Type     string     // e.g. "membership.created"
	Payload  any        // JSON-encoded
}

// Publish writes e to the outbox inside tx, the caller's transaction, so it
// is delivered only if the change it announces commits.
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

// Delivery is an event handed to a handler.
type Delivery struct {
	ID        uuid.UUID
	TenantID  *uuid.UUID
	Type      string
	Payload   json.RawMessage
	Attempt   int // 1 on the first try
	CreatedAt time.Time
}

// Handler delivers one event. Returning an error schedules a retry.
type Handler func(ctx context.Context, d Delivery) error

// Dispatcher drains the outbox: it claims due events with FOR UPDATE SKIP
// LOCKED, so several workers never deliver the same event at once, calls the
// handler for each event's type, and records the outcome. Failed events are
// retried with exponential backoff and dead-lettered after MaxAttempts.
type Dispatcher struct {
	pool     *db.Pool
	handlers map[string]Handler

	BatchSize   int32
	MaxAttempts int
	Interval    time.Duration // idle poll interval

	dispatched *prometheus.CounterVec
	lag        prometheus.Gauge
}

// NewDispatcher returns a dispatcher with production defaults.
func NewDispatcher(pool *db.Pool) *Dispatcher {
	return &Dispatcher{
		pool:        pool,
		handlers:    map[string]Handler{},
		BatchSize:   50,
		MaxAttempts: 12, // about 1.5 days of backoff
		Interval:    time.Second,
		dispatched: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "iam_outbox_dispatched_total",
			Help: "Outbox events handled, by result (delivered, retry, dead).",
		}, []string{"result"}),
		lag: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "iam_outbox_lag_seconds",
			Help: "Age of the oldest undelivered outbox event.",
		}),
	}
}

// Collectors returns the dispatcher's metrics.
func (d *Dispatcher) Collectors() []prometheus.Collector {
	return []prometheus.Collector{d.dispatched, d.lag}
}

// Handle registers the handler for an event type.
func (d *Dispatcher) Handle(eventType string, h Handler) { d.handlers[eventType] = h }

// Run dispatches until ctx is cancelled. A full batch is followed at once by
// the next one; otherwise it waits Interval.
func (d *Dispatcher) Run(ctx context.Context) {
	for {
		n, err := d.DispatchOnce(ctx)
		if err != nil && ctx.Err() == nil {
			slog.ErrorContext(ctx, "outbox dispatch failed", "err", err)
		}
		if n >= int(d.BatchSize) {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(d.Interval):
		}
	}
}

// DispatchOnce handles one batch and returns how many events it handled.
func (d *Dispatcher) DispatchOnce(ctx context.Context) (int, error) {
	handled := 0
	err := d.pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		rows, err := q.ClaimOutboxEvents(ctx, d.BatchSize)
		if err != nil {
			return fmt.Errorf("claim: %w", err)
		}
		for _, r := range rows {
			delivery := Delivery{ID: r.ID, Type: r.Type, Payload: r.Payload, Attempt: int(r.Attempts) + 1, CreatedAt: r.CreatedAt.Time}
			if r.TenantID.Valid {
				t := r.TenantID.UUID
				delivery.TenantID = &t
			}
			if herr := d.deliver(ctx, delivery); herr != nil {
				dead := delivery.Attempt >= d.MaxAttempts
				if err := q.MarkOutboxFailed(ctx, dbgen.MarkOutboxFailedParams{
					ID: r.ID, LastError: pgtype.Text{String: truncate(herr.Error(), 500), Valid: true},
					RetryAfterSeconds: Backoff(delivery.Attempt).Seconds(), Dead: dead,
				}); err != nil {
					return fmt.Errorf("record failure: %w", err)
				}
				result := "retry"
				if dead {
					result = "dead"
					slog.ErrorContext(ctx, "outbox event dead-lettered", "event_id", r.ID, "type", r.Type, "attempts", delivery.Attempt, "err", herr)
				}
				d.dispatched.WithLabelValues(result).Inc()
			} else {
				if err := q.MarkOutboxProcessed(ctx, r.ID); err != nil {
					return fmt.Errorf("record delivery: %w", err)
				}
				d.dispatched.WithLabelValues("delivered").Inc()
			}
			handled++
		}
		lag, err := q.OutboxLagSeconds(ctx)
		if err != nil {
			return fmt.Errorf("lag: %w", err)
		}
		d.lag.Set(lag)
		return nil
	})
	return handled, err
}

// deliver calls the handler, turning a missing handler or a panic into an
// error so one bad event cannot stop the worker.
func (d *Dispatcher) deliver(ctx context.Context, delivery Delivery) (err error) {
	h, ok := d.handlers[delivery.Type]
	if !ok {
		return fmt.Errorf("no handler for event type %q", delivery.Type)
	}
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("handler panic: %v", p)
		}
	}()
	return h(ctx, delivery)
}

// Backoff is the wait before retry number attempt+1: 2^attempt seconds with
// a cap of six hours.
func Backoff(attempt int) time.Duration {
	secs := math.Min(math.Pow(2, float64(attempt)), (6 * time.Hour).Seconds())
	return time.Duration(secs) * time.Second
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
