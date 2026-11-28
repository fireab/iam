package events

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/platform/db/dbtest"
)

func TestBackoff(t *testing.T) {
	if Backoff(1) != 2*time.Second || Backoff(3) != 8*time.Second {
		t.Errorf("backoff 1=%v 3=%v", Backoff(1), Backoff(3))
	}
	if Backoff(40) != 6*time.Hour {
		t.Errorf("backoff not capped: %v", Backoff(40))
	}
}

func publish(t *testing.T, d *dbtest.DB, tenant uuid.UUID, typ string, commit bool) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	errAbort := errors.New("abort")
	err := d.Pool.InTenantTx(context.Background(), tenant, func(tx pgx.Tx) error {
		var err error
		if id, err = Publish(context.Background(), tx, Event{TenantID: &tenant, Type: typ, Payload: map[string]any{"n": 1}}); err != nil {
			return err
		}
		if !commit {
			return errAbort
		}
		return nil
	})
	if commit && err != nil {
		t.Fatal(err)
	}
	return id
}

type outboxRow struct {
	attempts  int
	processed bool
	dead      bool
	lastError string
}

func row(t *testing.T, d *dbtest.DB, id uuid.UUID) (r outboxRow, found bool) {
	t.Helper()
	err := d.Pool.InPlatformTx(context.Background(), func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(),
			`SELECT attempts, processed_at IS NOT NULL, dead_at IS NOT NULL, coalesce(last_error, '') FROM outbox_events WHERE id = $1`, id,
		).Scan(&r.attempts, &r.processed, &r.dead, &r.lastError)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return r, false
	}
	if err != nil {
		t.Fatal(err)
	}
	return r, true
}

func TestDeliverCommittedOnly(t *testing.T) {
	d := dbtest.New(t)
	ctx := context.Background()
	tenant := uuid.New()
	committed := publish(t, d, tenant, "membership.created", true)
	rolledBack := publish(t, d, tenant, "membership.created", false)

	var got []Delivery
	disp := NewDispatcher(d.Pool)
	disp.Handle("membership.created", func(_ context.Context, del Delivery) error {
		got = append(got, del)
		return nil
	})
	if _, err := disp.DispatchOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ID != committed || got[0].TenantID == nil || *got[0].TenantID != tenant || got[0].Attempt != 1 {
		t.Fatalf("deliveries = %+v", got)
	}
	if r, _ := row(t, d, committed); !r.processed || r.attempts != 1 {
		t.Errorf("committed row = %+v", r)
	}
	if _, found := row(t, d, rolledBack); found {
		t.Error("rolled-back event exists in the outbox")
	}
	// Delivered events are not delivered again.
	if n, _ := disp.DispatchOnce(ctx); n != 0 {
		t.Errorf("second dispatch handled %d events, want 0", n)
	}
}

func TestRetryAndDeadLetter(t *testing.T) {
	d := dbtest.New(t)
	ctx := context.Background()
	tenant := uuid.New()
	failing := publish(t, d, tenant, "webhook.send", true)
	unknown := publish(t, d, tenant, "nobody.listens", true)
	panicky := publish(t, d, tenant, "panics", true)

	disp := NewDispatcher(d.Pool)
	disp.Handle("webhook.send", func(context.Context, Delivery) error { return errors.New("receiver 503") })
	disp.Handle("panics", func(context.Context, Delivery) error { panic("bug") })
	if n, err := disp.DispatchOnce(ctx); err != nil || n != 3 {
		t.Fatalf("dispatch = %d, %v", n, err)
	}
	for id, wantErr := range map[uuid.UUID]string{failing: "receiver 503", unknown: "no handler", panicky: "handler panic"} {
		r, _ := row(t, d, id)
		if r.processed || r.dead || r.attempts != 1 || !strings.Contains(r.lastError, wantErr) {
			t.Errorf("row %s = %+v, want a retry with %q", id, r, wantErr)
		}
	}
	// Not due yet: the backoff keeps them out of the next batch.
	if n, _ := disp.DispatchOnce(ctx); n != 0 {
		t.Errorf("retried %d events before their backoff elapsed", n)
	}

	// With the last attempt reached, a failure dead-letters the event.
	d2 := dbtest.New(t)
	last := publish(t, d2, tenant, "webhook.send", true)
	disp2 := NewDispatcher(d2.Pool)
	disp2.MaxAttempts = 1
	disp2.Handle("webhook.send", func(context.Context, Delivery) error { return errors.New("still down") })
	if _, err := disp2.DispatchOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if r, _ := row(t, d2, last); !r.dead || r.processed {
		t.Errorf("row after max attempts = %+v, want dead", r)
	}
}

func TestConcurrentDispatchersDeliverOnce(t *testing.T) {
	d := dbtest.New(t)
	ctx := context.Background()
	tenant := uuid.New()
	const total = 200
	for range total {
		publish(t, d, tenant, "membership.created", true)
	}

	var mu sync.Mutex
	seen := map[uuid.UUID]int{}
	handler := func(_ context.Context, del Delivery) error {
		mu.Lock()
		seen[del.ID]++
		mu.Unlock()
		return nil
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			disp := NewDispatcher(d.Pool)
			disp.BatchSize = 7
			disp.Handle("membership.created", handler)
			for {
				n, err := disp.DispatchOnce(ctx)
				if err != nil {
					t.Error(err)
					return
				}
				if n == 0 {
					return
				}
			}
		}()
	}
	wg.Wait()
	if len(seen) != total {
		t.Fatalf("delivered %d distinct events, want %d", len(seen), total)
	}
	for id, n := range seen {
		if n != 1 {
			t.Fatalf("event %s delivered %d times", id, n)
		}
	}
}
