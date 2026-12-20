package events

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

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
	disp.Handle("membership.created", func(_ context.Context, _ pgx.Tx, del Delivery) error {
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
	disp.Handle("webhook.send", func(context.Context, pgx.Tx, Delivery) error {
		return errors.New("receiver 503 from https://hook:s3cret@example.com/x?token=abc")
	})
	disp.Handle("panics", func(context.Context, pgx.Tx, Delivery) error { panic("bug") })
	if n, err := disp.DispatchOnce(ctx); err != nil || n != 3 {
		t.Fatalf("dispatch = %d, %v", n, err)
	}
	for id, wantErr := range map[uuid.UUID]string{failing: "receiver 503", unknown: "no handler", panicky: "handler panic"} {
		r, _ := row(t, d, id)
		if r.processed || r.dead || r.attempts != 1 || !strings.Contains(r.lastError, wantErr) {
			t.Errorf("row %s = %+v, want a retry with %q", id, r, wantErr)
		}
	}
	if r, _ := row(t, d, failing); strings.Contains(r.lastError, "s3cret") || strings.Contains(r.lastError, "token=abc") {
		t.Errorf("last_error stores credentials: %q", r.lastError)
	}
	// Not due yet: the backoff keeps them out of the next batch.
	if n, _ := disp.DispatchOnce(ctx); n != 0 {
		t.Errorf("retried %d events before their backoff elapsed", n)
	}

	// Past the retry window, a failure dead-letters the event; Replay
	// queues it again.
	d2 := dbtest.New(t)
	last := publish(t, d2, tenant, "webhook.send", true)
	disp2 := NewDispatcher(d2.Pool, WithRetryWindow(time.Nanosecond))
	disp2.Handle("webhook.send", func(context.Context, pgx.Tx, Delivery) error { return errors.New("still down") })
	if _, err := disp2.DispatchOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if r, _ := row(t, d2, last); !r.dead || r.processed {
		t.Errorf("row after retry window = %+v, want dead", r)
	}
	err := d2.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		ok, err := Replay(ctx, tx, last)
		if err == nil && !ok {
			err = errors.New("replay found no dead event")
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if r, _ := row(t, d2, last); r.dead || r.attempts != 0 {
		t.Errorf("row after replay = %+v, want queued again", r)
	}
}

func TestHandlerWritesCommitWithDelivery(t *testing.T) {
	d := dbtest.New(t)
	ctx := context.Background()
	tenant := uuid.New()
	ok := publish(t, d, tenant, "fanout", true)
	bad := publish(t, d, tenant, "fanout.fails", true)

	disp := NewDispatcher(d.Pool)
	fanout := func(fail bool) Handler {
		return func(ctx context.Context, tx pgx.Tx, del Delivery) error {
			// The handler's writes go through the dispatch transaction.
			if _, err := Publish(ctx, tx, Event{TenantID: del.TenantID, Type: "child", Payload: del.ID}); err != nil {
				return err
			}
			if fail {
				return errors.New("downstream failed")
			}
			return nil
		}
	}
	disp.Handle("fanout", fanout(false))
	disp.Handle("fanout.fails", fanout(true))
	if _, err := disp.DispatchOnce(ctx); err != nil {
		t.Fatal(err)
	}
	var children int
	_ = d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM outbox_events WHERE type = 'child'`).Scan(&children)
	})
	if children != 1 {
		t.Errorf("%d child events, want 1 (only the successful handler's write)", children)
	}
	if r, _ := row(t, d, ok); !r.processed {
		t.Error("successful fan-out not marked processed")
	}
	if r, _ := row(t, d, bad); r.processed || r.attempts != 1 {
		t.Errorf("failed fan-out = %+v", r)
	}
}

func TestSafeError(t *testing.T) {
	long := strings.Repeat("é", 400) // 800 bytes; a byte cut would split a rune
	got := safeError(errors.New(long))
	if len(got) > maxErrorLen || !utf8.ValidString(got) {
		t.Fatalf("safeError: %d bytes, valid=%v", len(got), utf8.ValidString(got))
	}
	if s := safeError(errors.New("bad \xff byte")); !utf8.ValidString(s) {
		t.Fatalf("invalid UTF-8 kept: %q", s)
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
	handler := func(_ context.Context, _ pgx.Tx, del Delivery) error {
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
			disp := NewDispatcher(d.Pool, WithBatchSize(7))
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

// TestBatchStopsBeforeItsDeadline: once too little of the batch's time is
// left for another handler, the rest of the batch waits for the next one,
// so slow handlers cannot roll back the events already delivered.
func TestBatchStopsBeforeItsDeadline(t *testing.T) {
	d := dbtest.New(t)
	ctx := context.Background()
	tenant := uuid.New()
	for range 3 {
		publish(t, d, tenant, "membership.created", true)
	}
	// 54 s + the 5 s margin leaves room in the 1 min batch only while less
	// than a second has passed: the first, slow handler uses that up.
	disp := NewDispatcher(d.Pool, WithHandlerTimeout(54*time.Second))
	disp.Handle("membership.created", func(context.Context, pgx.Tx, Delivery) error {
		time.Sleep(1200 * time.Millisecond)
		return nil
	})
	if n, err := disp.DispatchOnce(ctx); err != nil || n != 1 {
		t.Fatalf("first batch handled %d (%v), want 1", n, err)
	}
	if n, err := disp.DispatchOnce(ctx); err != nil || n != 1 {
		t.Fatalf("second batch handled %d (%v), want the next 1", n, err)
	}
}
