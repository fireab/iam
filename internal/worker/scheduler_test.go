package worker

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/backchannel"
	"github.com/fireab/iam/internal/events"
	"github.com/fireab/iam/internal/events/webhooks"
	"github.com/fireab/iam/internal/notice"
	"github.com/fireab/iam/internal/onboarding"
	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/platform/db/dbtest"
)

func TestDefaultJobsRunAsAppRole(t *testing.T) {
	d := dbtest.New(t)
	ctx := context.Background()

	// An old processed event and a pending one.
	err := d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO outbox_events (id, type, payload, created_at, processed_at) VALUES
			  (gen_random_uuid(), 'old', '{}', now() - interval '10 days', now() - interval '8 days'),
			  (gen_random_uuid(), 'pending', '{}', now(), NULL)`)
		if err != nil {
			return err
		}
		// An old one whose webhook delivery is still in the log.
		_, err = tx.Exec(ctx, `
			WITH t AS (INSERT INTO tenants (id, slug, name) VALUES (gen_random_uuid(), 'a', 'A') RETURNING id),
			     o AS (INSERT INTO outbox_events (id, type, payload, processed_at) VALUES (gen_random_uuid(), 'in a log', '{}', now() - interval '8 days') RETURNING id)
			INSERT INTO webhook_deliveries (id, endpoint_id, tenant_id, event_id, status, next_attempt_at, created_at)
			SELECT gen_random_uuid(), gen_random_uuid(), t.id, o.id, 'delivered', NULL, now() - interval '8 days' FROM t, o`)
		if err != nil {
			return err
		}
		// Client assertions: one long expired, one still usable.
		_, err = tx.Exec(ctx, `
			INSERT INTO used_client_assertions (client_id, jti, expires_at) VALUES
			  ('svc', 'expired', now() - interval '1 hour'), ('svc', 'current', now() + interval '1 minute')`)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO idempotency_keys (caller, key, request_mac, key_version, expires_at) VALUES
			  ('client:x', 'expired', '\x00', 1, now() - interval '1 second'), ('client:x', 'current', '\x00', 1, now() + interval '1 minute')`)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}

	// The jobs run with the application role (no DDL rights of its own).
	for _, job := range defaultJobs() {
		runAt(t, d, job.Name, time.Now())
	}

	_ = d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		var types []string
		rows, err := tx.Query(ctx, `SELECT type FROM outbox_events ORDER BY type`)
		if err != nil {
			t.Fatal(err)
		}
		types, err = pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		var jtis string
		if err := tx.QueryRow(ctx, `SELECT string_agg(jti, ',') FROM used_client_assertions`).Scan(&jtis); err != nil {
			t.Fatal(err)
		}
		if jtis != "current" {
			t.Errorf("used assertions after purge = %s, want only the current one", jtis)
		}
		var keys string
		if err := tx.QueryRow(ctx, `SELECT string_agg(key, ',') FROM idempotency_keys`).Scan(&keys); err != nil {
			t.Fatal(err)
		}
		if keys != "current" {
			t.Errorf("idempotency keys after purge = %s, want only the current one", keys)
		}
		if !slices.Equal(types, []string{"in a log", "pending"}) {
			t.Errorf("outbox after purge = %v, want the pending event and the one in a delivery log", types)
		}
		var parts int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM pg_inherits WHERE inhparent = 'audit_events'::regclass`).Scan(&parts); err != nil {
			t.Fatal(err)
		}
		if parts < 1+1+auditMonthsAhead {
			t.Errorf("%d audit partitions, want default + current + %d ahead", parts, auditMonthsAhead)
		}
		return nil
	})
}

func TestJobLockSkipsConcurrentRun(t *testing.T) {
	d := dbtest.New(t)
	ctx := context.Background()
	runs := 0
	job := Job{Name: "test", LockKey: db.LockJobOutboxPurge, Run: func(context.Context, JobRun) (int64, error) { runs++; return 0, nil }}

	// Another worker holds the job's lock: this worker skips the run.
	held := make(chan struct{})
	release := make(chan struct{})
	gone := make(chan struct{})
	go func() {
		defer close(gone)
		_ = d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1, $2)`, db.LockNamespace, db.LockJobOutboxPurge); err != nil {
				return err
			}
			close(held)
			<-release
			return nil
		})
	}()
	<-held
	if !newScheduler(d.Pool, []Job{job}).run(ctx, job, time.Now()) {
		t.Fatal("the run failed")
	}
	if runs != 0 {
		t.Fatalf("job ran while another worker held its lock")
	}
	close(release)
	<-gone

	// Once released, it runs.
	if !newScheduler(d.Pool, []Job{job}).run(ctx, job, time.Now()) {
		t.Fatal("the run failed")
	}
	if runs != 1 {
		t.Fatalf("job ran %d times after release, want 1", runs)
	}
}

func TestJobRunsOncePerInterval(t *testing.T) {
	d := dbtest.New(t)
	ctx := context.Background()
	runs := 0
	job := Job{Name: "hourly", LockKey: db.LockJobOutboxPurge, Interval: time.Hour, Run: func(context.Context, JobRun) (int64, error) { runs++; return 0, nil }}
	// Two workers starting one after the other: only the first runs it.
	if !newScheduler(d.Pool, []Job{job}).run(ctx, job, time.Now()) {
		t.Fatal("the run failed")
	}
	if !newScheduler(d.Pool, []Job{job}).run(ctx, job, time.Now()) {
		t.Fatal("the run failed")
	}
	if runs != 1 {
		t.Fatalf("job ran %d times within one interval, want 1", runs)
	}
}

func TestAuditPartitionArgumentIsBounded(t *testing.T) {
	d := dbtest.New(t)
	err := d.Pool.InPlatformTx(context.Background(), func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `SELECT audit_ensure_partitions(100000)`)
		return err
	})
	if err == nil {
		t.Fatal("audit_ensure_partitions accepted 100000 months")
	}
}

func TestWorkerAcknowledgesEventsWithoutConsumers(t *testing.T) {
	d := dbtest.New(t)
	ctx := context.Background()
	known := slices.Concat(unconsumedEventTypes, webhooks.EventTypes)
	err := d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		for _, typ := range append([]string{"no.such.type"}, known...) {
			if _, err := events.Publish(ctx, tx, events.Event{Type: typ, Payload: map[string]any{}}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	dispatcher := newDispatcher(d.Pool, backchannel.New(d.Pool, nil, "https://iam.test"), notice.New(nil), onboarding.NewSender(d.Pool, nil, "https://iam.test"))
	for n := 1; n > 0; {
		var err error
		if n, err = dispatcher.DispatchOnce(ctx); err != nil {
			t.Fatal(err)
		}
	}
	_ = d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		var processed, failed int
		_ = tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE processed_at IS NOT NULL), count(*) FILTER (WHERE last_error LIKE '%no handler%') FROM outbox_events`).Scan(&processed, &failed)
		if processed != len(known) || failed != 1 {
			t.Errorf("processed %d (want %d), failed %d (want the 1 unknown type)", processed, len(known), failed)
		}
		return nil
	})
}
