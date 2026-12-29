package worker

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/events/webhooks"
	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/platform/db/dbgen"
	"github.com/fireab/iam/internal/tenancy"
)

// Job is a scheduled task. Every run takes a transaction-scoped advisory lock
// with LockKey, so when several workers run (one per host,
// docs/11-operations.md §2), only one of them runs the job at a time; the
// others skip that tick.
type Job struct {
	Name     string
	LockKey  int32 // registered in db/locks.go
	Interval time.Duration
	Run      func(ctx context.Context, tx pgx.Tx) error
}

// runScheduler checks every job at start and then on its interval, until ctx
// is cancelled. It returns a function that waits for the job goroutines.
func runScheduler(ctx context.Context, pool *db.Pool, jobs []Job) (wait func()) {
	var wg sync.WaitGroup
	for _, job := range jobs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			runJob(ctx, pool, job)
			ticker := time.NewTicker(job.Interval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					runJob(ctx, pool, job)
				}
			}
		}()
	}
	return wg.Wait
}

// runJob runs a job if this worker gets its lock and no worker has run it
// within its interval (last runs are recorded in worker_job_runs), so each
// job runs once per interval across all workers.
func runJob(ctx context.Context, pool *db.Pool, job Job) {
	start := time.Now()
	ran := false
	err := pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		locked, err := q.TryAdvisoryXactLock(ctx, dbgen.TryAdvisoryXactLockParams{
			Namespace: db.LockNamespace, Key: job.LockKey,
		})
		if err != nil || !locked {
			return err
		}
		last, err := q.JobLastRun(ctx, job.Name)
		switch {
		case err == nil && time.Since(last.Time) < job.Interval-time.Minute:
			return nil // another worker ran it recently
		case err != nil && !errors.Is(err, pgx.ErrNoRows):
			return err
		}
		ran = true
		if err := job.Run(ctx, tx); err != nil {
			return err
		}
		return q.RecordJobRun(ctx, job.Name)
	})
	switch {
	case err != nil && ctx.Err() == nil:
		slog.ErrorContext(ctx, "job failed", "job", job.Name, "err", err)
	case ran:
		slog.InfoContext(ctx, "job done", "job", job.Name, "duration", time.Since(start).String())
	}
}

// Outbox retention (docs/05 §5): processed events 7 days, dead-lettered
// events 30 days (time to inspect and replay them).
const (
	outboxRetention     = 7 * 24 * time.Hour
	outboxDeadRetention = 30 * 24 * time.Hour
)

// auditMonthsAhead is how many future monthly audit partitions to keep ready.
const auditMonthsAhead = 3

// defaultJobs are the maintenance jobs every worker schedules.
func defaultJobs() []Job {
	return []Job{
		{
			Name: "audit_partitions", LockKey: db.LockJobAuditPartitions, Interval: 24 * time.Hour,
			Run: func(ctx context.Context, tx pgx.Tx) error {
				return dbgen.New(tx).EnsureAuditPartitions(ctx, auditMonthsAhead)
			},
		},
		{
			// Used private_key_jwt jti values are needed only until their
			// assertion expires (docs/05 §2.4).
			Name: "client_assertion_purge", LockKey: db.LockJobAssertionPurge, Interval: time.Hour,
			Run: func(ctx context.Context, tx pgx.Tx) error {
				_, err := dbgen.New(tx).PurgeUsedClientAssertions(ctx)
				return err
			},
		},
		{
			Name: "idempotency_purge", LockKey: db.LockJobIdempotency, Interval: time.Hour,
			Run: func(ctx context.Context, tx pgx.Tx) error {
				_, err := dbgen.New(tx).PurgeIdempotencyKeys(ctx)
				return err
			},
		},
		{
			// The link stops working on time without it; this is for the
			// audit log and the Tenant's list (docs/04 F8).
			Name: "invitation_expiry", LockKey: db.LockJobInvitations, Interval: 15 * time.Minute,
			Run: func(ctx context.Context, tx pgx.Tx) error {
				_, err := tenancy.ExpireInvitations(ctx, tx)
				return err
			},
		},
		{
			Name: "webhook_purge", LockKey: db.LockJobWebhookPurge, Interval: time.Hour, Run: webhooks.Purge,
		},
		{
			Name: "outbox_purge", LockKey: db.LockJobOutboxPurge, Interval: time.Hour,
			Run: func(ctx context.Context, tx pgx.Tx) error {
				n, err := dbgen.New(tx).PurgeProcessedOutbox(ctx, dbgen.PurgeProcessedOutboxParams{
					ProcessedOlderThanSeconds: outboxRetention.Seconds(),
					DeadOlderThanSeconds:      outboxDeadRetention.Seconds(),
				})
				if err == nil && n > 0 {
					slog.InfoContext(ctx, "purged processed outbox events", "count", n)
				}
				return err
			},
		},
	}
}
