package worker

import (
	"context"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/platform/db/dbgen"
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

// runScheduler runs every job once at start and then on its interval, until
// ctx is cancelled.
func runScheduler(ctx context.Context, pool *db.Pool, jobs []Job) {
	for _, job := range jobs {
		go func() {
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
}

// runJob runs one job if this worker gets its lock.
func runJob(ctx context.Context, pool *db.Pool, job Job) {
	start := time.Now()
	ran := false
	err := pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		locked, err := dbgen.New(tx).TryAdvisoryXactLock(ctx, dbgen.TryAdvisoryXactLockParams{
			Namespace: db.LockNamespace, Key: job.LockKey,
		})
		if err != nil || !locked {
			return err
		}
		ran = true
		return job.Run(ctx, tx)
	})
	switch {
	case err != nil && ctx.Err() == nil:
		slog.ErrorContext(ctx, "job failed", "job", job.Name, "err", err)
	case ran:
		slog.InfoContext(ctx, "job done", "job", job.Name, "duration", time.Since(start).String())
	}
}

// outboxRetention is how long processed outbox events are kept (docs/05 §5).
const outboxRetention = 7 * 24 * time.Hour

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
			Name: "outbox_purge", LockKey: db.LockJobOutboxPurge, Interval: time.Hour,
			Run: func(ctx context.Context, tx pgx.Tx) error {
				n, err := dbgen.New(tx).PurgeProcessedOutbox(ctx, outboxRetention.Seconds())
				if err == nil && n > 0 {
					slog.InfoContext(ctx, "purged processed outbox events", "count", n)
				}
				return err
			},
		},
	}
}
