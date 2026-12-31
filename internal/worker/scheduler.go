package worker

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/fireab/iam/internal/audit"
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
	// Run does the work and returns how much it changed (rows, Accounts...).
	// What it did in r.Tx is undone when it fails.
	Run func(ctx context.Context, r JobRun) (int64, error)
}

// JobRun is one run of a Job.
type JobRun struct {
	Tx pgx.Tx // platform scope; holds the job's lock until it ends
	// Pool is for a job that does each item in a transaction of its own, so
	// that one that fails does not undo or stop the others.
	Pool *db.Pool
	// Now is the time of the run. A job compares with it, not with the clock,
	// so tests can choose it.
	Now time.Time
}

// retryAfter is when a failed job runs again, if its interval is longer.
const retryAfter = 5 * time.Minute

// scheduler runs jobs and measures them.
type scheduler struct {
	pool     *db.Pool
	jobs     []Job
	runs     *prometheus.CounterVec
	affected *prometheus.CounterVec
	success  *prometheus.GaugeVec
}

func newScheduler(pool *db.Pool, jobs []Job) *scheduler {
	s := &scheduler{
		pool: pool, jobs: jobs,
		runs: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "iam_job_runs_total", Help: "Runs of the scheduled jobs in this worker, by result (success or failure).",
		}, []string{"job", "result"}),
		affected: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "iam_job_affected_total", Help: "What the scheduled jobs deleted or changed: rows, Accounts, Tenants, partitions.",
		}, []string{"job"}),
		success: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "iam_job_last_success_timestamp_seconds", Help: "When a scheduled job last succeeded, in any worker.",
		}, []string{"job"}),
	}
	for _, j := range jobs { // so that the first failure is an increase
		s.runs.WithLabelValues(j.Name, "success")
		s.runs.WithLabelValues(j.Name, "failure")
		s.affected.WithLabelValues(j.Name)
	}
	return s
}

// Collectors returns the scheduler's metrics.
func (s *scheduler) Collectors() []prometheus.Collector {
	return []prometheus.Collector{s.runs, s.affected, s.success}
}

// start checks every job now and then on its interval, until ctx is
// cancelled. It returns a function that waits for the job goroutines.
func (s *scheduler) start(ctx context.Context) (wait func()) {
	var wg sync.WaitGroup
	for _, job := range s.jobs {
		wg.Go(func() {
			for {
				next := job.Interval
				if !s.run(ctx, job, time.Now()) {
					next = min(next, retryAfter)
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(next):
				}
			}
		})
	}
	return wg.Wait
}

// run runs a job if this worker gets its lock and no worker has run it
// within its interval (last runs are recorded in worker_job_runs), so each
// job runs once per interval across all workers. A run that changed something
// is audited as job.completed. false: it failed, and may run again at once.
func (s *scheduler) run(ctx context.Context, job Job, now time.Time) bool {
	start := time.Now()
	ran := false
	var n int64
	err := s.pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		locked, err := q.TryAdvisoryXactLock(ctx, dbgen.TryAdvisoryXactLockParams{
			Namespace: db.LockNamespace, Key: job.LockKey,
		})
		if err != nil || !locked {
			return err
		}
		last, err := q.JobLastRun(ctx, job.Name)
		switch {
		case err == nil && now.Sub(last.Time) < job.Interval-time.Minute:
			s.success.WithLabelValues(job.Name).Set(float64(last.Time.Unix()))
			return nil // another worker ran it recently
		case err != nil && !errors.Is(err, pgx.ErrNoRows):
			return err
		}
		ran = true
		if n, err = job.Run(ctx, JobRun{Tx: tx, Pool: s.pool, Now: now}); err != nil {
			return err
		}
		if n > 0 {
			if _, err := audit.Append(ctx, tx, audit.Event{
				ActorType: audit.ActorSystem, Action: "job.completed", TargetType: "job", Result: audit.Success,
				Details: map[string]any{"job": job.Name, "affected": n},
			}); err != nil {
				return fmt.Errorf("worker: %w", err)
			}
		}
		return q.RecordJobRun(ctx, job.Name)
	})
	switch {
	case err != nil && ctx.Err() != nil:
		return false // the worker is stopping
	case err != nil:
		s.runs.WithLabelValues(job.Name, "failure").Inc()
		slog.ErrorContext(ctx, "job failed", "job", job.Name, "err", err)
		return false
	case ran:
		s.runs.WithLabelValues(job.Name, "success").Inc()
		s.affected.WithLabelValues(job.Name).Add(float64(n))
		s.success.WithLabelValues(job.Name).Set(float64(now.Unix()))
		slog.InfoContext(ctx, "job done", "job", job.Name, "affected", n, "duration", time.Since(start).String())
	}
	return true
}
