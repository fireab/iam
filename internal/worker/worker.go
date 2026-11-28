// Package worker runs background jobs (`iam worker`): draining the outbox
// (webhooks, email, SMS) and scheduled jobs such as key rotation, purges and
// audit retention. Jobs take PostgreSQL advisory locks so several workers can
// run safely (docs/02-architecture.md §2). Jobs are registered here as their
// milestones land.
package worker

import (
	"context"
	"flag"
	"log/slog"
	"sync"

	"github.com/fireab/iam/internal/events"
	"github.com/fireab/iam/internal/platform/config"
	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/server"
)

// Run runs the outbox dispatcher, the scheduled jobs and the internal
// listener (/metrics, /health/*) until ctx is cancelled. It then lets the
// dispatcher finish its current batch and waits for running jobs, so the
// database pool is not closed under them.
func Run(ctx context.Context, cfg config.Config, deps server.Deps, pool *db.Pool, args []string) error {
	fs := flag.NewFlagSet("worker", flag.ContinueOnError)
	metricsAddr := fs.String("metrics-addr", cfg.MetricsAddr, "internal metrics listen address (overrides IAM_METRICS_ADDR)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	dispatcher := events.NewDispatcher(pool)
	// Event handlers (webhooks, notifications, back-channel logout) are
	// registered here as their milestones land.
	deps.Metrics.Registry.MustRegister(dispatcher.Collectors()...)

	slog.InfoContext(ctx, "worker started")
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		dispatcher.Run(ctx)
	}()
	waitJobs := runScheduler(ctx, pool, defaultJobs())

	err := server.RunInternal(ctx, *metricsAddr, deps)
	wg.Wait()
	waitJobs()
	slog.Info("worker stopping")
	return err
}
