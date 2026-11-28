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

	"github.com/fireab/iam/internal/platform/config"
	"github.com/fireab/iam/internal/server"
)

// Run serves the worker's internal listener (/metrics, /health/*) and blocks
// until ctx is cancelled. Jobs will run alongside it.
func Run(ctx context.Context, cfg config.Config, deps server.Deps, args []string) error {
	fs := flag.NewFlagSet("worker", flag.ContinueOnError)
	metricsAddr := fs.String("metrics-addr", cfg.MetricsAddr, "internal metrics listen address (overrides IAM_METRICS_ADDR)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	slog.InfoContext(ctx, "worker started")
	err := server.RunInternal(ctx, *metricsAddr, deps)
	slog.Info("worker stopping")
	return err
}
