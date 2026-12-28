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

	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/backchannel"
	"github.com/fireab/iam/internal/events"
	"github.com/fireab/iam/internal/notice"
	"github.com/fireab/iam/internal/onboarding"
	"github.com/fireab/iam/internal/platform/config"
	"github.com/fireab/iam/internal/platform/crypto"
	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/server"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/tenancy"
	"github.com/fireab/iam/internal/token"
)

// Run runs the outbox dispatcher, the scheduled jobs and the internal
// listener (/metrics, /health/*) until ctx is cancelled. It then lets the
// dispatcher finish its current batch and waits for running jobs, so the
// database pool is not closed under them.
func Run(ctx context.Context, cfg config.Config, deps server.Deps, pool *db.Pool, keyring *crypto.Keyring, notices *notice.Sender, invitations *onboarding.Sender, args []string) error {
	fs := flag.NewFlagSet("worker", flag.ContinueOnError)
	metricsAddr := fs.String("metrics-addr", cfg.MetricsAddr, "internal metrics listen address (overrides IAM_METRICS_ADDR)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	dispatcher := newDispatcher(pool, backchannel.New(pool, token.NewKeyStore(pool, keyring), cfg.Issuer), notices, invitations)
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

// newDispatcher returns the outbox dispatcher with every handler registered.
// Handlers (webhooks, notifications) are added here as their milestones
// land. Until webhook fan-out exists (M5), events with no consumer yet are
// acknowledged, so they do not retry for a day and dead-letter; an
// unlisted type still fails loudly ("no handler").
func newDispatcher(pool *db.Pool, logout *backchannel.Sender, notices *notice.Sender, invitations *onboarding.Sender) *events.Dispatcher {
	dispatcher := events.NewDispatcher(pool)
	for _, t := range unconsumedEventTypes {
		dispatcher.Handle(t, acknowledge)
	}
	dispatcher.Handle(session.EventBackchannelLogout, logout.Handle)
	dispatcher.Handle(session.EventSecurityNotice, notices.Handle)
	dispatcher.Handle(tenancy.EventInvitationSend, invitations.Handle)
	return dispatcher
}

// unconsumedEventTypes are published today but have no consumer yet; the
// webhook fan-out (M5) replaces acknowledge for them.
var unconsumedEventTypes = []string{
	"account.created",
	"tenant.created", "membership.invited", "membership.created", "membership.suspended", "membership.removed",
	"client.created", "client.updated", "client.secret_reset",
	"credential.changed", "mfa.enrolled", "mfa.removed",
	"login.succeeded", "login.failed",
	"security.refresh_reuse_detected",
	"session.revoked", "grant.revoked",
}

// acknowledge marks an event delivered without doing anything.
func acknowledge(context.Context, pgx.Tx, events.Delivery) error { return nil }
