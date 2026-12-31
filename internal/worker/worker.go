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
	"slices"
	"sync"

	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/backchannel"
	"github.com/fireab/iam/internal/events"
	"github.com/fireab/iam/internal/events/webhooks"
	"github.com/fireab/iam/internal/notice"
	"github.com/fireab/iam/internal/onboarding"
	"github.com/fireab/iam/internal/platform/config"
	"github.com/fireab/iam/internal/platform/crypto"
	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/policy"
	"github.com/fireab/iam/internal/server"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/tenancy"
	"github.com/fireab/iam/internal/token"
)

// Run runs the outbox dispatcher, the webhook sender, the scheduled jobs and the internal
// listener (/metrics, /health/*) until ctx is cancelled. It then lets the
// first two finish their current batch and waits for running jobs, so the
// database pool is not closed under them.
func Run(ctx context.Context, cfg config.Config, deps server.Deps, pool *db.Pool, keyring *crypto.Keyring, notices *notice.Sender, invitations *onboarding.Sender, args []string) error {
	fs := flag.NewFlagSet("worker", flag.ContinueOnError)
	metricsAddr := fs.String("metrics-addr", cfg.MetricsAddr, "internal metrics listen address (overrides IAM_METRICS_ADDR)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	dispatcher := newDispatcher(pool, backchannel.New(pool, token.NewKeyStore(pool, keyring), cfg.Issuer), notices, invitations)
	hooks := webhooks.NewSender(pool, keyring, cfg.Env == config.EnvDev)
	jobs := newScheduler(pool, defaultJobs())
	deps.Metrics.Registry.MustRegister(slices.Concat(dispatcher.Collectors(), hooks.Collectors(), jobs.Collectors())...)

	slog.InfoContext(ctx, "worker started")
	var wg sync.WaitGroup
	wg.Go(func() { dispatcher.Run(ctx) })
	wg.Go(func() { hooks.Run(ctx) })
	waitJobs := jobs.start(ctx)

	err := server.RunInternal(ctx, *metricsAddr, deps)
	wg.Wait()
	waitJobs()
	slog.Info("worker stopping")
	return err
}

// newDispatcher returns the outbox dispatcher with every handler registered.
// A type without one fails loudly ("no handler") and is dead-lettered after
// a day, so every published type is listed here or in webhooks.EventTypes.
func newDispatcher(pool *db.Pool, logout *backchannel.Sender, notices *notice.Sender, invitations *onboarding.Sender) *events.Dispatcher {
	dispatcher := events.NewDispatcher(pool)
	for _, t := range webhooks.EventTypes {
		dispatcher.Handle(t, webhooks.FanOut)
	}
	for _, t := range unconsumedEventTypes {
		dispatcher.Handle(t, acknowledge)
	}
	dispatcher.Handle(session.EventBackchannelLogout, logout.Handle)
	dispatcher.Handle(session.EventSecurityNotice, notices.Handle)
	dispatcher.Handle(tenancy.EventInvitationSend, invitations.Handle)
	return dispatcher
}

// unconsumedEventTypes are published but nothing outside the module that
// publishes them reacts to them yet. Those about an Account belong to no
// Tenant, so no webhook gets them (webhooks.EventTypes).
var unconsumedEventTypes = []string{
	"account.created", "account.deletion_requested", "account.deletion_cancelled", "credential.changed", "mfa.enrolled", "mfa.removed",
	"login.succeeded", "login.failed", "session.revoked",
	"tenant.created", // no endpoint can exist yet
	policy.ActionTenantPolicyUpdated, policy.ActionClientPolicyUpdated,
	webhooks.EventTest, // queued to its endpoint already
}

// acknowledge marks an event delivered without doing anything.
func acknowledge(context.Context, pgx.Tx, events.Delivery) error { return nil }
