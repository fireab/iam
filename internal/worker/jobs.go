package worker

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/events/webhooks"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/platform/db/dbgen"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/tenancy"
)

// Retention (docs/05 §5). Processed outbox events 7 days, dead-lettered ones
// 30 days (time to inspect and replay them), SMS counts 90 days.
const (
	outboxRetention     = 7 * 24 * time.Hour
	outboxDeadRetention = 30 * 24 * time.Hour
	smsUsageRetention   = 90 * 24 * time.Hour
	// assertionMargin covers clock differences between hosts.
	assertionMargin = 5 * time.Minute
)

// auditMonthsAhead is how many future monthly audit partitions to keep ready.
const auditMonthsAhead = 3

// itemsPerRun bounds one run of a job that works item by item; the rest waits
// for the next.
const itemsPerRun = 500

// defaultJobs are the maintenance and lifecycle jobs (docs/04 F15, docs/05 §5)
// every worker schedules.
func defaultJobs() []Job {
	return []Job{
		{Name: "audit_partitions", LockKey: db.LockJobAuditPartitions, Interval: 24 * time.Hour, Run: func(ctx context.Context, r JobRun) (int64, error) {
			return 0, dbgen.New(r.Tx).EnsureAuditPartitions(ctx, auditMonthsAhead)
		}},
		{Name: "audit_retention", LockKey: db.LockJobAuditRetention, Interval: 24 * time.Hour, Run: dropOldAudit},
		// Used private_key_jwt jti values are needed only until their
		// assertion expires (docs/05 §2.4).
		{Name: "client_assertion_purge", LockKey: db.LockJobAssertionPurge, Interval: time.Hour, Run: func(ctx context.Context, r JobRun) (int64, error) {
			return dbgen.New(r.Tx).PurgeUsedClientAssertions(ctx, db.At(r.Now.Add(-assertionMargin)))
		}},
		{Name: "idempotency_purge", LockKey: db.LockJobIdempotency, Interval: time.Hour, Run: func(ctx context.Context, r JobRun) (int64, error) {
			return dbgen.New(r.Tx).PurgeIdempotencyKeys(ctx, db.At(r.Now))
		}},
		// The link stops working on time without it; this is for the audit log
		// and the Tenant's list (docs/04 F8).
		{Name: "invitation_expiry", LockKey: db.LockJobInvitations, Interval: 15 * time.Minute, Run: expireInvitations},
		{Name: "webhook_purge", LockKey: db.LockJobWebhookPurge, Interval: time.Hour, Run: func(ctx context.Context, r JobRun) (int64, error) {
			return webhooks.Purge(ctx, r.Tx, r.Now)
		}},
		{Name: "outbox_purge", LockKey: db.LockJobOutboxPurge, Interval: time.Hour, Run: func(ctx context.Context, r JobRun) (int64, error) {
			return dbgen.New(r.Tx).PurgeProcessedOutbox(ctx, dbgen.PurgeProcessedOutboxParams{
				ProcessedBefore: db.At(r.Now.Add(-outboxRetention)), DeadBefore: db.At(r.Now.Add(-outboxDeadRetention)),
			})
		}},
		{Name: "session_purge", LockKey: db.LockJobSessionPurge, Interval: 24 * time.Hour, Run: func(ctx context.Context, r JobRun) (int64, error) {
			return session.Purge(ctx, r.Tx, r.Now)
		}},
		{Name: "sms_usage_purge", LockKey: db.LockJobSMSUsagePurge, Interval: 24 * time.Hour, Run: func(ctx context.Context, r JobRun) (int64, error) {
			return dbgen.New(r.Tx).PurgeSMSUsage(ctx, pgtype.Date{Time: r.Now.UTC().Add(-smsUsageRetention), Valid: true})
		}},
		{Name: "account_purge", LockKey: db.LockJobAccountPurge, Interval: time.Hour, Run: purgeDeletedAccounts},
		{Name: "orphaned_accounts", LockKey: db.LockJobOrphans, Interval: time.Hour, Run: orphanedAccounts},
		{Name: "tenant_purge", LockKey: db.LockJobTenantPurge, Interval: time.Hour, Run: purgeTenants},
	}
}

// dropOldAudit has its own transaction, so that nobody waits for the audit log
// while run waits for a chain of it.
func dropOldAudit(ctx context.Context, r JobRun) (n int64, err error) {
	err = r.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		n, err = audit.DropOld(ctx, tx)
		return err
	})
	return n, err
}

// expireInvitations has its own transaction: it holds the audit chains of
// Tenants, and run then takes the platform's.
func expireInvitations(ctx context.Context, r JobRun) (int64, error) {
	var n int
	err := r.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		var err error
		n, err = tenancy.ExpireInvitations(ctx, tx, r.Now)
		return err
	})
	return int64(n), err
}

// lister lists the IDs a job has to work on.
type lister func(ctx context.Context, tx pgx.Tx, now time.Time, limit int32) ([]uuid.UUID, error)

// forEach lists what is due and does each in a transaction of its own. do
// checks again that it still is, and reports whether it changed anything. One
// that fails is left for the next run, which the error brings forward; the
// number returned with it counts the others.
func forEach(ctx context.Context, r JobRun, due lister, do func(tx pgx.Tx, id uuid.UUID) (bool, error)) (int64, error) {
	ids, err := due(ctx, r.Tx, r.Now, itemsPerRun)
	if err != nil {
		return 0, err
	}
	var n int64
	var errs []error
	for _, id := range ids {
		if ctx.Err() != nil {
			return n, ctx.Err()
		}
		var done bool
		err := r.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
			var err error
			done, err = do(tx, id)
			return err
		})
		switch {
		case err != nil:
			errs = append(errs, fmt.Errorf("%s: %w", id, err))
		case done:
			n++
		}
	}
	return n, errors.Join(errs...)
}

// purgeDeletedAccounts purges Accounts whose deletion can no longer be
// cancelled (docs/04 F15).
func purgeDeletedAccounts(ctx context.Context, r JobRun) (int64, error) {
	return forEach(ctx, r, identity.DeletionsDue, func(tx pgx.Tx, id uuid.UUID) (bool, error) {
		if ok, err := identity.LockDeletionDue(ctx, tx, id, r.Now); err != nil || !ok {
			return false, err
		}
		// Its Memberships ended when the deletion was asked for, but a Tenant
		// may have invited it since.
		if err := tenancy.EndMemberships(ctx, tx, id, audit.Actor{Type: audit.ActorSystem}); err != nil {
			return false, err
		}
		return identity.PurgeDeleted(ctx, tx, id, r.Now)
	})
}

// orphanedAccounts purges the Orphaned Accounts that were warned in time, and
// warns those whose time comes next (docs/04 F15).
func orphanedAccounts(ctx context.Context, r JobRun) (int64, error) {
	if err := r.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error { return identity.ForgetOrphanWarnings(ctx, tx) }); err != nil {
		return 0, err
	}
	purged, purgeErr := forEach(ctx, r, identity.OrphansDue, func(tx pgx.Tx, id uuid.UUID) (bool, error) {
		if ok, err := identity.LockOrphan(ctx, tx, id); err != nil || !ok {
			return false, err
		}
		return identity.PurgeOrphan(ctx, tx, id, r.Now)
	})
	warned, warnErr := forEach(ctx, r, identity.OrphansToWarn, func(tx pgx.Tx, id uuid.UUID) (bool, error) {
		return warnOrphan(ctx, tx, id, r.Now)
	})
	return purged + warned, errors.Join(purgeErr, warnErr)
}

// warnOrphan tells an Orphaned Account that it will be purged. If it has only
// a phone, the Tenant it signed in to last pays for the SMS: it has none now.
func warnOrphan(ctx context.Context, tx pgx.Tx, id uuid.UUID, now time.Time) (bool, error) {
	if ok, err := identity.LockOrphan(ctx, tx, id); err != nil || !ok {
		return false, err
	}
	if ok, err := identity.MarkOrphanWarned(ctx, tx, id, now); err != nil || !ok {
		return false, err
	}
	payer, err := tenancy.LastTenant(ctx, tx, id)
	if err != nil {
		return false, err
	}
	return true, session.PublishNotice(ctx, tx, nil, id, session.NoticeOrphanWarning, "", map[string]any{"payer_id": payer})
}

// purgeTenants purges Tenants suspended for longer than they can be restored
// (docs/04 F15).
func purgeTenants(ctx context.Context, r JobRun) (int64, error) {
	return forEach(ctx, r, tenancy.TenantsToPurge, func(tx pgx.Tx, id uuid.UUID) (bool, error) {
		return tenancy.PurgeTenant(ctx, tx, id, r.Now, audit.Actor{Type: audit.ActorSystem})
	})
}
