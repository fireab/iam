package identity

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/events"
	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/platform/db/dbgen"
)

// An Orphaned Account (no Membership) is purged after OrphanMonths without a
// login, and OrphanWarning after it was told so (docs/04 F15).
const (
	OrphanMonths  = 12
	OrphanWarning = 30 * 24 * time.Hour
)

// Why an Account was purged, in the audit log.
const (
	PurgedDeleted  = "deletion_requested"
	PurgedOrphaned = "orphaned"
)

// DeletionsDue lists Accounts whose DeletionGrace is over at now.
func DeletionsDue(ctx context.Context, tx pgx.Tx, now time.Time, limit int32) ([]uuid.UUID, error) {
	ids, err := dbgen.New(tx).ListDeletionsDue(ctx, dbgen.ListDeletionsDueParams{Before: db.At(now.Add(-DeletionGrace)), Batch: limit})
	if err != nil {
		return nil, fmt.Errorf("identity: list deletions due: %w", err)
	}
	return ids, nil
}

// OrphansToWarn lists Orphaned Accounts that are purged OrphanWarning after
// now, unless they sign in, and were not told yet.
func OrphansToWarn(ctx context.Context, tx pgx.Tx, now time.Time, limit int32) ([]uuid.UUID, error) {
	ids, err := dbgen.New(tx).ListOrphansToWarn(ctx, dbgen.ListOrphansToWarnParams{Before: db.At(orphanSince(now.Add(OrphanWarning))), Batch: limit})
	if err != nil {
		return nil, fmt.Errorf("identity: list orphans to warn: %w", err)
	}
	return ids, nil
}

// OrphansDue lists Orphaned Accounts to purge at now.
func OrphansDue(ctx context.Context, tx pgx.Tx, now time.Time, limit int32) ([]uuid.UUID, error) {
	ids, err := dbgen.New(tx).ListOrphansDue(ctx, dbgen.ListOrphansDueParams{
		WarnedBefore: db.At(now.Add(-OrphanWarning)), Before: db.At(orphanSince(now)), Batch: limit,
	})
	if err != nil {
		return nil, fmt.Errorf("identity: list orphans due: %w", err)
	}
	return ids, nil
}

// orphanSince is the latest last login of an Orphaned Account purged at t.
func orphanSince(t time.Time) time.Time { return t.UTC().AddDate(0, -OrphanMonths, 0) }

// ForgetOrphanWarnings clears the warning of Accounts that have a Membership
// again or signed in since, so that the next one gives the full time again.
func ForgetOrphanWarnings(ctx context.Context, tx pgx.Tx) error {
	if err := dbgen.New(tx).ClearOrphanWarnings(ctx); err != nil {
		return fmt.Errorf("identity: clear orphan warnings: %w", err)
	}
	return nil
}

// MarkOrphanWarned records in tx that the Account is told now that it will be
// purged, audited as account.orphan_warned. false: it is no longer one to
// warn. The caller sends the notice.
func MarkOrphanWarned(ctx context.Context, tx pgx.Tx, accountID uuid.UUID, now time.Time) (bool, error) {
	n, err := dbgen.New(tx).MarkOrphanWarned(ctx, dbgen.MarkOrphanWarnedParams{ID: accountID, Now: db.At(now), Before: db.At(orphanSince(now.Add(OrphanWarning)))})
	if err != nil {
		return false, fmt.Errorf("identity: mark orphan warned: %w", err)
	}
	if n == 0 {
		return false, nil
	}
	return true, record(ctx, tx, audit.Actor{Type: audit.ActorSystem}, "account.orphan_warned", "account", accountID, accountID,
		map[string]any{"purge_after": now.Add(OrphanWarning).UTC().Format(time.RFC3339)})
}

// LockOrphan keeps everybody from adding a Membership to the Account, or
// signing in to it, until tx ends. Without it, one added at this moment would
// go unseen. false: the Account is gone already.
func LockOrphan(ctx context.Context, tx pgx.Tx, accountID uuid.UUID) (bool, error) {
	_, err := dbgen.New(tx).LockAccount(ctx, accountID)
	return lockResult(err)
}

// LockDeletionDue does the same for an Account whose DeletionGrace is over at
// now. false: its deletion is not due, or was cancelled.
func LockDeletionDue(ctx context.Context, tx pgx.Tx, accountID uuid.UUID, now time.Time) (bool, error) {
	_, err := dbgen.New(tx).LockDeletionDue(ctx, dbgen.LockDeletionDueParams{ID: accountID, Before: db.At(now.Add(-DeletionGrace))})
	return lockResult(err)
}

// lockResult turns the error of a query that locks one row into whether it did.
func lockResult(err error) (bool, error) {
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("identity: lock account: %w", err)
	}
	return true, nil
}

// PurgeDeleted deletes an Account whose DeletionGrace is over at now, with
// everything that belongs to it: Global Profile, Identifiers, Credentials, IAM
// Sessions, Consents. tx is platform-scoped, has locked it (LockDeletionDue)
// and has ended its Memberships.
// Its personal data is scrubbed from the audit log, which gets
// account.purged. false: its deletion is not due, or was cancelled.
func PurgeDeleted(ctx context.Context, tx pgx.Tx, accountID uuid.UUID, now time.Time) (bool, error) {
	n, err := dbgen.New(tx).PurgeDeletedAccount(ctx, dbgen.PurgeDeletedAccountParams{ID: accountID, Before: db.At(now.Add(-DeletionGrace))})
	return purged(ctx, tx, accountID, n, err, PurgedDeleted)
}

// PurgeOrphan is PurgeDeleted for an Orphaned Account (LockOrphan) that was
// warned OrphanWarning ago. false: it is not one any more.
func PurgeOrphan(ctx context.Context, tx pgx.Tx, accountID uuid.UUID, now time.Time) (bool, error) {
	n, err := dbgen.New(tx).PurgeOrphanedAccount(ctx, dbgen.PurgeOrphanedAccountParams{
		ID: accountID, WarnedBefore: db.At(now.Add(-OrphanWarning)), Before: db.At(orphanSince(now)),
	})
	return purged(ctx, tx, accountID, n, err, PurgedOrphaned)
}

func purged(ctx context.Context, tx pgx.Tx, accountID uuid.UUID, rows int64, err error, reason string) (bool, error) {
	if err != nil {
		return false, fmt.Errorf("identity: purge account: %w", err)
	}
	if rows == 0 {
		return false, nil
	}
	if err := audit.ScrubAccount(ctx, tx, accountID); err != nil {
		return false, err
	}
	// They can hold what a Platform Admin wrote about the Account.
	if err := events.DeleteNotices(ctx, tx, accountID); err != nil {
		return false, fmt.Errorf("identity: %w", err)
	}
	return true, record(ctx, tx, audit.Actor{Type: audit.ActorSystem}, "account.purged", "account", accountID, accountID, map[string]any{"reason": reason})
}
