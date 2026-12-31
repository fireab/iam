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

// DeletionGrace is how long a deletion can be cancelled (docs/04 F15). After
// it the Account's data is purged.
const DeletionGrace = 14 * 24 * time.Hour

// RequestDeletion sets an active Account to pending_deletion in tx, audits and
// publishes account.deletion_requested, and returns when the data is purged.
// Nobody can sign in to it until CancelDeletion. The caller ends its IAM
// Sessions and Memberships. ErrNotActive if it is not active.
func RequestDeletion(ctx context.Context, tx pgx.Tx, accountID uuid.UUID, by audit.Actor) (time.Time, error) {
	row, err := dbgen.New(tx).RequestAccountDeletion(ctx, accountID)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, ErrNotActive
	}
	if err != nil {
		return time.Time{}, fmt.Errorf("identity: request deletion: %w", err)
	}
	purge := row.DeletionRequestedAt.Time.Add(DeletionGrace)
	return purge, deletionChanged(ctx, tx, accountID, "account.deletion_requested", map[string]any{"purge_after": purge.UTC().Format(time.RFC3339)}, by)
}

// CancelDeletion makes an Account active again in tx, if its DeletionGrace is
// not over at now.
// ErrNotFound if it is not being deleted, or that time is over.
func CancelDeletion(ctx context.Context, tx pgx.Tx, accountID uuid.UUID, now time.Time, by audit.Actor) error {
	n, err := dbgen.New(tx).CancelAccountDeletion(ctx, dbgen.CancelAccountDeletionParams{
		ID: accountID, Since: db.At(now.Add(-DeletionGrace)),
	})
	if err != nil {
		return fmt.Errorf("identity: cancel deletion: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return deletionChanged(ctx, tx, accountID, "account.deletion_cancelled", nil, by)
}

func deletionChanged(ctx context.Context, tx pgx.Tx, accountID uuid.UUID, action string, details map[string]any, by audit.Actor) error {
	if err := record(ctx, tx, by, action, "account", accountID, accountID, details); err != nil {
		return err
	}
	if _, err := events.Publish(ctx, tx, events.Event{Type: action, Payload: map[string]any{"account_id": accountID}}); err != nil {
		return fmt.Errorf("identity: %w", err)
	}
	return nil
}
