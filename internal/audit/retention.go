package audit

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/platform/db/dbgen"
)

// retentionMonths is how long events are kept (docs/05 §5).
const retentionMonths = 12

// ScrubAccount removes the personal data of an Account that tx, which is
// platform-scoped, has purged: the IP and User-Agent of what it did, and the
// reasons given about it. The events stay, with the Account's ID, and their
// chains still verify. It fails while the Account exists.
func ScrubAccount(ctx context.Context, tx pgx.Tx, accountID uuid.UUID) error {
	if _, err := dbgen.New(tx).ScrubAuditAccount(ctx, accountID); err != nil {
		return fmt.Errorf("audit: scrub account: %w", err)
	}
	return nil
}

// DropOld drops the monthly partitions whose events are all older than the
// retention, in a platform-scoped tx, and returns how many. Their chains
// continue from a checkpoint.
func DropOld(ctx context.Context, tx pgx.Tx) (int64, error) {
	n, err := dbgen.New(tx).DropAuditPartitions(ctx, retentionMonths)
	if err != nil {
		return 0, fmt.Errorf("audit: drop old partitions: %w", err)
	}
	return int64(n), nil
}
