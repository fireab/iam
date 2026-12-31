package events

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/platform/db/dbgen"
)

// DeleteNotices deletes the security notices (account.security_notice) to an
// Account that tx, which is platform-scoped, has purged, sent or not.
func DeleteNotices(ctx context.Context, tx pgx.Tx, accountID uuid.UUID) error {
	if err := dbgen.New(tx).DeleteNoticesOf(ctx, accountID.String()); err != nil {
		return fmt.Errorf("events: delete notices: %w", err)
	}
	return nil
}
