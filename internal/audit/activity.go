package audit

import (
	"context"
	"fmt"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/fireab/iam/internal/platform/db/dbgen"
)

// Position is a place in a list ordered by time. The zero value is its start.
type Position struct {
	At time.Time
	ID uuid.UUID
}

// Activity returns a page of what happened to an Account, in any Tenant and
// none, newest first and only these actions. tx is account-scoped. Who else
// did it, and from where, is for the caller to leave out.
func Activity(ctx context.Context, tx pgx.Tx, accountID uuid.UUID, actions []string, before Position, pageSize int32) ([]Entry, error) {
	if before.At.IsZero() {
		before.At = time.Unix(math.MaxInt32*4, 0)
	}
	rows, err := dbgen.New(tx).ListAccountActivity(ctx, dbgen.ListAccountActivityParams{
		AccountID: uuid.NullUUID{UUID: accountID, Valid: true}, Actions: actions,
		BeforeTime: pgtype.Timestamptz{Time: before.At, Valid: true}, BeforeID: before.ID, PageSize: pageSize,
	})
	if err != nil {
		return nil, fmt.Errorf("audit: activity: %w", err)
	}
	return entries(rows)
}
