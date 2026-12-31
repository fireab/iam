package session

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/fireab/iam/internal/platform/db/dbgen"
)

// Retention (docs/05 §5), counted from when a row was used, revoked or
// expired, whichever came first. A session outlives none of its Grants.
const (
	refreshTokenRetention = 30 * 24 * time.Hour
	sessionRetention      = 90 * 24 * time.Hour
)

// Purge deletes the refresh tokens, Grants and IAM Sessions whose retention
// is over at now, in a platform-scoped tx, and returns how many.
func Purge(ctx context.Context, tx pgx.Tx, now time.Time) (int64, error) {
	q := dbgen.New(tx)
	over := func(d time.Duration) pgtype.Timestamptz { return pgtype.Timestamptz{Time: now.Add(-d), Valid: true} }
	tokens, err := q.PurgeRefreshTokens(ctx, over(refreshTokenRetention))
	if err != nil {
		return 0, fmt.Errorf("session: purge refresh tokens: %w", err)
	}
	grants, err := q.PurgeGrants(ctx, over(sessionRetention))
	if err != nil {
		return 0, fmt.Errorf("session: purge grants: %w", err)
	}
	sessions, err := q.PurgeSessions(ctx, over(sessionRetention))
	if err != nil {
		return 0, fmt.Errorf("session: purge sessions: %w", err)
	}
	return tokens + grants + sessions, nil
}
