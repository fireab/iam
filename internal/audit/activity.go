package audit

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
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

// Cursor is the position as text for a link to the next page.
func (p Position) Cursor() string {
	raw := binary.BigEndian.AppendUint64(nil, uint64(p.At.UnixMicro())) // #nosec G115 -- the clock is after 1970
	return base64.RawURLEncoding.EncodeToString(append(raw, p.ID[:]...))
}

// ErrBadCursor is for text that Cursor did not make.
var ErrBadCursor = errors.New("audit: bad cursor")

// ParseCursor reads what Cursor made.
func ParseCursor(cursor string) (Position, error) {
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil || len(raw) != 24 {
		return Position{}, ErrBadCursor
	}
	at := int64(binary.BigEndian.Uint64(raw)) // #nosec G115 -- checked next
	if at < 0 || at > 1<<55 {
		return Position{}, ErrBadCursor
	}
	return Position{At: time.UnixMicro(at), ID: uuid.UUID(raw[8:])}, nil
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
