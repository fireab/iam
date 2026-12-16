package identity

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/platform/db/dbgen"
)

// ReasonAccountDisabled is the revocation reason of the sessions ended
// when an Account is disabled (session.ReasonAccountDisabled).
const ReasonAccountDisabled = "account_disabled"

// ErrAlreadyDisabled means the Account is already disabled.
var ErrAlreadyDisabled = errors.New("identity: account already disabled")

// DisableAccount disables an Account inside tx (account or platform scope)
// and revokes everything it holds (docs/04 F10): every IAM Session, with
// its Grants in every Tenant and their refresh tokens, through sessions.
// It is audited as account.disabled with the reason; a Platform Admin must
// give one (audit refuses it otherwise). ErrNotFound for an unknown
// Account, ErrAlreadyDisabled for a disabled one.
func DisableAccount(ctx context.Context, tx pgx.Tx, accountID uuid.UUID, reason string, sessions SessionEnder, by audit.Actor) (Account, error) {
	q := dbgen.New(tx)
	row, err := q.DisableAccount(ctx, dbgen.DisableAccountParams{ID: accountID, Reason: pgtype.Text{String: reason, Valid: reason != ""}})
	if errors.Is(err, pgx.ErrNoRows) {
		if _, err := q.GetAccount(ctx, accountID); err != nil {
			return Account{}, dbErr("get account", err)
		}
		return Account{}, ErrAlreadyDisabled
	}
	if err != nil {
		return Account{}, dbErr("disable account", err)
	}
	if err := record(ctx, tx, by, "account.disabled", "account", accountID, accountID, map[string]any{"reason": reason}); err != nil {
		return Account{}, err
	}
	if _, err := sessions.EndAccountSessions(ctx, tx, accountID, uuid.Nil, ReasonAccountDisabled, by); err != nil {
		return Account{}, fmt.Errorf("identity: end sessions: %w", err)
	}
	return toAccount(row), nil
}
