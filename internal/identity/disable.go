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
	"github.com/fireab/iam/internal/session"
)

// ErrAlreadyDisabled means the Account is already disabled.
var ErrAlreadyDisabled = errors.New("identity: account already disabled")

// DisableAccount disables an Account inside tx (account or platform scope)
// and revokes everything it holds (docs/04 F10): every IAM Session, with
// its Grants in every Tenant and their refresh tokens, through sessions.
// It is audited as account.disabled with the reason. A Platform Admin must
// give one (session.ErrReasonRequired), and the Account is then notified.
// ErrNotFound for an unknown Account, ErrAlreadyDisabled for a disabled
// one.
func DisableAccount(ctx context.Context, tx pgx.Tx, accountID uuid.UUID, reason string, sessions SessionEnder, by audit.Actor) (Account, error) {
	if err := session.RequireReason(by); err != nil {
		return Account{}, err
	}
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
	why := by
	if why.Reason == "" {
		why.Reason = reason
	}
	if err := record(ctx, tx, why, "account.disabled", "account", accountID, accountID, nil); err != nil {
		return Account{}, err
	}
	if _, err := sessions.EndAccountSessions(ctx, tx, accountID, uuid.Nil, session.ReasonAccountDisabled, by); err != nil {
		return Account{}, fmt.Errorf("identity: end sessions: %w", err)
	}
	if err := session.NotifyAccount(ctx, tx, nil, accountID, session.NoticeAccountDisabled, by, nil); err != nil {
		return Account{}, err
	}
	return toAccount(row), nil
}

// ErrNotDisabled means the Account is not disabled.
var ErrNotDisabled = errors.New("identity: account is not disabled")

// EnableAccount makes a disabled Account what it was before: active, pending
// if it never was activated, or still being deleted. What was revoked stays
// revoked. Audited as account.enabled; the Account is told if a Platform Admin
// did it, who must give a reason. ErrNotFound, ErrNotDisabled.
func EnableAccount(ctx context.Context, tx pgx.Tx, accountID uuid.UUID, by audit.Actor) (Account, error) {
	if err := session.RequireReason(by); err != nil {
		return Account{}, err
	}
	q := dbgen.New(tx)
	row, err := q.EnableAccount(ctx, accountID)
	if errors.Is(err, pgx.ErrNoRows) {
		if _, err := q.GetAccount(ctx, accountID); err != nil {
			return Account{}, dbErr("get account", err)
		}
		return Account{}, ErrNotDisabled
	}
	if err != nil {
		return Account{}, dbErr("enable account", err)
	}
	if err := record(ctx, tx, by, "account.enabled", "account", accountID, accountID, map[string]any{"status": string(row.Status)}); err != nil {
		return Account{}, err
	}
	if err := session.NotifyAccount(ctx, tx, nil, accountID, session.NoticeAccountEnabled, by, nil); err != nil {
		return Account{}, err
	}
	return toAccount(row), nil
}
