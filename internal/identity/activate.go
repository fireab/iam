package identity

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/platform/db/dbgen"
)

// ErrNotPending means an Account cannot be activated: it is already.
var ErrNotPending = errors.New("identity: account is not pending")

// Activation gives a pending Account its first password of its own
// (docs/04 F8).
type Activation struct {
	AccountID uuid.UUID
	// Kind and Value name the Identifier the person proved control of by
	// opening the link sent to it. It becomes verified.
	Kind  Kind
	Value string
	// Password is the new one, checked like Set.
	Password  string
	MinLength int
	// Temporary is the temporary password that must match, nil if none is
	// asked for.
	Temporary *string
	// Claim runs first in the transaction: it holds what the link stands
	// for, and its error undoes everything.
	Claim func(context.Context, pgx.Tx) error
}

// Activate makes a pending Account active, with its Identifier verified and
// a new password, and audits it (account.activated). A temporary password
// stops working. ErrWrongPassword for a wrong temporary password,
// ErrNotPending if the Account is not pending, and the errors of Set.
func (p *Passwords) Activate(ctx context.Context, a Activation, by audit.Actor) error {
	c := passwordChange{accountID: a.AccountID, password: a.Password, minLength: a.MinLength, by: by}
	if a.Temporary != nil {
		// Before the slow check of the temporary one.
		if err := CheckPasswordLength(a.Password, a.MinLength); err != nil {
			return err
		}
		ok, setAt, err := p.VerifySetAt(ctx, a.AccountID, *a.Temporary)
		if err != nil {
			return err
		}
		if !ok {
			return ErrWrongPassword
		}
		if NormalizePassword(*a.Temporary) == NormalizePassword(a.Password) {
			return ErrPasswordReused
		}
		c.seen = &setAt
	}
	c.first = func(tx pgx.Tx) error {
		if err := a.Claim(ctx, tx); err != nil {
			return err
		}
		n, err := dbgen.New(tx).ActivateAccount(ctx, a.AccountID)
		if err != nil {
			return dbErr("activate account", err)
		}
		if n == 0 {
			return ErrNotPending
		}
		ident, err := Lookup(ctx, tx, a.Kind, a.Value)
		if err != nil {
			return err
		}
		if ident.AccountID != a.AccountID {
			return ErrNotFound
		}
		if _, err := MarkVerified(ctx, tx, ident.ID, by); err != nil {
			return err
		}
		return record(ctx, tx, by, "account.activated", "account", a.AccountID, a.AccountID, map[string]any{"identifier_kind": string(a.Kind)})
	}
	err := p.set(ctx, c)
	if errors.Is(err, ErrPasswordChanged) {
		return ErrWrongPassword // the temporary one no longer is
	}
	return err
}
