package identity

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/platform/db/dbgen"
)

var (
	// ErrLastIdentifier means no verified email or phone would be left.
	ErrLastIdentifier = errors.New("identity: the last verified identifier")
	// ErrInvalidUsername is for text that cannot be a username.
	ErrInvalidUsername = errors.New("identity: invalid username")
)

// usernamePattern is also the database's rule. It starts with a letter and
// has no "@", so it is never read as a phone number or an email address.
var usernamePattern = regexp.MustCompile(`^[a-z][a-z0-9._-]{2,31}$`)

// NormalizeUsername lowercases a username, or returns ErrInvalidUsername.
func NormalizeUsername(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if !usernamePattern.MatchString(v) {
		return "", ErrInvalidUsername
	}
	return v, nil
}

// ParseLogin reads what a user typed to sign in: like ParseIdentifier, but
// also a username. A code or an Invitation cannot go to one.
func ParseLogin(raw, region string) (Kind, string, error) {
	if v, err := NormalizeUsername(raw); err == nil {
		return KindUsername, v, nil
	}
	return ParseIdentifier(raw, region)
}

// Normalize is NormalizeEmail or NormalizePhone, by kind.
func Normalize(kind Kind, raw, region string) (string, error) {
	if kind == KindPhone {
		return NormalizePhone(raw, region)
	}
	return NormalizeEmail(raw)
}

// Name is what an Account with these Identifiers is called where it must be
// told from others: its email address, or its phone number if it has none.
func Name(idents []Identifier) string {
	if i, ok := Preferred(idents, KindEmail); ok {
		return i.Value
	}
	i, _ := Preferred(idents, KindPhone)
	return i.Value
}

// LockActive returns ErrNotActive if the Account is not active. Until tx ends
// its status cannot change, and nobody else changes the Account.
func LockActive(ctx context.Context, tx pgx.Tx, id uuid.UUID) error {
	status, err := dbgen.New(tx).LockAccountStatus(ctx, id)
	if err != nil {
		return dbErr("lock account", err)
	}
	if status != StatusActive {
		return ErrNotActive
	}
	return nil
}

// RemoveIdentifier removes one of the Account's Identifiers in tx, which has
// locked the Account (LockActive), and audits identifier.removed. Another
// verified one of its kind becomes the primary in its place.
// ErrLastIdentifier: the Account would have no verified email or phone left,
// so nothing could reach it. ErrNotFound if it is not the Account's.
func RemoveIdentifier(ctx context.Context, tx pgx.Tx, accountID, id uuid.UUID, by audit.Actor) error {
	all, err := ListIdentifiers(ctx, tx, accountID)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(all, func(x Identifier) bool { return x.ID == id })
	if i < 0 {
		return ErrNotFound
	}
	gone := all[i]
	left := slices.Delete(all, i, i+1)
	if gone.Kind != KindUsername && gone.Verified() &&
		!slices.ContainsFunc(left, func(x Identifier) bool { return x.Kind != KindUsername && x.Verified() }) {
		return ErrLastIdentifier
	}
	if err := deleteIdentifier(ctx, tx, gone, by); err != nil {
		return err
	}
	if next, ok := Preferred(left, gone.Kind); gone.Primary && ok && next.Verified() {
		return SetPrimary(ctx, tx, accountID, next, by)
	}
	return nil
}

func deleteIdentifier(ctx context.Context, tx pgx.Tx, i Identifier, by audit.Actor) error {
	if _, err := dbgen.New(tx).DeleteIdentifier(ctx, dbgen.DeleteIdentifierParams{ID: i.ID, AccountID: i.AccountID}); err != nil {
		return fmt.Errorf("identity: delete identifier: %w", err)
	}
	return record(ctx, tx, by, "identifier.removed", "identifier", i.ID, i.AccountID, map[string]any{"identifier_kind": string(i.Kind)})
}

// SetUsername gives the Account a username (normalised) in tx, which has
// locked the Account, in place of the one it has. ErrIdentifierTaken:
// another Account has it.
func SetUsername(ctx context.Context, tx pgx.Tx, accountID uuid.UUID, username string, by audit.Actor) (Identifier, error) {
	all, err := ListIdentifiers(ctx, tx, accountID)
	if err != nil {
		return Identifier{}, err
	}
	if old, ok := Preferred(all, KindUsername); ok {
		if old.Value == username {
			return old, nil
		}
		if err := deleteIdentifier(ctx, tx, old, by); err != nil {
			return Identifier{}, err
		}
	}
	row, err := dbgen.New(tx).InsertUsername(ctx, dbgen.InsertUsernameParams{ID: newID(), AccountID: accountID, ValueNorm: username})
	if pgErr := (*pgconn.PgError)(nil); errors.As(err, &pgErr) && pgErr.ConstraintName == "account_identifiers_value_unique" {
		return Identifier{}, ErrIdentifierTaken
	}
	if err != nil {
		return Identifier{}, fmt.Errorf("identity: insert username: %w", err)
	}
	return toIdentifier(row), record(ctx, tx, by, "identifier.added", "identifier", row.ID, accountID, map[string]any{"identifier_kind": string(KindUsername)})
}

// MaskPhone keeps the start and the last three digits of a number: enough
// for its owner, too little for someone who only knows the password.
func MaskPhone(e164 string) string {
	if len(e164) < 8 {
		return "•••"
	}
	return e164[:4] + strings.Repeat("•", len(e164)-7) + e164[len(e164)-3:]
}
