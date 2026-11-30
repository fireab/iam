package identity

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/events"
	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/platform/db/dbgen"
)

// ErrWrongPassword is returned by Change when the current password does not
// match.
var ErrWrongPassword = errors.New("identity: current password is wrong")

// SessionRevoker ends an Account's other IAM Sessions after a password
// change. IAM Sessions arrive in M3; until then there is nothing to revoke.
type SessionRevoker interface {
	RevokeOtherSessions(ctx context.Context, accountID uuid.UUID) error
}

// PasswordInfo describes an Account's password without the hash.
type PasswordInfo struct {
	LengthAtSet int // compared with a stricter policy minimum for Step-up (F2)
	MustChange  bool
	SetAt       time.Time
}

// Passwords sets and verifies password credentials (docs/08 §2).
type Passwords struct {
	pool    *db.Pool
	hasher  *Hasher
	breach  *BreachCheck
	revoker SessionRevoker // nil until IAM Sessions exist (M3)
}

// NewPasswords returns the service. revoker may be nil.
func NewPasswords(pool *db.Pool, hasher *Hasher, breach *BreachCheck, revoker SessionRevoker) *Passwords {
	return &Passwords{pool: pool, hasher: hasher, breach: breach, revoker: revoker}
}

// Set gives the Account a new password after the policy checks: at least
// minLength characters (never below 8) and not breached. It stores only the
// argon2id hash and the length, writes the credential.changed audit and
// outbox events, and then ends the Account's other sessions.
func (p *Passwords) Set(ctx context.Context, accountID uuid.UUID, password string, minLength int, by audit.Actor) error {
	if err := CheckPasswordLength(password, minLength); err != nil {
		return err
	}
	if p.breach.Breached(ctx, password) {
		return ErrPasswordBreached
	}
	hash, err := p.hasher.Hash(ctx, password)
	if err != nil {
		return err
	}
	err = p.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		if _, err := q.GetAccount(ctx, accountID); err != nil {
			return dbErr("get account", err)
		}
		if err := q.UpsertPasswordCredential(ctx, dbgen.UpsertPasswordCredentialParams{
			AccountID: accountID, Hash: hash, LengthAtSet: int32(PasswordLength(password)), // #nosec G115 -- at most maxPasswordLength
		}); err != nil {
			return fmt.Errorf("identity: store password: %w", err)
		}
		if err := record(ctx, tx, by, "credential.changed", "account", accountID, accountID,
			map[string]any{"credential": "password"}); err != nil {
			return err
		}
		if _, err := events.Publish(ctx, tx, events.Event{Type: "credential.changed", Payload: credentialChanged{
			AccountID: accountID, Credential: "password",
		}}); err != nil {
			return fmt.Errorf("identity: %w", err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if p.revoker != nil {
		if err := p.revoker.RevokeOtherSessions(ctx, accountID); err != nil {
			return fmt.Errorf("identity: password changed, but other sessions were not ended: %w", err)
		}
	}
	return nil
}

// credentialChanged is the credential.changed event payload.
type credentialChanged struct {
	AccountID  uuid.UUID `json:"account_id"`
	Credential string    `json:"credential"`
}

// Change replaces the password after checking the current one.
func (p *Passwords) Change(ctx context.Context, accountID uuid.UUID, current, next string, minLength int, by audit.Actor) error {
	ok, err := p.Verify(ctx, accountID, current)
	if err != nil {
		return err
	}
	if !ok {
		return ErrWrongPassword
	}
	return p.Set(ctx, accountID, next, minLength, by)
}

// Verify reports whether password is the Account's password. An Account
// without a password takes as long as a wrong one (docs/08 §5). A hash made
// with older parameters is replaced after a successful check.
func (p *Passwords) Verify(ctx context.Context, accountID uuid.UUID, password string) (bool, error) {
	var stored string
	err := p.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		row, err := dbgen.New(tx).GetPasswordCredential(ctx, accountID)
		if err != nil {
			return err
		}
		stored = row.Hash
		return nil
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return false, p.hasher.VerifyDummy(ctx, password)
	}
	if err != nil {
		return false, fmt.Errorf("identity: read password: %w", err)
	}
	ok, needsRehash, err := p.hasher.Verify(ctx, stored, password)
	if err != nil || !ok {
		return false, err
	}
	if needsRehash {
		p.rehash(ctx, accountID, stored, password)
	}
	return true, nil
}

// VerifyUnknown does the work of a failed Verify, for a login whose
// Identifier matches no Account (docs/04 F1, docs/08 §5).
func (p *Passwords) VerifyUnknown(ctx context.Context, password string) error {
	return p.hasher.VerifyDummy(ctx, password)
}

// Info returns the Account's password details, or ErrNotFound.
func (p *Passwords) Info(ctx context.Context, accountID uuid.UUID) (PasswordInfo, error) {
	var info PasswordInfo
	err := p.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		row, err := dbgen.New(tx).GetPasswordCredential(ctx, accountID)
		if err != nil {
			return dbErr("get password", err)
		}
		info = PasswordInfo{LengthAtSet: int(row.LengthAtSet), MustChange: row.MustChange, SetAt: row.SetAt.Time}
		return nil
	})
	return info, err
}

// rehash stores a hash made with the current parameters. It is best effort:
// the login already succeeded, and the next one tries again.
func (p *Passwords) rehash(ctx context.Context, accountID uuid.UUID, old, password string) {
	fresh, err := p.hasher.Hash(ctx, password)
	if err == nil {
		err = p.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
			_, err := dbgen.New(tx).RehashPasswordCredential(ctx, dbgen.RehashPasswordCredentialParams{
				AccountID: accountID, NewHash: fresh, OldHash: old,
			})
			return err
		})
	}
	if err != nil {
		slog.WarnContext(ctx, "password rehash failed", "err", err)
	}
}
