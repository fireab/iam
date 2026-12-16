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

// credentialPassword names the password credential in audit details and
// event payloads.
const credentialPassword = "password"

// rehashTimeout bounds the background rehash after a login.
const rehashTimeout = 10 * time.Second

// PasswordInfo describes an Account's password without the hash.
type PasswordInfo struct {
	LengthAtSet int // compared with a stricter policy minimum for Step-up (F2)
	// MustChange marks a temporary password. It is set by onboarding (M5);
	// Set always clears it.
	MustChange bool
	SetAt      time.Time
}

// Passwords sets and verifies password credentials (docs/08 §2).
//
// Ending the Account's other IAM Sessions after a change is driven by the
// credential.changed outbox event, which the session module consumes once
// IAM Sessions exist (M3): the change and the event commit together, so the
// revocation cannot be lost, and it never makes a done change look failed.
type Passwords struct {
	pool     *db.Pool
	hasher   *Hasher
	breach   *BreachCheck
	sessions SessionEnder
}

// SessionEnder ends an Account's IAM Sessions inside a transaction, all but
// keep (uuid.Nil: all), with their Grants (session.Store implements it):
// a credential change revokes the other sessions (docs/04 F10).
type SessionEnder interface {
	EndAccountSessions(ctx context.Context, tx pgx.Tx, accountID, keep uuid.UUID, reason string, by audit.Actor) ([]uuid.UUID, error)
}

// ReasonPasswordChanged is the revocation reason of the sessions a password
// change ends (session.ReasonPasswordChanged).
const ReasonPasswordChanged = "password_changed"

// NewPasswords returns the service. sessions ends the other IAM Sessions
// when a password is set; nil only where no session can exist (seeding).
func NewPasswords(pool *db.Pool, hasher *Hasher, breach *BreachCheck, sessions SessionEnder) *Passwords {
	return &Passwords{pool: pool, hasher: hasher, breach: breach, sessions: sessions}
}

// Set gives the Account a new password after the policy checks: valid text,
// at least minLength characters (never below 8) after NFC normalisation, and
// not breached. It stores only the argon2id hash and the length and writes
// the credential.changed audit and outbox events in one transaction, which
// also ends every IAM Session of the Account (docs/04 F10).
func (p *Passwords) Set(ctx context.Context, accountID uuid.UUID, password string, minLength int, by audit.Actor) error {
	return p.set(ctx, accountID, password, minLength, uuid.Nil, by)
}

func (p *Passwords) set(ctx context.Context, accountID uuid.UUID, password string, minLength int, keep uuid.UUID, by audit.Actor) error {
	if err := CheckPasswordLength(password, minLength); err != nil {
		return err
	}
	password = NormalizePassword(password)
	// Fail fast on an unknown Account before spending a hashing slot.
	if err := p.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		_, err := dbgen.New(tx).GetAccount(ctx, accountID)
		return err
	}); err != nil {
		return dbErr("get account", err)
	}
	if p.breach.Breached(ctx, password) {
		return ErrPasswordBreached
	}
	hash, err := p.hasher.Hash(ctx, password)
	if err != nil {
		return err
	}
	return p.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		if err := q.UpsertPasswordCredential(ctx, dbgen.UpsertPasswordCredentialParams{
			AccountID: accountID, Hash: hash, LengthAtSet: int32(PasswordLength(password)), // #nosec G115 -- at most maxPasswordLength
		}); err != nil {
			return dbErr("store password", err)
		}
		if err := record(ctx, tx, by, "credential.changed", "account", accountID, accountID,
			map[string]any{"credential": credentialPassword}); err != nil {
			return err
		}
		if _, err := events.Publish(ctx, tx, events.Event{Type: "credential.changed", Payload: credentialChanged{
			AccountID: accountID, Credential: credentialPassword,
		}}); err != nil {
			return fmt.Errorf("identity: %w", err)
		}
		if p.sessions != nil {
			if _, err := p.sessions.EndAccountSessions(ctx, tx, accountID, keep, ReasonPasswordChanged, by); err != nil {
				return fmt.Errorf("identity: end other sessions: %w", err)
			}
		}
		return nil
	})
}

// credentialChanged is the credential.changed event payload.
type credentialChanged struct {
	AccountID  uuid.UUID `json:"account_id"`
	Credential string    `json:"credential"`
}

// Change replaces the password after checking the current one, and ends
// the Account's other IAM Sessions: keep is the session making the change.
func (p *Passwords) Change(ctx context.Context, accountID uuid.UUID, current, next string, minLength int, keep uuid.UUID, by audit.Actor) error {
	ok, err := p.Verify(ctx, accountID, current)
	if err != nil {
		return err
	}
	if !ok {
		return ErrWrongPassword
	}
	return p.set(ctx, accountID, next, minLength, keep, by)
}

// Verify reports whether password is the Account's password. A wrong
// password, an Account without a password and an unknown Account cost the
// same: one credential read and one argon2id hash (docs/08 §5). A hash made
// with older parameters is replaced in the background after a success, so
// it does not slow this login.
func (p *Passwords) Verify(ctx context.Context, accountID uuid.UUID, password string) (bool, error) {
	password = NormalizePassword(password)
	row, err := p.credential(ctx, accountID)
	if errors.Is(err, ErrNotFound) {
		return false, p.hasher.VerifyDummy(ctx, password)
	}
	if err != nil {
		return false, err
	}
	ok, needsRehash, err := p.hasher.Verify(ctx, row.Hash, password)
	if err != nil || !ok {
		return false, err
	}
	if needsRehash {
		go p.rehash(context.WithoutCancel(ctx), accountID, row.Hash, password)
	}
	return true, nil
}

// VerifyUnknown does the work of a failed Verify, for a login whose
// Identifier matches no Account (docs/04 F1): the same read (of an ID that
// cannot exist) and the same hash.
func (p *Passwords) VerifyUnknown(ctx context.Context, password string) error {
	_, err := p.Verify(ctx, uuid.Nil, password)
	return err
}

// Info returns the Account's password details, or ErrNotFound.
func (p *Passwords) Info(ctx context.Context, accountID uuid.UUID) (PasswordInfo, error) {
	row, err := p.credential(ctx, accountID)
	if err != nil {
		return PasswordInfo{}, err
	}
	return PasswordInfo{LengthAtSet: int(row.LengthAtSet), MustChange: row.MustChange, SetAt: row.SetAt.Time}, nil
}

func (p *Passwords) credential(ctx context.Context, accountID uuid.UUID) (dbgen.PasswordCredential, error) {
	var row dbgen.PasswordCredential
	err := p.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		var err error
		row, err = dbgen.New(tx).GetPasswordCredential(ctx, accountID)
		return err
	})
	if err != nil {
		return dbgen.PasswordCredential{}, dbErr("get password", err)
	}
	return row, nil
}

// rehash stores a hash made with the current parameters, unless the
// password changed meanwhile. Best effort: the next login tries again.
func (p *Passwords) rehash(ctx context.Context, accountID uuid.UUID, old, password string) {
	ctx, cancel := context.WithTimeout(ctx, rehashTimeout)
	defer cancel()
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
