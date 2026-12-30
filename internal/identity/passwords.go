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
	"github.com/fireab/iam/internal/session"
)

// ErrWrongPassword is returned by Change when the current password does not
// match.
var ErrWrongPassword = errors.New("identity: current password is wrong")

// ErrPasswordChanged means the password was changed since the caller
// checked it or proved a reset.
var ErrPasswordChanged = errors.New("identity: the password was changed meanwhile")

// ErrPasswordReused means the new password is the temporary one it replaces.
var ErrPasswordReused = errors.New("identity: the new password is the temporary one")

// credentialPassword names the password credential in audit details and
// event payloads.
const credentialPassword = "password"

// rehashTimeout bounds the background rehash after a login.
const rehashTimeout = 10 * time.Second

// PasswordInfo describes an Account's password without the hash.
type PasswordInfo struct {
	LengthAtSet int // compared with a stricter policy minimum for Step-up (F2)
	// MustChange marks a temporary password, which Step-up and the
	// activation of an Account have replaced. Set always clears it.
	MustChange bool
	SetAt      time.Time
}

// Passwords sets and verifies password credentials (docs/08 §2).
//
// A change ends the Account's other IAM Sessions in the same transaction.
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
	return p.set(ctx, passwordChange{accountID: accountID, password: password, minLength: minLength, by: by})
}

// Reset is Set for an Account that proved control of an Identifier instead
// of knowing its password (docs/04 F12). An enrolled second factor must
// then be passed at the next sign-in (mfa_pending), and the Account is told
// (account.security_notice) at each of its verified Identifiers, since one
// of them may be how a thief got in. A password the checks refuse leaves
// the proof usable. ErrPasswordChanged if the password changed since.
func (p *Passwords) Reset(ctx context.Context, proof ResetProof, password string, minLength int, by audit.Actor) error {
	return p.set(ctx, passwordChange{
		accountID: proof.AccountID, password: password, minLength: minLength, by: by, seen: &proof.PasswordSetAt, reset: &proof,
	})
}

// Temporary is a checked and hashed temporary password (docs/04 F7).
type Temporary hashed

// PrepareTemporary checks a temporary password like Set and hashes it. It
// takes as long whether or not the password is used afterwards.
func (p *Passwords) PrepareTemporary(ctx context.Context, password string, minLength int) (Temporary, error) {
	if err := CheckPasswordLength(password, minLength); err != nil {
		return Temporary{}, err
	}
	h, err := p.hashUnbreached(ctx, NormalizePassword(password))
	return Temporary(h), err
}

// hashed is a password that passed the checks.
type hashed struct {
	hash   string
	length int
}

func (p *Passwords) hashUnbreached(ctx context.Context, normalized string) (hashed, error) {
	if p.breach.Breached(ctx, normalized) {
		return hashed{}, ErrPasswordBreached
	}
	hash, err := p.hasher.Hash(ctx, normalized)
	return hashed{hash: hash, length: PasswordLength(normalized)}, err
}

// recordPassword writes the credential.changed audit and outbox events;
// detail is what kind of change it was.
func recordPassword(ctx context.Context, tx pgx.Tx, accountID uuid.UUID, detail string, value bool, by audit.Actor) error {
	if err := record(ctx, tx, by, "credential.changed", "account", accountID, accountID,
		map[string]any{"credential": credentialPassword, detail: value}); err != nil {
		return err
	}
	if _, err := events.Publish(ctx, tx, events.Event{Type: "credential.changed", Payload: credentialChanged{
		AccountID: accountID, Credential: credentialPassword,
	}}); err != nil {
		return fmt.Errorf("identity: %w", err)
	}
	return nil
}

// SetTemporary gives an Account that tx creates its temporary password,
// which must be changed at the first sign-in.
func (p *Passwords) SetTemporary(ctx context.Context, tx pgx.Tx, accountID uuid.UUID, t Temporary, by audit.Actor) error {
	if err := dbgen.New(tx).UpsertPasswordCredential(ctx, dbgen.UpsertPasswordCredentialParams{
		AccountID: accountID, Hash: t.hash, LengthAtSet: int32(t.length), MustChange: true, // #nosec G115 -- at most maxPasswordLength
	}); err != nil {
		return dbErr("store temporary password", err)
	}
	return recordPassword(ctx, tx, accountID, "temporary", true, by)
}

// ResetProof is what a Reset stands on.
type ResetProof struct {
	AccountID uuid.UUID
	// PasswordSetAt is when the password was set (Info; zero if there was
	// none) as the proof was made. A later change makes the proof invalid.
	PasswordSetAt time.Time
	// Claim runs last in the transaction and uses up the proof; its error
	// undoes the reset.
	Claim func(context.Context) error
}

// passwordChange is one new password being set.
type passwordChange struct {
	accountID uuid.UUID
	password  string
	minLength int
	by        audit.Actor
	keep      uuid.UUID          // the IAM Session that stays, if any
	seen      *time.Time         // refuse if the password was set at another time than this
	reset     *ResetProof        // set for a reset only
	first     func(pgx.Tx) error // runs first in the transaction
}

// Unchanged returns ErrPasswordChanged if the Account's password is not the
// one set at setAt (zero: none). Until tx ends, no change can commit, so
// what tx writes on the strength of the old password is there for the change
// to see: a new IAM Session is ended by it.
func (p *Passwords) Unchanged(ctx context.Context, tx pgx.Tx, accountID uuid.UUID, setAt time.Time) error {
	at, err := dbgen.New(tx).LockPasswordSetAt(ctx, accountID)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return dbErr("lock password", err)
	}
	if !at.Time.Equal(setAt) {
		return ErrPasswordChanged
	}
	return nil
}

func (p *Passwords) set(ctx context.Context, c passwordChange) error {
	accountID, password, by := c.accountID, c.password, c.by
	if err := CheckPasswordLength(password, c.minLength); err != nil {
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
	h, err := p.hashUnbreached(ctx, password)
	if err != nil {
		return err
	}
	reset := c.reset != nil
	return p.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		if c.first != nil {
			if err := c.first(tx); err != nil {
				return err
			}
		}
		if c.seen != nil {
			if err := p.Unchanged(ctx, tx, accountID, *c.seen); err != nil {
				return err
			}
		}
		q := dbgen.New(tx)
		if err := q.UpsertPasswordCredential(ctx, dbgen.UpsertPasswordCredentialParams{
			AccountID: accountID, Hash: h.hash, LengthAtSet: int32(h.length), // #nosec G115 -- at most maxPasswordLength
			MfaPending: reset,
		}); err != nil {
			return dbErr("store password", err)
		}
		if err := recordPassword(ctx, tx, accountID, "reset", reset, by); err != nil {
			return err
		}
		if p.sessions != nil {
			if _, err := p.sessions.EndAccountSessions(ctx, tx, accountID, c.keep, session.ReasonPasswordChanged, by); err != nil {
				return fmt.Errorf("identity: end other sessions: %w", err)
			}
		}
		if reset {
			idents, err := ListIdentifiers(ctx, tx, accountID)
			if err != nil {
				return err
			}
			for _, i := range idents {
				if !i.Verified() || i.Kind == KindUsername {
					continue
				}
				if err := session.PublishNotice(ctx, tx, nil, accountID, session.NoticePasswordReset, "", map[string]any{"identifier_id": i.ID}); err != nil {
					return err
				}
			}
			return c.reset.Claim(ctx)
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
	ok, setAt, err := p.VerifySetAt(ctx, accountID, current)
	if err != nil {
		return err
	}
	if !ok {
		return ErrWrongPassword
	}
	err = p.set(ctx, passwordChange{accountID: accountID, password: next, minLength: minLength, by: by, keep: keep, seen: &setAt})
	if errors.Is(err, ErrPasswordChanged) {
		return ErrWrongPassword // current no longer is
	}
	return err
}

// Verify reports whether password is the Account's password. A wrong
// password, an Account without a password and an unknown Account cost the
// same: one credential read and one argon2id hash (docs/08 §5). A hash made
// with older parameters is replaced in the background after a success, so
// it does not slow this login.
func (p *Passwords) Verify(ctx context.Context, accountID uuid.UUID, password string) (bool, error) {
	ok, _, err := p.VerifySetAt(ctx, accountID, password)
	return ok, err
}

// VerifySetAt is Verify, and returns when the password it checked was set,
// for Unchanged.
func (p *Passwords) VerifySetAt(ctx context.Context, accountID uuid.UUID, password string) (bool, time.Time, error) {
	password = NormalizePassword(password)
	row, err := p.credential(ctx, accountID)
	if errors.Is(err, ErrNotFound) {
		return false, time.Time{}, p.hasher.VerifyDummy(ctx, password)
	}
	if err != nil {
		return false, time.Time{}, err
	}
	ok, needsRehash, err := p.hasher.Verify(ctx, row.Hash, password)
	if err != nil || !ok {
		return false, time.Time{}, err
	}
	if needsRehash {
		go p.rehash(context.WithoutCancel(ctx), accountID, row.Hash, password)
	}
	return true, row.SetAt.Time, nil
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
