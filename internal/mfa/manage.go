package mfa

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/platform/db/dbgen"
	"github.com/fireab/iam/internal/session"
)

// Stored is an authenticator app or passkey as its owner sees it.
type Stored struct {
	ID        uuid.UUID
	Label     string
	CreatedAt time.Time
	LastUsed  time.Time // zero: never, or not kept (authenticator apps)
}

// Factors are the second factors of an Account.
type Factors struct {
	TOTP, Passkeys []Stored
	SMS            uuid.UUID // the phone Identifier codes go to; uuid.Nil: off
	RecoveryCodes  int       // unused
}

// ErrLastPasskey means the Account needs the passkey to sign in.
var ErrLastPasskey = errors.New("mfa: the last passkey that can sign in")

// Any reports whether there is one. Recovery codes only stand in for one.
func (f Factors) Any() bool { return len(f.TOTP)+len(f.Passkeys) > 0 || f.SMS != uuid.Nil }

// Factors lists the Account's second factors, oldest first.
func (s *Service) Factors(ctx context.Context, accountID uuid.UUID) (Factors, error) {
	var f Factors
	err := s.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		apps, err := q.ListConfirmedTOTP(ctx, accountID)
		if err != nil {
			return err
		}
		for _, r := range apps {
			f.TOTP = append(f.TOTP, Stored{ID: r.ID, Label: r.Label.String, CreatedAt: r.CreatedAt.Time})
		}
		passkeys, err := q.ListPasskeys(ctx, accountID)
		if err != nil {
			return err
		}
		for _, r := range passkeys {
			f.Passkeys = append(f.Passkeys, Stored{ID: r.ID, Label: r.Label.String, CreatedAt: r.CreatedAt.Time, LastUsed: r.LastUsedAt.Time})
		}
		if f.SMS, err = SMSIdentifier(ctx, tx, accountID); err != nil {
			return err
		}
		left, err := q.CountUnusedRecoveryCodes(ctx, accountID)
		f.RecoveryCodes = int(left)
		return err
	})
	if err != nil {
		return Factors{}, fmt.Errorf("mfa: list factors: %w", err)
	}
	return f, nil
}

// SMSIdentifier returns the phone Identifier of the Account's SMS factor, or
// uuid.Nil if it is off.
func SMSIdentifier(ctx context.Context, tx pgx.Tx, accountID uuid.UUID) (uuid.UUID, error) {
	row, err := dbgen.New(tx).GetSMSFactorPhone(ctx, accountID)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, fmt.Errorf("mfa: sms factor: %w", err)
	}
	return row.ID, nil
}

// RemovePasskey deletes one of the Account's passkeys and ends its other IAM
// Sessions, as RemoveTOTP does.
func (s *Service) RemovePasskey(ctx context.Context, accountID, id, keep uuid.UUID, by audit.Actor) error {
	return s.remove(ctx, accountID, keep, by, func(q *dbgen.Queries) (map[string]any, error) {
		return deletePasskey(ctx, q, accountID, id)
	})
}

// RemoveSparePasskey is RemovePasskey for an Account that needs one to sign
// in: ErrLastPasskey if none would be left that can.
func (s *Service) RemoveSparePasskey(ctx context.Context, accountID, id, keep uuid.UUID, by audit.Actor) error {
	return s.remove(ctx, accountID, keep, by, func(q *dbgen.Queries) (map[string]any, error) {
		details, err := deletePasskey(ctx, q, accountID, id)
		if err != nil {
			return details, err
		}
		left, err := q.CountSignInPasskeys(ctx, accountID)
		if err == nil && left == 0 {
			err = ErrLastPasskey
		}
		return details, err
	})
}

func deletePasskey(ctx context.Context, q *dbgen.Queries, accountID, id uuid.UUID) (map[string]any, error) {
	n, err := q.DeletePasskey(ctx, dbgen.DeletePasskeyParams{ID: id, AccountID: accountID})
	if err == nil && n == 0 {
		err = ErrNotFound
	}
	return map[string]any{"factor": "passkey", "credential_id": id}, err
}

// DisableSMS turns the Account's SMS factor off and ends its other IAM
// Sessions, as RemoveTOTP does. The phone stays. ErrNotFound if it was off.
func (s *Service) DisableSMS(ctx context.Context, accountID, keep uuid.UUID, by audit.Actor) error {
	return s.remove(ctx, accountID, keep, by, func(q *dbgen.Queries) (map[string]any, error) {
		n, err := q.DeleteSMSFactor(ctx, accountID)
		if err == nil && n == 0 {
			err = ErrNotFound
		}
		return map[string]any{"factor": "sms"}, err
	})
}

// remove runs one removal of a factor: del does it and returns what to record.
// Whoever signed in with the factor is signed out (docs/04 F10); keep is the
// IAM Session making the change.
func (s *Service) remove(ctx context.Context, accountID, keep uuid.UUID, by audit.Actor, del func(*dbgen.Queries) (map[string]any, error)) error {
	if s.sessions == nil {
		return errors.New("mfa: removing a factor needs a SessionEnder")
	}
	return s.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		if _, err := q.LockAccountStatus(ctx, accountID); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return fmt.Errorf("mfa: lock account: %w", err)
		}
		details, err := del(q)
		if errors.Is(err, ErrNotFound) || errors.Is(err, ErrLastPasskey) {
			return err
		}
		if err != nil {
			return fmt.Errorf("mfa: remove: %w", err)
		}
		if err := record(ctx, tx, by, accountID, ActionRemoved, audit.Success, details); err != nil {
			return err
		}
		if err := announce(ctx, tx, accountID, ActionRemoved, details); err != nil {
			return err
		}
		if _, err := s.sessions.EndAccountSessions(ctx, tx, accountID, keep, session.ReasonMFAReset, by); err != nil {
			return fmt.Errorf("mfa: end other sessions: %w", err)
		}
		return nil
	})
}

// RegenerateRecoveryCodes replaces the Account's recovery codes and returns
// the new ones, to show once. ErrNotFound without an authenticator app: the
// codes stand in for one, and nothing else asks for them.
func (s *Service) RegenerateRecoveryCodes(ctx context.Context, accountID uuid.UUID, by audit.Actor) ([]string, error) {
	var codes []string
	err := s.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		if _, err := q.LockAccountStatus(ctx, accountID); err != nil {
			return fmt.Errorf("mfa: lock account: %w", err)
		}
		apps, err := q.CountConfirmedTOTP(ctx, accountID)
		if err != nil {
			return fmt.Errorf("mfa: count factors: %w", err)
		}
		if apps == 0 {
			return ErrNotFound
		}
		if err := q.DeleteRecoveryCodes(ctx, accountID); err != nil {
			return fmt.Errorf("mfa: drop recovery codes: %w", err)
		}
		if codes, err = s.issueRecoveryCodes(ctx, q, accountID); err != nil {
			return err
		}
		return record(ctx, tx, by, accountID, ActionRecoveryCodesRegenerated, audit.Success, nil)
	})
	if err != nil {
		return nil, err
	}
	return codes, nil
}

// Kinds names the kinds of second factor there are: totp, passkey, sms.
func (f Factors) Kinds() []string {
	var out []string
	if len(f.TOTP) > 0 {
		out = append(out, "totp")
	}
	if len(f.Passkeys) > 0 {
		out = append(out, "passkey")
	}
	if f.SMS != uuid.Nil {
		out = append(out, "sms")
	}
	return out
}
