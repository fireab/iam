package mfa

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/events"
	iamcrypto "github.com/fireab/iam/internal/platform/crypto"
	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/platform/db/dbgen"
	"github.com/fireab/iam/internal/ratelimit"
	"github.com/fireab/iam/internal/session"
)

// Errors. ErrInvalidCode covers a wrong, expired or reused code alike.
var (
	ErrInvalidCode = errors.New("mfa: invalid code")
	ErrNotFound    = errors.New("mfa: no such enrollment or factor")
)

// TooManyAttemptsError is returned while an Account's code attempts are
// backed off or locked (docs/08 §5); RetryAfter says for how long.
type TooManyAttemptsError struct{ RetryAfter time.Duration }

func (e *TooManyAttemptsError) Error() string {
	return fmt.Sprintf("mfa: too many attempts; retry after %s", e.RetryAfter.Round(time.Second))
}

// Audit actions and event types. mfa.enrolled and mfa.removed are also
// outbox events; verification is audited only.
const (
	ActionEnrolled         = "mfa.enrolled"
	ActionRemoved          = "mfa.removed"
	ActionReset            = "mfa.reset"
	ActionVerified         = "mfa.verified"
	ActionRecoveryCodeUsed = "mfa.recovery_code.used"

	ActionRecoveryCodesRegenerated = "mfa.recovery_codes.regenerated"
)

// Recovery codes: 10 codes of 10 characters from 32 unambiguous symbols
// (50 bits each), shown as XXXXX-XXXXX.
const (
	recoveryCodeCount = 10
	recoveryCodeLen   = 10
	recoveryAlphabet  = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
)

// FailurePolicy limits wrong codes per Account: back off from the 5th
// failure in 15 minutes, lock for 15 minutes from the 10th (docs/08 §5).
// With 3 codes accepted per try, 10 tries guess a 6-digit code with odds of
// about 1 in 33 000 per lock period.
var FailurePolicy = ratelimit.DefaultFailurePolicy

// Service enrolls and verifies factors.
type Service struct {
	pool     *db.Pool
	keys     *iamcrypto.Keyring
	limiter  *ratelimit.Limiter // nil: no limiting (tests)
	issuer   string
	sessions SessionEnder
	now      func() time.Time
}

// SessionEnder ends an Account's IAM Sessions inside a transaction, all but
// keep (uuid.Nil: all), with their Grants (session.Store implements it).
type SessionEnder interface {
	EndAccountSessions(ctx context.Context, tx pgx.Tx, accountID, keep uuid.UUID, reason string, by audit.Actor) ([]uuid.UUID, error)
}

// NewService returns a Service. issuer is the name authenticator apps show
// (e.g. the IAM's product name).
// sessions ends the other IAM Sessions on an MFA reset.
func NewService(pool *db.Pool, keys *iamcrypto.Keyring, limiter *ratelimit.Limiter, issuer string, sessions SessionEnder) *Service {
	return &Service{pool: pool, keys: keys, limiter: limiter, issuer: issuer, sessions: sessions, now: time.Now}
}

// Enrollment is a TOTP enrollment waiting for its first code. Secret and
// URI are shown to the user once (as text and as a QR code) and never
// logged: LogValue redacts them.
type Enrollment struct {
	ID     uuid.UUID
	Secret string // base32, for manual entry
	URI    string // otpauth://totp/..., for the QR code
}

// LogValue keeps the secret out of slog output.
func (e Enrollment) LogValue() slog.Value {
	return slog.GroupValue(slog.String("id", e.ID.String()), slog.String("secret", "REDACTED"))
}

// String keeps the secret out of fmt output (%v, %s, %+v).
func (e Enrollment) String() string { return "mfa.Enrollment{" + e.ID.String() + " REDACTED}" }

// BeginTOTP starts a TOTP enrollment: a new random seed, stored
// envelope-encrypted and unconfirmed (it verifies nothing until
// ConfirmTOTP). An earlier unconfirmed enrollment is dropped. accountName
// labels the entry in the app (e.g. the email). The enrollment expires
// after 15 minutes.
func (s *Service) BeginTOTP(ctx context.Context, accountID uuid.UUID, accountName, label string) (Enrollment, error) {
	secret := make([]byte, secretBytes)
	_, _ = rand.Read(secret) // crypto/rand.Read never fails (Go 1.24+)
	id := uuid.Must(uuid.NewV7())
	enc, version, err := s.keys.Seal(secret, aad(id, accountID))
	if err != nil {
		return Enrollment{}, fmt.Errorf("mfa: seal: %w", err)
	}
	err = s.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		if err := q.DeletePendingTOTP(ctx, accountID); err != nil {
			return err
		}
		return q.InsertTOTP(ctx, dbgen.InsertTOTPParams{
			ID: id, AccountID: accountID, SecretEnc: enc, KeyVersion: int32(version), // #nosec G115 -- small key version
			Label: pgtype.Text{String: label, Valid: label != ""},
		})
	})
	if err != nil {
		return Enrollment{}, fmt.Errorf("mfa: begin totp: %w", err)
	}
	return Enrollment{ID: id, Secret: b32.EncodeToString(secret), URI: otpauthURI(s.issuer, accountName, secret)}, nil
}

// PendingTOTP returns an unconfirmed enrollment of the Account again (to
// show the same QR code after a wrong code), or ErrNotFound once it is
// confirmed, replaced or older than 15 minutes.
func (s *Service) PendingTOTP(ctx context.Context, accountID, enrollmentID uuid.UUID, accountName string) (Enrollment, error) {
	var out Enrollment
	err := s.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		row, err := dbgen.New(tx).GetPendingTOTP(ctx, dbgen.GetPendingTOTPParams{ID: enrollmentID, AccountID: accountID})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("mfa: get enrollment: %w", err)
		}
		secret, err := s.keys.Open(row.SecretEnc, int(row.KeyVersion), aad(row.ID, accountID))
		if err != nil {
			return fmt.Errorf("mfa: open seed: %w", err)
		}
		out = Enrollment{ID: row.ID, Secret: b32.EncodeToString(secret), URI: otpauthURI(s.issuer, accountName, secret)}
		return nil
	})
	return out, err
}

// Confirmed is the result of a confirmed enrollment. RecoveryCodes is set
// on the Account's first MFA enrollment only: shown once, never stored in
// plain text.
type Confirmed struct {
	CredentialID  uuid.UUID
	RecoveryCodes []string
}

// LogValue keeps the recovery codes out of slog output.
func (c Confirmed) LogValue() slog.Value {
	return slog.GroupValue(slog.String("credential_id", c.CredentialID.String()), slog.Int("recovery_codes", len(c.RecoveryCodes)))
}

// String keeps the recovery codes out of fmt output.
func (c Confirmed) String() string {
	return fmt.Sprintf("mfa.Confirmed{%s, %d recovery codes}", c.CredentialID, len(c.RecoveryCodes))
}

// ConfirmTOTP completes an enrollment with a code from the app (proving it
// holds the seed). The code's step counts as used. When the Account has no
// unused recovery codes (its first factor, or all spent) it gets a new set.
// Audited, and announced as mfa.enrolled. It proves possession of the new
// factor only: whether a session may enrol one, and whether enrolling
// counts as a Step-up, is the caller's decision.
func (s *Service) ConfirmTOTP(ctx context.Context, accountID, enrollmentID uuid.UUID, code string, by audit.Actor) (Confirmed, error) {
	if err := s.reserveAttempt(ctx, accountID); err != nil {
		return Confirmed{}, err
	}
	var out Confirmed
	var invalid bool
	err := s.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		row, err := q.GetPendingTOTP(ctx, dbgen.GetPendingTOTPParams{ID: enrollmentID, AccountID: accountID})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("mfa: get enrollment: %w", err)
		}
		secret, err := s.keys.Open(row.SecretEnc, int(row.KeyVersion), aad(row.ID, accountID))
		if err != nil {
			return fmt.Errorf("mfa: open seed: %w", err)
		}
		st := matchStep(secret, code, s.now())
		if st < 0 {
			invalid = true
			return record(ctx, tx, by, accountID, ActionEnrolled, audit.Failure, map[string]any{"factor": "totp"})
		}
		if err := q.ConfirmTOTP(ctx, dbgen.ConfirmTOTPParams{ID: row.ID, Step: pgtype.Int8{Int64: st, Valid: true}}); err != nil {
			return fmt.Errorf("mfa: confirm: %w", err)
		}
		if err := passed(ctx, q, accountID); err != nil {
			return err
		}
		if err := q.DeletePendingTOTP(ctx, accountID); err != nil {
			return fmt.Errorf("mfa: drop pending: %w", err)
		}
		n, err := q.CountUnusedRecoveryCodes(ctx, accountID)
		if err != nil {
			return fmt.Errorf("mfa: count recovery codes: %w", err)
		}
		if n == 0 {
			if err := q.DeleteRecoveryCodes(ctx, accountID); err != nil {
				return fmt.Errorf("mfa: drop spent recovery codes: %w", err)
			}
			if out.RecoveryCodes, err = s.issueRecoveryCodes(ctx, q, accountID); err != nil {
				return err
			}
		}
		out.CredentialID = row.ID
		details := map[string]any{"factor": "totp", "credential_id": row.ID, "recovery_codes_issued": len(out.RecoveryCodes) > 0}
		if err := record(ctx, tx, by, accountID, ActionEnrolled, audit.Success, details); err != nil {
			return err
		}
		return announce(ctx, tx, accountID, ActionEnrolled, details)
	})
	if err != nil {
		return Confirmed{}, err
	}
	if invalid {
		return Confirmed{}, ErrInvalidCode
	}
	s.clearFailures(ctx, accountID)
	return out, nil
}

// VerifyTOTP checks a code against the Account's confirmed TOTP factors:
// within ±1 step of now and newer than the last step accepted, which it
// then becomes (a code is accepted once). Failures count toward the
// Account's limit. On success the caller records token.AMRTOTP
// with session.Store.AddFactor.
func (s *Service) VerifyTOTP(ctx context.Context, accountID uuid.UUID, code string, by audit.Actor) error {
	if err := s.reserveAttempt(ctx, accountID); err != nil {
		return err
	}
	ok := false
	err := s.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		creds, err := q.ListConfirmedTOTP(ctx, accountID)
		if err != nil {
			return fmt.Errorf("mfa: list factors: %w", err)
		}
		var used uuid.UUID
		for _, c := range creds {
			secret, err := s.keys.Open(c.SecretEnc, int(c.KeyVersion), aad(c.ID, accountID))
			if err != nil {
				// One unreadable seed (e.g. its master key version was retired
				// before re-encryption) must not block the Account's other
				// factors.
				slog.ErrorContext(ctx, "mfa: totp seed does not open", "credential_id", c.ID, "key_version", c.KeyVersion, "err", err)
				continue
			}
			st := matchStep(secret, code, s.now())
			if st < 0 {
				continue
			}
			n, err := q.UseTOTPStep(ctx, dbgen.UseTOTPStepParams{ID: c.ID, Step: pgtype.Int8{Int64: st, Valid: true}})
			if err != nil {
				return fmt.Errorf("mfa: use step: %w", err)
			}
			if n == 1 {
				ok, used = true, c.ID
				break
			}
		}
		result, details := audit.Failure, map[string]any{"factor": "totp"}
		if ok {
			result, details["credential_id"] = audit.Success, used
			if err := passed(ctx, q, accountID); err != nil {
				return err
			}
		}
		return record(ctx, tx, by, accountID, ActionVerified, result, details)
	})
	if err != nil {
		return err
	}
	if !ok {
		return ErrInvalidCode
	}
	s.clearFailures(ctx, accountID)
	return nil
}

// UseRecoveryCode spends one of the Account's recovery codes: each works
// once. It returns how many are left. Failures count toward the same limit
// as TOTP codes. On success the caller records token.AMRRecoveryCode
// with session.Store.AddFactor.
func (s *Service) UseRecoveryCode(ctx context.Context, accountID uuid.UUID, code string, by audit.Actor) (int, error) {
	if err := s.reserveAttempt(ctx, accountID); err != nil {
		return 0, err
	}
	norm := normalizeRecoveryCode(code)
	left := -1
	err := s.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		rows, err := q.ListUnusedRecoveryCodes(ctx, accountID)
		if err != nil {
			return fmt.Errorf("mfa: list recovery codes: %w", err)
		}
		var match uuid.UUID
		for _, r := range rows {
			h, err := s.recoveryHash(norm, int(r.KeyVersion))
			if err != nil {
				// Hashed under a retired master key version: it can never
				// match again (an HMAC cannot be re-keyed), see docs/08 §3.
				slog.WarnContext(ctx, "mfa: recovery code under a retired key version", "key_version", r.KeyVersion)
				continue
			}
			if subtle.ConstantTimeCompare(h, r.CodeHash) == 1 {
				match = r.ID
			}
		}
		if match == uuid.Nil {
			return record(ctx, tx, by, accountID, ActionRecoveryCodeUsed, audit.Failure, nil)
		}
		n, err := q.MarkRecoveryCodeUsed(ctx, match)
		if err != nil {
			return fmt.Errorf("mfa: use recovery code: %w", err)
		}
		if n != 1 {
			return record(ctx, tx, by, accountID, ActionRecoveryCodeUsed, audit.Failure, nil)
		}
		if err := passed(ctx, q, accountID); err != nil {
			return err
		}
		left = len(rows) - 1
		return record(ctx, tx, by, accountID, ActionRecoveryCodeUsed, audit.Success, map[string]any{"remaining": left})
	})
	if err != nil {
		return 0, err
	}
	if left < 0 {
		return 0, ErrInvalidCode
	}
	s.clearFailures(ctx, accountID)
	return left, nil
}

// RemoveTOTP deletes a confirmed TOTP factor of the Account. When it was
// the last one, the recovery codes go too: they are a fallback for a
// factor, not a factor of their own. Audited and announced as mfa.removed.
// The Account's other IAM Sessions end (docs/04 F10): keep is the session
// making the change.
func (s *Service) RemoveTOTP(ctx context.Context, accountID, credentialID, keep uuid.UUID, by audit.Actor) error {
	return s.remove(ctx, accountID, keep, by, func(q *dbgen.Queries) (map[string]any, error) {
		n, err := q.DeleteTOTP(ctx, dbgen.DeleteTOTPParams{ID: credentialID, AccountID: accountID})
		if err != nil {
			return nil, err
		}
		if n == 0 {
			return nil, ErrNotFound
		}
		left, err := q.CountConfirmedTOTP(ctx, accountID)
		if err == nil && left == 0 {
			err = q.DeleteRecoveryCodes(ctx, accountID)
		}
		return map[string]any{"factor": "totp", "credential_id": credentialID, "recovery_codes_removed": left == 0}, err
	})
}

// HasTOTP reports whether the Account has a confirmed TOTP factor (Step-up
// prompts for it, or forces enrollment when there is none).
func (s *Service) HasTOTP(ctx context.Context, accountID uuid.UUID) (bool, error) {
	var has bool
	err := s.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		creds, err := dbgen.New(tx).ListConfirmedTOTP(ctx, accountID)
		has = len(creds) > 0
		return err
	})
	if err != nil {
		return false, fmt.Errorf("mfa: list factors: %w", err)
	}
	return has, nil
}

// issueRecoveryCodes creates the Account's recovery codes and returns them
// formatted for display; only their HMACs are stored.
func (s *Service) issueRecoveryCodes(ctx context.Context, q *dbgen.Queries, accountID uuid.UUID) ([]string, error) {
	version := s.keys.CurrentVersion()
	codes := make([]string, recoveryCodeCount)
	for i := range codes {
		raw := make([]byte, recoveryCodeLen)
		_, _ = rand.Read(raw)
		var b strings.Builder
		for _, c := range raw {
			b.WriteByte(recoveryAlphabet[c&31]) // 32 symbols: c&31 is uniform
		}
		code := b.String()
		h, err := s.recoveryHash(code, version)
		if err != nil {
			return nil, err
		}
		if err := q.InsertRecoveryCode(ctx, dbgen.InsertRecoveryCodeParams{
			ID: uuid.Must(uuid.NewV7()), AccountID: accountID, CodeHash: h, KeyVersion: int32(version), // #nosec G115 -- small key version
		}); err != nil {
			return nil, fmt.Errorf("mfa: store recovery code: %w", err)
		}
		codes[i] = code[:5] + "-" + code[5:]
	}
	return codes, nil
}

func (s *Service) recoveryHash(normalized string, version int) ([]byte, error) {
	key, err := s.keys.DeriveKeyAt(iamcrypto.PurposeRecoveryCode, version)
	if err != nil {
		return nil, fmt.Errorf("mfa: recovery code key: %w", err)
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(normalized))
	return mac.Sum(nil), nil
}

// normalizeRecoveryCode accepts a code as shown, in any case, with or
// without the dash and spaces.
func normalizeRecoveryCode(s string) string {
	return strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(s)))
}

// aad binds a sealed seed to its credential and Account: a ciphertext
// copied to another row does not open.
func aad(credentialID, accountID uuid.UUID) []byte {
	return []byte("totp:" + credentialID.String() + ":" + accountID.String())
}

// reserveAttempt checks the Account's code limit and counts this attempt
// as a failure in advance (so parallel guesses cannot all pass at one
// count); clearFailures undoes that on success.
func (s *Service) reserveAttempt(ctx context.Context, accountID uuid.UUID) error {
	if s.limiter == nil {
		return nil
	}
	if d := s.limiter.Attempt(ctx, limitSubject(accountID), FailurePolicy); !d.Allowed {
		return &TooManyAttemptsError{RetryAfter: d.RetryAfter}
	}
	return nil
}

func (s *Service) clearFailures(ctx context.Context, accountID uuid.UUID) {
	if s.limiter != nil {
		s.limiter.Succeeded(ctx, limitSubject(accountID))
	}
}

func limitSubject(accountID uuid.UUID) string { return "mfa:" + accountID.String() }

// passed notes that the Account passed a second factor: one a password
// reset left pending is done (docs/04 F12).
func passed(ctx context.Context, q *dbgen.Queries, accountID uuid.UUID) error {
	if err := q.ClearMFAPending(ctx, accountID); err != nil {
		return fmt.Errorf("mfa: clear pending mfa: %w", err)
	}
	return nil
}

// record audits a factor event about the Account (on the Account's chain
// when the Account acts itself, see audit.Event.ChainKey).
func record(ctx context.Context, tx pgx.Tx, by audit.Actor, accountID uuid.UUID, action string, result audit.Result, details map[string]any) error {
	if _, err := audit.AppendBy(ctx, tx, by, audit.Event{
		Action: action, TargetType: "account", TargetID: &accountID, SubjectAccountID: &accountID,
		Result: result, Details: details,
	}); err != nil {
		return fmt.Errorf("mfa: %w", err)
	}
	return nil
}

// announce writes the outbox event for an enrolled or removed
// factor.
func announce(ctx context.Context, tx pgx.Tx, accountID uuid.UUID, action string, details map[string]any) error {
	payload := map[string]any{"account_id": accountID}
	for k, v := range details {
		payload[k] = v
	}
	if _, err := events.Publish(ctx, tx, events.Event{Type: action, Payload: payload}); err != nil {
		return fmt.Errorf("mfa: %w", err)
	}
	return nil
}

// EnableSMS makes a verified phone Identifier the Account's SMS factor, in
// the transaction that recorded its verification. Audited and published
// like any enrollment.
func (s *Service) EnableSMS(ctx context.Context, tx pgx.Tx, accountID, identifierID uuid.UUID, by audit.Actor) error {
	if err := dbgen.New(tx).SetSMSFactor(ctx, dbgen.SetSMSFactorParams{AccountID: accountID, IdentifierID: identifierID}); err != nil {
		return fmt.Errorf("mfa: enable sms: %w", err)
	}
	if err := passed(ctx, dbgen.New(tx), accountID); err != nil {
		return err
	}
	details := map[string]any{"factor": "sms", "identifier_id": identifierID}
	if err := record(ctx, tx, by, accountID, ActionEnrolled, audit.Success, details); err != nil {
		return err
	}
	return announce(ctx, tx, accountID, ActionEnrolled, details)
}

// SMSPhone returns the phone of the Account's SMS factor, or ErrNotFound.
func (s *Service) SMSPhone(ctx context.Context, accountID uuid.UUID) (string, error) {
	var phone string
	err := s.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		row, err := dbgen.New(tx).GetSMSFactorPhone(ctx, accountID)
		phone = row.ValueNorm
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("mfa: sms factor: %w", err)
	}
	return phone, nil
}

// RecordSMS audits the result of a code sent to the SMS factor, as
// VerifyTOTP does for its own.
func (s *Service) RecordSMS(ctx context.Context, accountID uuid.UUID, ok bool, by audit.Actor) error {
	result := audit.Failure
	if ok {
		result = audit.Success
	}
	return s.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		if ok {
			if err := passed(ctx, dbgen.New(tx), accountID); err != nil {
				return err
			}
		}
		return record(ctx, tx, by, accountID, ActionVerified, result, map[string]any{"factor": "sms"})
	})
}

// Reset removes every factor of the Account (TOTP credentials, confirmed or
// not, passkeys, the SMS factor and recovery codes; its phones must be
// confirmed again), so it enrolls again at its next login, and ends
// its other IAM Sessions (docs/04 F10): keep is the session making the
// change, uuid.Nil for an admin-assisted reset (F12), which ends them all.
// One transaction: audited as mfa.reset, published as mfa.removed. A
// Platform Admin must give a reason (session.ErrReasonRequired), and the
// Account is then notified. The Service needs a SessionEnder.
func (s *Service) Reset(ctx context.Context, accountID, keep uuid.UUID, by audit.Actor) error {
	return s.ResetIf(ctx, accountID, keep, by, func(pgx.Tx) error { return nil })
}

// ResetIf is Reset if allowed, which runs first in the same transaction,
// returns nil.
func (s *Service) ResetIf(ctx context.Context, accountID, keep uuid.UUID, by audit.Actor, allowed func(pgx.Tx) error) error {
	if s.sessions == nil {
		return errors.New("mfa: reset needs a SessionEnder")
	}
	if err := session.RequireReason(by); err != nil {
		return err
	}
	return s.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		if err := allowed(tx); err != nil {
			return err
		}
		q := dbgen.New(tx)
		// No passkey is enrolled meanwhile (Passkeys.Enroll).
		if _, err := q.LockAccountStatus(ctx, accountID); err != nil {
			return fmt.Errorf("mfa: lock account: %w", err)
		}
		n, err := q.DeleteAllTOTP(ctx, accountID)
		if err != nil {
			return fmt.Errorf("mfa: reset: %w", err)
		}
		if err := q.DeleteRecoveryCodes(ctx, accountID); err != nil {
			return fmt.Errorf("mfa: drop recovery codes: %w", err)
		}
		sms, err := q.DeleteSMSFactor(ctx, accountID)
		if err != nil {
			return fmt.Errorf("mfa: reset sms: %w", err)
		}
		passkeys, err := q.DeleteAllPasskeys(ctx, accountID)
		if err != nil {
			return fmt.Errorf("mfa: reset passkeys: %w", err)
		}
		phones, err := q.UnverifyPhones(ctx, accountID)
		if err != nil {
			return fmt.Errorf("mfa: reset phones: %w", err)
		}
		details := map[string]any{"factor": "all", "totp_removed": n, "sms_removed": sms, "passkeys_removed": passkeys, "phones_unverified": phones}
		if err := record(ctx, tx, by, accountID, ActionReset, audit.Success, details); err != nil {
			return err
		}
		if err := announce(ctx, tx, accountID, ActionRemoved, details); err != nil {
			return err
		}
		if _, err := s.sessions.EndAccountSessions(ctx, tx, accountID, keep, session.ReasonMFAReset, by); err != nil {
			return fmt.Errorf("mfa: end other sessions: %w", err)
		}
		return session.NotifyAccount(ctx, tx, nil, accountID, session.NoticeMFAReset, by, nil)
	})
}
