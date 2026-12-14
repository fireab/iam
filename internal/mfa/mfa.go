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

// The amr values a factor adds to the IAM Session (docs/03 §7).
const (
	AMRTOTP         = "otp"
	AMRRecoveryCode = "rc"
)

// Audit actions and event types. mfa.enrolled and mfa.removed are also
// outbox events (webhooks); verification is audited only.
const (
	ActionEnrolled         = "mfa.enrolled"
	ActionRemoved          = "mfa.removed"
	ActionVerified         = "mfa.verified"
	ActionRecoveryCodeUsed = "mfa.recovery_code.used"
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
	pool    *db.Pool
	keys    *iamcrypto.Keyring
	limiter *ratelimit.Limiter // nil: no limiting (tests)
	issuer  string
	now     func() time.Time
}

// NewService returns a Service. issuer is the name authenticator apps show
// (e.g. the IAM's product name).
func NewService(pool *db.Pool, keys *iamcrypto.Keyring, limiter *ratelimit.Limiter, issuer string) *Service {
	return &Service{pool: pool, keys: keys, limiter: limiter, issuer: issuer, now: time.Now}
}

// Enrollment is a TOTP enrollment waiting for its first code. Secret and
// URI are shown to the user once (as text and as a QR code) and never
// logged: LogValue redacts them.
type Enrollment struct {
	ID     uuid.UUID
	Secret string // base32, for manual entry
	URI    string // otpauth://totp/..., for the QR code
}

// LogValue keeps the secret out of logs.
func (e Enrollment) LogValue() slog.Value {
	return slog.GroupValue(slog.String("id", e.ID.String()), slog.String("secret", "REDACTED"))
}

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

// Confirmed is the result of a confirmed enrollment. RecoveryCodes is set
// on the Account's first MFA enrollment only: shown once, never stored in
// plain text.
type Confirmed struct {
	CredentialID  uuid.UUID
	RecoveryCodes []string
}

// ConfirmTOTP completes an enrollment with a code from the app (proving it
// holds the seed). The code's step counts as used. On the first factor the
// Account gets its recovery codes. Audited, and announced as mfa.enrolled.
func (s *Service) ConfirmTOTP(ctx context.Context, accountID, enrollmentID uuid.UUID, code string, by audit.Actor) (Confirmed, error) {
	if err := s.attempt(ctx, accountID); err != nil {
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
			return nil
		}
		if err := q.ConfirmTOTP(ctx, dbgen.ConfirmTOTPParams{ID: row.ID, Step: pgtype.Int8{Int64: st, Valid: true}}); err != nil {
			return fmt.Errorf("mfa: confirm: %w", err)
		}
		if err := q.DeletePendingTOTP(ctx, accountID); err != nil {
			return fmt.Errorf("mfa: drop pending: %w", err)
		}
		n, err := q.CountRecoveryCodes(ctx, accountID)
		if err != nil {
			return fmt.Errorf("mfa: count recovery codes: %w", err)
		}
		if n == 0 {
			if out.RecoveryCodes, err = s.issueRecoveryCodes(ctx, q, accountID); err != nil {
				return err
			}
		}
		out.CredentialID = row.ID
		return record(ctx, tx, by, accountID, ActionEnrolled, audit.Success, map[string]any{
			"factor": "totp", "credential_id": row.ID, "recovery_codes_issued": len(out.RecoveryCodes) > 0,
		}, true)
	})
	if err != nil {
		return Confirmed{}, err
	}
	if invalid {
		return Confirmed{}, ErrInvalidCode
	}
	s.succeeded(ctx, accountID)
	return out, nil
}

// VerifyTOTP checks a code against the Account's confirmed TOTP factors:
// within ±1 step of now and newer than the last step accepted, which it
// then becomes (a code is accepted once). Failures count toward the
// Account's limit. On success the caller adds AMRTOTP to the IAM Session.
func (s *Service) VerifyTOTP(ctx context.Context, accountID uuid.UUID, code string, by audit.Actor) error {
	if err := s.attempt(ctx, accountID); err != nil {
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
				return fmt.Errorf("mfa: open seed: %w", err)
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
		}
		return record(ctx, tx, by, accountID, ActionVerified, result, details, false)
	})
	if err != nil {
		return err
	}
	if !ok {
		return ErrInvalidCode
	}
	s.succeeded(ctx, accountID)
	return nil
}

// UseRecoveryCode spends one of the Account's recovery codes: each works
// once. It returns how many are left. Failures count toward the same limit
// as TOTP codes. On success the caller adds AMRRecoveryCode to the IAM
// Session.
func (s *Service) UseRecoveryCode(ctx context.Context, accountID uuid.UUID, code string, by audit.Actor) (int, error) {
	if err := s.attempt(ctx, accountID); err != nil {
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
				return err
			}
			if subtle.ConstantTimeCompare(h, r.CodeHash) == 1 {
				match = r.ID
			}
		}
		if match == uuid.Nil {
			return record(ctx, tx, by, accountID, ActionRecoveryCodeUsed, audit.Failure, nil, false)
		}
		n, err := q.MarkRecoveryCodeUsed(ctx, match)
		if err != nil {
			return fmt.Errorf("mfa: use recovery code: %w", err)
		}
		if n != 1 {
			return record(ctx, tx, by, accountID, ActionRecoveryCodeUsed, audit.Failure, nil, false)
		}
		left = len(rows) - 1
		return record(ctx, tx, by, accountID, ActionRecoveryCodeUsed, audit.Success, map[string]any{"remaining": left}, false)
	})
	if err != nil {
		return 0, err
	}
	if left < 0 {
		return 0, ErrInvalidCode
	}
	s.succeeded(ctx, accountID)
	return left, nil
}

// RemoveTOTP deletes a confirmed TOTP factor of the Account. Audited and
// announced as mfa.removed. (The account portal that calls it is M6.)
func (s *Service) RemoveTOTP(ctx context.Context, accountID, credentialID uuid.UUID, by audit.Actor) error {
	return s.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		n, err := dbgen.New(tx).DeleteTOTP(ctx, dbgen.DeleteTOTPParams{ID: credentialID, AccountID: accountID})
		if err != nil {
			return fmt.Errorf("mfa: remove: %w", err)
		}
		if n == 0 {
			return ErrNotFound
		}
		return record(ctx, tx, by, accountID, ActionRemoved, audit.Success, map[string]any{"factor": "totp", "credential_id": credentialID}, true)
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

// attempt reserves a code attempt for the Account (counted as a failure
// until succeeded clears it).
func (s *Service) attempt(ctx context.Context, accountID uuid.UUID) error {
	if s.limiter == nil {
		return nil
	}
	if d := s.limiter.Attempt(ctx, limitSubject(accountID), FailurePolicy); !d.Allowed {
		return &TooManyAttemptsError{RetryAfter: d.RetryAfter}
	}
	return nil
}

func (s *Service) succeeded(ctx context.Context, accountID uuid.UUID) {
	if s.limiter != nil {
		s.limiter.Succeeded(ctx, limitSubject(accountID))
	}
}

func limitSubject(accountID uuid.UUID) string { return "mfa:" + accountID.String() }

// record audits an Account's factor event on its own chain and, with
// publish, writes the outbox event (webhook).
func record(ctx context.Context, tx pgx.Tx, by audit.Actor, accountID uuid.UUID, action string, result audit.Result, details map[string]any, publish bool) error {
	if _, err := audit.AppendBy(ctx, tx, by, audit.Event{
		Action: action, TargetType: "account", TargetID: &accountID, SubjectAccountID: &accountID,
		Result: result, Details: details,
	}); err != nil {
		return fmt.Errorf("mfa: %w", err)
	}
	if !publish {
		return nil
	}
	payload := map[string]any{"account_id": accountID}
	for k, v := range details {
		payload[k] = v
	}
	if _, err := events.Publish(ctx, tx, events.Event{Type: action, Payload: payload}); err != nil {
		return fmt.Errorf("mfa: %w", err)
	}
	return nil
}
