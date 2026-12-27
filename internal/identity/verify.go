package identity

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/notify"
	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/platform/redis"
)

// EmailVerification proves that an Account controls an email Identifier by
// sending it a one-time code.
//
// The code is emailed directly, not through the outbox: an outbox payload
// would store the plain code in PostgreSQL for days, and a code is useless
// minutes later anyway. A failed send returns an error and the user asks
// again.
type EmailVerification struct {
	pool *db.Pool
	otps *OTPs
	mail notify.EmailSender
}

// NewEmailVerification returns the service.
func NewEmailVerification(pool *db.Pool, otps *OTPs, mail notify.EmailSender) *EmailVerification {
	return &EmailVerification{pool: pool, otps: otps, mail: mail}
}

// Send emails a new code to the email Identifier, if it exists and is not
// verified yet. For an unknown or already verified address it sends nothing
// but still applies and records the throttle, so neither the result nor
// repeated calls reveal whether an Account exists (docs/08 §5).
// ErrCodeLocked, ErrResendTooSoon and ErrTooManyResends report throttling.
//
// Response time still differs (an email is sent only for real Accounts), so
// the HTTP handler must answer before delivery finishes or pad the time.
func (v *EmailVerification) Send(ctx context.Context, rawEmail string) error {
	email, err := NormalizeEmail(rawEmail)
	if err != nil {
		return err
	}
	var ident Identifier
	var acc Account
	err = v.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		var err error
		if ident, err = LookupEmail(ctx, tx, email); err != nil {
			return err
		}
		acc, err = GetAccount(ctx, tx, ident.AccountID)
		return err
	})
	if errors.Is(err, ErrNotFound) || (err == nil && ident.Verified()) {
		return v.otps.Throttle(ctx, redis.OTPVerify, email)
	}
	if err != nil {
		return err
	}

	code, err := v.otps.Issue(ctx, redis.OTPVerify, email)
	if err != nil {
		return err
	}
	text, err := notify.Default(notify.KindCode, notify.ChannelEmail, acc.Locale)
	if err != nil {
		return err
	}
	subject, body, err := text.Render(notify.CodeData{Code: code, Minutes: int(v.otps.TTL(redis.OTPVerify).Minutes())})
	if err != nil {
		return err
	}
	if err := v.mail.SendEmail(ctx, notify.Email{To: email, Subject: subject, Text: body}); err != nil {
		return fmt.Errorf("identity: send verification email: %w", err)
	}
	return nil
}

// Verify checks the code for the email and, if it is right, marks the
// Identifier verified and writes the identifier.verified audit event. The
// code is consumed inside the same database transaction, last, so a database
// failure before commit leaves the code usable. The actor is the Account
// that proved control; by supplies the request's IP and user agent. Wrong,
// expired and unknown codes all return ErrCodeInvalid (ErrCodeLocked after
// too many wrong attempts).
func (v *EmailVerification) Verify(ctx context.Context, rawEmail, code string, by audit.Actor) (Identifier, error) {
	email, err := NormalizeEmail(rawEmail)
	if err != nil || len(code) != formatOf(redis.OTPVerify).digits {
		return Identifier{}, ErrCodeInvalid
	}
	var out Identifier
	err = v.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		ident, err := LookupEmail(ctx, tx, email)
		if errors.Is(err, ErrNotFound) {
			// Count the attempt exactly as for a real Account.
			if err := v.otps.Check(ctx, redis.OTPVerify, email, code); err != nil {
				return err
			}
			return ErrCodeInvalid // removed after the code was sent
		}
		if err != nil {
			return err
		}
		accountID := ident.AccountID
		by.Type, by.ID, by.Reason = audit.ActorAccount, &accountID, ""
		if out, err = MarkVerified(ctx, tx, ident.ID, by); err != nil {
			return err
		}
		// Wrong code: the error rolls back the verification and its event.
		return v.otps.Check(ctx, redis.OTPVerify, email, code)
	})
	if err != nil {
		return Identifier{}, err
	}
	return out, nil
}
