package account

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/contact"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/mfa"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/token"
)

// Meeting Needs in the account portal: sign in again, then the second factor.

// SignInAgain meets Needs.SignIn with the password.
// identity.ErrWrongPassword or TooManyAttemptsError if it is not right.
func (s *Service) SignInAgain(ctx context.Context, c Caller, password string) error {
	if err := s.attempt(ctx, c, func() error {
		ok, err := s.Passwords.Verify(ctx, c.AccountID, password)
		if err == nil && !ok {
			err = identity.ErrWrongPassword
		}
		return err
	}); err != nil {
		return err
	}
	return s.signedInAgain(ctx, c, token.AMRPassword)
}

// signedInAgain records a primary authentication done with method (an amr
// value) on the caller's IAM Session.
func (s *Service) signedInAgain(ctx context.Context, c Caller, method string) error {
	if err := s.passed(ctx, c, method); err != nil {
		return err
	}
	_, err := s.Sessions.Reauthenticate(ctx, c.Token, c.AccountID, time.Now(), func(tx pgx.Tx, sess session.Session) error {
		_, err := audit.AppendBy(ctx, tx, c.Actor, audit.Event{
			Action: "login.reauthenticated", TargetType: "session", TargetID: &sess.ID, SubjectAccountID: &c.AccountID,
			Result: audit.Success, Details: map[string]any{"via": Via, "amr": []string{method}},
		})
		return err
	})
	return err
}

// passed records a factor just proved on the caller's IAM Session.
func (s *Service) passed(ctx context.Context, c Caller, method string) error {
	_, err := s.Sessions.AddFactor(ctx, c.Token, c.AccountID, method)
	return err
}

// BeginPasskeyCheck asks for a passkey of the caller, for CheckPasskey.
func (s *Service) BeginPasskeyCheck(ctx context.Context, c Caller) (mfa.Options, error) {
	kind, err := s.passkeyCheck(ctx, c)
	if err != nil {
		return mfa.Options{}, err
	}
	return s.Passkeys.BeginVerify(ctx, kind, c.AccountID, c.request())
}

func (s *Service) passkeyCheck(ctx context.Context, c Caller) (mfa.Ceremony, error) {
	n, err := s.Needs(ctx, c)
	if err != nil || n.SignIn {
		return mfa.CeremonyReauthenticate, err
	}
	return mfa.CeremonyFactor, nil
}

// CheckPasskey meets all of Needs with a passkey: it is a sign-in and a second
// factor. mfa.ErrPasskey if the answer does not fit.
func (s *Service) CheckPasskey(ctx context.Context, c Caller, ceremony string, credential []byte) error {
	kind, err := s.passkeyCheck(ctx, c)
	if err != nil {
		return err
	}
	pk, err := s.Passkeys.Verify(ctx, kind, c.AccountID, mfa.Answer{Request: c.request(), ID: ceremony, JSON: credential}, c.Actor)
	if err != nil {
		return err
	}
	if kind == mfa.CeremonyReauthenticate {
		return s.signedInAgain(ctx, c, pk.Method)
	}
	return s.passed(ctx, c, pk.Method)
}

// CheckTOTP meets Needs.Factor with a code from an authenticator app.
// mfa.ErrInvalidCode or mfa.TooManyAttemptsError if it is not right.
func (s *Service) CheckTOTP(ctx context.Context, c Caller, code string) error {
	if err := s.MFA.VerifyTOTP(ctx, c.AccountID, code, c.Actor); err != nil {
		return err
	}
	return s.passed(ctx, c, token.AMRTOTP)
}

// CheckRecoveryCode is CheckTOTP with a recovery code, which it uses up.
func (s *Service) CheckRecoveryCode(ctx context.Context, c Caller, code string) error {
	if _, err := s.MFA.UseRecoveryCode(ctx, c.AccountID, code, c.Actor); err != nil {
		return err
	}
	return s.passed(ctx, c, token.AMRRecoveryCode)
}

// SendSMSCode sends a code to the phone of the caller's SMS factor, for
// CheckSMSCode.
func (s *Service) SendSMSCode(ctx context.Context, c Caller) error {
	phone, err := s.MFA.SMSPhone(ctx, c.AccountID)
	if err != nil {
		return err
	}
	return s.SendCode(ctx, c, identity.KindPhone, phone)
}

// CheckSMSCode meets Needs.Factor with the code SendSMSCode sent.
// identity.ErrCodeInvalid or ErrCodeLocked if it is not right.
func (s *Service) CheckSMSCode(ctx context.Context, c Caller, code string) error {
	phone, err := s.MFA.SMSPhone(ctx, c.AccountID)
	if err != nil {
		return err
	}
	err = s.Contact.Check(ctx, contact.To{AccountID: c.AccountID, Kind: identity.KindPhone, Value: phone}, code)
	if err != nil && !errors.Is(err, identity.ErrCodeInvalid) && !errors.Is(err, identity.ErrCodeLocked) {
		return err
	}
	if rerr := s.MFA.RecordSMS(ctx, c.AccountID, err == nil, c.Actor); rerr != nil {
		return rerr
	}
	if err != nil {
		return err
	}
	return s.passed(ctx, c, token.AMRSMS)
}
