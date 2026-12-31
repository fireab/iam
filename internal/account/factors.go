package account

import (
	"context"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/contact"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/mfa"
	"github.com/fireab/iam/internal/token"
)

// BeginTOTP starts a new authenticator app; ConfirmTOTP completes it.
func (s *Service) BeginTOTP(ctx context.Context, c Caller, label string) (mfa.Enrollment, error) {
	if err := s.confirmed(ctx, c); err != nil {
		return mfa.Enrollment{}, err
	}
	name, err := s.Name(ctx, c.AccountID)
	if err != nil {
		return mfa.Enrollment{}, err
	}
	return s.MFA.BeginTOTP(ctx, c.AccountID, name, label)
}

// ConfirmTOTP adds the authenticator app BeginTOTP started, with a code from
// it. mfa.ErrInvalidCode, mfa.ErrNotFound or mfa.TooManyAttemptsError if not.
func (s *Service) ConfirmTOTP(ctx context.Context, c Caller, id uuid.UUID, code string) (mfa.Confirmed, error) {
	if err := s.factorPassed(ctx, c); err != nil {
		return mfa.Confirmed{}, err
	}
	done, err := s.MFA.ConfirmTOTP(ctx, c.AccountID, id, code, c.Actor)
	if err != nil {
		return done, err
	}
	return done, s.passed(ctx, c, token.AMRTOTP) // or the next change would ask for it
}

// RemoveTOTP removes an authenticator app and ends the caller's other IAM
// Sessions.
func (s *Service) RemoveTOTP(ctx context.Context, c Caller, id uuid.UUID) error {
	if err := s.confirmed(ctx, c); err != nil {
		return err
	}
	return s.MFA.RemoveTOTP(ctx, c.AccountID, id, c.SessionID, c.Actor)
}

// BeginPasskey starts the registration of a new passkey; AddPasskey stores it.
func (s *Service) BeginPasskey(ctx context.Context, c Caller) (mfa.Options, error) {
	if err := s.mayChangePasskeys(ctx, c); err != nil {
		return mfa.Options{}, err
	}
	if err := s.confirmed(ctx, c); err != nil {
		return mfa.Options{}, err
	}
	name, err := s.Name(ctx, c.AccountID)
	if err != nil {
		return mfa.Options{}, err
	}
	return s.Passkeys.BeginEnroll(ctx, c.AccountID, name, c.request())
}

// AddPasskey stores the passkey the browser made for BeginPasskey in the same
// IAM Session. mfa.ErrPasskey if the answer does not fit.
func (s *Service) AddPasskey(ctx context.Context, c Caller, ceremony string, credential []byte, label string) (mfa.Passkey, error) {
	if err := s.mayChangePasskeys(ctx, c); err != nil {
		return mfa.Passkey{}, err
	}
	if err := s.factorPassed(ctx, c); err != nil {
		return mfa.Passkey{}, err
	}
	pk, err := s.Passkeys.Enroll(ctx, c.AccountID, c.SessionID, mfa.Answer{Request: c.request(), ID: ceremony, JSON: credential}, label, c.Actor)
	if err != nil {
		return pk, err
	}
	return pk, s.passed(ctx, c, pk.Method)
}

// RemovePasskey removes a passkey and ends the caller's other IAM Sessions.
func (s *Service) RemovePasskey(ctx context.Context, c Caller, id uuid.UUID) error {
	if err := s.mayChangePasskeys(ctx, c); err != nil {
		return err
	}
	if err := s.confirmed(ctx, c); err != nil {
		return err
	}
	return s.MFA.RemovePasskey(ctx, c.AccountID, id, c.SessionID, c.Actor)
}

// EnableSMS makes a verified phone of the caller its SMS factor. ErrNotAPhone
// if it is not one; contact.ErrCountry or ErrUnavailable if no Tenant of the
// Account sends codes to it, since the caller could then never pass it.
func (s *Service) EnableSMS(ctx context.Context, c Caller, phone uuid.UUID) error {
	if err := s.confirmed(ctx, c); err != nil {
		return err
	}
	if !s.Contact.Sends(identity.KindPhone) {
		return contact.ErrUnavailable
	}
	var ident identity.Identifier
	find := func(tx pgx.Tx) error {
		all, err := identity.ListIdentifiers(ctx, tx, c.AccountID)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(all, func(x identity.Identifier) bool {
			return x.ID == phone && x.Kind == identity.KindPhone && x.Verified()
		})
		if i < 0 {
			return ErrNotAPhone
		}
		ident = all[i]
		return nil
	}
	if err := s.Pool.InAccountTx(ctx, find); err != nil {
		return err
	}
	if _, err := s.Contact.Payer(ctx, contact.To{AccountID: c.AccountID, Kind: ident.Kind, Value: ident.Value}, contact.Origin{}); err != nil {
		return err
	}
	return s.change(ctx, c, func(tx pgx.Tx) error {
		if err := find(tx); err != nil { // removed since
			return err
		}
		return s.MFA.EnableSMS(ctx, tx, c.AccountID, phone, c.Actor)
	})
}

// DisableSMS turns the SMS factor off, if it is on, and ends the caller's
// other IAM Sessions.
func (s *Service) DisableSMS(ctx context.Context, c Caller) error {
	if err := s.confirmed(ctx, c); err != nil {
		return err
	}
	return s.MFA.DisableSMS(ctx, c.AccountID, c.SessionID, c.Actor)
}

// RegenerateRecoveryCodes replaces the caller's recovery codes.
// mfa.ErrNotFound without an authenticator app.
func (s *Service) RegenerateRecoveryCodes(ctx context.Context, c Caller) ([]string, error) {
	if err := s.confirmed(ctx, c); err != nil {
		return nil, err
	}
	return s.MFA.RegenerateRecoveryCodes(ctx, c.AccountID, c.Actor)
}
