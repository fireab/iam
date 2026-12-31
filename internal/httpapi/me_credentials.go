package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/oapi-codegen/nullable"

	"github.com/fireab/iam/internal/account"
	"github.com/fireab/iam/internal/contact"
	"github.com/fireab/iam/internal/httpapi/apigen"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/mfa"
	"github.com/fireab/iam/internal/platformadmin"
)

// The /me operations that change how the Account signs in, and its deletion.

// accountError maps the refusals of internal/account to the contract's.
func accountError(err error) error {
	var passwords *account.TooManyAttemptsError
	var codes *mfa.TooManyAttemptsError
	var messages *contact.LimitedError
	tooMany := &Error{Status: http.StatusTooManyRequests, Code: "rate_limited", Title: "Too many attempts"}
	switch {
	case errors.Is(err, account.ErrReauthenticate):
		return &Error{Status: http.StatusForbidden, Code: "reauthentication_required", Title: "A recent sign-in is needed",
			Detail: "Sign in again, with the second factor if the Account has one"}
	case errors.Is(err, identity.ErrNotFound), errors.Is(err, mfa.ErrNotFound):
		return ErrNotFound
	case errors.Is(err, identity.ErrCodeInvalid), errors.Is(err, identity.ErrCodeLocked), errors.Is(err, mfa.ErrInvalidCode):
		return &Error{Status: http.StatusUnprocessableEntity, Code: "code_invalid", Title: "The code is wrong or expired"}
	case errors.Is(err, identity.ErrIdentifierTaken):
		return &Error{Status: http.StatusConflict, Code: "identifier_taken", Title: "Another Account has the Identifier"}
	case errors.Is(err, identity.ErrLastIdentifier):
		return &Error{Status: http.StatusConflict, Code: "in_use", Title: "The Account needs a verified email address or phone number"}
	case errors.Is(err, account.ErrSMSPhone):
		return &Error{Status: http.StatusConflict, Code: "in_use", Title: "SMS codes go to this phone", Detail: "Turn the SMS factor off first"}
	case errors.Is(err, identity.ErrNotVerified):
		return &Error{Status: http.StatusConflict, Code: "invalid_state", Title: "The Identifier is not verified"}
	case errors.Is(err, platformadmin.ErrIsAdmin):
		return &Error{Status: http.StatusConflict, Code: "invalid_state", Title: "A Platform Admin manages passkeys in the Platform console"}
	case errors.Is(err, platformadmin.ErrLastAdmin):
		return &Error{Status: http.StatusConflict, Code: "last_platform_admin", Title: "You are the only Platform Admin"}
	case errors.Is(err, identity.ErrNotActive):
		return &Error{Status: http.StatusConflict, Code: "invalid_state", Title: "The Account is not active"}
	case errors.Is(err, identity.ErrWrongPassword):
		return &Error{Status: http.StatusUnprocessableEntity, Code: "password_incorrect", Title: "The current password is wrong"}
	case errors.Is(err, identity.ErrPasswordTooShort), errors.Is(err, identity.ErrPasswordBreached), errors.Is(err, identity.ErrPasswordInvalid), errors.Is(err, identity.ErrPasswordTooLong):
		return &Error{Status: http.StatusUnprocessableEntity, Code: "password_refused", Title: "The new password is not acceptable", Detail: err.Error()}
	case errors.Is(err, mfa.ErrPasskey):
		return &Error{Status: http.StatusUnprocessableEntity, Code: "passkey_refused", Title: "The passkey answer is not valid"}
	case errors.Is(err, identity.ErrHasherBusy):
		return &Error{Status: http.StatusServiceUnavailable, Code: "busy", Title: "Too busy to check a password now", RetryAfter: 2 * time.Second}
	case errors.As(err, &passwords):
		tooMany.RetryAfter = passwords.RetryAfter
		return tooMany
	case errors.As(err, &codes):
		tooMany.RetryAfter = codes.RetryAfter
		return tooMany
	case errors.As(err, &messages):
		tooMany.RetryAfter = messages.RetryAfter
		return tooMany
	case errors.Is(err, identity.ErrResendTooSoon), errors.Is(err, identity.ErrTooManyResends):
		return tooMany
	}
	return err
}

// AddMyIdentifier sends a code to a new email address or phone number.
func (s *Server) AddMyIdentifier(ctx context.Context, r apigen.AddMyIdentifierRequestObject) (apigen.AddMyIdentifierResponseObject, error) {
	c, err := me(ctx)
	if err != nil {
		return nil, err
	}
	v, err := s.Account.AddIdentifier(ctx, c, identity.Kind(r.Body.Kind), r.Body.Value)
	switch {
	case errors.Is(err, identity.ErrInvalidEmail), errors.Is(err, identity.ErrInvalidPhone):
		return nil, invalid(fieldError("/value", "invalid_format", "Not an email address or a phone number"))
	case errors.Is(err, contact.ErrCountry), errors.Is(err, contact.ErrUnavailable), errors.Is(err, contact.ErrBudget):
		return nil, invalid(fieldError("/value", "not_reachable", "No code can be sent there"))
	case err != nil:
		return nil, accountError(err)
	}
	return apigen.AddMyIdentifier202JSONResponse(apigen.IdentifierVerification{VerificationId: v.ID, ExpiresAt: v.ExpiresAt.UTC()}), nil
}

// VerifyMyIdentifier adds it once the code is right.
func (s *Server) VerifyMyIdentifier(ctx context.Context, r apigen.VerifyMyIdentifierRequestObject) (apigen.VerifyMyIdentifierResponseObject, error) {
	c, err := me(ctx)
	if err != nil {
		return nil, err
	}
	i, err := s.Account.VerifyIdentifier(ctx, c, r.Body.VerificationId, r.Body.Code)
	if err != nil {
		return nil, accountError(err)
	}
	return apigen.VerifyMyIdentifier201JSONResponse(accountIdentifier(i)), nil
}

// SetMyUsername sets or replaces the Account's username.
func (s *Server) SetMyUsername(ctx context.Context, r apigen.SetMyUsernameRequestObject) (apigen.SetMyUsernameResponseObject, error) {
	c, err := me(ctx)
	if err != nil {
		return nil, err
	}
	i, err := s.Account.SetUsername(ctx, c, r.Body.Username)
	if errors.Is(err, identity.ErrInvalidUsername) {
		return nil, invalid(fieldError("/username", "invalid_format", "3 to 32 letters, digits, dots, dashes and underscores, starting with a letter"))
	}
	if err != nil {
		return nil, accountError(err)
	}
	return apigen.SetMyUsername200JSONResponse(accountIdentifier(i)), nil
}

// MakeMyIdentifierPrimary makes messages of its kind go to it.
func (s *Server) MakeMyIdentifierPrimary(ctx context.Context, r apigen.MakeMyIdentifierPrimaryRequestObject) (apigen.MakeMyIdentifierPrimaryResponseObject, error) {
	c, err := me(ctx)
	if err != nil {
		return nil, err
	}
	id, err := pathID("idf_", r.Idf)
	if err != nil {
		return nil, err
	}
	i, err := s.Account.MakePrimary(ctx, c, id)
	if err != nil {
		return nil, accountError(err)
	}
	return apigen.MakeMyIdentifierPrimary200JSONResponse(accountIdentifier(i)), nil
}

// RemoveMyIdentifier removes an Identifier that nothing needs.
func (s *Server) RemoveMyIdentifier(ctx context.Context, r apigen.RemoveMyIdentifierRequestObject) (apigen.RemoveMyIdentifierResponseObject, error) {
	c, err := me(ctx)
	if err != nil {
		return nil, err
	}
	id, err := pathID("idf_", r.Idf)
	if err != nil {
		return nil, err
	}
	if err := s.Account.RemoveIdentifier(ctx, c, id); err != nil {
		return nil, accountError(err)
	}
	return apigen.RemoveMyIdentifier204Response{}, nil
}

// ListMyCredentials lists what the Account signs in with, never the secrets.
func (s *Server) ListMyCredentials(ctx context.Context, _ apigen.ListMyCredentialsRequestObject) (apigen.ListMyCredentialsResponseObject, error) {
	c, err := me(ctx)
	if err != nil {
		return nil, err
	}
	out, err := s.credentials(ctx, c.AccountID)
	if err != nil {
		return nil, err
	}
	return apigen.ListMyCredentials200JSONResponse(out), nil
}

func (s *Server) credentials(ctx context.Context, accountID uuid.UUID) (apigen.MyCredentials, error) {
	f, err := s.Account.MFA.Factors(ctx, accountID)
	if err != nil {
		return apigen.MyCredentials{}, err
	}
	out := apigen.MyCredentials{
		Totp: storedCredentials(f.TOTP), Passkeys: storedCredentials(f.Passkeys), RecoveryCodesLeft: f.RecoveryCodes,
		SmsIdentifierId: nullable.NewNullNullable[string](), Password: nullable.NewNullNullable[apigen.PasswordCredential](),
	}
	if f.SMS != uuid.Nil {
		out.SmsIdentifierId.Set("idf_" + f.SMS.String())
	}
	switch info, err := s.Account.Passwords.Info(ctx, accountID); {
	case err == nil:
		out.Password.Set(apigen.PasswordCredential{SetAt: info.SetAt.UTC()})
	case !errors.Is(err, identity.ErrNotFound):
		return apigen.MyCredentials{}, err
	}
	return out, nil
}

func storedCredentials(all []mfa.Stored) []apigen.StoredCredential {
	out := make([]apigen.StoredCredential, len(all))
	for i, c := range all {
		out[i] = storedCredential(c)
	}
	return out
}

func storedCredential(c mfa.Stored) apigen.StoredCredential {
	out := apigen.StoredCredential{Id: "crd_" + c.ID.String(), Label: nullableText(c.Label), CreatedAt: c.CreatedAt.UTC(), LastUsedAt: nullable.NewNullNullable[time.Time]()}
	if !c.LastUsed.IsZero() {
		out.LastUsedAt.Set(c.LastUsed.UTC())
	}
	return out
}

// ChangeMyPassword replaces the password.
func (s *Server) ChangeMyPassword(ctx context.Context, r apigen.ChangeMyPasswordRequestObject) (apigen.ChangeMyPasswordResponseObject, error) {
	c, err := me(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.Account.ChangePassword(ctx, c, r.Body.CurrentPassword, r.Body.NewPassword); err != nil {
		return nil, accountError(err)
	}
	return apigen.ChangeMyPassword204Response{}, nil
}

// BeginMyTotp starts a new authenticator app.
func (s *Server) BeginMyTotp(ctx context.Context, r apigen.BeginMyTotpRequestObject) (apigen.BeginMyTotpResponseObject, error) {
	c, err := me(ctx)
	if err != nil {
		return nil, err
	}
	e, err := s.Account.BeginTOTP(ctx, c, textOf(r.Body.Label))
	if err != nil {
		return nil, accountError(err)
	}
	return apigen.BeginMyTotp201JSONResponse(apigen.TotpEnrollment{Id: "crd_" + e.ID.String(), Secret: e.Secret, OtpauthUri: e.URI}), nil
}

func textOf(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// ConfirmMyTotp completes it with a code from the app.
func (s *Server) ConfirmMyTotp(ctx context.Context, r apigen.ConfirmMyTotpRequestObject) (apigen.ConfirmMyTotpResponseObject, error) {
	c, err := me(ctx)
	if err != nil {
		return nil, err
	}
	id, err := pathID("crd_", r.Crd)
	if err != nil {
		return nil, err
	}
	done, err := s.Account.ConfirmTOTP(ctx, c, id, r.Body.Code)
	if err != nil {
		return nil, accountError(err)
	}
	return apigen.ConfirmMyTotp200JSONResponse(apigen.RecoveryCodes{RecoveryCodes: append([]string{}, done.RecoveryCodes...)}), nil
}

// RemoveMyTotp removes an authenticator app.
func (s *Server) RemoveMyTotp(ctx context.Context, r apigen.RemoveMyTotpRequestObject) (apigen.RemoveMyTotpResponseObject, error) {
	c, err := me(ctx)
	if err != nil {
		return nil, err
	}
	id, err := pathID("crd_", r.Crd)
	if err != nil {
		return nil, err
	}
	if err := s.Account.RemoveTOTP(ctx, c, id); err != nil {
		return nil, accountError(err)
	}
	return apigen.RemoveMyTotp204Response{}, nil
}

// BeginMyPasskey gives the browser what it needs to make a passkey.
func (s *Server) BeginMyPasskey(ctx context.Context, _ apigen.BeginMyPasskeyRequestObject) (apigen.BeginMyPasskeyResponseObject, error) {
	c, err := me(ctx)
	if err != nil {
		return nil, err
	}
	o, err := s.Account.BeginPasskey(ctx, c)
	if err != nil {
		return nil, accountError(err)
	}
	out := apigen.PasskeyOptions{CeremonyId: o.ID}
	raw, err := json.Marshal(o.PublicKey)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &out.PublicKey); err != nil {
		return nil, err
	}
	return apigen.BeginMyPasskey200JSONResponse(out), nil
}

// AddMyPasskey stores the passkey the browser made.
func (s *Server) AddMyPasskey(ctx context.Context, r apigen.AddMyPasskeyRequestObject) (apigen.AddMyPasskeyResponseObject, error) {
	c, err := me(ctx)
	if err != nil {
		return nil, err
	}
	credential, err := json.Marshal(r.Body.Credential)
	if err != nil {
		return nil, err
	}
	p, err := s.Account.AddPasskey(ctx, c, r.Body.CeremonyId, credential, textOf(r.Body.Label))
	if err != nil {
		return nil, accountError(err)
	}
	f, err := s.Account.MFA.Factors(ctx, c.AccountID)
	if err != nil {
		return nil, err
	}
	for _, stored := range f.Passkeys {
		if stored.ID == p.ID {
			return apigen.AddMyPasskey201JSONResponse(storedCredential(stored)), nil
		}
	}
	return nil, ErrNotFound // removed at the same moment
}

// RemoveMyPasskey removes a passkey.
func (s *Server) RemoveMyPasskey(ctx context.Context, r apigen.RemoveMyPasskeyRequestObject) (apigen.RemoveMyPasskeyResponseObject, error) {
	c, err := me(ctx)
	if err != nil {
		return nil, err
	}
	id, err := pathID("crd_", r.Crd)
	if err != nil {
		return nil, err
	}
	if err := s.Account.RemovePasskey(ctx, c, id); err != nil {
		return nil, accountError(err)
	}
	return apigen.RemoveMyPasskey204Response{}, nil
}

// EnableMySmsFactor makes a verified phone the SMS factor.
func (s *Server) EnableMySmsFactor(ctx context.Context, r apigen.EnableMySmsFactorRequestObject) (apigen.EnableMySmsFactorResponseObject, error) {
	c, err := me(ctx)
	if err != nil {
		return nil, err
	}
	refused := func(detail string) error { return invalid(fieldError("/identifier_id", "invalid_value", detail)) }
	id, err := pathID("idf_", r.Body.IdentifierId)
	if err != nil {
		return nil, refused("Must be a verified phone of yours")
	}
	err = s.Account.EnableSMS(ctx, c, id)
	switch {
	case errors.Is(err, account.ErrNotAPhone):
		return nil, refused("Must be a verified phone of yours")
	case errors.Is(err, contact.ErrCountry), errors.Is(err, contact.ErrUnavailable):
		return nil, refused("None of your Tenants sends codes to it")
	case err != nil:
		return nil, accountError(err)
	}
	out, err := s.credentials(ctx, c.AccountID)
	if err != nil {
		return nil, err
	}
	return apigen.EnableMySmsFactor200JSONResponse(out), nil
}

// DisableMySmsFactor turns SMS codes off; it may be off already.
func (s *Server) DisableMySmsFactor(ctx context.Context, _ apigen.DisableMySmsFactorRequestObject) (apigen.DisableMySmsFactorResponseObject, error) {
	c, err := me(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.Account.DisableSMS(ctx, c); err != nil && !errors.Is(err, mfa.ErrNotFound) {
		return nil, accountError(err)
	}
	return apigen.DisableMySmsFactor204Response{}, nil
}

// RegenerateMyRecoveryCodes replaces the recovery codes.
func (s *Server) RegenerateMyRecoveryCodes(ctx context.Context, _ apigen.RegenerateMyRecoveryCodesRequestObject) (apigen.RegenerateMyRecoveryCodesResponseObject, error) {
	c, err := me(ctx)
	if err != nil {
		return nil, err
	}
	codes, err := s.Account.RegenerateRecoveryCodes(ctx, c)
	if errors.Is(err, mfa.ErrNotFound) {
		return nil, &Error{Status: http.StatusConflict, Code: "invalid_state", Title: "The Account has no authenticator app"}
	}
	if err != nil {
		return nil, accountError(err)
	}
	return apigen.RegenerateMyRecoveryCodes200JSONResponse(apigen.RecoveryCodes{RecoveryCodes: codes}), nil
}

// DeleteMe starts the deletion of the Account.
func (s *Server) DeleteMe(ctx context.Context, _ apigen.DeleteMeRequestObject) (apigen.DeleteMeResponseObject, error) {
	c, err := me(ctx)
	if err != nil {
		return nil, err
	}
	purge, err := s.Account.Delete(ctx, c)
	if err != nil {
		return nil, accountError(err)
	}
	return apigen.DeleteMe202JSONResponse(apigen.DeletionRequested{Status: "pending_deletion", PurgeAfter: purge.UTC()}), nil
}
