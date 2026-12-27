package web

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/contact"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/ratelimit"
	"github.com/fireab/iam/internal/stepup"
	"github.com/fireab/iam/internal/token"
)

// codeStep is what the current step needs a one-time code for: the SMS
// factor (rule 2), or proof of an Identifier (rules 4 and 5).
type codeStep struct {
	kind identity.Kind
	// known is the Account's verified Identifier the code must go to; nil
	// lets the user enter a new one. With one already verified nothing else
	// is accepted: a stolen password must not move codes to another phone.
	known *identity.Identifier
}

// codeForm is the code part of a Step-up page.
type codeForm struct {
	Kind   string // email or phone
	Known  bool   // the code goes to an Identifier the Account has
	Target string // where it goes, for display (a known phone is masked)
	To     string // where it goes, as entered; empty when known
	Sent   bool   // a code is on its way: ask for it
}

// codeStep returns what the step needs a code for, or nil if it takes none.
func (l *Login) codeStep(ctx context.Context, v stepUpView) (*codeStep, error) {
	step := v.st.Step
	cs := codeStep{kind: identity.KindPhone}
	switch step.Kind {
	case stepup.MFAPrompt, stepup.MFAEnroll:
		if !step.SMS {
			return nil, nil
		}
	case stepup.VerifyIdentifier, stepup.LoginIdentifier:
		cs.kind = identity.Kind(step.IdentifierKind)
	default:
		return nil, nil
	}
	idents, err := l.identifiers(ctx, v.st.AccountID)
	if err != nil {
		return nil, err
	}
	if step.Kind == stepup.MFAPrompt {
		phone, err := l.cfg.MFA.SMSPhone(ctx, v.st.AccountID)
		if err != nil {
			return nil, err
		}
		for _, i := range idents {
			if i.Kind == identity.KindPhone && i.Value == phone {
				cs.known = &i
				return &cs, nil
			}
		}
		return nil, errors.New("web: sms factor without its phone")
	}
	if i, ok := identity.Preferred(idents, cs.kind); ok && i.Verified() {
		cs.known = &i
	}
	return &cs, nil
}

// form is the code part of the page; to is the address as posted ("" on a
// first visit).
func (cs codeStep) form(to string, sent bool) *codeForm {
	f := codeForm{Kind: string(cs.kind), Sent: sent}
	switch {
	case cs.known == nil:
		f.To, f.Target = to, to
	case cs.kind == identity.KindPhone:
		f.Known, f.Target = true, maskPhone(cs.known.Value)
	default:
		f.Known, f.Target = true, cs.known.Value
	}
	return &f
}

// maskPhone keeps the start and the last three digits of a number: enough
// for its owner, too little for someone who only knows the password.
func maskPhone(e164 string) string {
	if len(e164) < 8 {
		return "•••"
	}
	return e164[:4] + strings.Repeat("•", len(e164)-7) + e164[len(e164)-3:]
}

// postedCode checks a code form's post and works out where the code goes.
func (l *Login) postedCode(w http.ResponseWriter, r *http.Request) (stepUpView, contact.To, bool) {
	v, ok := l.postedStep(w, r, "")
	if !ok {
		return stepUpView{}, contact.To{}, false
	}
	cs, err := l.codeStep(r.Context(), v)
	if err != nil {
		l.serverError(w, r, v.lc, "step-up code", err)
		return stepUpView{}, contact.To{}, false
	}
	if cs == nil {
		l.toNextStep(v) // a stale form: show the step that is needed now
		return stepUpView{}, contact.To{}, false
	}
	to := contact.To{AccountID: v.st.AccountID, Kind: cs.kind}
	if cs.known != nil {
		to.Value = cs.known.Value
		return v, to, true
	}
	v.to = r.PostFormValue("to")
	errID := "login.error.phone_invalid"
	if cs.kind == identity.KindPhone {
		to.Value, err = identity.NormalizePhone(v.to, l.cfg.PhoneRegion)
	} else {
		errID = "login.error.email_invalid"
		to.Value, err = identity.NormalizeEmail(v.to)
	}
	if err != nil {
		l.showStep(v, errID, nil)
		return stepUpView{}, contact.To{}, false
	}
	v.to = to.Value
	return v, to, true
}

// stepUpSendCode sends a code for the step that needs one. Only this form
// sends: showing a page never costs an SMS.
func (l *Login) stepUpSendCode(w http.ResponseWriter, r *http.Request) {
	v, to, ok := l.postedCode(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	err := l.cfg.Contact.Send(ctx, to, contact.Context{
		TenantID: v.st.TenantID, SMS: v.st.SMS, Locale: msg(v.lc, "lang", nil),
		RemoteIP: ratelimit.PeerIP(r), By: v.actor(),
	})
	var limited *contact.LimitedError
	switch {
	case err == nil:
		v.sent = true
		l.showStep(v, "", nil)
	case errors.As(err, &limited):
		l.tooMany(w, v.lc, limited.RetryAfter)
	case errors.Is(err, identity.ErrResendTooSoon):
		v.sent = true // the code sent before still works
		l.showStep(v, "login.error.code_too_soon", nil)
	case errors.Is(err, identity.ErrTooManyResends):
		v.sent = true
		l.showStep(v, "login.error.code_too_many", nil)
	case errors.Is(err, identity.ErrCodeLocked):
		l.showStep(v, "login.error.code_locked", nil)
	case errors.Is(err, contact.ErrCountry):
		l.showStep(v, "login.error.sms_country", nil)
	case errors.Is(err, contact.ErrBudget):
		l.showStep(v, "login.error.sms_budget", nil)
	default:
		slog.ErrorContext(ctx, "send code", "kind", to.Kind, "err", err)
		l.showStep(v, "login.error.code_send", nil)
	}
}

// stepUpVerifyCode checks the code. A right one proves that the Account
// controls the address: only now is a new Identifier stored, so nobody can
// reserve someone else's, and only its owner learns that another Account
// has it. For rule 2 it is also the session's second factor.
func (l *Login) stepUpVerifyCode(w http.ResponseWriter, r *http.Request) {
	v, to, ok := l.postedCode(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	kind := v.st.Step.Kind
	code := strings.Join(strings.Fields(r.PostFormValue("code")), "")
	err := l.cfg.Contact.Check(ctx, to, code)
	wrong := errors.Is(err, identity.ErrCodeInvalid) || errors.Is(err, identity.ErrCodeLocked)
	if err != nil && !wrong {
		l.serverError(w, r, v.lc, "check code", err)
		return
	}
	if kind == stepup.MFAPrompt {
		if aerr := l.cfg.MFA.RecordSMS(ctx, v.st.AccountID, err == nil, v.actor()); aerr != nil {
			l.serverError(w, r, v.lc, "audit sms code", aerr)
			return
		}
	}
	switch {
	case errors.Is(err, identity.ErrCodeLocked):
		l.showStep(v, "login.error.code_locked", nil)
		return
	case err != nil:
		v.sent = true
		l.showStep(v, "login.error.code_sent", nil)
		return
	}

	var ident identity.Identifier
	err = l.cfg.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		var err error
		if ident, err = identity.AddVerified(ctx, tx, v.st.AccountID, to.Kind, to.Value, v.actor()); err != nil {
			return err
		}
		if kind == stepup.MFAEnroll {
			return l.cfg.MFA.EnableSMS(ctx, tx, v.st.AccountID, ident.ID, v.actor())
		}
		return nil
	})
	if errors.Is(err, identity.ErrIdentifierTaken) {
		l.showStep(v, "login.error.identifier_taken", nil)
		return
	}
	if err == nil {
		err = l.cfg.Sessions.AddVerified(ctx, v.token, v.st.AccountID, ident.ID)
	}
	if err == nil && (kind == stepup.MFAPrompt || kind == stepup.MFAEnroll) {
		_, err = l.cfg.Sessions.AddFactor(ctx, v.token, v.st.AccountID, token.AMRSMS)
	}
	if err != nil {
		l.serverError(w, r, v.lc, "record verified code", err)
		return
	}
	l.toNextStep(v)
}
