package web

import (
	"errors"
	"net/http"
	"net/url"

	"github.com/google/uuid"
	"github.com/nicksnyder/go-i18n/v2/i18n"

	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/mfa"
	"github.com/fireab/iam/internal/session"
)

// Signing in to the account portal without a Client, confirming who is there
// before a sensitive change, and keeping an Account from its deletion.

// portalCSRF is what the token of the portal's sign-in form is bound to.
const portalCSRF = "portal:sign-in"

// signInData is what the sign-in page shows.
type signInData struct {
	Identifier string // as typed
	CanReset   bool
}

func (l *Login) portalSignIn(w http.ResponseWriter, r *http.Request) {
	if _, err := l.RequestSession(r); err == nil {
		seeOther(w, r, l.origin+portalURL(nextSection(r)))
		return
	}
	l.portalSignInForm(portalView{w: w, r: r, lc: l.localizer(r, reader{})}, "", "")
}

func (l *Login) portalSignInForm(v portalView, typed, errID string) {
	p := l.page(v, "login.title", errID)
	p.Card, p.Next = true, nextSection(v.r)
	p.Data = signInData{Identifier: typed, CanReset: l.cfg.Recovery.Available()}
	p.CSRF = l.csrfToken(l.csrfCookieValue(v.w, v.r), portalCSRF)
	p.Passkey = &passkeyForm{Action: portalSignInPath + "/passkey", Options: portalSignInPath + passkeyOptionsSuffix, Button: p.T["passkey_login"]}
	l.show(v, "portal_sign_in", p)
}

// postedSignIn checks a form of the sign-in page.
func (l *Login) postedSignIn(w http.ResponseWriter, r *http.Request, csrf string) (portalView, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	v := portalView{w: w, r: r, lc: l.localizer(r, reader{})}
	if err := r.ParseForm(); err != nil {
		l.fail(w, http.StatusBadRequest, v.lc, "login.error.forbidden")
		return v, false
	}
	return v, l.checkedForm(w, r, v.lc, csrf)
}

func (l *Login) portalSignInSubmit(w http.ResponseWriter, r *http.Request) {
	v, ok := l.postedSignIn(w, r, portalCSRF)
	if !ok {
		return
	}
	typed := r.PostFormValue("identifier")
	c, answered := l.checkPassword(w, r, v.lc, typed, atPortal)
	switch {
	case answered:
	case c.deleting:
		l.offerKeep(w, r, v.lc, c.account, "", nil)
	case !c.ok:
		l.portalSignInForm(v, typed, "login.error.credentials")
	default:
		l.portalOpen(v, c.account, c.auth)
	}
}

// portalOpen signs in and shows the section that was asked for.
func (l *Login) portalOpen(v portalView, accountID uuid.UUID, auth primaryAuth) {
	switch err := l.openSession(v.w, v.r, accountID, auth, atPortal); {
	case signInGone(err):
		l.portalSignInForm(v, "", "login.error.credentials")
	case err != nil:
		l.serverError(v.w, v.r, v.lc, "create session", err)
	default:
		seeOther(v.w, v.r, l.origin+portalURL(nextSection(v.r)))
	}
}

// portalRequest binds a passkey sign-in to this browser: there is no sign-in
// request to bind it to, and the token depends on the browser's cookie.
func portalRequest(r *http.Request) string { return "portal:" + r.PostFormValue("csrf") }

func (l *Login) portalPasskeyOptions(w http.ResponseWriter, r *http.Request) {
	v, ok := l.postedSignIn(w, r, portalCSRF)
	if !ok {
		return
	}
	o, err := l.cfg.Passkeys.BeginLogin(r.Context(), portalRequest(r))
	if err != nil {
		l.serverError(w, r, v.lc, "begin passkey login", err)
		return
	}
	writeJSON(w, o)
}

func (l *Login) portalPasskeySubmit(w http.ResponseWriter, r *http.Request) {
	v, ok := l.postedSignIn(w, r, portalCSRF)
	if !ok {
		return
	}
	accountID, auth, err := l.checkPasskey(r, portalRequest(r), atPortal)
	switch {
	case errors.Is(err, mfa.ErrPasskey):
		l.portalSignInForm(v, "", "login.error.passkey")
	case err != nil:
		l.serverError(w, r, v.lc, "verify passkey", err)
	default:
		l.portalOpen(v, accountID, auth)
	}
}

// portalSignOut ends this IAM Session, for every Client that used it.
func (l *Login) portalSignOut(v portalView) {
	if err := l.cfg.Accounts.EndSession(v.r.Context(), v.c, v.c.SessionID); err != nil && !errors.Is(err, session.ErrNotFound) {
		l.serverError(v.w, v.r, v.lc, "sign out", err)
		return
	}
	l.signedOut(v)
}

func (l *Login) signedOut(v portalView) {
	http.SetCookie(v.w, session.ClearCookie())
	seeOther(v.w, v.r, l.origin+portalSignInPath+"?done=signed_out")
}

// keepData is what the page to keep an Account shows.
type keepData struct{ Ticket string }

func keepCSRF(ticket string) string { return "portal:keep:" + ticket }

// offerKeep shows the owner of an Account that is being deleted, who just
// entered its password, the way back (docs/04 F15). Nobody is signed in: that
// comes after. authRequest is the sign-in request to go on with, if any, and b
// the look of its page.
func (l *Login) offerKeep(w http.ResponseWriter, r *http.Request, lc *i18n.Localizer, accountID uuid.UUID, authRequest string, b *brand) {
	ticket, err := l.cfg.Accounts.OfferKeep(r.Context(), accountID)
	if err != nil {
		l.serverError(w, r, lc, "offer to keep account", err)
		return
	}
	v := portalView{w: w, r: r, lc: lc}
	p := l.page(v, "account.keep.title", "")
	p.Brand, p.Card, p.AuthRequest, p.Data = b, true, authRequest, keepData{Ticket: ticket}
	p.CSRF = l.csrfToken(l.csrfCookieValue(w, r), keepCSRF(ticket))
	l.show(v, "portal_keep", p)
}

// keepSubmit cancels the deletion and sends the user to sign in.
func (l *Login) keepSubmit(w http.ResponseWriter, r *http.Request) {
	v, ok := l.postedSignIn(w, r, keepCSRF(r.PostFormValue("ticket")))
	if !ok {
		return
	}
	switch err := l.cfg.Accounts.Keep(r.Context(), r.PostFormValue("ticket"), requestActor(r)); {
	case errors.Is(err, identity.ErrNotFound):
		l.fail(w, http.StatusGone, v.lc, "account.error.keep")
	case err != nil:
		l.serverError(w, r, v.lc, "keep account", err)
	case r.PostFormValue("authRequest") != "":
		seeOther(w, r, l.origin+LoginPath+"?authRequest="+url.QueryEscape(r.PostFormValue("authRequest")))
	default:
		seeOther(w, r, l.origin+portalSignInPath+"?done=kept")
	}
}

// confirmData is what the confirm page shows: the password or, once the
// sign-in is recent, the second factor.
type confirmData struct {
	SignIn bool
	TOTP   bool
	SMS    string // where a code goes, masked; empty: no SMS factor
	Sent   bool
}

func (l *Login) confirmPage(w http.ResponseWriter, r *http.Request) {
	if v, ok := l.portal(w, r, sectionSecurity); ok {
		l.showConfirm(v, "", false)
	}
}

// showConfirm shows what is still needed before a sensitive change, or goes on
// to the section if nothing is.
func (l *Login) showConfirm(v portalView, errID string, sent bool) {
	ctx := v.r.Context()
	n, err := l.confirmNeeds(v)
	if err != nil {
		l.serverError(v.w, v.r, v.lc, "confirm", err)
		return
	}
	if !n.Any() {
		l.done(v, nextSection(v.r), "confirmed")
		return
	}
	p := l.page(v, "login.reauth.title", errID)
	p.Card, p.Next = true, nextSection(v.r)
	d := confirmData{SignIn: n.SignIn, Sent: sent}
	if !n.SignIn {
		d.TOTP = len(n.Factors.TOTP) > 0
		if n.Factors.SMS != uuid.Nil {
			phone, err := l.cfg.MFA.SMSPhone(ctx, v.c.AccountID)
			if err != nil {
				l.serverError(v.w, v.r, v.lc, "confirm", err)
				return
			}
			d.SMS = identity.MaskPhone(phone)
		}
	}
	if len(n.Factors.Passkeys) > 0 {
		p.Passkey = &passkeyForm{Action: portalConfirmPath + "/passkey", Options: portalConfirmPath + passkeyOptionsSuffix, Button: p.T["passkey_use"],
			Only: !d.SignIn && !d.TOTP && d.SMS == ""}
	}
	p.Data = d
	l.show(v, "portal_confirm", p)
}

// confirmed answers a form of the confirm page: the next step, or this one
// with what went wrong.
func (l *Login) confirmed(v portalView, err error) {
	if err == nil {
		seeOther(v.w, v.r, l.confirmURL(nextSection(v.r)))
		return
	}
	l.refused(v, err, nextSection(v.r), func(v portalView, errID string) {
		l.showConfirm(v, errID, v.r.URL.Path == portalConfirmPath+"/sms")
	})
}

func (l *Login) confirmPassword(v portalView) {
	l.confirmed(v, l.cfg.Accounts.SignInAgain(v.r.Context(), v.c, v.r.PostFormValue("password")))
}

func (l *Login) confirmTOTP(v portalView) {
	l.confirmed(v, l.cfg.Accounts.CheckTOTP(v.r.Context(), v.c, v.r.PostFormValue("code")))
}

func (l *Login) confirmRecovery(v portalView) {
	l.confirmed(v, l.cfg.Accounts.CheckRecoveryCode(v.r.Context(), v.c, v.r.PostFormValue("recovery_code")))
}

func (l *Login) confirmSendSMS(v portalView) {
	err := l.cfg.Accounts.SendSMSCode(v.r.Context(), v.c)
	// The code sent before still works.
	sent := err == nil || errors.Is(err, identity.ErrResendTooSoon) || errors.Is(err, identity.ErrTooManyResends)
	if err == nil {
		l.showConfirm(v, "", sent)
		return
	}
	l.refused(v, err, nextSection(v.r), func(v portalView, errID string) { l.showConfirm(v, errID, sent) })
}

func (l *Login) confirmSMS(v portalView) {
	l.confirmed(v, l.cfg.Accounts.CheckSMSCode(v.r.Context(), v.c, postedCode(v.r)))
}

func (l *Login) confirmPasskeyOptions(v portalView) {
	o, err := l.cfg.Accounts.BeginPasskeyCheck(v.r.Context(), v.c)
	if err != nil {
		l.serverError(v.w, v.r, v.lc, "begin passkey", err)
		return
	}
	writeJSON(v.w, o)
}

func (l *Login) confirmPasskey(v portalView) {
	a := passkeyAnswer(v.r, "")
	l.confirmed(v, l.cfg.Accounts.CheckPasskey(v.r.Context(), v.c, a.ID, a.JSON))
}
