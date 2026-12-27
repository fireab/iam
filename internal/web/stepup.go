package web

import (
	"context"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/nicksnyder/go-i18n/v2/i18n"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/mfa"
	"github.com/fireab/iam/internal/oidcprovider"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/stepup"
	"github.com/fireab/iam/internal/token"
)

// Paths of the Step-up pages (docs/04 F2). GET StepUpPath shows the step
// the IAM Session needs next; each form posts to its own path and, when it
// succeeds, comes back to StepUpPath for the next step.
const (
	stepUpPath            = oidcprovider.StepUpPath
	stepUpPasswordPath    = "/login/stepup/password"     // #nosec G101 -- a URL path; rule 1: re-authenticate
	stepUpTOTPPath        = "/login/stepup/totp"         // rule 2: TOTP code
	stepUpRecoveryPath    = "/login/stepup/recovery"     // rule 2: recovery code
	stepUpEnrollPath      = "/login/stepup/enroll"       // rule 2: confirm a new TOTP
	stepUpNewPasswordPath = "/login/stepup/new-password" // #nosec G101 -- a URL path; rule 6: change password
	stepUpSignOutPath     = "/login/stepup/sign-out"     // rule 7: sign another device out (deny_new)
	stepUpSendCodePath    = "/login/stepup/code/send"    // rules 2, 4 and 5: send a one-time code
	stepUpVerifyCodePath  = "/login/stepup/code/verify"  // rules 2, 4 and 5: the code
)

// actionReauthenticated audits a Step-up re-authentication (rule 1).
const actionReauthenticated = "login.reauthenticated"

// stepUpView is one Step-up page being shown: the request's state and the
// browser's IAM Session it belongs to.
type stepUpView struct {
	w     http.ResponseWriter
	r     *http.Request
	st    oidcprovider.StepUp
	sess  session.Session
	token string // the session cookie value
	lc    *i18n.Localizer
	to    string // where a code goes, as entered (codeForm.To)
	sent  bool   // a code is on its way
}

// stepUpPage shows the step the session needs next.
func (l *Login) stepUpPage(w http.ResponseWriter, r *http.Request) {
	v, ok := l.stepUpState(w, r, r.URL.Query().Get("authRequest"), "")
	if !ok {
		return
	}
	l.showStep(v, "", nil)
}

// stepUpState loads the request's Step-up state for the browser's IAM
// Session. When the request is done with Step-up (or refused), or a form
// posted for a step that is no longer the one needed (want), it sends the
// browser on and reports false.
func (l *Login) stepUpState(w http.ResponseWriter, r *http.Request, id string, want stepup.Kind) (stepUpView, bool) {
	lc := l.localizer(r, nil)
	c, err := r.Cookie(session.CookieName)
	if err != nil {
		l.fail(w, http.StatusBadRequest, lc, "login.error.expired")
		return stepUpView{}, false
	}
	sess, err := l.cfg.Sessions.Lookup(r.Context(), c.Value)
	if err != nil {
		l.chooserError(w, r, loginGoneOr(err))
		return stepUpView{}, false
	}
	st, err := l.cfg.Requests.StepUp(r.Context(), id, sess.ID)
	if err != nil {
		l.chooserError(w, r, err)
		return stepUpView{}, false
	}
	v := stepUpView{w: w, r: r, st: st, sess: sess, token: c.Value, lc: l.localizer(r, st.UILocales)}
	base := view{w: w, r: r, ar: oidcprovider.LoginRequest{ID: st.ID, UILocales: st.UILocales}, lc: v.lc}
	switch {
	case st.Next != nil && st.Next.Step == oidcprovider.NextClient:
		l.toClient(base, st.Next.URL)
		return stepUpView{}, false
	case st.Next != nil:
		extendCookie(base.w, base.r, *st.Next)
		l.redirect(base, st.Next.URL)
		return stepUpView{}, false
	case want != "" && st.Step.Kind != want:
		// A stale or replayed form: show the step that is needed now.
		l.redirect(base, l.stepUpURL(st.ID))
		return stepUpView{}, false
	}
	return v, true
}

// loginGoneOr maps a missing session to the "expired" page.
func loginGoneOr(err error) error {
	if errors.Is(err, session.ErrNotFound) {
		return oidcprovider.ErrLoginRequestNotFound
	}
	return err
}

func (l *Login) stepUpURL(id string) string {
	return l.origin + stepUpPath + "?authRequest=" + url.QueryEscape(id)
}

// showStep renders the page of the step the session needs, with an error
// message (errID) after a failed attempt. enrollment is the TOTP enrollment
// to show again after a wrong code; nil starts a new one.
func (l *Login) showStep(v stepUpView, errID string, enrollment *mfa.Enrollment) {
	ctx := v.r.Context()
	t := translate(v.lc)
	p := page{Title: t["stepup_title"], T: t, AuthRequest: v.st.ID, Step: string(v.st.Step.Kind),
		CSRF: l.csrfToken(l.csrfCookieValue(v.w, v.r), v.st.ID)}
	status := http.StatusOK
	if errID != "" {
		p.Error, status = msg(v.lc, errID, nil), http.StatusUnprocessableEntity
	}
	name, err := l.accountName(ctx, v.st.AccountID)
	if err != nil {
		l.serverError(v.w, v.r, v.lc, "step-up account", err)
		return
	}
	p.Email, p.TOTP = name, v.st.Step.TOTP
	p.Passkey = v.passkeyForm(t)
	cs, err := l.codeStep(ctx, v)
	if err != nil {
		l.serverError(v.w, v.r, v.lc, "step-up code", err)
		return
	}
	if cs != nil {
		p.Code = cs.form(v.to, v.sent)
		if v.sent {
			p.Intro = msg(v.lc, "login.code.sent", map[string]string{"To": p.Code.Target})
		}
	}
	switch v.st.Step.Kind {
	case stepup.Reauthenticate:
		p.Title = t["reauth_title"]
	case stepup.MFAPrompt:
		p.Title = t["mfa_title"]
	case stepup.MFAEnroll:
		p.Title = t["enroll_title"]
		if !p.TOTP || v.sent {
			break // no authenticator app allowed, or the user chose SMS
		}
		if enrollment == nil {
			e, err := l.cfg.MFA.BeginTOTP(ctx, v.st.AccountID, name, "")
			if err != nil {
				l.serverError(v.w, v.r, v.lc, "begin totp enrollment", err)
				return
			}
			enrollment = &e
		}
		if p.QR, err = qrSVG(enrollment.URI); err != nil {
			l.serverError(v.w, v.r, v.lc, "qr code", err)
			return
		}
		p.Enrollment, p.Secret = enrollment.ID.String(), enrollment.Secret
		p.OTPAuthURI = template.URL(enrollment.URI) // #nosec G203 -- otpauth URI built by mfa from a random secret
	case stepup.VerifyIdentifier:
		p.Title = t["verify_"+p.Code.Kind+"_title"]
		p.Reason = t["verify_"+p.Code.Kind+"_intro"]
	case stepup.LoginIdentifier:
		p.Title = t["verify_"+p.Code.Kind+"_title"]
		p.Reason = t["login_"+p.Code.Kind+"_intro"]
	case stepup.ChangePassword:
		p.Title = t["newpw_title"]
		p.Intro = msg(v.lc, "login.newpw.intro", map[string]string{"Min": strconv.Itoa(v.st.Step.MinLength)})
	case stepup.SessionLimit:
		p.Title = t["limit_title"]
		p.Devices = deviceOptions(v.st.Devices, t["limit_unknown"])
	default:
		// Unsupported steps never reach the page (the provider refuses them).
		l.serverError(v.w, v.r, v.lc, "step-up", errors.New("no page for step "+string(v.st.Step.Kind)))
		return
	}
	l.render(v.w, status, "stepup", p)
}

// accountName is the Account's email, or its phone when it has none, shown
// on the Step-up pages: the user signed in with one of them.
func (l *Login) accountName(ctx context.Context, accountID uuid.UUID) (string, error) {
	idents, err := l.identifiers(ctx, accountID)
	if err != nil {
		return "", err
	}
	if i, ok := identity.Preferred(idents, identity.KindEmail); ok {
		return i.Value, nil
	}
	i, _ := identity.Preferred(idents, identity.KindPhone)
	return i.Value, nil
}

func (l *Login) identifiers(ctx context.Context, accountID uuid.UUID) ([]identity.Identifier, error) {
	var idents []identity.Identifier
	err := l.cfg.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		var err error
		idents, err = identity.ListIdentifiers(ctx, tx, accountID)
		return err
	})
	return idents, err
}

// postedStep checks a Step-up form post and loads its state for the step
// the form is for.
func (l *Login) postedStep(w http.ResponseWriter, r *http.Request, want stepup.Kind) (stepUpView, bool) {
	id, ok := l.checkedPost(w, r)
	if !ok {
		return stepUpView{}, false
	}
	return l.stepUpState(w, r, id, want)
}

func (v stepUpView) actor() audit.Actor {
	return audit.Actor{Type: audit.ActorAccount, ID: &v.st.AccountID, IP: clientIP(v.r), UserAgent: v.r.UserAgent()}
}

// toNextStep sends the browser back to the Step-up page for the next step (or on
// to the callback, which that page decides).
func (l *Login) toNextStep(v stepUpView) {
	l.redirect(view{w: v.w, r: v.r, ar: oidcprovider.LoginRequest{ID: v.st.ID}, lc: v.lc}, l.stepUpURL(v.st.ID))
}

// stepUpPassword is rule 1: the password again. Wrong ones count toward
// the back-off and lock of the Account's email (its phone if it has none),
// which the sign-in form shares.
func (l *Login) stepUpPassword(w http.ResponseWriter, r *http.Request) {
	v, ok := l.postedStep(w, r, stepup.Reauthenticate)
	if !ok {
		return
	}
	ctx := r.Context()
	name, err := l.accountName(ctx, v.st.AccountID)
	if err != nil {
		l.serverError(w, r, v.lc, "step-up account", err)
		return
	}
	lim := l.cfg.Limits
	subject := l.pseudonym(name)
	if d := lim.Limiter.Attempt(ctx, subject, lim.Failures); !d.Allowed {
		l.tooMany(w, v.lc, d.RetryAfter)
		return
	}
	verified, err := l.cfg.Passwords.Verify(ctx, v.st.AccountID, r.PostFormValue("password"))
	switch {
	case errors.Is(err, identity.ErrHasherBusy):
		l.fail(w, http.StatusServiceUnavailable, v.lc, "login.error.busy")
		return
	case err != nil:
		l.serverError(w, r, v.lc, "verify password", err)
		return
	case !verified:
		l.recordFailure(ctx, v.actor(), &v.st.AccountID, v.st.ClientID, "bad_credentials")
		l.showStep(v, "login.error.password", nil)
		return
	}
	lim.Limiter.Succeeded(ctx, subject)
	l.reauthenticated(v, token.AMRPassword)
}

// reauthenticated records the fresh primary authentication of rule 1, done
// with method (an amr value), on the IAM Session.
func (l *Login) reauthenticated(v stepUpView, method string) {
	ctx := v.r.Context()
	// The method counts from now on: a password for rule 6, a passkey for
	// rules 2 and 3.
	if _, err := l.cfg.Sessions.AddFactor(ctx, v.token, v.st.AccountID, method); err != nil {
		l.serverError(v.w, v.r, v.lc, "record factor", err)
		return
	}
	// Audited on the Account's own chain, like login.succeeded: the session
	// is the Account's, shared by every Tenant.
	if _, err := l.cfg.Sessions.Reauthenticate(ctx, v.token, v.st.AccountID, time.Now(), func(tx pgx.Tx, sess session.Session) error {
		_, err := audit.AppendBy(ctx, tx, v.actor(), audit.Event{
			Action: actionReauthenticated, TargetType: "session", TargetID: &sess.ID, SubjectAccountID: &v.st.AccountID,
			Result: audit.Success, Details: map[string]any{"client_id": v.st.ClientID, "amr": []string{method}},
		})
		return err
	}); err != nil {
		l.serverError(v.w, v.r, v.lc, "reauthenticate session", err)
		return
	}
	l.toNextStep(v)
}

// stepUpTOTP is rule 2 with a TOTP code.
func (l *Login) stepUpTOTP(w http.ResponseWriter, r *http.Request) {
	v, ok := l.postedStep(w, r, stepup.MFAPrompt)
	if !ok {
		return
	}
	if !v.st.Step.TOTP {
		l.toNextStep(v)
		return
	}
	err := l.cfg.MFA.VerifyTOTP(r.Context(), v.st.AccountID, r.PostFormValue("code"), v.actor())
	l.factorDone(v, err, token.AMRTOTP)
}

// stepUpRecovery is rule 2 with a recovery code.
func (l *Login) stepUpRecovery(w http.ResponseWriter, r *http.Request) {
	v, ok := l.postedStep(w, r, stepup.MFAPrompt)
	if !ok {
		return
	}
	if !v.st.Step.TOTP { // they back up TOTP: never spend one where it cannot count
		l.toNextStep(v)
		return
	}
	_, err := l.cfg.MFA.UseRecoveryCode(r.Context(), v.st.AccountID, r.PostFormValue("recovery_code"), v.actor())
	l.factorDone(v, err, token.AMRRecoveryCode)
}

// factorDone records a verified factor on the IAM Session, or shows the
// prompt again with the error.
func (l *Login) factorDone(v stepUpView, err error, method string) {
	if l.factorFailed(v, err, nil) {
		return
	}
	if _, err := l.cfg.Sessions.AddFactor(v.r.Context(), v.token, v.st.AccountID, method); err != nil {
		l.serverError(v.w, v.r, v.lc, "record factor", err)
		return
	}
	l.toNextStep(v)
}

// factorFailed answers a failed code: the limit page, or the step again
// with a message. It reports whether it answered.
func (l *Login) factorFailed(v stepUpView, err error, enrollment *mfa.Enrollment) bool {
	var limited *mfa.TooManyAttemptsError
	switch {
	case err == nil:
		return false
	case errors.As(err, &limited):
		l.tooMany(v.w, v.lc, limited.RetryAfter)
	case errors.Is(err, mfa.ErrInvalidCode):
		l.showStep(v, "login.error.code", enrollment)
	case errors.Is(err, mfa.ErrNotFound):
		// The enrollment expired or was replaced: start a new one.
		l.showStep(v, "login.error.enrollment_expired", nil)
	default:
		l.serverError(v.w, v.r, v.lc, "verify code", err)
	}
	return true
}

// stepUpEnroll is rule 2's forced enrollment: the first code from the app
// confirms the new TOTP factor, which also counts as this session's second
// factor. The Account's recovery codes, if new, are shown once.
func (l *Login) stepUpEnroll(w http.ResponseWriter, r *http.Request) {
	v, ok := l.postedStep(w, r, stepup.MFAEnroll)
	if !ok {
		return
	}
	if !v.st.Step.TOTP {
		l.toNextStep(v)
		return
	}
	ctx := r.Context()
	enrollmentID, err := uuid.Parse(r.PostFormValue("enrollment"))
	if err != nil {
		l.showStep(v, "login.error.enrollment_expired", nil)
		return
	}
	confirmed, err := l.cfg.MFA.ConfirmTOTP(ctx, v.st.AccountID, enrollmentID, r.PostFormValue("code"), v.actor())
	if err != nil {
		var again *mfa.Enrollment
		if errors.Is(err, mfa.ErrInvalidCode) {
			name, eerr := l.accountName(ctx, v.st.AccountID)
			if e, perr := l.cfg.MFA.PendingTOTP(ctx, v.st.AccountID, enrollmentID, name); eerr == nil && perr == nil {
				again = &e
			}
		}
		l.factorFailed(v, err, again)
		return
	}
	if _, err := l.cfg.Sessions.AddFactor(ctx, v.token, v.st.AccountID, token.AMRTOTP); err != nil {
		l.serverError(w, r, v.lc, "record factor", err)
		return
	}
	if len(confirmed.RecoveryCodes) == 0 {
		l.toNextStep(v)
		return
	}
	t := translate(v.lc)
	l.render(w, http.StatusOK, "stepup", page{Title: t["codes_title"], T: t, AuthRequest: v.st.ID,
		Step: "recovery_codes", RecoveryCodes: confirmed.RecoveryCodes, ContinueURL: l.stepUpURL(v.st.ID)})
}

// stepUpNewPasswordSubmit is rule 6: a new password that meets the
// Policy's minimum length (and the breached-password check). The current
// password is asked too: the session may be old, and a password change
// must not be possible with a cookie alone. Wrong current passwords count
// toward the sign-in back-off and lock.
func (l *Login) stepUpNewPasswordSubmit(w http.ResponseWriter, r *http.Request) {
	v, ok := l.postedStep(w, r, stepup.ChangePassword)
	if !ok {
		return
	}
	newPassword := r.PostFormValue("new_password")
	if newPassword != r.PostFormValue("confirm_password") {
		l.showStep(v, "login.error.password_mismatch", nil)
		return
	}
	ctx := r.Context()
	name, err := l.accountName(ctx, v.st.AccountID)
	if err != nil {
		l.serverError(w, r, v.lc, "step-up account", err)
		return
	}
	lim := l.cfg.Limits
	subject := l.pseudonym(name)
	if d := lim.Limiter.Attempt(ctx, subject, lim.Failures); !d.Allowed {
		l.tooMany(w, v.lc, d.RetryAfter)
		return
	}
	err = l.cfg.Passwords.Change(ctx, v.st.AccountID, r.PostFormValue("current_password"), newPassword, v.st.Step.MinLength, v.sess.ID, v.actor())
	if !errors.Is(err, identity.ErrWrongPassword) {
		lim.Limiter.Succeeded(ctx, subject)
	}
	switch {
	case err == nil:
		l.toNextStep(v)
	case errors.Is(err, identity.ErrWrongPassword):
		l.recordFailure(ctx, v.actor(), &v.st.AccountID, v.st.ClientID, "bad_credentials")
		l.showStep(v, "login.error.password", nil)
	case passwordRefused(err) != "":
		l.showStep(v, passwordRefused(err), nil)
	case errors.Is(err, identity.ErrHasherBusy):
		l.fail(w, http.StatusServiceUnavailable, v.lc, "login.error.busy")
	default:
		l.serverError(w, r, v.lc, "set password", err)
	}
}

// deviceOptions are the other sessions shown on the session limit page.
func deviceOptions(devices []session.Device, unknown string) []deviceOption {
	out := make([]deviceOption, len(devices))
	for i, d := range devices {
		o := deviceOption{ID: d.SessionID.String(), Label: d.Label, LastSeen: d.LastSeen.UTC().Format("2006-01-02 15:04 UTC")}
		if o.Label == "" {
			o.Label = d.UserAgent
		}
		if o.Label == "" {
			o.Label = unknown
		}
		if d.IP != nil {
			o.IP = d.IP.String()
		}
		out[i] = o
	}
	return out
}

// stepUpSignOut is rule 7 under deny_new (F11): the user signs one of the
// other devices out of the scope (its Grants there are revoked), then the
// Step-up is evaluated again.
func (l *Login) stepUpSignOut(w http.ResponseWriter, r *http.Request) {
	v, ok := l.postedStep(w, r, stepup.SessionLimit)
	if !ok {
		return
	}
	target, err := uuid.Parse(r.PostFormValue("session"))
	if err != nil {
		l.toNextStep(v) // a tampered value: the page again
		return
	}
	switch err := l.cfg.Requests.SignOutDevice(r.Context(), v.st.ID, v.sess.ID, target, v.actor()); {
	case err == nil, errors.Is(err, session.ErrNotFound):
		// Signed out, or already (another tab): the next step, or the
		// page again with the current list.
		l.toNextStep(v)
	case errors.Is(err, oidcprovider.ErrLoginRequestNotFound):
		l.fail(w, http.StatusBadRequest, v.lc, "login.error.expired")
	default:
		l.serverError(w, r, v.lc, "sign out device", err)
	}
}
