package web

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/nicksnyder/go-i18n/v2/i18n"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/oidcprovider"
	"github.com/fireab/iam/internal/platform/redis"
	"github.com/fireab/iam/internal/ratelimit"
	"github.com/fireab/iam/internal/recovery"
)

// Paths of the "forgot password" pages (docs/04 F12). They keep the sign-in
// request they were opened from, to go back to it, but work without one: it
// expires sooner than a slow email arrives.
const (
	resetPath         = "/login/reset"          // GET: the Identifier
	resetSendPath     = "/login/reset/send"     // send a code
	resetCodePath     = "/login/reset/code"     // the code
	resetPasswordPath = "/login/reset/password" // #nosec G101 -- a URL path; the new password
)

// resetView is one reset page being shown.
type resetView struct {
	w      http.ResponseWriter
	r      *http.Request
	id     string    // the sign-in request, if any
	live   bool      // it can still be continued
	hint   string    // its login_hint
	tenant uuid.UUID // its Tenant, if that is certain
	lc     *i18n.Localizer
}

// resetView loads the sign-in request id if there is one.
func (l *Login) resetView(w http.ResponseWriter, r *http.Request, id string) (resetView, bool) {
	v := resetView{w: w, r: r, id: id, lc: l.localizer(r, reader{})}
	if !l.cfg.Recovery.Available() {
		l.fail(w, http.StatusNotFound, v.lc, "login.error.reset_unavailable")
		return v, false
	}
	if id == "" {
		return v, true
	}
	ar, err := l.cfg.Requests.LoginRequest(r.Context(), id)
	switch {
	case err == nil:
		v.live, v.hint, v.tenant, v.lc = true, ar.LoginHint, ar.TenantID, l.localizer(r, reader{uiLocales: ar.UILocales, tenant: ar.TenantID})
	case !errors.Is(err, oidcprovider.ErrLoginRequestNotFound):
		l.serverError(w, r, v.lc, "load sign-in request", err)
		return v, false
	}
	return v, true
}

func (l *Login) postedReset(w http.ResponseWriter, r *http.Request) (resetView, bool) {
	id, ok := l.checkedPost(w, r)
	if !ok {
		return resetView{}, false
	}
	return l.resetView(w, r, id)
}

func (v resetView) actor() audit.Actor {
	return audit.Actor{Type: audit.ActorAccount, IP: clientIP(v.r), UserAgent: v.r.UserAgent()}
}

// showReset renders a step of the reset ("start", "code", "password" or
// "done"), with an error message (errID) after a failed attempt.
func (l *Login) showReset(v resetView, step, errID string, fill func(*page)) {
	t := translate(v.lc)
	p := page{Title: t["reset_title"], T: t, Brand: l.brandOf(v.r.Context(), v.tenant), AuthRequest: v.id, Step: step,
		CSRF: l.csrfToken(l.csrfCookieValue(v.w, v.r), v.id)}
	if v.live {
		p.ContinueURL = LoginPath + "?authRequest=" + url.QueryEscape(v.id)
	}
	if fill != nil {
		fill(&p)
	}
	status := http.StatusOK
	if errID != "" {
		p.Error, status = msg(v.lc, errID, nil), http.StatusUnprocessableEntity
	}
	l.render(v.w, status, "reset", p)
}

// resetPage asks for the Identifier.
func (l *Login) resetPage(w http.ResponseWriter, r *http.Request) {
	if v, ok := l.resetView(w, r, r.URL.Query().Get("authRequest")); ok {
		l.showReset(v, "start", "", func(p *page) { p.Email = v.hint })
	}
}

// resetIdentifier reads the form's Identifier, or answers with the first
// step again.
func (l *Login) resetIdentifier(v resetView) (identity.Kind, string, bool) {
	typed := v.r.PostFormValue("identifier")
	kind, value, err := identity.ParseIdentifier(typed, l.cfg.PhoneRegion)
	if err != nil {
		l.showReset(v, "start", "login.error.contact_invalid", func(p *page) { p.Email = typed })
		return "", "", false
	}
	return kind, value, true
}

// showResetCode asks for the code: "if it belongs to an account, we sent
// one", whether or not it does.
func (l *Login) showResetCode(v resetView, identifier, errID string) {
	l.showReset(v, "code", errID, func(p *page) {
		p.Email = identifier
		p.Intro = msg(v.lc, "login.reset.sent", map[string]string{
			"To": identifier, "Minutes": strconv.Itoa(int(l.cfg.Recovery.CodeTTL().Minutes())),
		})
	})
}

// resetSend sends a code to the Identifier, if an Account can be reset with
// it. The answer is the same if not (docs/08 §5).
func (l *Login) resetSend(w http.ResponseWriter, r *http.Request) {
	v, ok := l.postedReset(w, r)
	if !ok {
		return
	}
	kind, value, ok := l.resetIdentifier(v)
	if !ok {
		return
	}
	err := l.cfg.Recovery.Start(r.Context(), kind, value, msg(v.lc, "lang", nil), ratelimit.PeerIP(r), v.actor())
	var limited *recovery.LimitedError
	switch {
	case err == nil:
		l.showResetCode(v, value, "")
	case errors.Is(err, identity.ErrResendTooSoon):
		l.showResetCode(v, value, "login.error.code_too_soon")
	case errors.As(err, &limited):
		l.tooMany(w, v.lc, limited.RetryAfter)
	case errors.Is(err, identity.ErrTooManyResends), errors.Is(err, identity.ErrCodeLocked):
		l.tooMany(w, v.lc, redis.RecoveryTTL)
	default:
		l.serverError(w, r, v.lc, "send reset code", err)
	}
}

// resetCode checks the code and asks for the new password. The ticket in
// that form stands for the code, which is used up: a password that is
// refused does not cost a new code.
func (l *Login) resetCode(w http.ResponseWriter, r *http.Request) {
	v, ok := l.postedReset(w, r)
	if !ok {
		return
	}
	kind, value, ok := l.resetIdentifier(v)
	if !ok {
		return
	}
	code := strings.Join(strings.Fields(r.PostFormValue("code")), "")
	ticket, err := l.cfg.Recovery.Verify(r.Context(), kind, value, code, v.actor())
	switch {
	case err == nil:
		l.showResetPassword(v, ticket, "")
	case errors.Is(err, identity.ErrCodeInvalid):
		l.showResetCode(v, value, "login.error.code_sent")
	case errors.Is(err, identity.ErrCodeLocked):
		l.tooMany(w, v.lc, redis.RecoveryTTL)
	default:
		l.serverError(w, r, v.lc, "check reset code", err)
	}
}

func (l *Login) showResetPassword(v resetView, ticket, errID string) {
	minLength, err := l.cfg.Recovery.MinLength(v.r.Context(), ticket)
	if err != nil {
		l.resetFailed(v, err)
		return
	}
	l.showReset(v, "password", errID, func(p *page) {
		p.Ticket = ticket
		p.Intro = msg(v.lc, "login.reset.password_intro", map[string]string{"Min": strconv.Itoa(minLength)})
	})
}

// resetFailed answers an error that ends the reset.
func (l *Login) resetFailed(v resetView, err error) {
	if errors.Is(err, recovery.ErrTicketInvalid) {
		l.showReset(v, "start", "login.error.reset_expired", nil)
		return
	}
	l.serverError(v.w, v.r, v.lc, "reset password", err)
}

// resetPassword sets the new password. It does not sign the user in: they
// do that next with the new password, and pass their second factor.
func (l *Login) resetPassword(w http.ResponseWriter, r *http.Request) {
	v, ok := l.postedReset(w, r)
	if !ok {
		return
	}
	ticket, password := r.PostFormValue("ticket"), r.PostFormValue("new_password")
	if password != r.PostFormValue("confirm_password") {
		l.showResetPassword(v, ticket, "login.error.password_mismatch")
		return
	}
	ident, err := l.cfg.Recovery.Reset(r.Context(), ticket, password, v.actor())
	if err == nil {
		// Failed guesses, the owner's or someone else's, must not keep the
		// new password out.
		l.cfg.Limits.Limiter.Succeeded(r.Context(), l.pseudonym(ident.Value))
		l.showReset(v, "done", "", nil)
		return
	}
	if errors.Is(err, identity.ErrHasherBusy) {
		l.fail(w, http.StatusServiceUnavailable, v.lc, "login.error.busy")
		return
	}
	if errID := passwordRefused(err); errID != "" {
		l.showResetPassword(v, ticket, errID)
		return
	}
	l.resetFailed(v, err)
}

// passwordRefused is the message for a new password the checks refuse, or
// "" for any other error.
func passwordRefused(err error) string {
	switch {
	case errors.Is(err, identity.ErrPasswordTooShort):
		return "login.error.password_short"
	case errors.Is(err, identity.ErrPasswordTooLong), errors.Is(err, identity.ErrPasswordInvalid):
		return "login.error.password_invalid"
	case errors.Is(err, identity.ErrPasswordBreached):
		return "login.error.password_breached"
	default:
		return ""
	}
}
