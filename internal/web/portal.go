package web

import (
	"errors"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/nicksnyder/go-i18n/v2/i18n"

	"github.com/fireab/iam/internal/account"
	"github.com/fireab/iam/internal/contact"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/mfa"
	"github.com/fireab/iam/internal/onboarding"
	"github.com/fireab/iam/internal/platformadmin"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/tenancy"
)

// The account portal (docs/03 §2: /account/*): what a signed-in Account does
// to itself. Its pages are plain forms, like the sign-in pages. What they do,
// and what they need first, is decided in internal/account, which the /me
// operations of the API share.
const (
	portalPath        = "/account"
	portalSignInPath  = "/account/sign-in"
	portalConfirmPath = "/account/confirm"
	portalKeepPath    = "/account/keep"
)

// The sections of the portal, each a page.
const (
	sectionProfile     = "profile"
	sectionIdentifiers = "identifiers"
	sectionSecurity    = "security"
	sectionSessions    = "sessions"
	sectionTenants     = "tenants"
	sectionConsents    = "consents"
	sectionActivity    = "activity"
	sectionDelete      = "delete"
)

// portalNav is the menu.
var portalNav = []string{sectionProfile, sectionIdentifiers, sectionSecurity, sectionSessions, sectionTenants, sectionConsents, sectionActivity}

// portalPages are the templates.
var portalPages = []string{"portal_sign_in", "portal_confirm", "portal_keep", "portal_deleted", "portal_enroll", "portal_codes",
	"portal_profile", "portal_identifiers", "portal_security", "portal_sessions", "portal_tenants", "portal_consents", "portal_activity", "portal_delete"}

// portalFuncs: args passes several values to a shared template.
var portalFuncs = template.FuncMap{"args": func(values ...any) []any { return values }}

// portalDone are the outcomes a page can report after a form (?done=).
var portalDone = []string{"profile", "identifier_added", "identifier_removed", "primary", "username", "password", "totp", "factor_removed",
	"passkey", "sms", "session", "accepted", "declined", "left", "consent", "confirmed", "kept", "signed_out"}

// portalURL is the page of a section. A page of the Tenant console, which signs
// in here too, is its own.
func portalURL(section string) string {
	if tenantConsolePattern.MatchString(section) {
		return section
	}
	if section == sectionProfile {
		return portalPath
	}
	return portalPath + "/" + section
}

// portalRoutes adds the portal to the mux.
func (l *Login) portalRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET "+portalSignInPath, l.portalSignIn)
	mux.HandleFunc("POST "+portalSignInPath, l.portalSignInSubmit)
	mux.HandleFunc("POST "+portalSignInPath+passkeyOptionsSuffix, l.portalPasskeyOptions)
	mux.HandleFunc("POST "+portalSignInPath+"/passkey", l.portalPasskeySubmit)
	mux.HandleFunc("POST "+portalKeepPath, l.keepSubmit)

	page := func(section string, show func(portalView, string)) {
		mux.HandleFunc("GET "+portalURL(section), func(w http.ResponseWriter, r *http.Request) {
			if v, ok := l.portal(w, r, section); ok {
				show(v, "")
			}
		})
	}
	page(sectionProfile, l.showProfile)
	page(sectionIdentifiers, l.showIdentifiers)
	page(sectionSecurity, l.showSecurity)
	page(sectionSessions, l.showSessions)
	page(sectionTenants, l.showTenants)
	page(sectionConsents, l.showConsents)
	page(sectionActivity, l.showActivity)
	page(sectionDelete, l.showDelete)
	mux.HandleFunc("GET "+portalConfirmPath, l.confirmPage)

	// Every form of a signed-in Account: its CSRF token is checked here, and
	// no handler runs without it.
	for path, do := range map[string]func(portalView){
		"/sign-out":                        l.portalSignOut,
		"/confirm/password":                l.confirmPassword,
		"/confirm/totp":                    l.confirmTOTP,
		"/confirm/recovery":                l.confirmRecovery,
		"/confirm/sms/send":                l.confirmSendSMS,
		"/confirm/sms":                     l.confirmSMS,
		"/confirm" + passkeyOptionsSuffix:  l.confirmPasskeyOptions,
		"/confirm/passkey":                 l.confirmPasskey,
		"/profile":                         l.profileSubmit,
		"/identifiers/add":                 l.identifierAdd,
		"/identifiers/verify":              l.identifierVerify,
		"/identifiers/primary":             l.identifierPrimary,
		"/identifiers/remove":              l.identifierRemove,
		"/identifiers/username":            l.usernameSubmit,
		"/security/password":               l.passwordChange,
		"/security/totp":                   l.totpBegin,
		"/security/totp/confirm":           l.totpConfirm,
		"/security/totp/remove":            l.totpRemove,
		"/security" + passkeyOptionsSuffix: l.passkeyBegin,
		"/security/passkey":                l.passkeyAdd,
		"/security/passkey/remove":         l.passkeyRemove,
		"/security/sms":                    l.smsEnable,
		"/security/sms/remove":             l.smsDisable,
		"/security/recovery-codes":         l.recoveryCodes,
		"/sessions/end":                    l.sessionEnd,
		"/sessions/end-all":                l.sessionEndAll,
		"/tenants/answer":                  l.tenantAnswer,
		"/tenants/leave":                   l.tenantLeave,
		"/consents/withdraw":               l.consentWithdraw,
		"/delete":                          l.deleteSubmit,
	} {
		mux.HandleFunc("POST "+portalPath+path, func(w http.ResponseWriter, r *http.Request) {
			if v, ok := l.postedPortal(w, r); ok {
				do(v)
			}
		})
	}
}

// portalView is one request of a signed-in Account.
type portalView struct {
	w    http.ResponseWriter
	r    *http.Request
	lc   *i18n.Localizer
	c    account.Caller
	acc  identity.Account
	name string // what the Account is called: its email address or phone
}

// portalPage is the data of a portal template. M gives it its texts.
type portalPage struct {
	lc          *i18n.Localizer
	T           map[string]string // for the shared passkey form
	Title       string
	Brand       *brand // of a Tenant Client's login that leads here
	Card        bool   // a small page without the menu
	Section     string
	Name        string
	CSRF        string
	AuthRequest string // kept while an Account being deleted signs in to a Client
	Done, Error string
	Next        string // where to go back to after confirming
	Passkey     *passkeyForm
	// Locked: the changes are hidden until the user confirms who they are.
	Locked bool
	Data   any // of the page
}

// M is a text in the page's language.
func (p portalPage) M(id string) string { return msg(p.lc, id, nil) }

// Nav is the menu.
func (p portalPage) Nav() []string { return portalNav }

// URL is the page of a section.
func (p portalPage) URL(section string) string { return portalURL(section) }

// portal loads the signed-in Account for a page. Without one the browser is
// sent to sign in, and back to the section after it.
func (l *Login) portal(w http.ResponseWriter, r *http.Request, section string) (portalView, bool) {
	v := portalView{w: w, r: r, lc: l.localizer(r, reader{})}
	ctx := r.Context()
	sess, err := l.RequestSession(r)
	if errors.Is(err, session.ErrNotFound) {
		seeOther(w, r, l.origin+portalSignInPath+"?next="+url.QueryEscape(section))
		return v, false
	}
	if err == nil {
		v.c = account.CallerOf(r, sess)
		err = l.cfg.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
			var err error
			v.acc, err = identity.GetAccount(ctx, tx, v.c.AccountID)
			return err
		})
	}
	if err == nil {
		v.name, err = l.cfg.Accounts.Name(ctx, v.c.AccountID)
	}
	if err != nil {
		l.serverError(w, r, v.lc, "account portal", err)
		return v, false
	}
	v.lc = l.localizer(r, reader{account: v.acc.Locale})
	v.c.Locale = langOf(v.lc)
	if section == sectionSecurity || slices.Contains([]string{portalPath + "/security/password", portalPath + "/sign-out"}, r.URL.Path) {
		return v, true
	}
	// A temporary password is replaced before anything else.
	info, err := l.cfg.Passwords.Info(ctx, v.c.AccountID)
	if err != nil && !errors.Is(err, identity.ErrNotFound) {
		l.serverError(w, r, v.lc, "account portal", err)
		return v, false
	}
	if info.MustChange {
		seeOther(w, r, l.origin+portalURL(sectionSecurity))
		return v, false
	}
	return v, true
}

// postedPortal is portal for a form.
func (l *Login) postedPortal(w http.ResponseWriter, r *http.Request) (portalView, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10) // a passkey's answer is the largest
	if err := r.ParseForm(); err != nil {
		l.fail(w, http.StatusBadRequest, l.localizer(r, reader{}), "login.error.forbidden")
		return portalView{}, false
	}
	v, ok := l.portal(w, r, sectionProfile)
	if !ok || !l.checkedForm(w, r, v.lc, apiCSRF(v.c.SessionID)) {
		return v, false
	}
	return v, true
}

// page starts the data of a page. errID is the message of a form that failed.
func (l *Login) page(v portalView, title, errID string) portalPage {
	p := portalPage{lc: v.lc, T: translate(v.lc), Title: msg(v.lc, title, nil), Name: v.name}
	if v.c.SessionID != uuid.Nil {
		// The /me operations take the same token, in X-CSRF-Token.
		p.CSRF = l.csrfToken(l.csrfCookieValue(v.w, v.r), apiCSRF(v.c.SessionID))
	}
	if errID != "" {
		p.Error = msg(v.lc, errID, nil)
	} else if done := v.r.URL.Query().Get("done"); slices.Contains(portalDone, done) {
		p.Done = msg(v.lc, "account.done."+done, nil)
	}
	return p
}

func (l *Login) show(v portalView, name string, p portalPage) {
	status := http.StatusOK
	if p.Error != "" {
		status = http.StatusUnprocessableEntity
	}
	l.render(v.w, status, name, p)
}

// section shows the page of a section.
func (l *Login) section(v portalView, section, errID string, locked bool, data any) {
	p := l.page(v, "account.nav."+section, errID)
	p.Section, p.Locked, p.Data = section, locked, data
	l.show(v, "portal_"+section, p)
}

// done answers a form that worked: its section again, which says so.
func (l *Login) done(v portalView, section, what string) {
	seeOther(v.w, v.r, l.origin+portalURL(section)+"?done="+what)
}

// answer finishes a form of a section: done, or the section with what went
// wrong. show is the section's page.
func (l *Login) answer(v portalView, err error, section, what string, show func(portalView, string)) {
	if err == nil {
		l.done(v, section, what)
		return
	}
	l.refused(v, err, section, show)
}

// refused answers a form that failed.
func (l *Login) refused(v portalView, err error, section string, show func(portalView, string)) {
	var passwords *account.TooManyAttemptsError
	var codes *mfa.TooManyAttemptsError
	var messages *contact.LimitedError
	switch {
	case errors.Is(err, account.ErrReauthenticate):
		seeOther(v.w, v.r, l.confirmURL(section))
	case errors.As(err, &passwords):
		l.tooMany(v.w, v.lc, passwords.RetryAfter)
	case errors.As(err, &codes):
		l.tooMany(v.w, v.lc, codes.RetryAfter)
	case errors.As(err, &messages):
		l.tooMany(v.w, v.lc, messages.RetryAfter)
	case errors.Is(err, identity.ErrHasherBusy):
		l.fail(v.w, http.StatusServiceUnavailable, v.lc, "login.error.busy")
	case portalError(err) != "":
		show(v, portalError(err))
	default:
		l.serverError(v.w, v.r, v.lc, "account portal", err)
	}
}

func (l *Login) confirmURL(section string) string {
	return l.origin + portalConfirmPath + "?next=" + url.QueryEscape(section)
}

// portalError is the message of an error that the user can do something
// about, or "".
func portalError(err error) string {
	if id := passwordRefused(err); id != "" {
		return id
	}
	for _, m := range []struct {
		err error
		id  string
	}{
		{identity.ErrWrongPassword, "login.error.password"},
		{identity.ErrInvalidEmail, "login.error.email_invalid"},
		{identity.ErrInvalidPhone, "login.error.phone_invalid"},
		{identity.ErrInvalidUsername, "account.error.username"},
		{identity.ErrIdentifierTaken, "login.error.identifier_taken"},
		{identity.ErrLastIdentifier, "account.error.last_identifier"},
		{account.ErrSMSPhone, "account.error.sms_phone"},
		{platformadmin.ErrIsAdmin, "account.error.admin_passkeys"},
		{platformadmin.ErrLastAdmin, "account.error.last_admin"},
		{account.ErrNotAPhone, "account.error.gone"},
		{identity.ErrNotFound, "account.error.gone"},
		{identity.ErrNotVerified, "account.error.gone"},
		{identity.ErrVersionConflict, "account.error.changed"},
		{identity.ErrCodeInvalid, "login.error.code_sent"},
		{identity.ErrCodeLocked, "login.error.code_locked"},
		{identity.ErrResendTooSoon, "login.error.code_too_soon"},
		{identity.ErrTooManyResends, "login.error.code_too_many"},
		{contact.ErrCountry, "account.error.sms_country"},
		{contact.ErrBudget, "account.error.sms_country"},
		{contact.ErrUnavailable, "account.error.sms_country"},
		{mfa.ErrInvalidCode, "login.error.code"},
		{mfa.ErrPasskey, "login.error.passkey"},
		{mfa.ErrNotFound, "account.error.gone"},
		{session.ErrNotFound, "account.error.gone"},
		{session.ErrNoConsent, "account.error.gone"},
		{tenancy.ErrMembershipNotFound, "account.error.gone"},
		{tenancy.ErrMembershipPending, "account.error.gone"},
	} {
		if errors.Is(err, m.err) {
			return m.id
		}
	}
	if onboarding.Closed(err) {
		return "account.error.gone"
	}
	return ""
}

// nextSection is the section, or page of the Tenant console, a form or link
// asks to go on to. Anything else is the first section, so that it never leads
// off them.
func nextSection(r *http.Request) string {
	if s := r.FormValue("next"); slices.Contains(portalNav, s) || s == sectionDelete || tenantConsolePattern.MatchString(s) {
		return s
	}
	return sectionProfile
}

// formID is the ID a form is about; uuid.Nil is nobody's.
func (v portalView) formID() uuid.UUID { return v.idIn("id") }

// idIn is the ID in a field of a form.
func (v portalView) idIn(field string) uuid.UUID {
	id, err := uuid.Parse(v.r.PostFormValue(field))
	if err != nil {
		slog.DebugContext(v.r.Context(), "account portal: bad id in a form")
	}
	return id
}

// totpForm is the page of a new authenticator app.
type totpForm struct {
	ID, Secret string
	QR         template.HTML // inline SVG of the otpauth URI
	URI        template.URL
}
