package web

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/nicksnyder/go-i18n/v2/i18n"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/locale"
	"github.com/fireab/iam/internal/mfa"
	"github.com/fireab/iam/internal/platformadmin"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/tenancy"
	"github.com/fireab/iam/internal/token"
)

// The Platform console (docs/03 §2: /platform/*): what Platform Admins do, on
// plain forms like the account portal. What they do is in
// internal/platformadmin, which /api/v1/platform shares. The console has its
// own session, opened with a passkey and a reason for the visit, which is the
// reason of everything read in it. Every change has a reason of its own.
const (
	consolePath = "/platform"
	// PlatformSignInPath is the sign-in page of the console.
	PlatformSignInPath = "/platform/sign-in"
	consoleConfirmPath = "/platform/confirm"
)

// The sections of the console.
const (
	consoleTenants  = "tenants"
	consoleAccounts = "accounts"
	consoleClients  = "clients"
	consoleAdmins   = "admins"
	consoleKeys     = "keys"
	consoleAudit    = "audit"
	consolePasskeys = "passkeys" // the Platform Admin's own
)

var consoleNav = []string{consoleTenants, consoleAccounts, consoleClients, consoleAdmins, consoleKeys, consoleAudit, consolePasskeys}

// consolePages are the templates.
var consolePages = []string{"platform_sign_in", "platform_confirm", "platform_setup", "platform_tenants", "platform_tenant", "platform_accounts",
	"platform_account", "platform_clients", "platform_client", "platform_secret", "platform_admins", "platform_keys", "platform_audit", "platform_passkeys"}

// consoleDone are the outcomes a page can report after a form (?done=).
var consoleDone = []string{"signed_out", "setup", "confirmed", "tenant_created", "tenant_updated", "tenant_suspended", "tenant_restored", "tenant_deleted",
	"member_added", "account_disabled", "account_enabled", "mfa_reset", "sessions_ended", "client_updated", "admin_granted", "admin_revoked", "keys_rotated", "passkey_added", "passkey_removed"}

func consoleURL(section string) string { return consolePath + "/" + section }

// consoleShow shows a page; errText is what went wrong with a form on it.
type consoleShow func(v consoleView, errText string)

// consoleRoutes adds the console to the mux.
func (l *Login) consoleRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET "+consolePath, func(w http.ResponseWriter, r *http.Request) {
		seeOther(w, r, l.origin+consoleURL(consoleTenants))
	})
	mux.HandleFunc("GET "+PlatformSignInPath, l.consoleSignIn)
	mux.HandleFunc("POST "+PlatformSignInPath+passkeyOptionsSuffix, l.consoleSignInOptions)
	mux.HandleFunc("POST "+PlatformSignInPath+"/passkey", l.consoleSignInSubmit)
	mux.HandleFunc("GET "+platformadmin.SetupPath+"{token}", l.consoleSetup)
	mux.HandleFunc("POST "+platformadmin.SetupPath+"{token}"+passkeyOptionsSuffix, l.consoleSetupOptions)
	mux.HandleFunc("POST "+platformadmin.SetupPath+"{token}/passkey", l.consoleSetupSubmit)

	page := func(path string, show consoleShow) {
		mux.HandleFunc("GET "+consolePath+path, func(w http.ResponseWriter, r *http.Request) {
			if v, ok := l.console(w, r); ok {
				show(v, "")
			}
		})
	}
	page("/confirm", l.showConsoleConfirm)
	page("/tenants", l.showTenantList)
	page("/tenants/{id}", l.showTenant)
	page("/accounts", l.showAccountSearch)
	page("/accounts/{id}", l.showAccount)
	page("/clients", l.showClientList)
	page("/clients/{id}", l.showClient)
	page("/admins", l.showAdmins)
	page("/keys", l.showKeys)
	page("/audit", l.showAudit)
	page("/passkeys", l.showOwnPasskeys)

	// Forms of a signed-in Platform Admin without a reason: they change nothing
	// on the Platform. Their reason is that of the visit.
	plain := func(path string, do func(consoleView)) {
		mux.HandleFunc("POST "+consolePath+path, func(w http.ResponseWriter, r *http.Request) {
			if v, ok := l.postedConsole(w, r); ok {
				do(v)
			}
		})
	}
	plain("/sign-out", l.consoleSignOut)
	plain("/confirm"+passkeyOptionsSuffix, l.consoleConfirmOptions)
	plain("/confirm/passkey", l.consoleConfirm)
	plain("/passkeys"+passkeyOptionsSuffix, l.ownPasskeyOptions)
	plain("/accounts", l.accountSearch)
	plain("/clients/find", l.clientFind)

	// Every other form changes something and is refused here without its own
	// reason. show is the page it is on; do returns where to go after it, or ""
	// if it has answered.
	change := func(path string, show consoleShow, do func(consoleView, platformadmin.Caller) (string, error)) {
		plain(path, func(v consoleView) {
			reason, ok := platformadmin.ValidReason(v.r.PostFormValue("reason"))
			if !ok {
				show(v, msg(v.lc, "platform.error.reason", nil))
				return
			}
			next, err := do(v, platformadmin.CallerOf(v.r, v.sess, reason))
			switch {
			case err != nil:
				l.consoleRefused(v, err, show)
			case next != "":
				seeOther(v.w, v.r, l.origin+next)
			}
		})
	}
	change("/tenants", l.showTenantList, l.tenantCreate)
	change("/tenants/{id}", l.showTenant, l.tenantUpdate)
	change("/tenants/{id}/suspend", l.showTenant, l.tenantSuspend)
	change("/tenants/{id}/restore", l.showTenant, l.tenantRestore)
	change("/tenants/{id}/delete", l.showTenant, l.tenantDelete)
	change("/tenants/{id}/members", l.showTenant, l.memberAdd)
	change("/accounts/{id}/disable", l.showAccount, l.accountDisable)
	change("/accounts/{id}/enable", l.showAccount, l.accountEnable)
	change("/accounts/{id}/reset-mfa", l.showAccount, l.accountResetMFA)
	change("/accounts/{id}/end-sessions", l.showAccount, l.accountEndSessions)
	change("/clients", l.showClientList, l.clientCreate)
	change("/clients/{id}", l.showClient, l.clientUpdate)
	change("/clients/{id}/first-party", l.showClient, l.clientFirstParty)
	change("/admins", l.showAdmins, l.adminGrant)
	change("/admins/{id}/remove", l.showAdmins, l.adminRevoke)
	change("/keys/rotate", l.showKeys, l.keysRotate)
	change("/passkeys", l.showOwnPasskeys, l.ownPasskeyAdd)
	change("/passkeys/{id}/remove", l.showOwnPasskeys, l.ownPasskeyRemove)
}

// consoleView is one request of a signed-in Platform Admin.
type consoleView struct {
	w    http.ResponseWriter
	r    *http.Request
	lc   *i18n.Localizer
	sess session.Session
	// c reads, for the reason of the visit.
	c    platformadmin.Caller
	name string
}

// consolePage is the data of a console template. M gives it its texts.
type consolePage struct {
	lc          *i18n.Localizer
	T           map[string]string // for the shared passkey form
	Title       string
	Card        bool // a small page without the menu
	Section     string
	Name        string
	CSRF        string
	AuthRequest string // of the shared passkey form; there is none here
	Done, Error string
	Next        string // where to go after signing in or confirming
	Passkey     *passkeyForm
	Visit       string // the reason of the visit
	// Recent: the sign-in is recent enough for every form.
	Recent bool
	Data   any // of the page
}

// M is a text in the page's language.
func (p consolePage) M(id string) string { return msg(p.lc, id, nil) }

// Nav is the menu.
func (p consolePage) Nav() []string { return consoleNav }

// PlatformSession returns the browser's session of the Platform console, for
// the /platform endpoints of the Management API; platformadmin.ErrNotAdmin if
// there is none.
func (l *Login) PlatformSession(r *http.Request) (session.Session, error) {
	c, err := r.Cookie(session.PlatformCookieName)
	if err != nil {
		return session.Session{}, platformadmin.ErrNotAdmin
	}
	return l.cfg.Admin.Authorize(r.Context(), c.Value)
}

// CheckPlatformCSRF is CheckAPICSRF for a session of the Platform console.
func (l *Login) CheckPlatformCSRF(r *http.Request, sessionID uuid.UUID) bool {
	return l.validCSRF(r, consoleCSRF(sessionID), r.Header.Get(csrfHeader))
}

// consoleCSRF is what the token of the console's forms is bound to.
func consoleCSRF(sessionID uuid.UUID) string { return "platform:" + sessionID.String() }

// console loads the signed-in Platform Admin for a page. Without one the
// browser is sent to sign in, and back to the page after it.
func (l *Login) console(w http.ResponseWriter, r *http.Request) (consoleView, bool) {
	v := consoleView{w: w, r: r, lc: l.localizer(r, reader{})}
	sess, err := l.PlatformSession(r)
	if errors.Is(err, platformadmin.ErrNotAdmin) {
		next := r.URL.RequestURI()
		if r.Method != http.MethodGet {
			next = consolePath
		}
		seeOther(w, r, l.origin+PlatformSignInPath+"?next="+url.QueryEscape(next))
		return v, false
	}
	if err == nil {
		v.sess, v.c = sess, platformadmin.CallerOf(r, sess, sess.PlatformReason)
		v.lc = l.localizer(r, reader{account: l.accountLocale(r.Context(), sess.AccountID)})
		v.name, err = l.accountName(r.Context(), sess.AccountID)
	}
	if err != nil {
		l.serverError(w, r, v.lc, "platform console", err)
		return v, false
	}
	return v, true
}

// postedConsole is console for a form.
func (l *Login) postedConsole(w http.ResponseWriter, r *http.Request) (consoleView, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		l.fail(w, http.StatusBadRequest, l.localizer(r, reader{}), "login.error.forbidden")
		return consoleView{}, false
	}
	v, ok := l.console(w, r)
	return v, ok && l.checkedForm(w, r, v.lc, consoleCSRF(v.sess.ID))
}

// consolePage starts the data of a page.
func (l *Login) consolePage(v consoleView, title, errText string) consolePage {
	p := consolePage{lc: v.lc, T: translate(v.lc), Title: msg(v.lc, title, nil), Name: v.name, Error: errText,
		Visit: v.sess.PlatformReason, Recent: v.sess.ID != uuid.Nil && l.cfg.Admin.Recent(v.c)}
	if v.sess.ID != uuid.Nil {
		// The /platform operations of the API take the same token.
		p.CSRF = l.csrfToken(l.csrfCookieValue(v.w, v.r), consoleCSRF(v.sess.ID))
	}
	if done := v.r.URL.Query().Get("done"); errText == "" && slices.Contains(consoleDone, done) {
		p.Done = msg(v.lc, "platform.done."+done, nil)
	}
	return p
}

func (l *Login) showConsole(v consoleView, name string, p consolePage) {
	status := http.StatusOK
	if p.Error != "" {
		status = http.StatusUnprocessableEntity
	}
	l.render(v.w, status, name, p)
}

// consoleSection shows a page of a section. title is the ID of its text.
func (l *Login) consoleSection(v consoleView, section, name, title, errText string, data any) {
	p := l.consolePage(v, title, errText)
	p.Section, p.Data = section, data
	l.showConsole(v, "platform_"+name, p)
}

// consoleRefused answers a form or page that failed; show is the form's page,
// nil if there is none to show.
func (l *Login) consoleRefused(v consoleView, err error, show consoleShow) {
	switch {
	case errors.Is(err, platformadmin.ErrReauthenticate):
		seeOther(v.w, v.r, l.origin+consoleConfirmPath+"?next="+url.QueryEscape(consoleBack(v.r)))
	case show != nil && consoleError(v.lc, err) != "":
		show(v, consoleError(v.lc, err))
	case errors.Is(err, errBadID), errors.Is(err, tenancy.ErrNotFound), errors.Is(err, identity.ErrNotFound), errors.Is(err, clients.ErrNotFound):
		l.fail(v.w, http.StatusNotFound, v.lc, "platform.error.not_found")
	default:
		l.serverError(v.w, v.r, v.lc, "platform console", err)
	}
}

// consoleBack is the page of a form: its section, or the one thing there that
// the form is about.
func consoleBack(r *http.Request) string {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, consolePath+"/"), "/")
	if len(parts) > 2 && parts[0] != consoleAdmins && parts[0] != consolePasskeys {
		return consoleURL(parts[0]) + "/" + parts[1]
	}
	return consoleURL(parts[0])
}

// consoleError is the message of an error that the Platform Admin can do
// something about, or "".
func consoleError(lc *i18n.Localizer, err error) string {
	var invalid *clients.ValidationError
	if errors.As(err, &invalid) {
		var parts []string
		for _, f := range invalid.Fields {
			text := faultDetail(lc, f.Message)
			switch {
			case text != "":
			case langOf(lc) == locale.Default:
				text = f.Message
			default:
				text = msg(lc, "console.fault.invalid_value", nil)
			}
			parts = append(parts, f.Path+": "+text)
		}
		return msg(lc, "platform.error.client", nil) + " " + strings.Join(parts, "; ")
	}
	var attribute *tenancy.AttributeError
	if errors.As(err, &attribute) {
		return msg(lc, "platform.error.attribute", nil) + " " + attribute.Key
	}
	for _, m := range []struct {
		err error
		id  string
	}{
		{errMember, "platform.error.member"},
		{errSlugTyped, "platform.error.slug_typed"},
		{errKeys, "platform.error.keys"},
		{errAttributes, "platform.error.attributes"},
		{tenancy.ErrInvalidTenant, "platform.error.tenant"},
		{tenancy.ErrSlugTaken, "platform.error.slug_taken"},
		{tenancy.ErrNotActive, "platform.error.tenant_state"},
		{tenancy.ErrNotRestorable, "platform.error.tenant_state"},
		{tenancy.ErrAlreadyMember, "platform.error.already_member"},
		{clients.ErrRoleNotFound, "platform.error.role"},
		{identity.ErrAlreadyDisabled, "platform.error.changed"},
		{identity.ErrNotDisabled, "platform.error.changed"},
		{platformadmin.ErrChanged, "platform.error.changed"},
		{platformadmin.ErrBeingDeleted, "platform.error.being_deleted"},
		{platformadmin.ErrIsAdmin, "platform.error.is_admin"},
		{platformadmin.ErrAlreadyAdmin, "platform.error.already_admin"},
		{platformadmin.ErrNotEligible, "platform.error.not_eligible"},
		{platformadmin.ErrLastAdmin, "platform.error.last_admin"},
		{platformadmin.ErrNotAdmin, "platform.error.changed"},
		{token.ErrNextKeyTooNew, "platform.error.key_too_new"},
		{mfa.ErrPasskey, "login.error.passkey"},
		{mfa.ErrNotFound, "platform.error.changed"},
		{mfa.ErrLastPasskey, "platform.error.last_passkey"},
	} {
		if errors.Is(err, m.err) {
			return msg(lc, m.id, nil)
		}
	}
	return ""
}

// consoleNext is the page of the console that a link or form asks to go on to;
// anything else is the first one, so that it never leads off the console.
func consoleNext(r *http.Request) string {
	next := r.FormValue("next")
	if u, err := url.Parse(next); err != nil || u.IsAbs() || u.Host != "" || !strings.HasPrefix(u.Path, consolePath+"/") ||
		u.Path == PlatformSignInPath || u.Path == consoleConfirmPath {
		return consoleURL(consoleTenants)
	}
	return next
}

// Signing in.

// consoleSignInCSRF and consoleSetupCSRF are what the tokens of the forms
// before a session are bound to.
const (
	consoleSignInCSRF = "platform:sign-in"
	consoleSetupCSRF  = "platform:setup"
)

func (l *Login) consoleSignIn(w http.ResponseWriter, r *http.Request) {
	if _, err := l.PlatformSession(r); err == nil {
		seeOther(w, r, l.origin+consoleNext(r))
		return
	}
	l.consoleSignInForm(consoleView{w: w, r: r, lc: l.localizer(r, reader{})}, "")
}

func (l *Login) consoleSignInForm(v consoleView, errID string) {
	errText := ""
	if errID != "" {
		errText = msg(v.lc, errID, nil)
	}
	p := l.consolePage(v, "platform.sign_in.title", errText)
	p.Card, p.Next, p.Data = true, consoleNext(v.r), v.r.PostFormValue("reason")
	p.CSRF = l.csrfToken(l.csrfCookieValue(v.w, v.r), consoleSignInCSRF)
	p.Passkey = &passkeyForm{Action: PlatformSignInPath + "/passkey", Options: PlatformSignInPath + passkeyOptionsSuffix, Button: p.T["passkey_login"], Only: true}
	l.showConsole(v, "platform_sign_in", p)
}

// postedBefore checks a form that comes before a session.
func (l *Login) postedBefore(w http.ResponseWriter, r *http.Request, csrf string) (consoleView, bool) {
	p, ok := l.postedSignIn(w, r, csrf)
	return consoleView{w: w, r: r, lc: p.lc}, ok
}

// consoleRequest binds a passkey sign-in to this browser, like portalRequest.
func consoleRequest(r *http.Request) string { return "platform:" + r.PostFormValue("csrf") }

func (l *Login) consoleSignInOptions(w http.ResponseWriter, r *http.Request) {
	v, ok := l.postedBefore(w, r, consoleSignInCSRF)
	if !ok {
		return
	}
	o, err := l.cfg.Passkeys.BeginLogin(r.Context(), consoleRequest(r))
	if err != nil {
		l.serverError(w, r, v.lc, "begin passkey login", err)
		return
	}
	writeJSON(w, o)
}

// consoleSignInSubmit opens a session of the console. Whoever is not a
// Platform Admin learns only after proving their passkey that they are not.
func (l *Login) consoleSignInSubmit(w http.ResponseWriter, r *http.Request) {
	v, ok := l.postedBefore(w, r, consoleSignInCSRF)
	if !ok {
		return
	}
	reason, ok := platformadmin.ValidReason(r.PostFormValue("reason"))
	if !ok {
		l.consoleSignInForm(v, "platform.error.reason")
		return
	}
	ctx := r.Context()
	pk, err := l.passkeyLogin(r, consoleRequest(r), atConsole)
	if errors.Is(err, mfa.ErrPasskey) {
		l.consoleSignInForm(v, "login.error.passkey")
		return
	}
	var cookie string
	if err == nil {
		err = l.cfg.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
			var err error
			by := platformadmin.CallerOf(r, session.Session{AccountID: pk.AccountID}, reason).Actor
			_, cookie, err = l.cfg.Admin.SignIn(ctx, tx, pk, by)
			return err
		})
	}
	switch {
	case errors.Is(err, platformadmin.ErrNotAdmin), errors.Is(err, mfa.ErrNotFound):
		l.recordFailure(ctx, requestActor(r), &pk.AccountID, atConsole, "not_platform_admin")
		l.consoleSignInForm(v, "platform.error.not_admin")
	case err != nil:
		l.serverError(w, r, v.lc, "open platform console", err)
	default:
		http.SetCookie(w, session.PlatformCookie(cookie))
		seeOther(w, r, l.origin+consoleNext(r))
	}
}

func (l *Login) consoleSignOut(v consoleView) {
	if err := l.cfg.Admin.SignOut(v.r.Context(), v.c); err != nil && !errors.Is(err, session.ErrNotFound) {
		l.serverError(v.w, v.r, v.lc, "sign out", err)
		return
	}
	http.SetCookie(v.w, session.PlatformCookie(""))
	seeOther(v.w, v.r, l.origin+PlatformSignInPath+"?done=signed_out")
}

// showConsoleConfirm asks for the passkey again before the forms that need a
// recent sign-in.
func (l *Login) showConsoleConfirm(v consoleView, errText string) {
	p := l.consolePage(v, "login.reauth.title", errText)
	p.Card, p.Next = true, consoleNext(v.r)
	p.Passkey = &passkeyForm{Action: consoleConfirmPath + "/passkey", Options: consoleConfirmPath + passkeyOptionsSuffix, Button: p.T["passkey_use"], Only: true}
	l.showConsole(v, "platform_confirm", p)
}

func (l *Login) consoleConfirmOptions(v consoleView) {
	o, err := l.cfg.Admin.BeginConfirm(v.r.Context(), v.c)
	if err != nil {
		l.serverError(v.w, v.r, v.lc, "begin passkey", err)
		return
	}
	writeJSON(v.w, o)
}

func (l *Login) consoleConfirm(v consoleView) {
	cookie, err := v.r.Cookie(session.PlatformCookieName)
	if err == nil {
		a := passkeyAnswer(v.r, "")
		err = l.cfg.Admin.Confirm(v.r.Context(), v.c, cookie.Value, a.ID, a.JSON)
	}
	if err != nil {
		l.consoleRefused(v, err, l.showConsoleConfirm)
		return
	}
	next, err := url.Parse(consoleNext(v.r))
	if err != nil {
		next = &url.URL{Path: consoleURL(consoleTenants)}
	}
	q := next.Query()
	q.Set("done", "confirmed")
	next.RawQuery = q.Encode()
	seeOther(v.w, v.r, l.origin+next.RequestURI())
}

// The setup link of iam admin bootstrap: the first Platform Admin's passkey.

// setupAccount returns the Account of the link, or answers that it leads
// nowhere.
func (l *Login) setupAccount(v consoleView) (uuid.UUID, bool) {
	id, err := l.cfg.Admin.Setup(v.r.Context(), v.r.PathValue("token"))
	if errors.Is(err, platformadmin.ErrNotAdmin) {
		l.fail(v.w, http.StatusGone, v.lc, "platform.error.setup")
		return id, false
	}
	if err != nil {
		l.serverError(v.w, v.r, v.lc, "platform setup", err)
		return id, false
	}
	return id, true
}

func (l *Login) consoleSetup(w http.ResponseWriter, r *http.Request) {
	l.showSetup(consoleView{w: w, r: r, lc: l.localizer(r, reader{})}, "")
}

func (l *Login) showSetup(v consoleView, errText string) {
	id, ok := l.setupAccount(v)
	if !ok {
		return
	}
	var err error
	if v.name, err = l.accountName(v.r.Context(), id); err != nil {
		l.serverError(v.w, v.r, v.lc, "platform setup", err)
		return
	}
	p := l.consolePage(v, "platform.setup.title", errText)
	p.Card = true
	p.CSRF = l.csrfToken(l.csrfCookieValue(v.w, v.r), consoleSetupCSRF)
	base := platformadmin.SetupPath + url.PathEscape(v.r.PathValue("token"))
	p.Passkey = &passkeyForm{Action: base + "/passkey", Options: base + passkeyOptionsSuffix, Button: p.T["passkey_create"], Only: true}
	l.showConsole(v, "platform_setup", p)
}

func (l *Login) consoleSetupOptions(w http.ResponseWriter, r *http.Request) {
	v, ok := l.postedBefore(w, r, consoleSetupCSRF)
	if !ok {
		return
	}
	id, ok := l.setupAccount(v)
	if !ok {
		return
	}
	name, err := l.accountName(r.Context(), id)
	var o mfa.Options
	if err == nil {
		o, err = l.cfg.Passkeys.BeginEnrollVerified(r.Context(), id, name, consoleRequest(r))
	}
	if err != nil {
		l.serverError(w, r, v.lc, "begin passkey", err)
		return
	}
	writeJSON(w, o)
}

func (l *Login) consoleSetupSubmit(w http.ResponseWriter, r *http.Request) {
	v, ok := l.postedBefore(w, r, consoleSetupCSRF)
	if !ok {
		return
	}
	by := audit.Actor{IP: clientIP(r), UserAgent: r.UserAgent()}
	err := l.cfg.Admin.FinishSetup(r.Context(), r.PathValue("token"), passkeyAnswer(r, consoleRequest(r)), session.DeviceLabel(r.UserAgent()), by)
	switch {
	case errors.Is(err, platformadmin.ErrNotAdmin):
		l.fail(w, http.StatusGone, v.lc, "platform.error.setup")
	case errors.Is(err, mfa.ErrPasskey):
		l.showSetup(v, msg(v.lc, "login.error.passkey", nil))
	case err != nil:
		l.serverError(w, r, v.lc, "platform setup", err)
	default:
		seeOther(w, r, l.origin+PlatformSignInPath+"?done=setup")
	}
}
