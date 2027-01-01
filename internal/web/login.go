package web

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/nicksnyder/go-i18n/v2/i18n"

	"github.com/fireab/iam/internal/account"
	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/contact"
	"github.com/fireab/iam/internal/events"
	"github.com/fireab/iam/internal/httpapi"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/mfa"
	"github.com/fireab/iam/internal/oidcprovider"
	"github.com/fireab/iam/internal/onboarding"
	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/platform/redis"
	"github.com/fireab/iam/internal/platformadmin"
	"github.com/fireab/iam/internal/ratelimit"
	"github.com/fireab/iam/internal/recovery"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/stepup"
	"github.com/fireab/iam/internal/token"
)

// Paths of the login UI (docs/03 §2: /login/*).
const (
	LoginPath          = oidcprovider.LoginPath // GET: identifier page
	identifierPostPath = "/login/identifier"
	passwordPostPath   = "/login/password"
	tenantPath         = "/login/tenant" // GET: tenant chooser; POST: the pick (F4)
	staticPrefix       = "/login/static/"
)

// pageCSP is the policy of the login pages: no inline script or style, no
// framing (docs/08 §4). It replaces the default policy of other responses.
// There is no form-action directive on purpose: browsers apply it to the
// redirects that follow a form post, and a successful login redirects on
// to the Client's redirect URI on another origin.
const pageCSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'"

// Audit and outbox actions of the login (docs/03 event types).
const (
	actionLoginSucceeded = "login.succeeded"
	actionLoginFailed    = "login.failed"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

// Requests is the provider side of a login: the pending AuthRequest and its
// completion.
type Requests interface {
	LoginRequest(ctx context.Context, id string) (oidcprovider.LoginRequest, error)
	CompleteLogin(ctx context.Context, id string, l oidcprovider.Login) (oidcprovider.Next, error)
	LoginRequired(ctx context.Context, id string) (string, error)
	TenantChoices(ctx context.Context, id string, sessionID uuid.UUID, actor audit.Actor) (oidcprovider.TenantChoice, error)
	ChooseTenant(ctx context.Context, id string, sessionID, tenantID uuid.UUID, actor audit.Actor) (oidcprovider.Next, error)
	StepUp(ctx context.Context, id string, sessionID uuid.UUID) (oidcprovider.StepUp, error)
	Consent(ctx context.Context, id string, sessionID uuid.UUID, actor audit.Actor) (oidcprovider.ConsentRequest, error)
	GiveConsent(ctx context.Context, id string, sessionID uuid.UUID, shown []string, actor audit.Actor) (oidcprovider.Next, error)
	DeclineConsent(ctx context.Context, id string, sessionID uuid.UUID, actor audit.Actor) (oidcprovider.Next, error)
	EnterConsole(ctx context.Context, sess session.Session, tenantID uuid.UUID) (stepup.Step, bool, error)
	SignOutDevice(ctx context.Context, id string, sessionID, target uuid.UUID, by audit.Actor) error
}

// LoginConfig wires the login UI.
type LoginConfig struct {
	Requests  Requests
	Pool      *db.Pool
	Passwords *identity.Passwords
	Sessions  *session.Store
	// MFA verifies and enrolls second factors on the Step-up pages.
	MFA *mfa.Service
	// Passkeys registers and verifies passkeys.
	Passkeys *mfa.Passkeys
	// Issuer is IAM_ISSUER: its origin is the only one allowed to post the
	// forms.
	Issuer string
	// CSRFKey keys the form tokens (derive it from the master key).
	CSRFKey []byte
	// Limits throttle the sign-in forms; a nil Limiter allows everything.
	Limits LoginLimits
	// Contact sends and checks one-time codes on the Step-up pages; nil
	// when no provider is configured (the provider then refuses such steps).
	Contact *contact.Service
	// Recovery resets forgotten passwords; nil offers no reset.
	Recovery *recovery.Service
	// Invitations opens and answers the Invitations of links; nil serves
	// no links.
	Invitations *onboarding.Service
	// Accounts is what the account portal does; nil serves no portal.
	Accounts *account.Service
	// Admin is what the Platform console does; nil serves no console.
	Admin *platformadmin.Service
	// API has the operations of the Management API, which the Tenant console
	// runs; nil serves no Tenant console. It needs Accounts.
	API *httpapi.Server
	// PhoneRegion is the country (ISO 3166-1 alpha-2) of phone numbers
	// typed without a country code.
	PhoneRegion string
}

// LoginLimits are the sign-in limits (docs/08 §5): form posts per IP, and
// the back-off and lock per Identifier after failed passwords. The
// Identifier is counted under a keyed pseudonym, whether or not an Account
// has it, so known and unknown addresses are throttled alike.
type LoginLimits struct {
	Limiter  *ratelimit.Limiter
	PerIP    ratelimit.Rule
	Failures ratelimit.FailurePolicy
	Subjects ratelimit.Subjects
}

// Login serves the sign-in pages (docs/04 F1): identifier first, then
// password, then back to the provider's callback. A browser that already
// has a valid IAM Session skips both. The pages are plain HTML forms: they
// work without JavaScript, except for passkeys (static/passkey.js).
type Login struct {
	cfg    LoginConfig
	origin string
	bundle *i18n.Bundle
	pages  map[string]*template.Template
	static http.Handler
}

// NewLogin builds the login UI.
func NewLogin(cfg LoginConfig) (*Login, error) {
	u, err := url.Parse(cfg.Issuer)
	if err != nil || u.Host == "" || len(cfg.CSRFKey) < 32 || cfg.MFA == nil || cfg.Passkeys == nil {
		return nil, errors.New("web: login needs the issuer URL, a 32-byte CSRF key, the MFA service and passkeys")
	}
	bundle, err := newBundle()
	if err != nil {
		return nil, err
	}
	pages := map[string]*template.Template{}
	for _, name := range []string{"identifier", "password", "tenant", "stepup", "consent", "error", "logged_out", "reset", "invite"} {
		t, err := template.ParseFS(templateFS, "templates/layout.html", "templates/"+name+".html")
		if err != nil {
			return nil, err
		}
		pages[name] = t
	}
	for _, name := range portalPages {
		t, err := template.New(name).Funcs(portalFuncs).ParseFS(templateFS, "templates/layout.html", "templates/portal.html", "templates/"+name+".html")
		if err != nil {
			return nil, err
		}
		pages[name] = t
	}
	for _, name := range consolePages {
		t, err := template.New(name).Funcs(portalFuncs).ParseFS(templateFS, "templates/layout.html", "templates/platform.html", "templates/"+name+".html")
		if err != nil {
			return nil, err
		}
		pages[name] = t
	}
	for _, name := range tenantConsolePages {
		t, err := template.New(name).Funcs(portalFuncs).ParseFS(templateFS, "templates/console.html", "templates/"+name+".html")
		if err != nil {
			return nil, err
		}
		pages[name] = t
	}
	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		return nil, err
	}
	return &Login{
		cfg: cfg, origin: u.Scheme + "://" + u.Host, bundle: bundle, pages: pages,
		static: http.StripPrefix(staticPrefix, http.FileServerFS(sub)),
	}, nil
}

// Handler serves /login, /login/*, /invite/*, /account, /account/*, /console,
// /console/*, /platform and /platform/*.
func (l *Login) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+LoginPath, l.identifierPage)
	mux.HandleFunc("POST "+identifierPostPath, l.identifierSubmit)
	mux.HandleFunc("POST "+passwordPostPath, l.passwordSubmit)
	mux.HandleFunc("POST "+passkeyLoginOptionsPath, l.passkeyOptions)
	mux.HandleFunc("POST "+passkeyLoginPath, l.passkeySubmit)
	mux.HandleFunc("GET "+tenantPath, l.tenantPage)
	mux.HandleFunc("POST "+tenantPath, l.tenantSubmit)
	mux.HandleFunc("GET "+stepUpPath, l.stepUpPage)
	mux.HandleFunc("GET "+consentPath, l.consentPage)
	mux.HandleFunc("POST "+consentPath, l.consentSubmit)
	mux.HandleFunc("POST "+stepUpPasswordPath, l.stepUpPassword)
	mux.HandleFunc("POST "+stepUpTOTPPath, l.stepUpTOTP)
	mux.HandleFunc("POST "+stepUpRecoveryPath, l.stepUpRecovery)
	mux.HandleFunc("POST "+stepUpEnrollPath, l.stepUpEnroll)
	mux.HandleFunc("POST "+stepUpPasskeyOptionsPath, l.stepUpPasskeyOptions)
	mux.HandleFunc("POST "+stepUpPasskeyPath, l.stepUpPasskey)
	mux.HandleFunc("POST "+stepUpPasskeyEnrollPath, l.stepUpPasskeyEnroll)
	mux.HandleFunc("POST "+stepUpNewPasswordPath, l.stepUpNewPasswordSubmit)
	mux.HandleFunc("POST "+stepUpSignOutPath, l.stepUpSignOut)
	mux.HandleFunc("POST "+stepUpSendCodePath, l.stepUpSendCode)
	mux.HandleFunc("POST "+stepUpVerifyCodePath, l.stepUpVerifyCode)
	mux.HandleFunc("GET "+resetPath, l.resetPage)
	mux.HandleFunc("POST "+resetSendPath, l.resetSend)
	mux.HandleFunc("POST "+resetCodePath, l.resetCode)
	mux.HandleFunc("POST "+resetPasswordPath, l.resetPassword)
	mux.HandleFunc("GET "+oidcprovider.LoggedOutPath, l.loggedOut)
	if l.cfg.Invitations != nil {
		mux.HandleFunc("GET "+invitePattern, l.invitePage)
		mux.HandleFunc("POST "+invitePattern+inviteSignIn, l.inviteSignInSubmit)
		mux.HandleFunc("POST "+invitePattern+inviteActivate, l.inviteActivateSubmit)
		mux.HandleFunc("POST "+invitePattern+inviteAnswer, l.inviteAnswerSubmit)
	}
	if l.cfg.Accounts != nil {
		l.portalRoutes(mux)
	}
	if l.cfg.Accounts != nil && l.cfg.API != nil {
		l.tenantConsoleRoutes(mux)
	}
	if l.cfg.Admin != nil {
		l.consoleRoutes(mux)
	}
	mux.HandleFunc("GET "+logoPrefix+"{tenant}/{asset}", l.logo)
	mux.HandleFunc("GET "+stylePrefix+"{file}", l.brandStyle)
	mux.Handle("GET "+staticPrefix, l.static)
	return mux
}

// page is the data of a page template.
type page struct {
	Title       string
	Brand       *brand // of the Tenant, once that is certain
	T           map[string]string
	AuthRequest string
	CSRF        string
	Email       string // the email or phone typed, or the Account's
	SigningInAs string
	Error       string
	CanReset    bool            // password page: a forgotten one can be reset
	Invite      *inviteForm     // Invitation
	Ticket      string          // password reset: stands for the right code
	Tenants     []tenantOption  // tenant chooser
	Scopes      []consentOption // Consent
	Passkey     *passkeyForm    // a passkey can be used, or made
	// Step-up pages (docs/04 F2).
	Step          string        // stepup.Kind, or "recovery_codes"
	Intro         string        // a localized line with data
	Reason        string        // why an Identifier must be proved
	TOTP          bool          // the authenticator app is offered
	Code          *codeForm     // a one-time code is offered
	QR            template.HTML // inline SVG of the otpauth URI
	OTPAuthURI    template.URL
	Secret        string // TOTP secret, for manual entry
	Enrollment    string // TOTP enrollment ID
	RecoveryCodes []string
	ContinueURL   string
	Devices       []deviceOption // session limit (F11): sessions the user may sign out
}

// deviceOption is one of the Account's other sessions on the "too many
// active sessions" page.
type deviceOption struct {
	ID       string
	Label    string // device label, or the user agent, or "unknown device"
	IP       string
	LastSeen string // localized-neutral date and time (UTC)
}

// view is one sign-in request being shown to one browser.
type view struct {
	w  http.ResponseWriter
	r  *http.Request
	ar oidcprovider.LoginRequest
	lc *i18n.Localizer
}

func (l *Login) render(w http.ResponseWriter, status int, name string, p any) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", pageCSP)
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cache-Control", "no-store")
	// Not no-referrer: with it, browsers send "Origin: null" on the form
	// posts and the origin check could not pass. same-origin still sends
	// nothing to other sites (the Client never sees this page's URL).
	h.Set("Referrer-Policy", "same-origin")
	w.WriteHeader(status)
	if err := l.pages[name].ExecuteTemplate(w, "layout", p); err != nil {
		slog.Error("render login page", "page", name, "err", err)
	}
}

// loggedOut is where RP-initiated logout lands without a
// post_logout_redirect_uri, and with ?error=1 when it was refused.
func (l *Login) loggedOut(w http.ResponseWriter, r *http.Request) {
	lc := l.localizer(r, reader{})
	if r.URL.Query().Get("error") != "" {
		l.fail(w, http.StatusBadRequest, lc, "logout.error")
		return
	}
	t := translate(lc)
	l.render(w, http.StatusOK, "logged_out", page{Title: t["logged_out_title"], T: t})
}

// fail renders the error page with a generic, localized message.
func (l *Login) fail(w http.ResponseWriter, status int, lc *i18n.Localizer, messageID string) {
	t := translate(lc)
	l.render(w, status, "error", page{Title: t["error_title"], T: t, Error: msg(lc, messageID, nil)})
}

func (l *Login) serverError(w http.ResponseWriter, r *http.Request, lc *i18n.Localizer, op string, err error) {
	slog.ErrorContext(r.Context(), "login failed", "op", op, "err", err)
	l.fail(w, http.StatusInternalServerError, lc, "login.error.server")
}

// load finds the pending sign-in request, or answers with the error page.
func (l *Login) load(w http.ResponseWriter, r *http.Request, id string) (view, bool) {
	ar, err := l.cfg.Requests.LoginRequest(r.Context(), id)
	if err != nil {
		lc := l.localizer(r, reader{})
		if errors.Is(err, oidcprovider.ErrLoginRequestNotFound) {
			l.fail(w, http.StatusBadRequest, lc, "login.error.expired")
		} else {
			l.serverError(w, r, lc, "load sign-in request", err)
		}
		return view{}, false
	}
	return view{w: w, r: r, ar: ar, lc: l.localizer(r, reader{uiLocales: ar.UILocales, tenant: ar.TenantID})}, true
}

// identifierPage is step 1: the email address or phone number, unless the browser's IAM
// Session can be used (docs/04 F1).
func (l *Login) identifierPage(w http.ResponseWriter, r *http.Request) {
	v, ok := l.load(w, r, r.URL.Query().Get("authRequest"))
	if !ok {
		return
	}
	if l.reuseSession(v) {
		return
	}
	if v.ar.PromptNone() {
		// No usable session and no interaction allowed (OIDC Core §3.1.2.6).
		redirect, err := l.cfg.Requests.LoginRequired(r.Context(), v.ar.ID)
		switch {
		case errors.Is(err, oidcprovider.ErrLoginRequestNotFound):
			l.fail(w, http.StatusBadRequest, v.lc, "login.error.expired")
		case err != nil:
			l.serverError(w, r, v.lc, "end prompt=none request", err)
		default:
			// The Client's registered redirect URI, validated by the provider
			// at authorize; not our origin, so not through l.redirect.
			http.Redirect(w, r, redirect, http.StatusSeeOther) // #nosec G710 -- exact registered redirect URI from the provider
		}
		return
	}
	l.identifierForm(v, v.ar.LoginHint, "")
}

func (l *Login) identifierForm(v view, typed, errID string) {
	t := translate(v.lc)
	p := page{Title: t["title"], T: t, Brand: l.brandOf(v.r.Context(), v.ar.TenantID), AuthRequest: v.ar.ID, Email: typed,
		Passkey: &passkeyForm{Action: passkeyLoginPath, Options: passkeyLoginOptionsPath, Button: t["passkey_login"]},
		CSRF:    l.csrfToken(l.csrfCookieValue(v.w, v.r), v.ar.ID)}
	status := http.StatusOK
	if errID != "" {
		// Only a malformed value gets here: nothing about Accounts.
		p.Error, status = msg(v.lc, errID, nil), http.StatusUnprocessableEntity
	}
	l.render(v.w, status, "identifier", p)
}

// identifierSubmit moves to step 2. The password page is the same whether
// or not an Account has this Identifier (docs/08 §5): nothing is looked up.
func (l *Login) identifierSubmit(w http.ResponseWriter, r *http.Request) {
	v, ok := l.posted(w, r)
	if !ok {
		return
	}
	_, value, err := identity.ParseLogin(r.PostFormValue("identifier"), l.cfg.PhoneRegion)
	if err != nil {
		l.identifierForm(v, r.PostFormValue("identifier"), "login.error.identifier_invalid")
		return
	}
	l.passwordForm(v, value, "")
}

func (l *Login) passwordForm(v view, identifier, errID string) {
	t := translate(v.lc)
	p := page{Title: t["title"], T: t, Brand: l.brandOf(v.r.Context(), v.ar.TenantID), AuthRequest: v.ar.ID, Email: identifier,
		SigningInAs: msg(v.lc, "login.signing_in_as", map[string]string{"Identifier": identifier}),
		CSRF:        l.csrfToken(l.csrfCookieValue(v.w, v.r), v.ar.ID)}
	p.CanReset = l.cfg.Recovery.Available()
	if errID != "" {
		p.Error = msg(v.lc, errID, nil)
	}
	// 200 also for a failed attempt: the response must not differ from a
	// first visit in anything but the message.
	l.render(v.w, http.StatusOK, "password", p)
}

// posted checks the size, CSRF token and origin of a form post and loads
// its sign-in request.
func (l *Login) posted(w http.ResponseWriter, r *http.Request) (view, bool) {
	id, ok := l.checkedPost(w, r)
	if !ok {
		return view{}, false
	}
	return l.load(w, r, id)
}

// checkedPost applies the checks every sign-in form post gets: a bounded
// urlencoded body, the CSRF token and same-origin check, and the per-IP
// limit. It returns the form's sign-in request ID, or answers and reports
// false.
func (l *Login) checkedPost(w http.ResponseWriter, r *http.Request) (string, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		l.fail(w, http.StatusBadRequest, l.localizer(r, reader{}), "login.error.forbidden")
		return "", false
	}
	id := r.PostFormValue("authRequest")
	return id, l.checkedForm(w, r, l.localizer(r, reader{}), id)
}

// checkedForm is checkedPost for a parsed form whose CSRF token is bound to
// id.
func (l *Login) checkedForm(w http.ResponseWriter, r *http.Request, lc *i18n.Localizer, id string) bool {
	if !l.checkCSRF(r, id) {
		l.fail(w, http.StatusForbidden, lc, "login.error.forbidden")
		return false
	}
	lim := l.cfg.Limits
	if d := lim.Limiter.Allow(r.Context(), redis.RateLimitIP, "login", ratelimit.PeerIP(r), lim.PerIP); !d.Allowed {
		l.tooMany(w, lc, d.RetryAfter)
		return false
	}
	return true
}

// tooMany renders the generic "too many attempts" page (429, Retry-After).
// It says nothing about the Identifier.
func (l *Login) tooMany(w http.ResponseWriter, lc *i18n.Localizer, retryAfter time.Duration) {
	minutes := max(1, int(math.Ceil(retryAfter.Minutes())))
	w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(retryAfter.Seconds()))))
	t := translate(lc)
	l.render(w, http.StatusTooManyRequests, "error", page{Title: t["error_title"], T: t,
		Error: msg(lc, "login.error.rate_limited", map[string]string{"Minutes": strconv.Itoa(minutes)})})
}

// pseudonym is the rate-limit subject of an Identifier: of the normalised
// value (the raw input, lowercased, when it is not a valid one), computed
// alike for known and unknown addresses.
func (l *Login) pseudonym(identifier string) string {
	_, norm, err := identity.ParseLogin(identifier, l.cfg.PhoneRegion)
	if err != nil {
		norm = strings.ToLower(strings.TrimSpace(identifier))
	}
	return l.cfg.Limits.Subjects.Of(norm)
}

// passwordSubmit is step 2.
func (l *Login) passwordSubmit(w http.ResponseWriter, r *http.Request) {
	v, ok := l.posted(w, r)
	if !ok {
		return
	}
	identifier := r.PostFormValue("identifier")
	c, answered := l.checkPassword(w, r, v.lc, identifier, atClient(v.ar.ClientID))
	switch {
	case answered:
	case c.deleting:
		l.offerKeep(w, r, v.lc, c.account, v.ar.ID, l.brandOf(r.Context(), v.ar.TenantID))
	case !c.ok:
		l.passwordForm(v, c.value, "login.error.credentials")
	default:
		l.signIn(v, c.account, c.auth, requestActor(r))
	}
}

// passwordCheck is the outcome of checkPassword.
type passwordCheck struct {
	ok bool
	// deleting: the password is right, but the Account is being deleted. Its
	// owner may keep it (docs/04 F15), and only then sign in.
	deleting bool
	value    string // the Identifier, normalised; empty if it is not one
	account  uuid.UUID
	auth     primaryAuth
}

// passwordAttempt applies the back-off and lock per Identifier, checked and
// counted in one step before any lookup or hash (docs/08 §5); the same for
// known and unknown addresses. A success clears the count. If the attempt is
// refused it writes the page and returns false.
func (l *Login) passwordAttempt(w http.ResponseWriter, r *http.Request, lc *i18n.Localizer, identifier string, at loginAt) bool {
	ctx := r.Context()
	lim := l.cfg.Limits
	subject := l.pseudonym(identifier)
	d := lim.Limiter.Attempt(ctx, subject, lim.Failures)
	if d.Allowed {
		return true
	}
	// One audit record per Identifier and lock period, so refusals cannot be
	// turned into a stream of writes.
	if lim.Limiter.Allow(ctx, redis.RateLimitIdentifier, "audit", subject, ratelimit.Rule{Limit: 1, Window: lim.Failures.LockFor}).Allowed {
		l.recordFailure(ctx, requestActor(r), nil, at, "rate_limited")
	}
	l.tooMany(w, lc, d.RetryAfter)
	return false
}

// checkPassword checks the form's password for an Identifier. Unknown
// addresses, inactive Accounts and wrong passwords cost the same (one hash)
// and are told apart nowhere; every failure writes the same audit and outbox
// records (docs/04 F1, docs/08 §5). answered means that it wrote an error
// page.
func (l *Login) checkPassword(w http.ResponseWriter, r *http.Request, lc *i18n.Localizer, identifier string, at loginAt) (c passwordCheck, answered bool) {
	ctx := r.Context()
	kind, value, parseErr := identity.ParseLogin(identifier, l.cfg.PhoneRegion)
	c.value = value
	password := r.PostFormValue("password")
	actor := requestActor(r)

	if !l.passwordAttempt(w, r, lc, identifier, at) {
		return c, true
	}

	var acc identity.Account
	found := false
	if parseErr == nil {
		err := l.cfg.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
			ident, err := identity.Lookup(ctx, tx, kind, value)
			if err != nil {
				return err
			}
			acc, err = identity.GetAccount(ctx, tx, ident.AccountID)
			deleting := l.cfg.Accounts != nil && acc.Status == identity.StatusPendingDeletion
			found = err == nil && ident.Verified() && (acc.Status == identity.StatusActive || deleting)
			return err
		})
		if err != nil && !errors.Is(err, identity.ErrNotFound) {
			l.serverError(w, r, lc, "look up identifier", err)
			return c, true
		}
	}

	var verified bool
	var setAt time.Time
	var err error
	if found {
		verified, setAt, err = l.cfg.Passwords.VerifySetAt(ctx, acc.ID, password)
	} else {
		err = l.cfg.Passwords.VerifyUnknown(ctx, password)
	}
	switch {
	case errors.Is(err, identity.ErrHasherBusy):
		l.fail(w, http.StatusServiceUnavailable, lc, "login.error.busy")
		return c, true
	case err != nil:
		l.serverError(w, r, lc, "verify password", err)
		return c, true
	}
	if !verified {
		var account *uuid.UUID
		if found {
			account = &acc.ID
		}
		l.recordFailure(ctx, actor, account, at, "bad_credentials")
		return c, false
	}
	l.cfg.Limits.Limiter.Succeeded(ctx, l.pseudonym(identifier))
	c.account, c.deleting = acc.ID, acc.Status == identity.StatusPendingDeletion
	c.ok = !c.deleting
	c.auth = primaryAuth{kind: kind, amr: token.AMRPassword, hold: func(tx pgx.Tx) error {
		return l.cfg.Passwords.Unchanged(ctx, tx, acc.ID, setAt)
	}}
	return c, false
}

// primaryAuth is how the user signed in: with a password or a passkey.
type primaryAuth struct {
	kind identity.Kind // the Identifier's; for a passkey, the Account's preferred one
	amr  string
	// hold fails in the transaction that creates the IAM Session if the
	// Credential was changed or removed since it was checked, and keeps it
	// as it is until the transaction ends.
	hold func(pgx.Tx) error
}

// signIn claims the sign-in request first (a second tab finishing the same
// request is refused before anything is written) and lets the provider
// resolve the Active Tenant. Refused there, the browser goes back to the
// Client and no IAM Session is created. Otherwise it creates the IAM
// Session with its audit and outbox records in one transaction, sets the
// cookie and continues: to the provider callback, or the tenant chooser.
func (l *Login) signIn(v view, accountID uuid.UUID, auth primaryAuth, actor audit.Actor) {
	ctx := v.r.Context()
	amr := []string{auth.amr}
	acr := token.ACRFor(amr)
	now := time.Now()
	sessionID := uuid.Must(uuid.NewV7())
	next, err := l.cfg.Requests.CompleteLogin(ctx, v.ar.ID, oidcprovider.Login{
		Subject: identity.Subject(accountID), SessionID: sessionID, AuthTime: now, AMR: amr, ACR: acr,
		Actor: actor, NewSession: true, LoginKind: string(auth.kind),
	})
	if errors.Is(err, oidcprovider.ErrLoginRequestNotFound) {
		l.fail(v.w, http.StatusBadRequest, v.lc, "login.error.expired")
		return
	}
	if err != nil {
		l.serverError(v.w, v.r, v.lc, "complete sign-in request", err)
		return
	}
	if next.Step == oidcprovider.NextClient {
		// No Tenant this Account may enter with the Client (audited by the
		// provider): the login ends without an IAM Session.
		l.toClient(v, next.URL)
		return
	}
	err = l.startSession(v.w, v.r, session.New{
		ID: sessionID, AccountID: accountID, AuthTime: now, AMR: amr, ACR: acr, Timeouts: next.SessionTimeouts, LoginKind: string(auth.kind),
	}, auth, atClient(v.ar.ClientID))
	switch {
	case signInGone(err):
		l.fail(v.w, http.StatusBadRequest, v.lc, "login.error.expired")
	case err != nil:
		// The request is claimed but no session exists: the browser gets
		// an error and never reaches the callback.
		l.serverError(v.w, v.r, v.lc, "create session", err)
	default:
		l.continueLogin(v, next)
	}
}

// signInGone reports whether startSession failed because the Account or the
// Credential changed after it was checked.
func signInGone(err error) bool {
	return errors.Is(err, identity.ErrNotActive) || errors.Is(err, identity.ErrPasswordChanged) || errors.Is(err, mfa.ErrNotFound)
}

// startSession creates the IAM Session in, with its audit and outbox
// records, in one transaction, and gives the browser its cookie.
func (l *Login) startSession(w http.ResponseWriter, r *http.Request, in session.New, auth primaryAuth, at loginAt) error {
	ctx := r.Context()
	actor := requestActor(r)
	in.UserAgent, in.IP = actor.UserAgent, actor.IP
	var sess session.Session
	var cookieValue string
	err := l.cfg.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		if err := identity.RecordLogin(ctx, tx, in.AccountID); err != nil {
			return err
		}
		err := auth.hold(tx)
		if err != nil {
			return err
		}
		sess, cookieValue, err = l.cfg.Sessions.Create(ctx, tx, in)
		if err != nil {
			return err
		}
		actor.ID = &in.AccountID
		if _, err := audit.AppendBy(ctx, tx, actor, audit.Event{
			Action: actionLoginSucceeded, TargetType: "session", TargetID: &sess.ID, SubjectAccountID: &in.AccountID,
			Result: audit.Success, Details: at.details(map[string]any{"amr": in.AMR}),
		}); err != nil {
			return err
		}
		_, err = events.Publish(ctx, tx, events.Event{Type: actionLoginSucceeded, Payload: at.details(map[string]any{
			"account_id": in.AccountID, "session_id": sess.ID,
		})})
		return err
	})
	if err != nil {
		return err
	}
	l.cfg.Sessions.Cache(ctx, cookieValue, sess)
	http.SetCookie(w, session.Cookie(cookieValue, sess.ExpiresAt))
	return nil
}

// loginAt is where a sign-in happens: in a Client's sign-in request, or on a
// page of its own, which has none (via).
type loginAt struct{ clientID, via string }

func atClient(id string) loginAt { return loginAt{clientID: id} }

var (
	atInvitation = loginAt{via: "invitation"}
	atPortal     = loginAt{via: account.Via}
	atConsole    = loginAt{via: platformadmin.Via}
)

// details adds it to the details of an audit or outbox event.
func (at loginAt) details(details map[string]any) map[string]any {
	if at.via != "" {
		details["via"] = at.via
	} else {
		details["client_id"] = at.clientID
	}
	return details
}

// openSession signs the browser in to an Account outside a sign-in request.
func (l *Login) openSession(w http.ResponseWriter, r *http.Request, accountID uuid.UUID, auth primaryAuth, at loginAt) error {
	amr := []string{auth.amr}
	return l.startSession(w, r, session.New{
		ID: uuid.Must(uuid.NewV7()), AccountID: accountID, AuthTime: time.Now(), AMR: amr, ACR: token.ACRFor(amr), LoginKind: string(auth.kind),
	}, auth, at)
}

// reuseSession completes the sign-in request with the browser's IAM
// Session, if it has a valid one, the Account is still active, and the
// request allows it (no prompt=login, max_age satisfied). It reports whether
// it answered.
func (l *Login) reuseSession(v view) bool {
	c, err := v.r.Cookie(session.CookieName)
	if err != nil || v.ar.PromptLogin() {
		return false
	}
	ctx := v.r.Context()
	sess, err := l.cfg.Sessions.Lookup(ctx, c.Value)
	if err != nil {
		if !errors.Is(err, session.ErrNotFound) {
			slog.WarnContext(ctx, "session lookup failed; asking for credentials", "err", err)
		}
		return false
	}
	// max_age beyond the longest session lifetime cannot be exceeded; the
	// bound also keeps the conversion below in range.
	if maxAge := v.ar.MaxAge; maxAge != nil && *maxAge < uint(session.MaxLifetime/time.Second) &&
		time.Since(sess.AuthTime) > time.Duration(*maxAge)*time.Second { // #nosec G115 -- bounded above
		return false
	}
	// An id_token_hint names the Account the Client expects.
	if v.ar.HintSubject != "" && v.ar.HintSubject != identity.Subject(sess.AccountID) {
		return false
	}
	var acc identity.Account
	if err := l.cfg.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		acc, err = identity.GetAccount(ctx, tx, sess.AccountID)
		return err
	}); err != nil {
		slog.WarnContext(ctx, "account lookup failed; asking for credentials", "err", err)
		return false
	}
	if acc.Status != identity.StatusActive {
		return false
	}
	actor := audit.Actor{Type: audit.ActorAccount, ID: &sess.AccountID, IP: clientIP(v.r), UserAgent: v.r.UserAgent()}
	next, err := l.cfg.Requests.CompleteLogin(ctx, v.ar.ID, oidcprovider.Login{
		Subject: identity.Subject(sess.AccountID), SessionID: sess.ID, AuthTime: sess.AuthTime, AMR: sess.AMR, ACR: sess.ACR,
		Actor: actor,
	})
	switch {
	case errors.Is(err, oidcprovider.ErrLoginRequestNotFound):
		l.fail(v.w, http.StatusBadRequest, v.lc, "login.error.expired")
		return true
	case err != nil:
		l.serverError(v.w, v.r, v.lc, "complete sign-in request", err)
		return true
	case next.Step == oidcprovider.NextClient:
		// access_denied or interaction_required, audited by the provider.
		l.toClient(v, next.URL)
		return true
	}
	if err := l.cfg.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		_, err := audit.AppendBy(ctx, tx, actor, audit.Event{
			Action: actionLoginSucceeded, TargetType: "session", TargetID: &sess.ID, SubjectAccountID: &sess.AccountID,
			Result: audit.Success, Details: map[string]any{"client_id": v.ar.ClientID, "amr": sess.AMR, "reused_session": true},
		})
		return err
	}); err != nil {
		slog.ErrorContext(ctx, "audit session reuse", "err", err)
	}
	l.continueLogin(v, next)
	return true
}

// continueLogin sends the browser on once the login is recorded and the
// IAM Session exists: to the provider callback, or to the page that comes
// first (tenant chooser, Step-up, Consent).
func (l *Login) continueLogin(v view, next oidcprovider.Next) {
	extendCookie(v.w, v.r, next)
	if next.Step == oidcprovider.NextChooseTenant {
		l.redirect(v, l.origin+tenantPath+"?authRequest="+url.QueryEscape(v.ar.ID))
		return
	}
	l.redirect(v, next.URL)
}

// extendCookie moves the session cookie's expiry to the IAM Session's
// absolute end when entering a Tenant may have grown it (docs/06 §4
// "Session lifetimes"): the cookie never outlives the row by more than a
// looser Policy allows, and never expires before it.
func extendCookie(w http.ResponseWriter, r *http.Request, next oidcprovider.Next) {
	if next.SessionExpires.IsZero() {
		return
	}
	if c, err := r.Cookie(session.CookieName); err == nil && c.Value != "" {
		http.SetCookie(w, session.Cookie(c.Value, next.SessionExpires))
	}
}

// toClient sends the browser back to the Client with an OAuth error. The
// URL is the Client's registered redirect URI, validated by the provider at
// authorize; not our origin, so not through l.redirect.
func (l *Login) toClient(v view, target string) {
	seeOther(v.w, v.r, target) // the exact registered redirect URI, from the provider
}

// redirect sends the browser to the provider callback. The provider builds
// it from the issuer; anything else would be an open redirect.
func (l *Login) redirect(v view, target string) {
	if !strings.HasPrefix(target, l.origin+"/") {
		l.serverError(v.w, v.r, v.lc, "sign in", fmt.Errorf("callback %q is not on the issuer", target))
		return
	}
	seeOther(v.w, v.r, target)
}

// seeOther sends the browser to target, which the callers above vouch for.
// passkey.js cannot follow a redirect off this site, so its call gets the
// target as JSON and goes there itself.
func seeOther(w http.ResponseWriter, r *http.Request, target string) {
	if strings.HasSuffix(r.URL.Path, passkeyOptionsSuffix) {
		writeJSON(w, map[string]string{"next": target})
		return
	}
	http.Redirect(w, r, target, http.StatusSeeOther) // #nosec G710 -- the callers vouch for it: a registered redirect URI, or checked to be on our own origin
}

// recordFailure writes the login.failed audit and outbox records (reason
// bad_credentials, bad_passkey or rate_limited) in their own transaction: the failure
// must outlive the request. It never records the typed address. Every
// failure path writes the same records, so they do not tell known and
// unknown addresses apart either.
func (l *Login) recordFailure(ctx context.Context, actor audit.Actor, subject *uuid.UUID, at loginAt, reason string) {
	err := l.cfg.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		actor.ID = subject
		if _, err := audit.AppendBy(ctx, tx, actor, audit.Event{
			Action: actionLoginFailed, SubjectAccountID: subject, Result: audit.Failure,
			Details: at.details(map[string]any{"reason": reason}),
		}); err != nil {
			return err
		}
		payload := at.details(map[string]any{"reason": reason})
		if subject != nil {
			payload["account_id"] = *subject
		}
		_, err := events.Publish(ctx, tx, events.Event{Type: actionLoginFailed, Payload: payload})
		return err
	})
	if err != nil {
		slog.ErrorContext(ctx, "record failed login", "err", err)
	}
}

// clientIP is the peer address. Behind the load balancer (M8) the trusted
// proxy header replaces it.
func clientIP(r *http.Request) *netip.Addr {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return nil
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return nil
	}
	return &ip
}
