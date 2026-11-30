package web

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/nicksnyder/go-i18n/v2/i18n"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/events"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/oidcprovider"
	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/session"
)

// Paths of the login UI (docs/03 §2: /login/*).
const (
	LoginPath          = oidcprovider.LoginPath // GET: identifier page
	identifierPostPath = "/login/identifier"
	passwordPostPath   = "/login/password"
	staticPrefix       = "/login/static/"
)

// SessionCookie holds the IAM Session token (docs/08 §4).
const SessionCookie = "__Host-iam_session"

// pageCSP is the policy of the login pages: no inline script or style, no
// framing (docs/08 §4). It replaces the default policy of other responses.
const pageCSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'"

// amrPassword is the AMR value of a password login (RFC 8176).
const amrPassword = "pwd"

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

// Requests is the provider side of a login: the pending AuthRequest and its
// completion.
type Requests interface {
	LoginRequest(ctx context.Context, id string) (oidcprovider.LoginRequest, error)
	CompleteLogin(ctx context.Context, id string, l oidcprovider.Login) (string, error)
}

// LoginConfig wires the login UI.
type LoginConfig struct {
	Requests  Requests
	Pool      *db.Pool
	Passwords *identity.Passwords
	Sessions  *session.Store
	// Issuer is IAM_ISSUER: its origin is the only one allowed to post the
	// forms.
	Issuer string
	// CSRFKey keys the form tokens (derive it from the master key).
	CSRFKey []byte
}

// Login serves the sign-in pages (docs/04 F1): identifier first, then
// password, then back to the provider's callback. The pages are plain HTML
// forms: they work without JavaScript (progressive enhancement).
type Login struct {
	LoginConfig
	origin    string
	bundle    *i18n.Bundle
	pages     map[string]*template.Template
	static    http.Handler
	csrfKey   []byte
	sessions  *session.Store
	passwords *identity.Passwords
}

// NewLogin builds the login UI.
func NewLogin(cfg LoginConfig) (*Login, error) {
	u, err := url.Parse(cfg.Issuer)
	if err != nil || u.Host == "" || len(cfg.CSRFKey) < 32 {
		return nil, errors.New("web: login needs the issuer URL and a 32-byte CSRF key")
	}
	bundle, err := newBundle()
	if err != nil {
		return nil, err
	}
	pages := map[string]*template.Template{}
	for _, name := range []string{"identifier", "password", "error"} {
		t, err := template.ParseFS(templateFS, "templates/layout.html", "templates/"+name+".html")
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
		LoginConfig: cfg, origin: u.Scheme + "://" + u.Host, bundle: bundle, pages: pages,
		static: http.StripPrefix(staticPrefix, http.FileServerFS(sub)), csrfKey: cfg.CSRFKey,
		sessions: cfg.Sessions, passwords: cfg.Passwords,
	}, nil
}

// Handler serves /login and /login/*.
func (l *Login) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+LoginPath, l.identifierPage)
	mux.HandleFunc("POST "+identifierPostPath, l.identifierSubmit)
	mux.HandleFunc("POST "+passwordPostPath, l.passwordSubmit)
	mux.Handle("GET "+staticPrefix, l.static)
	return mux
}

// page is the data of a page template.
type page struct {
	Title       string
	T           map[string]string
	AuthRequest string
	CSRF        string
	Email       string
	SigningInAs string
	Error       string
}

func (l *Login) render(w http.ResponseWriter, status int, name string, p page) {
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

// fail renders the error page with a generic, localized message.
func (l *Login) fail(w http.ResponseWriter, _ *http.Request, status int, lc *i18n.Localizer, messageID string) {
	t := translate(lc)
	l.render(w, status, "error", page{Title: t["error_title"], T: t, Error: msg(lc, messageID, nil)})
}

// request loads the pending AuthRequest named by the form or query.
func (l *Login) request(w http.ResponseWriter, r *http.Request, id string) (oidcprovider.LoginRequest, *i18n.Localizer, bool) {
	ar, err := l.Requests.LoginRequest(r.Context(), id)
	if err != nil {
		lc := l.localizer(r, nil)
		if errors.Is(err, oidcprovider.ErrLoginRequestNotFound) {
			l.fail(w, r, http.StatusBadRequest, lc, "login.error.expired")
		} else {
			slog.ErrorContext(r.Context(), "load sign-in request", "err", err)
			l.fail(w, r, http.StatusInternalServerError, lc, "login.error.server")
		}
		return oidcprovider.LoginRequest{}, nil, false
	}
	return ar, l.localizer(r, ar.UILocales), true
}

// identifierPage is step 1: the email address.
func (l *Login) identifierPage(w http.ResponseWriter, r *http.Request) {
	ar, lc, ok := l.request(w, r, r.URL.Query().Get("authRequest"))
	if !ok {
		return
	}
	l.identifierForm(w, r, ar, lc, ar.LoginHint, "")
}

func (l *Login) identifierForm(w http.ResponseWriter, r *http.Request, ar oidcprovider.LoginRequest, lc *i18n.Localizer, email, errID string) {
	t := translate(lc)
	p := page{Title: t["title"], T: t, AuthRequest: ar.ID, Email: email,
		CSRF: l.csrfToken(l.csrfCookieValue(w, r), ar.ID)}
	status := http.StatusOK
	if errID != "" {
		p.Error, status = msg(lc, errID, nil), http.StatusUnprocessableEntity
	}
	l.render(w, status, "identifier", p)
}

// identifierSubmit moves to step 2. The password page is the same whether
// or not an Account has this address (docs/08 §5): nothing is looked up.
func (l *Login) identifierSubmit(w http.ResponseWriter, r *http.Request) {
	ar, lc, ok := l.postedRequest(w, r)
	if !ok {
		return
	}
	email, err := identity.NormalizeEmail(r.PostFormValue("identifier"))
	if err != nil {
		l.identifierForm(w, r, ar, lc, r.PostFormValue("identifier"), "login.error.email_invalid")
		return
	}
	l.passwordForm(w, r, ar, lc, email, "")
}

func (l *Login) passwordForm(w http.ResponseWriter, r *http.Request, ar oidcprovider.LoginRequest, lc *i18n.Localizer, email, errID string) {
	t := translate(lc)
	p := page{Title: t["title"], T: t, AuthRequest: ar.ID, Email: email,
		SigningInAs: msg(lc, "login.signing_in_as", map[string]string{"Email": email}),
		CSRF:        l.csrfToken(l.csrfCookieValue(w, r), ar.ID)}
	if errID != "" {
		p.Error = msg(lc, errID, nil)
	}
	// 200 also for a failed attempt: the response must not differ from a
	// first visit in anything but the message.
	l.render(w, http.StatusOK, "password", p)
}

// postedRequest checks the size, CSRF token and origin of a form post and
// loads its AuthRequest.
func (l *Login) postedRequest(w http.ResponseWriter, r *http.Request) (oidcprovider.LoginRequest, *i18n.Localizer, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		l.fail(w, r, http.StatusBadRequest, l.localizer(r, nil), "login.error.forbidden")
		return oidcprovider.LoginRequest{}, nil, false
	}
	id := r.PostFormValue("authRequest")
	if !l.checkCSRF(r, id) {
		l.fail(w, r, http.StatusForbidden, l.localizer(r, nil), "login.error.forbidden")
		return oidcprovider.LoginRequest{}, nil, false
	}
	return l.request(w, r, id)
}

// passwordSubmit is step 2. Unknown addresses, inactive Accounts and wrong
// passwords all cost one credential read and one hash and get the same
// generic message (docs/04 F1, docs/08 §5).
func (l *Login) passwordSubmit(w http.ResponseWriter, r *http.Request) {
	ar, lc, ok := l.postedRequest(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	email, emailErr := identity.NormalizeEmail(r.PostFormValue("identifier"))
	password := r.PostFormValue("password")

	var acc identity.Account
	found := false
	if emailErr == nil {
		err := l.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
			ident, err := identity.LookupEmail(ctx, tx, email)
			if err != nil {
				return err
			}
			acc, err = identity.GetAccount(ctx, tx, ident.AccountID)
			found = err == nil && ident.Verified() && acc.Status == identity.StatusActive
			return err
		})
		if err != nil && !errors.Is(err, identity.ErrNotFound) {
			l.serverError(w, r, lc, "look up identifier", err)
			return
		}
	}

	var verified bool
	var err error
	if found {
		verified, err = l.passwords.Verify(ctx, acc.ID, password)
	} else {
		err = l.passwords.VerifyUnknown(ctx, password)
	}
	switch {
	case errors.Is(err, identity.ErrHasherBusy):
		l.fail(w, r, http.StatusServiceUnavailable, lc, "login.error.busy")
		return
	case err != nil:
		l.serverError(w, r, lc, "verify password", err)
		return
	}
	actor := audit.Actor{Type: audit.ActorAccount, IP: clientIP(r), UserAgent: r.UserAgent()}
	if !verified {
		var subject *uuid.UUID
		if found {
			subject = &acc.ID
		}
		l.recordFailure(ctx, actor, subject, ar.ClientID)
		l.passwordForm(w, r, ar, lc, email, "login.error.credentials")
		return
	}

	redirect, err := l.signIn(ctx, w, acc.ID, ar, actor)
	switch {
	case errors.Is(err, oidcprovider.ErrLoginRequestNotFound):
		l.fail(w, r, http.StatusBadRequest, lc, "login.error.expired")
	case err != nil:
		l.serverError(w, r, lc, "sign in", err)
	case !strings.HasPrefix(redirect, l.origin+"/"):
		// The provider builds the callback from the issuer; anything else
		// would be an open redirect.
		l.serverError(w, r, lc, "sign in", fmt.Errorf("callback %q is not on the issuer", redirect))
	default:
		http.Redirect(w, r, redirect, http.StatusSeeOther) // #nosec G710 -- checked to be on our own origin above
	}
}

// signIn creates the IAM Session (row, audit and outbox in one
// transaction), sets the cookie and completes the AuthRequest. It returns
// the provider callback to redirect to.
func (l *Login) signIn(ctx context.Context, w http.ResponseWriter, accountID uuid.UUID, ar oidcprovider.LoginRequest, actor audit.Actor) (string, error) {
	now := time.Now()
	var sess session.Session
	var token string
	err := l.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		var err error
		sess, token, err = l.sessions.Create(ctx, tx, session.New{
			AccountID: accountID, AuthTime: now, AMR: []string{amrPassword}, ACR: "",
			UserAgent: actor.UserAgent, IP: actor.IP,
		})
		if err != nil {
			return err
		}
		actor.ID = &accountID
		if _, err := audit.AppendBy(ctx, tx, actor, audit.Event{
			Action: "login.succeeded", TargetType: "session", TargetID: &sess.ID, SubjectAccountID: &accountID,
			Result: audit.Success, Details: map[string]any{"client_id": ar.ClientID, "amr": []string{amrPassword}},
		}); err != nil {
			return err
		}
		_, err = events.Publish(ctx, tx, events.Event{Type: "login.succeeded", Payload: map[string]any{
			"account_id": accountID, "session_id": sess.ID, "client_id": ar.ClientID,
		}})
		return err
	})
	if err != nil {
		return "", err
	}
	l.sessions.Cache(ctx, token, sess)
	http.SetCookie(w, &http.Cookie{
		Name: SessionCookie, Value: token, Path: "/", Expires: sess.ExpiresAt,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
	return l.Requests.CompleteLogin(ctx, ar.ID, oidcprovider.Login{
		Subject: accountID.String(), AuthTime: now, AMR: []string{amrPassword},
	})
}

// recordFailure audits a failed login in its own transaction (the failure
// must outlive the request). It never records the typed address.
func (l *Login) recordFailure(ctx context.Context, actor audit.Actor, subject *uuid.UUID, clientID string) {
	err := l.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		actor.ID = subject
		_, err := audit.AppendBy(ctx, tx, actor, audit.Event{
			Action: "login.failed", SubjectAccountID: subject, Result: audit.Failure,
			Details: map[string]any{"client_id": clientID, "reason": "bad_credentials"},
		})
		return err
	})
	if err != nil {
		slog.ErrorContext(ctx, "audit failed login", "err", err)
	}
}

func (l *Login) serverError(w http.ResponseWriter, r *http.Request, lc *i18n.Localizer, op string, err error) {
	slog.ErrorContext(r.Context(), "login failed", "op", op, "err", err)
	l.fail(w, r, http.StatusInternalServerError, lc, "login.error.server")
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
