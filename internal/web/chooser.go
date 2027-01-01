package web

import (
	"errors"
	"net/http"

	"github.com/google/uuid"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/oidcprovider"
	"github.com/fireab/iam/internal/session"
)

// tenantOption is one Tenant on the chooser page.
type tenantOption struct {
	ID   string
	Name string // its own, not the one of its branding: two may not look the same
	Logo string // URL; "" without one
}

// browserSession returns the browser's valid IAM Session, or the zero one
// without one. The chooser only answers the session the login was
// recorded with, so a leaked request ID is useless to another browser.
func (l *Login) browserSession(r *http.Request) (session.Session, error) {
	sess, err := l.RequestSession(r)
	if errors.Is(err, session.ErrNotFound) {
		return session.Session{}, nil
	}
	return sess, err
}

func requestActor(r *http.Request) audit.Actor {
	return audit.Actor{Type: audit.ActorAccount, IP: clientIP(r), UserAgent: r.UserAgent()}
}

// tenantPage is the tenant chooser (docs/04 F1, F4): the Tenants the
// Account may enter with the Client, computed now. The login already
// created the IAM Session; the Active Tenant decides the Grant.
func (l *Login) tenantPage(w http.ResponseWriter, r *http.Request) {
	l.showChooser(w, r, r.URL.Query().Get("authRequest"), http.StatusOK, "")
}

// showChooser renders the chooser for a request, or, when no Tenant is
// eligible any more (audited by the provider), sends the browser back to
// the Client with access_denied.
func (l *Login) showChooser(w http.ResponseWriter, r *http.Request, id string, status int, errID string) {
	sess, err := l.browserSession(r)
	if err == nil {
		var choice oidcprovider.TenantChoice
		if choice, err = l.cfg.Requests.TenantChoices(r.Context(), id, sess.ID, requestActor(r)); err == nil {
			l.renderChooser(w, r, sess.AccountID, choice, status, errID)
			return
		}
	}
	l.requestError(w, r, "tenant chooser", err)
}

func (l *Login) renderChooser(w http.ResponseWriter, r *http.Request, accountID uuid.UUID, choice oidcprovider.TenantChoice, status int, errID string) {
	v := view{w: w, r: r, ar: oidcprovider.LoginRequest{ID: choice.ID, UILocales: choice.UILocales}, lc: l.localizer(r, reader{account: l.accountLocale(r.Context(), accountID), uiLocales: choice.UILocales})}
	if choice.Denied != nil {
		l.toClient(v, choice.Denied.URL)
		return
	}
	t := translate(v.lc)
	p := page{Title: t["tenant_title"], T: t, AuthRequest: choice.ID,
		CSRF: l.csrfToken(l.csrfCookieValue(w, r), choice.ID)}
	for _, ten := range choice.Tenants {
		o := tenantOption{ID: ten.ID.String(), Name: ten.Name}
		if b := l.brandOf(r.Context(), ten.ID); b != nil {
			o.Logo = b.Logo
		}
		p.Tenants = append(p.Tenants, o)
	}
	if errID != "" {
		p.Error = msg(v.lc, errID, nil)
	}
	l.render(w, status, "tenant", p)
}

// requestError answers a failure to load or record a request waiting for a
// page after the login (tenant chooser, Step-up, Consent; op names it in
// the log): an unknown, expired, finished or other browser's request is the
// "expired" page, anything else a server error.
func (l *Login) requestError(w http.ResponseWriter, r *http.Request, op string, err error) {
	var who reader
	if sess, err := l.browserSession(r); err == nil && sess.AccountID != uuid.Nil {
		who.account = l.accountLocale(r.Context(), sess.AccountID)
	}
	lc := l.localizer(r, who)
	if errors.Is(err, oidcprovider.ErrLoginRequestNotFound) {
		l.fail(w, http.StatusBadRequest, lc, "login.error.expired")
		return
	}
	l.serverError(w, r, lc, op, err)
}

// tenantSubmit records the pick. The provider checks the Tenant again: a
// tampered value that is not eligible shows the chooser again with an
// error, and is audited.
func (l *Login) tenantSubmit(w http.ResponseWriter, r *http.Request) {
	id, ok := l.checkedPost(w, r)
	if !ok {
		return
	}
	tenantID, err := uuid.Parse(r.PostFormValue("tenant"))
	if err != nil {
		l.showChooser(w, r, id, http.StatusUnprocessableEntity, "login.error.tenant_unavailable")
		return
	}
	sess, err := l.browserSession(r)
	if err != nil {
		l.requestError(w, r, "tenant chooser", err)
		return
	}
	next, err := l.cfg.Requests.ChooseTenant(r.Context(), id, sess.ID, tenantID, requestActor(r))
	switch {
	case errors.Is(err, oidcprovider.ErrTenantNotEligible):
		l.showChooser(w, r, id, http.StatusUnprocessableEntity, "login.error.tenant_unavailable")
	case err != nil:
		l.requestError(w, r, "tenant chooser", err)
	default:
		l.follow(view{w: w, r: r, ar: oidcprovider.LoginRequest{ID: id}, lc: l.localizer(r, reader{})}, next)
	}
}
