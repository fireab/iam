package web

import (
	"errors"
	"net/http"

	"github.com/google/uuid"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/oidcprovider"
	"github.com/fireab/iam/internal/platform/redis"
	"github.com/fireab/iam/internal/ratelimit"
	"github.com/fireab/iam/internal/session"
)

// tenantOption is one Tenant on the chooser page.
type tenantOption struct {
	ID   string
	Name string
}

// browserSession returns the ID of the browser's valid IAM Session, or
// uuid.Nil. The chooser only answers the session the login was recorded
// with, so a leaked request ID is useless to another browser.
func (l *Login) browserSession(r *http.Request) uuid.UUID {
	c, err := r.Cookie(session.CookieName)
	if err != nil {
		return uuid.Nil
	}
	sess, err := l.cfg.Sessions.Lookup(r.Context(), c.Value)
	if err != nil {
		return uuid.Nil
	}
	return sess.ID
}

// tenantPage is the tenant chooser (docs/04 F1, F4): the Tenants the
// Account may enter with the Client, computed now. The login already
// created the IAM Session; the Active Tenant decides the Grant.
func (l *Login) tenantPage(w http.ResponseWriter, r *http.Request) {
	l.showChooser(w, r, r.URL.Query().Get("authRequest"), http.StatusOK, "")
}

func (l *Login) showChooser(w http.ResponseWriter, r *http.Request, id string, status int, errID string) {
	choice, err := l.cfg.Requests.TenantChoices(r.Context(), id, l.browserSession(r))
	if !l.chooserLoaded(w, r, err) {
		return
	}
	v := view{w: w, r: r, ar: oidcprovider.LoginRequest{ID: choice.ID, UILocales: choice.UILocales}, lc: l.localizer(r, choice.UILocales)}
	if choice.Denied != nil {
		// No eligible Tenant left since the login (audited at the pick).
		l.toClient(v, choice.Denied.URL)
		return
	}
	t := translate(v.lc)
	p := page{Title: t["tenant_title"], T: t, AuthRequest: choice.ID,
		CSRF: l.csrfToken(l.csrfCookieValue(w, r), choice.ID)}
	for _, ten := range choice.Tenants {
		p.Tenants = append(p.Tenants, tenantOption{ID: ten.ID.String(), Name: ten.Name})
	}
	if errID != "" {
		p.Error = msg(v.lc, errID, nil)
	}
	l.render(w, status, "tenant", p)
}

// chooserLoaded answers the errors of loading a request for the chooser.
func (l *Login) chooserLoaded(w http.ResponseWriter, r *http.Request, err error) bool {
	switch {
	case errors.Is(err, oidcprovider.ErrLoginRequestNotFound):
		l.fail(w, http.StatusBadRequest, l.localizer(r, nil), "login.error.expired")
		return false
	case err != nil:
		l.serverError(w, r, l.localizer(r, nil), "load tenant chooser", err)
		return false
	}
	return true
}

// tenantSubmit records the pick. The provider checks the Tenant again: a
// tampered value that is not eligible shows the chooser again with an
// error, and is audited.
func (l *Login) tenantSubmit(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		l.fail(w, http.StatusBadRequest, l.localizer(r, nil), "login.error.forbidden")
		return
	}
	id := r.PostFormValue("authRequest")
	if !l.checkCSRF(r, id) {
		l.fail(w, http.StatusForbidden, l.localizer(r, nil), "login.error.forbidden")
		return
	}
	lim := l.cfg.Limits
	if d := lim.Limiter.Allow(r.Context(), redis.RateLimitIP, "login", ratelimit.PeerIP(r), lim.PerIP); !d.Allowed {
		l.tooMany(w, l.localizer(r, nil), d.RetryAfter)
		return
	}
	tenantID, err := uuid.Parse(r.PostFormValue("tenant"))
	if err != nil {
		l.showChooser(w, r, id, http.StatusUnprocessableEntity, "login.error.tenant_unavailable")
		return
	}
	actor := audit.Actor{Type: audit.ActorAccount, IP: clientIP(r), UserAgent: r.UserAgent()}
	next, err := l.cfg.Requests.ChooseTenant(r.Context(), id, l.browserSession(r), tenantID, actor)
	if errors.Is(err, oidcprovider.ErrTenantNotEligible) {
		l.showChooser(w, r, id, http.StatusUnprocessableEntity, "login.error.tenant_unavailable")
		return
	}
	if !l.chooserLoaded(w, r, err) {
		return
	}
	v := view{w: w, r: r, ar: oidcprovider.LoginRequest{ID: id}, lc: l.localizer(r, nil)}
	l.redirect(v, next.URL)
}
