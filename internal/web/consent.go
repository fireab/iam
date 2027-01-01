package web

import (
	"errors"
	"net/http"
	"net/url"

	"github.com/nicksnyder/go-i18n/v2/i18n"

	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/oidcprovider"
)

const consentPath = oidcprovider.ConsentPath // GET: the Consent page; POST: the answer (F1)

// scopeTexts words the IAM's own scopes on the Consent page: scope →
// message ID. Any other scope is a Permission, described by its Client.
var scopeTexts = map[string]string{
	"openid":                      "login.consent.scope.openid",
	"profile":                     "login.consent.scope.profile",
	"email":                       "login.consent.scope.email",
	"phone":                       "login.consent.scope.phone",
	"offline_access":              "login.consent.scope.offline_access",
	clients.ScopeRoles:            "login.consent.scope.roles",
	clients.ScopeTenantAttributes: "login.consent.scope.tenant_attributes",
}

// consentOption is one scope on the Consent page.
type consentOption struct {
	Name string // posted back: what the user saw
	Text string
}

func scopeText(lc *i18n.Localizer, s oidcprovider.ConsentScope) string {
	if id, ok := scopeTexts[s.Name]; ok {
		return msg(lc, id, nil)
	}
	if s.Description != "" {
		return s.Description
	}
	return msg(lc, "login.consent.scope.permission", map[string]string{"Name": s.Name})
}

// consentPage asks the Account to agree to what a Third-party Client
// requests (docs/04 F1): only what it has not agreed to yet.
func (l *Login) consentPage(w http.ResponseWriter, r *http.Request) {
	sess, err := l.browserSession(r)
	if err != nil {
		l.requestError(w, r, "consent", err)
		return
	}
	c, err := l.cfg.Requests.Consent(r.Context(), r.URL.Query().Get("authRequest"), sess.ID, requestActor(r))
	if err != nil {
		l.requestError(w, r, "consent", err)
		return
	}
	v := view{w: w, r: r, ar: oidcprovider.LoginRequest{ID: c.ID, UILocales: c.UILocales}, lc: l.localizer(r, reader{account: l.accountLocale(r.Context(), sess.AccountID), uiLocales: c.UILocales, tenant: c.TenantID})}
	if c.Next != nil {
		l.follow(v, *c.Next)
		return
	}
	t := translate(v.lc)
	p := page{Title: t["consent_title"], T: t, Brand: l.brandOf(r.Context(), c.TenantID), AuthRequest: c.ID,
		Intro: msg(v.lc, "login.consent.intro", map[string]string{"Client": c.Client, "Tenant": c.Tenant}),
		CSRF:  l.csrfToken(l.csrfCookieValue(w, r), c.ID)}
	for _, s := range c.Scopes {
		p.Scopes = append(p.Scopes, consentOption{Name: s.Name, Text: scopeText(v.lc, s)})
	}
	l.render(w, http.StatusOK, "consent", p)
}

// consentSubmit records the answer. Anything but "allow" is a refusal. A
// page that no longer says what is asked is shown again.
func (l *Login) consentSubmit(w http.ResponseWriter, r *http.Request) {
	id, ok := l.checkedPost(w, r)
	if !ok {
		return
	}
	sess, err := l.browserSession(r)
	if err != nil {
		l.requestError(w, r, "consent", err)
		return
	}
	v := view{w: w, r: r, ar: oidcprovider.LoginRequest{ID: id}, lc: l.localizer(r, reader{})}
	var next oidcprovider.Next
	if r.PostFormValue("decision") == "allow" {
		next, err = l.cfg.Requests.GiveConsent(r.Context(), id, sess.ID, r.PostForm["scope"], requestActor(r))
	} else {
		next, err = l.cfg.Requests.DeclineConsent(r.Context(), id, sess.ID, requestActor(r))
	}
	switch {
	case errors.Is(err, oidcprovider.ErrConsentChanged):
		l.redirect(v, l.origin+consentPath+"?authRequest="+url.QueryEscape(id))
	case err != nil:
		l.requestError(w, r, "consent", err)
	default:
		l.follow(v, next)
	}
}

// follow sends the browser where the provider says: back to the Client, or
// on through the login.
func (l *Login) follow(v view, next oidcprovider.Next) {
	if next.Step == oidcprovider.NextClient {
		l.toClient(v, next.URL)
		return
	}
	l.continueLogin(v, next)
}
