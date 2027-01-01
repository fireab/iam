package web

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/nicksnyder/go-i18n/v2/i18n"
	"github.com/oapi-codegen/nullable"

	"github.com/fireab/iam/internal/account"
	"github.com/fireab/iam/internal/httpapi"
	"github.com/fireab/iam/internal/locale"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/stepup"
	"github.com/fireab/iam/internal/tenancy"
)

// The Tenant console (docs/03 §2: /console/t/{tenant}/*): what Tenant Admins do
// in their own Tenant, on plain forms like the account portal. It uses the
// ordinary IAM Session, under the Tenant's Policy. What a page does is an
// operation of the Management API, called in-process (httpapi.AsTenantAdmin),
// so rules, refusals and audit events are the same.
const (
	tenantConsolePath   = "/console"
	tenantConsolePrefix = "/console/t/"
)

// The sections of the Tenant console.
const (
	tenantMembers     = "members"
	tenantInvitations = "invitations"
	tenantClients     = "clients"
	tenantAttributes  = "attributes"
	tenantPolicy      = "policy"
	tenantBranding    = "branding"
	tenantWebhooks    = "webhooks"
	tenantAudit       = "audit"
)

var tenantNav = []string{tenantMembers, tenantInvitations, tenantClients, tenantAttributes, tenantPolicy, tenantBranding, tenantWebhooks, tenantAudit}

// tenantConsolePages are the templates.
var tenantConsolePages = []string{"console_tenants", "console_blocked", "console_members", "console_member", "console_invitations", "console_clients",
	"console_client", "console_roles", "console_claims", "console_secret", "console_attributes", "console_policy", "console_branding", "console_message", "console_webhooks", "console_webhook", "console_audit"}

// tenantConsoleDone are the outcomes a page can report after a form (?done=).
var tenantConsoleDone = []string{"confirmed", "member_updated", "member_removed", "sessions_revoked", "admin_granted", "admin_revoked", "invited", "resent",
	"cancelled", "client_updated", "client_deleted", "saved", "deleted", "policy_saved", "webhook_tested", "message_tested", "replayed"}

// tenantPageSize is how many rows a list has on a page.
const tenantPageSize = 50

// tenantConsoleView is one request of a signed-in Tenant Admin. The context of
// its request makes them the caller of the Management API's operations.
type tenantConsoleView struct {
	portalView
	tenant tenancy.Tenant
	needs  account.Needs // before a sensitive form
}

// url is a page of this Tenant's console.
func (v tenantConsoleView) url(parts ...string) string {
	return tenantConsolePrefix + v.tenant.Slug + "/" + strings.Join(parts, "/")
}

// tenantFault is what went wrong with a form, localized. The zero value is
// nothing.
type tenantFault struct {
	Text   string
	Fields []string
	// Changed: somebody else changed the thing meanwhile. The page shows it as
	// it is now, not what was typed: saving that again would undo their change.
	Changed bool
}

// tenantShow shows a page, with what went wrong with a form on it.
type tenantShow func(tenantConsoleView, tenantFault)

// tenantConsoleRoutes adds the Tenant console to the mux.
func (l *Login) tenantConsoleRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET "+tenantConsolePath, l.tenantConsoleHome)
	mux.HandleFunc("GET "+tenantConsolePrefix+"{tenant}", func(w http.ResponseWriter, r *http.Request) {
		if v, ok := l.tenantConsole(w, r); ok {
			seeOther(w, r, l.origin+v.url(tenantMembers))
		}
	})
	page := func(path string, show tenantShow) {
		mux.HandleFunc("GET "+tenantConsolePrefix+"{tenant}"+path, func(w http.ResponseWriter, r *http.Request) {
			if v, ok := l.tenantConsole(w, r); ok {
				show(v, tenantFault{})
			}
		})
	}
	page("/members", l.showMembers)
	page("/members/{id}", l.showMember)
	page("/invitations", l.showInvitations)
	page("/clients", l.showTenantClients)
	page("/clients/{id}", l.showTenantClient)
	page("/clients/{id}/roles", l.showRoles)
	page("/clients/{id}/claims", l.showClaims)
	page("/clients/{id}/policy", l.showClientPolicy)
	page("/attributes", l.showAttributes)
	page("/policy", l.showTenantPolicy)
	page("/branding", l.showBranding)
	page("/branding/messages/{kind}/{channel}/{locale}", l.showMessage)
	page("/webhooks", l.showWebhooks)
	page("/webhooks/{id}", l.showWebhook)
	page("/audit", l.showTenantAudit)
	page("/audit/export", l.tenantAuditExport)

	// form adds a form. show is the page it is on; do returns where to go after
	// it, or "" if it has answered. A sensitive one needs a recent sign-in.
	formOf := func(limit int64, path string, sensitive bool, show tenantShow, do func(tenantConsoleView) (string, error)) {
		mux.HandleFunc("POST "+tenantConsolePrefix+"{tenant}"+path, func(w http.ResponseWriter, r *http.Request) {
			v, ok := l.postedTenantConsole(w, r, limit)
			if !ok {
				return
			}
			if sensitive && v.needs.Any() {
				seeOther(w, r, l.confirmURL(tenantConsoleBack(r)))
				return
			}
			next, err := do(v)
			switch {
			case err != nil:
				l.tenantRefused(v, err, show)
			case next != "":
				seeOther(w, r, l.origin+next)
			}
		})
	}
	form := func(path string, sensitive bool, show tenantShow, do func(tenantConsoleView) (string, error)) {
		formOf(64<<10, path, sensitive, show, do)
	}
	// Status and remove ask for one too if the Member is a Tenant Admin.
	form("/members/{id}/status", false, l.showMember, l.memberStatus)
	form("/members/{id}/attributes", false, l.showMember, l.memberAttributes)
	form("/members/{id}/roles", false, l.showMember, l.memberRoleAssign)
	form("/members/{id}/roles/remove", false, l.showMember, l.memberRoleUnassign)
	form("/members/{id}/revoke", false, l.showMember, l.memberRevoke)
	form("/members/{id}/remove", false, l.showMember, l.memberRemove)
	form("/members/{id}/admin", true, l.showMember, l.memberAdmin)
	form("/invitations", false, l.showInvitations, l.userCreate)
	form("/invitations/{id}/resend", false, l.showInvitations, l.invitationResend)
	form("/invitations/{id}/cancel", false, l.showInvitations, l.invitationCancel)
	form("/attributes", false, l.showAttributes, l.attributeCreate)
	form("/attributes/{id}", false, l.showAttributes, l.attributeUpdate)
	form("/attributes/{id}/delete", false, l.showAttributes, l.attributeDelete)
	// Whoever holds a Client's Credentials, or a webhook, gets the Tenant's
	// data; the Policy decides how everyone signs in.
	form("/clients", true, l.showTenantClients, l.tenantClientCreate)
	form("/clients/{id}", true, l.showTenantClient, l.tenantClientUpdate)
	form("/clients/{id}/enablement", true, l.showTenantClients, l.platformClientEnable)
	form("/clients/{id}/secret", true, l.showTenantClient, l.tenantClientSecret)
	form("/clients/{id}/keys", true, l.showTenantClient, l.tenantClientKeyAdd)
	form("/clients/{id}/keys/remove", true, l.showTenantClient, l.tenantClientKeyRemove)
	form("/clients/{id}/delete", true, l.showTenantClient, l.tenantClientDelete)
	form("/clients/{id}/roles", true, l.showRoles, l.roleCreate)
	form("/clients/{id}/roles/{sub}", true, l.showRoles, l.roleUpdate)
	form("/clients/{id}/roles/{sub}/delete", true, l.showRoles, l.roleDelete)
	form("/clients/{id}/permissions", true, l.showRoles, l.permissionCreate)
	form("/clients/{id}/permissions/{sub}", true, l.showRoles, l.permissionUpdate)
	form("/clients/{id}/permissions/{sub}/delete", true, l.showRoles, l.permissionDelete)
	form("/clients/{id}/claims", true, l.showClaims, l.claimAdd)
	form("/clients/{id}/claims/remove", true, l.showClaims, l.claimRemove)
	form("/clients/{id}/policy", true, l.showClientPolicy, l.clientPolicySave)
	form("/policy", true, l.showTenantPolicy, l.tenantPolicySave)
	// What Members see and read: a changed message can lead them elsewhere.
	formOf(logoForm, "/branding", true, l.showBranding, l.brandingSave)
	formOf(messageForm, "/branding/messages/{kind}/{channel}/{locale}", true, l.showMessage, l.messageSave)
	form("/branding/messages/{kind}/{channel}/{locale}/test", false, l.showMessage, l.messageTest)
	form("/webhooks", true, l.showWebhooks, l.webhookCreate)
	form("/webhooks/{id}", true, l.showWebhook, l.webhookUpdate)
	form("/webhooks/{id}/delete", true, l.showWebhook, l.webhookDelete)
	form("/webhooks/{id}/test", false, l.showWebhook, l.webhookTest)
	form("/webhooks/{id}/replay", false, l.showWebhook, l.webhookReplay)
}

// tenantConsolePattern is every address of the console that signing in or
// confirming may go on to: a plain path, so that it never leads off it.
var tenantConsolePattern = regexp.MustCompile(`^/console(?:/t/([a-z0-9-]+)(?:/[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*)*)?$`)

// tenantConsoleBack is the page to come back to: the one asked for, or the one
// a form is on.
func tenantConsoleBack(r *http.Request) string {
	if r.Method == http.MethodGet {
		return strings.TrimSuffix(r.URL.Path, "/export") // a file is no page to come back to
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, tenantConsolePrefix), "/") // tenant, section, ID, part
	keep := 2
	switch {
	case len(parts) > 3 && slices.Contains([]string{tenantMembers, tenantClients, tenantWebhooks}, parts[1]) && parts[3] != "enablement":
		keep = 3
		if parts[1] == tenantClients {
			switch parts[3] {
			case "permissions":
				parts[3], keep = "roles", 4
			case "roles", "claims", "policy":
				keep = 4
			}
		}
	case parts[1] == tenantBranding:
		keep = 6 // messages, kind, channel, language
	case len(parts) == 3:
		keep = 3 // a form that changes the thing itself
		if parts[1] == tenantAttributes {
			keep = 2
		}
	}
	return tenantConsolePrefix + strings.Join(parts[:min(keep, len(parts))], "/")
}

// administered lists the Tenants the signed-in Account runs.
func (l *Login) administered(v portalView) ([]tenancy.Tenant, error) {
	all, err := l.cfg.Accounts.Memberships(v.r.Context(), v.c)
	var out []tenancy.Tenant
	for _, m := range all { // of active Tenants
		if m.TenantAdmin && m.Status == tenancy.MembershipActive {
			out = append(out, m.Tenant)
		}
	}
	return out, err
}

// enterTenant asks what the session still needs before it may work in the
// console of a Tenant.
func (l *Login) enterTenant(r *http.Request, t tenancy.Tenant) (stepup.Step, bool, error) {
	sess, err := l.RequestSession(r)
	if err != nil {
		return stepup.Step{}, false, err
	}
	return l.cfg.Requests.EnterConsole(r.Context(), sess, t.ID)
}

// tenantConsole loads the signed-in Tenant Admin for a page. To anyone else the
// Tenant does not exist.
func (l *Login) tenantConsole(w http.ResponseWriter, r *http.Request) (tenantConsoleView, bool) {
	back := tenantConsoleBack(r)
	p, ok := l.portal(w, r, back)
	v := tenantConsoleView{portalView: p}
	if !ok {
		return v, false
	}
	tenants, err := l.administered(p)
	if err != nil {
		l.serverError(w, r, v.lc, "tenant console", err)
		return v, false
	}
	i := slices.IndexFunc(tenants, func(t tenancy.Tenant) bool { return t.Slug == r.PathValue("tenant") })
	if i < 0 {
		l.fail(w, http.StatusNotFound, v.lc, "console.error.not_found")
		return v, false
	}
	v.tenant = tenants[i]
	v.lc = l.localizer(r, reader{account: v.acc.Locale, tenant: v.tenant.ID})
	step, need, err := l.enterTenant(r, v.tenant)
	switch {
	case errors.Is(err, session.ErrNotFound):
		seeOther(w, r, l.origin+portalSignInPath+"?next="+url.QueryEscape(back))
		return v, false
	case err != nil:
		l.serverError(w, r, v.lc, "tenant console", err)
		return v, false
	case need && canConfirm(step):
		seeOther(w, r, l.confirmURL(back))
		return v, false
	case need:
		l.showBlocked(v, step)
		return v, false
	}
	if v.needs, err = l.cfg.Accounts.Needs(r.Context(), v.c); err != nil {
		l.serverError(w, r, v.lc, "tenant console", err)
		return v, false
	}
	v.r = r.WithContext(httpapi.AsTenantAdmin(r.Context(), v.tenant.ID, v.c.Actor))
	return v, true
}

// badText reports what PostgreSQL cannot store, which a browser does not send.
func badText(s string) bool { return strings.ContainsRune(s, 0) || !utf8.ValidString(s) }

// postedTenantConsole is tenantConsole for a form.
func (l *Login) postedTenantConsole(w http.ResponseWriter, r *http.Request, limit int64) (tenantConsoleView, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	if err := r.ParseMultipartForm(limit); err != nil && !errors.Is(err, http.ErrNotMultipart) { // #nosec G120 -- bounded above; all of it stays in memory
		var tooLarge *http.MaxBytesError
		if limit != logoForm || !errors.As(err, &tooLarge) {
			l.fail(w, http.StatusBadRequest, l.localizer(r, reader{}), "login.error.forbidden")
		} else if v, ok := l.tenantConsole(w, r); ok { // nothing was read: the page says why
			l.tenantRefused(v, &httpapi.Error{Status: http.StatusUnprocessableEntity, Code: "logo"}, l.showBranding)
		}
		return tenantConsoleView{}, false
	}
	for _, values := range r.PostForm {
		if slices.ContainsFunc(values, badText) {
			l.fail(w, http.StatusBadRequest, l.localizer(r, reader{}), "console.error.invalid_request")
			return tenantConsoleView{}, false
		}
	}
	v, ok := l.tenantConsole(w, r)
	return v, ok && l.checkedForm(w, r, v.lc, apiCSRF(v.c.SessionID))
}

// canConfirm reports whether the portal's confirm page runs the step.
func canConfirm(s stepup.Step) bool {
	return s.Supported && (s.Kind == stepup.Reauthenticate || s.Kind == stepup.MFAPrompt)
}

// confirmNeeds is what the confirm page asks for: what a sensitive change
// needs and, on the way to a Tenant's console, what that Tenant's Policy does.
func (l *Login) confirmNeeds(v portalView) (account.Needs, error) {
	n, err := l.cfg.Accounts.Needs(v.r.Context(), v.c)
	m := tenantConsolePattern.FindStringSubmatch(nextSection(v.r))
	if err != nil || n.SignIn || m == nil || m[1] == "" {
		return n, err
	}
	tenants, err := l.administered(v)
	if err != nil {
		return n, err
	}
	i := slices.IndexFunc(tenants, func(t tenancy.Tenant) bool { return t.Slug == m[1] })
	if i < 0 {
		return n, nil
	}
	step, need, err := l.enterTenant(v.r, tenants[i])
	if err != nil || !need || !canConfirm(step) {
		return n, err
	}
	if step.Kind == stepup.Reauthenticate {
		n.SignIn = true
		return n, nil
	}
	n.Factor = true
	if !step.TOTP {
		n.Factors.TOTP = nil
	}
	if !step.SMS {
		n.Factors.SMS = [16]byte{}
	}
	if !step.Passkey {
		n.Factors.Passkeys = nil
	}
	return n, nil
}

// tenantConsoleHome shows the Tenants the Account runs, or the only one.
func (l *Login) tenantConsoleHome(w http.ResponseWriter, r *http.Request) {
	p, ok := l.portal(w, r, tenantConsolePath)
	if !ok {
		return
	}
	v := tenantConsoleView{portalView: p}
	tenants, err := l.administered(p)
	switch {
	case err != nil:
		l.serverError(w, r, v.lc, "tenant console", err)
	case len(tenants) == 1:
		v.tenant = tenants[0]
		seeOther(w, r, l.origin+v.url(tenantMembers))
	default:
		q := l.tenantConsoleData(v, "console.tenants.title", tenantFault{})
		q.Data = tenants
		l.render(w, http.StatusOK, "console_tenants", q)
	}
}

// showBlocked says what the Tenant Policy asks for that is done in the account
// portal, not here.
func (l *Login) showBlocked(v tenantConsoleView, step stepup.Step) {
	p := l.tenantConsoleData(v, "console.blocked.title", tenantFault{})
	d := struct{ Text, Section string }{msg(v.lc, "console.blocked."+string(step.Kind), nil), sectionSecurity}
	if !step.Supported {
		d.Text = msg(v.lc, "console.blocked.unsupported", nil)
	} else if step.Kind == stepup.VerifyIdentifier || step.Kind == stepup.LoginIdentifier {
		d.Section = sectionIdentifiers
	}
	p.Data = d
	l.render(v.w, http.StatusForbidden, "console_blocked", p)
}

// tenantConsolePage is the data of a template of the console.
type tenantConsolePage struct {
	lc      *i18n.Localizer
	T       map[string]string
	Title   string
	Tenant  tenancy.Tenant // zero: a page without the menu
	Section string
	Name    string
	CSRF    string
	Done    string
	Error   tenantFault
	Here    string // this page, to come back to
	// Locked: sensitive forms are hidden until the user confirms who they are.
	Locked bool
	Data   any
	posted url.Values // of the form that failed
}

// M is a text in the page's language.
func (p tenantConsolePage) M(id string) string { return msg(p.lc, id, nil) }

// Nav is the menu.
func (p tenantConsolePage) Nav() []string { return tenantNav }

// URL is a page of this Tenant's console.
func (p tenantConsolePage) URL(parts ...string) string {
	return tenantConsoleView{tenant: p.Tenant}.url(parts...)
}

// Val is what a field shows: what was typed, if this form failed, or current.
func (p tenantConsolePage) Val(form, field, current string) string {
	if p.posted.Get("form") == form {
		return p.posted.Get(field)
	}
	return current
}

// Has reports whether a choice of a field is made, in the same way.
func (p tenantConsolePage) Has(form, field, choice string, current bool) bool {
	if p.posted.Get("form") == form {
		return slices.Contains(p.posted[field], choice)
	}
	return current
}

// In reports whether a list has a value.
func (p tenantConsolePage) In(list []string, value string) bool { return slices.Contains(list, value) }

// Lines is a list as a text field shows it.
func (p tenantConsolePage) Lines(list []string) string { return strings.Join(list, "\n") }

// Words is a list on one line.
func (p tenantConsolePage) Words(list []string) string { return strings.Join(list, " ") }

// tenantConsoleData starts the data of a page. title is the ID of its text.
func (l *Login) tenantConsoleData(v tenantConsoleView, title string, f tenantFault) tenantConsolePage {
	p := tenantConsolePage{lc: v.lc, T: translate(v.lc), Title: msg(v.lc, title, nil), Tenant: v.tenant, Name: v.name, Error: f,
		Here: tenantConsoleBack(v.r), Locked: v.needs.Any(), CSRF: l.csrfToken(l.csrfCookieValue(v.w, v.r), apiCSRF(v.c.SessionID))}
	if f.Text != "" && !f.Changed {
		p.posted = maps.Clone(v.r.PostForm)
		p.posted.Del("keys") // may be a private key given away by mistake
	} else if done := v.r.URL.Query().Get("done"); slices.Contains(tenantConsoleDone, done) {
		p.Done = msg(v.lc, "console.done."+done, nil)
	}
	return p
}

// tenantSection shows a page of a section; name is its template.
func (l *Login) tenantSection(v tenantConsoleView, section, name, title string, f tenantFault, data any) {
	p := l.tenantConsoleData(v, title, f)
	p.Section, p.Data = section, data
	status := http.StatusOK
	if f.Text != "" {
		status = http.StatusUnprocessableEntity
	}
	l.render(v.w, status, "console_"+name, p)
}

// tenantRefused answers a form or page that failed; show is the form's page,
// nil if there is none to show.
func (l *Login) tenantRefused(v tenantConsoleView, err error, show tenantShow) {
	var refused *httpapi.Error
	switch {
	case !errors.As(err, &refused):
		l.serverError(v.w, v.r, v.lc, "tenant console", err)
	case refused.Status == http.StatusNotFound, show == nil:
		l.fail(v.w, http.StatusNotFound, v.lc, "console.error.not_found")
	default:
		show(v, faultOf(v.lc, refused))
	}
}

// inList is the place of one Claim Mapping in the set the form sends.
var inList = regexp.MustCompile(`^data/[0-9]+/`)

// faultOf words a refusal of the Management API. Its own words, which are in
// English, are kept on an English page where they say more than ours.
func faultOf(lc *i18n.Localizer, e *httpapi.Error) tenantFault {
	known := func(id string) (string, bool) {
		s := msg(lc, id, nil)
		return s, s != id
	}
	english := langOf(lc) == locale.Default
	f := tenantFault{Changed: e.Status == http.StatusPreconditionFailed}
	var ok bool
	if f.Text, ok = known("console.error." + e.Code); !ok {
		f.Text = msg(lc, "console.error.other", nil)
		if english {
			f.Text += " " + e.Title + "."
		}
	}
	for _, one := range e.Errors {
		where := ""
		switch {
		case one.Pointer != nil:
			where = inList.ReplaceAllString(strings.TrimPrefix(*one.Pointer, "/"), "")
		case one.Parameter != nil:
			where = *one.Parameter
		}
		if label, ok := known("console.policy." + policyPath(where)); ok {
			where = label
		} else if label, ok := known("console.branding." + where); ok {
			where = label
		}
		text, ok := known("console.fault." + one.Code)
		switch detail := faultDetail(lc, one.Detail); {
		case detail != "":
			text = detail
		case !ok && english:
			text = one.Detail
		case !ok:
			text = msg(lc, "console.fault.invalid_value", nil)
		case english && slices.Contains([]string{"invalid_value", "invalid_format", "invalid_length", "looser", "conflict"}, one.Code):
			text += " " + one.Detail
		}
		if where != "" {
			text = where + ": " + text
		}
		f.Fields = append(f.Fields, text)
	}
	return f
}

// faultDetails are the details of the Management API with a limit in them that
// the console says in the page's language, by the name of the text.
var faultDetails = []struct {
	name string
	is   *regexp.Regexp
}{
	{"length", regexp.MustCompile(`(?i)^must (?:have|be) (?P<A>[0-9]+) to (?P<B>[0-9]+) characters$`)},
	{"between", regexp.MustCompile(`(?i)^must be between (?P<A>[0-9a-z]+) and (?P<B>[0-9a-z]+)`)},
	{"longest", regexp.MustCompile(`(?i)^must not be longer than \S+ \((?P<A>[^)]+)\)`)},
	{"stricter", regexp.MustCompile(`(?i)^may only be stricter than the policy above it \((?P<A>[^)]+)\)`)},
	{"narrow", regexp.MustCompile(`(?i)^may only narrow the policy above it \((?P<A>[^)]+)\)`)},
	{"one_of", regexp.MustCompile(`(?i)^must be one of (?:[a-z_.]+ \()?(?P<A>[a-z_, ]+)`)},
	{"whole_number", regexp.MustCompile(`(?i)^must be a whole number`)},
	{"choose", regexp.MustCompile(`(?i)^must (?:allow (?:a|at least one) |not be empty|have 1)`)},
	{"contrast", regexp.MustCompile(`(?i)^must have a contrast of at least`)},
	{"color", regexp.MustCompile(`(?i)^must be a color like`)},
	{"passkey", regexp.MustCompile(`(?i)^must allow passkey`)},
	{"at_most", regexp.MustCompile(`(?i)^must have at most (?P<A>[0-9]+) characters$`)},
	{"https", regexp.MustCompile(`(?i)^must be an https (?:url|address)$`)},
	{"only", regexp.MustCompile(`(?i)^may contain only (?P<A>[a-z_, ]+), not`)},
	{"twice", regexp.MustCompile(`(?i)^lists (?P<A>\S+) twice`)},
	{"countries", regexp.MustCompile(`(?i)^must hold two-letter country codes`)},
	{"language", regexp.MustCompile(`(?i)^must be a language tag`)},
	{"email", regexp.MustCompile(`(?i)^is not an email address`)},
	{"phone", regexp.MustCompile(`(?i)^is not a phone number`)},
}

// inClientPolicy ends a detail about a Tenant Policy that does not fit a
// Client's.
var inClientPolicy = regexp.MustCompile(`, combined with the policy of Client (\S+)$`)

// faultDetail is a detail in the page's language, or "" if it is not a known
// one.
func faultDetail(lc *i18n.Localizer, detail string) string {
	for _, d := range faultDetails {
		m := d.is.FindStringSubmatch(detail)
		if m == nil {
			continue
		}
		limits := map[string]string{}
		for i, name := range d.is.SubexpNames() {
			if name != "" {
				limits[name] = m[i]
			}
		}
		text := msg(lc, "console.detail."+d.name, limits)
		if c := inClientPolicy.FindStringSubmatch(detail); c != nil {
			text += " " + msg(lc, "console.detail.client", map[string]string{"A": c[1]})
		}
		return text
	}
	return ""
}

// answer is the one answer of an operation that worked.
func answer[T any](res any, err error) (T, error) {
	out, ok := res.(T)
	if err == nil && !ok {
		err = fmt.Errorf("web: unexpected answer %T", res)
	}
	return out, err
}

// everyRow reads a list of the Management API to its end.
func everyRow[T any](read func(limit int, cursor *string) ([]T, nullable.Nullable[string], error)) ([]T, error) {
	var out []T
	var cursor *string
	for {
		rows, next, err := read(100, cursor)
		if err != nil {
			return nil, err
		}
		out = append(out, rows...)
		after, err := next.Get()
		if err != nil { // null: that was the last page
			return out, nil
		}
		cursor = &after
	}
}

// cursor is the place in a list the address asks for.
func (v tenantConsoleView) cursor() *string { return v.filter("cursor") }

// filter is a parameter of the address; nil if it is empty.
func (v tenantConsoleView) filter(name string) *string {
	if s := strings.TrimSpace(v.r.URL.Query().Get(name)); s != "" {
		return &s
	}
	return nil
}

// nextPage is the address of the next page of the same list; "" on the last.
func (v tenantConsoleView) nextPage(next nullable.Nullable[string]) string {
	after, err := next.Get()
	if err != nil {
		return ""
	}
	q := v.r.URL.Query()
	q.Del("done")
	q.Set("cursor", after)
	return tenantConsoleBack(v.r) + "?" + q.Encode()
}

// Fields of forms.

func (v tenantConsoleView) id() string   { return v.r.PathValue("id") }
func (v tenantConsoleView) etag() string { return v.r.PostFormValue("etag") }
func (v tenantConsoleView) text(field string) string {
	return strings.TrimSpace(v.r.PostFormValue(field))
}
func (v tenantConsoleView) checked(field string) bool { return v.r.PostFormValue(field) != "" }

// given is a text field; nil if it is empty.
func (v tenantConsoleView) given(field string) *string {
	if s := v.text(field); s != "" {
		return &s
	}
	return nil
}

// words are the parts of a field: one per line, or with spaces.
func (v tenantConsoleView) words(field string) *[]string {
	out := strings.Fields(v.r.PostFormValue(field))
	return &out
}

// orNull is a field whose empty value clears a setting.
func (v tenantConsoleView) orNull(field string) nullable.Nullable[string] {
	if s := v.text(field); s != "" {
		return nullable.NewNullableWithValue(s)
	}
	return nullable.NewNullNullable[string]()
}

// choices are the checked boxes of a field.
func choices[T ~string](v tenantConsoleView, field string) []T {
	out := []T{}
	for _, s := range v.r.PostForm[field] {
		out = append(out, T(s))
	}
	return out
}
