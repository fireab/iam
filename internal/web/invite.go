package web

import (
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/nicksnyder/go-i18n/v2/i18n"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/onboarding"
	"github.com/fireab/iam/internal/platform/redis"
	"github.com/fireab/iam/internal/ratelimit"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/tenancy"
	"github.com/fireab/iam/internal/token"
)

// The page of an Invitation's link (docs/04 F8). Opening it changes nothing:
// mail scanners open links too. Its forms post below the link.
const (
	invitePattern  = onboarding.InvitePath + "{token}"
	inviteSignIn   = "/sign-in"
	inviteActivate = "/activate"
	inviteAnswer   = "/answer"
)

// inviteForm is what the page of an Invitation shows of it.
type inviteForm struct {
	Path      string // of the link
	Roles     []string
	Min       string // how long a password must be
	Temporary bool   // the temporary password is asked for
	Answers   bool   // it can be answered now
}

// inviteView is the page of an open Invitation being shown.
type inviteView struct {
	w     http.ResponseWriter
	r     *http.Request
	lc    *i18n.Localizer
	token string
	inv   tenancy.OpenedInvitation
	sess  *session.Session // the browser's IAM Session, if any
}

// signedIn reports whether the browser is signed in as the invited Account.
func (v inviteView) signedIn() bool { return v.sess != nil && v.sess.AccountID == v.inv.AccountID }

// pending reports whether the Account must be activated first.
func (v inviteView) pending() bool { return v.inv.AccountStatus == string(identity.StatusPending) }

func (v inviteView) path() string { return onboarding.InvitePath + v.token }

// actor is the invited Account, once it is known to be the one acting.
func (v inviteView) actor() audit.Actor {
	a := requestActor(v.r)
	a.ID = &v.inv.AccountID
	return a
}

// inviteCSRF is what the token of the page's forms is bound to.
func inviteCSRF(linkToken string) string { return "invite:" + linkToken }

// openInvite loads the Invitation of the link, or answers with one page for
// every link that does not work: used, replaced, cancelled, expired or never
// made.
func (l *Login) openInvite(w http.ResponseWriter, r *http.Request) (inviteView, bool) {
	v := inviteView{w: w, r: r, lc: l.localizer(r, reader{}), token: r.PathValue("token")}
	ctx := r.Context()
	inv, err := l.cfg.Invitations.Open(ctx, v.token)
	switch {
	case errors.Is(err, tenancy.ErrInvitationClosed):
		// Once an hour, so opening it again and again does not fill the log.
		if l.cfg.Limits.Limiter.Allow(ctx, redis.RateLimitIdentifier, "audit", "invitation:"+inv.ID.String(), ratelimit.Rule{Limit: 1, Window: time.Hour}).Allowed {
			if err := l.cfg.Invitations.RecordExpiredLink(ctx, inv.TenantID, inv.ID, requestActor(r)); err != nil {
				slog.ErrorContext(ctx, "record expired invitation", "err", err)
			}
		}
		l.inviteClosed(v)
		return v, false
	case errors.Is(err, tenancy.ErrInvitationNotFound):
		l.inviteClosed(v)
		return v, false
	case err != nil:
		l.serverError(w, r, v.lc, "open invitation", err)
		return v, false
	}
	v.inv = inv
	v.lc = l.localizer(r, reader{tenant: inv.TenantID})
	if !v.pending() && inv.AccountStatus != string(identity.StatusActive) {
		l.inviteClosed(v) // disabled, or being deleted
		return v, false
	}
	sess, err := l.RequestSession(r)
	switch {
	case err == nil:
		v.sess = &sess
		v.lc = l.localizer(r, reader{account: l.accountLocale(ctx, sess.AccountID), tenant: inv.TenantID})
	case !errors.Is(err, session.ErrNotFound):
		l.serverError(w, r, v.lc, "invitation session", err)
		return v, false
	}
	return v, true
}

func (l *Login) inviteClosed(v inviteView) {
	l.fail(v.w, http.StatusGone, v.lc, "invite.error.closed")
}

// postedInvite is openInvite for a form of the page.
func (l *Login) postedInvite(w http.ResponseWriter, r *http.Request) (inviteView, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		l.fail(w, http.StatusBadRequest, l.localizer(r, reader{}), "login.error.forbidden")
		return inviteView{}, false
	}
	if !l.checkedForm(w, r, l.localizer(r, reader{}), inviteCSRF(r.PathValue("token"))) {
		return inviteView{}, false
	}
	return l.openInvite(w, r)
}

func (l *Login) invitePage(w http.ResponseWriter, r *http.Request) {
	if v, ok := l.openInvite(w, r); ok {
		l.showInvite(v, "")
	}
}

// showInvite shows the Invitation with what must happen next: activate the
// Account, sign in to it, or answer. A new person can decline without
// activating: there is no Account of theirs to protect yet.
func (l *Login) showInvite(v inviteView, errID string) {
	t := translate(v.lc)
	p := page{Title: t["invite_title"], T: t, Brand: l.brandOf(v.r.Context(), v.inv.TenantID), Step: "answer", Intro: l.inviteIntro(v), Email: v.inv.Identifier,
		CanReset: l.cfg.Recovery.Available(),
		CSRF:     l.csrfToken(l.csrfCookieValue(v.w, v.r), inviteCSRF(v.token)),
		Invite:   &inviteForm{Path: v.path(), Temporary: v.inv.AsksTemporary, Answers: v.signedIn() || v.pending()}}
	for _, r := range v.inv.Roles {
		p.Invite.Roles = append(p.Invite.Roles, r.Name)
	}
	switch {
	case v.signedIn():
	case v.pending():
		p.Step = "activate"
		rules, err := l.cfg.Invitations.Rules(v.r.Context(), v.inv.TenantID)
		if err != nil {
			l.serverError(v.w, v.r, v.lc, "invitation rules", err)
			return
		}
		p.Invite.Min = msg(v.lc, "invite.min", map[string]string{"Min": strconv.Itoa(rules.MinPassword)})
	default:
		p.Step = "sign_in"
	}
	if v.sess != nil && !v.signedIn() {
		current, err := l.accountName(v.r.Context(), v.sess.AccountID)
		if err != nil {
			l.serverError(v.w, v.r, v.lc, "invitation account", err)
			return
		}
		p.Reason = msg(v.lc, "invite.other", map[string]string{"Current": current, "Invited": v.inv.Identifier})
	}
	status := http.StatusOK
	if errID != "" {
		p.Error, status = msg(v.lc, errID, nil), http.StatusUnprocessableEntity
	}
	l.render(v.w, status, "invite", p)
}

func (l *Login) inviteIntro(v inviteView) string {
	if v.inv.Inviter == "" {
		return msg(v.lc, "invite.to", map[string]string{"Tenant": v.inv.TenantName})
	}
	return msg(v.lc, "invite.by", map[string]string{"Inviter": v.inv.Inviter, "Tenant": v.inv.TenantName})
}

// inviteSignInSubmit signs in to the invited Account with its password. A
// second factor is asked for when the user enters a Tenant that wants one.
func (l *Login) inviteSignInSubmit(w http.ResponseWriter, r *http.Request) {
	v, ok := l.postedInvite(w, r)
	if !ok {
		return
	}
	if v.pending() {
		l.toInvite(v)
		return
	}
	c, answered := l.checkPassword(w, r, v.lc, v.inv.Identifier, atInvitation)
	switch {
	case answered:
	case !c.ok:
		l.showInvite(v, "login.error.credentials")
	case c.account != v.inv.AccountID:
		l.inviteClosed(v) // the Identifier moved to another Account
	default:
		l.inviteSession(v, c.auth)
	}
}

// inviteActivateSubmit sets the first password of a new Account and signs it
// in. The temporary password, where the Tenant gave one, is asked for and
// replaced.
func (l *Login) inviteActivateSubmit(w http.ResponseWriter, r *http.Request) {
	v, ok := l.postedInvite(w, r)
	if !ok {
		return
	}
	if !v.pending() {
		l.toInvite(v)
		return
	}
	password := r.PostFormValue("new_password")
	if password != r.PostFormValue("confirm_password") {
		l.showInvite(v, "login.error.password_mismatch")
		return
	}
	ctx := r.Context()
	if v.inv.AsksTemporary && !l.passwordAttempt(w, r, v.lc, v.inv.Identifier, atInvitation) {
		return
	}
	err := l.cfg.Invitations.Activate(ctx, v.inv, password, r.PostFormValue("temporary_password"), v.actor())
	// Only what comes after the check of the temporary password clears the
	// count of wrong ones; a new password that is too short comes before it.
	if v.inv.AsksTemporary && (err == nil || errors.Is(err, identity.ErrPasswordReused) || errors.Is(err, identity.ErrPasswordBreached)) {
		l.cfg.Limits.Limiter.Succeeded(ctx, l.pseudonym(v.inv.Identifier))
	}
	switch {
	case err == nil:
		l.inviteSession(v, primaryAuth{kind: onboarding.KindOf(v.inv.Channel), amr: token.AMRPassword, hold: func(pgx.Tx) error { return nil }})
	case onboarding.Closed(err):
		l.toInvite(v) // which shows what it is now
	case errors.Is(err, identity.ErrWrongPassword):
		l.recordFailure(ctx, v.actor(), &v.inv.AccountID, atInvitation, "bad_credentials")
		l.showInvite(v, "invite.error.temporary")
	case errors.Is(err, identity.ErrPasswordReused):
		l.showInvite(v, "invite.error.reused")
	case passwordRefused(err) != "":
		l.showInvite(v, passwordRefused(err))
	case errors.Is(err, identity.ErrHasherBusy):
		l.fail(w, http.StatusServiceUnavailable, v.lc, "login.error.busy")
	default:
		l.serverError(w, r, v.lc, "activate account", err)
	}
}

// inviteSession signs the browser in to the invited Account and shows the
// Invitation again, to be answered.
func (l *Login) inviteSession(v inviteView, auth primaryAuth) {
	err := l.openSession(v.w, v.r, v.inv.AccountID, auth, atInvitation)
	switch {
	case signInGone(err):
		l.inviteClosed(v)
	case err != nil:
		l.serverError(v.w, v.r, v.lc, "create session", err)
	default:
		l.toInvite(v)
	}
}

// toInvite sends the browser to the link again, for its next step.
func (l *Login) toInvite(v inviteView) { seeOther(v.w, v.r, l.origin+v.path()) }

// inviteAnswerSubmit accepts or declines.
func (l *Login) inviteAnswerSubmit(w http.ResponseWriter, r *http.Request) {
	v, ok := l.postedInvite(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	t := translate(v.lc)
	p := page{Title: t["invite_title"], T: t, Brand: l.brandOf(ctx, v.inv.TenantID)}
	var err error
	switch decision := r.PostFormValue("decision"); {
	case decision == "accept" && v.signedIn():
		var rules onboarding.Rules
		if rules, err = l.cfg.Invitations.Rules(ctx, v.inv.TenantID); err != nil {
			break
		}
		if _, err = l.cfg.Invitations.Accept(ctx, v.inv.ID, v.inv.AccountID, v.actor()); err != nil {
			break
		}
		p.Step, p.Intro = "accepted", msg(v.lc, "invite.accepted", map[string]string{"Tenant": v.inv.TenantName})
		if rules.SecondFactor {
			p.Reason = t["invite_factor"]
		}
	case decision == "decline" && (v.signedIn() || v.pending()):
		err = l.cfg.Invitations.Decline(ctx, v.inv.ID, v.inv.AccountID, v.actor())
		p.Step, p.Intro = "declined", t["invite_declined"]
	default:
		l.toInvite(v)
		return
	}
	switch {
	case onboarding.Closed(err):
		l.inviteClosed(v)
	case err != nil:
		l.serverError(w, r, v.lc, "answer invitation", err)
	default:
		l.render(w, http.StatusOK, "invite", p)
	}
}
