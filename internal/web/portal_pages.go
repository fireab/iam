package web

import (
	"errors"
	"html/template"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/account"
	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/mfa"
	"github.com/fireab/iam/internal/oidcprovider"
	"github.com/fireab/iam/internal/platformadmin"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/tenancy"
)

// The sections of the account portal.

const portalTime = "2006-01-02 15:04 UTC"

// postedCode is a one-time code as typed, without the spaces.
func postedCode(r *http.Request) string {
	return strings.Join(strings.Fields(r.PostFormValue("code")), "")
}

func (l *Login) showProfile(v portalView, errID string) {
	l.section(v, sectionProfile, errID, false, v.acc)
}

func (l *Login) profileSubmit(v portalView) {
	ctx := v.r.Context()
	name, locale := strings.TrimSpace(v.r.PostFormValue("name")), v.r.PostFormValue("locale")
	if len([]rune(name)) > 200 || (locale != "en" && locale != "am") {
		l.showProfile(v, "account.error.name")
		return
	}
	err := l.cfg.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		// The page shows both, and the last one to save them wins.
		_, err := identity.UpdateProfile(ctx, tx, v.c.AccountID, identity.ProfileChange{DisplayName: &name, Locale: &locale, Version: v.acc.Version}, v.c.Actor)
		return err
	})
	l.answer(v, err, sectionProfile, "profile", l.showProfile)
}

// identifiersData is the page of the email addresses, phones and username.
type identifiersData struct {
	Contacts []identity.Identifier
	Username *identity.Identifier
	Verify   *account.Verification // one waits for its code
}

func (l *Login) showIdentifiers(v portalView, errID string) { l.identifiersPage(v, errID, nil) }

func (l *Login) identifiersPage(v portalView, errID string, verify *account.Verification) {
	ctx := v.r.Context()
	n, err := l.cfg.Accounts.Needs(ctx, v.c)
	var all []identity.Identifier
	if err == nil {
		all, err = l.cfg.Accounts.Identifiers(ctx, v.c)
	}
	if err != nil {
		l.serverError(v.w, v.r, v.lc, "identifiers page", err)
		return
	}
	d := identifiersData{Verify: verify}
	for _, i := range all {
		if i.Kind == identity.KindUsername {
			d.Username = &i
		} else {
			d.Contacts = append(d.Contacts, i)
		}
	}
	l.section(v, sectionIdentifiers, errID, n.Any(), d)
}

func (l *Login) identifierAdd(v portalView) {
	kind := identity.KindEmail
	if v.r.PostFormValue("kind") == string(identity.KindPhone) {
		kind = identity.KindPhone
	}
	pending, err := l.cfg.Accounts.AddIdentifier(v.r.Context(), v.c, kind, v.r.PostFormValue("value"))
	if err != nil {
		l.refused(v, err, sectionIdentifiers, func(v portalView, errID string) {
			// Asked for again too soon: the code sent before still works.
			if before, berr := l.cfg.Accounts.Verification(v.r.Context(), v.c, v.r.PostFormValue("verification")); berr == nil {
				l.identifiersPage(v, errID, &before)
				return
			}
			l.showIdentifiers(v, errID)
		})
		return
	}
	l.identifiersPage(v, "", &pending)
}

func (l *Login) identifierVerify(v portalView) {
	ctx, id := v.r.Context(), v.r.PostFormValue("verification")
	_, err := l.cfg.Accounts.VerifyIdentifier(ctx, v.c, id, postedCode(v.r))
	l.answer(v, err, sectionIdentifiers, "identifier_added", func(v portalView, errID string) {
		if errors.Is(err, identity.ErrCodeInvalid) {
			if pending, perr := l.cfg.Accounts.Verification(ctx, v.c, id); perr == nil {
				l.identifiersPage(v, errID, &pending) // another try
				return
			}
		}
		l.showIdentifiers(v, errID)
	})
}

func (l *Login) identifierPrimary(v portalView) {
	_, err := l.cfg.Accounts.MakePrimary(v.r.Context(), v.c, v.formID())
	l.answer(v, err, sectionIdentifiers, "primary", l.showIdentifiers)
}

func (l *Login) identifierRemove(v portalView) {
	err := l.cfg.Accounts.RemoveIdentifier(v.r.Context(), v.c, v.formID())
	l.answer(v, err, sectionIdentifiers, "identifier_removed", l.showIdentifiers)
}

func (l *Login) usernameSubmit(v portalView) {
	_, err := l.cfg.Accounts.SetUsername(v.r.Context(), v.c, v.r.PostFormValue("username"))
	l.answer(v, err, sectionIdentifiers, "username", l.showIdentifiers)
}

// securityData is the page of the Credentials.
type securityData struct {
	Factors mfa.Factors
	// NoPassword: it cannot be changed until the second factor is passed.
	NoPassword bool
	MustChange bool
	Phones     []identity.Identifier // verified ones
	SMSPhone   string
	// AtConsole: a Platform Admin's passkeys are managed in the console.
	AtConsole bool
}

func (l *Login) showSecurity(v portalView, errID string) {
	ctx := v.r.Context()
	n, err := l.cfg.Accounts.Needs(ctx, v.c)
	var info identity.PasswordInfo
	if err == nil {
		if info, err = l.cfg.Passwords.Info(ctx, v.c.AccountID); errors.Is(err, identity.ErrNotFound) {
			err = nil // it signs in without one
		}
	}
	var all []identity.Identifier
	if err == nil {
		all, err = l.cfg.Accounts.Identifiers(ctx, v.c)
	}
	if err != nil {
		l.serverError(v.w, v.r, v.lc, "security page", err)
		return
	}
	d := securityData{Factors: n.Factors, NoPassword: n.Factor, MustChange: info.MustChange}
	switch err := l.cfg.Admin.MayChangePasskeys(ctx, v.c.AccountID); {
	case errors.Is(err, platformadmin.ErrIsAdmin):
		d.AtConsole = true
	case err != nil:
		l.serverError(v.w, v.r, v.lc, "security page", err)
		return
	}
	for _, i := range all {
		if i.Kind == identity.KindPhone && i.Verified() {
			d.Phones = append(d.Phones, i)
		}
		if i.ID == n.Factors.SMS {
			d.SMSPhone = i.Value
		}
	}
	p := l.page(v, "account.nav.security", errID)
	p.Section, p.Locked, p.Data = sectionSecurity, n.Any(), d
	p.Passkey = &passkeyForm{Action: portalPath + "/security/passkey", Options: portalPath + "/security" + passkeyOptionsSuffix, Button: p.T["passkey_create"]}
	l.show(v, "portal_security", p)
}

func (l *Login) passwordChange(v portalView) {
	next := v.r.PostFormValue("new_password")
	if next != v.r.PostFormValue("confirm_password") {
		l.showSecurity(v, "login.error.password_mismatch")
		return
	}
	err := l.cfg.Accounts.ChangePassword(v.r.Context(), v.c, v.r.PostFormValue("current_password"), next)
	l.answer(v, err, sectionSecurity, "password", l.showSecurity)
}

func (l *Login) totpBegin(v portalView) {
	e, err := l.cfg.Accounts.BeginTOTP(v.r.Context(), v.c, session.DeviceLabel(v.r.UserAgent()))
	if err != nil {
		l.refused(v, err, sectionSecurity, l.showSecurity)
		return
	}
	l.showTOTP(v, "", e)
}

func (l *Login) showTOTP(v portalView, errID string, e mfa.Enrollment) {
	qr, err := qrSVG(e.URI)
	if err != nil {
		l.serverError(v.w, v.r, v.lc, "qr code", err)
		return
	}
	p := l.page(v, "account.totp.add", errID)
	p.Section = sectionSecurity
	p.Data = totpForm{ID: e.ID.String(), Secret: e.Secret, QR: qr, URI: template.URL(e.URI)} // #nosec G203 -- otpauth URI built by mfa from a random secret
	l.show(v, "portal_enroll", p)
}

func (l *Login) totpConfirm(v portalView) {
	ctx, id := v.r.Context(), v.formID()
	done, err := l.cfg.Accounts.ConfirmTOTP(ctx, v.c, id, v.r.PostFormValue("code"))
	switch {
	case errors.Is(err, mfa.ErrInvalidCode):
		if e, perr := l.cfg.MFA.PendingTOTP(ctx, v.c.AccountID, id, v.name); perr == nil {
			l.showTOTP(v, "login.error.code", e)
			return
		}
		l.showSecurity(v, "account.error.gone")
	case err == nil && len(done.RecoveryCodes) > 0:
		l.showCodes(v, done.RecoveryCodes)
	default:
		l.answer(v, err, sectionSecurity, "totp", l.showSecurity)
	}
}

// showCodes shows new recovery codes, this once.
func (l *Login) showCodes(v portalView, codes []string) {
	p := l.page(v, "login.codes.title", "")
	p.Section, p.Data = sectionSecurity, codes
	l.show(v, "portal_codes", p)
}

func (l *Login) recoveryCodes(v portalView) {
	codes, err := l.cfg.Accounts.RegenerateRecoveryCodes(v.r.Context(), v.c)
	if err != nil {
		l.refused(v, err, sectionSecurity, l.showSecurity)
		return
	}
	l.showCodes(v, codes)
}

func (l *Login) totpRemove(v portalView) {
	l.answer(v, l.cfg.Accounts.RemoveTOTP(v.r.Context(), v.c, v.formID()), sectionSecurity, "factor_removed", l.showSecurity)
}

func (l *Login) passkeyBegin(v portalView) {
	o, err := l.cfg.Accounts.BeginPasskey(v.r.Context(), v.c)
	if err != nil {
		l.refused(v, err, sectionSecurity, l.showSecurity)
		return
	}
	writeJSON(v.w, o)
}

func (l *Login) passkeyAdd(v portalView) {
	a := passkeyAnswer(v.r, "")
	_, err := l.cfg.Accounts.AddPasskey(v.r.Context(), v.c, a.ID, a.JSON, session.DeviceLabel(v.r.UserAgent()))
	l.answer(v, err, sectionSecurity, "passkey", l.showSecurity)
}

func (l *Login) passkeyRemove(v portalView) {
	l.answer(v, l.cfg.Accounts.RemovePasskey(v.r.Context(), v.c, v.formID()), sectionSecurity, "factor_removed", l.showSecurity)
}

func (l *Login) smsEnable(v portalView) {
	l.answer(v, l.cfg.Accounts.EnableSMS(v.r.Context(), v.c, v.formID()), sectionSecurity, "sms", l.showSecurity)
}

func (l *Login) smsDisable(v portalView) {
	l.answer(v, l.cfg.Accounts.DisableSMS(v.r.Context(), v.c), sectionSecurity, "factor_removed", l.showSecurity)
}

// sessionRow is one browser or device that is signed in.
type sessionRow struct {
	deviceOption
	Current bool
}

func (l *Login) showSessions(v portalView, errID string) {
	devices, err := l.cfg.Sessions.Devices(v.r.Context(), v.c.AccountID)
	if err != nil {
		l.serverError(v.w, v.r, v.lc, "sessions page", err)
		return
	}
	var rows []sessionRow
	for i, d := range deviceOptions(devices, msg(v.lc, "login.limit.unknown", nil)) {
		rows = append(rows, sessionRow{deviceOption: d, Current: devices[i].SessionID == v.c.SessionID})
	}
	l.section(v, sectionSessions, errID, false, rows)
}

func (l *Login) sessionEnd(v portalView) {
	id := v.formID()
	err := l.cfg.Accounts.EndSession(v.r.Context(), v.c, id)
	if err == nil && id == v.c.SessionID {
		l.signedOut(v)
		return
	}
	l.answer(v, err, sectionSessions, "session", l.showSessions)
}

func (l *Login) sessionEndAll(v portalView) {
	if err := l.cfg.Accounts.SignOutEverywhere(v.r.Context(), v.c); err != nil {
		l.serverError(v.w, v.r, v.lc, "sign out everywhere", err)
		return
	}
	l.signedOut(v)
}

// tenantRow is a Tenant the Account belongs to or is invited to.
type tenantRow struct {
	tenancy.OwnMembership
	Invited, Active bool
}

func (l *Login) showTenants(v portalView, errID string) {
	all, err := l.cfg.Accounts.Memberships(v.r.Context(), v.c)
	var n account.Needs
	if err == nil {
		n, err = l.cfg.Accounts.Needs(v.r.Context(), v.c)
	}
	if err != nil {
		l.serverError(v.w, v.r, v.lc, "tenants page", err)
		return
	}
	member := false
	rows := make([]tenantRow, len(all))
	for i, m := range all {
		rows[i] = tenantRow{OwnMembership: m, Active: m.Status == tenancy.MembershipActive,
			Invited: m.Status == tenancy.MembershipPending && m.InvitationID != uuid.Nil}
		member = member || rows[i].Active
	}
	l.section(v, sectionTenants, errID, member && n.Any(), rows) // only leaving needs it
}

func (l *Login) tenantAnswer(v portalView) {
	ctx := v.r.Context()
	if v.r.PostFormValue("decision") == "accept" {
		_, err := l.cfg.Invitations.Accept(ctx, v.formID(), v.c.AccountID, v.c.Actor)
		l.answer(v, err, sectionTenants, "accepted", l.showTenants)
		return
	}
	l.answer(v, l.cfg.Invitations.Decline(ctx, v.formID(), v.c.AccountID, v.c.Actor), sectionTenants, "declined", l.showTenants)
}

func (l *Login) tenantLeave(v portalView) {
	l.answer(v, l.cfg.Accounts.Leave(v.r.Context(), v.c, v.formID()), sectionTenants, "left", l.showTenants)
}

// consentRow is what the Account agreed that a Third-party Client may have in
// a Tenant, worded as on the Consent page.
type consentRow struct {
	Client, Tenant, Since string
	ClientID, TenantID    uuid.UUID
	Scopes                []string
}

func (l *Login) showConsents(v portalView, errID string) {
	all, err := l.cfg.Accounts.Consents(v.r.Context(), v.c)
	if err != nil {
		l.serverError(v.w, v.r, v.lc, "consents page", err)
		return
	}
	rows := make([]consentRow, len(all))
	for i, c := range all {
		rows[i] = consentRow{Client: c.ClientName, Tenant: c.TenantName, ClientID: c.Key.ClientID, TenantID: c.Key.TenantID,
			Since: msg(v.lc, "account.consents.since", map[string]string{"Date": c.GrantedAt.UTC().Format(portalTime)})}
		for _, sc := range c.Scopes {
			rows[i].Scopes = append(rows[i].Scopes, scopeText(v.lc, oidcprovider.ConsentScope(sc)))
		}
	}
	l.section(v, sectionConsents, errID, false, rows)
}

func (l *Login) consentWithdraw(v portalView) {
	err := l.cfg.Accounts.WithdrawConsent(v.r.Context(), v.c, v.idIn("tenant"), v.idIn("client"))
	l.answer(v, err, sectionConsents, "consent", l.showConsents)
}

// activityRow is one event of the Account's activity.
type activityRow struct {
	At, What, Tenant, Device, IP string
	Failed, ByOther              bool
}

type activityData struct {
	Rows []activityRow
	Next string // cursor
}

const activityPageSize = 30

func (l *Login) showActivity(v portalView, errID string) {
	var before audit.Position
	if c := v.r.URL.Query().Get("before"); c != "" {
		var err error
		if before, err = audit.ParseCursor(c); err != nil {
			errID = "account.error.gone"
		}
	}
	a, err := l.cfg.Accounts.Activity(v.r.Context(), v.c, before, activityPageSize)
	if err != nil {
		l.serverError(v.w, v.r, v.lc, "activity page", err)
		return
	}
	var d activityData
	if a.Next != nil {
		d.Next = a.Next.Cursor()
	}
	for _, e := range a.Entries {
		row := activityRow{At: e.OccurredAt.UTC().Format(portalTime), What: msg(v.lc, "activity."+e.Action, nil),
			Failed: e.Result != audit.Success && e.Action != actionLoginFailed, ByOther: !v.c.ByCaller(e)}
		if e.TenantID != nil {
			row.Tenant = a.Tenants[*e.TenantID].Name
		}
		if !row.ByOther {
			row.Device = session.DeviceLabel(e.UserAgent)
			if e.IP != nil {
				row.IP = e.IP.String()
			}
		}
		d.Rows = append(d.Rows, row)
	}
	l.section(v, sectionActivity, errID, false, d)
}

func (l *Login) showDelete(v portalView, errID string) {
	n, err := l.cfg.Accounts.Needs(v.r.Context(), v.c)
	if err != nil {
		l.serverError(v.w, v.r, v.lc, "delete page", err)
		return
	}
	l.section(v, sectionDelete, errID, n.Any(), nil)
}

func (l *Login) deleteSubmit(v portalView) {
	purge, err := l.cfg.Accounts.Delete(v.r.Context(), v.c)
	if err != nil {
		l.refused(v, err, sectionDelete, l.showDelete)
		return
	}
	http.SetCookie(v.w, session.ClearCookie())
	p := l.page(v, "account.deleted.title", "")
	p.Card, p.Data = true, msg(v.lc, "account.deleted.body", map[string]string{"Date": purge.UTC().Format("2006-01-02")})
	l.show(v, "portal_deleted", p)
}
