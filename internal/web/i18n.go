package web

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/nicksnyder/go-i18n/v2/i18n"
	"golang.org/x/text/language"

	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/locale"
	"github.com/fireab/iam/internal/policy"
)

//go:embed locales/*.json
var localeFS embed.FS

// newBundle loads every message file (English is the default language;
// Amharic is "am"). Every user-visible string comes from these files.
func newBundle() (*i18n.Bundle, error) {
	b := i18n.NewBundle(language.English)
	b.RegisterUnmarshalFunc("json", json.Unmarshal)
	entries, err := localeFS.ReadDir("locales")
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if _, err := b.LoadMessageFileFS(localeFS, "locales/"+e.Name()); err != nil {
			return nil, fmt.Errorf("web: messages %s: %w", e.Name(), err)
		}
	}
	return b, nil
}

// reader is what is known of who reads a page, besides the browser.
type reader struct {
	// account is the language the signed-in Account chose, if it did. It is
	// left out before the sign-in: switching language for a known address
	// would reveal that the Account exists.
	account   string
	uiLocales []string  // the Client's ui_locales
	tenant    uuid.UUID // whose default language comes after the browser's
}

// localizer picks the language of a page (docs/09): the Account's, then
// ui_locales, then the browser's Accept-Language, then the Tenant's default,
// then English.
func (l *Login) localizer(r *http.Request, who reader) *i18n.Localizer {
	langs := append([]string{who.account}, who.uiLocales...)
	langs = append(langs, r.Header.Get("Accept-Language"))
	if who.tenant != uuid.Nil && !slices.ContainsFunc(langs, offered) {
		// Before the others: the localizer would take a language near to one
		// of them over the Tenant's.
		langs = append([]string{l.tenantLocale(r.Context(), who.tenant)}, langs...)
	}
	return i18n.NewLocalizer(l.bundle, langs...)
}

// offered reports whether there are pages in a language of an Accept-Language
// value.
func offered(langs string) bool {
	tags, _, err := language.ParseAcceptLanguage(langs)
	return err == nil && slices.ContainsFunc(tags, locale.Supported)
}

// tenantLocale is the default language of a Tenant, "" without one. Like its
// branding, it is no reason to stop a sign-in.
func (l *Login) tenantLocale(ctx context.Context, tenantID uuid.UUID) string {
	var out string
	if err := l.cfg.Pool.InTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		st, err := policy.GetTenant(ctx, tx, tenantID)
		out = st.Policy.Locale()
		return err
	}); err != nil {
		slog.WarnContext(ctx, "tenant language", "tenant_id", tenantID, "err", err)
		return ""
	}
	return out
}

// accountLocale is the language an Account chose, "" if it did not.
func (l *Login) accountLocale(ctx context.Context, accountID uuid.UUID) string {
	var acc identity.Account
	if err := l.cfg.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		var err error
		acc, err = identity.GetAccount(ctx, tx, accountID)
		return err
	}); err != nil {
		slog.WarnContext(ctx, "account language", "account_id", accountID, "err", err)
	}
	return acc.Locale
}

// langOf is the language a localizer writes.
func langOf(lc *i18n.Localizer) string { return msg(lc, "lang", nil) }

// shownTime is a time on a page, "" for none.
func shownTime(lc *i18n.Localizer, t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return locale.Minute(langOf(lc), t)
}

// texts are the template's strings: template name → message ID.
var texts = map[string]string{ // #nosec G101 -- message IDs, not credentials
	"lang":               "lang",
	"title":              "login.title",
	"identifier_label":   "login.identifier.label",
	"contact_label":      "login.contact.label",
	"continue":           "login.continue",
	"password_label":     "login.password.label",
	"submit":             "login.submit",
	"change_identifier":  "login.change_identifier",
	"error_title":        "login.error.title",
	"tenant_title":       "login.tenant.title",
	"tenant_intro":       "login.tenant.intro",
	"consent_title":      "login.consent.title",
	"consent_allow":      "login.consent.allow",
	"consent_decline":    "login.consent.decline",
	"logged_out_title":   "logout.title",
	"logged_out_body":    "logout.body",
	"stepup_title":       "login.stepup.title",
	"reauth_title":       "login.reauth.title",
	"reauth_intro":       "login.reauth.intro",
	"mfa_title":          "login.mfa.title",
	"mfa_intro":          "login.mfa.intro",
	"code_label":         "login.mfa.code_label",
	"verify":             "login.mfa.verify",
	"recovery_summary":   "login.mfa.recovery_summary",
	"recovery_label":     "login.mfa.recovery_label",
	"enroll_title":       "login.enroll.title",
	"enroll_intro":       "login.enroll.intro",
	"enroll_manual":      "login.enroll.manual",
	"enroll_open_app":    "login.enroll.open_app",
	"codes_title":        "login.codes.title",
	"codes_intro":        "login.codes.intro",
	"codes_continue":     "login.codes.continue",
	"newpw_title":        "login.newpw.title",
	"newpw_current":      "login.newpw.current",
	"limit_title":        "login.limit.title",
	"limit_intro":        "login.limit.intro",
	"limit_last_seen":    "login.limit.last_seen",
	"limit_sign_out":     "login.limit.sign_out",
	"limit_unknown":      "login.limit.unknown",
	"newpw_label":        "login.newpw.label",
	"newpw_confirm":      "login.newpw.confirm",
	"newpw_submit":       "login.newpw.submit",
	"phone_label":        "login.phone.label",
	"email_label":        "login.email.label",
	"code_send":          "login.code.send",
	"code_known":         "login.code.known",
	"code_resend":        "login.code.resend",
	"code_restart":       "login.code.restart",
	"code_or_sms":        "login.code.or_sms",
	"enroll_sms_intro":   "login.enroll.sms_intro",
	"verify_phone_title": "login.verify.phone_title",
	"verify_email_title": "login.verify.email_title",
	"verify_phone_intro": "login.verify.phone_intro",
	"verify_email_intro": "login.verify.email_intro",
	"login_phone_intro":  "login.verify.phone_login",
	"login_email_intro":  "login.verify.email_login",
	"passkey_login":      "login.passkey.login",
	"passkey_use":        "login.passkey.use",
	"passkey_create":     "login.passkey.create",
	"passkey_enroll":     "login.passkey.enroll_intro",
	"passkey_prompt":     "login.passkey.prompt_intro",
	"passkey_or":         "login.passkey.or",
	"passkey_failed":     "login.passkey.failed",
	"passkey_missing":    "login.passkey.missing",
	"reset_link":         "login.reset.link",
	"reset_title":        "login.reset.title",
	"reset_intro":        "login.reset.intro",
	"reset_nothing":      "login.reset.nothing",
	"reset_done":         "login.reset.done",
	"reset_done_return":  "login.reset.done_return",
	"reset_back":         "login.reset.back",
	"invite_title":       "invite.title",
	"invite_roles":       "invite.roles",
	"invite_accept":      "invite.accept",
	"invite_decline":     "invite.decline",
	"invite_sign_in":     "invite.sign_in",
	"invite_activate":    "invite.activate",
	"invite_temporary":   "invite.temporary",
	"invite_submit":      "invite.submit",
	"invite_declined":    "invite.declined",
	"invite_app":         "invite.app",
	"invite_factor":      "invite.factor",
	"newpw_choose":       "invite.password",
}

// translate returns the template strings in the localizer's language.
func translate(lc *i18n.Localizer) map[string]string {
	out := make(map[string]string, len(texts))
	for k, id := range texts {
		out[k] = msg(lc, id, nil)
	}
	return out
}

// msg localizes one message; a missing translation falls back to English
// (go-i18n), a missing message to its ID so the gap is visible in tests.
func msg(lc *i18n.Localizer, id string, data map[string]string) string {
	s, err := lc.Localize(&i18n.LocalizeConfig{MessageID: id, TemplateData: data})
	if err != nil && s == "" {
		return id
	}
	return s
}
