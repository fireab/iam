package web

import (
	"embed"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"

	"github.com/nicksnyder/go-i18n/v2/i18n"
	"golang.org/x/text/language"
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

// locales are the languages of the pages and the messages.
var locales = []string{"en", "am"}

// localizer picks the language: the Client's ui_locales first, then the
// browser's Accept-Language, then English. The Account's own locale is not
// used on the sign-in pages: before the password is checked, switching
// language for a known address would reveal that the Account exists.
func (l *Login) localizer(r *http.Request, uiLocales []string) *i18n.Localizer {
	langs := append(slices.Clone(uiLocales), r.Header.Get("Accept-Language"))
	return i18n.NewLocalizer(l.bundle, langs...)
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
