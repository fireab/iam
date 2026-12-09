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

// localizer picks the language: the Client's ui_locales first, then the
// browser's Accept-Language, then English. The Account's own locale is not
// used on the sign-in pages: before the password is checked, switching
// language for a known address would reveal that the Account exists.
func (l *Login) localizer(r *http.Request, uiLocales []string) *i18n.Localizer {
	langs := append(slices.Clone(uiLocales), r.Header.Get("Accept-Language"))
	return i18n.NewLocalizer(l.bundle, langs...)
}

// texts are the template's strings: template name → message ID.
var texts = map[string]string{
	"lang":              "lang",
	"title":             "login.title",
	"identifier_label":  "login.identifier.label",
	"continue":          "login.continue",
	"password_label":    "login.password.label",
	"submit":            "login.submit",
	"change_identifier": "login.change_identifier",
	"error_title":       "login.error.title",
	"tenant_title":      "login.tenant.title",
	"tenant_intro":      "login.tenant.intro",
	"logged_out_title":  "logout.title",
	"logged_out_body":   "logout.body",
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
