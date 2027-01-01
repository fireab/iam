package web

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/google/uuid"

	"github.com/fireab/iam/internal/branding"
	"github.com/fireab/iam/internal/locale"
)

// PlatformCSRF is APICSRF for the /platform endpoints and the console's session.
func (l *Login) PlatformCSRF(r *http.Request, sessionID uuid.UUID) string {
	c, err := r.Cookie(csrfCookie)
	if err != nil {
		return ""
	}
	return l.csrfToken(c.Value, consoleCSRF(sessionID))
}

// APICSRF is the X-CSRF-Token of the /me endpoints for a browser, as the
// account portal's pages will carry it (M6).
func (l *Login) APICSRF(r *http.Request, sessionID uuid.UUID) string {
	c, err := r.Cookie(csrfCookie)
	if err != nil {
		return ""
	}
	return l.csrfToken(c.Value, apiCSRF(sessionID))
}

// MissingTenantConsoleTexts are the texts the Tenant console builds the ID of
// that a language does not have.
func MissingTenantConsoleTexts() []string {
	var ids []string
	add := func(prefix string, names ...string) {
		for _, n := range names {
			ids = append(ids, "console."+prefix+n)
		}
	}
	add("nav.", tenantNav...)
	add("done.", tenantConsoleDone...)
	add("status.", "active", "pending", "suspended", "disabled", "off", "expired", "delivered", "failed")
	add("blocked.", "mfa_enroll", "verify_identifier", "login_identifier", "change_password", "unsupported")
	add("attributes.type.", "string", "number", "bool", "enum", "date")
	add("claims.source.", "attribute", "profile", "roles", "permissions", "static")
	add("error.", "not_found", "validation_failed", "invalid_request", "precondition_failed", "own_membership", "already_member", "onboarding_method_not_allowed",
		"password_refused", "role_not_assignable", "resend_limit_reached", "invalid_state", "already_exists", "in_use", "not_owner", "claim_reserved", "policy_invalid",
		"policy_looser", "policy_conflict", "url_not_allowed", "limit_reached", "keys", "logo", "template_invalid", "cannot_send", "rate_limited")
	for _, k := range branding.TemplateKinds {
		add("message.kind.", string(k))
	}
	add("message.channel.", "email", "sms")
	add("message.locale.", locale.All...)
	add("branding.", "primary_color", "accent_color")
	for _, d := range faultDetails {
		add("detail.", d.name)
	}
	add("detail.", "client")
	for _, g := range policyGroups {
		add("policy.group.", g.Name)
		for _, s := range g.Settings {
			add("policy.", s.Path)
			add("policy.option.", s.Options...)
		}
	}
	var out []string
	for _, lang := range locale.All {
		raw, err := localeFS.ReadFile("locales/active." + lang + ".json")
		texts := map[string]string{}
		if err == nil {
			err = json.Unmarshal(raw, &texts)
		}
		if err != nil {
			return []string{err.Error()}
		}
		for _, id := range ids {
			if strings.TrimSpace(texts[id]) == "" {
				out = append(out, lang+": "+id)
			}
		}
	}
	return out
}

// TemplateTexts are the names templates know the login pages' texts by.
func TemplateTexts() map[string]string { return texts }
