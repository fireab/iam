package policy

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

// FieldError is one invalid setting: Field is its path in the document
// (e.g. "tokens.access_token_ttl"; empty for the document itself).
type FieldError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

// ValidationError lists every invalid setting of a document. The
// Management API (M5) returns Fields as its field-level errors.
type ValidationError struct {
	Fields []FieldError
	// Reason is ErrLooser or ErrConflict; nil: the document is invalid by
	// itself.
	Reason error
}

// Why a valid document cannot be saved.
var (
	// ErrLooser: a Client Policy setting is looser than the policy above it.
	ErrLooser = errors.New("policy: looser than the policy above it")
	// ErrConflict: a Tenant Policy contradicts a Client Policy.
	ErrConflict = errors.New("policy: conflicts with a client policy")
)

func (e *ValidationError) Unwrap() error { return e.Reason }

func (e *ValidationError) Error() string {
	parts := make([]string, len(e.Fields))
	for i, f := range e.Fields {
		if f.Field == "" {
			parts[i] = "policy " + f.Message
		} else {
			parts[i] = f.Field + " " + f.Message
		}
	}
	return "policy: invalid: " + strings.Join(parts, "; ")
}

func fieldErrors(fs ...FieldError) error { return &ValidationError{Fields: fs} }

type fieldList []FieldError

func (l *fieldList) add(field, format string, args ...any) {
	*l = append(*l, FieldError{Field: field, Message: fmt.Sprintf(format, args...)})
}

func (l fieldList) err() error { return l.because(nil) }

func (l fieldList) because(reason error) error {
	if len(l) == 0 {
		return nil
	}
	return &ValidationError{Fields: l, Reason: reason}
}

// Bounds of each setting. The ones marked "hard" are platform hard limits
// (docs/06 §3) that no Tenant or Client can change; the others keep values
// sane.
var (
	accessTTLLo, accessTTLHi = 5 * time.Minute, 15 * time.Minute // hard
	minPasswordLength        = 8                                 // hard
	maxPasswordLength        = 128
	idleLo, idleHi           = time.Minute, 24 * time.Hour
	absoluteLo, absoluteHi   = 5 * time.Minute, 30 * 24 * time.Hour
	refreshLo, refreshHi     = time.Hour, 365 * 24 * time.Hour
	maxAgeLo, maxAgeHi       = time.Minute, 30 * 24 * time.Hour
	linkTTLLo, linkTTLHi     = 15 * time.Minute, 7 * 24 * time.Hour
	maxRememberDays          = 90
	maxActiveMax             = 100
	maxResendPerDay          = 10
	maxDisplayName           = 100
	maxSMSBudget             = 100000
	countryPattern           = regexp.MustCompile(`^[A-Z]{2}$`)
	colorPattern             = regexp.MustCompile(`^#[0-9A-Fa-f]{6}$`)
	localePattern            = regexp.MustCompile(`^[a-z]{2,3}(-[A-Z]{2})?$`)
	assetPattern             = regexp.MustCompile(`^ast_[A-Za-z0-9_-]{1,60}$`)
)

// ValidateTenant checks a Tenant Policy as stored (only the settings it
// sets): every value in range, the platform hard limits, and the
// consistency of the policy it makes with the platform defaults.
func ValidateTenant(p Policy) error {
	var errs fieldList
	checkValues(p, &errs)
	if len(errs) == 0 {
		checkConsistent(Overlay(Defaults(), p), &errs)
	}
	return errs.err()
}

// ValidateClient checks a Client Policy (only the settings it sets)
// against above, the effective policy of the layers over it: the Tenant
// Policy and, for a Platform Client's per-Tenant row, its row for every
// Tenant (pass Defaults() for that row itself). Every value must be in
// range and no stricter-only setting may be looser than above: loosening
// is refused, not ignored (docs/06 §1).
func ValidateClient(p Policy, above Policy) error {
	var errs fieldList
	if p.Branding != nil {
		errs.add("branding", "is set by the Tenant Policy only")
	}
	if p.SMS != nil {
		errs.add("sms", "is set by the Tenant Policy only")
	}
	if p.Identifiers != nil && p.Identifiers.Required != nil {
		errs.add("identifiers.required", "is set by the Tenant Policy only")
	}
	checkValues(p, &errs)
	if len(errs) == 0 {
		var looser fieldList
		if checkStricter(p, above, &looser); len(looser) > 0 {
			return looser.because(ErrLooser)
		}
		combined := Combine(above, p)
		// Combine skips a default method outside the narrowed set; at save
		// time that is refused, not ignored.
		if o := p.Onboarding; o != nil && o.DefaultMethod != nil && !slices.Contains(combined.Onboarding.AllowedMethods, *o.DefaultMethod) {
			errs.add("onboarding.default_method", "must be one of the allowed methods (%s)", strings.Join(combined.Onboarding.AllowedMethods, ", "))
		}
		checkConsistent(combined, &errs)
	}
	return errs.err()
}

// checkValues checks each setting p sets on its own.
func checkValues(p Policy, errs *fieldList) {
	if p.Version != 0 && p.Version != SchemaVersion {
		errs.add("version", "must be %d", SchemaVersion)
	}
	if i := p.Identifiers; i != nil {
		checkSet(errs, "identifiers.required", i.Required, identifierKinds, true)
		checkSet(errs, "identifiers.allowed_for_login", i.AllowedForLogin, identifierKinds, true)
	}
	if pw := p.Password; pw != nil {
		if pw.MinLength != nil && (*pw.MinLength < minPasswordLength || *pw.MinLength > maxPasswordLength) {
			errs.add("password.min_length", "must be between %d and %d (platform minimum %d)", minPasswordLength, maxPasswordLength, minPasswordLength)
		}
		if pw.CheckBreached != nil && !*pw.CheckBreached {
			errs.add("password.check_breached", "is always true (platform hard limit)")
		}
	}
	if m := p.MFA; m != nil {
		if m.Required != nil && !slices.Contains(mfaLevels, *m.Required) {
			errs.add("mfa.required", "must be one of none, any, phishing_resistant")
		}
		checkSet(errs, "mfa.allowed_factors", m.AllowedFactors, mfaFactors, true)
		checkInt(errs, "mfa.remember_device_days", m.RememberDeviceDays, 0, maxRememberDays)
	}
	if s := p.Session; s != nil {
		checkDur(errs, "session.idle_timeout", s.IdleTimeout, idleLo, idleHi)
		checkDur(errs, "session.absolute_lifetime", s.AbsoluteLifetime, absoluteLo, absoluteHi)
		checkInt(errs, "session.max_active", s.MaxActive, 1, maxActiveMax)
		if s.OnLimit != nil && !slices.Contains(onLimitValues, *s.OnLimit) {
			errs.add("session.on_limit", "must be one of %s", strings.Join(onLimitValues, ", "))
		}
	}
	if t := p.Tokens; t != nil {
		if t.AccessTokenTTL != nil && (t.AccessTokenTTL.D() < accessTTLLo || t.AccessTokenTTL.D() > accessTTLHi) {
			errs.add("tokens.access_token_ttl", "must be between 5m and 15m (platform hard limit)")
		}
		checkDur(errs, "tokens.refresh_token_lifetime", t.RefreshTokenLifetime, refreshLo, refreshHi)
		checkDur(errs, "tokens.refresh_token_idle", t.RefreshTokenIdle, refreshLo, refreshHi)
	}
	if r := p.Reauth; r != nil {
		checkDur(errs, "reauth.max_age", r.MaxAge, maxAgeLo, maxAgeHi)
	}
	if o := p.Onboarding; o != nil {
		checkSet(errs, "onboarding.allowed_methods", o.AllowedMethods, onboardingMethod, true)
		if o.DefaultMethod != nil && !slices.Contains(onboardingMethod, *o.DefaultMethod) {
			errs.add("onboarding.default_method", "must be one of %s", strings.Join(onboardingMethod, ", "))
		}
		checkDur(errs, "onboarding.link_ttl", o.LinkTTL, linkTTLLo, linkTTLHi)
		checkInt(errs, "onboarding.resend_limit_per_day", o.ResendLimitPerDay, 0, maxResendPerDay)
	}
	if m := p.SMS; m != nil {
		checkCountries(errs, "sms.allowed_countries", m.AllowedCountries)
		checkInt(errs, "sms.daily_budget", m.DailyBudget, 0, maxSMSBudget)
	}
	if b := p.Branding; b != nil {
		if b.DisplayName != nil && (strings.TrimSpace(*b.DisplayName) == "" || len([]rune(*b.DisplayName)) > maxDisplayName) {
			errs.add("branding.display_name", "must be 1 to %d characters", maxDisplayName)
		}
		checkPattern(errs, "branding.logo_asset_id", b.LogoAssetID, assetPattern, "an asset ID (ast_...)")
		checkColor(errs, "branding.primary_color", b.PrimaryColor)
		checkColor(errs, "branding.accent_color", b.AccentColor)
		checkPattern(errs, "branding.default_locale", b.DefaultLocale, localePattern, "a language tag like am or en-US")
	}
}

// checkConsistent checks the settings of a complete policy against each
// other.
func checkConsistent(p Policy, errs *fieldList) {
	if p.Session.IdleTimeout.D() > p.Session.AbsoluteLifetime.D() {
		errs.add("session.idle_timeout", "must not be longer than session.absolute_lifetime (%s)", p.Session.AbsoluteLifetime)
	}
	if p.Tokens.RefreshTokenIdle.D() > p.Tokens.RefreshTokenLifetime.D() {
		errs.add("tokens.refresh_token_idle", "must not be longer than tokens.refresh_token_lifetime (%s)", p.Tokens.RefreshTokenLifetime)
	}
	switch *p.MFA.Required {
	case MFAAny:
		if len(p.MFA.AllowedFactors) == 0 {
			errs.add("mfa.allowed_factors", "must allow a factor when mfa.required is any")
		}
	case MFAPhishingResistant:
		if !slices.Contains(p.MFA.AllowedFactors, "passkey") {
			errs.add("mfa.allowed_factors", "must allow passkey when mfa.required is phishing_resistant")
		}
	case MFANone:
	}
	if len(p.Identifiers.AllowedForLogin) == 0 {
		errs.add("identifiers.allowed_for_login", "must allow at least one Identifier")
	}
	if len(p.Onboarding.AllowedMethods) == 0 {
		errs.add("onboarding.allowed_methods", "must allow at least one method")
	} else if !slices.Contains(p.Onboarding.AllowedMethods, *p.Onboarding.DefaultMethod) {
		errs.add("onboarding.default_method", "must be one of onboarding.allowed_methods (%s)", strings.Join(p.Onboarding.AllowedMethods, ", "))
	}
}

// checkStricter refuses every setting of c that is looser than above.
func checkStricter(c, above Policy, errs *fieldList) {
	looser := func(field, have, limit string) {
		errs.add(field, "may only be stricter than the policy above it (%s), not %s", limit, have)
	}
	notSubset := func(field string, have, limit []string) {
		for _, v := range have {
			if !slices.Contains(limit, v) {
				errs.add(field, "may only narrow the policy above it (%s); %s is not allowed there", strings.Join(limit, ", "), v)
				return
			}
		}
	}
	if i := c.Identifiers; i != nil {
		notSubset("identifiers.allowed_for_login", i.AllowedForLogin, above.Identifiers.AllowedForLogin)
	}
	if pw := c.Password; pw != nil && pw.MinLength != nil && *pw.MinLength < *above.Password.MinLength {
		looser("password.min_length", fmt.Sprint(*pw.MinLength), fmt.Sprint(*above.Password.MinLength))
	}
	if m := c.MFA; m != nil {
		if m.Required != nil && levelRank(*m.Required) < levelRank(*above.MFA.Required) {
			looser("mfa.required", string(*m.Required), string(*above.MFA.Required))
		}
		notSubset("mfa.allowed_factors", m.AllowedFactors, above.MFA.AllowedFactors)
		if m.RememberDeviceDays != nil && *m.RememberDeviceDays > *above.MFA.RememberDeviceDays {
			looser("mfa.remember_device_days", fmt.Sprint(*m.RememberDeviceDays), fmt.Sprint(*above.MFA.RememberDeviceDays))
		}
	}
	durLooser := func(field string, have, limit *Duration) {
		if have != nil && limit != nil && have.D() > limit.D() {
			looser(field, have.String(), limit.String())
		}
	}
	if s := c.Session; s != nil {
		durLooser("session.idle_timeout", s.IdleTimeout, above.Session.IdleTimeout)
		durLooser("session.absolute_lifetime", s.AbsoluteLifetime, above.Session.AbsoluteLifetime)
		if s.MaxActive != nil && above.Session.MaxActive != nil && *s.MaxActive > *above.Session.MaxActive {
			looser("session.max_active", fmt.Sprint(*s.MaxActive), fmt.Sprint(*above.Session.MaxActive))
		}
		if s.OnLimit != nil && *s.OnLimit == OnLimitEvictOldest && *above.Session.OnLimit == OnLimitDenyNew {
			looser("session.on_limit", *s.OnLimit, *above.Session.OnLimit)
		}
	}
	if t := c.Tokens; t != nil {
		durLooser("tokens.access_token_ttl", t.AccessTokenTTL, above.Tokens.AccessTokenTTL)
		durLooser("tokens.refresh_token_lifetime", t.RefreshTokenLifetime, above.Tokens.RefreshTokenLifetime)
		durLooser("tokens.refresh_token_idle", t.RefreshTokenIdle, above.Tokens.RefreshTokenIdle)
	}
	if r := c.Reauth; r != nil {
		durLooser("reauth.max_age", r.MaxAge, above.Reauth.MaxAge)
	}
	if o := c.Onboarding; o != nil {
		notSubset("onboarding.allowed_methods", o.AllowedMethods, above.Onboarding.AllowedMethods)
		durLooser("onboarding.link_ttl", o.LinkTTL, above.Onboarding.LinkTTL)
		if o.ResendLimitPerDay != nil && *o.ResendLimitPerDay > *above.Onboarding.ResendLimitPerDay {
			looser("onboarding.resend_limit_per_day", fmt.Sprint(*o.ResendLimitPerDay), fmt.Sprint(*above.Onboarding.ResendLimitPerDay))
		}
	}
}

func levelRank(l MFALevel) int { return slices.Index(mfaLevels, l) }

func checkSet(errs *fieldList, field string, v, allowed []string, nonEmpty bool) {
	if v == nil {
		return
	}
	if nonEmpty && len(v) == 0 {
		errs.add(field, "must not be empty")
	}
	seen := map[string]bool{}
	for _, e := range v {
		if !slices.Contains(allowed, e) {
			errs.add(field, "may contain only %s, not %q", strings.Join(allowed, ", "), e)
			return
		}
		if seen[e] {
			errs.add(field, "lists %s twice", e)
			return
		}
		seen[e] = true
	}
}

func checkCountries(errs *fieldList, field string, v []string) {
	if v != nil && len(v) == 0 {
		errs.add(field, "must not be empty (sms.daily_budget 0 stops all SMS)")
	}
	for i, c := range v {
		if !countryPattern.MatchString(c) {
			errs.add(field, "must hold two-letter country codes such as ET, not %q", c)
			return
		}
		if slices.Contains(v[:i], c) {
			errs.add(field, "lists %s twice", c)
			return
		}
	}
}

func checkInt(errs *fieldList, field string, v *int, lo, hi int) {
	if v != nil && (*v < lo || *v > hi) {
		errs.add(field, "must be between %d and %d", lo, hi)
	}
}

func checkDur(errs *fieldList, field string, v *Duration, lo, hi time.Duration) {
	if v != nil && (v.D() < lo || v.D() > hi) {
		errs.add(field, "must be between %s and %s", Duration(lo), Duration(hi))
	}
}

func checkPattern(errs *fieldList, field string, v *string, re *regexp.Regexp, what string) {
	if v != nil && !re.MatchString(*v) {
		errs.add(field, "must be %s", what)
	}
}
