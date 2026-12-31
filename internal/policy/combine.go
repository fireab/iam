package policy

import (
	"slices"
)

// Overlay returns base with every setting p sets replacing base's: how a
// stored Tenant Policy applies on top of the platform defaults. A Tenant
// may loosen a default within the platform hard limits, which Validate
// enforces. base must be complete (Defaults()).
func Overlay(base, p Policy) Policy {
	out := clone(base)
	if i := p.Identifiers; i != nil {
		set(&out.Identifiers.Required, i.Required)
		set(&out.Identifiers.AllowedForLogin, i.AllowedForLogin)
	}
	if pw := p.Password; pw != nil {
		setPtr(&out.Password.MinLength, pw.MinLength)
		setPtr(&out.Password.CheckBreached, pw.CheckBreached)
	}
	if m := p.MFA; m != nil {
		setPtr(&out.MFA.Required, m.Required)
		set(&out.MFA.AllowedFactors, m.AllowedFactors)
		setPtr(&out.MFA.RememberDeviceDays, m.RememberDeviceDays)
	}
	if s := p.Session; s != nil {
		setPtr(&out.Session.IdleTimeout, s.IdleTimeout)
		setPtr(&out.Session.AbsoluteLifetime, s.AbsoluteLifetime)
		setPtr(&out.Session.MaxActive, s.MaxActive)
		setPtr(&out.Session.OnLimit, s.OnLimit)
	}
	if t := p.Tokens; t != nil {
		setPtr(&out.Tokens.AccessTokenTTL, t.AccessTokenTTL)
		setPtr(&out.Tokens.RefreshTokenLifetime, t.RefreshTokenLifetime)
		setPtr(&out.Tokens.RefreshTokenIdle, t.RefreshTokenIdle)
	}
	if r := p.Reauth; r != nil {
		setPtr(&out.Reauth.MaxAge, r.MaxAge)
	}
	if o := p.Onboarding; o != nil {
		set(&out.Onboarding.AllowedMethods, o.AllowedMethods)
		setPtr(&out.Onboarding.DefaultMethod, o.DefaultMethod)
		setPtr(&out.Onboarding.LinkTTL, o.LinkTTL)
		setPtr(&out.Onboarding.ResendLimitPerDay, o.ResendLimitPerDay)
	}
	if m := p.SMS; m != nil {
		set(&out.SMS.AllowedCountries, m.AllowedCountries)
		setPtr(&out.SMS.DailyBudget, m.DailyBudget)
	}
	if b := p.Branding; b != nil {
		setPtr(&out.Branding.DisplayName, b.DisplayName)
		setPtr(&out.Branding.LogoAssetID, b.LogoAssetID)
		setPtr(&out.Branding.PrimaryColor, b.PrimaryColor)
		setPtr(&out.Branding.AccentColor, b.AccentColor)
		setPtr(&out.Branding.DefaultLocale, b.DefaultLocale)
	}
	return out
}

// Combine returns the stricter of base (complete) and the Client Policy c
// for every setting c sets (docs/06 §1): numbers take the minimum
// (lifetimes, limits) or the maximum (password length), sets intersect,
// requirements take the stronger one (mfa.required, check_breached,
// on_limit). Branding, sms and identifiers.required come from base only.
//
// Combine never loosens base, even when c would (ValidateClient refuses
// that at save time; a Tenant Policy tightened later can leave an older
// Client Policy looser, and the stricter Tenant value then wins).
func Combine(base, c Policy) Policy {
	out := clone(base)
	if i := c.Identifiers; i != nil {
		intersect(&out.Identifiers.AllowedForLogin, i.AllowedForLogin)
	}
	if pw := c.Password; pw != nil {
		maxInt(&out.Password.MinLength, pw.MinLength)
		if pw.CheckBreached != nil && *pw.CheckBreached {
			out.Password.CheckBreached = ptr(true)
		}
	}
	if m := c.MFA; m != nil {
		if m.Required != nil && levelRank(*m.Required) > levelRank(*out.MFA.Required) {
			out.MFA.Required = ptr(*m.Required)
		}
		intersect(&out.MFA.AllowedFactors, m.AllowedFactors)
		minInt(&out.MFA.RememberDeviceDays, m.RememberDeviceDays)
	}
	if s := c.Session; s != nil {
		minDur(&out.Session.IdleTimeout, s.IdleTimeout)
		minDur(&out.Session.AbsoluteLifetime, s.AbsoluteLifetime)
		minInt(&out.Session.MaxActive, s.MaxActive)
		if s.OnLimit != nil && *s.OnLimit == OnLimitDenyNew {
			out.Session.OnLimit = ptr(OnLimitDenyNew)
		}
	}
	if t := c.Tokens; t != nil {
		minDur(&out.Tokens.AccessTokenTTL, t.AccessTokenTTL)
		minDur(&out.Tokens.RefreshTokenLifetime, t.RefreshTokenLifetime)
		minDur(&out.Tokens.RefreshTokenIdle, t.RefreshTokenIdle)
	}
	if r := c.Reauth; r != nil {
		minDur(&out.Reauth.MaxAge, r.MaxAge)
	}
	if o := c.Onboarding; o != nil {
		intersect(&out.Onboarding.AllowedMethods, o.AllowedMethods)
		if o.DefaultMethod != nil && slices.Contains(out.Onboarding.AllowedMethods, *o.DefaultMethod) {
			out.Onboarding.DefaultMethod = ptr(*o.DefaultMethod)
		}
		minDur(&out.Onboarding.LinkTTL, o.LinkTTL)
		minInt(&out.Onboarding.ResendLimitPerDay, o.ResendLimitPerDay)
	}
	// The default onboarding method must stay allowed after narrowing.
	if a := out.Onboarding.AllowedMethods; len(a) > 0 && !slices.Contains(a, *out.Onboarding.DefaultMethod) {
		out.Onboarding.DefaultMethod = ptr(a[0])
	}
	return out
}

// clone copies a policy's sections and lists, so changing a result never
// changes its inputs (Defaults() and cached values). Leaf pointers are
// shared: nothing in this package writes through them.
func clone(p Policy) Policy {
	out := p
	cp := func(s []string) []string {
		if s == nil {
			return nil
		}
		return slices.Clone(s)
	}
	if p.Identifiers != nil {
		out.Identifiers = &Identifiers{Required: cp(p.Identifiers.Required), AllowedForLogin: cp(p.Identifiers.AllowedForLogin)}
	}
	if p.Password != nil {
		out.Password = ptr(*p.Password)
	}
	if p.MFA != nil {
		m := *p.MFA
		m.AllowedFactors = cp(m.AllowedFactors)
		out.MFA = &m
	}
	if p.Session != nil {
		out.Session = ptr(*p.Session)
	}
	if p.Tokens != nil {
		out.Tokens = ptr(*p.Tokens)
	}
	if p.Reauth != nil {
		out.Reauth = ptr(*p.Reauth)
	}
	if p.Onboarding != nil {
		o := *p.Onboarding
		o.AllowedMethods = cp(o.AllowedMethods)
		out.Onboarding = &o
	}
	if p.SMS != nil {
		out.SMS = &SMS{AllowedCountries: cp(p.SMS.AllowedCountries), DailyBudget: p.SMS.DailyBudget}
	}
	if p.Branding != nil {
		out.Branding = ptr(*p.Branding)
	}
	return out
}

func set(dst *[]string, v []string) {
	if v != nil {
		*dst = slices.Clone(v)
	}
}

func setPtr[T any](dst **T, v *T) {
	if v != nil {
		*dst = ptr(*v)
	}
}

// intersect keeps the elements of *dst that v also has, in *dst's order.
func intersect(dst *[]string, v []string) {
	if v == nil {
		return
	}
	out := []string{}
	for _, e := range *dst {
		if slices.Contains(v, e) {
			out = append(out, e)
		}
	}
	*dst = out
}

// minInt and minDur keep the smaller value; nil in *dst means "no limit".
func minInt(dst **int, v *int) {
	if v != nil && (*dst == nil || *v < **dst) {
		*dst = ptr(*v)
	}
}

func maxInt(dst **int, v *int) {
	if v != nil && (*dst == nil || *v > **dst) {
		*dst = ptr(*v)
	}
}

func minDur(dst **Duration, v *Duration) {
	if v != nil && (*dst == nil || v.D() < (*dst).D()) {
		*dst = ptr(*v)
	}
}
