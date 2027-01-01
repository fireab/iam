package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// SchemaVersion is the version of the policy document (docs/06 §2) this
// code reads and writes; schema/*.v1.json describe it.
const SchemaVersion = 1

// Policy is a Tenant Policy, a Client Policy or an effective policy
// (docs/06 §2). Every field is a pointer or a slice so that a stored
// document can leave it out: nil means "not set here" (the layer above
// decides). An effective policy has every field set except the ones whose
// absence means "no limit" (session.max_active, reauth.max_age).
type Policy struct {
	Version     int          `json:"version,omitempty"`
	Identifiers *Identifiers `json:"identifiers,omitempty"`
	Password    *Password    `json:"password,omitempty"`
	MFA         *MFA         `json:"mfa,omitempty"`
	Session     *Session     `json:"session,omitempty"`
	Tokens      *Tokens      `json:"tokens,omitempty"`
	Reauth      *Reauth      `json:"reauth,omitempty"`
	Onboarding  *Onboarding  `json:"onboarding,omitempty"`
	SMS         *SMS         `json:"sms,omitempty"`      // Tenant Policy only
	Branding    *Branding    `json:"branding,omitempty"` // Tenant Policy only
}

// Identifiers says which Identifiers an Account needs and which sign in.
type Identifiers struct {
	Required        []string `json:"required,omitempty"` // Tenant Policy only
	AllowedForLogin []string `json:"allowed_for_login,omitempty"`
}

// Password rules. check_breached is a platform hard limit: always true.
type Password struct {
	MinLength     *int  `json:"min_length,omitempty"`
	CheckBreached *bool `json:"check_breached,omitempty"`
}

// MFALevel is how strong the second factor must be.
type MFALevel string

// The MFA levels, weakest first.
const (
	MFANone              MFALevel = "none"
	MFAAny               MFALevel = "any"
	MFAPhishingResistant MFALevel = "phishing_resistant"
)

// MFA rules.
type MFA struct {
	Required           *MFALevel `json:"required,omitempty"`
	AllowedFactors     []string  `json:"allowed_factors,omitempty"`
	RememberDeviceDays *int      `json:"remember_device_days,omitempty"`
}

// Session rules for the IAM Session and the number of active ones.
type Session struct {
	IdleTimeout      *Duration `json:"idle_timeout,omitempty"`
	AbsoluteLifetime *Duration `json:"absolute_lifetime,omitempty"`
	MaxActive        *int      `json:"max_active,omitempty"` // nil: no limit
	OnLimit          *string   `json:"on_limit,omitempty"`
}

// Tokens are the token lifetimes.
type Tokens struct {
	AccessTokenTTL       *Duration `json:"access_token_ttl,omitempty"`
	RefreshTokenLifetime *Duration `json:"refresh_token_lifetime,omitempty"`
	RefreshTokenIdle     *Duration `json:"refresh_token_idle,omitempty"`
}

// Reauth bounds the age of the last authentication.
type Reauth struct {
	MaxAge *Duration `json:"max_age,omitempty"` // nil: no limit
}

// The Onboarding Methods.
const (
	OnboardEmailLink    = "email_link"
	OnboardSMSCode      = "sms_code"
	OnboardTempPassword = "temp_password"
)

// OnboardingMethods are all of them.
var OnboardingMethods = []string{OnboardEmailLink, OnboardSMSCode, OnboardTempPassword}

// Onboarding rules for adding users (docs/04 F7).
type Onboarding struct {
	AllowedMethods    []string  `json:"allowed_methods,omitempty"`
	DefaultMethod     *string   `json:"default_method,omitempty"`
	LinkTTL           *Duration `json:"link_ttl,omitempty"`
	ResendLimitPerDay *int      `json:"resend_limit_per_day,omitempty"`
}

// SMS bounds what the Tenant spends on SMS (docs/08 §5).
type SMS struct {
	AllowedCountries []string `json:"allowed_countries,omitempty"` // ISO 3166-1 alpha-2
	DailyBudget      *int     `json:"daily_budget,omitempty"`      // messages per UTC day
}

// On reports whether the Tenant sends SMS at all.
func (s *SMS) On() bool { return s != nil && s.DailyBudget != nil && *s.DailyBudget > 0 }

// Reaches reports whether the Tenant sends SMS to a country.
func (s *SMS) Reaches(country string) bool {
	return s != nil && slices.Contains(s.AllowedCountries, country)
}

// Branding of the Tenant's login pages: never HTML, CSS or a URL.
type Branding struct {
	DisplayName   *string `json:"display_name,omitempty"`
	LogoAssetID   *string `json:"logo_asset_id,omitempty"`
	PrimaryColor  *string `json:"primary_color,omitempty"` // buttons; #RRGGBB, as AccentColor
	AccentColor   *string `json:"accent_color,omitempty"`  // links; PrimaryColor if it is not set
	DefaultLocale *string `json:"default_locale,omitempty"`
}

// ShownName is the name of a Tenant as its users see it: the one of its
// branding, or else its own.
func (p Policy) ShownName(tenant string) string {
	if p.Branding != nil && p.Branding.DisplayName != nil {
		return *p.Branding.DisplayName
	}
	return tenant
}

// Locale is the language for Members who chose none, "" if the Tenant set none.
func (p Policy) Locale() string {
	if p.Branding != nil && p.Branding.DefaultLocale != nil {
		return *p.Branding.DefaultLocale
	}
	return ""
}

// The values of the enumerations, in the order docs/06 lists them.
var (
	identifierKinds  = []string{"email", "phone"}
	mfaFactors       = []string{"totp", "passkey", "sms"}
	mfaLevels        = []MFALevel{MFANone, MFAAny, MFAPhishingResistant}
	onLimitValues    = []string{OnLimitEvictOldest, OnLimitDenyNew}
	onboardingMethod = OnboardingMethods
)

// What happens when an Account reaches session.max_active (F11). deny_new
// is the stricter one: it never ends a session the user still has.
const (
	OnLimitEvictOldest = "evict_oldest"
	OnLimitDenyNew     = "deny_new"
)

// Duration is a time.Duration written as a Go duration string ("30m",
// "720h") and printed in its shortest whole unit.
type Duration time.Duration

// D returns d as a time.Duration.
func (d Duration) D() time.Duration { return time.Duration(d) }

// Lifetimes are session.idle_timeout and session.absolute_lifetime; zero
// where unset (an effective policy sets both).
func (s *Session) Lifetimes() (idle, absolute time.Duration) {
	if s == nil {
		return 0, 0
	}
	if s.IdleTimeout != nil {
		idle = s.IdleTimeout.D()
	}
	if s.AbsoluteLifetime != nil {
		absolute = s.AbsoluteLifetime.D()
	}
	return idle, absolute
}

func (d Duration) String() string {
	v := time.Duration(d)
	switch {
	case v != 0 && v%time.Hour == 0:
		return strconv.FormatInt(int64(v/time.Hour), 10) + "h"
	case v != 0 && v%time.Minute == 0:
		return strconv.FormatInt(int64(v/time.Minute), 10) + "m"
	default:
		return strconv.FormatInt(int64(v/time.Second), 10) + "s"
	}
}

// MarshalJSON writes the duration string.
func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(d.String()) }

// UnmarshalJSON reads a duration string of whole seconds.
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return errors.New(`must be a duration string such as "30m" or "12h"`)
	}
	v, err := time.ParseDuration(s)
	if err != nil || v <= 0 || v%time.Second != 0 || strings.ContainsAny(s, "µun.") {
		return fmt.Errorf("%q is not a positive duration in whole seconds, such as \"30m\" or \"12h\"", s)
	}
	*d = Duration(v)
	return nil
}

func dur(v time.Duration) *Duration { d := Duration(v); return &d }
func ptr[T any](v T) *T             { return &v }

// Defaults is the platform's policy where a Tenant sets nothing (docs/06
// §2), which is also every Tenant's starting point: an empty stored Tenant
// Policy means exactly this. It matches the lifetimes the IAM used before
// policies existed. SMS is a second factor only where a Tenant adds it.
func Defaults() Policy {
	return Policy{
		Version:     SchemaVersion,
		Identifiers: &Identifiers{Required: []string{"email"}, AllowedForLogin: []string{"email", "phone"}},
		Password:    &Password{MinLength: ptr(10), CheckBreached: ptr(true)},
		MFA:         &MFA{Required: ptr(MFANone), AllowedFactors: []string{"totp", "passkey"}, RememberDeviceDays: ptr(0)},
		Session: &Session{IdleTimeout: dur(30 * time.Minute), AbsoluteLifetime: dur(12 * time.Hour),
			OnLimit: ptr(OnLimitEvictOldest)},
		Tokens: &Tokens{AccessTokenTTL: dur(10 * time.Minute), RefreshTokenLifetime: dur(720 * time.Hour),
			RefreshTokenIdle: dur(168 * time.Hour)},
		Reauth: &Reauth{},
		Onboarding: &Onboarding{AllowedMethods: []string{OnboardEmailLink, OnboardSMSCode}, DefaultMethod: ptr(OnboardEmailLink),
			LinkTTL: dur(72 * time.Hour), ResendLimitPerDay: ptr(3)},
		SMS:      &SMS{AllowedCountries: []string{"ET"}, DailyBudget: ptr(500)},
		Branding: &Branding{},
	}
}

// Decode reads a stored or submitted policy document strictly: an unknown
// field or a value of the wrong type is a field error with its path, never
// ignored. It checks the shape only; Validate* check the values.
func Decode(raw []byte) (Policy, error) {
	var p Policy
	if len(bytes.TrimSpace(raw)) == 0 {
		return p, nil
	}
	var doc any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil || dec.More() {
		return p, fieldErrors(FieldError{Message: "is not a single valid JSON object"})
	}
	if _, ok := doc.(map[string]any); !ok {
		return p, fieldErrors(FieldError{Message: "must be a JSON object"})
	}
	var errs fieldList
	checkShape(doc, reflect.TypeFor[Policy](), "", &errs)
	if err := errs.err(); err != nil {
		return p, err
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return p, fieldErrors(FieldError{Message: err.Error()})
	}
	return p, nil
}

// Encode writes p as stored: only the fields that are set.
func Encode(p Policy) ([]byte, error) {
	b, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("policy: encode: %w", err)
	}
	return b, nil
}

var durationType = reflect.TypeFor[Duration]()

// checkShape compares a decoded JSON value with the Go type it must fill,
// reporting unknown fields and wrong types with their path. null is
// accepted for any setting: it means "not set". Every list must be
// non-empty (an empty one would be dropped on save), so an empty set is
// refused by Validate*, never stored.
func checkShape(v any, t reflect.Type, path string, errs *fieldList) {
	if v == nil {
		return
	}
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch {
	case t == durationType:
		var d Duration
		b, _ := json.Marshal(v)
		if err := d.UnmarshalJSON(b); err != nil {
			errs.add(path, "%s", err.Error())
		}
	case t.Kind() == reflect.Struct:
		obj, ok := v.(map[string]any)
		if !ok {
			errs.add(path, "must be an object")
			return
		}
		fields := map[string]reflect.Type{}
		for f := range t.Fields() {
			fields[strings.Split(f.Tag.Get("json"), ",")[0]] = f.Type
		}
		keys := make([]string, 0, len(obj))
		for k := range obj {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			ft, ok := fields[k]
			if !ok {
				errs.add(join(path, k), "is not a policy setting")
				continue
			}
			checkShape(obj[k], ft, join(path, k), errs)
		}
	case t.Kind() == reflect.Slice:
		list, ok := v.([]any)
		if !ok {
			errs.add(path, "must be a list")
			return
		}
		for i, e := range list {
			if e == nil {
				errs.add(fmt.Sprintf("%s[%d]", path, i), "must not be null")
				continue
			}
			checkShape(e, t.Elem(), fmt.Sprintf("%s[%d]", path, i), errs)
		}
	case t.Kind() == reflect.String:
		if _, ok := v.(string); !ok {
			errs.add(path, "must be a string")
		}
	case t.Kind() == reflect.Bool:
		if _, ok := v.(bool); !ok {
			errs.add(path, "must be true or false")
		}
	case t.Kind() == reflect.Int:
		n, ok := v.(json.Number)
		if _, err := n.Int64(); !ok || err != nil {
			errs.add(path, "must be a whole number")
		}
	}
}

func join(path, k string) string {
	if path == "" {
		return k
	}
	return path + "." + k
}
