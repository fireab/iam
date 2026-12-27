package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func decode(t *testing.T, s string) Policy {
	t.Helper()
	p, err := Decode([]byte(s))
	if err != nil {
		t.Fatalf("decode %s: %v", s, err)
	}
	return p
}

// fields returns the paths of a validation error's fields.
func fields(t *testing.T, err error) []string {
	t.Helper()
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("err = %v, want a ValidationError", err)
	}
	out := make([]string, len(ve.Fields))
	for i, f := range ve.Fields {
		out[i] = f.Field
	}
	return out
}

// The full example of docs/06 §2 is a valid Tenant Policy.
const docsExample = `{
  "version": 1,
  "identifiers": {"required": ["email"], "allowed_for_login": ["email", "phone"]},
  "password": {"min_length": 10, "check_breached": true},
  "mfa": {"required": "any", "allowed_factors": ["totp", "passkey", "sms"], "remember_device_days": 0},
  "session": {"idle_timeout": "30m", "absolute_lifetime": "12h", "max_active": null, "on_limit": "evict_oldest"},
  "tokens": {"access_token_ttl": "10m", "refresh_token_lifetime": "720h", "refresh_token_idle": "168h"},
  "reauth": {"max_age": null},
  "onboarding": {"allowed_methods": ["email_link", "sms_code"], "default_method": "email_link", "link_ttl": "72h", "resend_limit_per_day": 3},
  "branding": {"display_name": "Acme Farms", "logo_asset_id": "ast_123", "primary_color": "#1F7A4D", "default_locale": "am"}
}`

func TestDefaultsAndDocsExampleAreValid(t *testing.T) {
	if err := ValidateTenant(Defaults()); err != nil {
		t.Fatalf("defaults: %v", err)
	}
	if err := ValidateTenant(decode(t, docsExample)); err != nil {
		t.Fatalf("docs example: %v", err)
	}
	if err := ValidateTenant(Policy{}); err != nil {
		t.Fatalf("empty policy: %v", err)
	}
}

// TestTenantPolicyFieldErrors: schema and hard-limit violations are refused
// with the path of the setting.
func TestTenantPolicyFieldErrors(t *testing.T) {
	for _, c := range []struct {
		doc   string
		field string
	}{
		{`{"tokens": {"access_token_ttl": "4m"}}`, "tokens.access_token_ttl"},
		{`{"tokens": {"access_token_ttl": "16m"}}`, "tokens.access_token_ttl"},
		{`{"password": {"min_length": 7}}`, "password.min_length"},
		{`{"password": {"check_breached": false}}`, "password.check_breached"},
		{`{"tokens": {"pkce": "plain"}}`, "tokens.pkce"},
		{`{"auth_code_ttl": "5m"}`, "auth_code_ttl"},
		{`{"session": {"max_active": "two"}}`, "session.max_active"},
		{`{"session": {"max_active": 1.5}}`, "session.max_active"},
		{`{"session": {"idle_timeout": "-5m"}}`, "session.idle_timeout"},
		{`{"session": {"idle_timeout": "1.5s"}}`, "session.idle_timeout"},
		{`{"session": {"idle_timeout": 30}}`, "session.idle_timeout"},
		{`{"session": {"on_limit": "kill_all"}}`, "session.on_limit"},
		{`{"session": {"idle_timeout": "13h"}}`, "session.idle_timeout"}, // longer than the 12h absolute default
		{`{"mfa": {"required": "always"}}`, "mfa.required"},
		{`{"mfa": {"allowed_factors": ["totp", "voice"]}}`, "mfa.allowed_factors"},
		{`{"mfa": {"required": "phishing_resistant", "allowed_factors": ["totp"]}}`, "mfa.allowed_factors"},
		{`{"identifiers": {"allowed_for_login": []}}`, "identifiers.allowed_for_login"},
		{`{"identifiers": {"required": ["email", "email"]}}`, "identifiers.required"},
		{`{"onboarding": {"allowed_methods": ["sms_code"]}}`, "onboarding.default_method"},
		{`{"branding": {"primary_color": "green"}}`, "branding.primary_color"},
		{`{"version": 2}`, "version"},
		{`{"tokens": []}`, "tokens"},
		{`{"mfa": {"allowed_factors": []}}`, "mfa.allowed_factors"},
		{`{"mfa": {"allowed_factors": ["totp", null]}}`, "mfa.allowed_factors[1]"},
		{`null`, ""},
		{`[]`, ""},
	} {
		p, err := Decode([]byte(c.doc))
		if err == nil {
			err = ValidateTenant(p)
		}
		if err == nil {
			t.Errorf("%s: accepted", c.doc)
			continue
		}
		if got := fields(t, err); !slices.Contains(got, c.field) {
			t.Errorf("%s: fields %v, want %s", c.doc, got, c.field)
		}
	}
	// Every error is reported, not just the first.
	_, err := Decode([]byte(`{"a": 1, "tokens": {"b": 2}}`))
	if got := fields(t, err); !slices.Equal(got, []string{"a", "tokens.b"}) {
		t.Errorf("fields = %v, want both unknown settings", got)
	}
}

// TestClientPolicyMayOnlyBeStricter: every setting that would loosen the
// policy above is refused at save time with its path; stricter ones pass.
func TestClientPolicyMayOnlyBeStricter(t *testing.T) {
	above := Overlay(Defaults(), decode(t, `{"mfa": {"required": "any", "remember_device_days": 7},
		"session": {"max_active": 3, "on_limit": "deny_new"}, "reauth": {"max_age": "1h"}}`))
	for _, c := range []struct {
		doc   string
		field string
	}{
		{`{"password": {"min_length": 9}}`, "password.min_length"},
		{`{"mfa": {"required": "none"}}`, "mfa.required"},
		{`{"mfa": {"remember_device_days": 30}}`, "mfa.remember_device_days"},
		{`{"session": {"idle_timeout": "1h"}}`, "session.idle_timeout"},
		{`{"session": {"absolute_lifetime": "24h"}}`, "session.absolute_lifetime"},
		{`{"session": {"max_active": 4}}`, "session.max_active"},
		{`{"session": {"on_limit": "evict_oldest"}}`, "session.on_limit"},
		{`{"tokens": {"access_token_ttl": "15m"}}`, "tokens.access_token_ttl"},
		{`{"tokens": {"refresh_token_lifetime": "1000h"}}`, "tokens.refresh_token_lifetime"},
		{`{"tokens": {"refresh_token_idle": "200h"}}`, "tokens.refresh_token_idle"},
		{`{"reauth": {"max_age": "2h"}}`, "reauth.max_age"},
		{`{"onboarding": {"link_ttl": "100h"}}`, "onboarding.link_ttl"},
		{`{"onboarding": {"resend_limit_per_day": 4}}`, "onboarding.resend_limit_per_day"},
		{`{"branding": {"display_name": "X"}}`, "branding"},
		{`{"identifiers": {"required": ["phone"]}}`, "identifiers.required"},
		{`{"tokens": {"access_token_ttl": "4m"}}`, "tokens.access_token_ttl"}, // hard limit too
	} {
		err := ValidateClient(decode(t, c.doc), above)
		if err == nil {
			t.Errorf("%s: accepted", c.doc)
			continue
		}
		if got := fields(t, err); !slices.Contains(got, c.field) {
			t.Errorf("%s: fields %v, want %s", c.doc, got, c.field)
		}
	}
	// Narrowing a set the layer above does not allow is loosening too.
	narrowAbove := Overlay(Defaults(), decode(t, `{"mfa": {"allowed_factors": ["totp", "passkey"]}}`))
	if err := ValidateClient(decode(t, `{"mfa": {"allowed_factors": ["sms"]}}`), narrowAbove); err == nil {
		t.Error("a factor the Tenant does not allow was accepted")
	}
	// A Client narrowing factors below what the Tenant's requirement needs
	// is inconsistent once combined.
	prAbove := Overlay(Defaults(), decode(t, `{"mfa": {"required": "phishing_resistant"}}`))
	if got := fields(t, ValidateClient(decode(t, `{"mfa": {"allowed_factors": ["totp"]}}`), prAbove)); !slices.Contains(got, "mfa.allowed_factors") {
		t.Errorf("fields = %v", got)
	}
	strict := `{"password": {"min_length": 12}, "mfa": {"required": "phishing_resistant", "allowed_factors": ["passkey"], "remember_device_days": 0},
		"session": {"idle_timeout": "5m", "max_active": 1, "on_limit": "deny_new"}, "tokens": {"access_token_ttl": "5m"},
		"reauth": {"max_age": "15m"}, "identifiers": {"allowed_for_login": ["email"]},
		"onboarding": {"allowed_methods": ["sms_code"], "default_method": "sms_code", "resend_limit_per_day": 1}}`
	if err := ValidateClient(decode(t, strict), above); err != nil {
		t.Errorf("stricter client policy refused: %v", err)
	}
	if err := ValidateClient(Policy{}, above); err != nil {
		t.Errorf("empty client policy refused: %v", err)
	}
	// A default method the narrowed set does not allow is refused, not
	// silently replaced.
	if got := fields(t, ValidateClient(decode(t, `{"onboarding": {"allowed_methods": ["sms_code"], "default_method": "email_link"}}`), above)); !slices.Contains(got, "onboarding.default_method") {
		t.Errorf("default method outside the narrowed set: fields %v", got)
	}
}

// TestCombiningRules covers each rule of docs/06 §1.
func TestCombiningRules(t *testing.T) {
	base := Overlay(Defaults(), decode(t, `{"mfa": {"required": "any", "remember_device_days": 14},
		"session": {"max_active": 5}, "reauth": {"max_age": "1h"}}`))
	got := Combine(base, decode(t, `{
		"identifiers": {"allowed_for_login": ["phone", "email"]},
		"password": {"min_length": 14, "check_breached": true},
		"mfa": {"required": "phishing_resistant", "allowed_factors": ["passkey", "totp"], "remember_device_days": 3},
		"session": {"idle_timeout": "10m", "absolute_lifetime": "1h", "max_active": 2, "on_limit": "deny_new"},
		"tokens": {"access_token_ttl": "5m", "refresh_token_lifetime": "24h", "refresh_token_idle": "2h"},
		"reauth": {"max_age": "15m"},
		"onboarding": {"allowed_methods": ["sms_code"], "link_ttl": "1h", "resend_limit_per_day": 1}}`))
	check := func(name string, have, want any) {
		t.Helper()
		if !reflect.DeepEqual(have, want) {
			t.Errorf("%s = %v, want %v", name, have, want)
		}
	}
	// Sets intersect, keeping the order of the layer above.
	check("allowed_for_login", got.Identifiers.AllowedForLogin, []string{"email", "phone"})
	check("allowed_factors", got.MFA.AllowedFactors, []string{"totp", "passkey"})
	check("allowed_methods", got.Onboarding.AllowedMethods, []string{"sms_code"})
	// Password length takes the maximum.
	check("min_length", *got.Password.MinLength, 14)
	// Requirements take the stronger value.
	check("mfa.required", *got.MFA.Required, MFAPhishingResistant)
	check("check_breached", *got.Password.CheckBreached, true)
	check("on_limit", *got.Session.OnLimit, OnLimitDenyNew)
	// Lifetimes and limits take the minimum.
	check("remember_device_days", *got.MFA.RememberDeviceDays, 3)
	check("idle_timeout", got.Session.IdleTimeout.D(), 10*time.Minute)
	check("absolute_lifetime", got.Session.AbsoluteLifetime.D(), time.Hour)
	check("max_active", *got.Session.MaxActive, 2)
	check("access_token_ttl", got.Tokens.AccessTokenTTL.D(), 5*time.Minute)
	check("refresh_token_lifetime", got.Tokens.RefreshTokenLifetime.D(), 24*time.Hour)
	check("refresh_token_idle", got.Tokens.RefreshTokenIdle.D(), 2*time.Hour)
	check("max_age", got.Reauth.MaxAge.D(), 15*time.Minute)
	check("link_ttl", got.Onboarding.LinkTTL.D(), time.Hour)
	check("resend_limit_per_day", *got.Onboarding.ResendLimitPerDay, 1)
	// The default method follows the narrowed set.
	check("default_method", *got.Onboarding.DefaultMethod, "sms_code")

	// Combining never loosens, even with a looser Client Policy (the
	// Tenant tightened after it was saved): the stricter value stays.
	loose := Combine(got, decode(t, `{"mfa": {"required": "none", "remember_device_days": 30},
		"password": {"min_length": 8}, "session": {"on_limit": "evict_oldest", "max_active": 9},
		"tokens": {"access_token_ttl": "15m"}, "identifiers": {"allowed_for_login": ["email", "phone"]}}`))
	check("loose mfa.required", *loose.MFA.Required, MFAPhishingResistant)
	check("loose remember_device_days", *loose.MFA.RememberDeviceDays, 3)
	check("loose min_length", *loose.Password.MinLength, 14)
	check("loose on_limit", *loose.Session.OnLimit, OnLimitDenyNew)
	check("loose max_active", *loose.Session.MaxActive, 2)
	check("loose access_token_ttl", loose.Tokens.AccessTokenTTL.D(), 5*time.Minute)
	check("loose allowed_for_login", loose.Identifiers.AllowedForLogin, []string{"email", "phone"})

	// "No limit" (nil) takes any limit; a limit beats no limit.
	unlimited := Defaults()
	limited := Combine(unlimited, decode(t, `{"session": {"max_active": 4}, "reauth": {"max_age": "30m"}}`))
	check("max_active from none", *limited.Session.MaxActive, 4)
	check("max_age from none", limited.Reauth.MaxAge.D(), 30*time.Minute)
	if Combine(limited, Policy{}).Session.MaxActive == nil {
		t.Error("an unset Client setting removed the limit")
	}
	// Branding and identifiers.required come from the Tenant only.
	check("identifiers.required", got.Identifiers.Required, []string{"email"})
	// Inputs are not changed.
	if *Defaults().MFA.Required != MFANone || *base.Password.MinLength != 10 {
		t.Error("Combine changed its input")
	}
}

func TestOverlayTakesTenantValues(t *testing.T) {
	p := Overlay(Defaults(), decode(t, `{"tokens": {"access_token_ttl": "15m"}, "branding": {"display_name": "Acme"}}`))
	if p.Tokens.AccessTokenTTL.D() != 15*time.Minute || *p.Branding.DisplayName != "Acme" {
		t.Fatalf("overlay = %+v %+v", p.Tokens, p.Branding)
	}
	if p.Tokens.RefreshTokenLifetime.D() != 720*time.Hour {
		t.Fatal("overlay dropped a default")
	}
}

func TestDiff(t *testing.T) {
	before := decode(t, `{"tokens": {"access_token_ttl": "10m"}, "mfa": {"allowed_factors": ["totp"]}}`)
	after := decode(t, `{"version": 1, "tokens": {"access_token_ttl": "5m"}, "session": {"max_active": 2}}`)
	got := Diff(before, after)
	want := map[string]Change{
		"tokens.access_token_ttl": {Before: "10m", After: "5m"},
		"mfa.allowed_factors":     {Before: []any{"totp"}, After: nil},
		"session.max_active":      {Before: nil, After: float64(2)},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("diff = %v, want %v", got, want)
	}
}

func TestDurationJSON(t *testing.T) {
	for in, out := range map[string]string{`"90m"`: `"90m"`, `"2h"`: `"2h"`, `"1h30m"`: `"90m"`, `"45s"`: `"45s"`, `"120m"`: `"2h"`} {
		var d Duration
		if err := json.Unmarshal([]byte(in), &d); err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		if b, _ := json.Marshal(d); string(b) != out {
			t.Errorf("%s -> %s, want %s", in, b, out)
		}
	}
}

// TestSchemaMatchesCode keeps the published JSON Schemas and the Go code
// in step: the same settings (unknown ones refused), and each bound,
// enumeration and fixed value enforced at exactly the edge the schema
// states.
func TestSchemaMatchesCode(t *testing.T) {
	for name, c := range map[string]struct {
		schema  []byte
		without []string
	}{
		"tenant": {TenantSchema, nil},
		"client": {ClientSchema, []string{"branding", "sms", "identifiers.required"}},
	} {
		var s map[string]any
		if err := json.Unmarshal(c.schema, &s); err != nil {
			t.Fatalf("%s schema: %v", name, err)
		}
		props := map[string]map[string]any{}
		collect(t, s, "", props)
		codePaths := goPaths(reflect.TypeFor[Policy](), "")
		for _, p := range c.without {
			codePaths = slices.DeleteFunc(codePaths, func(x string) bool { return x == p || strings.HasPrefix(x, p+".") })
		}
		var schemaPaths []string
		for p := range props {
			schemaPaths = append(schemaPaths, p)
		}
		slices.Sort(schemaPaths)
		slices.Sort(codePaths)
		if !slices.Equal(schemaPaths, codePaths) {
			t.Errorf("%s schema settings %v\n differ from the code's %v", name, schemaPaths, codePaths)
		}
		for path, def := range props {
			edges(t, name, path, def)
		}
	}
}

// collect records the leaf settings of a schema by path, checking that
// every object refuses unknown properties.
func collect(t *testing.T, s map[string]any, path string, out map[string]map[string]any) {
	t.Helper()
	if s["type"] == "object" {
		if s["additionalProperties"] != false {
			t.Errorf("schema object %q allows unknown properties", path)
		}
		for k, v := range s["properties"].(map[string]any) {
			collect(t, v.(map[string]any), join(path, k), out)
		}
		return
	}
	out[path] = s
}

// goPaths lists the leaf settings of a Go policy type by JSON path.
func goPaths(typ reflect.Type, path string) []string {
	if typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}
	if typ.Kind() != reflect.Struct {
		return []string{path}
	}
	var out []string
	for f := range typ.Fields() {
		out = append(out, goPaths(f.Type, join(path, strings.Split(f.Tag.Get("json"), ",")[0]))...)
	}
	return out
}

// edges checks one schema setting's bounds against checkValues: the edge
// value passes, one step beyond it fails, with the setting's path.
func edges(t *testing.T, schema, path string, def map[string]any) {
	t.Helper()
	try := func(v any) []FieldError {
		doc := map[string]any{}
		parts := strings.Split(path, ".")
		cur := doc
		for _, p := range parts[:len(parts)-1] {
			next := map[string]any{}
			cur[p] = next
			cur = next
		}
		cur[parts[len(parts)-1]] = v
		b, _ := json.Marshal(doc)
		p, err := Decode(b)
		if err != nil {
			var ve *ValidationError
			errors.As(err, &ve)
			return ve.Fields
		}
		var errs fieldList
		checkValues(p, &errs)
		return errs
	}
	expect := func(v any, ok bool) {
		t.Helper()
		got := try(v)
		if ok && len(got) > 0 {
			t.Errorf("%s %s = %v: refused %v, the schema allows it", schema, path, v, got)
		}
		if !ok && (len(got) == 0 || got[0].Field != path) {
			t.Errorf("%s %s = %v: got %v, the schema refuses it", schema, path, v, got)
		}
	}
	if oneOf, ok := def["oneOf"].([]any); ok { // a nullable duration
		def = oneOf[0].(map[string]any)
	}
	if lo, ok := def["minDuration"].(string); ok {
		l, _ := time.ParseDuration(lo)
		h, _ := time.ParseDuration(def["maxDuration"].(string))
		expect(Duration(l).String(), true)
		expect(Duration(h).String(), true)
		expect(Duration(l-time.Second).String(), l-time.Second <= 0) // zero is refused as not positive
		expect(Duration(h+time.Second).String(), false)
	}
	if lo, ok := def["minimum"].(float64); ok {
		hi := def["maximum"].(float64)
		expect(int(lo), true)
		expect(int(hi), true)
		expect(int(lo)-1, false)
		expect(int(hi)+1, false)
	}
	if enum, ok := def["enum"].([]any); ok {
		for _, v := range enum {
			expect(v, true)
		}
		expect("not-a-value", false)
	}
	if items, ok := def["items"].(map[string]any); ok {
		enum, _ := items["enum"].([]any)
		if items["pattern"] == "^[A-Z]{2}$" {
			enum = []any{"ET", "KE"}
		}
		if len(enum) == 0 {
			t.Errorf("%s %s: the list's values are not checked", schema, path)
		}
		for _, v := range enum {
			expect([]any{v}, true)
		}
		expect([]any{"not-a-value"}, false)
	}
	if cv, ok := def["const"]; ok && path != "version" {
		expect(cv, true)
		expect(!cv.(bool), false)
	}
	if path == "version" {
		expect(def["const"], true)
		expect(fmt.Sprint(2), false)
	}
}
