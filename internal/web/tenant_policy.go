package web

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/fireab/iam/internal/httpapi"
	"github.com/fireab/iam/internal/httpapi/apigen"
	"github.com/fireab/iam/internal/policy"
)

// The Tenant Policy, and a Client's own in this Tenant.

// policySetting is one setting of the Policy editor.
type policySetting struct {
	Path    string // in the document
	Kind    string // duration, number, choice, set or words
	Options []string
	Tenant  bool // not in a Client Policy
}

// policyGroups are the settings of the editor in the order of docs/06 §2.
// Branding has a page of its own.
var policyGroups = []struct {
	Name     string
	Settings []policySetting
}{
	{"mfa", []policySetting{
		{Path: "mfa.required", Kind: "choice", Options: []string{"none", "any", "phishing_resistant"}},
		{Path: "mfa.allowed_factors", Kind: "set", Options: []string{"totp", "passkey", "sms"}},
		{Path: "mfa.remember_device_days", Kind: "number"}}},
	{"identifiers", []policySetting{
		{Path: "identifiers.required", Kind: "set", Options: []string{"email", "phone"}, Tenant: true},
		{Path: "identifiers.allowed_for_login", Kind: "set", Options: []string{"email", "phone"}}}},
	{"password", []policySetting{{Path: "password.min_length", Kind: "number"}}},
	{"session", []policySetting{
		{Path: "session.idle_timeout", Kind: "duration"}, {Path: "session.absolute_lifetime", Kind: "duration"}, {Path: "reauth.max_age", Kind: "duration"},
		{Path: "session.max_active", Kind: "number"}, {Path: "session.on_limit", Kind: "choice", Options: []string{"evict_oldest", "deny_new"}}}},
	{"tokens", []policySetting{
		{Path: "tokens.access_token_ttl", Kind: "duration"}, {Path: "tokens.refresh_token_lifetime", Kind: "duration"}, {Path: "tokens.refresh_token_idle", Kind: "duration"}}},
	{"onboarding", []policySetting{
		{Path: "onboarding.allowed_methods", Kind: "set", Options: policy.OnboardingMethods}, {Path: "onboarding.default_method", Kind: "choice", Options: policy.OnboardingMethods},
		{Path: "onboarding.link_ttl", Kind: "duration"}, {Path: "onboarding.resend_limit_per_day", Kind: "number"}}},
	{"sms", []policySetting{{Path: "sms.allowed_countries", Kind: "words", Tenant: true}, {Path: "sms.daily_budget", Kind: "number", Tenant: true}}},
}

// policyPath is the path of a setting from a JSON Pointer without its first
// slash, without the place in a list.
func policyPath(pointer string) string {
	parts := strings.Split(pointer, "/")
	return strings.Join(parts[:min(2, len(parts))], ".")
}

// policyDocument is a Policy as JSON: groups of settings.
type policyDocument map[string]any

func (d policyDocument) get(path string) any {
	group, name, _ := strings.Cut(path, ".")
	settings, _ := d[group].(map[string]any)
	return settings[name]
}

// set changes one setting; nil takes it out, and the group with the last one.
func (d policyDocument) set(path string, value any) {
	group, name, _ := strings.Cut(path, ".")
	settings, ok := d[group].(map[string]any)
	if !ok {
		settings = map[string]any{}
	}
	delete(settings, name)
	if value != nil {
		settings[name] = value
	}
	d[group] = settings
	if len(settings) == 0 {
		delete(d, group)
	}
}

func documentOf(raw []byte) (policyDocument, error) {
	out := policyDocument{}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	err := dec.Decode(&out)
	return out, err
}

// policyField is a setting as the page shows it.
type policyField struct {
	policySetting
	Value   string
	Values  []string // of a set
	Default string   // what applies when it is empty; "" in a Client Policy
}

// DefaultOptions are the values of Default.
func (f policyField) DefaultOptions() []string { return strings.Fields(f.Default) }

type policyData struct {
	Client  *usedClient // nil: the Tenant Policy
	Groups  []policyGroup
	Etag    string
	Updated string
}

type policyGroup struct {
	Name   string
	Fields []policyField
}

// settingTexts are the values of a setting.
func settingTexts(value any) []string {
	list, ok := value.([]any)
	if !ok {
		if value == nil {
			return nil
		}
		return []string{fmt.Sprint(value)}
	}
	out := make([]string, len(list))
	for i, v := range list {
		out[i] = fmt.Sprint(v)
	}
	return out
}

func policyFields(doc policyDocument, client bool) ([]policyGroup, error) {
	raw, err := policy.Encode(policy.Defaults())
	if err != nil {
		return nil, err
	}
	defaults, err := documentOf(raw)
	if err != nil {
		return nil, err
	}
	var out []policyGroup
	for _, g := range policyGroups {
		group := policyGroup{Name: g.Name}
		for _, s := range g.Settings {
			if client && s.Tenant {
				continue
			}
			f := policyField{policySetting: s, Values: settingTexts(doc.get(s.Path))}
			f.Value = strings.Join(f.Values, " ")
			if !client {
				f.Default = strings.Join(settingTexts(defaults.get(s.Path)), " ")
			}
			group.Fields = append(group.Fields, f)
		}
		if len(group.Fields) > 0 {
			out = append(out, group)
		}
	}
	return out, nil
}

// policyPosted is the saved document with the settings of the form in place of
// its own. What the form does not have stays.
func (v tenantConsoleView) policyPosted(saved []byte, client bool) ([]byte, error) {
	doc, err := documentOf(saved)
	if err != nil {
		return nil, err
	}
	for _, g := range policyGroups {
		for _, s := range g.Settings {
			if client && s.Tenant {
				continue
			}
			typed := v.text(s.Path)
			var value any
			switch {
			case s.Kind == "set" && len(v.r.PostForm[s.Path]) > 0:
				value = v.r.PostForm[s.Path]
			case s.Kind == "set", typed == "":
			case s.Kind == "words":
				value = strings.Fields(typed)
			case s.Kind == "number":
				value = typed // refused as not a number
				if n, err := strconv.Atoi(typed); err == nil {
					value = n
				}
			default:
				value = typed
			}
			doc.set(s.Path, value)
		}
	}
	return json.Marshal(doc)
}

// savedPolicy is the Tenant Policy as saved.
func (l *Login) savedPolicy(v tenantConsoleView) (policy.Policy, apigen.TenantPolicy, error) {
	out, err := answer[apigen.GetTenantPolicy200JSONResponse](l.cfg.API.GetTenantPolicy(v.r.Context(), apigen.GetTenantPolicyRequestObject{}))
	if err != nil {
		return policy.Policy{}, out.Body, err
	}
	p, err := policy.Decode(out.Body.Policy)
	return p, out.Body, err
}

func (l *Login) showTenantPolicy(v tenantConsoleView, f tenantFault) {
	_, saved, err := l.savedPolicy(v)
	if err != nil {
		l.tenantRefused(v, err, nil)
		return
	}
	d := policyData{Etag: saved.Etag}
	if saved.UpdatedAt != nil {
		d.Updated = shownTime(v.lc, *saved.UpdatedAt)
	}
	l.showPolicy(v, tenantPolicy, "console.policy.title", f, d, saved.Policy)
}

func (l *Login) showPolicy(v tenantConsoleView, section, title string, f tenantFault, d policyData, raw []byte) {
	doc, err := documentOf(raw)
	if err == nil {
		d.Groups, err = policyFields(doc, d.Client != nil)
	}
	if err != nil {
		l.tenantRefused(v, err, nil)
		return
	}
	l.tenantSection(v, section, "policy", title, f, d)
}

func (l *Login) tenantPolicySave(v tenantConsoleView) (string, error) {
	_, saved, err := l.savedPolicy(v)
	var raw []byte
	if err == nil {
		raw, err = v.policyPosted(saved.Policy, false)
	}
	if err != nil {
		return "", err
	}
	_, err = l.cfg.API.ReplaceTenantPolicy(httpapi.WithBody(v.r.Context(), raw), apigen.ReplaceTenantPolicyRequestObject{
		Params: apigen.ReplaceTenantPolicyParams{IfMatch: v.etag()}})
	return v.url(tenantPolicy) + "?done=policy_saved", err
}

func (l *Login) savedClientPolicy(v tenantConsoleView) (apigen.ClientPolicy, error) {
	out, err := answer[apigen.GetClientPolicy200JSONResponse](l.cfg.API.GetClientPolicy(v.r.Context(), apigen.GetClientPolicyRequestObject{Cli: v.id()}))
	return out.Body, err
}

func (l *Login) showClientPolicy(v tenantConsoleView, f tenantFault) {
	c, err := l.usedClient(v)
	var saved apigen.ClientPolicy
	if err == nil {
		saved, err = l.savedClientPolicy(v)
	}
	if err != nil {
		l.tenantRefused(v, err, nil)
		return
	}
	d := policyData{Client: &c, Etag: saved.Etag}
	if saved.UpdatedAt != nil {
		d.Updated = shownTime(v.lc, *saved.UpdatedAt)
	}
	l.showPolicy(v, tenantClients, "console.policy.client_title", f, d, saved.Policy)
}

func (l *Login) clientPolicySave(v tenantConsoleView) (string, error) {
	saved, err := l.savedClientPolicy(v)
	var raw []byte
	if err == nil {
		raw, err = v.policyPosted(saved.Policy, true)
	}
	if err != nil {
		return "", err
	}
	_, err = l.cfg.API.ReplaceClientPolicy(httpapi.WithBody(v.r.Context(), raw), apigen.ReplaceClientPolicyRequestObject{
		Cli: v.id(), Params: apigen.ReplaceClientPolicyParams{IfMatch: v.etag()}})
	return v.url(tenantClients, v.id(), "policy") + "?done=policy_saved", err
}
