package web

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/oapi-codegen/nullable"

	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/events/webhooks"
	"github.com/fireab/iam/internal/httpapi"
	"github.com/fireab/iam/internal/httpapi/apigen"
	"github.com/fireab/iam/internal/policy"
)

// Clients with their Roles, Permissions, Claim Mapping and Policy, and
// webhooks, in the Tenant console.

func (l *Login) platformClients(v tenantConsoleView) ([]apigen.PlatformClient, error) {
	return everyRow(func(limit int, cursor *string) ([]apigen.PlatformClient, nullable.Nullable[string], error) {
		page, err := answer[apigen.ListEnabledPlatformClients200JSONResponse](l.cfg.API.ListEnabledPlatformClients(v.r.Context(),
			apigen.ListEnabledPlatformClientsRequestObject{Params: apigen.ListEnabledPlatformClientsParams{Limit: &limit, Cursor: cursor}}))
		return page.Data, page.NextCursor, err
	})
}

type tenantClientsData struct {
	Rows     []apigen.Client
	Next     string
	Platform []apigen.PlatformClient
	Scopes   []string // of the Management API
	Methods  []string // Onboarding Methods
}

func (l *Login) showTenantClients(v tenantConsoleView, f tenantFault) {
	limit := tenantPageSize
	page, err := answer[apigen.ListClients200JSONResponse](l.cfg.API.ListClients(v.r.Context(),
		apigen.ListClientsRequestObject{Params: apigen.ListClientsParams{Limit: &limit, Cursor: v.cursor()}}))
	d := tenantClientsData{Rows: page.Data, Scopes: clients.APIScopes, Methods: policy.OnboardingMethods}
	if err == nil {
		d.Next = v.nextPage(page.NextCursor)
		d.Platform, err = l.platformClients(v)
	}
	if err != nil {
		l.tenantRefused(v, err, nil)
		return
	}
	l.tenantSection(v, tenantClients, "clients", "console.nav.clients", f, d)
}

// platformClientEnable lets the Tenant use a Platform Client, or stops it.
func (l *Login) platformClientEnable(v tenantConsoleView) (string, error) {
	b := apigen.EnablementUpdate{Enabled: v.r.PostFormValue("enabled") == "yes"}
	raw, err := json.Marshal(b)
	if err != nil {
		return "", err
	}
	_, err = l.cfg.API.SetPlatformClientEnablement(httpapi.WithBody(v.r.Context(), raw), apigen.SetPlatformClientEnablementRequestObject{
		Cli: v.id(), Params: apigen.SetPlatformClientEnablementParams{IfMatch: v.etag()}, Body: &b})
	return v.url(tenantClients) + "?done=client_updated", err
}

// newClientKey makes a key pair for private_key_jwt. The IAM keeps the public
// key only.
func newClientKey() (public apigen.Jwk, private string, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return public, "", fmt.Errorf("web: client key: %w", err)
	}
	jwk := jose.JSONWebKey{Key: key, KeyID: uuid.NewString(), Algorithm: string(jose.ES256), Use: "sig"}
	raw, err := json.MarshalIndent(jwk, "", "  ")
	if err != nil {
		return public, "", fmt.Errorf("web: client key: %w", err)
	}
	pub, err := json.Marshal(jwk.Public())
	if err == nil {
		err = json.Unmarshal(pub, &public)
	}
	return public, string(raw), err
}

// errClientKeys: the field is not a JWK Set of public keys.
var errClientKeys = &httpapi.Error{Status: 422, Code: "keys", Title: "Not a JWK Set of public keys"}

// clientKeys are the public keys typed as a JWK Set; none if left empty. A
// private key is refused, not stripped: it has been given away.
func (v tenantConsoleView) clientKeys() ([]apigen.Jwk, error) {
	raw := v.text("keys")
	if raw == "" {
		return nil, nil
	}
	var set struct {
		Keys []apigen.Jwk `json:"keys"`
	}
	if err := json.Unmarshal([]byte(raw), &set); err != nil || len(set.Keys) == 0 {
		return nil, errClientKeys
	}
	for _, k := range set.Keys {
		if _, private := k.AdditionalProperties["d"]; private {
			return nil, errClientKeys
		}
	}
	return set.Keys, nil
}

// service is what a Service Client may do, from its form.
func (v tenantConsoleView) service() *apigen.ServiceSettings {
	out := &apigen.ServiceSettings{ApiScopes: choices[apigen.TenantScope](v, "api_scopes"), OnboardingMethods: nullable.NewNullNullable[[]apigen.OnboardingMethod]()}
	if methods := choices[apigen.OnboardingMethod](v, "methods"); len(methods) > 0 {
		out.OnboardingMethods.Set(methods)
	}
	return out
}

// clientSecretData is the page that shows a Credential the only time.
type clientSecretData struct {
	Name, ClientID    string
	Secret, Key, Back string
	Webhook           bool
}

// showSecret answers the form itself: nothing keeps what it shows.
func (l *Login) showSecret(v tenantConsoleView, section, title string, d clientSecretData) {
	l.tenantSection(v, section, "secret", title, tenantFault{}, d)
}

func (l *Login) tenantClientCreate(v tenantConsoleView) (string, error) {
	keys, err := v.clientKeys()
	if err != nil {
		return "", err
	}
	b := apigen.ClientCreate{Name: v.text("name"), Type: apigen.ClientType(v.text("type")), AuthMethod: apigen.ClientAuthMethod(v.text("auth_method"))}
	if b.Type == "service" {
		b.Service = v.service()
	} else {
		development, introspection := v.checked("development"), v.checked("introspection")
		b.RedirectUris, b.PostLogoutRedirectUris, b.AllowedScopes = v.words("redirect_uris"), v.words("post_logout_redirect_uris"), v.words("scopes")
		b.Development, b.IntrospectionEnabled, b.BackchannelLogoutUri = &development, &introspection, v.orNull("backchannel_logout_uri")
	}
	private := ""
	if b.AuthMethod == apigen.ClientAuthMethod(clients.AuthPrivateKeyJWT) && keys == nil {
		var public apigen.Jwk
		if public, private, err = newClientKey(); err != nil {
			return "", err
		}
		keys = []apigen.Jwk{public}
	}
	if keys != nil {
		b.Keys = &keys
	}
	out, err := answer[apigen.CreateClient201JSONResponse](l.cfg.API.CreateClient(v.r.Context(), apigen.CreateClientRequestObject{Body: &b}))
	if err != nil {
		return "", err
	}
	d := clientSecretData{Name: out.Body.Name, ClientID: out.Body.ClientId, Key: private, Back: v.url(tenantClients, out.Body.Id)}
	if out.Body.Secret != nil {
		d.Secret = *out.Body.Secret
	}
	l.showSecret(v, tenantClients, "platform.secret.title", d)
	return "", nil
}

type tenantClientData struct {
	apigen.Client
	IsService   bool
	TakesKeys   bool
	TakesSecret bool
	Backchannel string
	APIScopes   []string // it has
	Onboarding  []string // it has; none: all
	Scopes      []string
	Methods     []string
}

func (l *Login) showTenantClient(v tenantConsoleView, f tenantFault) {
	c, err := l.ownClient(v)
	if err != nil {
		l.tenantRefused(v, err, nil)
		return
	}
	d := tenantClientData{Client: c, IsService: c.Service != nil, TakesKeys: clients.AuthMethod(c.AuthMethod) == clients.AuthPrivateKeyJWT,
		TakesSecret: clients.AuthMethod(c.AuthMethod).UsesSecret(), Scopes: clients.APIScopes, Methods: policy.OnboardingMethods}
	d.Backchannel, _ = c.BackchannelLogoutUri.Get() // null is empty
	if c.Service != nil {
		for _, s := range c.Service.ApiScopes {
			d.APIScopes = append(d.APIScopes, string(s))
		}
		methods, _ := c.Service.OnboardingMethods.Get() // null is all
		for _, m := range methods {
			d.Onboarding = append(d.Onboarding, string(m))
		}
	}
	l.tenantSection(v, tenantClients, "client", "platform.client.title", f, d)
}

func (l *Login) ownClient(v tenantConsoleView) (apigen.Client, error) {
	c, err := answer[apigen.GetClient200JSONResponse](l.cfg.API.GetClient(v.r.Context(), apigen.GetClientRequestObject{Cli: v.id()}))
	return c.Body, err
}

func (l *Login) clientChange(v tenantConsoleView, b apigen.ClientUpdate) (string, error) {
	_, err := l.cfg.API.UpdateClient(v.r.Context(), apigen.UpdateClientRequestObject{Cli: v.id(), Params: apigen.UpdateClientParams{IfMatch: v.etag()}, Body: &b})
	return v.url(tenantClients, v.id()) + "?done=client_updated", err
}

func (l *Login) tenantClientUpdate(v tenantConsoleView) (string, error) {
	c, err := l.ownClient(v)
	if err != nil {
		return "", err
	}
	name, enabled := v.text("name"), v.checked("enabled")
	b := apigen.ClientUpdate{Name: &name, Enabled: &enabled}
	if c.Service != nil {
		b.Service = v.service()
		return l.clientChange(v, b)
	}
	introspection := v.checked("introspection")
	b.RedirectUris, b.PostLogoutRedirectUris, b.AllowedScopes = v.words("redirect_uris"), v.words("post_logout_redirect_uris"), v.words("scopes")
	b.IntrospectionEnabled, b.BackchannelLogoutUri = &introspection, v.orNull("backchannel_logout_uri")
	return l.clientChange(v, b)
}

func (l *Login) tenantClientSecret(v tenantConsoleView) (string, error) {
	c, err := l.ownClient(v)
	if err != nil {
		return "", err
	}
	out, err := answer[apigen.ResetClientSecret200JSONResponse](l.cfg.API.ResetClientSecret(v.r.Context(), apigen.ResetClientSecretRequestObject{Cli: v.id()}))
	if err != nil {
		return "", err
	}
	l.showSecret(v, tenantClients, "console.secret.new", clientSecretData{Name: c.Name, ClientID: c.ClientId, Secret: out.Secret, Back: v.url(tenantClients, v.id())})
	return "", nil
}

// tenantClientKeyAdd adds the public keys that were typed or, without any, a
// new one whose private key is shown now.
func (l *Login) tenantClientKeyAdd(v tenantConsoleView) (string, error) {
	keys, err := v.clientKeys()
	if err != nil {
		return "", err
	}
	c, err := l.ownClient(v)
	if err != nil {
		return "", err
	}
	private := ""
	if keys == nil {
		var public apigen.Jwk
		if public, private, err = newClientKey(); err != nil {
			return "", err
		}
		keys = []apigen.Jwk{public}
	}
	keys = append(c.Keys, keys...)
	next, err := l.clientChange(v, apigen.ClientUpdate{Keys: &keys})
	if err != nil || private == "" {
		return next, err
	}
	l.showSecret(v, tenantClients, "console.secret.key", clientSecretData{Name: c.Name, ClientID: c.ClientId, Key: private, Back: v.url(tenantClients, v.id())})
	return "", nil
}

func (l *Login) tenantClientKeyRemove(v tenantConsoleView) (string, error) {
	c, err := l.ownClient(v)
	if err != nil {
		return "", err
	}
	keys := slices.DeleteFunc(c.Keys, func(k apigen.Jwk) bool { return k.Kid == v.r.PostFormValue("kid") })
	return l.clientChange(v, apigen.ClientUpdate{Keys: &keys})
}

func (l *Login) tenantClientDelete(v tenantConsoleView) (string, error) {
	_, err := l.cfg.API.DeleteClient(v.r.Context(), apigen.DeleteClientRequestObject{Cli: v.id()})
	return v.url(tenantClients) + "?done=client_deleted", err
}

// usedClient names a Client the Tenant uses: its own or an enabled Platform
// Client, whose Roles and Permissions the Platform defines.
type usedClient struct {
	ID, Name string
	Platform bool
}

func (l *Login) usedClient(v tenantConsoleView) (usedClient, error) {
	c, err := l.ownClient(v)
	if err == nil {
		return usedClient{ID: c.Id, Name: c.Name}, nil
	}
	if !errors.Is(err, httpapi.ErrNotFound) {
		return usedClient{}, err
	}
	all, err := l.platformClients(v)
	if err != nil {
		return usedClient{}, err
	}
	for _, p := range all {
		if p.Id == v.id() && p.Enabled {
			return usedClient{ID: p.Id, Name: p.Name, Platform: true}, nil
		}
	}
	return usedClient{}, httpapi.ErrNotFound
}

// Roles and Permissions.

type rolesData struct {
	Client      usedClient
	Roles       []apigen.Role
	Permissions []apigen.Permission
}

func (l *Login) showRoles(v tenantConsoleView, f tenantFault) {
	ctx := v.r.Context()
	var d rolesData
	var err error
	if d.Client, err = l.usedClient(v); err == nil {
		d.Roles, err = everyRow(func(limit int, cursor *string) ([]apigen.Role, nullable.Nullable[string], error) {
			page, err := answer[apigen.ListRoles200JSONResponse](l.cfg.API.ListRoles(ctx, apigen.ListRolesRequestObject{Cli: v.id(), Params: apigen.ListRolesParams{Limit: &limit, Cursor: cursor}}))
			return page.Data, page.NextCursor, err
		})
	}
	if err == nil {
		d.Permissions, err = everyRow(func(limit int, cursor *string) ([]apigen.Permission, nullable.Nullable[string], error) {
			page, err := answer[apigen.ListPermissions200JSONResponse](l.cfg.API.ListPermissions(ctx, apigen.ListPermissionsRequestObject{Cli: v.id(), Params: apigen.ListPermissionsParams{Limit: &limit, Cursor: cursor}}))
			return page.Data, page.NextCursor, err
		})
	}
	if err != nil {
		l.tenantRefused(v, err, nil)
		return
	}
	l.tenantSection(v, tenantClients, "roles", "console.roles.title", f, d)
}

func (v tenantConsoleView) sub() string { return v.r.PathValue("sub") }

func (v tenantConsoleView) rolesDone(what string) string {
	return v.url(tenantClients, v.id(), "roles") + "?done=" + what
}

func (l *Login) roleCreate(v tenantConsoleView) (string, error) {
	permissions := choices[string](v, "permissions")
	_, err := l.cfg.API.CreateRole(v.r.Context(), apigen.CreateRoleRequestObject{Cli: v.id(),
		Body: &apigen.RoleCreate{Name: v.text("name"), Description: v.given("description"), Permissions: &permissions}})
	return v.rolesDone("saved"), err
}

func (l *Login) roleUpdate(v tenantConsoleView) (string, error) {
	permissions := choices[string](v, "permissions")
	_, err := l.cfg.API.UpdateRole(v.r.Context(), apigen.UpdateRoleRequestObject{Cli: v.id(), Rol: v.sub(), Params: apigen.UpdateRoleParams{IfMatch: v.etag()},
		Body: &apigen.RoleUpdate{Description: v.orNull("description"), Permissions: &permissions}})
	return v.rolesDone("saved"), err
}

func (l *Login) roleDelete(v tenantConsoleView) (string, error) {
	_, err := l.cfg.API.DeleteRole(v.r.Context(), apigen.DeleteRoleRequestObject{Cli: v.id(), Rol: v.sub()})
	return v.rolesDone("deleted"), err
}

func (l *Login) permissionCreate(v tenantConsoleView) (string, error) {
	_, err := l.cfg.API.CreatePermission(v.r.Context(), apigen.CreatePermissionRequestObject{Cli: v.id(),
		Body: &apigen.PermissionCreate{Name: v.text("name"), Description: v.given("description")}})
	return v.rolesDone("saved"), err
}

func (l *Login) permissionUpdate(v tenantConsoleView) (string, error) {
	_, err := l.cfg.API.UpdatePermission(v.r.Context(), apigen.UpdatePermissionRequestObject{Cli: v.id(), Prm: v.sub(),
		Params: apigen.UpdatePermissionParams{IfMatch: v.etag()}, Body: &apigen.PermissionUpdate{Description: v.orNull("description")}})
	return v.rolesDone("saved"), err
}

func (l *Login) permissionDelete(v tenantConsoleView) (string, error) {
	_, err := l.cfg.API.DeletePermission(v.r.Context(), apigen.DeletePermissionRequestObject{Cli: v.id(), Prm: v.sub()})
	return v.rolesDone("deleted"), err
}

// Claim Mapping. The operation replaces all of a Client's, so each form sends
// the others as they are, under the ETag its page had.

type claimRow struct {
	apigen.ClaimMapping
	From string // the source with its key or value
	In   []string
}

type claimsData struct {
	Client  usedClient
	Rows    []claimRow
	Etag    string
	Sources []string
}

func (l *Login) claimMappings(v tenantConsoleView) (apigen.ClaimMappings, error) {
	out, err := answer[apigen.GetClaimMappings200JSONResponse](l.cfg.API.GetClaimMappings(v.r.Context(), apigen.GetClaimMappingsRequestObject{Cli: v.id()}))
	return out.Body, err
}

func (l *Login) showClaims(v tenantConsoleView, f tenantFault) {
	c, err := l.usedClient(v)
	var have apigen.ClaimMappings
	if err == nil {
		have, err = l.claimMappings(v)
	}
	if err != nil {
		l.tenantRefused(v, err, nil)
		return
	}
	d := claimsData{Client: c, Etag: have.Etag}
	for _, s := range []clients.ClaimSource{clients.SourceAttribute, clients.SourceProfile, clients.SourceRoles, clients.SourcePermissions, clients.SourceStatic} {
		d.Sources = append(d.Sources, string(s))
	}
	for _, m := range have.Data {
		row := claimRow{ClaimMapping: m, From: string(m.Source)}
		if m.SourceKey != nil {
			row.From += ": " + *m.SourceKey
		}
		if m.StaticValue != nil {
			if raw, err := json.Marshal(m.StaticValue); err == nil {
				row.From += ": " + string(raw)
			}
		}
		for _, in := range []struct {
			name string
			on   *bool
		}{{"access token", m.InAccessToken}, {"ID token", m.InIdToken}, {"userinfo", m.InUserinfo}} {
			if in.on != nil && *in.on {
				row.In = append(row.In, in.name)
			}
		}
		d.Rows = append(d.Rows, row)
	}
	l.tenantSection(v, tenantClients, "claims", "console.claims.title", f, d)
}

func (l *Login) claimsReplace(v tenantConsoleView, want []apigen.ClaimMapping) (string, error) {
	_, err := l.cfg.API.ReplaceClaimMappings(v.r.Context(), apigen.ReplaceClaimMappingsRequestObject{Cli: v.id(),
		Params: apigen.ReplaceClaimMappingsParams{IfMatch: v.etag()}, Body: &apigen.ClaimMappingsUpdate{Data: want}})
	return v.url(tenantClients, v.id(), "claims") + "?done=saved", err
}

func (l *Login) claimAdd(v tenantConsoleView) (string, error) {
	have, err := l.claimMappings(v)
	if err != nil {
		return "", err
	}
	access, id, userinfo := v.checked("in_access_token"), v.checked("in_id_token"), v.checked("in_userinfo")
	m := apigen.ClaimMapping{Claim: v.text("claim"), Source: apigen.ClaimMappingSource(v.text("source")), RequiredScope: v.text("required_scope"),
		InAccessToken: &access, InIdToken: &id, InUserinfo: &userinfo}
	value := v.text("value")
	switch clients.ClaimSource(m.Source) {
	case clients.SourceStatic:
		// JSON, or else a text.
		m.StaticValue = value
		if json.Valid([]byte(value)) {
			m.StaticValue = json.RawMessage(value)
		}
	case clients.SourceAttribute, clients.SourceProfile:
		m.SourceKey = &value
	}
	return l.claimsReplace(v, append(have.Data, m))
}

func (l *Login) claimRemove(v tenantConsoleView) (string, error) {
	have, err := l.claimMappings(v)
	if err != nil {
		return "", err
	}
	want := slices.DeleteFunc(have.Data, func(m apigen.ClaimMapping) bool { return m.Claim == v.r.PostFormValue("claim") })
	return l.claimsReplace(v, want)
}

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
		d.Updated = shownTime(*saved.UpdatedAt)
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
		d.Updated = shownTime(*saved.UpdatedAt)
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

// Webhooks.

type webhooksData struct {
	Rows   []apigen.Webhook
	Events []string
}

func (l *Login) showWebhooks(v tenantConsoleView, f tenantFault) {
	rows, err := everyRow(func(limit int, cursor *string) ([]apigen.Webhook, nullable.Nullable[string], error) {
		page, err := answer[apigen.ListWebhooks200JSONResponse](l.cfg.API.ListWebhooks(v.r.Context(),
			apigen.ListWebhooksRequestObject{Params: apigen.ListWebhooksParams{Limit: &limit, Cursor: cursor}}))
		return page.Data, page.NextCursor, err
	})
	if err != nil {
		l.tenantRefused(v, err, nil)
		return
	}
	l.tenantSection(v, tenantWebhooks, "webhooks", "console.nav.webhooks", f, webhooksData{Rows: rows, Events: webhooks.EventTypes})
}

func (l *Login) webhookCreate(v tenantConsoleView) (string, error) {
	out, err := answer[apigen.CreateWebhook201JSONResponse](l.cfg.API.CreateWebhook(v.r.Context(), apigen.CreateWebhookRequestObject{
		Body: &apigen.WebhookCreate{Url: v.text("url"), EventTypes: choices[apigen.WebhookEventType](v, "event_types")}}))
	if err != nil {
		return "", err
	}
	l.showSecret(v, tenantWebhooks, "console.webhook.created", clientSecretData{Name: out.Body.Url, Secret: out.Body.Secret, Webhook: true, Back: v.url(tenantWebhooks, out.Body.Id)})
	return "", nil
}

type deliveryRow struct {
	apigen.WebhookDelivery
	Code, Problem, NextTry string
	Ended                  bool
}

type webhookData struct {
	apigen.Webhook
	Types      []string // it receives
	Events     []string
	Status     string // the filter
	Deliveries []deliveryRow
	Next       string
}

func (l *Login) showWebhook(v tenantConsoleView, f tenantFault) {
	ctx := v.r.Context()
	hook, err := answer[apigen.GetWebhook200JSONResponse](l.cfg.API.GetWebhook(ctx, apigen.GetWebhookRequestObject{Whk: v.id()}))
	if err != nil {
		l.tenantRefused(v, err, nil)
		return
	}
	d := webhookData{Webhook: hook.Body, Events: webhooks.EventTypes, Status: v.r.URL.Query().Get("status")}
	for _, t := range hook.Body.EventTypes {
		d.Types = append(d.Types, string(t))
	}
	limit := tenantPageSize
	p := apigen.ListWebhookDeliveriesParams{Limit: &limit, Cursor: v.cursor()}
	if d.Status != "" {
		status := apigen.ListWebhookDeliveriesParamsStatus(d.Status)
		p.Status = &status
	}
	page, err := answer[apigen.ListWebhookDeliveries200JSONResponse](l.cfg.API.ListWebhookDeliveries(ctx, apigen.ListWebhookDeliveriesRequestObject{Whk: v.id(), Params: p}))
	show := func(v tenantConsoleView, f tenantFault) {
		l.tenantSection(v, tenantWebhooks, "webhook", "console.webhook.title", f, d)
	}
	if err != nil {
		l.tenantRefused(v, err, show)
		return
	}
	for _, one := range page.Data {
		row := deliveryRow{WebhookDelivery: one, Ended: one.Status != "pending"}
		if code, err := one.LastStatusCode.Get(); err == nil {
			row.Code = strconv.Itoa(code)
		}
		if at, err := one.NextAttemptAt.Get(); err == nil {
			row.NextTry = shownTime(at)
		}
		row.Problem, _ = one.LastError.Get() // null is empty
		d.Deliveries = append(d.Deliveries, row)
	}
	d.Next = v.nextPage(page.NextCursor)
	show(v, f)
}

func (v tenantConsoleView) webhookDone(what string) string {
	return v.url(tenantWebhooks, v.id()) + "?done=" + what
}

func (l *Login) webhookUpdate(v tenantConsoleView) (string, error) {
	address, events, enabled := v.text("url"), choices[apigen.WebhookEventType](v, "event_types"), v.checked("enabled")
	_, err := l.cfg.API.UpdateWebhook(v.r.Context(), apigen.UpdateWebhookRequestObject{Whk: v.id(), Params: apigen.UpdateWebhookParams{IfMatch: v.etag()},
		Body: &apigen.WebhookUpdate{Url: &address, EventTypes: &events, Enabled: &enabled}})
	return v.webhookDone("saved"), err
}

func (l *Login) webhookDelete(v tenantConsoleView) (string, error) {
	_, err := l.cfg.API.DeleteWebhook(v.r.Context(), apigen.DeleteWebhookRequestObject{Whk: v.id()})
	return v.url(tenantWebhooks) + "?done=deleted", err
}

func (l *Login) webhookTest(v tenantConsoleView) (string, error) {
	_, err := l.cfg.API.TestWebhook(v.r.Context(), apigen.TestWebhookRequestObject{Whk: v.id()})
	return v.webhookDone("webhook_tested"), err
}

func (l *Login) webhookReplay(v tenantConsoleView) (string, error) {
	_, err := l.cfg.API.ReplayWebhookDelivery(v.r.Context(), apigen.ReplayWebhookDeliveryRequestObject{Whd: v.text("delivery")})
	return v.webhookDone("replayed"), err
}
