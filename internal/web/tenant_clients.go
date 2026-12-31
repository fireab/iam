package web

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"

	"github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/oapi-codegen/nullable"

	"github.com/fireab/iam/internal/clients"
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

// errClientChanged: the page the form was on is an older version.
var errClientChanged = &httpapi.Error{Status: http.StatusPreconditionFailed, Code: "precondition_failed", Title: "The Client changed"}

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
	if !v.checked("all_methods") { // none is not all
		out.OnboardingMethods.Set(append([]apigen.OnboardingMethod{}, choices[apigen.OnboardingMethod](v, "methods")...))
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
	Onboarding  []string // it has
	AllMethods  bool     // instead: whatever the Tenant Policy allows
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
		methods, _ := c.Service.OnboardingMethods.Get()
		d.AllMethods = c.Service.OnboardingMethods.IsNull()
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

// tenantClientSecret replaces the secret. The operation takes no If-Match, so
// the ETag is checked here: loading the answer again must not replace the
// secret that was just copied.
func (l *Login) tenantClientSecret(v tenantConsoleView) (string, error) {
	c, err := l.ownClient(v)
	if err != nil {
		return "", err
	}
	if c.Etag != v.etag() {
		return "", errClientChanged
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
