package oidcprovider

import (
	"net/url"
	"slices"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/fireab/iam/internal/clients"
)

// LoginPath is where the provider sends the browser to log in, with the
// AuthRequest ID in the authRequest query parameter (docs/04 F1).
const LoginPath = "/login"

// idTokenLifetime is the ID token lifetime (docs/03 §7).
const idTokenLifetime = 5 * time.Minute

// client presents a registered Client to zitadel/oidc. Redirect URIs were
// validated at registration and are matched exactly (docs/08 §1.2).
type client struct {
	c clients.Client
	// asserted: this request's client assertion was verified
	// (Provider.clientAssertion).
	asserted bool
}

var _ op.Client = client{}

func (c client) GetID() string                    { return c.c.ClientID }
func (c client) RedirectURIs() []string           { return c.c.RedirectURIs }
func (c client) PostLogoutRedirectURIs() []string { return c.c.PostLogoutRedirectURIs }

// ApplicationType: public Clients are browser or native apps using PKCE;
// confidential ones are server-side web apps.
func (c client) ApplicationType() op.ApplicationType {
	if c.c.Type == clients.TypePublic {
		return op.ApplicationTypeUserAgent
	}
	return op.ApplicationTypeWeb
}

func (c client) AuthMethod() oidc.AuthMethod {
	if c.asserted {
		// The library then asks AuthorizeClientIDSecret, which knows.
		return oidc.AuthMethodPost
	}
	switch c.c.AuthMethod {
	case clients.AuthPrivateKeyJWT:
		return oidc.AuthMethodPrivateKeyJWT
	case clients.AuthClientSecretBasic:
		return oidc.AuthMethodBasic
	case clients.AuthClientSecretPost:
		return oidc.AuthMethodPost
	default:
		return oidc.AuthMethodNone
	}
}

// ResponseTypes is code only: no implicit or hybrid flows (docs/08 §1.1).
func (c client) ResponseTypes() []oidc.ResponseType {
	if c.c.Type == clients.TypeService {
		return nil
	}
	return []oidc.ResponseType{oidc.ResponseTypeCode}
}

// GrantTypes: a Service Client has client_credentials only, and no other
// Client has it (docs/03 §3).
func (c client) GrantTypes() []oidc.GrantType {
	if c.c.Type == clients.TypeService {
		return []oidc.GrantType{oidc.GrantTypeClientCredentials}
	}
	return []oidc.GrantType{oidc.GrantTypeCode, oidc.GrantTypeRefreshToken}
}

func (c client) LoginURL(authRequestID string) string {
	return LoginPath + "?" + url.Values{"authRequest": {authRequestID}}.Encode()
}

// AccessTokenType: JWT access tokens (RFC 9068, docs/03 §7).
func (c client) AccessTokenType() op.AccessTokenType { return op.AccessTokenTypeJWT }
func (c client) IDTokenLifetime() time.Duration      { return idTokenLifetime }

// DevMode allows the http loopback redirect URIs of development Clients.
func (c client) DevMode() bool { return c.c.Development }

//nolint:revive // the name is fixed by op.Client
func (c client) RestrictAdditionalIdTokenScopes() func([]string) []string {
	return func(s []string) []string { return s }
}

func (c client) RestrictAdditionalAccessTokenScopes() func([]string) []string {
	return func(s []string) []string { return s }
}

// IsScopeAllowed covers non-standard scopes; CreateAuthRequest also drops
// standard scopes the Client is not registered for.
func (c client) IsScopeAllowed(scope string) bool { return slices.Contains(c.c.AllowedScopes, scope) }

func (c client) IDTokenUserinfoClaimsAssertion() bool { return false }
func (c client) ClockSkew() time.Duration             { return 0 }
