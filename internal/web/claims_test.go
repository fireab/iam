package web_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/tenancy"
	"github.com/fireab/iam/internal/token"
)

// claimsEnv is a Client with Tenant Attributes, Roles and Claim Mappings
// to try.
type claimsEnv struct {
	*env
	a api
	b *browser
}

func newClaimsEnv(t *testing.T, platform bool, scopes string) claimsEnv {
	t.Helper()
	e := newEnv(t, fastArgon2)
	c := claimsEnv{env: e, a: e.newAPI(t, true, platform)}
	e.exec(t, `UPDATE clients SET allowed_scopes = string_to_array($2, ' ') WHERE client_id = $1`, c.a.id, scopes)
	c.inTenant(t, func(ctx context.Context, tx pgx.Tx) error {
		for _, d := range []tenancy.AttributeDef{
			{Key: "employee_id", Type: tenancy.AttributeString}, {Key: "hectares", Type: tenancy.AttributeNumber},
		} {
			if _, err := tenancy.DefineAttribute(ctx, tx, e.tenantID, d, system); err != nil {
				return err
			}
		}
		_, err := tenancy.UpdateAttributes(ctx, tx, e.tenantID, c.membership(ctx, t, tx), tenancy.Attributes{"employee_id": "E-1"}, system)
		return err
	})
	c.b = e.browser(t)
	return c
}

func (c claimsEnv) membership(ctx context.Context, t *testing.T, tx pgx.Tx) uuid.UUID {
	t.Helper()
	m, err := tenancy.GetMembership(ctx, tx, c.tenantID, c.acct.ID)
	if err != nil {
		t.Fatal(err)
	}
	return m.ID
}

func (c claimsEnv) mapClaim(t *testing.T, m clients.ClaimMapping) {
	t.Helper()
	c.inTenant(t, func(ctx context.Context, tx pgx.Tx) error {
		return clients.SetClaimMapping(ctx, tx, c.a.client, &c.tenantID, m, system)
	})
}

func (c claimsEnv) signIn(t *testing.T, scope string) tokenResponse {
	t.Helper()
	b := c.b.as(c.a.id)
	tr := b.token(t, url.Values{
		"grant_type": {"authorization_code"}, "code": {b.code(t, scope)},
		"redirect_uri": {redirectURI}, "code_verifier": {codeVerifier}, "client_secret": {c.a.secret},
	})
	if tr.status != http.StatusOK {
		t.Fatalf("sign in: %+v", tr)
	}
	return tr
}

func (c claimsEnv) refresh(t *testing.T, rt string) tokenResponse {
	t.Helper()
	tr := c.b.as(c.a.id).token(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_secret": {c.a.secret}})
	if tr.status != http.StatusOK {
		t.Fatalf("refresh: %+v", tr)
	}
	return tr
}

// claims returns the ID token's, access token's and userinfo claims.
func (c claimsEnv) claims(t *testing.T, tr tokenResponse) (id, at, ui map[string]any) {
	t.Helper()
	_, id = c.verify(t, tr.IDToken)
	_, at = c.verify(t, tr.AccessToken)
	status, ui, _ := c.b.userinfo(t, http.MethodGet, tr.AccessToken)
	if status != http.StatusOK {
		t.Fatalf("userinfo = %d %v", status, ui)
	}
	for name, claims := range map[string]map[string]any{"ID token": id, "access token": at, "userinfo": ui} {
		if claims["tenant_id"] != token.TenantClaim(c.tenantID) {
			t.Errorf("%s: tenant_id = %v", name, claims["tenant_id"])
		}
	}
	return id, at, ui
}

func wantClaim(t *testing.T, what string, claims map[string]any, name string, want any) {
	t.Helper()
	if got, ok := claims[name]; !reflect.DeepEqual(got, want) || ok != (want != nil) {
		t.Errorf("%s: %s = %#v, want %#v", what, name, got, want)
	}
}

// TestClaimMapping (123ru7v3cjg): a mapped claim appears where its mapping
// says, only while its scope is granted, with the Member's value.
func TestClaimMapping(t *testing.T) {
	c := newClaimsEnv(t, false, "openid email tenant:attributes roles offline_access")
	attribute := func(claim, key string) clients.ClaimMapping {
		return clients.ClaimMapping{Claim: claim, Source: clients.SourceAttribute, SourceKey: key, RequiredScope: "tenant:attributes"}
	}
	inID, inAccess, inUserinfo, everywhere := attribute("in_id", "employee_id"), attribute("in_access", "employee_id"), attribute("in_userinfo", "employee_id"), attribute("hectares", "hectares")
	inID.InIDToken, inAccess.InAccessToken, inUserinfo.InUserinfo = true, true, true
	everywhere.InIDToken, everywhere.InAccessToken, everywhere.InUserinfo = true, true, true
	for _, m := range []clients.ClaimMapping{
		inID, inAccess, inUserinfo, everywhere, attribute("nowhere", "employee_id"),
		{Claim: "plan", Source: clients.SourceStatic, StaticValue: json.RawMessage(`{"tier": 1152921504606846977}`), RequiredScope: "openid", InIDToken: true, InAccessToken: true, InUserinfo: true},
		{Claim: "mail", Source: clients.SourceProfile, SourceKey: "email", RequiredScope: "email", InIDToken: true},
		{Claim: "email", Source: clients.SourceProfile, SourceKey: "email", RequiredScope: "email", InIDToken: true},
		{Claim: "groups", Source: clients.SourceRoles, RequiredScope: "roles", InIDToken: true, InUserinfo: true},
	} {
		c.mapClaim(t, m)
	}
	// A row that validation would refuse still cannot change the Tenant.
	c.exec(t, `INSERT INTO claim_mappings (id, client_id, tenant_id, claim_name, source, static_value, required_scope, in_id_token)
		VALUES ($1, $2, $3, 'tenant_id', 'static', '"ten_other"', 'openid', true)`, uuid.New(), c.a.client.ID, c.tenantID)

	all := []string{"in_id", "in_access", "in_userinfo", "hectares", "nowhere", "mail", "email", "groups"}
	id, at, ui := c.claims(t, c.signIn(t, "openid"))
	for what, claims := range map[string]map[string]any{"ID token, openid only": id, "access token, openid only": at, "userinfo, openid only": ui} {
		for _, name := range all {
			wantClaim(t, what, claims, name, nil)
		}
		wantClaim(t, what, claims, "plan", map[string]any{"tier": 1152921504606846977.0})
	}

	tr := c.signIn(t, "openid email tenant:attributes roles offline_access")
	for name, raw := range map[string]string{"ID token": tr.IDToken, "access token": tr.AccessToken} {
		payload, err := base64.RawURLEncoding.DecodeString(strings.Split(raw, ".")[1])
		if err != nil || !strings.Contains(string(payload), "1152921504606846977") {
			t.Errorf("%s does not keep the number exact: %s (%v)", name, payload, err)
		}
	}
	check := func(when string, tr tokenResponse, employee, hectares any) {
		t.Helper()
		id, at, ui := c.claims(t, tr)
		for _, x := range []struct {
			what   string
			claims map[string]any
			own    string
		}{{"ID token", id, "in_id"}, {"access token", at, "in_access"}, {"userinfo", ui, "in_userinfo"}} {
			for _, name := range []string{"in_id", "in_access", "in_userinfo", "nowhere"} {
				want := employee
				if name != x.own {
					want = nil
				}
				wantClaim(t, when+", "+x.what, x.claims, name, want)
			}
			wantClaim(t, when+", "+x.what, x.claims, "hectares", hectares)
		}
		wantClaim(t, when+", ID token", id, "mail", userEmail)
		wantClaim(t, when+", ID token", id, "email", userEmail)
		wantClaim(t, when+", ID token", id, "groups", []any{})
		wantClaim(t, when+", userinfo", ui, "groups", []any{})
	}
	check("sign-in", tr, "E-1", nil) // no value for hectares: no claim
	c.inTenant(t, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tenancy.UpdateAttributes(ctx, tx, c.tenantID, c.membership(ctx, t, tx), tenancy.Attributes{"employee_id": "E-2", "hectares": 2.5}, system)
		return err
	})
	tr = c.refresh(t, tr.RefreshToken)
	check("refresh", tr, "E-2", 2.5)

	// Once the Member may not enter the Tenant, userinfo has no more of it.
	c.exec(t, `UPDATE memberships SET status = 'suspended' WHERE account_id = $1`, c.acct.ID)
	status, ui, _ := c.b.userinfo(t, http.MethodGet, tr.AccessToken)
	if status != http.StatusOK || ui["email"] != userEmail {
		t.Errorf("userinfo of a suspended Member = %d %v", status, ui)
	}
	for _, name := range []string{"in_userinfo", "hectares", "groups", "plan"} {
		wantClaim(t, "userinfo of a suspended Member", ui, name, nil)
	}
}

// TestTenantOverridesClaimMapping: a Tenant's own mapping replaces the one
// for every Tenant, in that Tenant.
func TestTenantOverridesClaimMapping(t *testing.T) {
	c := newClaimsEnv(t, true, "openid tenant:attributes")
	claim := func(value string) clients.ClaimMapping {
		return clients.ClaimMapping{Claim: "badge", Source: clients.SourceStatic, StaticValue: json.RawMessage(value), RequiredScope: "openid", InAccessToken: true}
	}
	if err := c.d.Pool.InPlatformTx(context.Background(), func(tx pgx.Tx) error {
		return clients.SetClaimMapping(context.Background(), tx, c.a.client, nil, claim(`"platform"`), system)
	}); err != nil {
		t.Fatal(err)
	}
	_, at, _ := c.claims(t, c.signIn(t, "openid tenant:attributes"))
	wantClaim(t, "for every Tenant", at, "badge", "platform")
	c.mapClaim(t, claim(`"own"`))
	_, at, _ = c.claims(t, c.signIn(t, "openid tenant:attributes"))
	wantClaim(t, "the Tenant's own", at, "badge", "own")
	hidden := claim(`"own"`)
	hidden.InAccessToken = false
	c.mapClaim(t, hidden)
	_, at, _ = c.claims(t, c.signIn(t, "openid tenant:attributes"))
	wantClaim(t, "hidden by the Tenant", at, "badge", nil)
}

// TestPermissionScopes: a custom scope that is a Permission is granted only
// while the Member holds it at this Client; any other never.
func TestPermissionScopes(t *testing.T) {
	const asked = "openid offline_access inventory:read inventory:write hr elsewhere:read"
	c := newClaimsEnv(t, false, asked)
	gated := clients.ClaimMapping{Claim: "employee_id", Source: clients.SourceAttribute, SourceKey: "employee_id", RequiredScope: "inventory:read", InAccessToken: true}
	// A gate that names another API's Permission, past the validation, still
	// does not bring the scope into effect.
	c.exec(t, `INSERT INTO claim_mappings (id, client_id, tenant_id, claim_name, source, static_value, required_scope)
		VALUES ($1, $2, $3, 'x', 'static', '1', 'elsewhere:read')`, uuid.New(), c.a.client.ID, c.tenantID)
	var writer uuid.UUID
	c.inTenant(t, func(ctx context.Context, tx pgx.Tx) error {
		for _, p := range []string{"inventory:read", "inventory:write"} {
			if _, err := clients.DeclarePermission(ctx, tx, c.a.client, p, "", system); err != nil {
				return err
			}
		}
		reader, err := clients.DefineRole(ctx, tx, c.a.client, clients.NewRole{Name: "reader", Permissions: []string{"inventory:read"}}, system)
		if err != nil {
			return err
		}
		w, err := clients.DefineRole(ctx, tx, c.a.client, clients.NewRole{Name: "writer", Permissions: []string{"inventory:write"}}, system)
		if err != nil {
			return err
		}
		writer = w.ID
		if err := clients.SetClaimMapping(ctx, tx, c.a.client, &c.tenantID, gated, system); err != nil {
			return err
		}
		gated.Claim, gated.RequiredScope = "writer_id", "inventory:write"
		if err := clients.SetClaimMapping(ctx, tx, c.a.client, &c.tenantID, gated, system); err != nil {
			return err
		}
		return clients.AssignRole(ctx, tx, c.tenantID, c.membership(ctx, t, tx), reader.ID, system)
	})
	check := func(when string, tr tokenResponse, writerID any, want ...string) {
		t.Helper()
		_, at, _ := c.claims(t, tr)
		status, body, _ := c.a.introspect(t, url.Values{"token": {tr.AccessToken}})
		if status != http.StatusOK {
			t.Fatalf("introspection = %d %v", status, body)
		}
		for what, got := range map[string]any{"token": at["scope"], "introspection": body["scope"]} {
			s, _ := got.(string)
			if scopes := strings.Fields(s); !slices.Equal(scopes, want) {
				t.Errorf("%s, %s: scope = %v, want %v", when, what, scopes, want)
			}
		}
		wantClaim(t, when, at, "employee_id", "E-1")
		wantClaim(t, when, at, "writer_id", writerID)
		wantClaim(t, when, at, "permissions", nil) // needs the roles scope
	}
	tr := c.signIn(t, asked)
	check("sign-in", tr, nil, "openid", "offline_access", "inventory:read")
	change := func(fn func(context.Context, pgx.Tx, uuid.UUID) error) {
		t.Helper()
		c.inTenant(t, func(ctx context.Context, tx pgx.Tx) error { return fn(ctx, tx, c.membership(ctx, t, tx)) })
	}
	change(func(ctx context.Context, tx pgx.Tx, m uuid.UUID) error {
		return clients.AssignRole(ctx, tx, c.tenantID, m, writer, system)
	})
	tr = c.refresh(t, tr.RefreshToken)
	check("refresh with the Permission", tr, "E-1", "openid", "offline_access", "inventory:read", "inventory:write")
	change(func(ctx context.Context, tx pgx.Tx, m uuid.UUID) error {
		return clients.UnassignRole(ctx, tx, c.tenantID, m, writer, system)
	})
	if _, body, _ := c.a.introspect(t, url.Values{"token": {tr.AccessToken}}); body["scope"] != "openid offline_access inventory:read" {
		t.Errorf("introspection after the loss: scope = %v", body["scope"])
	}
	tr = c.refresh(t, tr.RefreshToken)
	check("refresh after the loss", tr, nil, "openid", "offline_access", "inventory:read")
	// Narrowed to a scope that is not in effect: openid stays, so the ID
	// token still names the Tenant (claims checks it) and the session.
	tr = c.b.as(c.a.id).token(t, url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {tr.RefreshToken}, "client_secret": {c.a.secret}, "scope": {"inventory:write"},
	})
	if tr.status != http.StatusOK {
		t.Fatalf("narrowed refresh: %+v", tr)
	}
	id, at, _ := c.claims(t, tr)
	if at["scope"] != "openid" || id["sid"] == nil || id["tenant"] == nil {
		t.Errorf("narrowed refresh: scope = %v, ID token = %v", at["scope"], id)
	}
}
