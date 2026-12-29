package clients

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/tenancy"
)

func serviceClient(id string, tenant uuid.UUID) NewClient {
	return NewClient{
		ClientID: id, Name: "Backend", Type: TypeService, AuthMethod: AuthClientSecretBasic, OwnerTenantID: &tenant,
		Service: &ServiceSettings{APIScopes: []string{"users:read", "users:create", "users:read"}},
	}
}

func TestCreateServiceClient(t *testing.T) {
	d, tenant, p := setup(t)
	ctx := context.Background()
	c, secret := create(t, d, serviceClient(p+"-svc", tenant))
	if secret == "" || !slices.Equal(c.Service.APIScopes, []string{"users:read", "users:create"}) || c.Service.OnboardingMethods != nil {
		t.Fatalf("created %+v, secret %t", c.Service, secret != "")
	}
	// No Onboarding Methods is not the same as all of the Tenant Policy's.
	none := serviceClient(p+"-none", tenant)
	none.Service.OnboardingMethods = []string{}
	if c, _ := create(t, d, none); c.Service.OnboardingMethods == nil {
		t.Error("an empty list of Onboarding Methods became nil")
	}

	bad := map[string]func(*NewClient){
		"platform":           func(c *NewClient) { c.OwnerTenantID = nil },
		"no settings":        func(c *NewClient) { c.Service = nil },
		"platform scope":     func(c *NewClient) { c.Service.APIScopes = []string{"platform:tenants"} },
		"sign-in scope":      func(c *NewClient) { c.Service.APIScopes = []string{"openid"} },
		"unknown onboarding": func(c *NewClient) { c.Service.OnboardingMethods = []string{"carrier_pigeon"} },
		"secret post":        func(c *NewClient) { c.AuthMethod = AuthClientSecretPost },
		"no authentication":  func(c *NewClient) { c.AuthMethod = AuthNone },
		"no key":             func(c *NewClient) { c.AuthMethod = AuthPrivateKeyJWT },
		"key not for secret": func(c *NewClient) { c.Keys = []json.RawMessage{json.RawMessage(`{}`)} },
		"redirect URI":       func(c *NewClient) { c.RedirectURIs = []string{"https://a.example.com/cb"} },
		"allowed scopes":     func(c *NewClient) { c.AllowedScopes = []string{"openid"} },
		"first party":        func(c *NewClient) { c.FirstParty = true },
		"PKCE optional":      func(c *NewClient) { c.PKCEOptional = true },
	}
	for name, change := range bad {
		in := serviceClient(p+"-bad", tenant)
		change(&in)
		if err := d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
			_, _, err := Create(ctx, tx, in, system)
			return err
		}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		_, err := Update(ctx, tx, c, Change{RedirectURIs: &[]string{"https://a.example.com/cb"}}, system)
		return err
	}); err == nil {
		t.Error("a Service Client took a redirect URI")
	}
}

// TestServiceSettingsGuards: the database keeps the rules without the code.
func TestServiceSettingsGuards(t *testing.T) {
	d, tenant, p := setup(t)
	ctx := context.Background()
	svc, _ := create(t, d, serviceClient(p+"-svc", tenant))
	spa, _ := create(t, d, publicClient(p+"-spa", tenant))
	var other uuid.UUID
	if err := d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		ten, err := tenancy.CreateTenant(ctx, tx, "other", "Other", system)
		other = ten.ID
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for name, stmt := range map[string]struct {
		sql  string
		args []any
	}{
		"settings of another type": {`INSERT INTO service_client_settings (client_id, tenant_id, api_scopes) VALUES ($1, $2, '{}')`, []any{spa.ID, tenant}},
		"another Tenant":           {`UPDATE service_client_settings SET tenant_id = $2 WHERE client_id = $1`, []any{svc.ID, other}},
		"platform scope":           {`UPDATE service_client_settings SET api_scopes = '{platform:keys}' WHERE client_id = $1`, []any{svc.ID}},
		"Platform Client":          {`UPDATE clients SET owner = 'platform', owner_tenant_id = NULL WHERE id = $1`, []any{svc.ID}},
	} {
		if err := d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, stmt.sql, stmt.args...)
			return err
		}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A change of scopes counts at the next lookup, cache or not.
	reg := NewRegistry(d.Pool, testRedis(t))
	if got, err := reg.Get(ctx, svc.ClientID); err != nil || len(got.Service.APIScopes) != 2 {
		t.Fatalf("lookup = %+v, %v", got.Service, err)
	}
	if err := d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE service_client_settings SET api_scopes = '{users:read}' WHERE client_id = $1`, svc.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if got, err := reg.Get(ctx, svc.ClientID); err != nil || !slices.Equal(got.Service.APIScopes, []string{"users:read"}) {
		t.Fatalf("after the change = %+v, %v", got.Service, err)
	}
}
