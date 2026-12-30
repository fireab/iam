package seed

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"

	"github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/tenancy"
)

// APITests creates what the API tests in api/postman need and returns it as
// the variables of their Postman environment: a Tenant with three Service
// Clients and an app, and another Tenant with a Member. Every call makes new
// ones, so the keys are shown here only and nothing existing is changed.
func APITests(ctx context.Context, pool *db.Pool) (map[string]string, error) {
	by := audit.Actor{Type: audit.ActorSystem}
	run := uuid.NewString()[:8]
	out := map[string]string{}
	err := pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		t, err := tenancy.CreateTenant(ctx, tx, "api-test-"+run, "API test Tenant", by)
		if err != nil {
			return err
		}
		out["tenant_id"] = "ten_" + t.ID.String()
		for _, c := range []struct {
			name   string
			scopes []string
		}{
			{"backend", clients.APIScopes},
			{"reader", []string{"users:read"}},
			{"limited", []string{"users:read"}}, // to use up its rate limit
		} {
			public, private, err := assertionKey()
			if err != nil {
				return err
			}
			created, _, err := clients.Create(ctx, tx, clients.NewClient{
				ClientID: "api-test-" + c.name + "-" + run, Name: "API test " + c.name, Type: clients.TypeService,
				AuthMethod: clients.AuthPrivateKeyJWT, OwnerTenantID: &t.ID, Keys: []json.RawMessage{public},
				Service: &clients.ServiceSettings{APIScopes: c.scopes},
			}, by)
			if err != nil {
				return err
			}
			out[c.name+"_client_id"], out[c.name+"_cli"], out[c.name+"_key"] = created.ClientID, "cli_"+created.ID.String(), string(private)
		}

		const redirectURI = "http://localhost:4000/callback" // nothing needs to listen there
		app, secret, err := clients.Create(ctx, tx, clients.NewClient{
			ClientID: "api-test-app-" + run, Name: "API test app", Type: clients.TypeConfidential, AuthMethod: clients.AuthClientSecretPost,
			OwnerTenantID: &t.ID, Development: true, FirstParty: true, // so it shows no Consent page
			AllowedScopes: []string{"openid", "offline_access", "roles"}, RedirectURIs: []string{redirectURI},
		}, by)
		if err != nil {
			return err
		}
		out["web_client_id"], out["web_cli"], out["web_client_secret"], out["web_redirect_uri"] = app.ClientID, "cli_"+app.ID.String(), secret, redirectURI

		other, err := tenancy.CreateTenant(ctx, tx, "api-test-other-"+run, "Other API test Tenant", by)
		if err != nil {
			return err
		}
		acc, _, err := identity.CreateAccount(ctx, tx, identity.NewAccount{
			Email: "other-" + run + "@example.com", DisplayName: "Other Tenant's Member", Status: identity.StatusActive,
		}, by)
		if err != nil {
			return err
		}
		m, err := tenancy.AddMember(ctx, tx, tenancy.NewMembership{
			TenantID: other.ID, AccountID: acc.ID, Status: tenancy.MembershipActive, AddedVia: tenancy.AddedViaSeed,
		}, by)
		out["other_member_id"] = "mem_" + m.ID.String()
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("seed: api tests: %w", err)
	}
	return out, nil
}

// assertionKey is a new ES256 key as JWKs.
func assertionKey() (public, private []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	jwk := jose.JSONWebKey{Key: key, KeyID: "api-test", Algorithm: string(jose.ES256), Use: "sig"}
	if private, err = json.Marshal(jwk); err != nil {
		return nil, nil, err
	}
	public, err = json.Marshal(jwk.Public())
	return public, private, err
}
