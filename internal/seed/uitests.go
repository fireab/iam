package seed

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/policy"
	"github.com/fireab/iam/internal/tenancy"
)

// UITestData is what the browser tests in test/ui start from, each under the
// name the tests know it by.
type UITestData struct {
	Tenants map[string]UITestTenant `json:"tenants"`
	Clients map[string]UITestClient `json:"clients"`
	People  map[string]UITestPerson `json:"people"`
}

// UITestTenant is a Tenant of the browser tests.
type UITestTenant struct {
	ID   string `json:"id"`
	Slug string `json:"slug"`
	Name string `json:"name"`
}

// UITestClient is a Client of the browser tests (examples/samplerp).
type UITestClient struct {
	ID       string `json:"id"`
	ClientID string `json:"client_id"`
	Secret   string `json:"client_secret"`
	BaseURL  string `json:"base_url"`
}

// UITestPerson is an active Account with a password. Members has the ID of its
// Membership in each Tenant.
type UITestPerson struct {
	Email    string            `json:"email"`
	Name     string            `json:"name"`
	Password string            `json:"password"`
	Members  map[string]string `json:"members"`
}

// uiTestTenants: abay and nile share a Platform Client, lalibela asks for a
// second factor (docs/04 F2), harar for what else Step-up can ask, axum for
// the password again after a minute, office and studio are for the Tenant console, in studio in Amharic, and the
// Platform console suspends workshop.
var uiTestTenants = map[string]string{
	"abay": "Abay Trading", "nile": "Blue Nile Bank", "lalibela": "Lalibela Insurance", "harar": "Harar Coffee", "axum": "Axum Travel",
	"office": "Head Office", "studio": "Studio", "workshop": "Workshop",
}

// uiTestPolicies are the Tenant Policies of those that are not the default.
func uiTestPolicies() map[string]policy.Policy {
	second, long, one, deny := policy.MFAAny, 24, 1, policy.OnLimitDenyNew
	again := policy.Duration(time.Minute) // the shortest there is
	return map[string]policy.Policy{
		"axum":     {Reauth: &policy.Reauth{MaxAge: &again}},
		"lalibela": {MFA: &policy.MFA{Required: &second}},
		"harar": {
			Identifiers: &policy.Identifiers{Required: []string{"phone"}},
			Password:    &policy.Password{MinLength: &long},
			Session:     &policy.Session{MaxActive: &one, OnLimit: &deny},
		},
	}
}

// uiTestPerson is who uiTestPeople describes.
type uiTestPerson struct {
	key, name string
	tenants   []string
	admin     bool // Tenant Admin of them
}

// uiTestPeople has a person for every test that changes their Account, so that
// the tests can run at the same time.
var uiTestPeople = []uiTestPerson{
	{key: "login", name: "Liya Login", tenants: []string{"abay"}},
	{key: "chooser", name: "Kebede Chooser", tenants: []string{"abay", "nile"}},
	{key: "passkey", name: "Petros Passkey", tenants: []string{"abay"}},
	{key: "stepup", name: "Sara Stepup", tenants: []string{"abay", "lalibela"}},
	{key: "consent", name: "Kalkidan Consent", tenants: []string{"abay"}},
	{key: "logout", name: "Lemma Logout", tenants: []string{"abay"}},
	{key: "password", name: "Paulos Password", tenants: []string{"abay"}},
	{key: "mfa", name: "Meron Factor", tenants: []string{"abay"}},
	{key: "devices", name: "Dawit Devices", tenants: []string{"abay"}},
	{key: "leaver", name: "Lidya Leaver", tenants: []string{"abay", "nile"}},
	{key: "deleter", name: "Daniel Deleter", tenants: []string{"abay"}},
	{key: "invited", name: "Ermias Invited"},
	{key: "assigned", name: "Aster Assigned"},
	{key: "amharic", name: "ሰላም ተስፋዬ", tenants: []string{"abay", "nile", "lalibela"}},
	{key: "amharic_steps", name: "ሐና ደምሴ", tenants: []string{"harar"}},
	{key: "amharic_again", name: "አበበ ከበደ", tenants: []string{"axum"}},
	{key: "amharic_portal", name: "ዮናስ ኃይሉ", tenants: []string{"abay"}},
	{key: "amharic_admin", name: "ጽጌ ዓለሙ", tenants: []string{"studio", "lalibela"}, admin: true},
	{key: "forged", name: "Fikru Forged", tenants: []string{"abay"}},
	{key: "member", name: "Mulu Member", tenants: []string{"office"}},
	{key: "abay_admin", name: "Abebe Admin", tenants: []string{"abay"}, admin: true},
	{key: "office_admin", name: "Tigist Admin", tenants: []string{"office"}, admin: true},
}

// uiTestWebhook is where the stack of the tests takes webhooks and logout
// tokens (deploy/uitest/compose.yml): it shares the worker's localhost.
const uiTestWebhook = "http://localhost:8099"

// UITests creates what the browser tests in test/ui need. Every call makes new
// ones, so the secrets are shown here only and nothing existing is changed.
func UITests(ctx context.Context, pool *db.Pool) (UITestData, error) {
	by := audit.Actor{Type: audit.ActorSystem}
	run := uuid.NewString()[:8]
	out := UITestData{Tenants: map[string]UITestTenant{}, Clients: map[string]UITestClient{}, People: map[string]UITestPerson{}}
	tenants, accounts := map[string]uuid.UUID{}, map[string]uuid.UUID{}
	err := pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		for key, name := range uiTestTenants {
			t, err := tenancy.CreateTenant(ctx, tx, key+"-"+run, name, by)
			if err != nil {
				return err
			}
			tenants[key], out.Tenants[key] = t.ID, UITestTenant{ID: "ten_" + t.ID.String(), Slug: t.Slug, Name: name}
		}
		for key, p := range uiTestPolicies() {
			if _, err := policy.SetTenant(ctx, tx, by, tenants[key], p); err != nil {
				return fmt.Errorf("policy of %s: %w", key, err)
			}
		}
		if err := uiTestClients(ctx, tx, by, run, tenants, out.Clients); err != nil {
			return err
		}
		for _, p := range uiTestPeople {
			email := p.key + "-" + run + "@example.com"
			acc, members, err := p.create(ctx, tx, by, email, tenants)
			if err != nil {
				return fmt.Errorf("%s: %w", p.key, err)
			}
			accounts[p.key] = acc
			out.People[p.key] = UITestPerson{Email: email, Name: p.name, Password: newDevPassword(), Members: members}
		}
		return nil
	})
	if err == nil {
		err = enableShop(ctx, pool, by, out.Clients["shop"].ClientID, tenants)
	}
	if err != nil {
		return UITestData{}, fmt.Errorf("seed: ui tests: %w", err)
	}
	hasher, err := identity.NewHasher(identity.DefaultArgon2, identity.DefaultPool)
	if err != nil {
		return UITestData{}, err
	}
	passwords := identity.NewPasswords(pool, hasher, identity.NewBreachCheck(nil), nil)
	for key, account := range accounts {
		if err := passwords.Set(ctx, account, out.People[key].Password, 0, by); err != nil {
			return UITestData{}, fmt.Errorf("seed: ui tests: password of %s: %w", key, err)
		}
	}
	return out, nil
}

// create makes the person's active Account and its Memberships.
func (p uiTestPerson) create(ctx context.Context, tx pgx.Tx, by audit.Actor, email string, tenants map[string]uuid.UUID) (uuid.UUID, map[string]string, error) {
	acc, ident, err := identity.CreateAccount(ctx, tx, identity.NewAccount{Email: email, DisplayName: p.name, Status: identity.StatusActive}, by)
	if err != nil {
		return uuid.Nil, nil, err
	}
	if _, err := identity.MarkVerified(ctx, tx, ident.ID, by); err != nil {
		return uuid.Nil, nil, err
	}
	members := map[string]string{}
	for _, key := range p.tenants {
		m, err := tenancy.AddMember(ctx, tx, tenancy.NewMembership{
			TenantID: tenants[key], AccountID: acc.ID, Status: tenancy.MembershipActive, AddedVia: tenancy.AddedViaSeed, TenantAdmin: p.admin,
		}, by)
		if err != nil {
			return uuid.Nil, nil, err
		}
		members[key] = "mem_" + m.ID.String()
	}
	return acc.ID, members, nil
}

// uiTestClients creates the Clients: shop is a Platform Client that abay,
// nile, harar and axum use, vault belongs to the strict Tenant, and notes is a Third-party
// Client, which asks for Consent.
func uiTestClients(ctx context.Context, tx pgx.Tx, by audit.Actor, run string, tenants map[string]uuid.UUID, out map[string]UITestClient) error {
	abay, lalibela := tenants["abay"], tenants["lalibela"]
	// A browser keeps one cookie jar for all ports of a host: the others
	// have another host than shop, or they would sign each other out.
	for _, c := range []struct {
		key, name, url string
		owner          *uuid.UUID
		firstParty     bool
	}{
		{"shop", "Shop", "http://localhost:4101", nil, true},
		{"vault", "Vault", "http://127.0.0.1:4102", &lalibela, true},
		{"notes", "Notes", "http://127.0.0.1:4103", &abay, false},
	} {
		created, secret, err := clients.Create(ctx, tx, clients.NewClient{
			ClientID: "ui-test-" + c.key + "-" + run, Name: c.name, Type: clients.TypeConfidential, AuthMethod: clients.AuthClientSecretBasic,
			OwnerTenantID: c.owner, FirstParty: c.firstParty, Development: true, AllowedScopes: []string{"openid", "profile", "email"},
			RedirectURIs: []string{c.url + "/callback"}, PostLogoutRedirectURIs: []string{c.url + "/"}, BackchannelLogoutURI: uiTestWebhook + "/logout",
		}, by)
		if err != nil {
			return err
		}
		out[c.key] = UITestClient{ID: "cli_" + created.ID.String(), ClientID: created.ClientID, Secret: secret, BaseURL: c.url}
	}
	return nil
}

// enableShop enables the Platform Client shop in its Tenants, each in its
// own scope, as a Tenant Admin does.
func enableShop(ctx context.Context, pool *db.Pool, by audit.Actor, clientID string, tenants map[string]uuid.UUID) error {
	for _, key := range []string{"abay", "nile", "harar", "axum"} {
		if err := pool.InTenantTx(ctx, tenants[key], func(tx pgx.Tx) error {
			shop, err := clients.Lookup(ctx, tx, clientID)
			if err != nil {
				return err
			}
			return clients.SetEnablement(ctx, tx, tenants[key], shop, true, by)
		}); err != nil {
			return fmt.Errorf("enable shop in %s: %w", key, err)
		}
	}
	return nil
}
