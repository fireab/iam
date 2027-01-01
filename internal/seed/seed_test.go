package seed

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/platform/db/dbtest"
)

func TestRunIsIdempotent(t *testing.T) {
	d := dbtest.New(t)
	ctx := context.Background()
	var first, second bytes.Buffer
	if err := Run(ctx, d.Pool, &first, false); err != nil {
		t.Fatal(err)
	}
	secret := regexp.MustCompile(`client_secret: (\S+)`).FindStringSubmatch(first.String())
	if secret == nil {
		t.Fatalf("no secret printed:\n%s", first.String())
	}
	if err := Run(ctx, d.Pool, &second, false); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(second.String(), "created") || strings.Contains(second.String(), secret[1]) {
		t.Fatalf("second run created something or showed the secret again:\n%s", second.String())
	}
	// The printed secret authenticates the seeded confidential Client.
	auth, err := clients.NewAuthenticator(clients.NewRegistry(d.Pool, nil), d.Pool, "http://localhost:8080/oauth/token")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := auth.Authenticate(ctx, clients.Credentials{ClientID: "sample-web", Secret: secret[1], SecretVia: clients.SecretInBasicHeader}); err != nil {
		t.Fatalf("seeded secret: %v", err)
	}
	// --reset-secret prints a new secret that replaces the old one.
	var third bytes.Buffer
	if err := Run(ctx, d.Pool, &third, true); err != nil {
		t.Fatal(err)
	}
	reset := regexp.MustCompile(`client_secret: (\S+)`).FindStringSubmatch(third.String())
	if reset == nil || reset[1] == secret[1] {
		t.Fatalf("reset printed no new secret:\n%s", third.String())
	}
	if _, err := auth.Authenticate(ctx, clients.Credentials{ClientID: "sample-web", Secret: secret[1], SecretVia: clients.SecretInBasicHeader}); err == nil {
		t.Error("old secret still works after reset")
	}
	if _, err := auth.Authenticate(ctx, clients.Credentials{ClientID: "sample-web", Secret: reset[1], SecretVia: clients.SecretInBasicHeader}); err != nil {
		t.Errorf("reset secret: %v", err)
	}
}

func TestConformance(t *testing.T) {
	d := dbtest.New(t)
	ctx := context.Background()
	const redirect = "https://localhost.emobix.co.uk:8443/test/a/central-iam/callback"
	if _, err := Conformance(ctx, d.Pool, redirect); err == nil {
		t.Fatal("conformance seeded without the dev Tenant")
	}
	if err := Run(ctx, d.Pool, io.Discard, false); err != nil {
		t.Fatal(err)
	}
	first, err := Conformance(ctx, d.Pool, redirect)
	if err != nil {
		t.Fatal(err)
	}
	if first.ClientSecret == "" || first.Client2Secret == "" || first.PostClientSecret == "" || first.Password == "" {
		t.Fatalf("missing secrets: %+v", first.ClientID)
	}
	// A second run issues new secrets; the old ones stop working.
	second, err := Conformance(ctx, d.Pool, redirect)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := clients.NewAuthenticator(clients.NewRegistry(d.Pool, nil), d.Pool, "http://localhost:8080/oauth/token")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := auth.Authenticate(ctx, clients.Credentials{ClientID: ConformanceClient, Secret: first.ClientSecret, SecretVia: clients.SecretInBasicHeader}); err == nil {
		t.Error("old conformance secret still works")
	}
	for id, secret := range map[string]string{ConformanceClient: second.ClientSecret, ConformanceClient2: second.Client2Secret} {
		if _, err := auth.Authenticate(ctx, clients.Credentials{ClientID: id, Secret: secret, SecretVia: clients.SecretInBasicHeader}); err != nil {
			t.Errorf("%s: %v", id, err)
		}
	}
	// The third one is client_secret_post: its secret goes in the form body.
	post := clients.Credentials{ClientID: ConformanceClientPost, Secret: second.PostClientSecret, SecretVia: clients.SecretInFormBody}
	if _, err := auth.Authenticate(ctx, post); err != nil {
		t.Errorf("%s: %v", ConformanceClientPost, err)
	}
	// The Account has what the phone scope reads.
	if err := d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		i, err := identity.Lookup(ctx, tx, identity.KindPhone, ConformancePhone)
		if err == nil && (!i.Verified() || !i.Primary) {
			t.Errorf("conformance phone = %+v", i)
		}
		return err
	}); err != nil {
		t.Error(err)
	}
	// Clients registered for another redirect URI are not silently reused.
	if _, err := Conformance(ctx, d.Pool, "https://elsewhere.example/callback"); err == nil {
		t.Error("reused clients registered for another redirect URI")
	}
}

// TestAPITests: the seed gives every variable of the Postman environment that
// is not an address, and each call makes new ones.
func TestAPITests(t *testing.T) {
	d := dbtest.New(t)
	first, err := APITests(context.Background(), d.Pool)
	if err != nil {
		t.Fatal(err)
	}
	second, err := APITests(context.Background(), d.Pool)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile("../../api/postman/compose.environment.json")
	if err != nil {
		t.Fatal(err)
	}
	var environment struct{ Values []struct{ Key, Value string } }
	if err := json.Unmarshal(b, &environment); err != nil {
		t.Fatal(err)
	}
	for _, v := range environment.Values {
		switch {
		case strings.HasSuffix(v.Key, "Url"):
		case v.Value != "":
			t.Errorf("the committed environment has a value for %s", v.Key)
		case first[v.Key] == "":
			t.Errorf("no value for %s", v.Key)
		case first[v.Key] == second[v.Key] && v.Key != "web_redirect_uri":
			t.Errorf("%s is the same in the next call", v.Key)
		}
	}
	if len(first) != len(environment.Values)-2 {
		t.Errorf("%d variables, the environment has %d", len(first), len(environment.Values)-2)
	}
}

// TestUITests: every person, Tenant and Client is complete, and each call
// makes new ones.
func TestUITests(t *testing.T) {
	d := dbtest.New(t)
	first, err := UITests(context.Background(), d.Pool)
	if err != nil {
		t.Fatal(err)
	}
	second, err := UITests(context.Background(), d.Pool)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range uiTestPeople {
		got := first.People[p.key]
		if got.Email == "" || got.Password == "" || len(got.Members) != len(p.tenants) || got.Email == second.People[p.key].Email {
			t.Errorf("%s: %d Memberships, want %d; email %q, in the next call %q", p.key, len(got.Members), len(p.tenants), got.Email, second.People[p.key].Email)
		}
	}
	for key := range uiTestTenants {
		if first.Tenants[key].ID == "" || first.Tenants[key].Slug == second.Tenants[key].Slug {
			t.Errorf("Tenant %s is missing, or the same in the next call", key)
		}
	}
	if len(first.Clients) != 3 {
		t.Errorf("%d Clients, want 3", len(first.Clients))
	}
	for key, c := range first.Clients {
		if c.Secret == "" || c.BaseURL == "" || c.ClientID == second.Clients[key].ClientID {
			t.Errorf("Client %s is incomplete, or the same in the next call", key)
		}
	}
}
