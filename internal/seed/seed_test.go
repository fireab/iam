package seed

import (
	"bytes"
	"context"
	"regexp"
	"strings"
	"testing"

	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/platform/db/dbtest"
)

func TestRunIsIdempotent(t *testing.T) {
	d := dbtest.New(t)
	ctx := context.Background()
	var first, second bytes.Buffer
	if err := Run(ctx, d.Pool, &first); err != nil {
		t.Fatal(err)
	}
	secret := regexp.MustCompile(`client_secret: (\S+)`).FindStringSubmatch(first.String())
	if secret == nil {
		t.Fatalf("no secret printed:\n%s", first.String())
	}
	if err := Run(ctx, d.Pool, &second); err != nil {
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
	if _, err := auth.Authenticate(ctx, clients.Credentials{ClientID: "sample-web", Secret: secret[1]}); err != nil {
		t.Fatalf("seeded secret: %v", err)
	}
}
