package seed

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/tenancy"
)

// Conformance Clients and Account for the OpenID Foundation conformance
// suite's Basic OP plan (docs/12-plan.md M1; runbook in docs/11 §8). The
// suite needs two Clients ("client" and "client2", the second to check that
// codes and refresh tokens are bound to their Client), both
// client_secret_basic, and a client_secret_post one for its module of that
// name.
const (
	ConformanceClient     = "conformance-1"
	ConformanceClient2    = "conformance-2"
	ConformanceClientPost = "conformance-post"
	ConformanceEmail      = "conformance@example.com"
	ConformancePhone      = "+251911000000" // for the phone scope; the suite sends it nothing
)

// ConformanceSecrets are what the suite's test configuration needs.
type ConformanceSecrets struct {
	ClientID         string `json:"client_id"`
	ClientSecret     string `json:"client_secret"`
	Client2ID        string `json:"client2_id"`
	Client2Secret    string `json:"client2_secret"`
	PostClientID     string `json:"post_client_id"`
	PostClientSecret string `json:"post_client_secret"`
	Email            string `json:"email"`
	Password         string `json:"password"`
}

// Conformance creates (or resets) the conformance Clients, registered for
// redirectURI, in the seeded Tenant (Run must have created it) and the
// conformance Account, and returns fresh secrets. Every call issues new
// secrets: the suite's configuration is written from them each run.
func Conformance(ctx context.Context, pool *db.Pool, redirectURI string) (ConformanceSecrets, error) {
	if redirectURI == "" {
		return ConformanceSecrets{}, errors.New("seed: conformance needs the suite's redirect URI")
	}
	by := audit.Actor{Type: audit.ActorSystem}
	out := ConformanceSecrets{
		ClientID: ConformanceClient, Client2ID: ConformanceClient2, PostClientID: ConformanceClientPost, Email: ConformanceEmail,
	}
	var account uuid.UUID
	err := pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		t, err := tenancy.GetBySlug(ctx, tx, TenantSlug)
		if err != nil {
			return fmt.Errorf("seed: conformance needs the dev Tenant: %w", err)
		}
		for _, c := range []struct {
			id     string
			method clients.AuthMethod
			secret *string
		}{
			{ConformanceClient, clients.AuthClientSecretBasic, &out.ClientSecret},
			{ConformanceClient2, clients.AuthClientSecretBasic, &out.Client2Secret},
			{ConformanceClientPost, clients.AuthClientSecretPost, &out.PostClientSecret},
		} {
			if *c.secret, err = conformanceClient(ctx, tx, t.ID, c.id, c.method, redirectURI, by); err != nil {
				return err
			}
		}
		ident, err := identity.LookupEmail(ctx, tx, ConformanceEmail)
		switch {
		case err == nil:
			account = ident.AccountID
			return completeConformanceAccount(ctx, tx, t.ID, account, by)
		case !errors.Is(err, identity.ErrNotFound):
			return err
		}
		acc, ident, err := identity.CreateAccount(ctx, tx, identity.NewAccount{
			Email: ConformanceEmail, DisplayName: "Conformance User", Status: identity.StatusActive,
		}, by)
		if err != nil {
			return err
		}
		if _, err := identity.MarkVerified(ctx, tx, ident.ID, by); err != nil {
			return err
		}
		account = acc.ID
		return completeConformanceAccount(ctx, tx, t.ID, account, by)
	})
	if err != nil {
		return ConformanceSecrets{}, err
	}
	hasher, err := identity.NewHasher(identity.DefaultArgon2, identity.DefaultPool)
	if err != nil {
		return ConformanceSecrets{}, err
	}
	out.Password = newDevPassword()
	if err := identity.NewPasswords(pool, hasher, identity.NewBreachCheck(nil), nil).Set(ctx, account, out.Password, 0, by); err != nil {
		return ConformanceSecrets{}, err
	}
	return out, nil
}

// completeConformanceAccount gives the Account what the suite's scopes read (a
// verified phone) and its Membership.
func completeConformanceAccount(ctx context.Context, tx pgx.Tx, tenantID, account uuid.UUID, by audit.Actor) error {
	if _, err := identity.AddVerified(ctx, tx, account, identity.KindPhone, ConformancePhone, by); err != nil {
		return fmt.Errorf("seed: conformance phone: %w", err)
	}
	return ensureMember(ctx, tx, tenantID, account, by)
}

// conformanceClient creates one confidential Client with a secret method, or
// gives the existing one a new secret, and returns the secret.
func conformanceClient(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, clientID string, method clients.AuthMethod, redirectURI string, by audit.Actor) (string, error) {
	existing, err := clients.Lookup(ctx, tx, clientID)
	switch {
	case err == nil:
		if len(existing.RedirectURIs) != 1 || existing.RedirectURIs[0] != redirectURI || existing.AuthMethod != method {
			return "", fmt.Errorf("seed: client %s is registered as %s for %v, not %s for %s",
				clientID, existing.AuthMethod, existing.RedirectURIs, method, redirectURI)
		}
		return clients.ResetSecret(ctx, tx, existing, by)
	case !errors.Is(err, clients.ErrNotFound):
		return "", err
	}
	_, secret, err := clients.Create(ctx, tx, clients.NewClient{
		ClientID: clientID, Name: "OpenID conformance " + clientID, Type: clients.TypeConfidential,
		AuthMethod: method, OwnerTenantID: &tenantID, Development: true,
		// The suite does not answer a Consent page.
		FirstParty: true,
		// The Basic OP plan sends no PKCE (ADR 0007 allows the opt-out
		// for confidential Clients only).
		PKCEOptional:  true,
		AllowedScopes: []string{"openid", "profile", "email", "phone", "offline_access"},
		RedirectURIs:  []string{redirectURI},
	}, by)
	return secret, err
}
