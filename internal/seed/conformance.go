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
// codes and refresh tokens are bound to their Client) and a third for its
// client_secret_post module.
const (
	ConformanceClient     = "conformance-1"
	ConformanceClient2    = "conformance-2"
	ConformanceClientPost = "conformance-post"
	ConformanceEmail      = "conformance@example.com"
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
		for id, secret := range map[string]*string{
			ConformanceClient: &out.ClientSecret, ConformanceClient2: &out.Client2Secret, ConformanceClientPost: &out.PostClientSecret,
		} {
			if *secret, err = conformanceClient(ctx, tx, t.ID, id, redirectURI, by); err != nil {
				return err
			}
		}
		ident, err := identity.LookupEmail(ctx, tx, ConformanceEmail)
		switch {
		case err == nil:
			account = ident.AccountID
			return nil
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
		return nil
	})
	if err != nil {
		return ConformanceSecrets{}, err
	}
	hasher, err := identity.NewHasher(identity.DefaultArgon2, identity.DefaultPool)
	if err != nil {
		return ConformanceSecrets{}, err
	}
	out.Password = newDevPassword()
	if err := identity.NewPasswords(pool, hasher, identity.NewBreachCheck(nil)).Set(ctx, account, out.Password, 0, by); err != nil {
		return ConformanceSecrets{}, err
	}
	return out, nil
}

// conformanceClient creates one confidential client_secret_basic Client, or
// gives the existing one a new secret, and returns the secret.
func conformanceClient(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, clientID, redirectURI string, by audit.Actor) (string, error) {
	existing, err := clients.Lookup(ctx, tx, clientID)
	switch {
	case err == nil:
		if len(existing.RedirectURIs) != 1 || existing.RedirectURIs[0] != redirectURI {
			return "", fmt.Errorf("seed: client %s is registered for %v, not %s", clientID, existing.RedirectURIs, redirectURI)
		}
		return clients.ResetSecret(ctx, tx, existing, by)
	case !errors.Is(err, clients.ErrNotFound):
		return "", err
	}
	_, secret, err := clients.Create(ctx, tx, clients.NewClient{
		ClientID: clientID, Name: "OpenID conformance " + clientID, Type: clients.TypeConfidential,
		AuthMethod: clients.AuthClientSecretBasic, OwnerTenantID: &tenantID, Development: true,
		// The Basic OP plan sends no PKCE (docs/08 §1.1 allows the opt-out
		// for confidential Clients only).
		PKCEOptional:  true,
		AllowedScopes: []string{"openid", "profile", "email", "offline_access"},
		RedirectURIs:  []string{redirectURI},
	}, by)
	return secret, err
}
