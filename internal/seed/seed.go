// Package seed creates the development data of M1: one Tenant, sample
// Clients and a dev Account for local apps and the conformance tests (docs/12-plan.md, M1).
// It is idempotent and refuses to run outside IAM_ENV=dev.
package seed

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/tenancy"
)

// TenantSlug is the seeded Tenant.
const TenantSlug = "dev"

// sampleClients are the seeded Clients, owned by the seeded Tenant. The SPA
// is a Third-party Client, so its first login shows the Consent page. The
// backend is a Service Client with every Management API scope.
func sampleClients() []clients.NewClient {
	scopes := []string{"openid", "profile", "email", "offline_access"}
	return []clients.NewClient{
		{
			ClientID: "sample-spa", Name: "Sample SPA", Type: clients.TypePublic, AuthMethod: clients.AuthNone,
			Development: true, AllowedScopes: scopes,
			RedirectURIs:           []string{"http://localhost:3000/callback"},
			PostLogoutRedirectURIs: []string{"http://localhost:3000/"},
		},
		{
			ClientID: "sample-web", Name: "Sample web app", Type: clients.TypeConfidential, AuthMethod: clients.AuthClientSecretBasic,
			Development: true, FirstParty: true, AllowedScopes: scopes,
			RedirectURIs:           []string{"http://localhost:4000/callback"},
			PostLogoutRedirectURIs: []string{"http://localhost:4000/"},
		},
		{
			// For the Management API (docs/04 F6).
			ClientID: "sample-backend", Name: "Sample backend", Type: clients.TypeService, AuthMethod: clients.AuthClientSecretBasic,
			Service: &clients.ServiceSettings{APIScopes: clients.APIScopes},
		},
	}
}

// DevEmail is the seeded development Account.
const DevEmail = "dev@example.com"

// Run creates whatever is missing and reports to out. Secrets (a new
// client_secret_basic Client's secret, the dev Account's password) are
// printed once and cannot be shown again. With resetSecrets, the existing
// seeded secrets are replaced and printed once, for a developer who lost
// theirs.
func Run(ctx context.Context, pool *db.Pool, out io.Writer, resetSecrets bool) error {
	by := audit.Actor{Type: audit.ActorSystem}
	var devAccount *uuid.UUID // set when its password must be (re)set
	var existingDev *uuid.UUID
	err := pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		t, err := tenancy.GetBySlug(ctx, tx, TenantSlug)
		switch {
		case errors.Is(err, tenancy.ErrNotFound):
			if t, err = tenancy.CreateTenant(ctx, tx, TenantSlug, "Dev Tenant", by); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(out, "created tenant %s (%s)\n", t.Slug, t.ID)
		case err != nil:
			return err
		default:
			_, _ = fmt.Fprintf(out, "tenant %s exists (%s)\n", t.Slug, t.ID)
		}
		for _, nc := range sampleClients() {
			nc.OwnerTenantID = &t.ID
			existing, err := clients.Lookup(ctx, tx, nc.ClientID)
			switch {
			case err == nil && resetSecrets && existing.AuthMethod.UsesSecret():
				secret, err := clients.ResetSecret(ctx, tx, existing, by)
				if err != nil {
					return err
				}
				_, _ = fmt.Fprintf(out, "client %s exists; new secret:\n  client_secret: %s  (shown once; store it now)\n", nc.ClientID, secret)
				continue
			case err == nil:
				_, _ = fmt.Fprintf(out, "client %s exists (secret not shown again; use --reset-secret)\n", nc.ClientID)
				continue
			case !errors.Is(err, clients.ErrNotFound):
				return err
			}
			c, secret, err := clients.Create(ctx, tx, nc, by)
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintf(out, "created client %s (%s, %s)\n", c.ClientID, c.Type, c.AuthMethod)
			if secret != "" {
				_, _ = fmt.Fprintf(out, "  client_secret: %s  (shown once; store it now)\n", secret)
			}
		}

		// A dev Account that can sign in: active, verified email, Member of
		// the dev Tenant.
		var accountID uuid.UUID
		ident, err := identity.LookupEmail(ctx, tx, DevEmail)
		switch {
		case errors.Is(err, identity.ErrNotFound):
			acc, ident, err := identity.CreateAccount(ctx, tx, identity.NewAccount{
				Email: DevEmail, DisplayName: "Dev User", Status: identity.StatusActive,
			}, by)
			if err != nil {
				return err
			}
			if _, err := identity.MarkVerified(ctx, tx, ident.ID, by); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(out, "created account %s (%s)\n", DevEmail, acc.ID)
			accountID, devAccount = acc.ID, &acc.ID
		case err != nil:
			return err
		case resetSecrets:
			accountID, devAccount = ident.AccountID, &ident.AccountID
		default:
			accountID, existingDev = ident.AccountID, &ident.AccountID
		}
		return ensureMember(ctx, tx, t.ID, accountID, by)
	})
	if err != nil {
		return err
	}
	// Hashing runs outside the transaction above (Passwords uses its own).
	hasher, err := identity.NewHasher(identity.DefaultArgon2, identity.DefaultPool)
	if err != nil {
		return err
	}
	passwords := identity.NewPasswords(pool, hasher, identity.NewBreachCheck(nil), nil)
	if existingDev != nil {
		// An earlier run may have stopped between creating the Account and
		// setting its password.
		if _, err := passwords.Info(ctx, *existingDev); errors.Is(err, identity.ErrNotFound) {
			devAccount = existingDev
		} else if err != nil {
			return err
		} else {
			_, _ = fmt.Fprintf(out, "account %s exists (password not shown again; use --reset-secret)\n", DevEmail)
		}
	}
	if devAccount == nil {
		return nil
	}
	password := newDevPassword()
	if err := passwords.Set(ctx, *devAccount, password, 0, by); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "  password for %s: %s  (shown once; store it now)\n", DevEmail, password)
	return nil
}

// newDevPassword returns a random 20-character password.
func newDevPassword() string {
	b := make([]byte, 15)
	_, _ = rand.Read(b) // crypto/rand.Read never fails (Go 1.24+)
	return base64.RawURLEncoding.EncodeToString(b)
}

// ensureMember makes the Account an active Member of the Tenant, if it is
// not one yet (ADR 0002: Accounts reach a Tenant only through a Membership).
// An existing Membership is left as it is, whatever its status.
func ensureMember(ctx context.Context, tx pgx.Tx, tenantID, accountID uuid.UUID, by audit.Actor) error {
	_, err := tenancy.AddMember(ctx, tx, tenancy.NewMembership{
		TenantID: tenantID, AccountID: accountID, Status: tenancy.MembershipActive, AddedVia: tenancy.AddedViaSeed,
	}, by)
	if errors.Is(err, tenancy.ErrAlreadyMember) {
		return nil
	}
	return err
}
