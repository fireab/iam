package clients

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/platform/db/dbgen"
)

// APIScopes are the Management API scopes a Service Client can be given
// (docs/03 §6). The platform:* scopes are not among them. The CHECK in
// migration 00026 has the same list as a second guard.
var APIScopes = []string{
	"users:read", "users:create", "users:update", "memberships:manage", "roles:assign", "sessions:revoke",
	"attributes:write", "clients:manage", "policy:manage", "branding:manage", "audit:read", "webhooks:manage",
}

var onboardingMethods = []string{"email_link", "sms_code", "temp_password"}

// ServiceSettings are what a Service Client may do (docs/05 §2.3).
type ServiceSettings struct {
	// APIScopes caps the scopes of its tokens.
	APIScopes []string `json:"api_scopes"`
	// OnboardingMethods it may use; nil: all of the Tenant Policy's.
	OnboardingMethods []string `json:"onboarding_methods"`
}

// validateService checks what only a Service Client has, and that it has
// nothing of a Client that signs Accounts in.
func (in *NewClient) validateService() []error {
	var errs []error
	if in.OwnerTenantID == nil {
		errs = append(errs, errors.New("a Service Client belongs to a Tenant"))
	}
	if len(in.RedirectURIs)+len(in.PostLogoutRedirectURIs)+len(in.AllowedScopes) > 0 ||
		in.BackchannelLogoutURI != "" || in.FirstParty || in.Development {
		errs = append(errs, errors.New("a Service Client signs nobody in: no redirect or logout URIs, allowed scopes, first_party or development"))
	}
	if in.Service == nil {
		return append(errs, errors.New("a Service Client needs its service settings"))
	}
	settings := ServiceSettings{APIScopes: dedupe(in.Service.APIScopes)}
	if in.Service.OnboardingMethods != nil { // nil and none are different
		settings.OnboardingMethods = dedupe(in.Service.OnboardingMethods)
	}
	in.Service = &settings
	for _, s := range in.Service.APIScopes {
		if !slices.Contains(APIScopes, s) {
			errs = append(errs, fmt.Errorf("%q is not a Management API scope", s))
		}
	}
	for _, m := range in.Service.OnboardingMethods {
		if !slices.Contains(onboardingMethods, m) {
			errs = append(errs, fmt.Errorf("unknown Onboarding Method %q", m))
		}
	}
	return errs
}

func insertServiceSettings(ctx context.Context, q *dbgen.Queries, id, tenantID uuid.UUID, s ServiceSettings) error {
	if err := q.InsertServiceClientSettings(ctx, dbgen.InsertServiceClientSettingsParams{
		ClientID: id, TenantID: tenantID, ApiScopes: s.APIScopes, OnboardingMethods: s.OnboardingMethods,
	}); err != nil {
		return fmt.Errorf("clients: insert service settings: %w", err)
	}
	return nil
}

// loadServiceSettings reads a Service Client's settings. Without a row it
// may do nothing.
func loadServiceSettings(ctx context.Context, q *dbgen.Queries, id uuid.UUID) (*ServiceSettings, error) {
	row, err := q.GetServiceClientSettings(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return &ServiceSettings{APIScopes: []string{}, OnboardingMethods: []string{}}, nil
	}
	if err != nil {
		return nil, dbErr("get service settings", err)
	}
	return &ServiceSettings{APIScopes: row.ApiScopes, OnboardingMethods: row.OnboardingMethods}, nil
}
