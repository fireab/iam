package clients

import (
	"context"
	"fmt"
	"slices"

	"github.com/google/uuid"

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
func (in *NewClient) validateService(bad *ValidationError) {
	if in.OwnerTenantID == nil {
		bad.add("owner", "of a Service Client must be a Tenant")
	}
	for _, s := range []struct {
		name  string
		given bool
	}{
		{"redirect_uris", len(in.RedirectURIs) > 0}, {"post_logout_redirect_uris", len(in.PostLogoutRedirectURIs) > 0},
		{"allowed_scopes", len(in.AllowedScopes) > 0}, {"backchannel_logout_uri", in.BackchannelLogoutURI != ""},
		{"first_party", in.FirstParty}, {"development", in.Development},
	} {
		if s.given {
			bad.add(s.name, "is not for a Service Client: it signs nobody in")
		}
	}
	if in.Service == nil {
		bad.add("service", "is required for a Service Client")
		return
	}
	settings := ServiceSettings{APIScopes: dedupe(in.Service.APIScopes)}
	if in.Service.OnboardingMethods != nil { // nil and none are different
		settings.OnboardingMethods = dedupe(in.Service.OnboardingMethods)
	}
	in.Service = &settings
	for i, s := range settings.APIScopes {
		if !slices.Contains(APIScopes, s) {
			bad.add(fmt.Sprintf("service/api_scopes/%d", i), "is not a scope of the tenant endpoints")
		}
	}
	for i, m := range settings.OnboardingMethods {
		if !slices.Contains(onboardingMethods, m) {
			bad.add(fmt.Sprintf("service/onboarding_methods/%d", i), "must be email_link, sms_code or temp_password")
		}
	}
}

func insertServiceSettings(ctx context.Context, q *dbgen.Queries, id, tenantID uuid.UUID, s ServiceSettings) error {
	if err := q.InsertServiceClientSettings(ctx, dbgen.InsertServiceClientSettingsParams{
		ClientID: id, TenantID: tenantID, ApiScopes: s.APIScopes, OnboardingMethods: s.OnboardingMethods,
	}); err != nil {
		return fmt.Errorf("clients: insert service settings: %w", err)
	}
	return nil
}
