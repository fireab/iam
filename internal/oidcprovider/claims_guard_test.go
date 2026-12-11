package oidcprovider

import (
	"context"
	"testing"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

// TestNoClaimsWithoutTenant: the provider paths that have no Grant refuse
// rather than sign a token without tenant_id (docs/03 §7).
func TestNoClaimsWithoutTenant(t *testing.T) {
	s := &Storage{}
	ctx := context.Background()
	if c, err := s.GetPrivateClaimsFromScopes(ctx, "acc_x", "client", []string{"openid"}); err == nil {
		t.Errorf("claims from scopes = %v, want a refusal", c)
	}
	if err := s.SetUserinfoFromRequest(ctx, &oidc.UserInfo{}, noGrantRequest{}, nil); err == nil {
		t.Error("id token claims for a request without a Grant: want a refusal")
	}
}

// noGrantRequest is an ID token request that is not bound to a Grant.
type noGrantRequest struct{ op.IDTokenRequest }

func (noGrantRequest) GetSubject() string { return "acc_x" }
