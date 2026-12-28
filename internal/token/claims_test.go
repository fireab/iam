package token_test

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"github.com/google/uuid"

	"github.com/fireab/iam/internal/token"
)

// TestNoTokenWithoutTenant: no code path gets access or ID token claims
// without tenant_id (docs/03 §7, ADR 0003).
func TestNoTokenWithoutTenant(t *testing.T) {
	sc := token.SessionClaims{SessionID: uuid.New(), AMR: []string{"pwd"}}
	if _, err := token.AccessTokenClaims(sc, []string{"openid"}, nil, nil); !errors.Is(err, token.ErrNoTenant) {
		t.Errorf("access token claims without tenant: err = %v", err)
	}
	if _, err := token.IDTokenClaims(sc, false, nil); !errors.Is(err, token.ErrNoTenant) {
		t.Errorf("id token claims without tenant: err = %v", err)
	}
	sc.TenantID = uuid.New()
	if _, err := token.IDTokenClaims(sc, false, nil); !errors.Is(err, token.ErrNoTenant) {
		t.Errorf("id token claims without the tenant slug: err = %v", err)
	}
}

func TestTenantClaims(t *testing.T) {
	ten := uuid.New()
	sc := token.SessionClaims{TenantID: ten, TenantSlug: "acme", SessionID: uuid.New()}
	at, err := token.AccessTokenClaims(sc, []string{"openid"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if at["tenant_id"] != "ten_"+ten.String() {
		t.Errorf("access token tenant_id = %v", at["tenant_id"])
	}
	if _, ok := at["tenant"]; ok {
		t.Error("access token carries the tenant slug; only the ID token does (docs/03 §7)")
	}
	id, err := token.IDTokenClaims(sc, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if id["tenant_id"] != "ten_"+ten.String() || id["tenant"] != "acme" {
		t.Errorf("id token tenant claims = %v %v", id["tenant_id"], id["tenant"])
	}
}

// TestRoleClaims: roles and permissions are there only when an Authority is
// given, and are then lists even when it is empty.
func TestRoleClaims(t *testing.T) {
	sc := token.SessionClaims{TenantID: uuid.New()}
	without, err := token.AccessTokenClaims(sc, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := without["roles"]; ok {
		t.Error("roles without an Authority")
	}
	empty, err := token.AccessTokenClaims(sc, nil, &token.Authority{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if raw, _ := json.Marshal([]any{empty["roles"], empty["permissions"]}); string(raw) != "[[],[]]" {
		t.Errorf("empty Authority = %s", raw)
	}
}

func TestACRFor(t *testing.T) {
	for _, tc := range []struct {
		amr  []string
		want string
	}{
		{nil, token.ACRPassword}, {[]string{"pwd"}, token.ACRPassword},
		{[]string{"pwd", "otp"}, token.ACRMFA}, {[]string{"pwd", "rc"}, token.ACRMFA}, {[]string{"pwd", "sms"}, token.ACRMFA},
		{[]string{"pwd", "otp", "hwk"}, token.ACRPhishingResistant}, {[]string{"swk"}, token.ACRPhishingResistant},
	} {
		if got := token.ACRFor(tc.amr); got != tc.want {
			t.Errorf("ACRFor(%v) = %s, want %s", tc.amr, got, tc.want)
		}
	}
}

// TestMappedClaimsReplaceNothing: whatever a Claim Mapping holds, the
// claims the IAM sets stay, and reserved names are left out.
func TestMappedClaimsReplaceNothing(t *testing.T) {
	sc := token.SessionClaims{TenantID: uuid.New(), TenantSlug: "acme"}
	mapped := map[string]any{
		"tenant_id": "ten_other", "Tenant_ID": "ten_other", "tenant": "other", "scope": "all", "sub": "x", "nonce": "x",
		"roles": []string{"admin"}, "region": "Oromia",
	}
	at, err := token.AccessTokenClaims(sc, []string{"openid"}, &token.Authority{}, mapped)
	if err != nil {
		t.Fatal(err)
	}
	if want := (map[string]any{
		"tenant_id": token.TenantClaim(sc.TenantID), "scope": "openid", "roles": []string{}, "permissions": []string{}, "region": "Oromia",
	}); !reflect.DeepEqual(at, want) {
		t.Errorf("access token claims = %v, want %v", at, want)
	}
	id, err := token.IDTokenClaims(sc, false, map[string]any{"tenant_id": "ten_other", "tenant": "other", "region": "Oromia"})
	if err != nil {
		t.Fatal(err)
	}
	if want := (map[string]any{
		"tenant_id": token.TenantClaim(sc.TenantID), "tenant": "acme", "region": "Oromia",
	}); !reflect.DeepEqual(id, want) {
		t.Errorf("ID token claims = %v, want %v", id, want)
	}
}
