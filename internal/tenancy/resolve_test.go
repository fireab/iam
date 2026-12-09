package tenancy_test

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/tenancy"
)

func hint(t *testing.T, s string) tenancy.TenantHint {
	t.Helper()
	h, err := tenancy.ParseTenantHint(s)
	if err != nil {
		t.Fatalf("hint %q: %v", s, err)
	}
	return h
}

// TestResolveOrder covers each step of docs/03 §5 and the refusals.
func TestResolveOrder(t *testing.T) {
	acme := tenancy.Tenant{ID: uuid.New(), Slug: "acme"}
	beta := tenancy.Tenant{ID: uuid.New(), Slug: "beta"}
	foreign := tenancy.Tenant{ID: uuid.New(), Slug: "foreign"} // exists, but not eligible
	both := []tenancy.Tenant{acme, beta}

	cases := []struct {
		name    string
		choice  tenancy.Choice
		outcome tenancy.Outcome
		tenant  tenancy.Tenant
		via     tenancy.Via
	}{
		{"tenant client: its owner", tenancy.Choice{OwnerTenantID: &acme.ID, Eligible: []tenancy.Tenant{acme}, LastUsed: beta.ID},
			tenancy.Resolved, acme, tenancy.ViaClientOwner},
		{"tenant client: owner hint agrees", tenancy.Choice{OwnerTenantID: &acme.ID, Eligible: []tenancy.Tenant{acme}, Hint: hint(t, "acme")},
			tenancy.Resolved, acme, tenancy.ViaClientOwner},
		{"tenant client: hint for another tenant", tenancy.Choice{OwnerTenantID: &acme.ID, Eligible: []tenancy.Tenant{acme}, Hint: hint(t, "beta")},
			tenancy.Denied, tenancy.Tenant{}, ""},
		{"tenant client: not a member of the owner", tenancy.Choice{OwnerTenantID: &acme.ID, Eligible: nil},
			tenancy.Denied, tenancy.Tenant{}, ""},
		{"param by slug", tenancy.Choice{Eligible: both, Hint: hint(t, "beta"), LastUsed: acme.ID},
			tenancy.Resolved, beta, tenancy.ViaTenantParam},
		{"param by id", tenancy.Choice{Eligible: both, Hint: hint(t, beta.ID.String())},
			tenancy.Resolved, beta, tenancy.ViaTenantParam},
		{"param by tenant_id claim", tenancy.Choice{Eligible: both, Hint: hint(t, "ten_"+acme.ID.String())},
			tenancy.Resolved, acme, tenancy.ViaTenantParam},
		{"param names a foreign tenant", tenancy.Choice{Eligible: both, Hint: hint(t, foreign.Slug), LastUsed: acme.ID},
			tenancy.Denied, tenancy.Tenant{}, ""},
		{"param names an unknown tenant", tenancy.Choice{Eligible: both, Hint: hint(t, uuid.NewString())},
			tenancy.Denied, tenancy.Tenant{}, ""},
		{"last used", tenancy.Choice{Eligible: both, LastUsed: beta.ID},
			tenancy.Resolved, beta, tenancy.ViaLastUsed},
		{"last used no longer eligible: chooser", tenancy.Choice{Eligible: both, LastUsed: foreign.ID},
			tenancy.ChooserNeeded, tenancy.Tenant{}, ""},
		{"last used no longer eligible: only one left", tenancy.Choice{Eligible: []tenancy.Tenant{acme}, LastUsed: beta.ID},
			tenancy.Resolved, acme, tenancy.ViaOnlyMembership},
		{"select_account skips last used", tenancy.Choice{Eligible: both, LastUsed: beta.ID, SelectAccount: true},
			tenancy.ChooserNeeded, tenancy.Tenant{}, ""},
		{"one eligible: no chooser", tenancy.Choice{Eligible: []tenancy.Tenant{beta}},
			tenancy.Resolved, beta, tenancy.ViaOnlyMembership},
		{"several eligible: chooser", tenancy.Choice{Eligible: both},
			tenancy.ChooserNeeded, tenancy.Tenant{}, ""},
		{"none eligible", tenancy.Choice{},
			tenancy.Denied, tenancy.Tenant{}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := tenancy.Resolve(c.choice)
			if got.Outcome != c.outcome || got.Tenant != c.tenant || got.Via != c.via {
				t.Fatalf("Resolve = %+v, want %v %v %q", got, c.outcome, c.tenant, c.via)
			}
		})
	}
}

func TestParseTenantHint(t *testing.T) {
	id := uuid.New()
	for in, want := range map[string]string{
		"": "", "acme": "acme", "acme-2": "acme-2",
		id.String(): id.String(), "ten_" + id.String(): id.String(),
	} {
		h, err := tenancy.ParseTenantHint(in)
		if err != nil || h.String() != want || h.IsZero() != (want == "") {
			t.Errorf("ParseTenantHint(%q) = %q, %v; want %q", in, h, err, want)
		}
	}
	for _, bad := range []string{
		"Acme", "-acme", "acme_", "ten_acme", "ten_" + uuid.Nil.String(), uuid.Nil.String(),
		"a b", "acme/../x", string(make([]byte, 64)), "x" + string(make([]rune, 70)),
	} {
		if _, err := tenancy.ParseTenantHint(bad); !errors.Is(err, tenancy.ErrMalformedHint) {
			t.Errorf("ParseTenantHint(%q) = %v, want ErrMalformedHint", bad, err)
		}
	}
}

// TestEligibleTenants: active Membership in an active Tenant, and the
// Client owned by the Tenant or enabled there.
func TestEligibleTenants(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	var tenantClient, platformClient clients.Client
	err := w.d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		var err error
		if tenantClient, _, err = clients.Create(ctx, tx, clients.NewClient{
			ClientID: "elig-tenant-" + uuid.NewString()[:8], Name: "A app", Type: clients.TypePublic, AuthMethod: clients.AuthNone,
			OwnerTenantID: &w.a.ID, Development: true, RedirectURIs: []string{"http://localhost:3000/cb"}, AllowedScopes: []string{"openid"},
		}, system); err != nil {
			return err
		}
		if platformClient, _, err = clients.Create(ctx, tx, clients.NewClient{
			ClientID: "elig-platform-" + uuid.NewString()[:8], Name: "Platform app", Type: clients.TypePublic, AuthMethod: clients.AuthNone,
			Development: true, RedirectURIs: []string{"http://localhost:3000/cb"}, AllowedScopes: []string{"openid"},
		}, system); err != nil {
			return err
		}
		// Enabled in A, explicitly disabled in B.
		_, err = tx.Exec(ctx, `INSERT INTO tenant_client_enablements (tenant_id, client_id, enabled) VALUES ($1, $3, true), ($2, $3, false)`,
			w.a.ID, w.b.ID, platformClient.ID)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	eligible := func(account, client uuid.UUID, owner *uuid.UUID) []string {
		t.Helper()
		var out []string
		if err := w.d.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
			ts, err := tenancy.EligibleTenants(ctx, tx, account, client, owner)
			for _, x := range ts {
				out = append(out, x.Slug)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	same := func(got []string, want ...string) bool {
		if len(got) != len(want) {
			return false
		}
		for i := range got {
			if got[i] != want[i] {
				return false
			}
		}
		return true
	}

	if got := eligible(w.ana, tenantClient.ID, tenantClient.OwnerTenantID); !same(got, w.a.Slug) {
		t.Errorf("ana, tenant client = %v, want only A", got)
	}
	if got := eligible(w.ana, platformClient.ID, nil); !same(got, w.a.Slug) {
		t.Errorf("ana, platform client = %v, want only A (disabled in B)", got)
	}
	// A pending Membership is not eligible.
	if got := eligible(w.bekele, tenantClient.ID, tenantClient.OwnerTenantID); len(got) != 0 {
		t.Errorf("bekele (pending) = %v, want none", got)
	}

	// Suspended Membership, then suspended Tenant: no longer eligible.
	exec := func(sql string, args ...any) {
		t.Helper()
		if err := w.d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err }); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE tenant_client_enablements SET enabled = true WHERE client_id = $1`, platformClient.ID)
	if got := eligible(w.ana, platformClient.ID, nil); !same(got, w.a.Slug, w.b.Slug) {
		t.Errorf("ana, platform client enabled in both = %v", got)
	}
	exec(`UPDATE memberships SET status = 'suspended' WHERE tenant_id = $1 AND account_id = $2`, w.b.ID, w.ana)
	if got := eligible(w.ana, platformClient.ID, nil); !same(got, w.a.Slug) {
		t.Errorf("after suspending ana in B = %v, want only A", got)
	}
	exec(`UPDATE tenants SET status = 'suspended' WHERE id = $1`, w.a.ID)
	if got := eligible(w.ana, platformClient.ID, nil); len(got) != 0 {
		t.Errorf("after suspending Tenant A = %v, want none", got)
	}

	// No Grant yet: no last-used Tenant.
	if err := w.d.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		id, err := tenancy.LastUsedTenant(ctx, tx, w.ana, platformClient.ID)
		if err == nil && id != uuid.Nil {
			t.Errorf("last used without grants = %v", id)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
