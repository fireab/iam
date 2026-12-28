package tenancy_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/platform/db/dbgen"
	"github.com/fireab/iam/internal/platform/db/dbtest"
	"github.com/fireab/iam/internal/tenancy"
)

var system = audit.Actor{Type: audit.ActorSystem}

type world struct {
	d           *dbtest.DB
	a, b        tenancy.Tenant
	ana, bekele uuid.UUID
}

// newWorld: Tenants A and B; ana is active in A and B, bekele pending in A.
func newWorld(t *testing.T) world {
	t.Helper()
	ctx := context.Background()
	w := world{d: dbtest.New(t)}
	err := w.d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		var err error
		if w.a, err = tenancy.CreateTenant(ctx, tx, "tenant-a", "Tenant A", system); err != nil {
			return err
		}
		if w.b, err = tenancy.CreateTenant(ctx, tx, "tenant-b", "Tenant B", system); err != nil {
			return err
		}
		for email, id := range map[string]*uuid.UUID{"ana@example.com": &w.ana, "bekele@example.com": &w.bekele} {
			acc, _, err := identity.CreateAccount(ctx, tx, identity.NewAccount{Email: email, Status: identity.StatusActive}, system)
			if err != nil {
				return err
			}
			*id = acc.ID
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	add := func(tenant tenancy.Tenant, account uuid.UUID, status tenancy.MembershipStatus) {
		t.Helper()
		// Each Tenant adds its own Members, in its own scope.
		if err := w.d.Pool.InTenantTx(ctx, tenant.ID, func(tx pgx.Tx) error {
			_, err := tenancy.AddMember(ctx, tx, tenancy.NewMembership{
				TenantID: tenant.ID, AccountID: account, Status: status, AddedVia: tenancy.AddedViaAPI,
			}, system)
			return err
		}); err != nil {
			t.Fatalf("add member: %v", err)
		}
	}
	add(w.a, w.ana, tenancy.MembershipActive)
	add(w.a, w.bekele, tenancy.MembershipPending)
	add(w.b, w.ana, tenancy.MembershipActive)
	return w
}

func TestTenantSeesOnlyItsMembers(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	list := func(tenant tenancy.Tenant) []tenancy.Member {
		t.Helper()
		var out []tenancy.Member
		if err := w.d.Pool.InTenantTx(ctx, tenant.ID, func(tx pgx.Tx) error {
			var err error
			out, err = tenancy.ListMembers(ctx, tx, tenant.ID, tenancy.MemberQuery{PageSize: 50})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	inA, inB := list(w.a), list(w.b)
	if len(inA) != 2 || len(inB) != 1 || inB[0].AccountID != w.ana || inB[0].Email != "ana@example.com" {
		t.Fatalf("A lists %d members, B lists %+v; want 2 and only ana", len(inA), inB)
	}
	// Keyset pagination.
	if err := w.d.Pool.InTenantTx(ctx, w.a.ID, func(tx pgx.Tx) error {
		first, err := tenancy.ListMembers(ctx, tx, w.a.ID, tenancy.MemberQuery{PageSize: 1})
		if err != nil || len(first) != 1 {
			t.Fatalf("first page %v %v", first, err)
		}
		next, err := tenancy.ListMembers(ctx, tx, w.a.ID, tenancy.MemberQuery{After: first[0].MembershipID, PageSize: 1})
		if err != nil || len(next) != 1 || next[0].AccountID == first[0].AccountID {
			t.Fatalf("second page %v %v", next, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// An Account sees all its Tenants (account scope, tenant chooser).
	if err := w.d.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		ts, err := tenancy.AccountMemberships(ctx, tx, w.ana)
		if err != nil || len(ts) != 2 || ts[0].Tenant.Slug != "tenant-a" || ts[1].Tenant.Slug != "tenant-b" {
			t.Errorf("ana's tenants = %+v, %v", ts, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestTenantCannotReachAnotherTenant(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	err := w.d.Pool.InTenantTx(ctx, w.b.ID, func(tx pgx.Tx) error {
		// Tenant A's Membership of bekele does not exist for B.
		if _, err := tenancy.GetMembership(ctx, tx, w.a.ID, w.bekele); !errors.Is(err, tenancy.ErrMembershipNotFound) {
			t.Errorf("B reads A's membership: %v", err)
		}
		// Tenant A, its Policy and its Client enablements are invisible.
		if _, err := dbgen.New(tx).GetTenant(ctx, w.a.ID); !errors.Is(err, pgx.ErrNoRows) {
			t.Errorf("B reads tenant A: %v", err)
		}
		for _, table := range []string{"tenants", "tenant_policies", "memberships"} {
			var foreign int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM `+table+` WHERE `+map[string]string{
				"tenants": "id", "tenant_policies": "tenant_id", "memberships": "tenant_id"}[table]+` <> $1`, w.b.ID).Scan(&foreign); err != nil {
				return err
			}
			if foreign != 0 {
				t.Errorf("B sees %d rows of other Tenants in %s", foreign, table)
			}
		}
		// Audit partitions queried directly are isolated too (RLS is per table).
		parts, err := tx.Query(ctx, `SELECT inhrelid::regclass::text FROM pg_inherits WHERE inhparent = 'audit_events'::regclass`)
		if err != nil {
			return err
		}
		var names []string
		for parts.Next() {
			var n string
			if err := parts.Scan(&n); err != nil {
				return err
			}
			names = append(names, n)
		}
		parts.Close()
		for _, n := range names {
			var foreign int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM `+pgx.Identifier{n}.Sanitize()+` WHERE tenant_id IS DISTINCT FROM $1`, w.b.ID).Scan(&foreign); err != nil {
				return err
			}
			if foreign != 0 {
				t.Errorf("B sees %d foreign audit rows in partition %s", foreign, n)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Client enablements: A's is invisible to B, and B cannot write one for A.
	var clientID uuid.UUID
	if err := w.d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		c, _, err := clients.Create(ctx, tx, clients.NewClient{
			ClientID: "shared-app", Name: "Shared", Type: clients.TypePublic, AuthMethod: clients.AuthNone,
			RedirectURIs: []string{"https://app.example.com/cb"}, AllowedScopes: []string{"openid"},
		}, system)
		clientID = c.ID
		return err
	}); err != nil {
		t.Fatal(err)
	}
	enable := func(scope, tenant uuid.UUID) error {
		return w.d.Pool.InTenantTx(ctx, scope, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO tenant_client_enablements (tenant_id, client_id) VALUES ($1, $2)`, tenant, clientID)
			return err
		})
	}
	if err := enable(w.a.ID, w.a.ID); err != nil {
		t.Fatalf("A enables the Client for itself: %v", err)
	}
	if err := enable(w.b.ID, w.a.ID); err == nil || !strings.Contains(err.Error(), "row-level security") {
		t.Errorf("B enabling the Client for A: %v, want an RLS violation", err)
	}
	_ = w.d.Pool.InTenantTx(ctx, w.b.ID, func(tx pgx.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM tenant_client_enablements`).Scan(&n); err != nil || n != 0 {
			t.Errorf("B sees %d of A's Client enablements (%v)", n, err)
		}
		return nil
	})

	// B cannot add a Member to A (WITH CHECK).
	err = w.d.Pool.InTenantTx(ctx, w.b.ID, func(tx pgx.Tx) error {
		_, err := tenancy.AddMember(ctx, tx, tenancy.NewMembership{TenantID: w.a.ID, AccountID: w.ana, AddedVia: tenancy.AddedViaAPI}, system)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "row-level security") {
		t.Fatalf("B adding a member to A: %v, want an RLS violation", err)
	}
}

func TestUnscopedSeesNothing(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, w.d.AppURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }()
	for _, table := range []string{"tenants", "tenant_policies", "memberships", "tenant_client_enablements", "audit_events"} {
		var n int
		if err := conn.QueryRow(ctx, `SELECT count(*) FROM `+table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Errorf("unscoped query sees %d rows in %s", n, table)
		}
	}
}

func TestAddMemberDuplicateAndPolicyRow(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	err := w.d.Pool.InTenantTx(ctx, w.a.ID, func(tx pgx.Tx) error {
		_, err := tenancy.AddMember(ctx, tx, tenancy.NewMembership{TenantID: w.a.ID, AccountID: w.ana, AddedVia: tenancy.AddedViaAPI}, system)
		if !errors.Is(err, tenancy.ErrAlreadyMember) {
			t.Errorf("duplicate membership: %v", err)
		}
		// The transaction is still usable after ErrAlreadyMember.
		m, err := tenancy.GetMembership(ctx, tx, w.a.ID, w.ana)
		if err != nil || m.Status != tenancy.MembershipActive || m.AddedVia != tenancy.AddedViaAPI {
			t.Errorf("membership after duplicate = %+v, %v", m, err)
		}
		var policies int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM tenant_policies WHERE tenant_id = $1 AND policy = '{}'`, w.a.ID).Scan(&policies); err != nil {
			return err
		}
		if policies != 1 {
			t.Errorf("tenant A has %d policy rows, want 1", policies)
		}
		var audited int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action IN ('membership.created', 'membership.invited') AND tenant_id = $1`, w.a.ID).Scan(&audited); err != nil {
			return err
		}
		if audited != 2 {
			t.Errorf("%d audit events for new members in A, want 2", audited)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
