package db

import (
	"bytes"
	"context"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/platform/config"
)

// TestEveryTenantTableHasRowLevelSecurity is the guard of docs/05 §3: every
// table (partitions included) with a tenant_id column, and the tenants
// table itself, has row-level security enabled and forced and the
// tenant_isolation policy, for reads (USING) and writes (WITH CHECK). A new
// tenant table without it fails here, including audit partitions created
// later by the worker.
func TestEveryTenantTableHasRowLevelSecurity(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	if err := Migrate(ctx, config.Secret(env.adminURL), "up", &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	admin, err := pgx.Connect(ctx, env.adminURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = admin.Close(ctx) }()
	// Partitions created after the migrations get the policy too.
	mustExec(t, admin, `SELECT audit_ensure_partitions(3)`)

	rows, err := admin.Query(ctx, `
		SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity,
		       coalesce(pg_get_expr(p.polqual, p.polrelid), ''),
		       coalesce(pg_get_expr(p.polwithcheck, p.polrelid), '')
		FROM pg_class c
		JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = 'public'
		LEFT JOIN pg_policy p ON p.polrelid = c.oid AND p.polname = 'tenant_isolation'
		WHERE c.relkind IN ('r', 'p')
		  AND (c.relname = 'tenants' OR EXISTS (
		    SELECT 1 FROM pg_attribute a WHERE a.attrelid = c.oid AND a.attname = 'tenant_id' AND NOT a.attisdropped))
		ORDER BY c.relname`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	seen := map[string]bool{}
	for rows.Next() {
		var name, using, check string
		var enabled, forced bool
		if err := rows.Scan(&name, &enabled, &forced, &using, &check); err != nil {
			t.Fatal(err)
		}
		seen[name] = true
		if !enabled || !forced {
			t.Errorf("%s: row-level security enabled=%v forced=%v, want both", name, enabled, forced)
		}
		for what, expr := range map[string]string{"USING": using, "WITH CHECK": check} {
			if !bytes.Contains([]byte(expr), []byte("tenant_visible(")) {
				t.Errorf("%s: tenant_isolation %s is %q, want tenant_visible(...)", name, what, expr)
			}
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	// Tables that point at a Tenant under another column name are either
	// covered above or exempt on purpose, with the reason.
	exempt := map[string]string{
		"clients": "read on the protocol path before any Tenant is known (docs/05 §3); Tenant ownership is enforced in the app (Platform vs Tenant Clients, M2)",
	}
	other, err := admin.Query(ctx, `
		SELECT DISTINCT c.relname FROM pg_class c
		JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = 'public'
		JOIN pg_attribute a ON a.attrelid = c.oid AND NOT a.attisdropped AND a.attname LIKE '%tenant_id' AND a.attname <> 'tenant_id'
		WHERE c.relkind IN ('r', 'p') AND NOT c.relrowsecurity`)
	if err != nil {
		t.Fatal(err)
	}
	for other.Next() {
		var name string
		if err := other.Scan(&name); err != nil {
			t.Fatal(err)
		}
		if _, ok := exempt[name]; !ok {
			t.Errorf("%s references a Tenant but has no row-level security and no recorded exemption", name)
		}
	}
	other.Close()
	// The guard must actually look at the tables it exists for.
	for _, want := range []string{"tenants", "memberships", "tenant_policies", "tenant_client_enablements",
		"grants", "refresh_tokens", "outbox_events", "audit_events", "audit_events_default", "client_policies"} {
		if !seen[want] {
			t.Errorf("guard did not check %s", want)
		}
	}
}

// TestTenancyMigrationKeepsM1Data: the M1 Tenant moves into the
// Membership model without data loss: every Account with a Grant becomes an
// active Member, and every Tenant gets its Policy row.
func TestTenancyMigrationKeepsM1Data(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	url := config.Secret(env.adminURL)
	if err := Migrate(ctx, url, "up", &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	admin, err := pgx.Connect(ctx, env.adminURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = admin.Close(ctx) }()
	// Back to the M1 schema (before 00012), with M1 data in it: down until
	// the memberships table is gone, however many migrations came after.
	for steps := 0; ; steps++ {
		var gone bool
		if err := admin.QueryRow(ctx, `SELECT to_regclass('memberships') IS NULL`).Scan(&gone); err != nil {
			t.Fatal(err)
		}
		if gone {
			break
		}
		if steps == 50 {
			t.Fatal("memberships still exists after 50 down migrations")
		}
		if err := Migrate(ctx, url, "down", &bytes.Buffer{}); err != nil {
			t.Fatal(err)
		}
	}
	for _, q := range []string{
		`INSERT INTO tenants (id, slug, name) VALUES ('01900000-0000-7000-8000-000000000001', 'dev', 'Dev'),
		                                           ('01900000-0000-7000-8000-000000000002', 'other', 'Other')`,
		`INSERT INTO accounts (id, status) VALUES ('01900000-0000-7000-8000-0000000000a1', 'active'),
		                                         ('01900000-0000-7000-8000-0000000000a2', 'active')`,
		`INSERT INTO clients (id, client_id, owner, owner_tenant_id, type, name, token_endpoint_auth)
		 VALUES ('01900000-0000-7000-8000-0000000000c1', 'web', 'tenant', '01900000-0000-7000-8000-000000000001', 'public', 'Web', 'none')`,
		`INSERT INTO iam_sessions (id, token_hash, account_id, auth_time, amr, acr, idle_expires_at, expires_at)
		 VALUES ('01900000-0000-7000-8000-0000000000e1', decode(repeat('ab', 32), 'hex'), '01900000-0000-7000-8000-0000000000a1', now(), '{pwd}', 'urn:iam:acr:pwd', now() + interval '1h', now() + interval '1d')`,
		`INSERT INTO grants (id, session_id, account_id, client_id, tenant_id, scopes, expires_at)
		 VALUES ('01900000-0000-7000-8000-0000000000f1', '01900000-0000-7000-8000-0000000000e1', '01900000-0000-7000-8000-0000000000a1',
		         '01900000-0000-7000-8000-0000000000c1', '01900000-0000-7000-8000-000000000001', '{openid}', now() + interval '1d')`,
	} {
		mustExec(t, admin, q)
	}
	if err := Migrate(ctx, url, "up", &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	var members, policies int
	var status, via string
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM memberships`).Scan(&members); err != nil {
		t.Fatal(err)
	}
	if err := admin.QueryRow(ctx, `SELECT status::text, added_via FROM memberships
		WHERE tenant_id = '01900000-0000-7000-8000-000000000001' AND account_id = '01900000-0000-7000-8000-0000000000a1'`).Scan(&status, &via); err != nil {
		t.Fatalf("the Account with a Grant is not a Member: %v", err)
	}
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM tenant_policies`).Scan(&policies); err != nil {
		t.Fatal(err)
	}
	var version int
	if err := admin.QueryRow(ctx, `SELECT get_byte(uuid_send(id), 6) >> 4 FROM memberships`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != 7 {
		t.Errorf("backfilled membership id is uuid version %d, want 7", version)
	}
	if members != 1 || status != "active" || via != "migration" || policies != 2 {
		t.Errorf("after migration: %d memberships (%s, %s), %d policies; want 1 active migration membership, 2 policies",
			members, status, via, policies)
	}
}
