package isolation

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/fireab/iam/internal/platform/db/dbtest"
)

// tenantRows are the rows of one Tenant in the fixture: everything a
// tenant table's row can point at.
type tenantRows struct {
	id, account, session, client, grant uuid.UUID
	membership, role, permission        uuid.UUID // the Role and Permission are of client
}

// world is the fixture: Tenants A and B, each with an Account that is a
// Member of it only, an IAM Session, a Tenant Client, a Grant; an Account
// that is a Member of both, with a Grant in each through the Platform
// Client, which both Tenants enabled.
type world struct {
	d        *dbtest.DB
	a, b     tenantRows
	platform uuid.UUID
	both     uuid.UUID // the Account in both Tenants
	// The Platform Client's Role and Permission.
	platformRole, platformPermission uuid.UUID
}

// tableCase is the isolation case of one tenant table. column names the
// Tenant column (tenant_id, or id for tenants). insert returns a statement
// that adds a new row belonging to t; it must succeed for the transaction's
// own Tenant (the positive control) and be refused for any other.
type tableCase struct {
	column string
	insert func(t tenantRows) (string, []any)
	// noOwnInsert: the positive control cannot run (a tenant-scoped
	// transaction never creates a Tenant).
	noOwnInsert bool
	// shared is the SQL condition of the table's platform-wide rows, if it
	// has any: readable in every Tenant's scope, never writable there.
	shared string
	// insertShared returns a statement adding a platform-wide row.
	insertShared func(w world) (string, []any)
}

func hash32(id uuid.UUID) []byte {
	h := sha256.Sum256(id[:])
	return h[:]
}

// Insert cases that hit a row of t the fixture already has (one row per
// Tenant, or per Account and Client) upsert it: the positive control still
// writes exactly one row of t, which is what it checks.

// cases maps every table that holds Tenant data to its case. The coverage
// guard (TestEveryTenantTableHasACase) fails when a table is missing here.
var cases = map[string]tableCase{
	"tenants": {column: "id", noOwnInsert: true, insert: func(tenantRows) (string, []any) {
		id := uuid.New()
		return `INSERT INTO tenants (id, slug, name) VALUES ($1, $2, 'X')`, []any{id, "t-" + id.String()[:8]}
	}},
	"sms_usage": {column: "tenant_id", insert: func(t tenantRows) (string, []any) {
		return `INSERT INTO sms_usage (tenant_id, day, sent) VALUES ($1, current_date, 1)
			ON CONFLICT (tenant_id, day) DO UPDATE SET sent = sms_usage.sent + 1`, []any{t.id}
	}},
	"notification_templates": {column: "tenant_id", insert: func(t tenantRows) (string, []any) {
		return `INSERT INTO notification_templates (id, tenant_id, kind, channel, locale, body)
			VALUES ($1, $2, 'code', 'sms', $3, '{{.Code}}')`, []any{uuid.New(), t.id, uuid.NewString()}
	}},
	"assets": {column: "tenant_id", insert: func(t tenantRows) (string, []any) {
		return `INSERT INTO assets (id, tenant_id, content_type, bytes) VALUES ($1, $2, 'image/png', 'x')`, []any{uuid.New(), t.id}
	}},
	"webhook_endpoints": {column: "tenant_id", insert: func(t tenantRows) (string, []any) {
		return `INSERT INTO webhook_endpoints (id, tenant_id, url, event_types, secret_enc, key_version)
			VALUES ($1, $2, 'https://a.test', '{role.deleted}', 'x', 1)`, []any{uuid.New(), t.id}
	}},
	"webhook_deliveries": {column: "tenant_id", insert: func(t tenantRows) (string, []any) {
		// The event is the transaction's own, so that only this table refuses.
		return `WITH e AS (INSERT INTO outbox_events (id, tenant_id, type, payload) VALUES ($1, app_tenant_id(), 'x', '{}') RETURNING id)
			INSERT INTO webhook_deliveries (id, endpoint_id, tenant_id, event_id) SELECT $1, $1, $2, id FROM e`, []any{uuid.New(), t.id}
	}},
	"tenant_policies": {column: "tenant_id", insert: func(t tenantRows) (string, []any) {
		// One row per Tenant: replace it (the upsert still writes t's row).
		return `INSERT INTO tenant_policies (tenant_id) VALUES ($1) ON CONFLICT (tenant_id) DO UPDATE SET version = tenant_policies.version + 1`, []any{t.id}
	}},
	"memberships": {column: "tenant_id", insert: func(t tenantRows) (string, []any) {
		// A new Account (accounts are global, not tenant data) joining t.
		return `WITH a AS (INSERT INTO accounts (id, status) VALUES ($1, 'active') RETURNING id)
			INSERT INTO memberships (id, tenant_id, account_id, added_via) SELECT $2, $3, a.id, 'seed' FROM a`,
			[]any{uuid.New(), uuid.New(), t.id}
	}},
	"invitations": {column: "tenant_id", insert: func(t tenantRows) (string, []any) {
		// One is open per Membership: a closed one.
		return `INSERT INTO invitations (id, tenant_id, membership_id, channel, onboarding_method, identifier, status, expires_at)
			VALUES ($1, $2, $3, 'email', 'email_link', 'x@example.com', 'revoked', now())`, []any{uuid.New(), t.id, t.membership}
	}},
	"tenant_client_enablements": {column: "tenant_id", insert: func(t tenantRows) (string, []any) {
		return `INSERT INTO tenant_client_enablements (tenant_id, client_id) VALUES ($1, $2)
			ON CONFLICT (tenant_id, client_id) DO UPDATE SET enabled = true`, []any{t.id, t.client}
	}},
	"last_used_tenants": {column: "tenant_id", insert: func(t tenantRows) (string, []any) {
		return `INSERT INTO last_used_tenants (account_id, client_id, tenant_id) VALUES ($1, $2, $3)
			ON CONFLICT (account_id, client_id) DO UPDATE SET tenant_id = EXCLUDED.tenant_id`, []any{t.account, t.client, t.id}
	}},
	"consents": {column: "tenant_id", insert: func(t tenantRows) (string, []any) {
		return `INSERT INTO consents (account_id, client_id, tenant_id, scopes) VALUES ($1, $2, $3, '{openid}')
			ON CONFLICT ON CONSTRAINT consents_pkey DO UPDATE SET granted_at = now()`, []any{t.account, t.client, t.id}
	}},
	"service_client_settings": {column: "tenant_id", insert: func(t tenantRows) (string, []any) {
		// A new Service Client of t (clients is not a tenant table).
		id := uuid.New()
		return `WITH c AS (INSERT INTO clients (id, client_id, owner, owner_tenant_id, type, name, token_endpoint_auth)
				VALUES ($1, $2, 'tenant', $3, 'service', 'S', 'private_key_jwt') RETURNING id)
			INSERT INTO service_client_settings (client_id, tenant_id, api_scopes) SELECT c.id, $3, '{users:read}' FROM c`,
			[]any{id, "svc-" + id.String(), t.id}
	}},
	"grants": {column: "tenant_id", insert: func(t tenantRows) (string, []any) {
		// A new IAM Session (sessions are per Account, not tenant data):
		// Grants are unique per (session, Client, Tenant).
		sid := uuid.New()
		return `WITH s AS (INSERT INTO iam_sessions (id, token_hash, account_id, auth_time, amr, acr, idle_expires_at, expires_at)
				VALUES ($1, $2, $3, now(), '{pwd}', 'urn:iam:acr:pwd', now() + interval '1h', now() + interval '1d') RETURNING id)
			INSERT INTO grants (id, session_id, account_id, client_id, tenant_id, scopes, expires_at)
			SELECT $4, s.id, $3, $5, $6, '{openid}', now() + interval '1d' FROM s`,
			[]any{sid, hash32(sid), t.account, uuid.New(), t.client, t.id}
	}},
	"refresh_tokens": {column: "tenant_id", insert: func(t tenantRows) (string, []any) {
		id := uuid.New()
		return `INSERT INTO refresh_tokens (id, grant_id, tenant_id, token_hash, expires_at, idle_expires_at)
			VALUES ($1, $2, $3, $4, now() + interval '1d', now() + interval '1d')`, []any{id, t.grant, t.id, hash32(id)}
	}},
	"outbox_events": {column: "tenant_id", insert: func(t tenantRows) (string, []any) {
		return `INSERT INTO outbox_events (id, tenant_id, type, payload) VALUES ($1, $2, 'test.event', '{}')`, []any{uuid.New(), t.id}
	}},
	"client_policies": {column: "tenant_id", shared: "tenant_id IS NULL",
		insert: func(t tenantRows) (string, []any) {
			// One row per Client and Tenant: replace it (still t's row).
			return `INSERT INTO client_policies (client_id, tenant_id) VALUES ($1, $2)
				ON CONFLICT ON CONSTRAINT client_policies_client_tenant DO UPDATE SET version = client_policies.version + 1`, []any{t.client, t.id}
		},
		insertShared: func(w world) (string, []any) {
			return `INSERT INTO client_policies (client_id, tenant_id) VALUES ($1, NULL)
				ON CONFLICT ON CONSTRAINT client_policies_client_tenant DO UPDATE SET version = client_policies.version + 1`, []any{w.platform}
		}},
	"claim_mappings": {column: "tenant_id", shared: "tenant_id IS NULL",
		insert: func(t tenantRows) (string, []any) {
			return `INSERT INTO claim_mappings (id, client_id, tenant_id, claim_name, source, required_scope) VALUES ($1, $2, $3, $4, 'roles', 'roles')`,
				[]any{uuid.New(), t.client, t.id, uuid.NewString()}
		},
		insertShared: func(w world) (string, []any) {
			return `INSERT INTO claim_mappings (id, client_id, claim_name, source, required_scope) VALUES ($1, $2, $3, 'roles', 'roles')`,
				[]any{uuid.New(), w.platform, uuid.NewString()}
		}},
	"tenant_attribute_defs": {column: "tenant_id", insert: func(t tenantRows) (string, []any) {
		return `INSERT INTO tenant_attribute_defs (id, tenant_id, key, type) VALUES ($1, $2, $3, 'string')`, []any{uuid.New(), t.id, uuid.NewString()}
	}},
	"permissions": {column: "tenant_id", shared: "tenant_id IS NULL",
		insert: func(t tenantRows) (string, []any) {
			return `INSERT INTO permissions (id, client_id, tenant_id, name) VALUES ($1, $2, $3, $4)`, []any{uuid.New(), t.client, t.id, uuid.NewString()}
		},
		insertShared: func(w world) (string, []any) {
			return `INSERT INTO permissions (id, client_id, name) VALUES ($1, $2, $3)`, []any{uuid.New(), w.platform, uuid.NewString()}
		}},
	"roles": {column: "tenant_id", shared: "tenant_id IS NULL",
		insert: func(t tenantRows) (string, []any) {
			return `INSERT INTO roles (id, client_id, tenant_id, name) VALUES ($1, $2, $3, $4)`, []any{uuid.New(), t.client, t.id, uuid.NewString()}
		},
		insertShared: func(w world) (string, []any) {
			return `INSERT INTO roles (id, client_id, name) VALUES ($1, $2, $3)`, []any{uuid.New(), w.platform, uuid.NewString()}
		}},
	"role_permissions": {column: "tenant_id", shared: "tenant_id IS NULL",
		insert: func(t tenantRows) (string, []any) {
			return `INSERT INTO role_permissions (role_id, permission_id, client_id, tenant_id) VALUES ($1, $2, $3, $4)
				ON CONFLICT (role_id, permission_id) DO UPDATE SET tenant_id = EXCLUDED.tenant_id`, []any{t.role, t.permission, t.client, t.id}
		},
		insertShared: func(w world) (string, []any) {
			return `INSERT INTO role_permissions (role_id, permission_id, client_id) VALUES ($1, $2, $3)
				ON CONFLICT (role_id, permission_id) DO UPDATE SET tenant_id = NULL`, []any{w.platformRole, w.platformPermission, w.platform}
		}},
	"membership_roles": {column: "tenant_id", insert: func(t tenantRows) (string, []any) {
		return `INSERT INTO membership_roles (membership_id, role_id, tenant_id) VALUES ($1, $2, $3)
			ON CONFLICT (membership_id, role_id) DO UPDATE SET assigned_at = now()`, []any{t.membership, t.role, t.id}
	}},
	"audit_events": {column: "tenant_id", insert: func(t tenantRows) (string, []any) {
		id := uuid.New()
		return `INSERT INTO audit_events (id, occurred_at, chain_key, seq, tenant_id, actor_type, action, result, prev_hash, hash)
			VALUES ($1, now(), $2::text, (SELECT coalesce(max(seq), 0) + 1 FROM audit_events WHERE chain_key = $2::text),
			        $3, 'system', 'test.event', 'success', $4, $4)`, []any{id, t.id.String(), t.id, hash32(id)}
	}},
}

// newWorld builds the fixture as the database owner (no RLS).
func newWorld(t *testing.T) world {
	t.Helper()
	ctx := context.Background()
	w := world{d: dbtest.New(t), platform: uuid.New()}
	admin, err := pgx.Connect(ctx, w.d.AdminURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = admin.Close(ctx) }()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := admin.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("fixture: %s: %v", sql, err)
		}
	}
	exec(`INSERT INTO clients (id, client_id, owner, type, name, token_endpoint_auth) VALUES ($1, 'platform-app', 'platform', 'public', 'Platform', 'none')`, w.platform)
	w.platformRole, w.platformPermission = uuid.New(), uuid.New()
	exec(`INSERT INTO roles (id, client_id, name) VALUES ($1, $2, 'base')`, w.platformRole, w.platform)
	exec(`INSERT INTO permissions (id, client_id, name) VALUES ($1, $2, 'base:read')`, w.platformPermission, w.platform)
	w.both = uuid.New()
	bothSession := uuid.New()
	exec(`INSERT INTO accounts (id, status) VALUES ($1, 'active')`, w.both)
	exec(`INSERT INTO iam_sessions (id, token_hash, account_id, auth_time, amr, acr, idle_expires_at, expires_at)
		VALUES ($1, $2, $3, now(), '{pwd}', 'urn:iam:acr:pwd', now() + interval '1h', now() + interval '1d')`, bothSession, hash32(bothSession), w.both)
	for _, r := range []*tenantRows{&w.a, &w.b} {
		*r = tenantRows{id: uuid.New(), account: uuid.New(), session: uuid.New(), client: uuid.New(), grant: uuid.New(),
			membership: uuid.New(), role: uuid.New(), permission: uuid.New()}
		exec(`INSERT INTO tenants (id, slug, name) VALUES ($1, $2, 'T')`, r.id, "t-"+r.id.String()[:8])
		exec(`INSERT INTO tenant_policies (tenant_id) VALUES ($1)`, r.id)
		exec(`INSERT INTO accounts (id, status) VALUES ($1, 'active')`, r.account)
		exec(`INSERT INTO memberships (id, tenant_id, account_id, added_via) VALUES ($1, $2, $3, 'seed')`, r.membership, r.id, r.account)
		exec(`INSERT INTO clients (id, client_id, owner, owner_tenant_id, type, name, token_endpoint_auth)
			VALUES ($1, $2, 'tenant', $3, 'public', 'App', 'none')`, r.client, "app-"+r.id.String()[:8], r.id)
		exec(`INSERT INTO roles (id, client_id, tenant_id, name) VALUES ($1, $2, $3, 'base')`, r.role, r.client, r.id)
		exec(`INSERT INTO permissions (id, client_id, tenant_id, name) VALUES ($1, $2, $3, 'base:read')`, r.permission, r.client, r.id)
		exec(`INSERT INTO tenant_client_enablements (tenant_id, client_id) VALUES ($1, $2)`, r.id, w.platform)
		exec(`INSERT INTO iam_sessions (id, token_hash, account_id, auth_time, amr, acr, idle_expires_at, expires_at)
			VALUES ($1, $2, $3, now(), '{pwd}', 'urn:iam:acr:pwd', now() + interval '1h', now() + interval '1d')`, r.session, hash32(r.session), r.account)
		exec(`INSERT INTO grants (id, session_id, account_id, client_id, tenant_id, scopes, expires_at)
			VALUES ($1, $2, $3, $4, $5, '{openid}', now() + interval '1d')`, r.grant, r.session, r.account, r.client, r.id)
		exec(`INSERT INTO memberships (id, tenant_id, account_id, added_via) VALUES ($1, $2, $3, 'seed')`, uuid.New(), r.id, w.both)
		exec(`INSERT INTO grants (id, session_id, account_id, client_id, tenant_id, scopes, expires_at)
			VALUES ($1, $2, $3, $4, $5, '{openid}', now() + interval '1d')`, uuid.New(), bothSession, w.both, w.platform, r.id)
	}
	// One more row of each Tenant in every table, through the cases, and
	// the platform-wide rows of the tables that have them.
	for name, c := range cases {
		if c.insertShared != nil {
			sql, args := c.insertShared(w)
			exec(sql, args...)
		}
		if name == "tenants" {
			continue // the Tenants themselves are above
		}
		for _, r := range []tenantRows{w.a, w.b} {
			sql, args := c.insert(r)
			exec(sql, args...)
		}
	}
	return w
}

// inScope runs fn as the application role in a transaction scoped to
// tenant (uuid.Nil: no scope at all), always rolled back.
func (w world) inScope(t *testing.T, tenant uuid.UUID, fn func(tx pgx.Tx)) {
	t.Helper()
	if tenant == uuid.Nil {
		w.withSettings(t, "", "", fn)
		return
	}
	w.withSettings(t, "tenant", tenant.String(), fn)
}

// withSettings runs fn as the application role with app.scope and
// app.tenant_id set as given ("" leaves one unset), always rolled back.
func (w world) withSettings(t *testing.T, scope, tenant string, fn func(tx pgx.Tx)) {
	t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, w.d.AppURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }()
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for name, v := range map[string]string{"app.scope": scope, "app.tenant_id": tenant} {
		if v == "" {
			continue
		}
		if _, err := tx.Exec(ctx, `SELECT set_config($1, $2, true)`, name, v); err != nil {
			t.Fatal(err)
		}
	}
	fn(tx)
}

// try runs one statement in a savepoint and returns rows affected or the
// error; the savepoint is rolled back either way.
func try(t *testing.T, tx pgx.Tx, sql string, args ...any) (int64, error) {
	t.Helper()
	ctx := context.Background()
	sp, err := tx.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sp.Rollback(ctx) }()
	tag, err := sp.Exec(ctx, sql, args...)
	return tag.RowsAffected(), err
}

func count(t *testing.T, tx pgx.Tx, sql string, args ...any) int {
	t.Helper()
	var n int
	if err := tx.QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return n
}

func refused(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "42501" // insufficient_privilege (RLS, grants, append-only)
}

// TestTenantCannotTouchAnotherTenantsRows is the database layer: in A's
// scope, as the application role, B's rows in every tenant table are
// invisible, cannot be updated or deleted, A cannot insert rows for B, and
// A's rows cannot be moved to B.
func TestTenantCannotTouchAnotherTenantsRows(t *testing.T) {
	w := newWorld(t)
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			w.inScope(t, w.a.id, func(tx pgx.Tx) {
				col := pgx.Identifier{c.column}.Sanitize()
				tbl := pgx.Identifier{name}.Sanitize()
				if n := count(t, tx, fmt.Sprintf(`SELECT count(*) FROM %s WHERE %s = $1`, tbl, col), w.b.id); n != 0 {
					t.Errorf("A sees %d of B's rows", n)
				}
				notShared := "true"
				if c.shared != "" {
					notShared = "NOT (" + c.shared + ")"
					checkSharedRows(t, tx, w, tbl, c)
				}
				if n := count(t, tx, fmt.Sprintf(`SELECT count(*) FROM %s WHERE %s IS DISTINCT FROM $1 AND %s`, tbl, col, notShared), w.a.id); n != 0 {
					t.Errorf("A sees %d rows that are not A's", n)
				}
				if n := count(t, tx, fmt.Sprintf(`SELECT count(*) FROM %s`, tbl)); n == 0 {
					t.Error("A sees none of its own rows: the case proves nothing")
				}
				// RLS hides B's rows from UPDATE and DELETE (0 rows, no
				// error); append-only tables refuse outright. The control
				// runs the same statement on A's rows: it must reach them
				// (or be refused the same way), so 0 for B means something.
				for what, sql := range map[string]string{
					"update": fmt.Sprintf(`UPDATE %s SET %s = %s WHERE %s = $1`, tbl, col, col, col),
					"delete": fmt.Sprintf(`DELETE FROM %s WHERE %s = $1`, tbl, col),
				} {
					own, ownErr := try(t, tx, sql, w.a.id)
					if ownErr == nil && own == 0 || ownErr != nil && !refused(ownErr) {
						t.Errorf("control: %s of A's rows = %d, %v: the check proves nothing", what, own, ownErr)
					}
					if n, err := try(t, tx, sql, w.b.id); err == nil && n != 0 {
						t.Errorf("%s of B's rows affected %d", what, n)
					} else if err != nil && !refused(err) {
						t.Errorf("%s of B's rows: unexpected error %v", what, err)
					}
				}
				if c.column != "id" {
					// A's rows are visible, so WITH CHECK (or append-only)
					// must refuse moving them.
					move := fmt.Sprintf(`UPDATE %s SET %s = $1 WHERE %s = $2`, tbl, col, col)
					if _, err := try(t, tx, move, w.b.id, w.a.id); !refused(err) {
						t.Errorf("moving A's rows to B: err = %v, want insufficient_privilege", err)
					}
				}
				sql, args := c.insert(w.b)
				if _, err := try(t, tx, sql, args...); !refused(err) {
					t.Errorf("A inserting a row for B: err = %v, want insufficient_privilege", err)
				}
				if !c.noOwnInsert {
					sql, args := c.insert(w.a)
					if n, err := try(t, tx, sql, args...); err != nil || n != 1 {
						t.Errorf("positive control: A inserting its own row = %d, %v; want 1 row", n, err)
					}
				}
			})
		})
	}
}

// checkSharedRows: a table's platform-wide rows are readable in A's scope
// (the case would prove nothing otherwise) but cannot be updated, deleted
// or added there.
func checkSharedRows(t *testing.T, tx pgx.Tx, w world, tbl string, c tableCase) {
	t.Helper()
	if n := count(t, tx, fmt.Sprintf(`SELECT count(*) FROM %s WHERE %s`, tbl, c.shared)); n == 0 {
		t.Error("A sees no platform-wide rows: the shared check proves nothing")
	}
	for what, sql := range map[string]string{
		"update": fmt.Sprintf(`UPDATE %s SET %s = %s WHERE %s`, tbl, c.column, c.column, c.shared),
		"delete": fmt.Sprintf(`DELETE FROM %s WHERE %s`, tbl, c.shared),
	} {
		if n, err := try(t, tx, sql); err == nil && n != 0 {
			t.Errorf("%s of platform-wide rows affected %d", what, n)
		} else if err != nil && !refused(err) {
			t.Errorf("%s of platform-wide rows: unexpected error %v", what, err)
		}
	}
	sql, args := c.insertShared(w)
	if _, err := try(t, tx, sql, args...); !refused(err) {
		t.Errorf("A adding a platform-wide row: err = %v, want insufficient_privilege", err)
	}
}

// TestNoScopeSeesNothing: without app.scope / app.tenant_id the
// application role sees no row of any tenant table.
func TestNoScopeSeesNothing(t *testing.T) {
	w := newWorld(t)
	for _, s := range []struct{ name, scope, tenant string }{
		{"nothing set", "", ""},
		{"tenant scope without a tenant", "tenant", ""},
		{"a tenant without a scope", "", w.a.id.String()},
		{"unknown scope", "admin", w.a.id.String()},
	} {
		w.withSettings(t, s.scope, s.tenant, func(tx pgx.Tx) {
			for name := range cases {
				if n := count(t, tx, `SELECT count(*) FROM `+pgx.Identifier{name}.Sanitize()); n != 0 {
					t.Errorf("%s: %s: %d rows visible", s.name, name, n)
				}
			}
		})
	}
}

// TestEveryTenantTableHasACase is the coverage guard: every table that
// holds Tenant data (a tenant_id column, or tenants itself; partitions are
// covered through their parent) has a case above, and every case names a
// table that exists. A new tenant table fails here until its case is
// added (README.md).
func TestEveryTenantTableHasACase(t *testing.T) {
	w := world{d: dbtest.New(t)}
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, w.d.AdminURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = admin.Close(ctx) }()
	rows, err := admin.Query(ctx, `
		SELECT c.relname FROM pg_class c
		JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = 'public'
		WHERE c.relkind IN ('r', 'p') AND NOT c.relispartition
		  AND (c.relname = 'tenants' OR EXISTS (
		    SELECT 1 FROM pg_attribute a WHERE a.attrelid = c.oid AND a.attname = 'tenant_id' AND NOT a.attisdropped))`)
	if err != nil {
		t.Fatal(err)
	}
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, name := range tables {
		found[name] = true
		if _, ok := cases[name]; !ok {
			t.Errorf("tenant table %s has no isolation case: add one to cases (see README.md)", name)
		}
	}
	for name := range cases {
		if !found[name] {
			t.Errorf("case %s names no tenant table: remove or rename it", name)
		}
	}
	// A table that points at a Tenant under another column name (e.g.
	// owner_tenant_id), or by a foreign key to tenants, needs a case or a
	// recorded reason.
	exempt := map[string]string{
		"clients": "no tenant RLS by decision (docs/05 §3); tested in internal/clients TestTenantClientsStayInTheirTenant",
	}
	rows, err = admin.Query(ctx, `
		SELECT DISTINCT c.relname FROM pg_class c
		JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = 'public'
		JOIN pg_attribute a ON a.attrelid = c.oid AND NOT a.attisdropped AND a.attname LIKE '%tenant_id' AND a.attname <> 'tenant_id'
		WHERE c.relkind IN ('r', 'p') AND NOT c.relispartition
		UNION
		SELECT c.relname FROM pg_constraint k JOIN pg_class c ON c.oid = k.conrelid
		WHERE k.contype = 'f' AND k.confrelid = 'public.tenants'::regclass AND NOT c.relispartition`)
	if err != nil {
		t.Fatal(err)
	}
	others, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range others {
		_, covered := cases[name]
		if _, ok := exempt[name]; !ok && !covered {
			t.Errorf("table %s references a Tenant but has no isolation case and no recorded exemption", name)
		}
	}
}
