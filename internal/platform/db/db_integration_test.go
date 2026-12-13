package db

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/platform/config"
	"github.com/fireab/iam/internal/platform/db/dbgen"
)

// testEnv is a throwaway database (migrated) plus a non-superuser login role
// on it, created per test run. Superusers bypass RLS, so isolation is tested
// as the application role, as in production (docs/05-data-model.md §3).
type testEnv struct {
	adminURL string // superuser, on the throwaway database
	appURL   string // non-superuser role, on the throwaway database
}

// newTestEnv needs IAM_TEST_DB_URL: a superuser URL to any database, e.g.
// the dev stack's postgres://iam:iam@localhost:5432/iam?sslmode=disable.
func newTestEnv(t *testing.T) testEnv {
	t.Helper()
	base := os.Getenv("IAM_TEST_DB_URL")
	if base == "" {
		if os.Getenv("IAM_TEST_REQUIRE_DB") != "" {
			t.Fatal("IAM_TEST_DB_URL not set but IAM_TEST_REQUIRE_DB is")
		}
		t.Skip("IAM_TEST_DB_URL not set (run `make test-integration` with the dev stack up)")
	}
	ctx := context.Background()
	suffix := randomSuffix(t)
	dbName, role, password := "iam_test_"+suffix, "iam_app_test_"+suffix, "pw_"+suffix

	admin, err := pgx.Connect(ctx, base)
	if err != nil {
		t.Fatalf("connect IAM_TEST_DB_URL: %v", err)
	}
	t.Cleanup(func() { _ = admin.Close(context.Background()) })
	mustExec(t, admin, "CREATE DATABASE "+dbName)
	mustExec(t, admin, "CREATE ROLE "+role+" LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD '"+password+"'")
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = admin.Exec(ctx, "DROP DATABASE IF EXISTS "+dbName+" WITH (FORCE)")
		_, _ = admin.Exec(ctx, "DROP ROLE IF EXISTS "+role)
	})

	return testEnv{
		adminURL: withDB(t, base, dbName, "", ""),
		appURL:   withDB(t, base, dbName, role, password),
	}
}

func TestMigrateRoundTrip(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	admin := config.Secret(env.adminURL)

	var out bytes.Buffer
	if err := Migrate(ctx, admin, "up", &out); err != nil {
		t.Fatalf("up: %v\n%s", err, out.String())
	}
	out.Reset()
	if err := Migrate(ctx, admin, "status", &out); err != nil || !strings.Contains(out.String(), "applied") {
		t.Fatalf("status after up: err=%v out=%s", err, out.String())
	}
	if err := Migrate(ctx, admin, "down", &out); err != nil {
		t.Fatalf("down: %v", err)
	}
	if err := Migrate(ctx, admin, "up", &out); err != nil {
		t.Fatalf("up again after down: %v", err)
	}
	out.Reset()
	if err := Migrate(ctx, admin, "up", &out); err != nil || !strings.Contains(out.String(), "no migrations to run") {
		t.Fatalf("second up should be a no-op: err=%v out=%s", err, out.String())
	}
	if err := Migrate(ctx, admin, "sideways", &out); err == nil {
		t.Fatal("unknown command accepted")
	}
}

func TestOpenChecksVersionAndHidesURL(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	pool, err := Open(ctx, config.Secret(env.appURL))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer pool.Close()
	if err := pool.Ping(ctx); err != nil {
		t.Fatalf("ping: %v", err)
	}

	bad := strings.Replace(env.appURL, "pw_", "wrong_", 1)
	_, err = Open(ctx, config.Secret(bad))
	if err == nil {
		t.Fatal("open with a wrong password succeeded")
	}
	if strings.Contains(err.Error(), "wrong_") {
		t.Errorf("connection error leaks the password: %v", err)
	}
	if _, err := Open(ctx, config.Secret("::not a url::wrong_secret")); err == nil || strings.Contains(err.Error(), "wrong_secret") {
		t.Errorf("parse error = %v, want an error without the input", err)
	}
}

func TestRowLevelSecurityIsolatesTenants(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	if err := Migrate(ctx, config.Secret(env.adminURL), "up", &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}

	// A tenant-scoped table with the standard policy, owned by the superuser.
	admin, err := pgx.Connect(ctx, env.adminURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = admin.Close(ctx) }()
	role := mustUser(t, env.appURL)
	mustExec(t, admin, `CREATE TABLE notes (id uuid PRIMARY KEY, tenant_id uuid NOT NULL, body text NOT NULL)`)
	mustExec(t, admin, `ALTER TABLE notes ENABLE ROW LEVEL SECURITY`)
	mustExec(t, admin, `ALTER TABLE notes FORCE ROW LEVEL SECURITY`)
	mustExec(t, admin, `CREATE POLICY tenant_isolation ON notes USING (tenant_visible(tenant_id)) WITH CHECK (tenant_visible(tenant_id))`)
	mustExec(t, admin, `GRANT SELECT, INSERT ON notes TO `+role)

	pool, err := Open(ctx, config.Secret(env.appURL))
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	tenantA, tenantB := uuid.New(), uuid.New()
	insert := func(tx pgx.Tx, tenant uuid.UUID, body string) error {
		_, err := tx.Exec(ctx, `INSERT INTO notes (id, tenant_id, body) VALUES ($1, $2, $3)`, uuid.New(), tenant, body)
		return err
	}
	count := func(tx pgx.Tx) (n int) {
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM notes`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// Each Tenant writes its own rows.
	if err := pool.InTenantTx(ctx, tenantA, func(tx pgx.Tx) error { return insert(tx, tenantA, "a1") }); err != nil {
		t.Fatalf("tenant A insert: %v", err)
	}
	if err := pool.InTenantTx(ctx, tenantB, func(tx pgx.Tx) error { return insert(tx, tenantB, "b1") }); err != nil {
		t.Fatalf("tenant B insert: %v", err)
	}

	// A Tenant cannot write another Tenant's rows (WITH CHECK).
	err = pool.InTenantTx(ctx, tenantA, func(tx pgx.Tx) error { return insert(tx, tenantB, "smuggled") })
	if err == nil || !strings.Contains(err.Error(), "row-level security") {
		t.Fatalf("cross-tenant insert err = %v, want an RLS violation", err)
	}

	// A Tenant sees only its own rows.
	_ = pool.InTenantTx(ctx, tenantA, func(tx pgx.Tx) error {
		if n := count(tx); n != 1 {
			t.Errorf("tenant A sees %d rows, want 1", n)
		}
		row, err := dbgen.New(tx).CurrentScope(ctx)
		if err != nil || row.Scope != "tenant" || row.TenantID != tenantA.String() {
			t.Errorf("scope inside tenant tx = %+v, %v", row, err)
		}
		return nil
	})

	// Platform and account scopes see everything.
	for name, run := range map[string]func(context.Context, func(pgx.Tx) error) error{
		"platform": pool.InPlatformTx, "account": pool.InAccountTx,
	} {
		_ = run(ctx, func(tx pgx.Tx) error {
			if n := count(tx); n != 2 {
				t.Errorf("%s scope sees %d rows, want 2", name, n)
			}
			return nil
		})
	}

	// Without a scope (a query outside the helpers) nothing is visible, and the
	// SET LOCAL values never leak into later transactions on the connection.
	for range 5 {
		var n int
		if err := pool.pool.QueryRow(ctx, `SELECT count(*) FROM notes`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Fatalf("unscoped query sees %d rows, want 0", n)
		}
	}

	// fn's error rolls back.
	errBoom := errors.New("boom")
	err = pool.InTenantTx(ctx, tenantA, func(tx pgx.Tx) error {
		if err := insert(tx, tenantA, "rolled back"); err != nil {
			return err
		}
		return errBoom
	})
	if !errors.Is(err, errBoom) {
		t.Fatalf("err = %v, want errBoom", err)
	}
	_ = pool.InTenantTx(ctx, tenantA, func(tx pgx.Tx) error {
		if n := count(tx); n != 1 {
			t.Errorf("after rollback tenant A sees %d rows, want 1", n)
		}
		return nil
	})

	if err := pool.InTenantTx(ctx, uuid.Nil, func(pgx.Tx) error { return nil }); err == nil {
		t.Error("tenant tx with nil tenant ID accepted")
	}

	// A panic inside fn rolls back and returns the connection to the pool.
	func() {
		defer func() { _ = recover() }()
		_ = pool.InTenantTx(ctx, tenantA, func(tx pgx.Tx) error {
			_ = insert(tx, tenantA, "panicked")
			panic("handler bug")
		})
	}()
	if n := pool.Stats().AcquiredConns(); n != 0 {
		t.Errorf("%d connections still acquired after a panic, want 0", n)
	}
	_ = pool.InTenantTx(ctx, tenantA, func(tx pgx.Tx) error {
		if n := count(tx); n != 1 {
			t.Errorf("after panic tenant A sees %d rows, want 1", n)
		}
		return nil
	})
}

func mustExec(t *testing.T, conn *pgx.Conn, sql string) {
	t.Helper()
	if _, err := conn.Exec(context.Background(), sql); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

func randomSuffix(t *testing.T) string {
	t.Helper()
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// withDB returns base pointed at dbName, optionally with other credentials.
func withDB(t *testing.T, base, dbName, user, password string) string {
	t.Helper()
	u, err := url.Parse(base)
	if err != nil {
		t.Fatalf("parse IAM_TEST_DB_URL: %v", err)
	}
	u.Path = "/" + dbName
	if user != "" {
		u.User = url.UserPassword(user, password)
	}
	return u.String()
}

func mustUser(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u.User.Username()
}
