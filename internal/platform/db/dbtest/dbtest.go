// Package dbtest gives integration tests a throwaway, migrated PostgreSQL
// database and an application-role pool on it. Tests skip when
// IAM_TEST_DB_URL (a superuser URL, e.g. the dev stack's) is not set.
package dbtest

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/platform/config"
	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/platform/testenv"
)

// DB is a migrated throwaway database.
type DB struct {
	// AdminURL connects as the superuser (owner, bypasses RLS).
	AdminURL string
	// AppURL connects as a non-superuser role with DML rights, like iam_app.
	AppURL string
	// Pool is an application-role pool on the database.
	Pool *db.Pool
}

// New creates the database and role, applies every migration and opens Pool.
// Everything is dropped when the test ends.
func New(t *testing.T) *DB {
	t.Helper()
	base := testenv.Get(t, "IAM_TEST_DB_URL")
	ctx := context.Background()
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	suffix := hex.EncodeToString(b)
	name, role, pw := "iam_test_"+suffix, "iam_app_test_"+suffix, "pw_"+suffix

	admin, err := pgx.Connect(ctx, base)
	if err != nil {
		t.Fatalf("connect IAM_TEST_DB_URL: %v", err)
	}
	exec := func(conn *pgx.Conn, sql string) {
		t.Helper()
		if _, err := conn.Exec(ctx, sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	// Identifiers come from crypto/rand hex only, so concatenation is safe.
	exec(admin, "CREATE DATABASE "+name)
	exec(admin, "CREATE ROLE "+role+" LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD '"+pw+"'")
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = admin.Exec(ctx, "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
		_, _ = admin.Exec(ctx, "DROP ROLE IF EXISTS "+role)
		_ = admin.Close(ctx)
	})

	d := &DB{AdminURL: withDB(t, base, name, "", ""), AppURL: withDB(t, base, name, role, pw)}
	if err := db.Migrate(ctx, config.Secret(d.AdminURL), "up", &bytes.Buffer{}); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	owner, err := pgx.Connect(ctx, d.AdminURL)
	if err != nil {
		t.Fatal(err)
	}
	exec(owner, "GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO "+role)
	// Append-only tables take their rights back, as in production.
	exec(owner, "SELECT audit_restrict_grants()")
	_ = owner.Close(ctx)

	// By default a pool has as many connections as the machine has CPUs, and at
	// least 4: tests that hold several at once would fail only on small ones,
	// such as the CI runners.
	pool, err := url.Parse(d.AppURL)
	if err != nil {
		t.Fatal(err)
	}
	q := pool.Query()
	q.Set("pool_max_conns", "20")
	pool.RawQuery = q.Encode()
	if d.Pool, err = db.Open(ctx, config.Secret(pool.String())); err != nil {
		t.Fatalf("open app pool: %v", err)
	}
	t.Cleanup(d.Pool.Close)
	return d
}

func withDB(t *testing.T, base, name, user, password string) string {
	t.Helper()
	u, err := url.Parse(base)
	if err != nil {
		t.Fatalf("parse IAM_TEST_DB_URL: %v", err)
	}
	u.Path = "/" + name
	if user != "" {
		u.User = url.UserPassword(user, password)
	}
	return u.String()
}
