package worker

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/platform/config"
	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/platform/db/dbtest"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/tenancy"
)

var system = audit.Actor{Type: audit.ActorSystem}

const day = 24 * time.Hour

// runAt runs one of the default jobs as if it were now, and returns what it
// changed.
func runAt(t *testing.T, d *dbtest.DB, name string, now time.Time) int64 {
	t.Helper()
	i := slices.IndexFunc(defaultJobs(), func(j Job) bool { return j.Name == name })
	if i < 0 {
		t.Fatalf("no job %s", name)
	}
	var n int64
	platform(t, d, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		n, err = defaultJobs()[i].Run(ctx, JobRun{Tx: tx, Pool: d.Pool, Now: now})
		return err
	})
	return n
}

func platform(t *testing.T, d *dbtest.DB, fn func(ctx context.Context, tx pgx.Tx) error) {
	t.Helper()
	ctx := context.Background()
	if err := d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error { return fn(ctx, tx) }); err != nil {
		t.Fatal(err)
	}
}

func exec(t *testing.T, d *dbtest.DB, sql string, args ...any) {
	t.Helper()
	platform(t, d, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, sql, args...)
		return err
	})
}

func count(t *testing.T, d *dbtest.DB, sql string, args ...any) int {
	t.Helper()
	var n int
	platform(t, d, func(ctx context.Context, tx pgx.Tx) error { return tx.QueryRow(ctx, sql, args...).Scan(&n) })
	return n
}

// want checks counts by SQL.
func want(t *testing.T, d *dbtest.DB, what string, counts map[string]int, args ...any) {
	t.Helper()
	for sql, n := range counts {
		if got := count(t, d, sql, args...); got != n {
			t.Errorf("%s: %s = %d, want %d", what, sql, got, n)
		}
	}
}

func verify(t *testing.T, d *dbtest.DB, chains ...string) {
	t.Helper()
	platform(t, d, func(ctx context.Context, tx pgx.Tx) error {
		for _, c := range chains {
			if _, err := audit.Verify(ctx, tx, c); err != nil {
				t.Errorf("chain %s: %v", c, err)
			}
		}
		return nil
	})
}

func newAccount(t *testing.T, d *dbtest.DB, email string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	platform(t, d, func(ctx context.Context, tx pgx.Tx) error {
		acc, _, err := identity.CreateAccount(ctx, tx, identity.NewAccount{Email: email, Status: identity.StatusActive}, system)
		id = acc.ID
		return err
	})
	return id
}

func newTenant(t *testing.T, d *dbtest.DB, slug string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	platform(t, d, func(ctx context.Context, tx pgx.Tx) error {
		ten, err := tenancy.CreateTenant(ctx, tx, slug, "Tenant "+slug, system)
		id = ten.ID
		return err
	})
	return id
}

func addMember(t *testing.T, d *dbtest.DB, tenant, account uuid.UUID) {
	t.Helper()
	platform(t, d, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tenancy.AddMember(ctx, tx, tenancy.NewMembership{
			TenantID: tenant, AccountID: account, Status: tenancy.MembershipActive, AddedVia: tenancy.AddedViaAPI,
		}, system)
		return err
	})
}

// newGrant adds a Tenant Client, an IAM Session and a Grant of it with a
// refresh token, and returns the Grant.
func newGrant(t *testing.T, d *dbtest.DB, tenant, account uuid.UUID) (grant uuid.UUID) {
	t.Helper()
	var client uuid.UUID
	platform(t, d, func(ctx context.Context, tx pgx.Tx) error {
		c, _, err := clients.Create(ctx, tx, clients.NewClient{
			ClientID: "app-" + uuid.NewString()[:8], Name: "App", OwnerTenantID: &tenant, Type: clients.TypePublic, AuthMethod: clients.AuthNone,
			RedirectURIs: []string{"https://app.example.com/callback"},
		}, system)
		client = c.ID
		return err
	})
	grant = uuid.New()
	exec(t, d, `
		WITH s AS (
		  INSERT INTO iam_sessions (id, token_hash, account_id, auth_time, amr, acr, idle_timeout_s, absolute_s, idle_expires_at, expires_at)
		  VALUES (gen_random_uuid(), sha256(gen_random_uuid()::text::bytea), $1, now(), '{pwd}', '1', 3600, 3600, now() + interval '1 hour', now() + interval '1 hour') RETURNING id),
		g AS (
		  INSERT INTO grants (id, session_id, account_id, client_id, tenant_id, scopes, expires_at)
		  SELECT $4, s.id, $1, $3, $2, '{openid}', now() + interval '30 days' FROM s RETURNING id)
		INSERT INTO refresh_tokens (id, grant_id, tenant_id, token_hash, expires_at, idle_expires_at)
		SELECT gen_random_uuid(), g.id, $2, sha256(gen_random_uuid()::text::bytea), now() + interval '30 days', now() + interval '7 days' FROM g`,
		account, tenant, client, grant)
	return grant
}

// TestAccountPurge follows an Account from its deletion to its purge: not a
// second early, and cancelled in time it stays (docs/04 F15).
func TestAccountPurge(t *testing.T) {
	d := dbtest.New(t)
	acme := newTenant(t, d, "acme")
	gone, kept, other := newAccount(t, d, "gone@example.com"), newAccount(t, d, "kept@example.com"), newAccount(t, d, "other@example.com")
	addMember(t, d, acme, gone)
	newGrant(t, d, acme, gone)

	// What the audit log holds of a person: where they came from, and what an
	// admin wrote about them.
	ip := netip.MustParseAddr("203.0.113.7")
	self := func(id uuid.UUID) audit.Actor {
		return audit.Actor{Type: audit.ActorAccount, ID: &id, IP: &ip, UserAgent: "Firefox"}
	}
	admin := uuid.New()
	adminIP := netip.MustParseAddr("198.51.100.9")
	platform(t, d, func(ctx context.Context, tx pgx.Tx) error {
		for _, e := range []struct {
			by      audit.Actor
			subject uuid.UUID
		}{
			{audit.Actor{Type: audit.ActorPlatformAdmin, ID: &gone, Reason: "as an admin", IP: &ip, UserAgent: "Firefox"}, other},
			{self(gone), gone}, {self(gone), other}, {self(other), other}, {self(other), gone},
			{audit.Actor{Type: audit.ActorPlatformAdmin, ID: &admin, Reason: "told us their bank details", IP: &adminIP, UserAgent: "Admin"}, gone},
		} {
			if _, err := audit.AppendBy(ctx, tx, e.by, audit.Event{TenantID: &acme, Action: "test.done", SubjectAccountID: &e.subject, Result: audit.Success}); err != nil {
				return err
			}
		}
		// A failed login of nobody in particular, about the Account.
		if _, err := audit.AppendBy(ctx, tx, audit.Actor{Type: audit.ActorAccount, IP: &ip, UserAgent: "Firefox"},
			audit.Event{Action: "login.failed", SubjectAccountID: &gone, Result: audit.Failure}); err != nil {
			return err
		}
		for _, id := range []uuid.UUID{gone, kept} {
			if _, err := identity.RequestDeletion(ctx, tx, id, self(id)); err != nil {
				return err
			}
			if err := tenancy.EndMemberships(ctx, tx, id, self(id)); err != nil {
				return err
			}
		}
		return nil
	})
	asked := time.Now().UTC().Truncate(time.Second).Add(-13 * day)
	exec(t, d, `UPDATE accounts SET deletion_requested_at = $1 WHERE status = 'pending_deletion'`, asked)
	due := asked.Add(identity.DeletionGrace)

	if n := runAt(t, d, "account_purge", due.Add(-time.Second)); n != 0 {
		t.Fatalf("purged %d accounts a second before the 14 days were over", n)
	}
	// One is cancelled in the last second. The other gets an Invitation
	// meanwhile, and a Platform Admin disables it: its owner still asked first.
	cancel := func(id uuid.UUID, at time.Time) error {
		ctx := context.Background()
		return d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error { return identity.CancelDeletion(ctx, tx, id, at, self(id)) })
	}
	if err := cancel(gone, due); !errors.Is(err, identity.ErrNotFound) {
		t.Errorf("cancelled when the 14 days were over: %v", err)
	}
	if err := cancel(kept, due.Add(-time.Second)); err != nil {
		t.Errorf("not cancelled in the last second: %v", err)
	}
	addMember(t, d, acme, gone)
	platform(t, d, func(ctx context.Context, tx pgx.Tx) error {
		_, err := identity.DisableAccount(ctx, tx, gone, "", session.NewStore(d.Pool, nil), audit.Actor{Type: audit.ActorPlatformAdmin, ID: &admin, Reason: "a private matter"})
		return err
	})
	notices := `SELECT count(*) FROM outbox_events WHERE type = 'account.security_notice' AND payload::text LIKE '%private matter%'`
	want(t, d, "disabled", map[string]int{notices: 1})

	if n := runAt(t, d, "account_purge", due); n != 1 {
		t.Fatalf("purged %d accounts when the 14 days were over, want 1", n)
	}
	want(t, d, "purged", map[string]int{
		`SELECT count(*) FROM accounts WHERE id = $1`:                    0,
		`SELECT count(*) FROM account_identifiers WHERE account_id = $1`: 0,
		`SELECT count(*) FROM iam_sessions WHERE account_id = $1`:        0,
		`SELECT count(*) FROM grants WHERE account_id = $1`:              0,
		`SELECT count(*) FROM memberships WHERE account_id = $1`:         0,
		// Both Memberships ended with the reason the Tenant is told.
		`SELECT count(*) FROM outbox_events WHERE type = 'membership.removed' AND payload->>'reason' = 'account_deleted' AND payload->>'account_id' = $1::text`: 2,
		`SELECT count(*) FROM audit_events WHERE action = 'account.purged' AND subject_account_id = $1 AND details->>'reason' = 'deletion_requested'`:           1,
		// Its events are all there, without personal data...
		`SELECT count(*) FROM audit_events WHERE action = 'test.done' AND (subject_account_id = $1 OR actor_id = $1)`:         5,
		`SELECT count(*) FROM audit_events WHERE actor_id = $1 AND (ip IS NOT NULL OR user_agent IS NOT NULL)`:                0,
		`SELECT count(*) FROM audit_events WHERE subject_account_id = $1 AND reason IS NOT NULL`:                              0,
		`SELECT count(*) FROM audit_events WHERE action = 'login.failed' AND subject_account_id = $1 AND ip IS NOT NULL`:      0,
		`SELECT count(*) FROM audit_events WHERE action = 'login.failed' AND subject_account_id = $1 AND origin_salt IS NULL`: 1,
	}, gone)
	want(t, d, "others", map[string]int{
		notices: 0, // nor does the outbox keep what was written about it
		`SELECT count(*) FROM accounts WHERE status = 'active'`: 2,
		// ...while other people's IP stays, also on what they did to it.
		`SELECT count(*) FROM audit_events WHERE action = 'test.done' AND ip IS NOT NULL`: 3,
	})
	verify(t, d, acme.String(), audit.PlatformChain, "account:"+gone.String(), "account:"+kept.String())

	// Again: nothing is left to do.
	if n := runAt(t, d, "account_purge", due.Add(30*day)); n != 0 {
		t.Errorf("a second run purged %d accounts", n)
	}
}

func TestOrphanedAccounts(t *testing.T) {
	d := dbtest.New(t)
	acme := newTenant(t, d, "acme")
	idle, back, member, disabled := newAccount(t, d, "idle@example.com"), newAccount(t, d, "back@example.com"),
		newAccount(t, d, "member@example.com"), newAccount(t, d, "disabled@example.com")
	addMember(t, d, acme, member)
	login := time.Date(2030, 3, 15, 12, 0, 0, 0, time.UTC)
	exec(t, d, `UPDATE accounts SET last_login_at = $1`, login)
	exec(t, d, `UPDATE accounts SET status = 'disabled' WHERE id = $1`, disabled)
	purge := time.Date(2031, 3, 15, 12, 0, 0, 0, time.UTC)
	warn := purge.Add(-30 * day)

	if n := runAt(t, d, "orphaned_accounts", warn.Add(-time.Second)); n != 0 {
		t.Fatalf("%d accounts changed a second before the warning is due", n)
	}
	if n := runAt(t, d, "orphaned_accounts", warn); n != 2 {
		t.Fatalf("%d accounts warned, want 2", n)
	}
	notices := `SELECT count(*) FROM outbox_events WHERE type = 'account.security_notice' AND payload->>'notice' = 'orphan_warning'`
	want(t, d, "warned", map[string]int{notices: 2, `SELECT count(*) FROM audit_events WHERE action = 'account.orphan_warned'`: 2})
	// Each is told once.
	if n := runAt(t, d, "orphaned_accounts", warn.Add(day)); n != 0 {
		t.Errorf("%d accounts changed a day after the warning", n)
	}
	// One signs in.
	exec(t, d, `UPDATE accounts SET last_login_at = $2 WHERE id = $1`, back, warn.Add(2*day))

	if n := runAt(t, d, "orphaned_accounts", purge.Add(-time.Second)); n != 0 {
		t.Fatalf("%d accounts purged a second early", n)
	}
	if n := runAt(t, d, "orphaned_accounts", purge); n != 1 {
		t.Fatalf("%d accounts purged, want 1", n)
	}
	want(t, d, "purged", map[string]int{
		`SELECT count(*) FROM accounts WHERE id = $1`: 0,
		`SELECT count(*) FROM audit_events WHERE action = 'account.purged' AND subject_account_id = $1 AND details->>'reason' = 'orphaned'`: 1,
	}, idle)
	want(t, d, "kept", map[string]int{
		`SELECT count(*) FROM accounts`: 3,
		// The one that signed in starts over.
		`SELECT count(*) FROM accounts WHERE orphan_warned_at IS NOT NULL`: 0,
	})
	verify(t, d, audit.PlatformChain)
}

// TestOrphanWithoutWarningIsNotPurged: however long the worker was down, the
// 30 days count from the warning.
func TestOrphanWithoutWarningIsNotPurged(t *testing.T) {
	d := dbtest.New(t)
	acc := newAccount(t, d, "idle@example.com")
	now := time.Now().UTC().Truncate(time.Second)
	exec(t, d, `UPDATE accounts SET last_login_at = $1`, now.AddDate(-3, 0, 0))
	runAt(t, d, "orphaned_accounts", now)
	runAt(t, d, "orphaned_accounts", now.Add(30*day-time.Second))
	want(t, d, "warned only", map[string]int{`SELECT count(*) FROM accounts WHERE id = $1 AND orphan_warned_at IS NOT NULL`: 1}, acc)
	runAt(t, d, "orphaned_accounts", now.Add(30*day))
	want(t, d, "purged", map[string]int{`SELECT count(*) FROM accounts WHERE id = $1`: 0}, acc)
}

func TestTenantSuspendRestorePurge(t *testing.T) {
	d := dbtest.New(t)
	acme, other := newTenant(t, d, "acme"), newTenant(t, d, "other")
	ana := newAccount(t, d, "ana@example.com")
	addMember(t, d, acme, ana)
	addMember(t, d, other, ana)
	grant, otherGrant := newGrant(t, d, acme, ana), newGrant(t, d, other, ana)
	now := time.Now().UTC().Truncate(time.Second)
	admin := uuid.New()
	by := audit.Actor{Type: audit.ActorPlatformAdmin, ID: &admin, Reason: "contract ended"}
	try := func(fn func(ctx context.Context, tx pgx.Tx) error) error {
		ctx := context.Background()
		return d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error { return fn(ctx, tx) })
	}
	suspend := func(at time.Time, by audit.Actor) error {
		return try(func(ctx context.Context, tx pgx.Tx) error {
			_, err := tenancy.SuspendTenant(ctx, tx, acme, at, by)
			return err
		})
	}
	restore := func(at time.Time) error {
		return try(func(ctx context.Context, tx pgx.Tx) error { return tenancy.RestoreTenant(ctx, tx, acme, at, by) })
	}

	if err := suspend(now, audit.Actor{Type: audit.ActorPlatformAdmin, ID: &admin}); !errors.Is(err, session.ErrReasonRequired) {
		t.Errorf("suspend without a reason: %v", err)
	}
	if err := restore(now); !errors.Is(err, tenancy.ErrNotRestorable) {
		t.Errorf("restore an active tenant: %v", err)
	}
	if err := suspend(now, by); err != nil {
		t.Fatal(err)
	}
	if err := suspend(now, by); !errors.Is(err, tenancy.ErrNotActive) {
		t.Errorf("suspend twice: %v", err)
	}
	want(t, d, "suspended", map[string]int{
		`SELECT count(*) FROM grants WHERE id = $1 AND status = 'revoked' AND revoked_reason = 'tenant_suspended'`:                                        1,
		`SELECT count(*) FROM refresh_tokens WHERE grant_id = $1 AND revoked_at IS NOT NULL`:                                                              1,
		`SELECT count(*) FROM outbox_events WHERE type = 'logout.backchannel' AND payload->>'grant_id' = $1::text`:                                        1,
		`SELECT count(*) FROM outbox_events WHERE type = 'grant.revoked' AND payload->>'grant_id' = $1::text AND payload->>'reason' = 'tenant_suspended'`: 1,
	}, grant)
	want(t, d, "suspended", map[string]int{`SELECT count(*) FROM outbox_events WHERE type = 'tenant.suspended' AND tenant_id = $1`: 1}, acme)
	want(t, d, "other tenant", map[string]int{`SELECT count(*) FROM grants WHERE id = $1 AND status = 'active'`: 1}, otherGrant)

	// Restored in the last second, it has all it had.
	purge := now.Add(tenancy.SuspensionGrace)
	if n := runAt(t, d, "tenant_purge", purge.Add(-time.Second)); n != 0 {
		t.Fatalf("purged %d tenants a second early", n)
	}
	if err := restore(purge.Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if n := runAt(t, d, "tenant_purge", purge); n != 0 {
		t.Fatalf("purged %d restored tenants", n)
	}
	want(t, d, "restored", map[string]int{
		`SELECT count(*) FROM tenants WHERE id = $1 AND status = 'active' AND purge_after IS NULL`: 1,
		`SELECT count(*) FROM memberships WHERE tenant_id = $1 AND status = 'active'`:              1,
		`SELECT count(*) FROM clients WHERE owner_tenant_id = $1 AND enabled`:                      1,
	}, acme)

	// Suspended again, it is purged when the 30 days are over, and no longer
	// restored from then on, whether the purge has run or not.
	if err := suspend(now, by); err != nil {
		t.Fatal(err)
	}
	if err := restore(purge); !errors.Is(err, tenancy.ErrNotRestorable) {
		t.Errorf("restore when the 30 days are over: %v", err)
	}
	events := count(t, d, `SELECT count(*) FROM audit_events WHERE tenant_id = $1`, acme)
	if n := runAt(t, d, "tenant_purge", purge); n != 1 {
		t.Fatalf("purged %d tenants, want 1", n)
	}
	want(t, d, "purged", map[string]int{
		`SELECT count(*) FROM tenants WHERE id = $1 AND status = 'deleted' AND slug = 'acme'`: 1,
		`SELECT count(*) FROM memberships WHERE tenant_id = $1`:                               0,
		`SELECT count(*) FROM clients WHERE owner_tenant_id = $1`:                             0,
		`SELECT count(*) FROM tenant_policies WHERE tenant_id = $1`:                           0,
		`SELECT count(*) FROM grants WHERE tenant_id = $1`:                                    0,
		`SELECT count(*) FROM audit_events WHERE tenant_id = $1`:                              events + 1,
	}, acme)
	want(t, d, "account and other tenant", map[string]int{
		`SELECT count(*) FROM accounts WHERE id = $1 AND status = 'active'`: 1,
		`SELECT count(*) FROM memberships WHERE account_id = $1`:            1,
	}, ana)
	verify(t, d, acme.String(), other.String())
	if n := runAt(t, d, "tenant_purge", purge.Add(day)); n != 0 {
		t.Errorf("a second run purged %d tenants", n)
	}
	if err := suspend(purge, by); !errors.Is(err, tenancy.ErrNotActive) {
		t.Errorf("suspend a deleted tenant: %v", err)
	}
}

// TestTenantPurgeReachesEveryTable: a table with a tenant_id must lose its rows
// with the Tenant, or be named here with the reason.
func TestTenantPurgeReachesEveryTable(t *testing.T) {
	d := dbtest.New(t)
	kept := map[string]string{
		"audit_events":   "kept until its retention ends",
		"outbox_events":  "deleted when processed, by outbox_purge",
		"refresh_tokens": "deleted with its Grant",
	}
	platform(t, d, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT c.relname, EXISTS (
			  SELECT 1 FROM pg_constraint k WHERE k.conrelid = c.oid AND k.contype = 'f' AND k.confdeltype = 'c' AND a.attnum = ANY (k.conkey))
			FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname LIKE '%tenant_id' AND NOT a.attisdropped
			WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p') AND NOT c.relispartition`)
		if err != nil {
			return err
		}
		var name string
		var cascades bool
		_, err = pgx.ForEachRow(rows, []any{&name, &cascades}, func() error {
			if _, ok := kept[name]; !ok && !cascades {
				t.Errorf("%s keeps its rows when the Tenant is purged", name)
			}
			return nil
		})
		return err
	})
}

// TestRetention checks both sides of every boundary in docs/05 §5. That of the
// audit log, which the database computes, is in internal/audit.
func TestRetention(t *testing.T) {
	d := dbtest.New(t)
	acme := newTenant(t, d, "acme")
	ana := newAccount(t, d, "ana@example.com")
	now := time.Now().UTC().Truncate(time.Second)
	for _, tc := range []struct {
		job, table, age string // age: the statement that makes the only row $1 old enough
		keep            time.Duration
	}{
		{"session_purge", "refresh_tokens", `UPDATE refresh_tokens SET used_at = $1`, 30 * day},
		{"session_purge", "refresh_tokens", `UPDATE refresh_tokens SET revoked_at = $1`, 30 * day},
		{"session_purge", "refresh_tokens", `UPDATE refresh_tokens SET idle_expires_at = $1`, 30 * day},
		{"session_purge", "refresh_tokens", `UPDATE refresh_tokens SET expires_at = $1`, 30 * day},
		{"webhook_purge", "webhook_deliveries", `WITH o AS (INSERT INTO outbox_events (id, type, payload) VALUES (gen_random_uuid(), 'x', '{}') RETURNING id)
			INSERT INTO webhook_deliveries (id, endpoint_id, tenant_id, event_id, status, next_attempt_at, queued_at)
			SELECT gen_random_uuid(), gen_random_uuid(), t.id, o.id, 'delivered', NULL, $1 FROM tenants t, o`, 30 * day},
		{"session_purge", "iam_sessions", `WITH g AS (UPDATE grants SET expires_at = $1) UPDATE iam_sessions SET expires_at = $1`, 90 * day},
		{"session_purge", "grants", `UPDATE grants SET status = 'revoked', revoked_at = $1`, 90 * day},
		{"session_purge", "grants", `UPDATE grants SET expires_at = $1`, 90 * day},
		{"session_purge", "iam_sessions", `WITH g AS (UPDATE grants SET expires_at = $1) UPDATE iam_sessions SET revoked_at = $1`, 90 * day},
		{"session_purge", "iam_sessions", `WITH g AS (UPDATE grants SET expires_at = $1) UPDATE iam_sessions SET idle_expires_at = $1`, 90 * day},
		{"outbox_purge", "outbox_events", `INSERT INTO outbox_events (id, type, payload, processed_at) VALUES (gen_random_uuid(), 'x', '{}', $1)`, 7 * day},
		{"outbox_purge", "outbox_events", `INSERT INTO outbox_events (id, type, payload, dead_at) VALUES (gen_random_uuid(), 'x', '{}', $1)`, 30 * day},
		{"idempotency_purge", "idempotency_keys", `INSERT INTO idempotency_keys (caller, key, request_mac, key_version, expires_at) VALUES ('c', 'k', '\x00', 1, $1)`, 0},
		{"client_assertion_purge", "used_client_assertions", `INSERT INTO used_client_assertions (client_id, jti, expires_at) VALUES ('c', 'j', $1)`, 5 * time.Minute},
	} {
		t.Run(tc.table, func(t *testing.T) {
			exec(t, d, `DELETE FROM iam_sessions`)
			exec(t, d, `DELETE FROM outbox_events`)
			newGrant(t, d, acme, ana)
			exec(t, d, `DELETE FROM outbox_events`)
			exec(t, d, tc.age, now.Add(-tc.keep))
			rows := `SELECT count(*) FROM ` + tc.table
			runAt(t, d, tc.job, now.Add(-time.Second))
			want(t, d, "a second early", map[string]int{rows: 1})
			if n := runAt(t, d, tc.job, now); n == 0 {
				t.Error("the job reports no change")
			}
			want(t, d, "when due", map[string]int{rows: 0})
		})
	}
	t.Run("sms_usage", func(t *testing.T) {
		today := time.Date(2030, 6, 1, 0, 0, 0, 0, time.UTC)
		exec(t, d, `INSERT INTO sms_usage (tenant_id, day, sent) VALUES ($1, $2::date, 1), ($1, $2::date - 1, 1)`, acme, today.Add(-90*day))
		if n := runAt(t, d, "sms_usage_purge", today.Add(12*time.Hour)); n != 1 {
			t.Errorf("%d days deleted, want only the one older than 90 days", n)
		}
	})
}

// TestTwoWorkersPurgeOnce: hosts that run a job at the same moment do its work
// once (docs/11 §2).
func TestTwoWorkersPurgeOnce(t *testing.T) {
	d := dbtest.New(t)
	ctx := context.Background()
	const accounts = 8
	for i := range accounts {
		newAccount(t, d, fmt.Sprintf("a%d@example.com", i))
	}
	exec(t, d, `UPDATE accounts SET status = 'pending_deletion', deletion_requested_at = now() - interval '15 days'`)
	i := slices.IndexFunc(defaultJobs(), func(j Job) bool { return j.Name == "account_purge" })
	job := defaultJobs()[i]
	workers := []*scheduler{newScheduler(d.Pool, []Job{job}), newScheduler(d.Pool, []Job{job}), newScheduler(d.Pool, []Job{job})}
	var wg sync.WaitGroup
	for _, w := range workers {
		wg.Go(func() {
			w.run(ctx, job, time.Now())
			if n := testutil.ToFloat64(w.runs.WithLabelValues(job.Name, "failure")); n != 0 {
				t.Error("the run failed")
			}
		})
	}
	wg.Wait()
	want(t, d, "after", map[string]int{
		`SELECT count(*) FROM accounts`:                                     0,
		`SELECT count(*) FROM audit_events WHERE action = 'account.purged'`: accounts,
		`SELECT count(*) FROM audit_events WHERE action = 'job.completed' AND details->>'job' = 'account_purge' AND (details->>'affected')::int = 8`: 1,
	})
	var runs float64
	for _, w := range workers {
		runs += testutil.ToFloat64(w.runs.WithLabelValues("account_purge", "success"))
	}
	if runs != 1 {
		t.Errorf("%v workers ran the job, want 1", runs)
	}
}

// TestFailedJob: a failure is counted (docs/11 §6 alerts on it), one item that
// fails does not stop the others, and the job may run again at once.
func TestFailedJob(t *testing.T) {
	d := dbtest.New(t)
	ctx := context.Background()
	bad, good := uuid.New(), uuid.New()
	fail := true
	var did []uuid.UUID
	job := Job{Name: "test", LockKey: db.LockJobAccountPurge, Interval: time.Hour, Run: func(ctx context.Context, r JobRun) (int64, error) {
		list := func(context.Context, pgx.Tx, time.Time, int32) ([]uuid.UUID, error) {
			return []uuid.UUID{bad, good}, nil
		}
		return forEach(ctx, r, list, func(_ pgx.Tx, id uuid.UUID) (bool, error) {
			if id == bad && fail {
				return false, errors.New("no")
			}
			did = append(did, id)
			return true, nil
		})
	}}
	s := newScheduler(d.Pool, []Job{job})
	if next := s.run(ctx, job, time.Now()); next != retryAfter {
		t.Errorf("a failed job runs again in %v, want %v", next, retryAfter)
	}
	// What it did is recorded, though the run failed.
	want(t, d, "failed", map[string]int{`SELECT count(*) FROM audit_events WHERE action = 'job.completed' AND result = 'failure' AND (details->>'affected')::int = 1`: 1})
	if n := testutil.ToFloat64(s.affected.WithLabelValues("test")); n != 1 {
		t.Errorf("%v changes counted, want 1", n)
	}
	if !slices.Equal(did, []uuid.UUID{good}) {
		t.Errorf("did %v, want the one after the failure too", did)
	}
	if n := testutil.ToFloat64(s.runs.WithLabelValues("test", "failure")); n != 1 {
		t.Errorf("%v failures counted, want 1", n)
	}
	if n := testutil.ToFloat64(s.success.WithLabelValues("test")); n != 0 {
		t.Errorf("last success = %v after a failure", n)
	}
	fail = false
	now := time.Now()
	if next := s.run(ctx, job, now); next != time.Hour || len(did) != 3 {
		t.Errorf("the job did not run again after its failure: did %v", did)
	}
	if n := testutil.ToFloat64(s.success.WithLabelValues("test")); n != float64(now.Unix()) {
		t.Errorf("last success = %v, want %d", n, now.Unix())
	}
}

// TestRunAfterRestart: a worker that starts between two runs waits for what is
// left of the interval, not for a whole one.
func TestRunAfterRestart(t *testing.T) {
	d := dbtest.New(t)
	job := Job{Name: "daily", LockKey: db.LockJobAccountPurge, Interval: day, Run: func(context.Context, JobRun) (int64, error) { return 0, nil }}
	now := time.Now()
	newScheduler(d.Pool, []Job{job}).run(context.Background(), job, now)
	next := newScheduler(d.Pool, []Job{job}).run(context.Background(), job, now.Add(23*time.Hour))
	if next < 59*time.Minute || next > 61*time.Minute {
		t.Errorf("the next run is in %v, want an hour", next)
	}
}

// TestSmallPool: the jobs all start together, and some need a second
// connection. The smallest pool must do for them.
func TestSmallPool(t *testing.T) {
	d := dbtest.New(t)
	u, err := url.Parse(d.AppURL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("pool_max_conns", "1")
	u.RawQuery = q.Encode()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	pool, err := db.Open(ctx, config.Secret(u.String()))
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	wait := newScheduler(pool, defaultJobs()).start(ctx)
	for ctx.Err() == nil && count(t, d, `SELECT count(*) FROM worker_job_runs`) < len(defaultJobs()) {
		time.Sleep(20 * time.Millisecond)
	}
	if ctx.Err() != nil {
		t.Errorf("only %d of %d jobs ran", count(t, d, `SELECT count(*) FROM worker_job_runs`), len(defaultJobs()))
	}
	cancel()
	wait()
}

// TestSessionPurgeWaitsForNobody: a Grant in use is left for the next run.
func TestSessionPurgeWaitsForNobody(t *testing.T) {
	d := dbtest.New(t)
	grant := newGrant(t, d, newTenant(t, d, "acme"), newAccount(t, d, "ana@example.com"))
	exec(t, d, `UPDATE refresh_tokens SET used_at = now() - interval '31 days'`)
	platform(t, d, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT 1 FROM grants WHERE id = $1 FOR NO KEY UPDATE`, grant); err != nil {
			return err
		}
		if n := runAt(t, d, "session_purge", time.Now()); n != 0 {
			t.Errorf("deleted %d tokens of a Grant in use", n)
		}
		return nil
	})
	if n := runAt(t, d, "session_purge", time.Now()); n != 1 {
		t.Errorf("deleted %d tokens afterwards, want 1", n)
	}
}
