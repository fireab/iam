package audit

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/platform/db/dbgen"
	"github.com/fireab/iam/internal/platform/db/dbtest"
)

// owner is a connection as the table owner, for what the application cannot do.
func owner(t *testing.T, d *dbtest.DB) func(sql string, args ...any) {
	t.Helper()
	ctx := context.Background()
	c, err := pgx.Connect(ctx, d.AdminURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close(ctx) })
	return func(sql string, args ...any) {
		t.Helper()
		if _, err := c.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
}

func platformTx(t *testing.T, d *dbtest.DB, fn func(ctx context.Context, tx pgx.Tx) error) error {
	t.Helper()
	ctx := context.Background()
	return d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error { return fn(ctx, tx) })
}

// asOld stores an event as it was written before hash_version 2.
func asOld(t *testing.T, d *dbtest.DB, e Event) {
	t.Helper()
	if err := platformTx(t, d, func(ctx context.Context, tx pgx.Tx) error {
		_, err := Append(ctx, tx, e)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	do := owner(t, d)
	do(`ALTER TABLE audit_events DISABLE TRIGGER USER`)
	do(`UPDATE audit_events SET hash_version = 1, origin_salt = NULL, origin_hash = NULL, reason_salt = NULL, reason_hash = NULL WHERE chain_key = $1`, e.ChainKey())
	if err := platformTx(t, d, func(ctx context.Context, tx pgx.Tx) error {
		return rehash(ctx, tx, e.ChainKey(), do)
	}); err != nil {
		t.Fatal(err)
	}
	do(`INSERT INTO audit_legacy_chains SELECT chain_key, max(seq) FROM audit_events WHERE chain_key = $1 GROUP BY chain_key`, e.ChainKey())
	do(`ALTER TABLE audit_events ENABLE TRIGGER USER`)
}

func rehash(ctx context.Context, tx pgx.Tx, chain string, do func(string, ...any)) error {
	rows, err := chainRows(ctx, tx, chain)
	if err != nil {
		return err
	}
	prev := genesis
	for _, r := range rows {
		h, err := hashRow(prev, fromStored(r))
		if err != nil {
			return err
		}
		do(`UPDATE audit_events SET prev_hash = $2, hash = $3 WHERE id = $1`, r.ID, prev, h)
		prev = h
	}
	return nil
}

func TestScrubKeepsTheChain(t *testing.T) {
	d := dbtest.New(t)
	person, tenant := uuid.New(), uuid.New()
	ip := netip.MustParseAddr("203.0.113.7")
	e := Event{TenantID: &tenant, ActorType: ActorAccount, ActorID: &person, SubjectAccountID: &person, Action: "x.done", Result: Success, IP: &ip, UserAgent: "Firefox"}
	asOld(t, d, e) // a chain that began before personal data had hashes of its own
	add := func(e Event) {
		t.Helper()
		if err := platformTx(t, d, func(ctx context.Context, tx pgx.Tx) error {
			_, err := Append(ctx, tx, e)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	add(e)
	add(Event{TenantID: &tenant, ActorType: ActorPlatformAdmin, SubjectAccountID: &person, Action: "x.done", Result: Success, Reason: "wrote to us", IP: &ip})
	verify := func() error {
		return platformTx(t, d, func(ctx context.Context, tx pgx.Tx) error {
			r, err := Verify(ctx, tx, tenant.String())
			if err == nil && r.Events != 3 {
				t.Errorf("verified %d events, want 3", r.Events)
			}
			return err
		})
	}
	if err := verify(); err != nil {
		t.Fatalf("before: %v", err)
	}

	do := owner(t, d)
	// It refuses an Account that exists, and any scope but the platform's.
	do(`INSERT INTO accounts (id, status) VALUES ($1, 'active')`, person)
	if err := platformTx(t, d, func(ctx context.Context, tx pgx.Tx) error { return ScrubAccount(ctx, tx, person) }); err == nil {
		t.Error("scrubbed an account that is not purged")
	}
	do(`DELETE FROM accounts`)
	ctx := context.Background()
	if err := d.Pool.InTenantTx(ctx, tenant, func(tx pgx.Tx) error { return ScrubAccount(ctx, tx, person) }); err == nil {
		t.Error("a tenant scrubbed an account")
	}

	if err := platformTx(t, d, func(ctx context.Context, tx pgx.Tx) error { return ScrubAccount(ctx, tx, person) }); err != nil {
		t.Fatal(err)
	}
	if err := verify(); err != nil {
		t.Errorf("after: %v", err)
	}
	if err := platformTx(t, d, func(ctx context.Context, tx pgx.Tx) error {
		var origins, reasons, admins int
		err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE actor_id = $1 AND (ip IS NOT NULL OR user_agent IS NOT NULL OR origin_salt IS NOT NULL)),
			count(*) FILTER (WHERE reason IS NOT NULL OR reason_salt IS NOT NULL),
			count(*) FILTER (WHERE actor_type = 'platform_admin' AND ip IS NOT NULL) FROM audit_events`, person).Scan(&origins, &reasons, &admins)
		if origins != 0 || reasons != 0 || admins != 1 {
			t.Errorf("left: %d origins of the account, %d reasons (want none), %d of the admin (want 1)", origins, reasons, admins)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// The scrub did not open the log for anything else.
	for _, stmt := range []string{
		`UPDATE audit_events SET action = 'edited'`,
		`SELECT set_config('app.audit_scrub', '` + person.String() + `', true); UPDATE audit_events SET ip = NULL, user_agent = NULL, origin_salt = NULL`,
	} {
		if err := platformTx(t, d, func(ctx context.Context, tx pgx.Tx) error {
			_, err := tx.Conn().PgConn().Exec(ctx, stmt).ReadAll()
			return err
		}); err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Errorf("%s: %v, want permission denied", stmt, err)
		}
	}

	// Putting other data in the place of what was scrubbed, or calling a row
	// old, breaks the chain.
	for _, stmt := range []string{
		`UPDATE audit_events SET ip = '192.0.2.1' WHERE seq = 2`,
		`UPDATE audit_events SET ip = '192.0.2.1' WHERE seq = 3`,
		`UPDATE audit_events SET hash_version = 0, action = 'edited' WHERE seq = 3`,
		`UPDATE audit_events SET hash_version = 0, action = 'edited'`,
	} {
		do(`BEGIN`)
		do(`CREATE TABLE before AS TABLE audit_events`)
		do(`COMMIT`)
		do(`ALTER TABLE audit_events DISABLE TRIGGER USER`)
		do(stmt)
		if err := verify(); !errors.Is(err, ErrChainBroken) {
			t.Errorf("%s: verify = %v, want a broken chain", stmt, err)
		}
		do(`DELETE FROM audit_events`)
		do(`INSERT INTO audit_events SELECT * FROM before`)
		do(`DROP TABLE before`)
		do(`ALTER TABLE audit_events ENABLE TRIGGER USER`)
	}
	if err := verify(); err != nil {
		t.Errorf("restored: %v", err)
	}
}

func TestDropOldKeepsTheChain(t *testing.T) {
	d := dbtest.New(t)
	tenant, quiet := uuid.New(), uuid.New()
	add := func(tenant uuid.UUID) error {
		return platformTx(t, d, func(ctx context.Context, tx pgx.Tx) error {
			_, err := Append(ctx, tx, event(tenant, "x.done"))
			return err
		})
	}
	for _, id := range []uuid.UUID{tenant, tenant, tenant, quiet} {
		if err := add(id); err != nil {
			t.Fatal(err)
		}
	}
	// The first two events of one chain, and all of the other, move to the
	// last month that is over for 12 months; the third to the one after.
	do := owner(t, d)
	for i, months := range []string{"13", "12"} {
		do(`DO $$ DECLARE m date := date_trunc('month', now() AT TIME ZONE 'UTC') - interval '` + months + ` months'; BEGIN
			EXECUTE format('CREATE TABLE audit_events_%s PARTITION OF audit_events FOR VALUES FROM (%L) TO (%L)', to_char(m, 'YYYY_MM'), m::timestamp AT TIME ZONE 'UTC', (m + interval '1 month') AT TIME ZONE 'UTC');
		END $$`)
		do(`ALTER TABLE audit_events DISABLE TRIGGER USER`)
		do(`UPDATE audit_events SET occurred_at = (date_trunc('month', now() AT TIME ZONE 'UTC') - interval '` + months + ` months' + interval '1 day') AT TIME ZONE 'UTC'
			WHERE seq ` + []string{"< 3", "= 3"}[i])
		do(`ALTER TABLE audit_events ENABLE TRIGGER USER`)
	}
	do(`SELECT audit_restrict_grants()`)
	// The time is part of the hash: what is kept must match it again.
	if err := platformTx(t, d, func(ctx context.Context, tx pgx.Tx) error { return rehashCommitted(ctx, tx, tenant.String(), do) }); err != nil {
		t.Fatal(err)
	}

	drop := func() (n int64) {
		t.Helper()
		if err := platformTx(t, d, func(ctx context.Context, tx pgx.Tx) error {
			var err error
			n, err = DropOld(ctx, tx)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := drop(); n != 1 {
		t.Fatalf("dropped %d partitions, want only the one that is over for 12 months", n)
	}
	if n := drop(); n != 0 {
		t.Errorf("dropped %d more", n)
	}
	// Both chains go on where they were, also the one with no events left.
	for _, id := range []uuid.UUID{tenant, quiet} {
		if err := add(id); err != nil {
			t.Fatal(err)
		}
	}
	if err := platformTx(t, d, func(ctx context.Context, tx pgx.Tx) error {
		for chain, want := range map[string]int64{tenant.String(): 2, quiet.String(): 1} {
			if r, err := Verify(ctx, tx, chain); err != nil || r.Events != want {
				t.Errorf("verify %s: %d events (want %d), %v", chain, r.Events, want, err)
			}
		}
		var seq int64
		err := tx.QueryRow(ctx, `SELECT seq FROM audit_events WHERE chain_key = $1`, quiet.String()).Scan(&seq)
		if seq != 2 {
			t.Errorf("the chain without events goes on at %d, want 2", seq)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// A Tenant sees where its own chain goes on, and no other.
	if err := d.Pool.InTenantTx(context.Background(), tenant, func(tx pgx.Tx) error {
		var own, all int
		err := tx.QueryRow(context.Background(), `SELECT count(*) FILTER (WHERE chain_key = $1), count(*) FROM audit_chain_checkpoints`, tenant.String()).Scan(&own, &all)
		if own != 1 || all != 1 {
			t.Errorf("a tenant sees %d checkpoints, %d of its own; want 1", all, own)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// The application can neither shorten the retention nor write a checkpoint.
	for _, stmt := range []string{`SELECT audit_drop_partitions(11)`, `UPDATE audit_chain_checkpoints SET seq = 9`, `DELETE FROM audit_chain_checkpoints`, `INSERT INTO audit_legacy_chains VALUES ('platform', 99)`} {
		if err := platformTx(t, d, func(ctx context.Context, tx pgx.Tx) error {
			_, err := tx.Exec(ctx, stmt)
			return err
		}); err == nil {
			t.Errorf("%s: allowed", stmt)
		}
	}
}

func rehashCommitted(ctx context.Context, tx pgx.Tx, chain string, do func(string, ...any)) error {
	rows, err := chainRows(ctx, tx, chain)
	if err != nil {
		return err
	}
	prev := genesis
	do(`ALTER TABLE audit_events DISABLE TRIGGER USER`)
	defer do(`ALTER TABLE audit_events ENABLE TRIGGER USER`)
	for _, r := range rows {
		h, err := hashCommittedRow(prev, fromStored(r), r.OriginHash, r.ReasonHash)
		if err != nil {
			return err
		}
		do(`UPDATE audit_events SET prev_hash = $2, hash = $3 WHERE id = $1`, r.ID, prev, h)
		prev = h
	}
	return nil
}

func chainRows(ctx context.Context, tx pgx.Tx, chain string) ([]dbgen.AuditEvent, error) {
	return dbgen.New(tx).ListAuditChain(ctx, dbgen.ListAuditChainParams{ChainKey: chain, PageSize: verifyPageSize})
}
