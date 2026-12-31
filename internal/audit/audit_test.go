package audit

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/platform/db/dbtest"
)

func TestCanonicalJSONSurvivesJSONBRewrites(t *testing.T) {
	// jsonb reorders keys and rewrites 1e2 as 100; both forms must hash alike.
	a, err := canonicalJSON([]byte(`{"b":1e2,"a":{"y":1.50,"x":[3,"s"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	b, err := canonicalJSON([]byte(`{"a": {"x": [3, "s"], "y": 1.5}, "b": 100}`))
	if err != nil {
		t.Fatal(err)
	}
	if string(a) != string(b) {
		t.Fatalf("canonical forms differ:\n%s\n%s", a, b)
	}
}

func TestEventValidation(t *testing.T) {
	cases := map[string]Event{
		"no action":            {ActorType: ActorSystem, Result: Success},
		"bad actor":            {Action: "x", ActorType: "robot", Result: Success},
		"bad result":           {Action: "x", ActorType: ActorSystem, Result: "maybe"},
		"admin without reason": {Action: "x", ActorType: ActorPlatformAdmin, Result: Success},
	}
	for name, e := range cases {
		if err := e.validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestChainKey(t *testing.T) {
	ten, acc := uuid.New(), uuid.New()
	if k := (Event{TenantID: &ten}).ChainKey(); k != ten.String() {
		t.Errorf("tenant event chain = %q", k)
	}
	if k := (Event{ActorType: ActorAccount, SubjectAccountID: &acc}).ChainKey(); k != "account:"+acc.String() {
		t.Errorf("account event chain = %q", k)
	}
	other := uuid.New()
	if k := (Event{ActorType: ActorAccount, ActorID: &other, SubjectAccountID: &acc}).ChainKey(); k != PlatformChain {
		t.Errorf("somebody else's action: %s", k)
	}
	if k := (Event{ActorType: ActorPlatformAdmin}).ChainKey(); k != PlatformChain {
		t.Errorf("platform event chain = %q", k)
	}
}

func event(tenant uuid.UUID, action string) Event {
	ip := netip.MustParseAddr("203.0.113.7")
	actor := uuid.New()
	return Event{
		TenantID: &tenant, ActorType: ActorAccount, ActorID: &actor, Action: action,
		TargetType: "membership", Result: Success, IP: &ip, UserAgent: "test",
		Details: map[string]any{"roles": []any{"admin", "viewer"}, "count": 2, "ratio": 1.5},
	}
}

func TestAppendAndVerify(t *testing.T) {
	d := dbtest.New(t)
	ctx := context.Background()
	tenant := uuid.New()

	// Concurrent appends to one chain get contiguous sequence numbers.
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := d.Pool.InTenantTx(ctx, tenant, func(tx pgx.Tx) error {
				_, err := Append(ctx, tx, event(tenant, "membership.created"))
				return err
			})
			if err != nil {
				t.Errorf("append %d: %v", i, err)
			}
		}()
	}
	wg.Wait()

	err := d.Pool.InTenantTx(ctx, tenant, func(tx pgx.Tx) error {
		r, err := Verify(ctx, tx, tenant.String())
		if err != nil {
			return err
		}
		if r.Events != 20 {
			t.Errorf("verified %d events, want 20", r.Events)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("verify: %v", err)
	}

	// A rolled-back transaction leaves no audit record behind.
	_ = d.Pool.InTenantTx(ctx, tenant, func(tx pgx.Tx) error {
		if _, err := Append(ctx, tx, event(tenant, "rolled.back")); err != nil {
			t.Fatal(err)
		}
		return errors.New("abort")
	})
	_ = d.Pool.InTenantTx(ctx, tenant, func(tx pgx.Tx) error {
		r, err := Verify(ctx, tx, tenant.String())
		if err != nil || r.Events != 20 {
			t.Errorf("after rollback: %d events, %v", r.Events, err)
		}
		return nil
	})
}

func TestAppendOnlyAndTamperDetection(t *testing.T) {
	d := dbtest.New(t)
	ctx := context.Background()
	tenant := uuid.New()
	for _, action := range []string{"a.one", "a.two", "a.three"} {
		err := d.Pool.InTenantTx(ctx, tenant, func(tx pgx.Tx) error {
			_, err := Append(ctx, tx, event(tenant, action))
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	// The application role has no UPDATE, DELETE or TRUNCATE right at all
	// (grants, not only the trigger).
	for _, stmt := range []string{
		`UPDATE audit_events SET action = 'edited'`,
		`DELETE FROM audit_events`,
		`TRUNCATE audit_events`,
		`UPDATE audit_events_default SET action = 'edited'`,
	} {
		err := d.Pool.InTenantTx(ctx, tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, stmt)
			return err
		})
		if err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Errorf("app role %s: err = %v, want permission denied", stmt, err)
		}
	}

	// Even the owner is blocked by the trigger; a tamperer who disables it
	// is caught by Verify.
	admin, err := pgx.Connect(ctx, d.AdminURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = admin.Close(ctx) }()
	for _, stmt := range []string{
		`UPDATE audit_events SET action = 'edited' WHERE seq = 2`,
		`DELETE FROM audit_events WHERE seq = 3`,
		`TRUNCATE audit_events`,
	} {
		if _, err := admin.Exec(ctx, stmt); err == nil || !strings.Contains(err.Error(), "append-only") {
			t.Errorf("owner %s: err = %v, want append-only refusal", stmt, err)
		}
	}
	// Rows live in a monthly partition, not the default one.
	var part string
	if err := admin.QueryRow(ctx, `SELECT tableoid::regclass::text FROM audit_events LIMIT 1`).Scan(&part); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(part, "audit_events_2") {
		t.Errorf("rows stored in %s, want a monthly partition", part)
	}
	for _, stmt := range []string{
		`ALTER TABLE ` + part + ` DISABLE TRIGGER ALL`,
		`UPDATE audit_events SET details = '{"roles":["owner"]}' WHERE seq = 2`,
		`ALTER TABLE ` + part + ` ENABLE TRIGGER ALL`,
	} {
		if _, err := admin.Exec(ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	err = d.Pool.InTenantTx(ctx, tenant, func(tx pgx.Tx) error {
		_, err := Verify(ctx, tx, tenant.String())
		return err
	})
	if !errors.Is(err, ErrChainBroken) || !strings.Contains(err.Error(), "seq 2") {
		t.Fatalf("verify after tampering = %v, want chain broken at seq 2", err)
	}
}

func TestUntrustedFieldsAreNormalised(t *testing.T) {
	d := dbtest.New(t)
	ctx := context.Background()
	tenant := uuid.New()
	e := event(tenant, "login.failed")
	e.Result = Failure
	e.UserAgent = "bad\x00agent\xff" + strings.Repeat("x", 2000)
	zoned := netip.MustParseAddr("fe80::1%eth0")
	e.IP = &zoned
	err := d.Pool.InTenantTx(ctx, tenant, func(tx pgx.Tx) error {
		if _, err := Append(ctx, tx, e); err != nil {
			return err
		}
		_, err := Verify(ctx, tx, tenant.String())
		return err
	})
	if err != nil {
		t.Fatalf("append/verify with hostile user agent and zoned IP: %v", err)
	}
}

func TestTenantSeesOnlyItsOwnEvents(t *testing.T) {
	d := dbtest.New(t)
	ctx := context.Background()
	a, b := uuid.New(), uuid.New()
	for _, ten := range []uuid.UUID{a, b} {
		err := d.Pool.InTenantTx(ctx, ten, func(tx pgx.Tx) error {
			_, err := Append(ctx, tx, event(ten, "x.happened"))
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	// Tenant A cannot write into Tenant B's chain...
	err := d.Pool.InTenantTx(ctx, a, func(tx pgx.Tx) error {
		_, err := Append(ctx, tx, event(b, "smuggled"))
		return err
	})
	if err == nil {
		t.Fatal("tenant A appended to tenant B's chain")
	}
	// ...or read it.
	_ = d.Pool.InTenantTx(ctx, a, func(tx pgx.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM audit_events`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Errorf("tenant A sees %d events, want 1", n)
		}
		return nil
	})
	// The platform scope sees both.
	_ = d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM audit_events`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 2 {
			t.Errorf("platform sees %d events, want 2", n)
		}
		return nil
	})
}
