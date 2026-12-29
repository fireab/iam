package clients

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/fireab/iam/internal/platform/db/dbtest"
	"github.com/fireab/iam/internal/platform/redis"
	"github.com/fireab/iam/internal/tenancy"
)

// enablementWorld: Tenants Acme (from setup) and Beta, a Platform Client,
// and one Account with an active Grant (and refresh token) for the Platform
// Client in each Tenant.
type enablementWorld struct {
	d                  *dbtest.DB
	acme, beta         uuid.UUID
	platform           Client
	grantA, grantB     uuid.UUID
	refreshA, refreshB uuid.UUID
}

func newEnablementWorld(t *testing.T) enablementWorld {
	t.Helper()
	d, acme, p := setup(t)
	ctx := context.Background()
	w := enablementWorld{d: d, acme: acme}
	in := publicClient(p+"-platform", acme)
	in.OwnerTenantID = nil
	w.platform, _ = create(t, d, in)
	err := d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		beta, err := tenancy.CreateTenant(ctx, tx, "beta", "Beta", system)
		if err != nil {
			return err
		}
		w.beta = beta.ID
		acct, sess := uuid.New(), uuid.New()
		if _, err := tx.Exec(ctx, `INSERT INTO accounts (id, status) VALUES ($1, 'active')`, acct); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO iam_sessions (id, token_hash, account_id, auth_time, amr, acr, idle_expires_at, expires_at)
			VALUES ($1, $3, $2, now(), '{pwd}', 'urn:iam:acr:pwd', now() + interval '1h', now() + interval '1d')`, sess, acct, hash32(sess)); err != nil {
			return err
		}
		for _, g := range []struct {
			tenant         uuid.UUID
			grant, refresh *uuid.UUID
		}{{w.acme, &w.grantA, &w.refreshA}, {w.beta, &w.grantB, &w.refreshB}} {
			*g.grant, *g.refresh = uuid.New(), uuid.New()
			if _, err := tx.Exec(ctx, `INSERT INTO tenant_client_enablements (tenant_id, client_id) VALUES ($1, $2)`, g.tenant, w.platform.ID); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO grants (id, session_id, account_id, client_id, tenant_id, scopes, expires_at)
				VALUES ($1, $2, $3, $4, $5, '{openid}', now() + interval '1d')`, *g.grant, sess, acct, w.platform.ID, g.tenant); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO refresh_tokens (id, grant_id, tenant_id, token_hash, expires_at, idle_expires_at)
				VALUES ($1, $2, $3, $4, now() + interval '1d', now() + interval '1d')`, *g.refresh, *g.grant, g.tenant, hash32(*g.refresh)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// hash32 is a 32-byte stand-in token hash.
func hash32(id uuid.UUID) []byte {
	h := sha256.Sum256(id[:])
	return h[:]
}

func (w enablementWorld) count(t *testing.T, sql string, args ...any) int {
	t.Helper()
	var n int
	if err := w.d.Pool.InPlatformTx(context.Background(), func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), sql, args...).Scan(&n)
	}); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestDisableRevokesTenantGrants (docs/03 §4): disabling a Platform Client
// for one Tenant revokes that Tenant's Grants and refresh tokens and writes
// audit and outbox in the same transaction; the other Tenant is untouched.
func TestDisableRevokesTenantGrants(t *testing.T) {
	w := newEnablementWorld(t)
	ctx := context.Background()
	rdb := testRedis(t)
	reg := NewRegistry(w.d.Pool, rdb)
	before, err := reg.Get(ctx, w.platform.ClientID)
	if err != nil {
		t.Fatal(err)
	}
	// Mark the cached copy, to show below that it is not served after the
	// enablement change.
	stale := before
	stale.Name = "stale cache entry"
	raw, _ := json.Marshal(stale)
	if err := rdb.Set(ctx, redis.ClientKey(before.ClientID, before.Version), raw, time.Minute).Err(); err != nil {
		t.Fatal(err)
	}

	// A failure later in the same transaction undoes all of it.
	boom := errors.New("boom")
	if err := w.d.Pool.InTenantTx(ctx, w.beta, func(tx pgx.Tx) error {
		if err := SetEnablement(ctx, tx, w.beta, w.platform, false, system); err != nil {
			return err
		}
		return boom
	}); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	if n := w.count(t, `SELECT count(*) FROM grants WHERE status = 'revoked'`); n != 0 {
		t.Fatalf("rolled back disable left %d revoked grants", n)
	}

	if err := w.d.Pool.InTenantTx(ctx, w.beta, func(tx pgx.Tx) error {
		return SetEnablement(ctx, tx, w.beta, w.platform, false, system)
	}); err != nil {
		t.Fatal(err)
	}
	if w.count(t, `SELECT count(*) FROM grants WHERE id = $1 AND status = 'revoked' AND revoked_reason = 'client_disabled'`, w.grantB) != 1 ||
		w.count(t, `SELECT count(*) FROM refresh_tokens WHERE id = $1 AND revoked_at IS NOT NULL`, w.refreshB) != 1 {
		t.Fatal("beta's grant or refresh token not revoked")
	}
	if w.count(t, `SELECT count(*) FROM grants WHERE id = $1 AND status = 'active'`, w.grantA) != 1 ||
		w.count(t, `SELECT count(*) FROM refresh_tokens WHERE id = $1 AND revoked_at IS NULL`, w.refreshA) != 1 {
		t.Fatal("acme's grant was touched")
	}
	if w.count(t, `SELECT count(*) FROM audit_events WHERE action = 'client.disabled' AND tenant_id = $1 AND target_id = $2`, w.beta, w.platform.ID) != 1 ||
		w.count(t, `SELECT count(*) FROM outbox_events WHERE type = 'client.disabled' AND tenant_id = $1`, w.beta) != 1 ||
		w.count(t, `SELECT count(*) FROM outbox_events WHERE type = 'grant.revoked' AND tenant_id = $1 AND payload->>'grant_id' = $2`, w.beta, w.grantB.String()) != 1 {
		t.Fatal("audit or outbox missing for the disable")
	}

	// The enablement bumped the Client's version: the cached copy is not
	// served any more.
	after, err := reg.Get(ctx, w.platform.ClientID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Version <= before.Version || after.Name == "stale cache entry" {
		t.Fatalf("version %d -> %d, name %q: enablement change did not invalidate the cache", before.Version, after.Version, after.Name)
	}

	// Disabling again changes nothing; enabling is audited, not published.
	if err := w.d.Pool.InTenantTx(ctx, w.beta, func(tx pgx.Tx) error {
		if err := SetEnablement(ctx, tx, w.beta, w.platform, false, system); err != nil {
			return err
		}
		return SetEnablement(ctx, tx, w.beta, w.platform, true, system)
	}); err != nil {
		t.Fatal(err)
	}
	if w.count(t, `SELECT count(*) FROM audit_events WHERE action = 'client.disabled'`) != 1 ||
		w.count(t, `SELECT count(*) FROM audit_events WHERE action = 'client.enabled' AND tenant_id = $1`, w.beta) != 1 {
		t.Fatal("repeat disable or enable audited wrongly")
	}

	// The list for Beta shows it enabled again; another Tenant's scope
	// cannot change Beta's enablement.
	var list []PlatformClientState
	if err := w.d.Pool.InTenantTx(ctx, w.beta, func(tx pgx.Tx) error {
		var err error
		list, err = ListPlatformClients(ctx, tx, w.beta, uuid.Nil, 100)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].ClientID != w.platform.ClientID || !list[0].Enabled {
		t.Fatalf("platform clients for beta = %+v", list)
	}
	if err := w.d.Pool.InTenantTx(ctx, w.acme, func(tx pgx.Tx) error {
		return SetEnablement(ctx, tx, w.beta, w.platform, false, system)
	}); !errors.Is(err, ErrWrongScope) {
		t.Fatalf("acme's scope setting beta's enablement: %v", err)
	}
}

func TestTenantClientsStayInTheirTenant(t *testing.T) {
	w := newEnablementWorld(t)
	ctx := context.Background()
	acmeClient, _ := create(t, w.d, publicClient(w.platform.ClientID+"-acme", w.acme))

	// Read: invisible from Beta, visible from Acme; a Platform Client is
	// visible in both.
	read := func(tenant uuid.UUID, clientID string) error {
		return w.d.Pool.InTenantTx(ctx, tenant, func(tx pgx.Tx) error {
			_, err := GetForTenant(ctx, tx, tenant, clientID)
			return err
		})
	}
	if err := read(w.beta, acmeClient.ClientID); !errors.Is(err, ErrNotFound) {
		t.Errorf("acme's client read from beta: %v", err)
	}
	for _, c := range []struct {
		tenant uuid.UUID
		id     string
	}{{w.acme, acmeClient.ClientID}, {w.beta, w.platform.ClientID}, {w.acme, w.platform.ClientID}} {
		if err := read(c.tenant, c.id); err != nil {
			t.Errorf("read %s: %v", c.id, err)
		}
	}
	// A Tenant Client has no per-Tenant enablement.
	if err := w.d.Pool.InTenantTx(ctx, w.acme, func(tx pgx.Tx) error {
		return SetEnablement(ctx, tx, w.acme, acmeClient, false, system)
	}); !errors.Is(err, ErrNotPlatformClient) {
		t.Errorf("enablement of a tenant client: %v", err)
	}

	// Write rules (trigger): in tenant scope only the Tenant's own Clients,
	// never first_party; platform scope may.
	denied := func(name string, tenant uuid.UUID, fn func(pgx.Tx) error) {
		t.Helper()
		err := w.d.Pool.InTenantTx(ctx, tenant, fn)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Errorf("%s: err = %v, want insufficient_privilege", name, err)
		}
	}
	denied("beta updates acme's client", w.beta, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE clients SET name = 'mine' WHERE id = $1`, acmeClient.ID)
		return err
	})
	denied("tenant scope updates a platform client", w.acme, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE clients SET name = 'mine' WHERE id = $1`, w.platform.ID)
		return err
	})
	denied("tenant scope creates a platform client", w.acme, func(tx pgx.Tx) error {
		in := publicClient(w.platform.ClientID+"-p2", w.acme)
		in.OwnerTenantID = nil
		_, _, err := Create(ctx, tx, in, system)
		return err
	})
	denied("tenant scope creates a client for another tenant", w.acme, func(tx pgx.Tx) error {
		_, _, err := Create(ctx, tx, publicClient(w.platform.ClientID+"-b2", w.beta), system)
		return err
	})
	denied("tenant scope sets first_party on create", w.acme, func(tx pgx.Tx) error {
		in := publicClient(w.platform.ClientID+"-fp", w.acme)
		in.FirstParty = true
		_, _, err := Create(ctx, tx, in, system)
		return err
	})
	denied("tenant scope sets first_party on its own client", w.acme, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE clients SET first_party = true WHERE id = $1`, acmeClient.ID)
		return err
	})
	// Without a scope, the application role is refused (fail closed); the
	// table owner (migrations, manual SQL) is not.
	app, err := pgx.Connect(ctx, w.d.AppURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = app.Close(ctx) }()
	var pgErr *pgconn.PgError
	if _, err := app.Exec(ctx, `UPDATE clients SET name = 'unscoped' WHERE id = $1`, acmeClient.ID); !errors.As(err, &pgErr) || pgErr.Code != "42501" {
		t.Errorf("unscoped app write: err = %v, want insufficient_privilege", err)
	}
	admin, err := pgx.Connect(ctx, w.d.AdminURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = admin.Close(ctx) }()
	if _, err := admin.Exec(ctx, `UPDATE clients SET first_party = true WHERE id = $1`, acmeClient.ID); err != nil {
		t.Errorf("owner write without a scope: %v", err)
	}
	denied("tenant scope clears first_party on its own client", w.acme, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE clients SET first_party = false WHERE id = $1`, acmeClient.ID)
		return err
	})

	if err := w.d.Pool.InTenantTx(ctx, w.acme, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE clients SET name = 'Acme SPA' WHERE id = $1`, acmeClient.ID); err != nil {
			return err
		}
		_, _, err := Create(ctx, tx, publicClient(w.platform.ClientID+"-a2", w.acme), system)
		return err
	}); err != nil {
		t.Errorf("acme writes its own clients: %v", err)
	}
	if err := w.d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE clients SET first_party = true WHERE id = $1`, w.platform.ID)
		return err
	}); err != nil {
		t.Errorf("platform scope sets first_party: %v", err)
	}
}
