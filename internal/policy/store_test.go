package policy_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/platform/config"
	"github.com/fireab/iam/internal/platform/db/dbtest"
	"github.com/fireab/iam/internal/platform/redis"
	"github.com/fireab/iam/internal/platform/testenv"
	"github.com/fireab/iam/internal/policy"
	"github.com/fireab/iam/internal/tenancy"
)

var system = audit.Actor{Type: audit.ActorSystem}

// world: Tenants Acme and Beta, a Tenant Client of Acme and a Platform
// Client enabled in both.
type world struct {
	d                *dbtest.DB
	rdb              *redis.Client
	acme, beta       uuid.UUID
	acmeApp          clients.Client
	platform         clients.Client
	resolver         *policy.Resolver
	acmeRef, platRef string
}

func newWorld(t *testing.T) world {
	t.Helper()
	ctx := context.Background()
	w := world{d: dbtest.New(t)}
	rdb, err := redis.Open(config.Secret(testenv.Get(t, "IAM_TEST_REDIS_URL")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rdb.Close() })
	w.rdb = rdb
	w.resolver = policy.NewResolver(w.d.Pool, rdb)
	suffix := uuid.NewString()[:8]
	err = w.d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		acme, err := tenancy.CreateTenant(ctx, tx, "acme-"+suffix, "Acme", system)
		if err != nil {
			return err
		}
		beta, err := tenancy.CreateTenant(ctx, tx, "beta-"+suffix, "Beta", system)
		if err != nil {
			return err
		}
		w.acme, w.beta = acme.ID, beta.ID
		in := clients.NewClient{ClientID: "acme-app-" + suffix, Name: "App", Type: clients.TypePublic, AuthMethod: clients.AuthNone,
			OwnerTenantID: &w.acme, RedirectURIs: []string{"https://app.example.com/cb"}, AllowedScopes: []string{"openid"}}
		if w.acmeApp, _, err = clients.Create(ctx, tx, in, system); err != nil {
			return err
		}
		in.ClientID, in.OwnerTenantID = "platform-app-"+suffix, nil
		if w.platform, _, err = clients.Create(ctx, tx, in, system); err != nil {
			return err
		}
		for _, tenant := range []uuid.UUID{w.acme, w.beta} {
			if _, err := tx.Exec(ctx, `INSERT INTO tenant_client_enablements (tenant_id, client_id) VALUES ($1, $2)`, tenant, w.platform.ID); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	w.acmeRef, w.platRef = w.acmeApp.ClientID, w.platform.ClientID
	return w
}

func doc(t *testing.T, s string) policy.Policy {
	t.Helper()
	p, err := policy.Decode([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func (w world) setTenant(t *testing.T, tenant uuid.UUID, p policy.Policy) (int32, error) {
	t.Helper()
	var v int32
	err := w.d.Pool.InTenantTx(context.Background(), tenant, func(tx pgx.Tx) (err error) {
		v, err = policy.SetTenant(context.Background(), tx, system, tenant, p)
		return err
	})
	return v, err
}

func (w world) setClient(t *testing.T, scope *uuid.UUID, clientRef string, tenant *uuid.UUID, p policy.Policy) (int32, error) {
	t.Helper()
	ctx := context.Background()
	var v int32
	fn := func(tx pgx.Tx) (err error) {
		v, err = policy.SetClient(ctx, tx, system, clientRef, tenant, p)
		return err
	}
	if scope == nil {
		return v, w.d.Pool.InPlatformTx(ctx, fn)
	}
	return v, w.d.Pool.InTenantTx(ctx, *scope, fn)
}

func (w world) effective(t *testing.T, tenant, client uuid.UUID) policy.Policy {
	t.Helper()
	p, err := w.resolver.Effective(context.Background(), tenant, client)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// lastAudit returns the newest audit event of an action.
func (w world) lastAudit(t *testing.T, action string) (tenant *uuid.UUID, details map[string]any) {
	t.Helper()
	var raw []byte
	err := w.d.Pool.InPlatformTx(context.Background(), func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `SELECT tenant_id, details FROM audit_events WHERE action = $1 ORDER BY occurred_at DESC, seq DESC LIMIT 1`, action).Scan(&tenant, &raw)
	})
	if err != nil {
		t.Fatalf("audit %s: %v", action, err)
	}
	if err := json.Unmarshal(raw, &details); err != nil {
		t.Fatal(err)
	}
	return tenant, details
}

func fieldsOf(err error) []string {
	var ve *policy.ValidationError
	if !errors.As(err, &ve) {
		return nil
	}
	var out []string
	for _, f := range ve.Fields {
		out = append(out, f.Field)
	}
	return out
}

// TestTenantPolicySaveAuditAndVersion: a valid change is saved, bumps the
// version and is audited with its difference; an invalid one is refused
// with field errors; saving the same settings again changes nothing.
func TestTenantPolicySaveAuditAndVersion(t *testing.T) {
	w := newWorld(t)
	v, err := w.setTenant(t, w.acme, doc(t, `{"tokens": {"access_token_ttl": "5m"}, "mfa": {"required": "any"}}`))
	if err != nil || v != 2 {
		t.Fatalf("save = %d, %v", v, err)
	}
	tenant, details := w.lastAudit(t, policy.ActionTenantPolicyUpdated)
	changes, _ := details["changes"].(map[string]any)
	if tenant == nil || *tenant != w.acme || details["version"] != float64(2) ||
		changes["tokens.access_token_ttl"] == nil || changes["mfa.required"] == nil {
		t.Fatalf("audit = %v %v", tenant, details)
	}
	if c := changes["tokens.access_token_ttl"].(map[string]any); c["before"] != nil || c["after"] != "5m" {
		t.Fatalf("diff = %v", c)
	}
	if v, err := w.setTenant(t, w.acme, doc(t, `{"mfa": {"required": "any"}, "tokens": {"access_token_ttl": "5m"}}`)); err != nil || v != 2 {
		t.Fatalf("same settings again = %d, %v; want version 2 unchanged", v, err)
	}
	_, err = w.setTenant(t, w.acme, doc(t, `{"tokens": {"access_token_ttl": "20m"}, "password": {"min_length": 6}}`))
	if got := fieldsOf(err); !slices.Equal(got, []string{"password.min_length", "tokens.access_token_ttl"}) {
		t.Fatalf("hard limits: %v (%v)", got, err)
	}
	// Another Tenant's policy is not found from Acme's scope.
	err = w.d.Pool.InTenantTx(context.Background(), w.acme, func(tx pgx.Tx) error {
		_, err := policy.SetTenant(context.Background(), tx, system, w.beta, policy.Policy{})
		return err
	})
	if !errors.Is(err, policy.ErrNotFound) {
		t.Fatalf("other tenant = %v, want ErrNotFound", err)
	}
}

// TestClientPolicyRules: a looser Client Policy is refused at save time;
// a Tenant Client's policy stays in its Tenant; the Platform Client's row
// for every Tenant is platform scope only; per-Tenant rows sit under it.
func TestClientPolicyRules(t *testing.T) {
	w := newWorld(t)
	if _, err := w.setTenant(t, w.acme, doc(t, `{"session": {"max_active": 3}}`)); err != nil {
		t.Fatal(err)
	}
	_, err := w.setClient(t, &w.acme, w.acmeRef, nil, doc(t, `{"session": {"max_active": 5}}`))
	if got := fieldsOf(err); !slices.Equal(got, []string{"session.max_active"}) {
		t.Fatalf("looser = %v", err)
	}
	if v, err := w.setClient(t, &w.acme, w.acmeRef, nil, doc(t, `{"session": {"max_active": 1}}`)); err != nil || v != 1 {
		t.Fatalf("stricter = %d, %v", v, err)
	}
	if _, details := w.lastAudit(t, policy.ActionClientPolicyUpdated); details["client_id"] != w.acmeRef {
		t.Fatalf("audit = %v", details)
	}
	if _, err := w.setClient(t, nil, w.acmeRef, &w.beta, policy.Policy{}); !errors.Is(err, policy.ErrWrongTenant) {
		t.Fatalf("tenant client in another tenant = %v", err)
	}
	// The Platform Client's row for every Tenant: refused in a Tenant's
	// scope (RLS), accepted in platform scope.
	if _, err := w.setClient(t, &w.acme, w.platRef, nil, doc(t, `{"tokens": {"access_token_ttl": "8m"}}`)); !errors.Is(err, policy.ErrPlatformOnly) {
		t.Fatalf("row for every Tenant in tenant scope = %v, want ErrPlatformOnly", err)
	}
	if _, err := w.setClient(t, nil, w.platRef, nil, doc(t, `{"tokens": {"access_token_ttl": "8m"}}`)); err != nil {
		t.Fatal(err)
	}
	if tenant, _ := w.lastAudit(t, policy.ActionClientPolicyUpdated); tenant != nil {
		t.Fatalf("platform-wide change audited on tenant %v", tenant)
	}
	// A per-Tenant row may not loosen the row for every Tenant.
	_, err = w.setClient(t, &w.beta, w.platRef, &w.beta, doc(t, `{"tokens": {"access_token_ttl": "9m"}}`))
	if got := fieldsOf(err); !slices.Equal(got, []string{"tokens.access_token_ttl"}) {
		t.Fatalf("per-tenant looser than for every tenant = %v", err)
	}
	if _, err := w.setClient(t, &w.beta, w.platRef, &w.beta, doc(t, `{"tokens": {"access_token_ttl": "6m"}}`)); err != nil {
		t.Fatal(err)
	}
	// Acme's scope cannot write Beta's row of the Platform Client.
	if _, err := w.setClient(t, &w.acme, w.platRef, &w.beta, policy.Policy{}); !errors.Is(err, policy.ErrNotFound) {
		t.Fatalf("other tenant's row = %v, want ErrNotFound", err)
	}
}

// TestPoliciesStayConsistent: neither a Tenant Policy nor a Platform
// Client's row for every Tenant may be saved when it makes an existing
// layer's combination impossible (MFA required with no usable factor).
func TestPoliciesStayConsistent(t *testing.T) {
	w := newWorld(t)
	if _, err := w.setClient(t, &w.acme, w.acmeRef, nil, doc(t, `{"mfa": {"allowed_factors": ["totp"]}}`)); err != nil {
		t.Fatal(err)
	}
	_, err := w.setTenant(t, w.acme, doc(t, `{"mfa": {"required": "phishing_resistant"}}`))
	if got := fieldsOf(err); !slices.Equal(got, []string{"mfa.allowed_factors"}) {
		t.Fatalf("tenant policy conflicting with a client policy = %v", err)
	}
	if _, err := w.setTenant(t, w.beta, doc(t, `{"mfa": {"required": "phishing_resistant"}}`)); err != nil {
		t.Fatal(err)
	}
	_, err = w.setClient(t, nil, w.platRef, nil, doc(t, `{"mfa": {"allowed_factors": ["sms"]}}`))
	if got := fieldsOf(err); !slices.Equal(got, []string{"mfa.allowed_factors"}) {
		t.Fatalf("platform-wide row conflicting with Beta = %v", err)
	}
	// The row for every Tenant may not be looser than a Tenant that
	// enabled the Client, even when it is stricter than the defaults.
	if _, err := w.setTenant(t, w.beta, doc(t, `{"mfa": {"required": "phishing_resistant"}, "tokens": {"access_token_ttl": "5m"}}`)); err != nil {
		t.Fatal(err)
	}
	_, err = w.setClient(t, nil, w.platRef, nil, doc(t, `{"tokens": {"access_token_ttl": "8m"}}`))
	if got := fieldsOf(err); !slices.Equal(got, []string{"tokens.access_token_ttl"}) {
		t.Fatalf("platform-wide row looser than Beta = %v", err)
	}
}

// TestEffectivePolicyCache: the effective policy combines every layer, is
// cached under the versioned key, and a change to any layer is used at
// once (a new key), with no stale value.
func TestEffectivePolicyCache(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	p := w.effective(t, w.beta, w.platform.ID)
	if p.Tokens.AccessTokenTTL.D() != 10*time.Minute {
		t.Fatalf("defaults: %s", p.Tokens.AccessTokenTTL)
	}
	key := redis.PolicyKey(w.beta.String(), w.platform.ID.String(), policy.DefaultsID, 1)
	if n, err := w.rdb.Exists(ctx, key).Result(); err != nil || n != 1 {
		t.Fatalf("cache entry %s: %d %v", key, n, err)
	}
	// A planted entry under the current key is what Effective returns:
	// the cache is really read.
	planted := policy.Defaults()
	planted.Tokens.AccessTokenTTL = ptrDur(7 * time.Minute)
	b, _ := json.Marshal(planted)
	if err := w.rdb.Set(ctx, key, b, time.Minute).Err(); err != nil {
		t.Fatal(err)
	}
	if got := w.effective(t, w.beta, w.platform.ID); got.Tokens.AccessTokenTTL.D() != 7*time.Minute {
		t.Fatalf("cached = %s, want the planted 7m", got.Tokens.AccessTokenTTL)
	}
	// Each layer's change takes effect at the next lookup.
	steps := []struct {
		name string
		set  func() error
		want time.Duration
	}{
		{"tenant", func() error {
			_, err := w.setTenant(t, w.beta, doc(t, `{"tokens": {"access_token_ttl": "12m"}}`))
			return err
		}, 12 * time.Minute},
		{"client for every tenant", func() error {
			_, err := w.setClient(t, nil, w.platRef, nil, doc(t, `{"tokens": {"access_token_ttl": "9m"}}`))
			return err
		}, 9 * time.Minute},
		{"client in beta", func() error {
			_, err := w.setClient(t, &w.beta, w.platRef, &w.beta, doc(t, `{"tokens": {"access_token_ttl": "6m"}}`))
			return err
		}, 6 * time.Minute},
		{"cleared client in beta", func() error {
			_, err := w.setClient(t, &w.beta, w.platRef, &w.beta, policy.Policy{})
			return err
		}, 9 * time.Minute},
	}
	for _, s := range steps {
		if err := s.set(); err != nil {
			t.Fatalf("%s: %v", s.name, err)
		}
		if got := w.effective(t, w.beta, w.platform.ID); got.Tokens.AccessTokenTTL.D() != s.want {
			t.Fatalf("after %s: access_token_ttl = %s, want %s", s.name, got.Tokens.AccessTokenTTL, s.want)
		}
	}
	// Acme is unaffected by Beta's changes.
	if got := w.effective(t, w.acme, w.platform.ID); got.Tokens.AccessTokenTTL.D() != 9*time.Minute {
		t.Fatalf("acme = %s, want 9m (the row for every Tenant only)", got.Tokens.AccessTokenTTL)
	}
	// Without Redis the result is the same.
	if got, err := policy.NewResolver(w.d.Pool, nil).Effective(ctx, w.beta, w.platform.ID); err != nil || got.Tokens.AccessTokenTTL.D() != 9*time.Minute {
		t.Fatalf("no cache = %v, %v", got.Tokens, err)
	}
	if _, err := w.resolver.Effective(ctx, uuid.New(), w.platform.ID); !errors.Is(err, policy.ErrNotFound) {
		t.Fatalf("unknown tenant = %v", err)
	}
}

func ptrDur(d time.Duration) *policy.Duration { v := policy.Duration(d); return &v }
