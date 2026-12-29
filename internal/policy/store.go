package policy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/branding"
	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/events"
	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/platform/db/dbgen"
	"github.com/fireab/iam/internal/platform/redis"
)

// Errors of the store.
var (
	// ErrNotFound: no such Tenant or Client, or not visible in the
	// transaction's scope.
	ErrNotFound = errors.New("policy: tenant or client not found")
	// ErrWrongTenant: a Tenant Client's policy names another Tenant.
	ErrWrongTenant = errors.New("policy: a Tenant Client's policy applies in its own Tenant only")
	// ErrPlatformOnly: a Platform Client's row for every Tenant is written
	// in platform scope only.
	ErrPlatformOnly = errors.New("policy: a Platform Client's policy for every Tenant needs platform scope")
	// ErrVersionConflict: another change came in between.
	ErrVersionConflict = errors.New("policy: the policy was changed meanwhile")
)

// The audit actions and event types of policy changes.
const (
	ActionTenantPolicyUpdated = "tenant_policy.updated"
	ActionClientPolicyUpdated = "client_policy.updated"
)

// SetTenant replaces the Tenant Policy of tenantID with p (only the
// settings p sets; the platform defaults fill the rest) in tx, scoped to
// that Tenant or to the platform. It validates p (ValidateTenant) and
// checks that every Client Policy that applies in the Tenant still makes a
// consistent policy with it. A change bumps the version, which retires
// every cached effective policy of the Tenant, and is audited with the
// before/after difference. Saving the same settings changes nothing.
// Existing sessions are untouched: the change applies at the next
// authorize or refresh (docs/06 §5).
func SetTenant(ctx context.Context, tx pgx.Tx, by audit.Actor, tenantID uuid.UUID, p Policy) (int32, error) {
	if err := ValidateTenant(p); err != nil {
		return 0, err
	}
	q := dbgen.New(tx)
	row, err := q.GetTenantPolicyForUpdate(ctx, tenantID)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, fmt.Errorf("policy: lock tenant policy: %w", err)
	}
	tenant := Overlay(Defaults(), p)
	others, err := q.ListClientPoliciesInTenant(ctx, uuid.NullUUID{UUID: tenantID, Valid: true})
	if err != nil {
		return 0, fmt.Errorf("policy: list client policies: %w", err)
	}
	var errs fieldList
	for _, o := range others {
		cp, err := Decode(o.Policy)
		if err != nil {
			return 0, fmt.Errorf("policy: stored policy of client %s: %w", o.ClientRef, err)
		}
		base := tenant
		if o.TenantID.Valid { // a per-Tenant row sits under the Client's row for every Tenant
			g, err := Decode(o.ClientPolicy)
			if err != nil {
				return 0, fmt.Errorf("policy: stored policy of client %s: %w", o.ClientRef, err)
			}
			base = Combine(base, g)
		}
		conflicts(Combine(base, cp), "the policy of Client "+o.ClientRef, &errs)
	}
	if err := errs.because(ErrConflict); err != nil {
		return 0, err
	}
	if b := p.Branding; b != nil && b.LogoAssetID != nil {
		ok, err := branding.AssetExists(ctx, tx, tenantID, *b.LogoAssetID)
		if err != nil {
			return 0, fmt.Errorf("policy: %w", err)
		}
		if !ok {
			return 0, fieldErrors(FieldError{Field: "branding.logo_asset_id", Message: "is not an uploaded image of this Tenant"})
		}
	}
	return save(ctx, tx, by, row.Policy, row.Version, p, change{
		action: ActionTenantPolicyUpdated, tenantID: &tenantID, targetType: "tenant", targetID: tenantID,
		write: func(stored []byte) (int32, error) {
			return q.UpdateTenantPolicy(ctx, dbgen.UpdateTenantPolicyParams{Policy: stored, UpdatedBy: actorID(by), TenantID: tenantID})
		},
	})
}

// SetClient replaces the Client Policy of clientID (the public client_id)
// for tenantID with p, in tx. For a Tenant Client, tenantID is its own
// Tenant (nil means that one too). For a Platform Client, tenantID names
// the Tenant the overrides apply in, or is nil for the row that applies in
// every Tenant, which only platform scope can write.
//
// p may only be stricter than the layers above it (ValidateClient): the
// Tenant Policy, and for a Platform Client's per-Tenant row its row for
// every Tenant. The row for every Tenant is checked against the platform
// defaults, then against each Tenant for consistency. An empty p clears the
// overrides (rows are never deleted, so versions only grow).
func SetClient(ctx context.Context, tx pgx.Tx, by audit.Actor, clientID string, tenantID *uuid.UUID, p Policy) (int32, error) {
	c, err := clients.Lookup(ctx, tx, clientID)
	if errors.Is(err, clients.ErrNotFound) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, fmt.Errorf("policy: %w", err)
	}
	if !c.IsPlatform() {
		if tenantID != nil && *tenantID != *c.OwnerTenantID {
			return 0, ErrWrongTenant
		}
		tenantID = c.OwnerTenantID
	}
	q := dbgen.New(tx)
	tenantArg := uuid.NullUUID{}
	if tenantID != nil {
		tenantArg = uuid.NullUUID{UUID: *tenantID, Valid: true}
	}
	before, err := q.GetClientPolicyForUpdate(ctx, dbgen.GetClientPolicyForUpdateParams{ClientID: c.ID, TenantID: tenantArg})
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return 0, fmt.Errorf("policy: lock client policy: %w", err)
	}
	if tenantID == nil {
		sc, err := q.CurrentScope(ctx)
		if err != nil {
			return 0, fmt.Errorf("policy: read scope: %w", err)
		}
		if sc.Scope != string(db.ScopePlatform) {
			return 0, ErrPlatformOnly
		}
		if err := checkForEveryTenant(ctx, q, c, p); err != nil {
			return 0, err
		}
	} else {
		above, err := layersAbove(ctx, q, c, *tenantID)
		if err != nil {
			return 0, err
		}
		if err := ValidateClient(p, above); err != nil {
			return 0, err
		}
	}
	next, err := save(ctx, tx, by, before.Policy, before.Version, p, change{
		action: ActionClientPolicyUpdated, tenantID: tenantID, targetType: "client", targetID: c.ID,
		details: map[string]any{"client_id": c.ClientID},
		write: func(stored []byte) (int32, error) {
			return q.UpsertClientPolicy(ctx, dbgen.UpsertClientPolicyParams{
				ClientID: c.ID, TenantID: tenantArg, Policy: stored, UpdatedBy: actorID(by),
			})
		},
	})
	// Without a row there was nothing to lock: another transaction may have
	// written the first one meanwhile.
	if err == nil && before.Version == 0 && next > 1 {
		return 0, ErrVersionConflict
	}
	return next, err
}

// Stored is a policy document as saved: only the settings it sets.
type Stored struct {
	Policy    Policy
	Version   int32     // 0: never saved
	UpdatedAt time.Time // zero: never saved
}

func stored(raw []byte, version int32, at pgtype.Timestamptz, err error) (Stored, error) {
	if err != nil {
		return Stored{}, fmt.Errorf("policy: get stored policy: %w", err)
	}
	p, err := Decode(raw)
	if err != nil {
		return Stored{}, fmt.Errorf("policy: stored policy: %w", err)
	}
	return Stored{Policy: p, Version: version, UpdatedAt: at.Time}, nil
}

// GetTenant returns the Tenant Policy as saved. LockTenant also holds it
// until tx ends, so that a change can be based on what it returned.
func GetTenant(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID) (Stored, error) {
	r, err := dbgen.New(tx).GetStoredTenantPolicy(ctx, tenantID)
	return stored(r.Policy, r.Version, r.UpdatedAt, err)
}

// LockTenant is GetTenant for a change.
func LockTenant(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID) (Stored, error) {
	r, err := dbgen.New(tx).GetTenantPolicyForUpdate(ctx, tenantID)
	return stored(r.Policy, r.Version, r.UpdatedAt, err)
}

// GetClient returns the Client Policy (by the Client's row ID) for one
// Tenant as saved; empty, version 0, if there is none.
func GetClient(ctx context.Context, tx pgx.Tx, tenantID, clientID uuid.UUID) (Stored, error) {
	r, err := dbgen.New(tx).GetStoredClientPolicy(ctx, dbgen.GetStoredClientPolicyParams{ClientID: clientID, TenantID: tenantID})
	if errors.Is(err, pgx.ErrNoRows) {
		return Stored{}, nil
	}
	return stored(r.Policy, r.Version, r.UpdatedAt, err)
}

// LockClient is GetClient for a change. With no row there is nothing to
// lock; SetClient then refuses to overwrite one that appeared meanwhile.
func LockClient(ctx context.Context, tx pgx.Tx, tenantID, clientID uuid.UUID) (Stored, error) {
	r, err := dbgen.New(tx).GetClientPolicyForUpdate(ctx, dbgen.GetClientPolicyForUpdateParams{
		ClientID: clientID, TenantID: uuid.NullUUID{UUID: tenantID, Valid: true},
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Stored{}, nil
	}
	return stored(r.Policy, r.Version, r.UpdatedAt, err)
}

// layersAbove is the effective policy over a Client's row for tenantID:
// the Tenant Policy and, for a Platform Client, its row for every Tenant.
func layersAbove(ctx context.Context, q *dbgen.Queries, c clients.Client, tenantID uuid.UUID) (Policy, error) {
	layers, err := q.GetPolicyLayers(ctx, dbgen.GetPolicyLayersParams{ClientID: c.ID, TenantID: tenantID})
	if errors.Is(err, pgx.ErrNoRows) {
		return Policy{}, ErrNotFound
	}
	if err != nil {
		return Policy{}, fmt.Errorf("policy: get policy layers: %w", err)
	}
	return effectiveOf(layers.TenantPolicy, layers.ClientPolicy)
}

// checkForEveryTenant validates a Platform Client's row for every Tenant:
// against the platform defaults, then against each Tenant that enabled the
// Client: no looser than its Tenant Policy (refused, not ignored) and
// consistent with it and the Client's row there.
func checkForEveryTenant(ctx context.Context, q *dbgen.Queries, c clients.Client, p Policy) error {
	if err := ValidateClient(p, Defaults()); err != nil {
		return err
	}
	rows, err := q.ListTenantPoliciesForClient(ctx, c.ID)
	if err != nil {
		return fmt.Errorf("policy: list tenant policies: %w", err)
	}
	var errs fieldList
	for _, r := range rows {
		t, err := Decode(r.TenantPolicy)
		if err != nil {
			return fmt.Errorf("policy: stored policy of tenant %s: %w", r.Slug, err)
		}
		ct, err := Decode(r.TenantClientPolicy)
		if err != nil {
			return fmt.Errorf("policy: stored client policy in tenant %s: %w", r.Slug, err)
		}
		tenant := Overlay(Defaults(), t)
		var looser fieldList
		checkStricter(p, tenant, &looser)
		for _, e := range looser {
			errs.add(e.Field, "%s in Tenant %s", e.Message, r.Slug)
		}
		conflicts(Combine(Combine(tenant, p), ct), "the policy of Tenant "+r.Slug, &errs)
	}
	return errs.err()
}

// conflicts adds the consistency errors of a combined policy, naming the
// other policy involved.
func conflicts(p Policy, with string, errs *fieldList) {
	var own fieldList
	checkConsistent(p, &own)
	for _, e := range own {
		errs.add(e.Field, "%s, combined with %s", e.Message, with)
	}
}

// change describes one policy write for save.
type change struct {
	action     string
	tenantID   *uuid.UUID // nil: a platform-wide change (audited on the platform chain)
	targetType string
	targetID   uuid.UUID
	details    map[string]any
	write      func(stored []byte) (int32, error)
}

// save writes p unless it equals the stored document, then audits the
// change with its difference and announces it.
func save(ctx context.Context, tx pgx.Tx, by audit.Actor, stored []byte, version int32, p Policy, ch change) (int32, error) {
	before, err := Decode(stored)
	if err != nil {
		return 0, fmt.Errorf("policy: stored policy: %w", err)
	}
	if reflect.DeepEqual(flatten(before), flatten(p)) {
		return version, nil
	}
	p.Version = SchemaVersion
	enc, err := Encode(p)
	if err != nil {
		return 0, err
	}
	next, err := ch.write(enc)
	if err != nil {
		return 0, fmt.Errorf("policy: save: %w", err)
	}
	details := map[string]any{"version": next, "changes": Diff(before, p)}
	for k, v := range ch.details {
		details[k] = v
	}
	if _, err := audit.AppendBy(ctx, tx, by, audit.Event{
		TenantID: ch.tenantID, Action: ch.action, TargetType: ch.targetType, TargetID: &ch.targetID,
		Result: audit.Success, Details: details,
	}); err != nil {
		return 0, fmt.Errorf("policy: %w", err)
	}
	payload := map[string]any{"version": next, ch.targetType + "_id": ch.targetID}
	if ch.tenantID != nil && ch.targetType != "tenant" {
		payload["tenant_id"] = *ch.tenantID
	}
	if _, err := events.Publish(ctx, tx, events.Event{TenantID: ch.tenantID, Type: ch.action, Payload: payload}); err != nil {
		return 0, fmt.Errorf("policy: %w", err)
	}
	return next, nil
}

// Change is one setting's difference between two policy documents; a
// missing side is null (not set: the layer above decides).
type Change struct {
	Before any `json:"before"`
	After  any `json:"after"`
}

// Diff lists the settings that differ between two documents by path
// ("tokens.access_token_ttl"), as recorded in the audit event. Lists are
// compared whole.
func Diff(before, after Policy) map[string]Change {
	a, b := flatten(before), flatten(after)
	keys := map[string]bool{}
	for k := range a {
		keys[k] = true
	}
	for k := range b {
		keys[k] = true
	}
	out := map[string]Change{}
	names := make([]string, 0, len(keys))
	for k := range keys {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		if !reflect.DeepEqual(a[k], b[k]) {
			out[k] = Change{Before: a[k], After: b[k]}
		}
	}
	return out
}

// flatten maps each set leaf of a document to its JSON value; the schema
// version is not a setting.
func flatten(p Policy) map[string]any {
	p.Version = 0
	b, _ := json.Marshal(p) // Policy always marshals
	var doc map[string]any
	_ = json.Unmarshal(b, &doc)
	out := map[string]any{}
	var walk func(prefix string, v any)
	walk = func(prefix string, v any) {
		if m, ok := v.(map[string]any); ok {
			for k, e := range m {
				walk(join(prefix, k), e)
			}
			return
		}
		out[prefix] = v
	}
	walk("", doc)
	return out
}

func actorID(by audit.Actor) uuid.NullUUID {
	if by.ID == nil {
		return uuid.NullUUID{}
	}
	return uuid.NullUUID{UUID: *by.ID, Valid: true}
}

// Resolver returns effective policies through the Redis cache.
type Resolver struct {
	pool *db.Pool
	rdb  *redis.Client
}

// NewResolver returns a Resolver. rdb may be nil (no cache).
func NewResolver(pool *db.Pool, rdb *redis.Client) *Resolver {
	return &Resolver{pool: pool, rdb: rdb}
}

// Effective returns the policy in force for a Client (its row ID) in a
// Tenant (docs/06 §1): the platform defaults, overlaid by the Tenant
// Policy, then combined with the Client's row for every Tenant and its row
// for this Tenant. It reads the layers' versions in the Tenant's scope and
// caches the result in Redis under pol:{tenant}:{client}:{version}, where
// version is the sum of the layers' versions: versions only grow, so any
// change makes a new key and the old entry is never read again (it expires
// after redis.PolicyTTL). Redis being down only skips the cache.
func (r *Resolver) Effective(ctx context.Context, tenantID, clientID uuid.UUID) (Policy, error) {
	var out Policy
	err := r.pool.InTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		v, err := q.GetPolicyVersions(ctx, dbgen.GetPolicyVersionsParams{ClientID: clientID, TenantID: tenantID})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("policy: get versions: %w", err)
		}
		if r.cached(ctx, cacheKey(tenantID, clientID, v.TenantVersion, v.ClientVersion, v.TenantClientVersion), &out) {
			return nil
		}
		// The layers come with their own versions: a change committed
		// since the lookup above is stored under its new key.
		layers, err := q.GetPolicyLayers(ctx, dbgen.GetPolicyLayersParams{ClientID: clientID, TenantID: tenantID})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("policy: get layers: %w", err)
		}
		if out, err = effectiveOf(layers.TenantPolicy, layers.ClientPolicy, layers.TenantClientPolicy); err != nil {
			return err
		}
		r.store(ctx, cacheKey(tenantID, clientID, layers.TenantVersion, layers.ClientVersion, layers.TenantClientVersion), out)
		return nil
	})
	return out, err
}

// Tenant returns the Tenant Policy over the platform defaults, for what
// happens outside any Client (a password reset). Not cached.
func (r *Resolver) Tenant(ctx context.Context, tenantID uuid.UUID) (Policy, error) {
	var out Policy
	err := r.pool.InTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		raw, err := dbgen.New(tx).GetTenantPolicy(ctx, tenantID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("policy: get tenant policy: %w", err)
		}
		out, err = effectiveOf(raw)
		return err
	})
	return out, err
}

// SessionLimits are the session.max_active values of a Tenant and a Client
// in it, by layer (F11). Tenant counts the Account's sessions across the
// Tenant; Client, the stricter of the Client's own layers (for every Tenant
// and for this one), counts only the sessions with that Client. Nil: the
// layer sets no limit.
type SessionLimits struct {
	Tenant *int
	Client *int
}

// SessionLimits reads each layer's session.max_active, which the effective
// Policy combines into one value but which count in different scopes.
// Not cached: it is read only when the effective Policy has a limit.
func (r *Resolver) SessionLimits(ctx context.Context, tenantID, clientID uuid.UUID) (SessionLimits, error) {
	var out SessionLimits
	err := r.pool.InTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		layers, err := dbgen.New(tx).GetPolicyLayers(ctx, dbgen.GetPolicyLayersParams{ClientID: clientID, TenantID: tenantID})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("policy: get layers: %w", err)
		}
		for i, raw := range [][]byte{layers.TenantPolicy, layers.ClientPolicy, layers.TenantClientPolicy} {
			p, err := Decode(raw)
			if err != nil {
				return fmt.Errorf("policy: stored layer %d: %w", i, err)
			}
			if p.Session == nil || p.Session.MaxActive == nil {
				continue
			}
			if i == 0 {
				out.Tenant = p.Session.MaxActive
			} else if out.Client == nil || *p.Session.MaxActive < *out.Client {
				out.Client = p.Session.MaxActive
			}
		}
		return nil
	})
	return out, err
}

func cacheKey(tenantID, clientID uuid.UUID, versions ...int32) string {
	var sum int64
	for _, v := range versions {
		sum += int64(v)
	}
	return redis.PolicyKey(tenantID.String(), clientID.String(), defaultsID, sum)
}

// effectiveOf is the platform defaults overlaid by the stored Tenant
// Policy, then combined with each stored Client Policy layer in order.
func effectiveOf(tenant []byte, clientLayers ...[]byte) (Policy, error) {
	out := Defaults()
	for i, raw := range append([][]byte{tenant}, clientLayers...) {
		p, err := Decode(raw)
		if err != nil {
			return Policy{}, fmt.Errorf("policy: stored layer %d: %w", i, err)
		}
		if i == 0 {
			out = Overlay(out, p)
		} else {
			out = Combine(out, p)
		}
	}
	return out, nil
}

func (r *Resolver) cached(ctx context.Context, key string, out *Policy) bool {
	if r.rdb == nil {
		return false
	}
	b, err := r.rdb.Get(ctx, key).Bytes()
	if err != nil {
		if !redis.IsNil(err) {
			slog.WarnContext(ctx, "policy cache read failed", "err", err)
		}
		return false
	}
	var p Policy
	if err := json.NewDecoder(bytes.NewReader(b)).Decode(&p); err != nil || p.Tokens == nil {
		return false
	}
	*out = p
	return true
}

func (r *Resolver) store(ctx context.Context, key string, p Policy) {
	if r.rdb == nil {
		return
	}
	b, err := json.Marshal(p)
	if err == nil {
		err = r.rdb.Set(ctx, key, b, redis.PolicyTTL).Err()
	}
	if err != nil {
		slog.WarnContext(ctx, "policy cache write failed", "err", err)
	}
}

// defaultsID identifies this build's Defaults in the cache key: after a
// deploy that changes them, or adds a setting, no entry of the old build is
// read.
var defaultsID = func() string {
	b, err := json.Marshal(Defaults())
	if err != nil {
		panic(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:4])
}()
