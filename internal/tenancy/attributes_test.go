package tenancy_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/tenancy"
)

// attributeDefs are Tenant A's definitions in these tests.
var attributeDefs = []tenancy.AttributeDef{
	{Key: "active_farmer", Type: tenancy.AttributeBool},
	{Key: "employee_id", Type: tenancy.AttributeString, Required: true},
	{Key: "hectares", Type: tenancy.AttributeNumber},
	{Key: "joined_on", Type: tenancy.AttributeDate},
	{Key: "region", Type: tenancy.AttributeEnum, EnumValues: []string{"Oromia", "Amhara"}, UserEditable: true},
}

// newAttributeWorld: newWorld (its Members joined before there were any
// definitions), then attributeDefs in Tenant A.
func newAttributeWorld(t *testing.T) world {
	t.Helper()
	w := newWorld(t)
	w.must(t, w.a, func(ctx context.Context, tx pgx.Tx) error {
		for _, d := range attributeDefs {
			if _, err := tenancy.DefineAttribute(ctx, tx, w.a.ID, d, system); err != nil {
				return err
			}
		}
		return nil
	})
	return w
}

// in runs fn in the Tenant's scope and rolls back if it fails.
func (w world) in(tenant tenancy.Tenant, fn func(context.Context, pgx.Tx) error) error {
	ctx := context.Background()
	return w.d.Pool.InTenantTx(ctx, tenant.ID, func(tx pgx.Tx) error { return fn(ctx, tx) })
}

func (w world) must(t *testing.T, tenant tenancy.Tenant, fn func(context.Context, pgx.Tx) error) {
	t.Helper()
	if err := w.in(tenant, fn); err != nil {
		t.Fatal(err)
	}
}

func (w world) membership(t *testing.T, tenant tenancy.Tenant, account uuid.UUID) tenancy.Membership {
	t.Helper()
	var m tenancy.Membership
	w.must(t, tenant, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		m, err = tenancy.GetMembership(ctx, tx, tenant.ID, account)
		return err
	})
	return m
}

func (w world) update(tenant tenancy.Tenant, membership uuid.UUID, changes tenancy.Attributes) error {
	return w.in(tenant, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tenancy.UpdateAttributes(ctx, tx, tenant.ID, membership, changes, system)
		return err
	})
}

func (w world) countRows(t *testing.T, sql string, args ...any) int {
	t.Helper()
	var n int
	if err := w.d.Pool.InPlatformTx(context.Background(), func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), sql, args...).Scan(&n)
	}); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestAttributeValuesAreChecked: a value of the wrong type and an unknown
// key are refused, on create, on update and in a filter.
func TestAttributeValuesAreChecked(t *testing.T) {
	w := newAttributeWorld(t)
	id := w.membership(t, w.a, w.ana).ID
	for key, values := range map[string][]any{
		"employee_id":   {"", 1, true, strings.Repeat("a", 257), "nul\x00", "\xff", []string{"a"}, map[string]any{}},
		"hectares":      {"2", true, math.NaN(), math.Inf(1), 1e300, json.Number("1e5"), json.Number("x"), json.Number(""), json.Number("true"), json.Number(strings.Repeat("9", 41))},
		"active_farmer": {"true", 1},
		"joined_on":     {"28-12-2026", "2026-02-30", "2026-12-28T00:00:00Z", 20261228},
		"region":        {"Tigray", "", 1},
		"unknown":       {"x"},
	} {
		want := tenancy.ErrInvalidAttribute
		if key == "unknown" {
			want = tenancy.ErrUnknownAttribute
		}
		for _, v := range values {
			if err := w.update(w.a, id, tenancy.Attributes{key: v}); !errors.Is(err, want) {
				t.Errorf("update %s = %#v: err = %v, want %v", key, v, err, want)
			}
			if err := w.in(w.a, func(ctx context.Context, tx pgx.Tx) error {
				_, err := tenancy.ListMembers(ctx, tx, w.a.ID, tenancy.MemberQuery{PageSize: 1, Attributes: tenancy.Attributes{key: v}})
				return err
			}); !errors.Is(err, want) {
				t.Errorf("filter %s = %#v: err = %v, want %v", key, v, err, want)
			}
		}
	}
	if err := w.update(w.b, w.membership(t, w.b, w.ana).ID, tenancy.Attributes{"region": "Oromia"}); !errors.Is(err, tenancy.ErrUnknownAttribute) {
		t.Errorf("another tenant's attribute: err = %v", err)
	}
	if got := w.membership(t, w.a, w.ana).Attributes; len(got) != 0 {
		t.Errorf("attributes after refusals = %v", got)
	}
}

// TestNewMemberNeedsRequiredAttributes: on create only; a Member from
// before the definition keeps going, but cannot remove a value.
func TestNewMemberNeedsRequiredAttributes(t *testing.T) {
	w := newAttributeWorld(t)
	add := func(attributes tenancy.Attributes) (tenancy.Membership, error) {
		var m tenancy.Membership
		err := w.d.Pool.InPlatformTx(context.Background(), func(tx pgx.Tx) error {
			ctx := context.Background()
			acc, _, err := identity.CreateAccount(ctx, tx, identity.NewAccount{Email: "chaltu@example.com", Status: identity.StatusActive}, system)
			if err != nil {
				return err
			}
			m, err = tenancy.AddMember(ctx, tx, tenancy.NewMembership{TenantID: w.a.ID, AccountID: acc.ID, AddedVia: tenancy.AddedViaAPI, Attributes: attributes}, system)
			return err
		})
		return m, err
	}
	for name, tc := range map[string]struct {
		attributes tenancy.Attributes
		want       error
	}{
		"none":       {nil, tenancy.ErrMissingAttribute},
		"others":     {tenancy.Attributes{"region": "Oromia"}, tenancy.ErrMissingAttribute},
		"null":       {tenancy.Attributes{"employee_id": nil}, tenancy.ErrMissingAttribute},
		"empty":      {tenancy.Attributes{"employee_id": ""}, tenancy.ErrInvalidAttribute},
		"wrong type": {tenancy.Attributes{"employee_id": 1}, tenancy.ErrInvalidAttribute},
		"unknown":    {tenancy.Attributes{"employee_id": "E-1", "x": 1}, tenancy.ErrUnknownAttribute},
	} {
		if _, err := add(tc.attributes); !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", name, err, tc.want)
		}
	}
	m, err := add(tenancy.Attributes{"employee_id": "E-1", "hectares": 2.5, "active_farmer": true, "joined_on": "2026-12-28"})
	if err != nil {
		t.Fatal(err)
	}
	want := tenancy.Attributes{"employee_id": "E-1", "hectares": json.Number("2.5"), "active_farmer": true, "joined_on": "2026-12-28"}
	if !reflect.DeepEqual(m.Attributes, want) {
		t.Errorf("attributes = %#v, want %#v", m.Attributes, want)
	}
	// For an Account that is a Member already, that is the answer.
	if err := w.in(w.a, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tenancy.AddMember(ctx, tx, tenancy.NewMembership{TenantID: w.a.ID, AccountID: w.ana, AddedVia: tenancy.AddedViaAPI}, system)
		return err
	}); !errors.Is(err, tenancy.ErrAlreadyMember) {
		t.Errorf("adding a member again: err = %v, want ErrAlreadyMember", err)
	}
	if n := w.countRows(t, `SELECT count(*) FROM audit_events WHERE action = 'membership.invited' AND target_id = $1
		AND details->'attributes' = '["active_farmer", "employee_id", "hectares", "joined_on"]'`, m.ID); n != 1 {
		t.Errorf("%d membership.invited events with the attribute keys, want 1", n)
	}
	if err := w.update(w.a, m.ID, tenancy.Attributes{"employee_id": nil}); !errors.Is(err, tenancy.ErrMissingAttribute) {
		t.Errorf("removing a required attribute: err = %v", err)
	}
	if err := w.update(w.a, w.membership(t, w.a, w.ana).ID, tenancy.Attributes{"region": "Oromia"}); err != nil {
		t.Errorf("a member without the required attribute changes another: %v", err)
	}
}

// TestAttributeChangesAreRecorded: a change is audited and published once,
// with the keys and without the values; no change writes nothing.
func TestAttributeChangesAreRecorded(t *testing.T) {
	w := newAttributeWorld(t)
	id := w.membership(t, w.a, w.ana).ID
	for range 2 {
		if err := w.update(w.a, id, tenancy.Attributes{"region": "Oromia", "hectares": 1000000.0, "joined_on": nil}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.update(w.a, id, tenancy.Attributes{"region": nil}); err != nil {
		t.Fatal(err)
	}
	if got, want := w.membership(t, w.a, w.ana).Attributes, (tenancy.Attributes{"hectares": json.Number("1000000")}); !reflect.DeepEqual(got, want) {
		t.Errorf("attributes = %#v, want %#v", got, want)
	}
	for table, sql := range map[string]string{
		"audit":  `SELECT count(*) FROM audit_events WHERE action = 'membership.updated' AND target_id = $1 AND tenant_id = $2 AND details->'attributes_changed' = $3::jsonb`,
		"outbox": `SELECT count(*) FROM outbox_events WHERE type = 'membership.updated' AND payload->>'membership_id' = $1::text AND tenant_id = $2 AND payload->'attributes_changed' = $3::jsonb`,
	} {
		for _, changed := range []string{`["hectares", "region"]`, `["region"]`} {
			if n := w.countRows(t, sql, id, w.a.ID, changed); n != 1 {
				t.Errorf("%s has %d events with %s, want 1", table, n, changed)
			}
		}
	}
	if n := w.countRows(t, `SELECT count(*) FROM audit_events WHERE action = 'membership.updated'`); n != 2 {
		t.Errorf("%d audit events, want 2", n)
	}
	if n := w.countRows(t, `SELECT count(*) FROM outbox_events WHERE type = 'membership.updated'`); n != 2 {
		t.Errorf("%d outbox events, want 2", n)
	}
	if n := w.countRows(t, `SELECT (SELECT count(*) FROM audit_events WHERE details::text LIKE '%1000000%') + (SELECT count(*) FROM outbox_events WHERE payload::text LIKE '%1000000%')`); n != 0 {
		t.Errorf("%d events hold an attribute value", n)
	}
}

// TestNumbersAreStoredPlainly: the same number, however written, is one
// value, so writing it again records nothing.
func TestNumbersAreStoredPlainly(t *testing.T) {
	w := newAttributeWorld(t)
	id := w.membership(t, w.a, w.ana).ID
	for i, tc := range []struct {
		in   any
		want json.Number
	}{
		{math.Copysign(0, -1), "0"}, {1e-7, "0.0000001"}, {json.Number("-12.50"), "-12.50"}, {int64(1) << 60, "1152921504606846976"},
		{json.Number("-0.0"), "0.0"},
	} {
		for range 2 {
			if err := w.update(w.a, id, tenancy.Attributes{"hectares": tc.in}); err != nil {
				t.Fatalf("%v: %v", tc.in, err)
			}
		}
		if got := w.membership(t, w.a, w.ana).Attributes["hectares"]; got != tc.want {
			t.Errorf("%v is stored as %v, want %v", tc.in, got, tc.want)
		}
		if n := w.countRows(t, `SELECT count(*) FROM audit_events WHERE action = 'membership.updated'`); n != i+1 {
			t.Errorf("%v: %d audit events, want %d", tc.in, n, i+1)
		}
	}
}

// TestMembersEditOnlyEditableAttributes: the Member's own changes.
func TestMembersEditOnlyEditableAttributes(t *testing.T) {
	w := newAttributeWorld(t)
	ctx := context.Background()
	own := func(tenant tenancy.Tenant, account uuid.UUID, changes tenancy.Attributes) error {
		return w.d.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
			m, err := tenancy.GetMembership(ctx, tx, tenant.ID, account)
			if err != nil {
				return err
			}
			_, err = tenancy.UpdateOwnAttributes(ctx, tx, tenant.ID, account, m.Version, changes, system)
			return err
		})
	}
	if err := own(w.a, w.ana, tenancy.Attributes{"region": "Amhara"}); err != nil {
		t.Errorf("editable attribute: %v", err)
	}
	if err := own(w.a, w.ana, tenancy.Attributes{"region": "Oromia", "hectares": 9}); !errors.Is(err, tenancy.ErrAttributeNotEditable) {
		t.Errorf("not editable: err = %v", err)
	}
	if got := w.membership(t, w.a, w.ana).Attributes["region"]; got != "Amhara" {
		t.Errorf("region = %v: a refused change was partly written", got)
	}
	if err := own(w.a, w.bekele, tenancy.Attributes{"region": "Oromia"}); !errors.Is(err, tenancy.ErrMembershipNotFound) {
		t.Errorf("pending membership: err = %v", err)
	}
	if err := w.d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE tenants SET status = 'suspended' WHERE id = $1`, w.a.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := own(w.a, w.ana, tenancy.Attributes{"region": "Oromia"}); !errors.Is(err, tenancy.ErrMembershipNotFound) {
		t.Errorf("suspended tenant: err = %v", err)
	}
	if err := own(w.b, w.bekele, tenancy.Attributes{"region": "Oromia"}); !errors.Is(err, tenancy.ErrMembershipNotFound) {
		t.Errorf("no membership: err = %v", err)
	}
}

// TestDefinitionsKeepToValues: a definition cannot change or go so that a
// stored value no longer fits it.
func TestDefinitionsKeepToValues(t *testing.T) {
	w := newAttributeWorld(t)
	id := w.membership(t, w.a, w.ana).ID
	region := attributeDefs[4]
	change := func(d tenancy.AttributeDef) error {
		return w.in(w.a, func(ctx context.Context, tx pgx.Tx) error { return tenancy.ChangeAttribute(ctx, tx, w.a.ID, d, system) })
	}
	remove := func(key string) error {
		return w.in(w.a, func(ctx context.Context, tx pgx.Tx) error {
			return tenancy.DeleteAttribute(ctx, tx, w.a.ID, key, system)
		})
	}
	if err := w.update(w.a, id, tenancy.Attributes{"region": "Oromia"}); err != nil {
		t.Fatal(err)
	}
	asString := tenancy.AttributeDef{Key: "region", Type: tenancy.AttributeString}
	narrowed, widened := region, region
	narrowed.EnumValues = []string{"Amhara"}
	widened.EnumValues = []string{"Oromia", "Sidama"} // Amhara is unused
	for name, err := range map[string]error{"type change": change(asString), "enum value in use": change(narrowed), "delete": remove("region")} {
		if !errors.Is(err, tenancy.ErrAttributeInUse) {
			t.Errorf("%s: err = %v, want ErrAttributeInUse", name, err)
		}
	}
	for range 2 { // the same definition again changes nothing
		if err := change(widened); err != nil {
			t.Fatalf("dropping an unused enum value: %v", err)
		}
	}
	if n := w.countRows(t, `SELECT count(*) FROM audit_events WHERE action = 'attribute.changed'`); n != 1 {
		t.Errorf("%d attribute.changed events, want 1", n)
	}
	if err := w.update(w.a, id, tenancy.Attributes{"region": nil}); err != nil {
		t.Fatal(err)
	}
	if err := change(asString); err != nil {
		t.Errorf("type change without values: %v", err)
	}
	if err := remove("region"); err != nil {
		t.Errorf("delete without values: %v", err)
	}
	// Values without a definition are not adopted by a new one.
	if err := w.in(w.a, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE memberships SET attributes = '{"region": "Oromia"}' WHERE id = $1`, id); err != nil {
			return err
		}
		_, err := tenancy.DefineAttribute(ctx, tx, w.a.ID, tenancy.AttributeDef{Key: "region", Type: tenancy.AttributeBool}, system)
		return err
	}); !errors.Is(err, tenancy.ErrAttributeInUse) {
		t.Errorf("defining over stray values: err = %v, want ErrAttributeInUse", err)
	}
	for name, err := range map[string]error{"change": change(asString), "delete": remove("region")} {
		if !errors.Is(err, tenancy.ErrAttributeNotFound) {
			t.Errorf("%s after the delete: err = %v", name, err)
		}
	}
	// A value written at the same time as a definition change: the change
	// waits for it and then sees it.
	for name, other := range map[string]func() error{
		"type change": func() error { return change(tenancy.AttributeDef{Key: "hectares", Type: tenancy.AttributeString}) },
		"delete":      func() error { return remove("hectares") },
	} {
		w.race(t, id, name, other)
	}
}

// race runs other while a value of hectares is written but not committed.
func (w world) race(t *testing.T, membership uuid.UUID, name string, other func() error) {
	t.Helper()
	if err := w.update(w.a, membership, tenancy.Attributes{"hectares": nil}); err != nil {
		t.Fatal(err)
	}
	raced := make(chan error, 1)
	w.must(t, w.a, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tenancy.UpdateAttributes(ctx, tx, w.a.ID, membership, tenancy.Attributes{"hectares": 1}, system); err != nil {
			return err
		}
		go func() { raced <- other() }()
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			var waiting bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted
				AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))`).Scan(&waiting); err != nil || waiting {
				return err
			}
		}
		return fmt.Errorf("the %s never waited for the value", name)
	})
	if err := <-raced; !errors.Is(err, tenancy.ErrAttributeInUse) {
		t.Errorf("%s racing with a value: err = %v, want ErrAttributeInUse", name, err)
	}
}

func TestInvalidDefinitions(t *testing.T) {
	w := newAttributeWorld(t)
	define := func(tenant tenancy.Tenant, d tenancy.AttributeDef) error {
		return w.in(tenant, func(ctx context.Context, tx pgx.Tx) error {
			_, err := tenancy.DefineAttribute(ctx, tx, tenant.ID, d, system)
			return err
		})
	}
	for name, d := range map[string]tenancy.AttributeDef{
		"empty key":          {Type: tenancy.AttributeString},
		"upper case key":     {Key: "Region", Type: tenancy.AttributeString},
		"long key":           {Key: strings.Repeat("a", 64), Type: tenancy.AttributeString},
		"no type":            {Key: "x"},
		"unknown type":       {Key: "x", Type: "json"},
		"enum values wanted": {Key: "x", Type: tenancy.AttributeEnum},
		"repeated value":     {Key: "x", Type: tenancy.AttributeEnum, EnumValues: []string{"a", "a"}},
		"empty value":        {Key: "x", Type: tenancy.AttributeEnum, EnumValues: []string{""}},
		"not an enum":        {Key: "x", Type: tenancy.AttributeString, EnumValues: []string{"a"}},
	} {
		if err := define(w.a, d); !errors.Is(err, tenancy.ErrInvalidDefinition) {
			t.Errorf("%s: err = %v, want ErrInvalidDefinition", name, err)
		}
	}
	if err := define(w.a, tenancy.AttributeDef{Key: "region", Type: tenancy.AttributeBool}); !errors.Is(err, tenancy.ErrAttributeExists) {
		t.Errorf("defined twice: err = %v", err)
	}
	// Tenant B has its own, and sees none of A's. An empty enum list is none.
	if err := define(w.b, tenancy.AttributeDef{Key: "region", Type: tenancy.AttributeString, EnumValues: []string{}}); err != nil {
		t.Errorf("another tenant, same key: %v", err)
	}
	for _, tc := range []struct {
		tenant tenancy.Tenant
		want   []tenancy.AttributeDef
	}{{w.a, attributeDefs}, {w.b, []tenancy.AttributeDef{{Key: "region", Type: tenancy.AttributeString}}}} {
		w.must(t, tc.tenant, func(ctx context.Context, tx pgx.Tx) error {
			rows, err := tenancy.ListAttributeDefinitions(ctx, tx, tc.tenant.ID, uuid.Nil, 100)
			var got []tenancy.AttributeDef
			for _, r := range rows {
				got = append(got, r.AttributeDef)
			}
			slices.SortFunc(got, func(a, b tenancy.AttributeDef) int { return strings.Compare(a.Key, b.Key) })
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("%s's definitions = %+v, want %+v", tc.tenant.Slug, got, tc.want)
			}
			return err
		})
	}
	if err := w.in(w.b, func(ctx context.Context, tx pgx.Tx) error {
		return tenancy.DeleteAttribute(ctx, tx, w.a.ID, "region", system)
	}); !errors.Is(err, tenancy.ErrAttributeNotFound) {
		t.Errorf("deleting another tenant's definition: err = %v", err)
	}
}

func TestListMembersByAttribute(t *testing.T) {
	w := newAttributeWorld(t)
	ana, bekele := w.membership(t, w.a, w.ana).ID, w.membership(t, w.a, w.bekele).ID
	for id, a := range map[uuid.UUID]tenancy.Attributes{
		ana: {"region": "Oromia", "hectares": 2}, bekele: {"region": "Oromia", "hectares": 3},
	} {
		if err := w.update(w.a, id, a); err != nil {
			t.Fatal(err)
		}
	}
	for name, tc := range map[string]struct {
		filter tenancy.Attributes
		want   []uuid.UUID
	}{
		"no filter":      {nil, []uuid.UUID{ana, bekele}},
		"shared value":   {tenancy.Attributes{"region": "Oromia"}, []uuid.UUID{ana, bekele}},
		"both must hold": {tenancy.Attributes{"region": "Oromia", "hectares": 3}, []uuid.UUID{bekele}},
		"no match":       {tenancy.Attributes{"region": "Amhara"}, []uuid.UUID{}},
	} {
		w.must(t, w.a, func(ctx context.Context, tx pgx.Tx) error {
			ms, err := tenancy.ListMembers(ctx, tx, w.a.ID, tenancy.MemberQuery{PageSize: 50, Attributes: tc.filter})
			got := []uuid.UUID{}
			for _, m := range ms {
				got = append(got, m.ID)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("%s: %v, want %v", name, got, tc.want)
			}
			return err
		})
	}
	// Another Tenant cannot reach the Membership.
	if err := w.update(w.b, ana, tenancy.Attributes{}); !errors.Is(err, tenancy.ErrMembershipNotFound) {
		t.Errorf("another tenant's membership: err = %v", err)
	}
}
