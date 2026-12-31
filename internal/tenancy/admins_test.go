package tenancy_test

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/tenancy"
)

// TestSetTenantAdmin: only a Tenant Admin of the Tenant changes who is one,
// never for themselves, and the last one stays.
func TestSetTenantAdmin(t *testing.T) {
	w := newWorld(t)
	ctx := t.Context()
	set := func(tenantID, member uuid.UUID, version int64, admin bool, by uuid.UUID) error {
		return w.d.Pool.InTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
			return tenancy.SetTenantAdmin(ctx, tx, tenantID, member, version, admin, audit.Actor{Type: audit.ActorAccount, ID: &by})
		})
	}
	member := func(tenantID, account uuid.UUID) (m tenancy.Membership) {
		t.Helper()
		if err := w.d.Pool.InTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
			var err error
			m, err = tenancy.GetMembership(ctx, tx, tenantID, account)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return m
	}
	do := func(sql string, args ...any) {
		t.Helper()
		if err := w.d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err }); err != nil {
			t.Fatal(err)
		}
	}
	ana, bekele := member(w.a.ID, w.ana), member(w.a.ID, w.bekele)
	wants := func(name string, got, want error) {
		t.Helper()
		if !errors.Is(got, want) {
			t.Errorf("%s = %v, want %v", name, got, want)
		}
	}
	wants("by a Member", set(w.a.ID, bekele.ID, bekele.Version, true, w.ana), tenancy.ErrNotTenantAdmin)
	do(`UPDATE memberships SET tenant_admin = true WHERE id = $1`, ana.ID)
	wants("a pending Member", set(w.a.ID, bekele.ID, bekele.Version, true, w.ana), tenancy.ErrMembershipPending)
	do(`UPDATE memberships SET status = 'active' WHERE id = $1`, bekele.ID)
	wants("their own", set(w.a.ID, ana.ID, ana.Version, false, w.ana), tenancy.ErrOwnMembership)
	wants("an older version", set(w.a.ID, bekele.ID, bekele.Version+1, true, w.ana), tenancy.ErrVersionConflict)
	wants("in another Tenant", set(w.b.ID, member(w.b.ID, w.ana).ID, 1, true, w.ana), tenancy.ErrNotTenantAdmin)
	wants("another Tenant's Member", set(w.a.ID, member(w.b.ID, w.ana).ID, 1, true, w.ana), tenancy.ErrMembershipNotFound)
	wants("grant", set(w.a.ID, bekele.ID, bekele.Version, true, w.ana), nil)
	wants("by the new one", set(w.a.ID, ana.ID, ana.Version, false, w.bekele), nil)
	wants("by the former one", set(w.a.ID, bekele.ID, bekele.Version+1, false, w.ana), tenancy.ErrNotTenantAdmin)
	if n := w.countRows(t, `SELECT count(*) FROM audit_events WHERE action = 'membership.updated' AND details ? 'tenant_admin'`); n != 2 {
		t.Errorf("%d audit events, want 2", n)
	}
}
