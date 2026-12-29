package clients

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/fireab/iam/internal/platform/db/dbtest"
	"github.com/fireab/iam/internal/tenancy"
	"github.com/fireab/iam/internal/token"
)

// rolesWorld: Tenants Acme and Beta with a Member each, a Tenant Client
// each, and a Platform Client whose Role "viewer" the Platform defined.
type rolesWorld struct {
	d                        *dbtest.DB
	acme, beta               rolesTenant
	platform                 Client
	platformRole, acmeRole   Role
	betaRole, acmeSecondRole Role
}

type rolesTenant struct {
	id, account, membership uuid.UUID
	client                  Client
}

func newRolesWorld(t *testing.T) rolesWorld {
	t.Helper()
	d, acme, p := setup(t)
	ctx := context.Background()
	w := rolesWorld{d: d, acme: rolesTenant{id: acme}}
	in := publicClient(p+"-platform", acme)
	in.OwnerTenantID = nil
	w.platform, _ = create(t, d, in)
	w.inPlatform(t, func(tx pgx.Tx) error {
		beta, err := tenancy.CreateTenant(ctx, tx, "beta", "Beta", system)
		w.beta.id = beta.ID
		return err
	})
	for name, r := range map[string]*rolesTenant{"acme": &w.acme, "beta": &w.beta} {
		r.client, _ = create(t, d, publicClient(p+"-"+name, r.id))
		r.account = uuid.New()
		w.inPlatform(t, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `INSERT INTO accounts (id, status) VALUES ($1, 'active')`, r.account); err != nil {
				return err
			}
			m, err := tenancy.AddMember(ctx, tx, tenancy.NewMembership{
				TenantID: r.id, AccountID: r.account, Status: tenancy.MembershipActive, AddedVia: tenancy.AddedViaSeed,
			}, system)
			r.membership = m.ID
			return err
		})
	}
	w.inPlatform(t, func(tx pgx.Tx) error { return w.define(tx, w.platform, "viewer", &w.platformRole, "report:read") })
	w.inTenant(t, w.acme, func(tx pgx.Tx) error {
		if err := w.define(tx, w.acme.client, "manager", &w.acmeRole, "inventory:write", "inventory:read"); err != nil {
			return err
		}
		var err error
		w.acmeSecondRole, err = DefineRole(ctx, tx, w.acme.client, NewRole{Name: "auditor", Permissions: []string{"inventory:read"}}, system)
		return err
	})
	w.inTenant(t, w.beta, func(tx pgx.Tx) error { return w.define(tx, w.beta.client, "manager", &w.betaRole, "farm:read") })
	return w
}

// define declares the Permissions and a Role holding them.
func (w rolesWorld) define(tx pgx.Tx, c Client, name string, role *Role, permissions ...string) error {
	for _, p := range permissions {
		if _, err := DeclarePermission(context.Background(), tx, c, p, "", system); err != nil {
			return err
		}
	}
	var err error
	*role, err = DefineRole(context.Background(), tx, c, NewRole{Name: name, Permissions: permissions}, system)
	return err
}

func (w rolesWorld) inPlatform(t *testing.T, fn func(pgx.Tx) error) {
	t.Helper()
	if err := w.d.Pool.InPlatformTx(context.Background(), fn); err != nil {
		t.Fatal(err)
	}
}

func (w rolesWorld) inTenant(t *testing.T, r rolesTenant, fn func(pgx.Tx) error) {
	t.Helper()
	if err := w.d.Pool.InTenantTx(context.Background(), r.id, fn); err != nil {
		t.Fatal(err)
	}
}

// tenantErr runs fn in the Tenant's scope, rolls back on an error and
// returns it.
func (w rolesWorld) tenantErr(r rolesTenant, fn func(pgx.Tx) error) error {
	return w.d.Pool.InTenantTx(context.Background(), r.id, fn)
}

func (w rolesWorld) authority(t *testing.T, r rolesTenant, audience Client) token.Authority {
	t.Helper()
	var a token.Authority
	if err := w.d.Pool.InAccountTx(context.Background(), func(tx pgx.Tx) error {
		var err error
		a, err = ResolveAuthority(context.Background(), tx, r.id, r.account, audience.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return a
}

func (w rolesWorld) count(t *testing.T, sql string, args ...any) int {
	t.Helper()
	var n int
	w.inPlatform(t, func(tx pgx.Tx) error { return tx.QueryRow(context.Background(), sql, args...).Scan(&n) })
	return n
}

// TestTenantDefinesOnlyItsOwnRoles: a Tenant cannot add to or change a
// Platform Client's or another Tenant's Roles, through the functions or
// with its own SQL.
func TestTenantDefinesOnlyItsOwnRoles(t *testing.T) {
	w := newRolesWorld(t)
	ctx := context.Background()
	for name, tc := range map[string]struct {
		c    Client
		role Role
	}{"platform client": {w.platform, w.platformRole}, "another tenant's client": {w.beta.client, w.betaRole}} {
		for what, fn := range map[string]func(pgx.Tx) error{
			"declare": func(tx pgx.Tx) error {
				_, err := DeclarePermission(ctx, tx, tc.c, "report:delete", "", system)
				return err
			},
			"define": func(tx pgx.Tx) error {
				_, err := DefineRole(ctx, tx, tc.c, NewRole{Name: "owner"}, system)
				return err
			},
			"change": func(tx pgx.Tx) error {
				return UpdateRole(ctx, tx, tc.c, tc.role, RoleChange{Permissions: &[]string{}}, system)
			},
		} {
			if err := w.tenantErr(w.acme, fn); !errors.Is(err, ErrNotRoleOwner) {
				t.Errorf("%s, %s: err = %v, want ErrNotRoleOwner", name, what, err)
			}
		}
		// Under Acme's own tenant_id, which RLS alone would accept.
		for table, sql := range map[string]string{
			"roles":       `INSERT INTO roles (id, client_id, tenant_id, name) VALUES ($1, $2, $3, 'owner')`,
			"permissions": `INSERT INTO permissions (id, client_id, tenant_id, name) VALUES ($1, $2, $3, 'report:delete')`,
		} {
			err := w.tenantErr(w.acme, func(tx pgx.Tx) error {
				_, err := tx.Exec(ctx, sql, uuid.New(), tc.c.ID, w.acme.id)
				return err
			})
			if !isCode(err, "42501") {
				t.Errorf("%s, SQL insert into %s: err = %v, want insufficient_privilege", name, table, err)
			}
		}
	}
	if err := w.d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE roles SET client_id = $1, tenant_id = NULL WHERE id = $2`, w.platform.ID, w.betaRole.ID)
		return err
	}); !isCode(err, "42501") {
		t.Errorf("moving a role to another client: err = %v, want insufficient_privilege", err)
	}
	// A Role holds its own Client's Permissions only.
	if err := w.tenantErr(w.acme, func(tx pgx.Tx) error {
		return UpdateRole(ctx, tx, w.acme.client, w.acmeRole, RoleChange{Permissions: &[]string{"report:read"}}, system)
	}); !errors.Is(err, ErrUnknownPermission) {
		t.Errorf("another client's permission: err = %v", err)
	}
	if err := w.tenantErr(w.acme, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO role_permissions (role_id, permission_id, client_id, tenant_id)
			SELECT $1, id, $2, $3 FROM permissions WHERE name = 'report:read'`, w.acmeRole.ID, w.acme.client.ID, w.acme.id)
		return err
	}); !isCode(err, "23503") {
		t.Errorf("another client's permission by SQL: err = %v, want foreign_key_violation", err)
	}
}

func isCode(err error, code string) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == code
}

// TestTenantCannotSeeOrAssignForeignRoles: another Tenant's Role, and
// another Tenant's Membership, look as if they did not exist.
func TestTenantCannotSeeOrAssignForeignRoles(t *testing.T) {
	w := newRolesWorld(t)
	ctx := context.Background()
	w.inTenant(t, w.acme, func(tx pgx.Tx) error {
		for _, tc := range []struct {
			c    Client
			want int
		}{{w.beta.client, 0}, {w.platform, 1}, {w.acme.client, 2}} {
			roles, err := ListRoles(ctx, tx, w.acme.id, tc.c, uuid.Nil, 100)
			if err != nil {
				return err
			}
			if len(roles) != tc.want {
				t.Errorf("roles of %s = %+v, want %d", tc.c.ClientID, roles, tc.want)
			}
		}
		return nil
	})
	for name, tc := range map[string]struct {
		tenant, membership, role uuid.UUID
		want                     error
	}{
		"foreign role":       {w.acme.id, w.acme.membership, w.betaRole.ID, ErrRoleNotFound},
		"unknown role":       {w.acme.id, w.acme.membership, uuid.New(), ErrRoleNotFound},
		"foreign membership": {w.acme.id, w.beta.membership, w.acmeRole.ID, tenancy.ErrMembershipNotFound},
		"foreign tenant":     {w.beta.id, w.beta.membership, w.betaRole.ID, ErrWrongScope},
	} {
		for what, fn := range map[string]func(pgx.Tx) error{
			"assign":   func(tx pgx.Tx) error { return AssignRole(ctx, tx, tc.tenant, tc.membership, tc.role, system) },
			"unassign": func(tx pgx.Tx) error { return UnassignRole(ctx, tx, tc.tenant, tc.membership, tc.role, system) },
		} {
			if err := w.tenantErr(w.acme, fn); !errors.Is(err, tc.want) {
				t.Errorf("%s %s: err = %v, want %v", what, name, err, tc.want)
			}
		}
	}
	// The database refuses it for every writer, platform scope included.
	insert := `INSERT INTO membership_roles (membership_id, role_id, tenant_id) VALUES ($1, $2, $3)`
	for name, run := range map[string]func(func(pgx.Tx) error) error{
		"tenant scope":   func(fn func(pgx.Tx) error) error { return w.tenantErr(w.acme, fn) },
		"platform scope": func(fn func(pgx.Tx) error) error { return w.d.Pool.InPlatformTx(ctx, fn) },
	} {
		if err := run(func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, insert, w.acme.membership, w.betaRole.ID, w.acme.id)
			return err
		}); !isCode(err, "42501") {
			t.Errorf("%s: err = %v, want insufficient_privilege", name, err)
		}
	}
}

// TestAssignedRolesResolvePerAudience: the Member gets the Roles and
// Permissions of the audience asked for, in that Tenant, while the
// Membership is active; each change is audited and published once.
func TestAssignedRolesResolvePerAudience(t *testing.T) {
	w := newRolesWorld(t)
	ctx := context.Background()
	none := token.Authority{Roles: []string{}, Permissions: []string{}}
	if got := w.authority(t, w.acme, w.acme.client); !reflect.DeepEqual(got, none) {
		t.Errorf("before any assignment = %+v", got)
	}
	// Twice: the second time changes nothing.
	for range 2 {
		w.inTenant(t, w.acme, func(tx pgx.Tx) error {
			for _, r := range []Role{w.acmeRole, w.acmeSecondRole, w.platformRole} {
				if err := AssignRole(ctx, tx, w.acme.id, w.acme.membership, r.ID, system); err != nil {
					return err
				}
			}
			return nil
		})
	}
	own := token.Authority{Roles: []string{"auditor", "manager"}, Permissions: []string{"inventory:read", "inventory:write"}}
	if got := w.authority(t, w.acme, w.acme.client); !reflect.DeepEqual(got, own) {
		t.Errorf("own client = %+v, want %+v", got, own)
	}
	if got, want := w.authority(t, w.acme, w.platform), (token.Authority{Roles: []string{"viewer"}, Permissions: []string{"report:read"}}); !reflect.DeepEqual(got, want) {
		t.Errorf("platform client = %+v, want %+v", got, want)
	}
	if got := w.authority(t, w.beta, w.platform); !reflect.DeepEqual(got, none) {
		t.Errorf("a member of another tenant = %+v", got)
	}
	for table, sql := range map[string]string{
		"audit":  `SELECT count(*) FROM audit_events WHERE action = $1 AND target_id = $2 AND tenant_id = $3`,
		"outbox": `SELECT count(*) FROM outbox_events WHERE type = $1 AND payload->>'membership_id' = $2::text AND tenant_id = $3`,
	} {
		if n := w.count(t, sql, actionRoleAssigned, w.acme.membership, w.acme.id); n != 3 {
			t.Errorf("%s has %d role.assigned, want 3", table, n)
		}
	}

	// A Role that loses a Permission, and one taken away.
	w.inTenant(t, w.acme, func(tx pgx.Tx) error {
		for range 2 {
			if err := UpdateRole(ctx, tx, w.acme.client, w.acmeRole, RoleChange{Permissions: &[]string{"inventory:write"}}, system); err != nil {
				return err
			}
			if err := UnassignRole(ctx, tx, w.acme.id, w.acme.membership, w.acmeSecondRole.ID, system); err != nil {
				return err
			}
		}
		return nil
	})
	if got, want := w.authority(t, w.acme, w.acme.client), (token.Authority{Roles: []string{"manager"}, Permissions: []string{"inventory:write"}}); !reflect.DeepEqual(got, want) {
		t.Errorf("after the changes = %+v, want %+v", got, want)
	}
	for _, action := range []string{actionRoleUnassigned, "role.updated"} {
		if n := w.count(t, `SELECT count(*) FROM audit_events WHERE action = $1`, action); n != 1 {
			t.Errorf("%d %s events, want 1", n, action)
		}
	}
	if n := w.count(t, `SELECT count(*) FROM outbox_events WHERE type = $1`, actionRoleUnassigned); n != 1 {
		t.Errorf("%d role.unassigned outbox events, want 1", n)
	}

	w.inPlatform(t, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE memberships SET status = 'suspended' WHERE id = $1`, w.acme.membership)
		return err
	})
	if got := w.authority(t, w.acme, w.acme.client); !reflect.DeepEqual(got, none) {
		t.Errorf("suspended membership = %+v", got)
	}
}

// TestRemovedMemberRoles: removing a Member records the Roles lost with the
// Membership, and an assignment racing with it finds no Membership.
func TestRemovedMemberRoles(t *testing.T) {
	w := newRolesWorld(t)
	ctx := context.Background()
	w.inTenant(t, w.acme, func(tx pgx.Tx) error {
		if err := AssignRole(ctx, tx, w.acme.id, w.acme.membership, w.platformRole.ID, system); err != nil {
			return err
		}
		return AssignRole(ctx, tx, w.acme.id, w.acme.membership, w.acmeRole.ID, system)
	})
	raced := make(chan error, 1)
	w.inTenant(t, w.acme, func(tx pgx.Tx) error {
		if _, err := tenancy.RemoveMember(ctx, tx, w.acme.id, w.acme.account, system); err != nil {
			return err
		}
		go func() {
			raced <- w.tenantErr(w.acme, func(tx pgx.Tx) error {
				return AssignRole(ctx, tx, w.acme.id, w.acme.membership, w.acmeSecondRole.ID, system)
			})
		}()
		// Commit only once the assignment waits for this transaction.
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			var waiting bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted
				AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))`).Scan(&waiting); err != nil {
				return err
			}
			if waiting {
				return nil
			}
		}
		return errors.New("the assignment never waited for the removal")
	})
	if err := <-raced; !errors.Is(err, tenancy.ErrMembershipNotFound) {
		t.Errorf("assignment racing with the removal: err = %v, want ErrMembershipNotFound", err)
	}
	if n := w.count(t, `SELECT count(*) FROM audit_events WHERE action = 'membership.removed' AND target_id = $1
		AND details->'roles_unassigned' @> to_jsonb($2::text) AND details->'roles_unassigned' @> to_jsonb($3::text)
		AND jsonb_array_length(details->'roles_unassigned') = 2`,
		w.acme.membership, w.acme.client.ClientID+"/manager", w.platform.ClientID+"/viewer"); n != 1 {
		t.Errorf("%d membership.removed events with both roles, want 1", n)
	}
}

func TestRoleAndPermissionNames(t *testing.T) {
	w := newRolesWorld(t)
	ctx := context.Background()
	long := strings.Repeat("a", maxNameLength)
	for _, name := range []string{"", "openid", "Inventory:read", "inventory:", ":read", "a b:read", long + ":x"} {
		if err := w.tenantErr(w.acme, func(tx pgx.Tx) error {
			_, err := DeclarePermission(ctx, tx, w.acme.client, name, "", system)
			return err
		}); err == nil {
			t.Errorf("permission %q accepted", name)
		}
	}
	for _, name := range []string{"", "Admin", "a b", "a:b", long + "a"} {
		if err := w.tenantErr(w.acme, func(tx pgx.Tx) error {
			_, err := DefineRole(ctx, tx, w.acme.client, NewRole{Name: name}, system)
			return err
		}); err == nil {
			t.Errorf("role %q accepted", name)
		}
	}
	// The same names again; another Client may use them.
	w.inTenant(t, w.acme, func(tx pgx.Tx) error {
		if _, err := DeclarePermission(ctx, tx, w.acme.client, "inventory:read", "", system); !errors.Is(err, ErrPermissionExists) {
			t.Errorf("declared twice: err = %v", err)
		}
		if _, err := DefineRole(ctx, tx, w.acme.client, NewRole{Name: "manager"}, system); !errors.Is(err, ErrRoleExists) {
			t.Errorf("defined twice: err = %v", err)
		}
		if _, err := GetRole(ctx, tx, w.acme.id, w.acme.client, uuid.New()); !errors.Is(err, ErrRoleNotFound) {
			t.Errorf("unknown role: err = %v", err)
		}
		return nil
	})
}
