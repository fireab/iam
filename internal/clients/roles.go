package clients

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/events"
	"github.com/fireab/iam/internal/platform/db/dbgen"
	"github.com/fireab/iam/internal/tenancy"
	"github.com/fireab/iam/internal/token"
)

// Errors returned for Roles and Permissions.
var (
	// ErrNotRoleOwner: the transaction's scope may not define this Client's
	// Roles and Permissions. A Tenant defines those of its own Tenant
	// Clients; a Platform Client's are set in platform scope only.
	ErrNotRoleOwner = errors.New("clients: roles of this client cannot be defined in this scope")
	// ErrRoleNotFound also stands for another Tenant's Role.
	ErrRoleNotFound      = errors.New("clients: role not found")
	ErrRoleExists        = errors.New("clients: the client already has a role of that name")
	ErrPermissionExists  = errors.New("clients: the client already declares that permission")
	ErrUnknownPermission = errors.New("clients: the client does not declare that permission")
)

// Permission names are "resource:action" (inventory:write), Role names are
// plain (inventory-manager). A Permission is also a scope of its Client, in
// effect only for Members who hold it, so it cannot take the name of a
// scope everyone gets (IsStandardScope).
var (
	permissionPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*(:[a-z0-9._-]+)+$`)
	rolePattern       = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)
)

// maxNameLength bounds both: the names are in every token.
const maxNameLength = 128

// Role is a named bundle of one Client's Permissions.
type Role struct {
	ID          uuid.UUID
	Name        string
	Description string
	Permissions []string // sorted by name
}

// NewRole describes a Role to define.
type NewRole struct {
	Name        string
	Description string
	Permissions []string // names the Client declares
}

// DeclarePermission adds a Permission to the Client and audits it. tx is
// scoped to the Client's owner Tenant or the platform (ErrNotRoleOwner
// otherwise).
func DeclarePermission(ctx context.Context, tx pgx.Tx, c Client, name, description string, by audit.Actor) error {
	if len(name) > maxNameLength || !permissionPattern.MatchString(name) {
		return fmt.Errorf("clients: invalid permission name %q", name)
	}
	if IsStandardScope(name) {
		return fmt.Errorf("clients: permission name %q is a scope of the IAM", name)
	}
	q := dbgen.New(tx)
	if err := ownsRoles(ctx, q, c); err != nil {
		return err
	}
	_, err := q.InsertPermission(ctx, dbgen.InsertPermissionParams{
		ID: newID(), ClientID: c.ID, TenantID: nullUUID(c.OwnerTenantID), Name: name, Description: nullText(description),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrPermissionExists
	}
	if err != nil {
		return fmt.Errorf("clients: insert permission: %w", err)
	}
	return recordIn(ctx, tx, by, c.OwnerTenantID, c, "permission.declared", map[string]any{"permission": name}, false)
}

// DefineRole adds a Role to the Client and audits it, in the scopes of
// DeclarePermission. A failure can leave the Role
// without its Permissions in tx, which must then be rolled back.
func DefineRole(ctx context.Context, tx pgx.Tx, c Client, in NewRole, by audit.Actor) (Role, error) {
	if len(in.Name) > maxNameLength || !rolePattern.MatchString(in.Name) {
		return Role{}, fmt.Errorf("clients: invalid role name %q", in.Name)
	}
	q := dbgen.New(tx)
	if err := ownsRoles(ctx, q, c); err != nil {
		return Role{}, err
	}
	row, err := q.InsertRole(ctx, dbgen.InsertRoleParams{
		ID: newID(), ClientID: c.ID, TenantID: nullUUID(c.OwnerTenantID), Name: in.Name, Description: nullText(in.Description),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Role{}, ErrRoleExists
	}
	if err != nil {
		return Role{}, fmt.Errorf("clients: insert role: %w", err)
	}
	names, _, err := replacePermissions(ctx, q, c, row.ID, in.Permissions)
	if err != nil {
		return Role{}, err
	}
	if err := recordIn(ctx, tx, by, c.OwnerTenantID, c, "role.defined", map[string]any{
		"role_id": row.ID.String(), "role": row.Name, "permissions": names,
	}, false); err != nil {
		return Role{}, err
	}
	return Role{ID: row.ID, Name: row.Name, Description: row.Description.String, Permissions: names}, nil
}

// SetRolePermissions replaces a Role's Permissions, in the scopes of
// DeclarePermission, and audits the change; the same Permissions change
// nothing. Members' tokens follow at their next refresh.
func SetRolePermissions(ctx context.Context, tx pgx.Tx, c Client, roleID uuid.UUID, permissions []string, by audit.Actor) error {
	q := dbgen.New(tx)
	if err := ownsRoles(ctx, q, c); err != nil {
		return err
	}
	role, err := q.LockRole(ctx, dbgen.LockRoleParams{ID: roleID, ClientID: c.ID})
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrRoleNotFound
	}
	if err != nil {
		return fmt.Errorf("clients: lock role: %w", err)
	}
	names, changed, err := replacePermissions(ctx, q, c, roleID, permissions)
	if err != nil || !changed {
		return err
	}
	return recordIn(ctx, tx, by, c.OwnerTenantID, c, "role.permissions_changed", map[string]any{
		"role_id": roleID.String(), "role": role.Name, "permissions": names,
	}, false)
}

// replacePermissions makes the Role hold exactly the named Permissions of
// its Client. It returns them sorted, and whether anything changed.
func replacePermissions(ctx context.Context, q *dbgen.Queries, c Client, roleID uuid.UUID, permissions []string) ([]string, bool, error) {
	names := sortedSet(permissions)
	rows, err := q.ListPermissionsByName(ctx, dbgen.ListPermissionsByNameParams{ClientID: c.ID, Names: names})
	if err != nil {
		return nil, false, fmt.Errorf("clients: list permissions: %w", err)
	}
	ids := make([]uuid.UUID, len(rows))
	found := make([]string, len(rows))
	for i, r := range rows {
		ids[i], found[i] = r.ID, r.Name
	}
	for _, n := range names {
		if !slices.Contains(found, n) {
			return nil, false, fmt.Errorf("%w: %q", ErrUnknownPermission, n)
		}
	}
	changes, err := q.DeleteRolePermissionsExcept(ctx, dbgen.DeleteRolePermissionsExceptParams{RoleID: roleID, Keep: ids})
	if err != nil {
		return nil, false, fmt.Errorf("clients: remove role permissions: %w", err)
	}
	for _, id := range ids {
		n, err := q.InsertRolePermission(ctx, dbgen.InsertRolePermissionParams{
			RoleID: roleID, PermissionID: id, ClientID: c.ID, TenantID: nullUUID(c.OwnerTenantID),
		})
		if err != nil {
			return nil, false, fmt.Errorf("clients: add role permission: %w", err)
		}
		changes += n
	}
	return names, changes > 0, nil
}

// ListRoles lists the Client's Roles by name with their Permissions, as
// seen from the Tenant: none for another Tenant's Client. tx must be scoped
// to tenantID (ErrWrongScope otherwise).
func ListRoles(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, c Client) ([]Role, error) {
	q := dbgen.New(tx)
	if err := inTenantScope(ctx, q, tenantID); err != nil {
		return nil, err
	}
	rows, err := q.ListClientRoles(ctx, dbgen.ListClientRolesParams{ClientID: c.ID, TenantID: tenantID})
	if err != nil {
		return nil, fmt.Errorf("clients: list roles: %w", err)
	}
	out := make([]Role, len(rows))
	for i, r := range rows {
		out[i] = Role{ID: r.ID, Name: r.Name, Description: r.Description.String, Permissions: r.Permissions}
	}
	return out, nil
}

// Audit actions and webhook events of Role assignment (docs/03 §9).
const (
	actionRoleAssigned   = "role.assigned"
	actionRoleUnassigned = "role.unassigned"
)

// AssignRole gives a Membership a Role: one of the Tenant's own Clients or
// one the Platform defined for a Platform Client. tx must be scoped to
// tenantID (ErrWrongScope otherwise). It writes role.assigned (audit and
// outbox); a Role the Membership holds already changes nothing. The
// Member's tokens follow at the next refresh.
func AssignRole(ctx context.Context, tx pgx.Tx, tenantID, membershipID, roleID uuid.UUID, by audit.Actor) error {
	return changeAssignment(ctx, tx, tenantID, membershipID, roleID, by, actionRoleAssigned, func(q *dbgen.Queries) (int64, error) {
		return q.AssignRole(ctx, dbgen.AssignRoleParams{
			MembershipID: membershipID, RoleID: roleID, TenantID: tenantID, AssignedBy: nullUUID(by.ID),
		})
	})
}

// UnassignRole takes a Role from a Membership, under the rules of
// AssignRole, and writes role.unassigned; a Role it does not hold changes
// nothing.
func UnassignRole(ctx context.Context, tx pgx.Tx, tenantID, membershipID, roleID uuid.UUID, by audit.Actor) error {
	return changeAssignment(ctx, tx, tenantID, membershipID, roleID, by, actionRoleUnassigned, func(q *dbgen.Queries) (int64, error) {
		return q.UnassignRole(ctx, dbgen.UnassignRoleParams{MembershipID: membershipID, RoleID: roleID, TenantID: tenantID})
	})
}

func changeAssignment(ctx context.Context, tx pgx.Tx, tenantID, membershipID, roleID uuid.UUID, by audit.Actor, action string, change func(*dbgen.Queries) (int64, error)) error {
	q := dbgen.New(tx)
	if err := inTenantScope(ctx, q, tenantID); err != nil {
		return err
	}
	member, err := q.LockMembershipAccount(ctx, dbgen.LockMembershipAccountParams{ID: membershipID, TenantID: tenantID})
	if errors.Is(err, pgx.ErrNoRows) {
		return tenancy.ErrMembershipNotFound
	}
	if err != nil {
		return fmt.Errorf("clients: get membership: %w", err)
	}
	role, err := q.GetAssignableRole(ctx, dbgen.GetAssignableRoleParams{ID: roleID, TenantID: tenantID})
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrRoleNotFound
	}
	if err != nil {
		return fmt.Errorf("clients: get role: %w", err)
	}
	n, err := change(q)
	if err != nil {
		return fmt.Errorf("clients: %s: %w", action, err)
	}
	if n == 0 {
		return nil // already so
	}
	if err := q.TouchMembership(ctx, dbgen.TouchMembershipParams{ID: membershipID, TenantID: tenantID}); err != nil {
		return fmt.Errorf("clients: touch membership: %w", err)
	}
	if _, err := audit.AppendBy(ctx, tx, by, audit.Event{
		TenantID: &tenantID, Action: action, TargetType: "membership", TargetID: &membershipID,
		SubjectAccountID: &member.AccountID, Result: audit.Success,
		Details: map[string]any{"role_id": roleID.String(), "role": role.Name, "client_id": role.ClientID},
	}); err != nil {
		return fmt.Errorf("clients: %w", err)
	}
	payload := map[string]any{"membership_id": membershipID, "role_id": roleID, "role": role.Name, "client_id": role.ClientID}
	if member.Status != tenancy.MembershipPending { // as for membership.invited
		payload["account_id"] = member.AccountID
	}
	if _, err := events.Publish(ctx, tx, events.Event{TenantID: &tenantID, Type: action, Payload: payload}); err != nil {
		return fmt.Errorf("clients: %w", err)
	}
	return nil
}

// ErrRoleAmbiguous means several Clients define a Role of that name.
var ErrRoleAmbiguous = errors.New("clients: several clients define a role of that name")

// FindRole returns the ID of a Role the Tenant can give a Member, by its ID
// or by its name if one Client only defines it. ErrRoleNotFound also stands
// for a Role of a Client the Tenant cannot use. tx is scoped to tenantID.
func FindRole(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, id uuid.UUID, name string) (uuid.UUID, error) {
	rows, err := dbgen.New(tx).FindTenantRoles(ctx, dbgen.FindTenantRolesParams{
		TenantID: tenantID, ID: uuid.NullUUID{UUID: id, Valid: id != uuid.Nil}, Name: nullText(name),
	})
	switch {
	case err != nil:
		return uuid.Nil, fmt.Errorf("clients: find role: %w", err)
	case len(rows) == 0:
		return uuid.Nil, ErrRoleNotFound
	case len(rows) > 1:
		return uuid.Nil, ErrRoleAmbiguous
	}
	return rows[0].ID, nil
}

// ResolveAuthority returns the Roles the Account holds in the Tenant for
// the audience Client, and the Permissions they bundle. Roles of other
// Clients are left out; without an active Membership there are none. tx is
// account-scoped (the token path) or scoped to the Tenant.
func ResolveAuthority(ctx context.Context, tx pgx.Tx, tenantID, accountID, audience uuid.UUID) (token.Authority, error) {
	rows, err := dbgen.New(tx).ListMemberRoles(ctx, dbgen.ListMemberRolesParams{
		ClientID: audience, TenantID: tenantID, AccountID: accountID,
	})
	if err != nil {
		return token.Authority{}, fmt.Errorf("clients: resolve roles: %w", err)
	}
	roles, permissions := make([]string, len(rows)), []string{}
	for i, r := range rows {
		roles[i] = r.Name
		permissions = append(permissions, r.Permissions...)
	}
	return token.Authority{Roles: sortedSet(roles), Permissions: sortedSet(permissions)}, nil
}

// DeclaredPermissions returns which of names the Client declares as
// Permissions.
func DeclaredPermissions(ctx context.Context, tx pgx.Tx, clientID uuid.UUID, names []string) ([]string, error) {
	rows, err := dbgen.New(tx).ListPermissionsByName(ctx, dbgen.ListPermissionsByNameParams{ClientID: clientID, Names: names})
	if err != nil {
		return nil, fmt.Errorf("clients: list permissions: %w", err)
	}
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = r.Name
	}
	return out, nil
}

// PermissionDescriptions returns the descriptions of those of names that the
// Client declares as Permissions and describes.
func PermissionDescriptions(ctx context.Context, tx pgx.Tx, clientID uuid.UUID, names []string) (map[string]string, error) {
	rows, err := dbgen.New(tx).ListPermissionsByName(ctx, dbgen.ListPermissionsByNameParams{ClientID: clientID, Names: names})
	if err != nil {
		return nil, fmt.Errorf("clients: list permissions: %w", err)
	}
	out := map[string]string{}
	for _, r := range rows {
		if r.Description.String != "" {
			out[r.Name] = r.Description.String
		}
	}
	return out, nil
}

// ownsRoles checks that the transaction may define the Client's Roles: in
// platform scope any Client's, in tenant scope only the Tenant's own.
// Row-level security refuses the same writes; this gives them one error.
func ownsRoles(ctx context.Context, q *dbgen.Queries, c Client) error {
	sc, err := q.CurrentScope(ctx)
	if err != nil {
		return fmt.Errorf("clients: read scope: %w", err)
	}
	if sc.Scope == "platform" || (sc.Scope == "tenant" && !c.IsPlatform() && sc.TenantID == c.OwnerTenantID.String()) {
		return nil
	}
	return ErrNotRoleOwner
}

func nullUUID(id *uuid.UUID) uuid.NullUUID {
	if id == nil {
		return uuid.NullUUID{}
	}
	return uuid.NullUUID{UUID: *id, Valid: true}
}

func nullText(s string) pgtype.Text { return pgtype.Text{String: s, Valid: s != ""} }

// sortedSet returns s sorted without duplicates, never nil.
func sortedSet(s []string) []string {
	out := append([]string{}, s...)
	slices.Sort(out)
	return slices.Compact(out)
}
