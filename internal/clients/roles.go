package clients

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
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
	ErrRoleNotFound = errors.New("clients: role not found")
	ErrRoleExists   = errors.New("clients: the client already has a role of that name")
	// ErrPermissionNotFound also stands for another Tenant's Permission.
	ErrPermissionNotFound = errors.New("clients: permission not found")
	ErrPermissionExists   = errors.New("clients: the client already declares that permission")
	ErrUnknownPermission  = errors.New("clients: the client does not declare that permission")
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

// maxRolePermissions bounds a Role: they are in every token too.
const maxRolePermissions = 200

// maxDescription bounds a description, in characters.
const maxDescription = 500

// Role is a named bundle of one Client's Permissions.
type Role struct {
	ID          uuid.UUID
	Name        string
	Description string
	Permissions []string // sorted by name
	Version     int64
	CreatedAt   time.Time
}

// NewRole describes a Role to define.
type NewRole struct {
	Name        string
	Description string
	Permissions []string // names the Client declares
}

// Permission is a named action on a Client's resources.
type Permission struct {
	ID          uuid.UUID
	Name        string
	Description string
	Version     int64
	CreatedAt   time.Time
}

func permissionOf(r dbgen.Permission) Permission {
	return Permission{ID: r.ID, Name: r.Name, Description: r.Description.String, Version: r.Version, CreatedAt: r.CreatedAt.Time}
}

func checkDescription(bad *ValidationError, s string) {
	if utf8.RuneCountInString(s) > maxDescription || !utf8.ValidString(s) || strings.ContainsRune(s, 0) {
		bad.add("description", "must have at most %d characters", maxDescription)
	}
}

// DeclarePermission adds a Permission to the Client and audits it. tx is
// scoped to the Client's owner Tenant or the platform (ErrNotRoleOwner
// otherwise).
func DeclarePermission(ctx context.Context, tx pgx.Tx, c Client, name, description string, by audit.Actor) (Permission, error) {
	bad := &ValidationError{}
	switch {
	case len(name) > maxNameLength || !permissionPattern.MatchString(name):
		bad.add("name", "must be like inventory:write, with at most %d characters", maxNameLength)
	case IsStandardScope(name):
		bad.add("name", "is a scope of the IAM")
	}
	checkDescription(bad, description)
	if err := bad.err(); err != nil {
		return Permission{}, err
	}
	q := dbgen.New(tx)
	if err := ownsRoles(ctx, q, c); err != nil {
		return Permission{}, err
	}
	row, err := q.InsertPermission(ctx, dbgen.InsertPermissionParams{
		ID: newID(), ClientID: c.ID, TenantID: nullUUID(c.OwnerTenantID), Name: name, Description: nullText(description),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Permission{}, ErrPermissionExists
	}
	if err != nil {
		return Permission{}, fmt.Errorf("clients: insert permission: %w", err)
	}
	return permissionOf(row), recordIn(ctx, tx, by, c.OwnerTenantID, c, "permission.declared", map[string]any{"permission": name}, false)
}

// ListPermissions lists a page of the Client's Permissions by ID, as seen
// from the Tenant: none for another Tenant's Client.
func ListPermissions(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, c Client, after uuid.UUID, limit int32) ([]Permission, error) {
	return readPermissions(ctx, tx, dbgen.ListClientPermissionsParams{ClientID: c.ID, TenantID: tenantID, After: after, PageSize: limit})
}

// GetPermission returns one Permission of the Client, or
// ErrPermissionNotFound.
func GetPermission(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, c Client, id uuid.UUID) (Permission, error) {
	rows, err := readPermissions(ctx, tx, dbgen.ListClientPermissionsParams{ClientID: c.ID, TenantID: tenantID, PageSize: 1, ID: nullUUID(&id)})
	if err != nil {
		return Permission{}, err
	}
	if len(rows) == 0 {
		return Permission{}, ErrPermissionNotFound
	}
	return rows[0], nil
}

func readPermissions(ctx context.Context, tx pgx.Tx, p dbgen.ListClientPermissionsParams) ([]Permission, error) {
	q := dbgen.New(tx)
	if err := inTenantScope(ctx, q, p.TenantID); err != nil {
		return nil, err
	}
	rows, err := q.ListClientPermissions(ctx, p)
	if err != nil {
		return nil, fmt.Errorf("clients: list permissions: %w", err)
	}
	out := make([]Permission, len(rows))
	for i, r := range rows {
		out[i] = permissionOf(r)
	}
	return out, nil
}

// DescribePermission changes a Permission's description and audits it; the
// same one changes nothing. tx has locked the Client (LockOwn), as for every
// change below.
func DescribePermission(ctx context.Context, tx pgx.Tx, c Client, p Permission, description string, by audit.Actor) error {
	bad := &ValidationError{}
	if checkDescription(bad, description); bad.err() != nil {
		return bad
	}
	q := dbgen.New(tx)
	if err := ownsRoles(ctx, q, c); err != nil || p.Description == description {
		return err
	}
	if err := q.DescribePermission(ctx, dbgen.DescribePermissionParams{ID: p.ID, Description: nullText(description)}); err != nil {
		return fmt.Errorf("clients: update permission: %w", err)
	}
	return recordIn(ctx, tx, by, c.OwnerTenantID, c, "permission.updated", map[string]any{"permission": p.Name, "description": description}, false)
}

// DeletePermission takes a Permission from every Role that has it, removes
// it with the Claim Mappings that need it as a scope, and audits it. Members' tokens follow at their next refresh.
func DeletePermission(ctx context.Context, tx pgx.Tx, c Client, p Permission, by audit.Actor) error {
	q := dbgen.New(tx)
	if err := ownsRoles(ctx, q, c); err != nil {
		return err
	}
	roles, err := q.TouchRolesOfPermission(ctx, p.ID)
	if err != nil {
		return fmt.Errorf("clients: touch roles: %w", err)
	}
	claims, err := q.DeleteMappingsNeedingScope(ctx, dbgen.DeleteMappingsNeedingScopeParams{ClientID: c.ID, Scope: p.Name})
	if err != nil {
		return fmt.Errorf("clients: delete claim mappings: %w", err)
	}
	if err := q.DeletePermission(ctx, dbgen.DeletePermissionParams{ID: p.ID, ClientID: c.ID}); err != nil {
		return fmt.Errorf("clients: delete permission: %w", err)
	}
	return recordIn(ctx, tx, by, c.OwnerTenantID, c, "permission.deleted", map[string]any{"permission": p.Name, "roles": sortedSet(roles), "claim_mappings": sortedSet(claims)}, false)
}

// DefineRole adds a Role to the Client and audits it, in the scopes of
// DeclarePermission. A failure can leave the Role
// without its Permissions in tx, which must then be rolled back.
func DefineRole(ctx context.Context, tx pgx.Tx, c Client, in NewRole, by audit.Actor) (Role, error) {
	bad := &ValidationError{}
	if len(in.Name) > maxNameLength || !rolePattern.MatchString(in.Name) {
		bad.add("name", "must be like inventory-manager, with at most %d characters", maxNameLength)
	}
	checkDescription(bad, in.Description)
	if err := bad.err(); err != nil {
		return Role{}, err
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
	return Role{ID: row.ID, Name: row.Name, Description: row.Description.String, Permissions: names, Version: row.Version, CreatedAt: row.CreatedAt.Time}, nil
}

// RoleChange is what UpdateRole changes; nil leaves it as it is.
type RoleChange struct {
	Description *string
	Permissions *[]string // the whole new list
}

// UpdateRole changes a Role and audits it; what is already so changes
// nothing. Members' tokens follow at their next refresh.
func UpdateRole(ctx context.Context, tx pgx.Tx, c Client, r Role, ch RoleChange, by audit.Actor) error {
	q := dbgen.New(tx)
	if err := ownsRoles(ctx, q, c); err != nil {
		return err
	}
	details := map[string]any{"role_id": r.ID.String(), "role": r.Name}
	description := r.Description
	if ch.Description != nil && *ch.Description != r.Description {
		bad := &ValidationError{}
		if checkDescription(bad, *ch.Description); bad.err() != nil {
			return bad
		}
		description = *ch.Description
		details["description"] = description
	}
	if ch.Permissions != nil {
		names, changed, err := replacePermissions(ctx, q, c, r.ID, *ch.Permissions)
		if err != nil {
			return err
		}
		if changed {
			details["permissions"] = names
		}
	}
	if len(details) == 2 {
		return nil
	}
	if err := q.DescribeRole(ctx, dbgen.DescribeRoleParams{ID: r.ID, Description: nullText(description)}); err != nil {
		return fmt.Errorf("clients: update role: %w", err)
	}
	return recordIn(ctx, tx, by, c.OwnerTenantID, c, "role.updated", details, false)
}

// DeleteRole takes a Tenant Client's Role from every Member, removes it and
// writes role.deleted (audit and outbox): one event, however many Members
// had it.
func DeleteRole(ctx context.Context, tx pgx.Tx, c Client, r Role, by audit.Actor) error {
	q := dbgen.New(tx)
	if err := ownsRoles(ctx, q, c); err != nil {
		return err
	}
	if c.IsPlatform() {
		return ErrNotRoleOwner // its Members are in many Tenants
	}
	members, err := unassignEverywhere(ctx, tx, *c.OwnerTenantID, []uuid.UUID{r.ID})
	if err != nil {
		return err
	}
	if err := q.DeleteRole(ctx, dbgen.DeleteRoleParams{ID: r.ID, ClientID: c.ID}); err != nil {
		return fmt.Errorf("clients: delete role: %w", err)
	}
	if err := recordIn(ctx, tx, by, c.OwnerTenantID, c, "role.deleted", map[string]any{"role_id": r.ID.String(), "role": r.Name, "members": members}, false); err != nil {
		return err
	}
	if _, err := events.Publish(ctx, tx, events.Event{TenantID: c.OwnerTenantID, Type: "role.deleted", Payload: map[string]any{
		"role_id": r.ID, "role": r.Name, "client_id": c.ClientID,
	}}); err != nil {
		return fmt.Errorf("clients: %w", err)
	}
	return nil
}

// replacePermissions makes the Role hold exactly the named Permissions of
// its Client. It returns them sorted, and whether anything changed.
func replacePermissions(ctx context.Context, q *dbgen.Queries, c Client, roleID uuid.UUID, permissions []string) ([]string, bool, error) {
	names := sortedSet(permissions)
	bad := &ValidationError{}
	if len(names) > maxRolePermissions {
		bad.add("permissions", "must have at most %d items", maxRolePermissions)
		return nil, false, bad
	}
	rows, err := q.ListPermissionsByName(ctx, dbgen.ListPermissionsByNameParams{ClientID: c.ID, Names: names})
	if err != nil {
		return nil, false, fmt.Errorf("clients: list permissions: %w", err)
	}
	ids := make([]uuid.UUID, len(rows))
	found := make([]string, len(rows))
	for i, r := range rows {
		ids[i], found[i] = r.ID, r.Name
	}
	for i, n := range permissions {
		if !slices.Contains(found, n) {
			bad.addErr(fmt.Sprintf("permissions/%d", i), "is not a Permission the Client declares", ErrUnknownPermission)
		}
	}
	if err := bad.err(); err != nil {
		return nil, false, err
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

// ListRoles lists a page of the Client's Roles by ID with their
// Permissions, as seen from the Tenant: none for another Tenant's Client. tx
// must be scoped to tenantID (ErrWrongScope otherwise).
func ListRoles(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, c Client, after uuid.UUID, limit int32) ([]Role, error) {
	return readRoles(ctx, tx, dbgen.ListClientRolesParams{ClientID: c.ID, TenantID: tenantID, After: after, PageSize: limit})
}

// GetRole returns one Role of the Client, or ErrRoleNotFound.
func GetRole(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, c Client, id uuid.UUID) (Role, error) {
	rows, err := readRoles(ctx, tx, dbgen.ListClientRolesParams{ClientID: c.ID, TenantID: tenantID, PageSize: 1, ID: nullUUID(&id)})
	if err != nil {
		return Role{}, err
	}
	if len(rows) == 0 {
		return Role{}, ErrRoleNotFound
	}
	return rows[0], nil
}

func readRoles(ctx context.Context, tx pgx.Tx, p dbgen.ListClientRolesParams) ([]Role, error) {
	q := dbgen.New(tx)
	if err := inTenantScope(ctx, q, p.TenantID); err != nil {
		return nil, err
	}
	rows, err := q.ListClientRoles(ctx, p)
	if err != nil {
		return nil, fmt.Errorf("clients: list roles: %w", err)
	}
	out := make([]Role, len(rows))
	for i, r := range rows {
		out[i] = Role{ID: r.ID, Name: r.Name, Description: r.Description.String, Permissions: r.Permissions, Version: r.Version, CreatedAt: r.CreatedAt.Time}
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
	var pgErr *pgconn.PgError
	// Deleted since it was read: the foreign key says so, or the trigger
	// membership_roles_guard if it no longer finds the Role.
	if errors.As(err, &pgErr) && (pgErr.ConstraintName == "membership_roles_role_id_fkey" || pgErr.Code == "42501") {
		return ErrRoleNotFound
	}
	if err != nil {
		return fmt.Errorf("clients: %s: %w", action, err)
	}
	if n == 0 {
		return nil // already so
	}
	if err := tenancy.RolesChanged(ctx, tx, tenantID, membershipID); err != nil {
		return err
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

// AssignableRole is a Role a Tenant can give a Member, with its Client's name.
type AssignableRole struct {
	ID           uuid.UUID
	Name, Client string
}

// AssignableRoles lists what FindRole finds for the Tenant.
func AssignableRoles(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID) ([]AssignableRole, error) {
	rows, err := dbgen.New(tx).ListTenantRoles(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("clients: list tenant roles: %w", err)
	}
	out := make([]AssignableRole, len(rows))
	for i, r := range rows {
		out[i] = AssignableRole{ID: r.ID, Name: r.Name, Client: r.ClientName}
	}
	return out, nil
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
