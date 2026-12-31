package tenancy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/events"
	"github.com/fireab/iam/internal/platform/db/dbgen"
	"github.com/fireab/iam/internal/session"
)

// Errors of UpdateMember.
var (
	// ErrVersionConflict: the Membership changed since the version named.
	ErrVersionConflict = errors.New("tenancy: the membership has another version")
	// ErrMembershipPending: it becomes active only when its Invitation is
	// accepted, and nothing of it changes before.
	ErrMembershipPending = errors.New("tenancy: the membership is pending")
)

// Member is a Membership with the person behind it, as the Tenant sees
// them. While it is pending, AccountID is uuid.Nil and the rest is what the
// Invitation holds: the Tenant must not learn whether the Account existed
// before (docs/07 §3).
type Member struct {
	Membership
	Profile MemberProfile
	Email   string // the primary one, "" if none
	Phone   string
	Roles   []RoleRef
}

// MemberProfile is the part of the Global Profile a Tenant sees.
type MemberProfile struct {
	Name       string `json:"name"`
	GivenName  string `json:"given_name"`
	FamilyName string `json:"family_name"`
	Picture    string `json:"picture"`
	Locale     string `json:"locale"`
}

// MemberQuery selects a page of a Tenant's Members.
type MemberQuery struct {
	After      uuid.UUID        // the last Membership ID of the page before; uuid.Nil for the first
	PageSize   int32            // 1-201
	Status     MembershipStatus // "" for any
	RoleID     uuid.NullUUID    // only Members with this Role
	Attributes Attributes       // only Members that have all these values
	Identifier string           // only the Member shown with this one, normalised, if set
}

// maxPageSize is one more than a page of the API: it tells whether another
// follows.
const maxPageSize = 201

// ListMembers returns a page of the Tenant's Members, oldest first. A filter
// on an attribute the Tenant does not define, or of the wrong type, is
// refused with the errors of Attributes. The listing joins through
// memberships (docs/05 §3) and filters by the Tenant itself; in tenant scope
// (InTenantTx) row-level security also limits it to that Tenant.
func ListMembers(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, page MemberQuery) ([]Member, error) {
	if page.PageSize < 1 || page.PageSize > maxPageSize {
		return nil, fmt.Errorf("tenancy: page size must be 1–%d", maxPageSize)
	}
	filter, err := attributeFilter(ctx, dbgen.New(tx), tenantID, page.Attributes)
	if err != nil {
		return nil, err
	}
	return listMembers(ctx, tx, dbgen.ListMembersParams{
		TenantID: tenantID, After: page.After, PageSize: page.PageSize, Attributes: filter, RoleID: page.RoleID,
		Status:     dbgen.NullMembershipStatus{MembershipStatus: page.Status, Valid: page.Status != ""},
		Identifier: pgtype.Text{String: page.Identifier, Valid: page.Identifier != ""},
	})
}

// GetMember returns one Member of the Tenant by its Membership.
// ErrMembershipNotFound if the Tenant has none with that ID.
func GetMember(ctx context.Context, tx pgx.Tx, tenantID, membershipID uuid.UUID) (Member, error) {
	found, err := listMembers(ctx, tx, dbgen.ListMembersParams{
		TenantID: tenantID, ID: uuid.NullUUID{UUID: membershipID, Valid: true}, PageSize: 1, Attributes: []byte("{}"),
	})
	if err != nil {
		return Member{}, err
	}
	if len(found) == 0 {
		return Member{}, ErrMembershipNotFound
	}
	return found[0], nil
}

func listMembers(ctx context.Context, tx pgx.Tx, p dbgen.ListMembersParams) ([]Member, error) {
	q := dbgen.New(tx)
	rows, err := q.ListMembers(ctx, p)
	if err != nil {
		return nil, fmt.Errorf("tenancy: list members: %w", err)
	}
	out := make([]Member, len(rows))
	ids := make([]uuid.UUID, len(rows))
	for i, r := range rows {
		m := Member{Email: r.Email, Phone: r.Phone}
		if m.Membership, err = membershipFromRow(r.Membership); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(r.Profile, &m.Profile); err != nil {
			return nil, fmt.Errorf("tenancy: decode profile: %w", err)
		}
		if m.Status == MembershipPending {
			m.AccountID = uuid.Nil
		}
		out[i], ids[i] = m, m.ID
	}
	roles, err := rolesOf(ctx, q, p.TenantID, ids...)
	if err != nil {
		return nil, err
	}
	for i := range out {
		out[i].Roles = roles[out[i].ID]
	}
	return out, nil
}

// MemberChange is what UpdateMember changes.
type MemberChange struct {
	Version    int64            // the one the change is based on
	Status     MembershipStatus // MembershipActive or MembershipSuspended; "" to leave it
	Attributes Attributes       // as for UpdateAttributes
}

// UpdateMember changes a Member's Tenant Attributes and status in tx, scoped
// to the Tenant, all or nothing. Suspending goes through SuspendMember, so
// it revokes the Member's Grants in the Tenant. Making a suspended Member
// active again is audited and published as membership.updated; what was
// revoked stays revoked. ErrVersionConflict if the Membership is not at
// change.Version, ErrMembershipPending while it is pending, and the errors
// of UpdateAttributes.
func UpdateMember(ctx context.Context, tx pgx.Tx, tenantID, membershipID uuid.UUID, change MemberChange, by audit.Actor) error {
	q := dbgen.New(tx)
	m, err := lockedMembership(q.LockMembershipByID(ctx, dbgen.LockMembershipByIDParams{ID: membershipID, TenantID: tenantID}))
	switch {
	case err != nil:
		return err
	case m.Version != change.Version:
		return ErrVersionConflict
	case m.Status == MembershipPending:
		return ErrMembershipPending
	}
	// Locks are taken in the order all transactions take them: definitions,
	// Grants, audit chain. So the definitions are held before the status
	// changes, and the attributes, which are audited, change after it.
	if len(change.Attributes) > 0 {
		if _, err := heldDefinitions(ctx, q, tenantID); err != nil {
			return err
		}
	}
	switch change.Status {
	case "", m.Status:
	case MembershipSuspended:
		if _, err := SuspendMember(ctx, tx, tenantID, m.AccountID, by); err != nil {
			return err
		}
	case MembershipActive:
		if err := resumeMember(ctx, tx, m, by); err != nil {
			return err
		}
	default:
		return fmt.Errorf("tenancy: a member cannot be set to %q", change.Status)
	}
	if len(change.Attributes) == 0 {
		return nil
	}
	_, err = updateAttributes(ctx, tx, m, change.Attributes, false, by)
	return err
}

// resumeMember makes a suspended Membership, whose row tx has locked,
// active again.
func resumeMember(ctx context.Context, tx pgx.Tx, m Membership, by audit.Actor) error {
	if _, err := dbgen.New(tx).SetMembershipStatus(ctx, dbgen.SetMembershipStatusParams{
		Status: MembershipActive, TenantID: m.TenantID, AccountID: m.AccountID,
	}); err != nil {
		return fmt.Errorf("tenancy: activate membership: %w", err)
	}
	return membershipUpdated(ctx, tx, m, "status", string(MembershipActive), by)
}

// membershipUpdated audits and publishes membership.updated with what
// changed: the new status, or the keys in attributes_changed.
func membershipUpdated(ctx context.Context, tx pgx.Tx, m Membership, what string, value any, by audit.Actor) error {
	if _, err := audit.AppendBy(ctx, tx, by, audit.Event{
		TenantID: &m.TenantID, Action: "membership.updated", TargetType: "membership", TargetID: &m.ID,
		SubjectAccountID: &m.AccountID, Result: audit.Success, Details: map[string]any{what: value},
	}); err != nil {
		return fmt.Errorf("tenancy: %w", err)
	}
	if _, err := events.Publish(ctx, tx, events.Event{TenantID: &m.TenantID, Type: "membership.updated", Payload: map[string]any{
		"membership_id": m.ID, "account_id": m.AccountID, what: value,
	}}); err != nil {
		return fmt.Errorf("tenancy: %w", err)
	}
	return nil
}

// RemoveMemberByID is RemoveMember by the Membership's ID. A pending one
// goes with its Invitation.
func RemoveMemberByID(ctx context.Context, tx pgx.Tx, tenantID, membershipID uuid.UUID, by audit.Actor) error {
	m, err := lockedMembership(dbgen.New(tx).LockMembershipByID(ctx, dbgen.LockMembershipByIDParams{ID: membershipID, TenantID: tenantID}))
	if err != nil {
		return err
	}
	_, err = RemoveMember(ctx, tx, tenantID, m.AccountID, by)
	return err
}

// RevokeMemberGrants revokes a Member's Grants in the Tenant (docs/04 F10)
// inside tx, scoped to the Tenant, and returns how many. It waits for a code
// exchange that holds the Membership (HoldMembership), whose Grant it then
// revokes too. A pending Member has none, and nothing is audited: the record
// would name the Account.
func RevokeMemberGrants(ctx context.Context, tx pgx.Tx, tenantID, membershipID uuid.UUID, by audit.Actor) (int, error) {
	m, err := lockedMembership(dbgen.New(tx).LockMembershipByID(ctx, dbgen.LockMembershipByIDParams{ID: membershipID, TenantID: tenantID}))
	if err != nil || m.Status == MembershipPending {
		return 0, err
	}
	if err := revokeSessions(ctx, tx, m); err != nil {
		return 0, err
	}
	return session.RevokeInTenant(ctx, tx, tenantID, m.AccountID, by)
}

// revokeSessions ends the Member's sessions in the Tenant console.
func revokeSessions(ctx context.Context, tx pgx.Tx, m Membership) error {
	if err := dbgen.New(tx).RevokeMemberSessions(ctx, dbgen.RevokeMemberSessionsParams{ID: m.ID, TenantID: m.TenantID}); err != nil {
		return fmt.Errorf("tenancy: revoke member sessions: %w", err)
	}
	return nil
}

// HoldMembership keeps the Account's active Membership from being suspended
// or removed until tx, scoped to the Tenant, ends. ErrMembershipNotFound if
// there is none.
func HoldMembership(ctx context.Context, tx pgx.Tx, tenantID, accountID uuid.UUID) error {
	_, err := dbgen.New(tx).HoldMembership(ctx, dbgen.HoldMembershipParams{TenantID: tenantID, AccountID: accountID})
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrMembershipNotFound
	}
	if err != nil {
		return fmt.Errorf("tenancy: hold membership: %w", err)
	}
	return nil
}

// RolesChanged gives a Membership, whose row tx has locked, a new version:
// its Roles, which internal/clients keeps, are part of it.
func RolesChanged(ctx context.Context, tx pgx.Tx, tenantID, membershipID uuid.UUID) error {
	if err := dbgen.New(tx).TouchMembership(ctx, dbgen.TouchMembershipParams{ID: membershipID, TenantID: tenantID}); err != nil {
		return fmt.Errorf("tenancy: touch membership: %w", err)
	}
	return nil
}

// RolesRemoved gives every Member who has one of the Roles, but those in
// skip, a new version, before internal/clients deletes the Roles. It returns
// their Membership IDs.
func RolesRemoved(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, roles, skip []uuid.UUID) ([]uuid.UUID, error) {
	ids, err := dbgen.New(tx).TouchMembersWithRoles(ctx, dbgen.TouchMembersWithRolesParams{TenantID: tenantID, Roles: roles, Skip: append([]uuid.UUID{}, skip...)})
	if err != nil {
		return nil, fmt.Errorf("tenancy: touch members: %w", err)
	}
	return ids, nil
}

// AttributeFromText reads a value of a Tenant Attribute written as text, as
// in a query string: true or false for a bool, plain decimals for a number.
// Its errors are those of Attributes.
func AttributeFromText(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, key, text string) (any, error) {
	rows, err := dbgen.New(tx).ListAttributeDefs(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("tenancy: list attribute definitions: %w", err)
	}
	def, ok := definitionsByKey(rows)[key]
	if !ok {
		return nil, &AttributeError{Key: key, Reason: ErrUnknownAttribute}
	}
	var v any = text
	switch {
	case def.Type == AttributeNumber:
		v = json.Number(text)
	case def.Type == AttributeBool && (text == "true" || text == "false"):
		v = text == "true"
	}
	return def.accept(v)
}
