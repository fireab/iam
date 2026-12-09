package tenancy

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/platform/db/dbgen"
)

// Outcome is the result of Active Tenant resolution.
type Outcome int

// Resolution outcomes (docs/03 §5).
const (
	// Denied: no eligible Tenant, or the requested one is not eligible.
	// The caller answers access_denied without saying which Tenants exist.
	Denied Outcome = iota
	// Resolved: Resolution.Tenant is the Active Tenant.
	Resolved
	// ChooserNeeded: several eligible Tenants and nothing picks one; the
	// tenant chooser asks the user (F4).
	ChooserNeeded
)

// Via records which step of the order resolved the Tenant (audited).
type Via string

// The resolution steps (docs/03 §5).
const (
	ViaClientOwner  Via = "client_owner"  // 1. the Tenant Client's owner
	ViaTenantParam  Via = "tenant_param"  // 2. the tenant parameter
	ViaLastUsed     Via = "last_used"     // 3. the last-used Tenant
	ViaOnlyEligible Via = "only_eligible" // 4. the one eligible Tenant (no chooser)
	ViaChooser      Via = "chooser"       // 4. picked by the user in the tenant chooser (F4)
)

// Choice is what Active Tenant resolution decides from.
type Choice struct {
	// OwnerTenantID is set for a Tenant Client: its logins always run in
	// that Tenant.
	OwnerTenantID *uuid.UUID
	// Hint is the authorization request's tenant parameter, if any.
	Hint TenantHint
	// LastUsed is the Tenant the Account last signed in to with this
	// Client (LastUsedTenant; uuid.Nil if none).
	LastUsed uuid.UUID
	// SelectAccount (prompt=select_account) asks to choose again, so the
	// last-used Tenant is not taken.
	SelectAccount bool
	// Eligible are the Tenants the Account may enter with this Client
	// (EligibleTenants).
	Eligible []Tenant
}

// Resolution is the decision.
type Resolution struct {
	Outcome Outcome
	Tenant  Tenant // set when Resolved
	Via     Via    // set when Resolved
}

// Resolve applies the Active Tenant order (docs/03 §5) to an Account's
// eligible Tenants:
//  1. Tenant Client: the Tenant that owns it (a tenant parameter must name
//     that same Tenant)
//  2. tenant parameter: must name an eligible Tenant, else Denied; a
//     foreign, unknown or suspended Tenant all look the same
//  3. the last-used Tenant, if still eligible (not on prompt=select_account)
//  4. the one eligible Tenant; several: ChooserNeeded; none: Denied
func Resolve(c Choice) Resolution {
	find := func(match func(Tenant) bool) (Tenant, bool) {
		for _, t := range c.Eligible {
			if match(t) {
				return t, true
			}
		}
		return Tenant{}, false
	}
	if c.OwnerTenantID != nil {
		owner, ok := find(func(t Tenant) bool { return t.ID == *c.OwnerTenantID })
		if !ok || (!c.Hint.IsZero() && !c.Hint.Matches(owner)) {
			return Resolution{Outcome: Denied}
		}
		return Resolution{Outcome: Resolved, Tenant: owner, Via: ViaClientOwner}
	}
	if !c.Hint.IsZero() {
		if t, ok := find(c.Hint.Matches); ok {
			return Resolution{Outcome: Resolved, Tenant: t, Via: ViaTenantParam}
		}
		return Resolution{Outcome: Denied}
	}
	if c.LastUsed != uuid.Nil && !c.SelectAccount {
		if t, ok := find(func(t Tenant) bool { return t.ID == c.LastUsed }); ok {
			return Resolution{Outcome: Resolved, Tenant: t, Via: ViaLastUsed}
		}
	}
	switch len(c.Eligible) {
	case 0:
		return Resolution{Outcome: Denied}
	case 1:
		return Resolution{Outcome: Resolved, Tenant: c.Eligible[0], Via: ViaOnlyEligible}
	}
	return Resolution{Outcome: ChooserNeeded}
}

// TenantHint is a tenant parameter: a Tenant slug, its ID, or its
// tenant_id claim value (ten_<uuid>, docs/03 §7).
type TenantHint struct {
	slug string
	id   uuid.UUID
}

// ErrMalformedHint is returned for a tenant parameter that cannot name any
// Tenant. It depends only on the value's shape, never on what exists.
var ErrMalformedHint = errors.New("tenancy: tenant must be a tenant slug or ID")

// tenantClaimPrefix starts a tenant_id claim value (token.TenantClaim).
const tenantClaimPrefix = "ten_"

var uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// ParseTenantHint reads a tenant parameter; "" is no hint.
func ParseTenantHint(s string) (TenantHint, error) {
	switch {
	case s == "":
		return TenantHint{}, nil
	case uuidPattern.MatchString(strings.TrimPrefix(s, tenantClaimPrefix)):
		id, err := uuid.Parse(strings.TrimPrefix(s, tenantClaimPrefix))
		if err != nil || id == uuid.Nil {
			return TenantHint{}, ErrMalformedHint
		}
		return TenantHint{id: id}, nil
	case slugPattern.MatchString(s):
		return TenantHint{slug: s}, nil
	}
	return TenantHint{}, ErrMalformedHint
}

// IsZero reports whether there is no hint.
func (h TenantHint) IsZero() bool { return h.slug == "" && h.id == uuid.Nil }

// Matches reports whether the hint names the Tenant.
func (h TenantHint) Matches(t Tenant) bool {
	if h.id != uuid.Nil {
		return t.ID == h.id
	}
	return h.slug != "" && t.Slug == h.slug
}

// String returns the hint in its canonical form (slug or ID), "" if none.
func (h TenantHint) String() string {
	if h.id != uuid.Nil {
		return h.id.String()
	}
	return h.slug
}

// EligibleTenants returns the Tenants the Account may enter with a Client
// (docs/03 §5): an active Membership in an active Tenant, which owns the
// Client (Tenant Client, ownerTenantID set) or has it enabled (Platform
// Client). tx is account-scoped.
func EligibleTenants(ctx context.Context, tx pgx.Tx, accountID, clientID uuid.UUID, ownerTenantID *uuid.UUID) ([]Tenant, error) {
	rows, err := dbgen.New(tx).ListEligibleTenants(ctx, dbgen.ListEligibleTenantsParams{
		AccountID: accountID, ClientID: clientID, OwnerTenantID: nullUUID(ownerTenantID),
	})
	if err != nil {
		return nil, fmt.Errorf("tenancy: eligible tenants: %w", err)
	}
	out := make([]Tenant, len(rows))
	for i, r := range rows {
		out[i] = Tenant{ID: r.ID, Slug: r.Slug, Name: r.Name}
	}
	return out, nil
}

// SetLastUsedTenant remembers the Tenant a login with the Client resolved
// to. Only logins write it, never refreshes, so background token activity
// cannot outvote the user's last choice. tx is account-scoped.
func SetLastUsedTenant(ctx context.Context, tx pgx.Tx, accountID, clientID, tenantID uuid.UUID) error {
	if err := dbgen.New(tx).SetLastUsedTenant(ctx, dbgen.SetLastUsedTenantParams{AccountID: accountID, ClientID: clientID, TenantID: tenantID}); err != nil {
		return fmt.Errorf("tenancy: set last used tenant: %w", err)
	}
	return nil
}

// LastUsedTenant returns the Tenant the Account last signed in to with the
// Client, or uuid.Nil. Whether it is still eligible is Resolve's business.
// tx is account-scoped.
func LastUsedTenant(ctx context.Context, tx pgx.Tx, accountID, clientID uuid.UUID) (uuid.UUID, error) {
	id, err := dbgen.New(tx).LastUsedTenant(ctx, dbgen.LastUsedTenantParams{AccountID: accountID, ClientID: clientID})
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, nil
	}
	if err != nil {
		return uuid.Nil, fmt.Errorf("tenancy: last used tenant: %w", err)
	}
	return id, nil
}
