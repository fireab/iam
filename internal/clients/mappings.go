package clients

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/platform/db/dbgen"
	"github.com/fireab/iam/internal/tenancy"
	"github.com/fireab/iam/internal/token"
)

// Errors returned for Claim Mappings.
var (
	ErrInvalidMapping  = errors.New("clients: invalid claim mapping")
	ErrReservedClaim   = errors.New("clients: the claim name is reserved")
	ErrMappingNotFound = errors.New("clients: claim mapping not found")
	// ErrNotMappingOwner: a Tenant maps claims in its own Tenant only, a
	// Tenant Client's mappings name its owner, and those for every Tenant
	// are set for Platform Clients in platform scope.
	ErrNotMappingOwner = errors.New("clients: claim mapping cannot be set in this scope")
)

// ClaimSource says where a mapped claim's value comes from.
type ClaimSource = dbgen.ClaimSource

// The claim sources.
const (
	SourceProfile     ClaimSource = dbgen.ClaimSourceProfile     // SourceKey: a profile field (ProfileScope)
	SourceAttribute   ClaimSource = dbgen.ClaimSourceAttribute   // SourceKey: a Tenant Attribute's key
	SourceRoles       ClaimSource = dbgen.ClaimSourceRoles       // the Member's Roles for the Client
	SourcePermissions ClaimSource = dbgen.ClaimSourcePermissions // the Permissions they bundle
	SourceStatic      ClaimSource = dbgen.ClaimSourceStatic      // StaticValue
)

// ClaimMapping puts one claim into a Client's tokens or userinfo while
// RequiredScope is granted.
type ClaimMapping struct {
	Claim         string
	Source        ClaimSource
	SourceKey     string
	StaticValue   json.RawMessage
	RequiredScope string
	InIDToken     bool
	InAccessToken bool
	InUserinfo    bool
}

// profileScopes are the profile fields, which are also standard claims, and
// the standard scope of each (docs/03 §6).
var profileScopes = map[string]string{
	"name": "profile", "given_name": "profile", "family_name": "profile", "locale": "profile",
	"picture": "profile", "updated_at": "profile",
	"email": "email", "email_verified": "email",
	"phone_number": "phone", "phone_number_verified": "phone",
}

// ProfileScope is the standard scope that releases a profile field, "" for
// anything else.
func ProfileScope(field string) string { return profileScopes[field] }

const maxStaticValue = 1024 // bytes: it goes into every token

func (m ClaimMapping) validate() error {
	invalid := func(format string, args ...any) error {
		return fmt.Errorf("%w: %s", ErrInvalidMapping, fmt.Sprintf(format, args...))
	}
	if !scopePattern.MatchString(m.Claim) {
		return invalid("claim name must be 1-128 printable ASCII characters without spaces, quotes or backslashes")
	}
	if token.ReservedClaim(m.Claim) {
		return fmt.Errorf("%w: %s", ErrReservedClaim, m.Claim)
	}
	if !scopePattern.MatchString(m.RequiredScope) {
		return invalid("%s: required scope is missing or malformed", m.Claim)
	}
	if (m.StaticValue != nil) != (m.Source == SourceStatic) {
		return invalid("%s: a static value goes with the static source, and only there", m.Claim)
	}
	if hasKey := m.Source == SourceProfile || m.Source == SourceAttribute; !hasKey && m.SourceKey != "" {
		return invalid("%s: source %s takes no key", m.Claim, m.Source)
	}
	// A standard claim always means what OIDC says: a Client that trusts
	// email or permissions must not get a Tenant's own text there.
	// Compared without case, as many JSON decoders do.
	switch standard := strings.ToLower(m.Claim); {
	case ProfileScope(standard) != "" && (m.Source != SourceProfile || m.SourceKey != m.Claim),
		standard == "roles" && (m.Source != SourceRoles || m.Claim != standard),
		standard == "permissions" && (m.Source != SourcePermissions || m.Claim != standard):
		return invalid("%s: a standard claim can only come from its own source", m.Claim)
	}
	switch m.Source {
	case SourceProfile:
		// The Account's profile is not the Tenant's: no mapping releases it
		// behind another scope than the one the user was asked for.
		scope := ProfileScope(m.SourceKey)
		if scope == "" {
			return invalid("%s: unknown profile field %q", m.Claim, m.SourceKey)
		}
		if m.RequiredScope != scope {
			return invalid("%s: profile field %s needs the scope %s", m.Claim, m.SourceKey, scope)
		}
	case SourceAttribute:
		if !tenancy.ValidAttributeKey(m.SourceKey) {
			return invalid("%s: malformed attribute key", m.Claim)
		}
	case SourceStatic:
		if len(m.StaticValue) > maxStaticValue || !json.Valid(m.StaticValue) || bytes.Equal(bytes.TrimSpace(m.StaticValue), []byte("null")) {
			return invalid("%s: static value must be JSON, not null, of at most %d bytes", m.Claim, maxStaticValue)
		}
	case SourceRoles, SourcePermissions:
	default:
		return invalid("%s: unknown source", m.Claim)
	}
	return nil
}

// SetClaimMapping adds the Client's mapping of m.Claim or replaces it, and
// audits the change; the same mapping changes nothing. tenantID nil means
// every Tenant; a Tenant's own mapping replaces that one entirely in the
// Tenant (one that is in no token hides the claim there). It returns
// ErrInvalidMapping, ErrReservedClaim or ErrNotMappingOwner. Tokens follow
// at the next refresh, userinfo at once.
func SetClaimMapping(ctx context.Context, tx pgx.Tx, c Client, tenantID *uuid.UUID, m ClaimMapping, by audit.Actor) error {
	if err := m.validate(); err != nil {
		return err
	}
	q := dbgen.New(tx)
	if err := ownsMapping(ctx, q, c, tenantID); err != nil {
		return err
	}
	n, err := q.UpsertClaimMapping(ctx, dbgen.UpsertClaimMappingParams{
		ID: newID(), ClientID: c.ID, TenantID: nullUUID(tenantID), ClaimName: m.Claim,
		Source: m.Source, SourceKey: nullText(m.SourceKey), StaticValue: m.StaticValue, RequiredScope: m.RequiredScope,
		InIDToken: m.InIDToken, InAccessToken: m.InAccessToken, InUserinfo: m.InUserinfo,
	})
	if err != nil {
		return fmt.Errorf("clients: set claim mapping: %w", err)
	}
	if n == 0 {
		return nil
	}
	details := map[string]any{
		"claim": m.Claim, "source": string(m.Source), "required_scope": m.RequiredScope,
		"in_id_token": m.InIDToken, "in_access_token": m.InAccessToken, "in_userinfo": m.InUserinfo,
	}
	if m.SourceKey != "" {
		details["source_key"] = m.SourceKey
	}
	if m.StaticValue != nil {
		details["static_value"] = string(m.StaticValue)
	}
	return recordIn(ctx, tx, by, tenantID, c, "claim_mapping.set", details, false)
}

// RemoveClaimMapping removes the mapping SetClaimMapping set for the same
// tenantID and audits it, or returns ErrMappingNotFound.
func RemoveClaimMapping(ctx context.Context, tx pgx.Tx, c Client, tenantID *uuid.UUID, claim string, by audit.Actor) error {
	q := dbgen.New(tx)
	if err := ownsMapping(ctx, q, c, tenantID); err != nil {
		return err
	}
	n, err := q.DeleteClaimMapping(ctx, dbgen.DeleteClaimMappingParams{ClientID: c.ID, TenantID: nullUUID(tenantID), ClaimName: claim})
	if err != nil {
		return fmt.Errorf("clients: remove claim mapping: %w", err)
	}
	if n == 0 {
		return ErrMappingNotFound
	}
	return recordIn(ctx, tx, by, tenantID, c, "claim_mapping.removed", map[string]any{"claim": claim}, false)
}

// EffectiveClaimMappings returns the Client's mappings in the Tenant, by
// claim: the Tenant's own, else the one for every Tenant. tx is
// account-scoped (the token path) or scoped to the Tenant.
func EffectiveClaimMappings(ctx context.Context, tx pgx.Tx, clientID, tenantID uuid.UUID) ([]ClaimMapping, error) {
	rows, err := dbgen.New(tx).EffectiveClaimMappings(ctx, dbgen.EffectiveClaimMappingsParams{ClientID: clientID, TenantID: tenantID})
	if err != nil {
		return nil, fmt.Errorf("clients: claim mappings: %w", err)
	}
	out := make([]ClaimMapping, len(rows))
	for i, r := range rows {
		out[i] = ClaimMapping{
			Claim: r.ClaimName, Source: r.Source, SourceKey: r.SourceKey.String, StaticValue: r.StaticValue,
			RequiredScope: r.RequiredScope, InIDToken: r.InIDToken, InAccessToken: r.InAccessToken, InUserinfo: r.InUserinfo,
		}
	}
	return out, nil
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

// ownsMapping gives the refusals of row-level security and the table's
// trigger one error.
func ownsMapping(ctx context.Context, q *dbgen.Queries, c Client, tenantID *uuid.UUID) error {
	sc, err := q.CurrentScope(ctx)
	if err != nil {
		return fmt.Errorf("clients: read scope: %w", err)
	}
	inScope := sc.Scope == "platform" || (sc.Scope == "tenant" && tenantID != nil && sc.TenantID == tenantID.String())
	ownClient := c.IsPlatform() || (tenantID != nil && *tenantID == *c.OwnerTenantID)
	if !inScope || !ownClient {
		return ErrNotMappingOwner
	}
	return nil
}
