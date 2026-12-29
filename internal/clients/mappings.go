package clients

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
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

// profileScopes are the Global Profile fields, which are also standard claims, and
// the standard scope of each (docs/03 §6).
var profileScopes = map[string]string{
	"name": "profile", "given_name": "profile", "family_name": "profile", "locale": "profile",
	"picture": "profile", "updated_at": "profile",
	"email": "email", "email_verified": "email",
	"phone_number": "phone", "phone_number_verified": "phone",
}

// ProfileScope is the standard scope that releases a Global Profile field, "" for
// anything else.
func ProfileScope(field string) string { return profileScopes[field] }

// StandardScopes are the IAM's own scopes for Clients that sign Accounts in
// (docs/03 §6). Any other scope is a Permission.
var StandardScopes = []string{
	"openid", "profile", "email", "phone", "offline_access", ScopeRoles, ScopeTenantAttributes,
}

const (
	// ScopeRoles puts the Member's roles and permissions for the audience
	// in the access token.
	ScopeRoles = "roles"
	// ScopeTenantAttributes is the usual gate for mapped Tenant Attributes.
	ScopeTenantAttributes = "tenant:attributes"
)

// IsStandardScope reports whether the scope is one of StandardScopes.
func IsStandardScope(scope string) bool { return slices.Contains(StandardScopes, scope) }

// unmappableClaims are the standard claims (OIDC Core §5.1) the IAM has no
// value for.
var unmappableClaims = []string{
	"preferred_username", "nickname", "middle_name", "profile", "website", "gender", "birthdate", "zoneinfo", "address",
}

const maxStaticValue = 1024 // bytes: it goes into every token

// maxMappings bounds one Client's mappings in one Tenant.
const maxMappings = 100

// invalidMapping says what is wrong with one member of a mapping.
func invalidMapping(member, format string, args ...any) error {
	return &FieldError{Path: member, Message: fmt.Sprintf(format, args...), reason: ErrInvalidMapping}
}

func (m ClaimMapping) validate() error {
	invalid := invalidMapping
	if !scopePattern.MatchString(m.Claim) {
		return invalid("claim", "must be 1-128 printable ASCII characters without spaces, quotes or backslashes")
	}
	if token.ReservedClaim(m.Claim) {
		return &FieldError{Path: "claim", Message: "is a claim the IAM sets itself", reason: ErrReservedClaim}
	}
	if !scopePattern.MatchString(m.RequiredScope) {
		return invalid("required_scope", "is missing or malformed")
	}
	if (m.StaticValue != nil) != (m.Source == SourceStatic) {
		return invalid("static_value", "goes with the static source, and only there")
	}
	if hasKey := m.Source == SourceProfile || m.Source == SourceAttribute; !hasKey && m.SourceKey != "" {
		return invalid("source_key", "is for the profile and attribute sources only")
	}
	// A standard claim always means what OIDC says: a Client that trusts
	// email or permissions must not get a Tenant's own text there.
	// Compared without case, as many JSON decoders do.
	switch standard := strings.ToLower(m.Claim); {
	case slices.Contains(unmappableClaims, standard),
		ProfileScope(standard) != "" && (m.Source != SourceProfile || m.SourceKey != m.Claim),
		standard == "roles" && (m.Source != SourceRoles || m.Claim != standard),
		standard == "permissions" && (m.Source != SourcePermissions || m.Claim != standard):
		return invalid("claim", "is a standard claim, which can only come from its own source")
	}
	switch m.Source {
	case SourceProfile:
		// The Account's profile is not the Tenant's: no mapping releases it
		// behind another scope than its own.
		scope := ProfileScope(m.SourceKey)
		if scope == "" {
			return invalid("source_key", "is not a profile field")
		}
		if m.RequiredScope != scope {
			return invalid("required_scope", "must be %s for this profile field", scope)
		}
	case SourceAttribute:
		if !tenancy.ValidAttributeKey(m.SourceKey) {
			return invalid("source_key", "is not an attribute key")
		}
	case SourceStatic:
		if _, err := plainJSON(m.StaticValue); err != nil {
			return invalid("static_value", "is refused: %v", err)
		}
	case SourceRoles, SourcePermissions:
	default:
		return invalid("source", "must be profile, attribute, roles, permissions or static")
	}
	return nil
}

// plainJSON returns a static value in the form that is stored: JSON that
// PostgreSQL and every token library take as it is.
func plainJSON(raw json.RawMessage) (json.RawMessage, error) {
	if len(raw) > maxStaticValue {
		return nil, fmt.Errorf("longer than %d bytes", maxStaticValue)
	}
	if !json.Valid(raw) {
		return nil, errors.New("not JSON")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, errors.New("not JSON")
	}
	if v == nil {
		return nil, errors.New("null is no value")
	}
	if err := checkPlain(v); err != nil {
		return nil, err
	}
	return json.Marshal(v)
}

// checkPlain refuses what jsonb cannot store (U+0000) or writes out in full
// (1e400 becomes 401 digits, which no float64 holds).
func checkPlain(v any) error {
	switch v := v.(type) {
	case string:
		if strings.ContainsRune(v, 0) {
			return errors.New("U+0000 is not allowed")
		}
	case json.Number:
		if !tenancy.PlainNumber(v) {
			return errors.New("numbers must be plain decimals of at most 40 characters")
		}
	case []any:
		for _, e := range v {
			if err := checkPlain(e); err != nil {
				return err
			}
		}
	case map[string]any:
		for k, e := range v {
			if err := errors.Join(checkPlain(k), checkPlain(e)); err != nil {
				return err
			}
		}
	}
	return nil
}

// SetClaimMapping adds the Client's mapping of m.Claim or replaces it, and
// audits the change; the same mapping changes nothing. tenantID nil means
// every Tenant; a Tenant's own mapping replaces that one entirely in the
// Tenant (one that goes nowhere takes the mapped claim away there). It returns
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
	// The gate must be a scope whose meaning is known: a Tenant cannot bring
	// a scope into its tokens that another API takes for a Permission.
	if !IsStandardScope(m.RequiredScope) {
		declared, err := DeclaredPermissions(ctx, tx, c.ID, []string{m.RequiredScope})
		if err != nil {
			return err
		}
		if len(declared) == 0 {
			return invalidMapping("required_scope", "is neither a standard scope nor a Permission of the Client")
		}
	}
	if m.StaticValue != nil {
		var err error
		if m.StaticValue, err = plainJSON(m.StaticValue); err != nil {
			return invalidMapping("static_value", "is refused: %v", err)
		}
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
	return mappings(rows), nil
}

func mappings(rows []dbgen.ClaimMapping) []ClaimMapping {
	out := make([]ClaimMapping, len(rows))
	for i, r := range rows {
		out[i] = ClaimMapping{
			Claim: r.ClaimName, Source: r.Source, SourceKey: r.SourceKey.String, StaticValue: r.StaticValue,
			RequiredScope: r.RequiredScope, InIDToken: r.InIDToken, InAccessToken: r.InAccessToken, InUserinfo: r.InUserinfo,
		}
	}
	return out
}

// TenantClaimMappings returns the mappings the Tenant itself set for the
// Client, by claim: for a Platform Client without those for every Tenant.
func TenantClaimMappings(ctx context.Context, tx pgx.Tx, tenantID, clientID uuid.UUID) ([]ClaimMapping, error) {
	rows, err := dbgen.New(tx).ListTenantClaimMappings(ctx, dbgen.ListTenantClaimMappingsParams{ClientID: clientID, TenantID: tenantID})
	if err != nil {
		return nil, fmt.Errorf("clients: tenant claim mappings: %w", err)
	}
	return mappings(rows), nil
}

// LockClaimMappings is TenantClaimMappings for a change: until tx ends
// nobody else replaces them.
func LockClaimMappings(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, c Client) ([]ClaimMapping, error) {
	var err error
	if c.IsPlatform() { // its row is every Tenant's
		err = dbgen.New(tx).LockClaimMappings(ctx, "claim_mappings:"+tenantID.String()+":"+c.ID.String())
	} else {
		_, err = LockOwn(ctx, tx, tenantID, c.ID)
	}
	if err != nil {
		return nil, fmt.Errorf("clients: lock claim mappings: %w", err)
	}
	return TenantClaimMappings(ctx, tx, tenantID, c.ID)
}

// ReplaceClaimMappings makes want the Client's mappings in the Tenant
// instead of have, which LockClaimMappings returned. Each claim that changes
// is audited. A refusal is a *ValidationError with paths like "0/claim".
func ReplaceClaimMappings(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, c Client, have, want []ClaimMapping, by audit.Actor) error {
	bad := &ValidationError{}
	if len(want) > maxMappings {
		bad.add("", "must have at most %d items", maxMappings)
		return bad
	}
	claims := map[string]bool{}
	for i, m := range want {
		if claims[m.Claim] {
			bad.addErr(fmt.Sprintf("%d/claim", i), "is in the list twice", ErrInvalidMapping)
			continue
		}
		claims[m.Claim] = true
		err := SetClaimMapping(ctx, tx, c, &tenantID, m, by)
		var f *FieldError
		if errors.As(err, &f) {
			bad.addErr(fmt.Sprintf("%d/%s", i, f.Path), f.Message, f.reason)
			continue
		}
		if err != nil {
			return err
		}
	}
	if err := bad.err(); err != nil {
		return err
	}
	for _, m := range have {
		if claims[m.Claim] {
			continue
		}
		if err := RemoveClaimMapping(ctx, tx, c, &tenantID, m.Claim, by); err != nil {
			return err
		}
	}
	return nil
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
