package clients

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/platform/db/dbgen"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/tenancy"
)

// ListOwn lists a page of the Clients the Tenant owns, by ID. An empty type
// means every type.
func ListOwn(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, typ Type, after uuid.UUID, limit int32) ([]Client, error) {
	q := dbgen.New(tx)
	rows, err := q.ListTenantClients(ctx, dbgen.ListTenantClientsParams{
		TenantID: tenantID, After: after, PageSize: limit, Type: dbgen.NullClientType{ClientType: typ, Valid: typ != ""},
	})
	if err != nil {
		return nil, fmt.Errorf("clients: list: %w", err)
	}
	if len(rows) == 0 {
		return nil, nil
	}
	return loadAll(ctx, q, rows)
}

// GetOwn returns a Client the Tenant owns. Any other is ErrNotFound.
func GetOwn(ctx context.Context, tx pgx.Tx, tenantID, id uuid.UUID) (Client, error) {
	c, err := LookupByID(ctx, tx, id)
	if err == nil && (c.IsPlatform() || !c.VisibleIn(tenantID)) {
		return Client{}, ErrNotFound
	}
	return c, err
}

// LockOwn is GetOwn for a change: until tx ends nobody else changes the
// Client, its Roles or its Permissions. Take it before any other lock.
func LockOwn(ctx context.Context, tx pgx.Tx, tenantID, id uuid.UUID) (Client, error) {
	q := dbgen.New(tx)
	row, err := q.LockTenantClient(ctx, dbgen.LockTenantClientParams{ID: id, TenantID: tenantID})
	if err != nil {
		return Client{}, dbErr("lock", err)
	}
	return load(ctx, q, row)
}

// ListPlatform lists a page of the Platform Clients, by ID, disabled ones
// included. tx is platform-scoped.
func ListPlatform(ctx context.Context, tx pgx.Tx, after uuid.UUID, limit int32) ([]Client, error) {
	q := dbgen.New(tx)
	rows, err := q.ListClientsOfPlatform(ctx, dbgen.ListClientsOfPlatformParams{After: after, PageSize: limit})
	if err != nil {
		return nil, fmt.Errorf("clients: list platform clients: %w", err)
	}
	if len(rows) == 0 {
		return nil, nil
	}
	return loadAll(ctx, q, rows)
}

// Lock is LockOwn for a Client of any owner. tx is platform-scoped.
func Lock(ctx context.Context, tx pgx.Tx, id uuid.UUID) (Client, error) {
	q := dbgen.New(tx)
	row, err := q.LockClient(ctx, id)
	if err != nil {
		return Client{}, dbErr("lock", err)
	}
	return load(ctx, q, row)
}

// UsedBy lists the Tenants a Client matters to: its owner, or those a
// Platform Client is enabled for. tx is platform-scoped.
func UsedBy(ctx context.Context, tx pgx.Tx, c Client) ([]uuid.UUID, error) {
	if !c.IsPlatform() {
		return []uuid.UUID{*c.OwnerTenantID}, nil
	}
	ids, err := dbgen.New(tx).ListTenantsUsingClient(ctx, c.ID)
	if err != nil {
		return nil, fmt.Errorf("clients: list tenants: %w", err)
	}
	return ids, nil
}

// Change is what Update changes of a Client; nil leaves a setting as it is.
type Change struct {
	Name                   *string
	RedirectURIs           *[]string
	PostLogoutRedirectURIs *[]string
	AllowedScopes          *[]string
	BackchannelLogoutURI   *string // empty: none
	IntrospectionEnabled   *bool
	Keys                   *[]json.RawMessage // replaces them all
	Service                *ServiceSettings
	Enabled                *bool
	// PKCEOptional and FirstParty are for a Platform Admin to change.
	PKCEOptional *bool
	FirstParty   *bool
}

// Update changes a Client that tx has locked (LockOwn). The result must be
// valid as a whole (*ValidationError). It writes client.updated with the
// names of what changed, and client.enabled or client.disabled; disabling
// revokes the Client's Grants. What is already so changes nothing.
func Update(ctx context.Context, tx pgx.Tx, c Client, ch Change, by audit.Actor) (Client, error) {
	in, err := c.settings()
	if err != nil {
		return Client{}, err
	}
	set(&in.Name, ch.Name)
	set(&in.RedirectURIs, ch.RedirectURIs)
	set(&in.PostLogoutRedirectURIs, ch.PostLogoutRedirectURIs)
	set(&in.AllowedScopes, ch.AllowedScopes)
	set(&in.BackchannelLogoutURI, ch.BackchannelLogoutURI)
	set(&in.IntrospectionEnabled, ch.IntrospectionEnabled)
	set(&in.Keys, ch.Keys)
	set(&in.PKCEOptional, ch.PKCEOptional)
	set(&in.FirstParty, ch.FirstParty)
	if ch.Service != nil {
		in.Service = ch.Service
	}
	enabled := c.Enabled
	set(&enabled, ch.Enabled)
	keys, err := in.normalizeAndValidate()
	if err != nil {
		return Client{}, err
	}

	q := dbgen.New(tx)
	changed := []string{}
	did := func(name string, differs bool) bool {
		if differs {
			changed = append(changed, name)
		}
		return differs
	}
	if did("redirect_uris", !sameSet(c.RedirectURIs, in.RedirectURIs)) {
		if err := q.DeleteClientRedirectURIs(ctx, c.ID); err != nil {
			return Client{}, fmt.Errorf("clients: delete redirect URIs: %w", err)
		}
		if err := insertRedirectURIs(ctx, q, c.ID, in.RedirectURIs); err != nil {
			return Client{}, err
		}
	}
	if did("keys", !sameSet(keyTexts(c.Keys.Keys), keyTexts(keys))) {
		if err := q.DeleteClientJWKs(ctx, c.ID); err != nil {
			return Client{}, fmt.Errorf("clients: delete keys: %w", err)
		}
		if err := insertKeys(ctx, q, c.ID, keys); err != nil {
			return Client{}, err
		}
	}
	if s := in.Service; s != nil && did("service", !sameSet(c.Service.APIScopes, s.APIScopes) ||
		(c.Service.OnboardingMethods == nil) != (s.OnboardingMethods == nil) || !sameSet(c.Service.OnboardingMethods, s.OnboardingMethods)) {
		if err := q.UpdateServiceClientSettings(ctx, dbgen.UpdateServiceClientSettingsParams{
			ClientID: c.ID, ApiScopes: s.APIScopes, OnboardingMethods: s.OnboardingMethods,
		}); err != nil {
			return Client{}, fmt.Errorf("clients: update service settings: %w", err)
		}
	}
	row := []bool{
		did("name", c.Name != in.Name),
		did("post_logout_redirect_uris", !sameSet(c.PostLogoutRedirectURIs, in.PostLogoutRedirectURIs)),
		did("allowed_scopes", !sameSet(c.AllowedScopes, in.AllowedScopes)),
		did("backchannel_logout_uri", c.BackchannelLogoutURI != in.BackchannelLogoutURI),
		did("introspection_enabled", c.IntrospectionEnabled != in.IntrospectionEnabled),
		did("pkce_optional", c.PKCEOptional != in.PKCEOptional),
		did("first_party", c.FirstParty != in.FirstParty),
	}
	if len(changed) == 0 && enabled == c.Enabled {
		return c, nil
	}
	if slices.Contains(row, true) || enabled != c.Enabled {
		if err := q.UpdateClient(ctx, dbgen.UpdateClientParams{
			ID: c.ID, Name: in.Name, PostLogoutRedirectUris: nonNil(in.PostLogoutRedirectURIs), AllowedScopes: nonNil(in.AllowedScopes),
			BackchannelLogoutUri: nullText(in.BackchannelLogoutURI), IntrospectionEnabled: in.IntrospectionEnabled, Enabled: enabled,
			PkceOptional: in.PKCEOptional, FirstParty: in.FirstParty,
		}); err != nil {
			return Client{}, fmt.Errorf("clients: update: %w", err)
		}
	}
	updated, err := LookupByID(ctx, tx, c.ID) // the version is a trigger's
	if err != nil {
		return Client{}, err
	}
	// The Grants come before anything audited (docs/04 F10).
	var revoked int
	if c.Enabled && !enabled {
		if revoked, err = revokeGrants(ctx, tx, c); err != nil {
			return Client{}, err
		}
	}
	if len(changed) > 0 {
		if err := record(ctx, tx, by, updated, "client.updated", map[string]any{"changed": changed}); err != nil {
			return Client{}, err
		}
	}
	switch {
	case enabled && !c.Enabled:
		err = recordIn(ctx, tx, by, c.OwnerTenantID, updated, actionEnabled, nil, false)
	case !enabled && c.Enabled:
		err = record(ctx, tx, by, updated, actionDisabled, map[string]any{"grants_revoked": revoked})
	}
	return updated, err
}

// Delete removes a Client that tx has locked (LockOwn) with all it has: its
// Grants are revoked, and its Roles taken from every Member. It writes
// client.deleted.
func Delete(ctx context.Context, tx pgx.Tx, c Client, by audit.Actor) error {
	if c.IsPlatform() {
		return ErrNotFound
	}
	q := dbgen.New(tx)
	roles, err := q.ListRoleIDs(ctx, c.ID)
	if err != nil {
		return fmt.Errorf("clients: list roles: %w", err)
	}
	members, err := unassignEverywhere(ctx, tx, *c.OwnerTenantID, roles)
	if err != nil {
		return err
	}
	revoked, err := revokeGrants(ctx, tx, c)
	if err != nil {
		return err
	}
	// Before the audit chain: whoever holds a row that goes with the Client
	// may be waiting for the chain.
	if _, err := q.DeleteClient(ctx, c.ID); err != nil {
		return fmt.Errorf("clients: delete: %w", err)
	}
	return record(ctx, tx, by, c, "client.deleted", map[string]any{
		"name": c.Name, "type": string(c.Type), "grants_revoked": revoked, "roles": len(roles), "members": members,
	})
}

// revokeGrants revokes the Client's Grants: those of a Platform Client in
// every Tenant, for which tx must be platform-scoped.
func revokeGrants(ctx context.Context, tx pgx.Tx, c Client) (int, error) {
	var tenants []uuid.UUID
	if c.IsPlatform() {
		var err error
		if tenants, err = dbgen.New(tx).ListTenantsWithGrants(ctx, c.ID); err != nil {
			return 0, fmt.Errorf("clients: list tenants with grants: %w", err)
		}
	} else {
		tenants = []uuid.UUID{*c.OwnerTenantID}
	}
	n := 0
	for _, t := range tenants {
		ids, err := session.RevokeClientGrants(ctx, tx, t, c.ID, c.ClientID, session.ReasonClientDisabled)
		if err != nil {
			return 0, err
		}
		n += len(ids)
	}
	return n, nil
}

// unassignEverywhere gives every Member with one of these Roles a new
// version and takes the Roles' rows, which the caller then deletes, so
// nobody is given one meanwhile. It returns how many Members had one.
func unassignEverywhere(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, roles []uuid.UUID) (int, error) {
	if len(roles) == 0 {
		return 0, nil
	}
	// Memberships are locked before Roles, as in AssignRole. Whoever was
	// given one of the Roles before their rows were ours is found the second
	// time.
	done, err := tenancy.RolesRemoved(ctx, tx, tenantID, roles, nil)
	if err != nil {
		return 0, err
	}
	if err := dbgen.New(tx).LockRolesForDelete(ctx, roles); err != nil {
		return 0, fmt.Errorf("clients: lock roles: %w", err)
	}
	late, err := tenancy.RolesRemoved(ctx, tx, tenantID, roles, done)
	return len(done) + len(late), err
}

// settings are c's as if it were registered now.
func (c *Client) settings() (NewClient, error) {
	in := NewClient{
		ClientID: c.ClientID, Name: c.Name, Type: c.Type, OwnerTenantID: c.OwnerTenantID, FirstParty: c.FirstParty,
		Development: c.Development, PKCEOptional: c.PKCEOptional, AuthMethod: c.AuthMethod, RedirectURIs: c.RedirectURIs,
		PostLogoutRedirectURIs: c.PostLogoutRedirectURIs, AllowedScopes: c.AllowedScopes,
		BackchannelLogoutURI: c.BackchannelLogoutURI, IntrospectionEnabled: c.IntrospectionEnabled, Service: c.Service,
	}
	for _, k := range c.Keys.Keys {
		raw, err := json.Marshal(k)
		if err != nil {
			return NewClient{}, fmt.Errorf("clients: encode key: %w", err)
		}
		in.Keys = append(in.Keys, raw)
	}
	return in, nil
}

func set[T any](to, from *T) {
	if from != nil {
		*to = *from
	}
}

// keyTexts are keys that can be compared.
func keyTexts(keys []jose.JSONWebKey) []string {
	out := make([]string, len(keys))
	for i, k := range keys {
		raw, _ := json.Marshal(k) // it was read from JSON
		out[i] = string(raw)
	}
	return out
}

// sameSet compares lists whose order means nothing.
func sameSet(a, b []string) bool { return slices.Equal(sortedSet(a), sortedSet(b)) }
