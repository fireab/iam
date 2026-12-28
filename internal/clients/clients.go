package clients

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/events"
	"github.com/fireab/iam/internal/platform/db/dbgen"
	"github.com/fireab/iam/internal/platform/safehttp"
)

// Type is a Client type (docs/03-protocols.md §4).
type Type = dbgen.ClientType

// The Client types.
const (
	TypePublic       = dbgen.ClientTypePublic
	TypeConfidential = dbgen.ClientTypeConfidential
	TypeService      = dbgen.ClientTypeService
)

// AuthMethod is how a Client authenticates at the token endpoint.
type AuthMethod string

// The token endpoint authentication methods (docs/08 §1.7). The two secret
// methods differ only in where the secret travels (RFC 6749 §2.3.1): the
// Basic header or the form body. A Client must use the one it registered.
const (
	AuthNone              AuthMethod = "none"
	AuthPrivateKeyJWT     AuthMethod = "private_key_jwt"
	AuthClientSecretBasic AuthMethod = "client_secret_basic"
	AuthClientSecretPost  AuthMethod = "client_secret_post"
)

// UsesSecret reports whether the method authenticates with a shared secret.
func (m AuthMethod) UsesSecret() bool {
	return m == AuthClientSecretBasic || m == AuthClientSecretPost
}

// Errors returned by registration and lookup.
var (
	ErrNotFound      = errors.New("clients: client not found")
	ErrClientIDTaken = errors.New("clients: client_id already registered")
	ErrInvalidClient = errors.New("clients: invalid client")
)

// Client is a registered OAuth Client: its configuration and public keys,
// never its secrets. Values are cached in Redis; treat them as read-only.
type Client struct {
	ID            uuid.UUID  `json:"id"`
	ClientID      string     `json:"client_id"`
	Version       int64      `json:"version"`
	OwnerTenantID *uuid.UUID `json:"owner_tenant_id,omitempty"`
	Type          Type       `json:"type"`
	Name          string     `json:"name"`
	FirstParty    bool       `json:"first_party"`
	Development   bool       `json:"development"`
	// PKCEOptional lets a confidential Client omit PKCE (ADR 0007).
	// Absent in older cache entries, which then keep PKCE required.
	PKCEOptional           bool       `json:"pkce_optional,omitempty"`
	AuthMethod             AuthMethod `json:"auth_method"`
	RedirectURIs           []string   `json:"redirect_uris"`
	PostLogoutRedirectURIs []string   `json:"post_logout_redirect_uris"`
	AllowedScopes          []string   `json:"allowed_scopes"`
	// BackchannelLogoutURI receives the logout_token when one of the
	// Client's sessions ends (OIDC Back-Channel Logout 1.0, docs/04 F9);
	// empty: none.
	BackchannelLogoutURI string `json:"backchannel_logout_uri,omitempty"`
	// IntrospectionEnabled opts the Client in to token introspection
	// (RFC 7662). Absent in older cache entries, which then stay opted out.
	IntrospectionEnabled bool               `json:"introspection_enabled,omitempty"`
	Enabled              bool               `json:"enabled"`
	Keys                 jose.JSONWebKeySet `json:"keys"` // private_key_jwt public keys
	// Service is set for a Service Client only.
	Service *ServiceSettings `json:"service,omitempty"`
}

// NewClient describes a Client to register.
type NewClient struct {
	// ClientID is the public identifier; generated when empty. Fixed IDs are
	// for seeded and well-known Clients.
	ClientID      string
	Name          string
	Type          Type
	OwnerTenantID *uuid.UUID // nil = Platform Client
	FirstParty    bool       // only Platform Admins may set it
	Development   bool       // allows http loopback redirect URIs
	// PKCEOptional lets a confidential Client omit PKCE; public Clients
	// always need it (ADR 0007). Like FirstParty, only Platform Admins may
	// set it once the Management API exposes it (M5).
	PKCEOptional bool
	AuthMethod   AuthMethod
	RedirectURIs []string
	// PostLogoutRedirectURIs follow the same rules as RedirectURIs.
	PostLogoutRedirectURIs []string
	AllowedScopes          []string
	// BackchannelLogoutURI is optional: https, never a private, loopback or
	// link-local address (http://localhost only for development Clients).
	BackchannelLogoutURI string
	// IntrospectionEnabled opts the Client in to token introspection; not
	// for public Clients, which cannot authenticate.
	IntrospectionEnabled bool
	// Keys are public JWKs (JSON) for private_key_jwt.
	Keys []json.RawMessage
	// Service is required for a Service Client, and only for one.
	Service *ServiceSettings
}

var (
	clientIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{3,64}$`)
	scopePattern    = regexp.MustCompile(`^[\x21\x23-\x5B\x5D-\x7E]{1,128}$`) // RFC 6749 §3.3 scope-token
)

// Create registers a Client in tx and writes the client.created audit
// event. For client_secret_basic it generates a 256-bit secret, stores only
// its SHA-256 and returns it: this is the only time it is shown.
func Create(ctx context.Context, tx pgx.Tx, in NewClient, by audit.Actor) (Client, string, error) {
	keys, err := in.normalizeAndValidate()
	if err != nil {
		return Client{}, "", err
	}
	if in.ClientID == "" {
		in.ClientID = newClientID()
	}
	owner, ownerTenant := dbgen.ClientOwnerPlatform, uuid.NullUUID{}
	if in.OwnerTenantID != nil {
		owner, ownerTenant = dbgen.ClientOwnerTenant, uuid.NullUUID{UUID: *in.OwnerTenantID, Valid: true}
	}
	q := dbgen.New(tx)
	row, err := q.InsertClient(ctx, dbgen.InsertClientParams{
		ID: newID(), ClientID: in.ClientID, Owner: owner, OwnerTenantID: ownerTenant,
		Type: in.Type, Name: in.Name, FirstParty: in.FirstParty, Development: in.Development,
		TokenEndpointAuth: string(in.AuthMethod), PostLogoutRedirectUris: nonNil(in.PostLogoutRedirectURIs),
		AllowedScopes: nonNil(in.AllowedScopes), PkceOptional: in.PKCEOptional,
		BackchannelLogoutUri: pgtype.Text{String: in.BackchannelLogoutURI, Valid: in.BackchannelLogoutURI != ""},
		IntrospectionEnabled: in.IntrospectionEnabled,
	})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == "clients_client_id_unique" {
		return Client{}, "", ErrClientIDTaken
	}
	if err != nil {
		return Client{}, "", fmt.Errorf("clients: insert: %w", err)
	}
	if err := insertRedirectURIs(ctx, q, row.ID, in.RedirectURIs); err != nil {
		return Client{}, "", err
	}
	if in.Service != nil {
		if err := insertServiceSettings(ctx, q, row.ID, *in.OwnerTenantID, *in.Service); err != nil {
			return Client{}, "", err
		}
	}
	for _, k := range keys {
		raw, err := json.Marshal(k)
		if err != nil {
			return Client{}, "", fmt.Errorf("clients: encode key: %w", err)
		}
		if err := q.InsertClientJWK(ctx, dbgen.InsertClientJWKParams{ID: newID(), ClientID: row.ID, Kid: k.KeyID, Jwk: raw}); err != nil {
			return Client{}, "", fmt.Errorf("clients: insert key: %w", err)
		}
	}
	var secret string
	if in.AuthMethod.UsesSecret() {
		if secret, err = addSecret(ctx, q, row.ID); err != nil {
			return Client{}, "", err
		}
	}
	// Re-read: the child rows above bumped the version (trigger).
	c, err := Lookup(ctx, tx, row.ClientID)
	if err != nil {
		return Client{}, "", err
	}
	if err := record(ctx, tx, by, c, "client.created", map[string]any{"type": string(c.Type), "auth_method": string(c.AuthMethod)}); err != nil {
		return Client{}, "", err
	}
	return c, secret, nil
}

// ResetSecret replaces every secret of a Client that uses one with a new one, returned once, and writes the client.secret_reset audit event.
// Callers that hold the old secret stop working at once.
func ResetSecret(ctx context.Context, tx pgx.Tx, c Client, by audit.Actor) (string, error) {
	if !c.AuthMethod.UsesSecret() {
		return "", fmt.Errorf("clients: %s does not use a client secret", c.ClientID)
	}
	q := dbgen.New(tx)
	if err := q.DeleteClientSecrets(ctx, c.ID); err != nil {
		return "", fmt.Errorf("clients: delete secrets: %w", err)
	}
	secret, err := addSecret(ctx, q, c.ID)
	if err != nil {
		return "", err
	}
	if err := record(ctx, tx, by, c, "client.secret_reset", nil); err != nil {
		return "", err
	}
	return secret, nil
}

// record writes a Client change's audit event and its outbox event in tx
// (docs/02 §3). Neither ever contains a secret.
func record(ctx context.Context, tx pgx.Tx, by audit.Actor, c Client, action string, details map[string]any) error {
	return recordIn(ctx, tx, by, c.OwnerTenantID, c, action, details, true)
}

// recordIn writes the audit event of a Client change on tenantID's chain
// (nil: the platform chain) and, when publish is set, the outbox event.
func recordIn(ctx context.Context, tx pgx.Tx, by audit.Actor, tenantID *uuid.UUID, c Client, action string, details map[string]any, publish bool) error {
	if details == nil {
		details = map[string]any{}
	}
	details["client_id"] = c.ClientID
	if _, err := audit.AppendBy(ctx, tx, by, audit.Event{
		TenantID: tenantID, Action: action, TargetType: "client", TargetID: &c.ID,
		Result: audit.Success, Details: details,
	}); err != nil {
		return fmt.Errorf("clients: %w", err)
	}
	if !publish {
		return nil
	}
	if _, err := events.Publish(ctx, tx, events.Event{TenantID: tenantID, Type: action, Payload: clientEvent{
		ID: c.ID, ClientID: c.ClientID, Version: c.Version,
	}}); err != nil {
		return fmt.Errorf("clients: %w", err)
	}
	return nil
}

// clientEvent is the payload of client.* events.
type clientEvent struct {
	ID       uuid.UUID `json:"id"`
	ClientID string    `json:"client_id"`
	Version  int64     `json:"version"`
}

func insertRedirectURIs(ctx context.Context, q *dbgen.Queries, id uuid.UUID, uris []string) error {
	for _, uri := range uris {
		if err := q.InsertClientRedirectURI(ctx, dbgen.InsertClientRedirectURIParams{ClientID: id, Uri: uri}); err != nil {
			return fmt.Errorf("clients: insert redirect URI: %w", err)
		}
	}
	return nil
}

func addSecret(ctx context.Context, q *dbgen.Queries, id uuid.UUID) (string, error) {
	secret, hash := newSecret()
	if err := q.InsertClientSecret(ctx, dbgen.InsertClientSecretParams{ID: newID(), ClientID: id, SecretHash: hash}); err != nil {
		return "", fmt.Errorf("clients: insert secret: %w", err)
	}
	return secret, nil
}

// SetRedirectURIs replaces a Client's redirect URIs and writes the
// client.updated audit and outbox events. The version bumps (trigger), so
// cached copies are no longer used.
func SetRedirectURIs(ctx context.Context, tx pgx.Tx, c Client, uris []string, by audit.Actor) (Client, error) {
	if c.Type == TypeService {
		return Client{}, fmt.Errorf("%w: a Service Client has none", ErrInvalidRedirectURI)
	}
	if len(uris) == 0 {
		return Client{}, fmt.Errorf("%w: at least one redirect URI is required", ErrInvalidRedirectURI)
	}
	for _, u := range uris {
		if err := ValidateRedirectURI(u, c.Development); err != nil {
			return Client{}, err
		}
	}
	q := dbgen.New(tx)
	if err := q.DeleteClientRedirectURIs(ctx, c.ID); err != nil {
		return Client{}, fmt.Errorf("clients: delete redirect URIs: %w", err)
	}
	if err := insertRedirectURIs(ctx, q, c.ID, dedupe(uris)); err != nil {
		return Client{}, err
	}
	updated, err := Lookup(ctx, tx, c.ClientID)
	if err != nil {
		return Client{}, err
	}
	if err := record(ctx, tx, by, updated, "client.updated", map[string]any{"changed": []string{"redirect_uris"}}); err != nil {
		return Client{}, err
	}
	return updated, nil
}

// Lookup reads a Client from the database, bypassing the cache.
func Lookup(ctx context.Context, tx pgx.Tx, clientID string) (Client, error) {
	q := dbgen.New(tx)
	row, err := q.GetClient(ctx, clientID)
	if err != nil {
		return Client{}, dbErr("get", err)
	}
	return load(ctx, q, row)
}

func load(ctx context.Context, q *dbgen.Queries, row dbgen.Client) (Client, error) {
	uris, err := q.ListClientRedirectURIs(ctx, row.ID)
	if err != nil {
		return Client{}, dbErr("list redirect URIs", err)
	}
	jwks, err := q.ListClientJWKs(ctx, row.ID)
	if err != nil {
		return Client{}, dbErr("list keys", err)
	}
	c := Client{
		ID: row.ID, ClientID: row.ClientID, Version: row.Version, Type: row.Type, Name: row.Name,
		FirstParty: row.FirstParty, Development: row.Development, PKCEOptional: row.PkceOptional, AuthMethod: AuthMethod(row.TokenEndpointAuth),
		RedirectURIs: uris, PostLogoutRedirectURIs: row.PostLogoutRedirectUris, AllowedScopes: row.AllowedScopes,
		BackchannelLogoutURI: row.BackchannelLogoutUri.String, IntrospectionEnabled: row.IntrospectionEnabled, Enabled: row.Enabled,
	}
	if row.OwnerTenantID.Valid {
		t := row.OwnerTenantID.UUID
		c.OwnerTenantID = &t
	}
	for _, j := range jwks {
		var k jose.JSONWebKey
		if err := k.UnmarshalJSON(j.Jwk); err != nil {
			return Client{}, fmt.Errorf("clients: stored key %q: %w", j.Kid, err)
		}
		c.Keys.Keys = append(c.Keys.Keys, k)
	}
	if c.Type == TypeService {
		if c.Service, err = loadServiceSettings(ctx, q, row.ID); err != nil {
			return Client{}, err
		}
	}
	return c, nil
}

// authMethods lists the methods each Client type may use (docs/03 §4). The
// clients_auth_method CHECK in the migration enforces the same rule as a
// second guard (00026 for Service Clients).
var authMethods = map[Type][]AuthMethod{
	TypePublic:       {AuthNone},
	TypeConfidential: {AuthPrivateKeyJWT, AuthClientSecretBasic, AuthClientSecretPost},
	TypeService:      {AuthPrivateKeyJWT, AuthClientSecretBasic},
}

// accountSubjectPrefix starts the sub of an Account (identity.Subject). The
// sub of a Service Client's token is its client_id, so no client_id may look
// like an Account (RFC 9068 §5).
const accountSubjectPrefix = "acc_"

// normalizeAndValidate de-duplicates the URI lists, checks the NewClient
// and parses its keys.
func (in *NewClient) normalizeAndValidate() ([]jose.JSONWebKey, error) {
	var errs []error
	if in.ClientID != "" && !clientIDPattern.MatchString(in.ClientID) {
		errs = append(errs, fmt.Errorf("client_id must be 3–64 characters of A-Z, a-z, 0-9, '.', '_', '-'"))
	}
	if strings.HasPrefix(strings.ToLower(in.ClientID), accountSubjectPrefix) {
		errs = append(errs, fmt.Errorf("client_id must not start with %q", accountSubjectPrefix))
	}
	if strings.TrimSpace(in.Name) == "" {
		errs = append(errs, errors.New("name is required"))
	}
	if !slices.Contains(authMethods[in.Type], in.AuthMethod) {
		errs = append(errs, fmt.Errorf("type %q cannot use auth method %q (docs/03 §4)", in.Type, in.AuthMethod))
	}
	if in.PKCEOptional && in.Type != TypeConfidential {
		errs = append(errs, errors.New("only confidential Clients may make PKCE optional (ADR 0007)"))
	}
	if in.IntrospectionEnabled && in.Type == TypePublic {
		errs = append(errs, errors.New("a public Client cannot use introspection: it cannot authenticate"))
	}
	switch {
	case in.Type == TypeService:
		errs = append(errs, in.validateService()...)
	case in.Service != nil:
		errs = append(errs, errors.New("only a Service Client has service settings"))
	case len(in.RedirectURIs) == 0:
		errs = append(errs, errors.New("at least one redirect URI is required"))
	}
	in.RedirectURIs = dedupe(in.RedirectURIs)
	in.PostLogoutRedirectURIs = dedupe(in.PostLogoutRedirectURIs)
	for _, u := range append(append([]string{}, in.RedirectURIs...), in.PostLogoutRedirectURIs...) {
		if err := ValidateRedirectURI(u, in.Development); err != nil {
			errs = append(errs, err)
		}
	}
	if in.BackchannelLogoutURI != "" {
		if err := safehttp.CheckURL(in.BackchannelLogoutURI, in.Development); err != nil {
			errs = append(errs, fmt.Errorf("backchannel_logout_uri: %w", err))
		}
	}
	for _, s := range in.AllowedScopes {
		if !scopePattern.MatchString(s) {
			errs = append(errs, fmt.Errorf("invalid scope %q", s))
		}
	}
	keys, err := parseKeys(in.Keys)
	if err != nil {
		errs = append(errs, err)
	}
	switch {
	case in.AuthMethod == AuthPrivateKeyJWT && len(keys) == 0:
		errs = append(errs, errors.New("private_key_jwt needs at least one public key"))
	case in.AuthMethod != AuthPrivateKeyJWT && len(keys) > 0:
		errs = append(errs, errors.New("keys are only for private_key_jwt Clients"))
	}
	if err := errors.Join(errs...); err != nil {
		return nil, fmt.Errorf("clients: %w", err)
	}
	return keys, nil
}

// AssertionAlgorithms are the signature algorithms accepted for client
// assertions, and so for a Client's keys.
var AssertionAlgorithms = []jose.SignatureAlgorithm{jose.ES256, jose.RS256, jose.PS256}

// parseKeys accepts public signing JWKs with a kid and an allowed alg.
func parseKeys(raws []json.RawMessage) ([]jose.JSONWebKey, error) {
	var keys []jose.JSONWebKey
	seen := map[string]bool{}
	for i, raw := range raws {
		var k jose.JSONWebKey
		if err := k.UnmarshalJSON(raw); err != nil {
			return nil, fmt.Errorf("key %d: %w", i, err)
		}
		switch {
		case !k.IsPublic():
			return nil, fmt.Errorf("key %d: only public keys may be registered", i)
		case !k.Valid():
			return nil, fmt.Errorf("key %d: invalid key", i)
		case k.KeyID == "" || seen[k.KeyID]:
			return nil, fmt.Errorf("key %d: a unique kid is required", i)
		case !slices.Contains(AssertionAlgorithms, jose.SignatureAlgorithm(k.Algorithm)):
			return nil, fmt.Errorf("key %d: alg must be ES256, RS256 or PS256", i)
		case k.Use != "" && k.Use != "sig":
			return nil, fmt.Errorf("key %d: use must be sig", i)
		}
		if rk, ok := k.Key.(*rsa.PublicKey); ok && rk.N.BitLen() < 2048 {
			return nil, fmt.Errorf("key %d: RSA keys must be at least 2048 bits", i)
		}
		seen[k.KeyID] = true
		keys = append(keys, k)
	}
	return keys, nil
}

// newSecret returns a 256-bit random secret (base64url, 43 characters) and
// its SHA-256 (docs/08 §2: client secrets).
func newSecret() (string, []byte) {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // crypto/rand.Read never fails (Go 1.24+)
	s := base64.RawURLEncoding.EncodeToString(b)
	h := sha256.Sum256([]byte(s))
	return s, h[:]
}

// newClientID returns a random public identifier (24 lowercase base32
// characters, 120 bits).
func newClientID() string {
	b := make([]byte, 15)
	_, _ = rand.Read(b)
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b))
}

func newID() uuid.UUID { return uuid.Must(uuid.NewV7()) }

func dbErr(op string, err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	return fmt.Errorf("clients: %s: %w", op, err)
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func dedupe(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

func timestamptz(t time.Time) pgtype.Timestamptz { return pgtype.Timestamptz{Time: t, Valid: true} }

// LookupByID reads a Client by its row ID, from the database (the worker's
// path: back-channel logout). ErrNotFound if it does not exist.
func LookupByID(ctx context.Context, tx pgx.Tx, id uuid.UUID) (Client, error) {
	q := dbgen.New(tx)
	row, err := q.GetClientByID(ctx, id)
	if err != nil {
		return Client{}, dbErr("get client", err)
	}
	return load(ctx, q, row)
}
