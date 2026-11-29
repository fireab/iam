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
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/platform/db/dbgen"
)

// Type is a Client type (docs/03-protocols.md §4).
type Type = dbgen.ClientType

// The Client types. Service Clients arrive with the Management API (M5).
const (
	TypePublic       = dbgen.ClientTypePublic
	TypeConfidential = dbgen.ClientTypeConfidential
	TypeService      = dbgen.ClientTypeService
)

// AuthMethod is how a Client authenticates at the token endpoint.
type AuthMethod string

// The token endpoint authentication methods (docs/08 §1.7).
const (
	AuthNone              AuthMethod = "none"
	AuthPrivateKeyJWT     AuthMethod = "private_key_jwt"
	AuthClientSecretBasic AuthMethod = "client_secret_basic"
)

// Errors returned by registration and lookup.
var (
	ErrNotFound      = errors.New("clients: client not found")
	ErrClientIDTaken = errors.New("clients: client_id already registered")
	ErrInvalidClient = errors.New("clients: invalid client")
)

// Client is a registered OAuth Client: its configuration and public keys,
// never its secrets. Values are cached in Redis; treat them as read-only.
type Client struct {
	ID                     uuid.UUID          `json:"id"`
	ClientID               string             `json:"client_id"`
	Version                int64              `json:"version"`
	OwnerTenantID          *uuid.UUID         `json:"owner_tenant_id,omitempty"`
	Type                   Type               `json:"type"`
	Name                   string             `json:"name"`
	FirstParty             bool               `json:"first_party"`
	Development            bool               `json:"development"`
	AuthMethod             AuthMethod         `json:"auth_method"`
	RedirectURIs           []string           `json:"redirect_uris"`
	PostLogoutRedirectURIs []string           `json:"post_logout_redirect_uris"`
	AllowedScopes          []string           `json:"allowed_scopes"`
	Enabled                bool               `json:"enabled"`
	Keys                   jose.JSONWebKeySet `json:"keys"` // private_key_jwt public keys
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
	AuthMethod    AuthMethod
	RedirectURIs  []string
	// PostLogoutRedirectURIs follow the same rules as RedirectURIs.
	PostLogoutRedirectURIs []string
	AllowedScopes          []string
	// Keys are public JWKs (JSON) for private_key_jwt.
	Keys []json.RawMessage
}

var (
	clientIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{3,64}$`)
	scopePattern    = regexp.MustCompile(`^[\x21\x23-\x5B\x5D-\x7E]{1,128}$`) // RFC 6749 §3.3 scope-token
)

// Create registers a Client in tx and writes the client.created audit
// event. For client_secret_basic it generates a 256-bit secret, stores only
// its SHA-256 and returns it: this is the only time it is shown.
func Create(ctx context.Context, tx pgx.Tx, in NewClient, by audit.Actor) (Client, string, error) {
	keys, err := in.validate()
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
		AllowedScopes: nonNil(in.AllowedScopes),
	})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == "clients_client_id_unique" {
		return Client{}, "", ErrClientIDTaken
	}
	if err != nil {
		return Client{}, "", fmt.Errorf("clients: insert: %w", err)
	}
	for _, uri := range in.RedirectURIs {
		if err := q.InsertClientRedirectURI(ctx, dbgen.InsertClientRedirectURIParams{ClientID: row.ID, Uri: uri}); err != nil {
			return Client{}, "", fmt.Errorf("clients: insert redirect URI: %w", err)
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
	if in.AuthMethod == AuthClientSecretBasic {
		var hash []byte
		secret, hash = newSecret()
		if err := q.InsertClientSecret(ctx, dbgen.InsertClientSecretParams{ID: newID(), ClientID: row.ID, SecretHash: hash}); err != nil {
			return Client{}, "", fmt.Errorf("clients: insert secret: %w", err)
		}
	}
	if _, err := audit.Append(ctx, tx, audit.Event{
		TenantID: in.OwnerTenantID, ActorType: by.Type, ActorID: by.ID, Reason: by.Reason, IP: by.IP, UserAgent: by.UserAgent,
		Action: "client.created", TargetType: "client", TargetID: &row.ID, Result: audit.Success,
		Details: map[string]any{"client_id": row.ClientID, "type": string(row.Type), "auth_method": row.TokenEndpointAuth},
	}); err != nil {
		return Client{}, "", fmt.Errorf("clients: %w", err)
	}
	c, err := load(ctx, q, row)
	return c, secret, err
}

// SetRedirectURIs replaces a Client's redirect URIs, bumps its version (so
// cached copies are no longer used) and writes the client.updated audit
// event.
func SetRedirectURIs(ctx context.Context, tx pgx.Tx, c Client, uris []string, by audit.Actor) (Client, error) {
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
	for _, uri := range dedupe(uris) {
		if err := q.InsertClientRedirectURI(ctx, dbgen.InsertClientRedirectURIParams{ClientID: c.ID, Uri: uri}); err != nil {
			return Client{}, fmt.Errorf("clients: insert redirect URI: %w", err)
		}
	}
	if _, err := q.BumpClientVersion(ctx, c.ID); err != nil {
		return Client{}, dbErr("bump version", err)
	}
	if _, err := audit.Append(ctx, tx, audit.Event{
		TenantID: c.OwnerTenantID, ActorType: by.Type, ActorID: by.ID, Reason: by.Reason, IP: by.IP, UserAgent: by.UserAgent,
		Action: "client.updated", TargetType: "client", TargetID: &c.ID, Result: audit.Success,
		Details: map[string]any{"client_id": c.ClientID, "changed": []string{"redirect_uris"}},
	}); err != nil {
		return Client{}, fmt.Errorf("clients: %w", err)
	}
	return Lookup(ctx, tx, c.ClientID)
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
		FirstParty: row.FirstParty, Development: row.Development, AuthMethod: AuthMethod(row.TokenEndpointAuth),
		RedirectURIs: uris, PostLogoutRedirectURIs: row.PostLogoutRedirectUris, AllowedScopes: row.AllowedScopes,
		Enabled: row.Enabled,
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
	return c, nil
}

// validate checks a NewClient and parses its keys.
func (in *NewClient) validate() ([]jose.JSONWebKey, error) {
	var errs []error
	if in.ClientID != "" && !clientIDPattern.MatchString(in.ClientID) {
		errs = append(errs, fmt.Errorf("client_id must be 3–64 characters of A-Z, a-z, 0-9, '.', '_', '-'"))
	}
	if strings.TrimSpace(in.Name) == "" {
		errs = append(errs, errors.New("name is required"))
	}
	switch {
	case in.Type == TypePublic && in.AuthMethod == AuthNone:
	case in.Type == TypeConfidential && (in.AuthMethod == AuthPrivateKeyJWT || in.AuthMethod == AuthClientSecretBasic):
	case in.Type == TypeService:
		errs = append(errs, errors.New("service Clients are registered through the Management API (M5)"))
	default:
		errs = append(errs, fmt.Errorf("type %q cannot use auth method %q (docs/03 §4)", in.Type, in.AuthMethod))
	}
	if len(in.RedirectURIs) == 0 {
		errs = append(errs, errors.New("at least one redirect URI is required"))
	}
	in.RedirectURIs = dedupe(in.RedirectURIs)
	in.PostLogoutRedirectURIs = dedupe(in.PostLogoutRedirectURIs)
	for _, u := range append(append([]string{}, in.RedirectURIs...), in.PostLogoutRedirectURIs...) {
		if err := ValidateRedirectURI(u, in.Development); err != nil {
			errs = append(errs, err)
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

// allowedKeyAlgs are the signature algorithms accepted for client assertions.
var allowedKeyAlgs = map[string]bool{
	string(jose.ES256): true, string(jose.RS256): true, string(jose.PS256): true,
}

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
		case !allowedKeyAlgs[k.Algorithm]:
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
		if !contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

func timestamptz(t time.Time) pgtype.Timestamptz { return pgtype.Timestamptz{Time: t, Valid: true} }
