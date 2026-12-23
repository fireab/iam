package clients

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/platform/db/dbgen"
)

// AssertionType is the client_assertion_type of private_key_jwt (RFC 7523).
const AssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

// Client assertion limits (docs/08 §1.7, docs/04 F6).
const (
	maxAssertionLifetime = 5 * time.Minute
	assertionLeeway      = 30 * time.Second
	maxJTILen            = 256
)

// Credentials is what a request to the token, revocation or introspection
// endpoint presents to authenticate its Client. The HTTP layer fills it:
// ClientID from the client_id parameter or the Basic user name, Secret from
// the Basic password (both already form-decoded), Assertion and
// AssertionType from client_assertion(_type).
type Credentials struct {
	ClientID string
	Secret   string
	// SecretVia is where the secret travelled; it must match the Client's
	// method (client_secret_basic or client_secret_post).
	SecretVia     SecretTransport
	Assertion     string
	AssertionType string
}

// SecretTransport is where a client secret was presented (RFC 6749 §2.3.1).
type SecretTransport string

// Where a secret can travel: the Basic header (client_secret_basic) or the
// form body (client_secret_post).
const (
	SecretInBasicHeader SecretTransport = "basic"
	SecretInFormBody    SecretTransport = "post"
)

// AuthError is an authentication failure. Reason is for logs and audit;
// the client is only told invalid_client. It matches ErrInvalidClient.
type AuthError struct{ Reason string }

func (e *AuthError) Error() string { return "clients: invalid client: " + e.Reason }

// Is makes errors.Is(err, ErrInvalidClient) true.
func (e *AuthError) Is(target error) bool { return target == ErrInvalidClient }

func fail(format string, args ...any) error { return &AuthError{Reason: fmt.Sprintf(format, args...)} }

// ClaimedAssertionClient is the Client an assertion says it is from, "" if
// it cannot be read. Nothing is verified: it is for rate limiting only.
func ClaimedAssertionClient(assertion string) string {
	tok, err := jwt.ParseSigned(assertion, AssertionAlgorithms)
	if err != nil {
		return ""
	}
	var c jwt.Claims
	if tok.UnsafeClaimsWithoutVerification(&c) != nil {
		return ""
	}
	return c.Subject
}

// Authenticator checks client credentials against the registry.
type Authenticator struct {
	registry  *Registry
	pool      *db.Pool
	audiences jwt.Audience
	now       func() time.Time
}

// NewAuthenticator returns an Authenticator. audiences are the accepted
// values of a client assertion's aud: the token endpoint URL (docs/04 F6)
// and the issuer, which RFC 7523 also allows and newer guidance prefers.
// The aud must be exactly one of them (see checkAssertion).
func NewAuthenticator(registry *Registry, pool *db.Pool, audiences ...string) (*Authenticator, error) {
	if len(audiences) == 0 {
		return nil, errors.New("clients: at least one assertion audience is required")
	}
	return &Authenticator{registry: registry, pool: pool, audiences: audiences, now: time.Now}, nil
}

// Authenticate returns the Client the credentials prove, using exactly the
// method the Client is registered with: a public Client presents nothing,
// a secret Client its secret in the place its method names (Basic header or
// form body), a private_key_jwt Client a signed assertion. Every failure
// returns an *AuthError (ErrInvalidClient); database failures are returned
// as they are.
func (a *Authenticator) Authenticate(ctx context.Context, cr Credentials) (Client, error) {
	var assertion *jwt.JSONWebToken
	var claims jwt.Claims
	if cr.Assertion != "" || cr.AssertionType != "" {
		if cr.AssertionType != AssertionType {
			return Client{}, fail("unsupported client_assertion_type")
		}
		var err error
		if assertion, err = jwt.ParseSigned(cr.Assertion, AssertionAlgorithms); err != nil {
			return Client{}, fail("malformed client assertion")
		}
		// Read the subject unverified only to find the Client and its keys.
		if err := assertion.UnsafeClaimsWithoutVerification(&claims); err != nil {
			return Client{}, fail("malformed client assertion claims")
		}
		switch {
		case cr.ClientID == "":
			cr.ClientID = claims.Subject
		case cr.ClientID != claims.Subject:
			return Client{}, fail("client_id does not match the assertion subject")
		}
	}
	if cr.ClientID == "" {
		return Client{}, fail("no client_id")
	}

	c, err := a.registry.Get(ctx, cr.ClientID)
	if errors.Is(err, ErrNotFound) {
		return Client{}, fail("unknown client")
	}
	if err != nil {
		return Client{}, err
	}
	if !c.Enabled {
		return Client{}, fail("client disabled")
	}

	switch c.AuthMethod {
	case AuthNone:
		if cr.Secret != "" || assertion != nil {
			return Client{}, fail("public client presented credentials")
		}
		return c, nil
	case AuthClientSecretBasic, AuthClientSecretPost:
		want := SecretInBasicHeader
		if c.AuthMethod == AuthClientSecretPost {
			want = SecretInFormBody
		}
		if assertion != nil || cr.Secret == "" {
			return Client{}, fail("%s client did not present its secret", c.AuthMethod)
		}
		if cr.SecretVia != want {
			return Client{}, fail("%s client presented its secret in the wrong place", c.AuthMethod)
		}
		if err := a.checkSecret(ctx, c, cr.Secret); err != nil {
			return Client{}, err
		}
		return c, nil
	case AuthPrivateKeyJWT:
		if assertion == nil || cr.Secret != "" {
			return Client{}, fail("private_key_jwt client did not present an assertion")
		}
		if err := a.checkAssertion(ctx, c, assertion); err != nil {
			return Client{}, err
		}
		return c, nil
	default:
		return Client{}, fail("unknown auth method %q", c.AuthMethod)
	}
}

// checkSecret compares the SHA-256 of secret with every unexpired stored
// hash in constant time.
func (a *Authenticator) checkSecret(ctx context.Context, c Client, secret string) error {
	var hashes [][]byte
	err := a.pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		var err error
		hashes, err = dbgen.New(tx).ListActiveClientSecretHashes(ctx, c.ID)
		return err
	})
	if err != nil {
		return fmt.Errorf("clients: list secrets: %w", err)
	}
	sum := sha256.Sum256([]byte(secret))
	ok := 0
	for _, h := range hashes {
		ok |= subtle.ConstantTimeCompare(h, sum[:])
	}
	if ok != 1 {
		return fail("wrong secret")
	}
	return nil
}

// checkAssertion verifies a private_key_jwt assertion (RFC 7523 §3):
// signed by one of the Client's keys with that key's alg, iss = sub =
// client_id, aud one of the accepted audiences, exp present and at most five
// minutes ahead, a jti that this Client has not used before.
func (a *Authenticator) checkAssertion(ctx context.Context, c Client, tok *jwt.JSONWebToken) error {
	if len(tok.Headers) != 1 {
		return fail("assertion must have one signature")
	}
	h := tok.Headers[0]
	var key *jose.JSONWebKey
	switch keys := c.Keys.Keys; {
	case h.KeyID != "":
		if found := c.Keys.Key(h.KeyID); len(found) == 1 {
			key = &found[0]
		}
	case len(keys) == 1:
		key = &keys[0]
	}
	if key == nil {
		return fail("no key matches the assertion kid")
	}
	if h.Algorithm != key.Algorithm {
		return fail("assertion alg %q does not match the key's alg", h.Algorithm)
	}
	var claims jwt.Claims
	if err := tok.Claims(key.Key, &claims); err != nil {
		return fail("bad assertion signature")
	}
	now := a.now()
	switch {
	case claims.Expiry == nil:
		return fail("assertion has no exp")
	case claims.Expiry.Time().After(now.Add(maxAssertionLifetime)):
		// No leeway on this bound: exp at most five minutes ahead.
		return fail("assertion exp is more than %v ahead", maxAssertionLifetime)
	case claims.ID == "" || len(claims.ID) > maxJTILen:
		return fail("assertion jti missing or too long")
	case len(claims.Audience) != 1 || !slices.Contains(a.audiences, claims.Audience[0]):
		// A single audience: an array that merely includes ours could be a
		// token minted for another server too (audience injection).
		return fail("assertion aud must be exactly the token endpoint or the issuer")
	}
	if err := claims.ValidateWithLeeway(jwt.Expected{
		Issuer: c.ClientID, Subject: c.ClientID, Time: now,
	}, assertionLeeway); err != nil {
		return fail("assertion claims: %v", err)
	}
	// Single use: the jti is kept until the assertion could no longer be
	// accepted anyway, then purged by the worker.
	var fresh int64
	err := a.pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		var err error
		fresh, err = dbgen.New(tx).UseClientAssertion(ctx, dbgen.UseClientAssertionParams{
			ClientID: c.ClientID, Jti: claims.ID,
			ExpiresAt: timestamptz(claims.Expiry.Time().Add(assertionLeeway)),
		})
		return err
	})
	if err != nil {
		return fmt.Errorf("clients: record assertion: %w", err)
	}
	if fresh != 1 {
		return fail("assertion jti reused")
	}
	return nil
}
