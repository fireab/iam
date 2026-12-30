package iamtest

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// Fixed identifiers, the same as in the shared test vectors.
const (
	// TenantA is the default Tenant of a minted token and of the data a
	// test request touches.
	TenantA = "ten_01900000-0000-7000-8000-00000000000a"
	// TenantB is another Tenant: the one a foreign-Tenant token belongs to.
	TenantB = "ten_01900000-0000-7000-8000-00000000000b"
	// Account is the default subject.
	Account = "acc_01900000-0000-7000-8000-0000000000a1"
	// SessionID is the default IAM Session.
	SessionID = "01900000-0000-7000-8000-0000000000e1"
	// DefaultAudience is the audience tokens carry unless told otherwise.
	DefaultAudience = "iamtest-api"
	// VectorSeed derives the keys of the shared test vectors: with
	// [WithVectorKeys] a [Minter] signs with exactly those keys.
	VectorSeed = "iam resource-server contract vectors v1"
)

// The acr values (docs/13 §2.2).
const (
	ACRPassword          = "urn:iam:acr:pwd" // #nosec G101 -- an ACR identifier, not a credential
	ACRMFA               = "urn:iam:acr:mfa"
	ACRPhishingResistant = "urn:iam:acr:phr"
)

// Minter makes access tokens, good and bad, as the IAM would sign them. It
// needs no network and is safe for concurrent use. A [Issuer] is a Minter
// that also serves the keys over HTTP.
type Minter struct {
	issuer, audience string
	tenant, foreign  string
	now              func() time.Time
	ttl              time.Duration

	mu         sync.Mutex
	signKid    string
	signKey    *ecdsa.PrivateKey
	published  map[string]*ecdsa.PrivateKey // kid → key, as the JWKS lists them
	kidOrder   []string
	outsider   *ecdsa.PrivateKey // never published: for bad signatures
	vectorKeys bool
}

// MinterOption configures a [Minter].
type MinterOption func(*Minter)

// WithIssuer sets the iss of tokens.
func WithIssuer(url string) MinterOption { return func(m *Minter) { m.issuer = url } }

// WithAudience sets the audience of tokens (and their client_id).
func WithAudience(aud string) MinterOption { return func(m *Minter) { m.audience = aud } }

// WithTenants sets the Tenant of tokens and the other, foreign one.
func WithTenants(own, foreign string) MinterOption {
	return func(m *Minter) { m.tenant, m.foreign = own, foreign }
}

// WithClock sets the clock tokens are dated by. Default time.Now.
func WithClock(now func() time.Time) MinterOption { return func(m *Minter) { m.now = now } }

// WithLifetime sets how long tokens live. Default ten minutes.
func WithLifetime(d time.Duration) MinterOption { return func(m *Minter) { m.ttl = d } }

// WithVectorKeys makes the Minter sign with the keys of the shared test
// vectors (kid vec-key-1 and vec-key-2, derived from [VectorSeed]), so its
// tokens verify against sdk/testvectors/v1's JWKS.
func WithVectorKeys() MinterOption {
	return func(m *Minter) {
		m.vectorKeys = true
		m.published = map[string]*ecdsa.PrivateKey{}
		m.kidOrder = nil
		for i, kid := range []string{"vec-key-1", "vec-key-2"} {
			k := derive(fmt.Sprintf("%s: key %d", VectorSeed, i+1))
			m.published[kid] = k
			m.kidOrder = append(m.kidOrder, kid)
		}
		m.signKid, m.signKey = "vec-key-1", m.published["vec-key-1"]
		m.outsider = derive(VectorSeed + ": key that is not published")
	}
}

// NewMinter returns a Minter with generated keys.
func NewMinter(opts ...MinterOption) *Minter {
	m := &Minter{
		issuer: "https://iam.example.test", audience: DefaultAudience,
		tenant: TenantA, foreign: TenantB, now: time.Now, ttl: 10 * time.Minute,
	}
	for _, o := range opts {
		o(m)
	}
	if m.published == nil {
		m.published = map[string]*ecdsa.PrivateKey{}
		for _, kid := range []string{"iamtest-key-1", "iamtest-key-2"} {
			m.published[kid] = mustKey()
			m.kidOrder = append(m.kidOrder, kid)
		}
		m.signKid, m.signKey = "iamtest-key-1", m.published["iamtest-key-1"]
		m.outsider = mustKey()
	}
	return m
}

func mustKey() *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(fmt.Sprintf("iamtest: generating a key: %v", err))
	}
	return k
}

// derive makes a P-256 key from a seed, so no private key has to be stored.
func derive(seed string) *ecdsa.PrivateKey {
	sum := sha256.Sum256([]byte(seed))
	// The scalar goes through crypto/ecdh and PKCS#8 into an ecdsa key, which
	// works on every Go version this module supports.
	ek, err := ecdh.P256().NewPrivateKey(sum[:])
	if err != nil {
		panic(fmt.Sprintf("iamtest: seed %q gives no key: %v", seed, err))
	}
	der, err := x509.MarshalPKCS8PrivateKey(ek)
	if err != nil {
		panic(fmt.Sprintf("iamtest: %v", err))
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	k, ok := parsed.(*ecdsa.PrivateKey)
	if err != nil || !ok {
		panic(fmt.Sprintf("iamtest: seed %q gives no ECDSA key: %v", seed, err))
	}
	return k
}

// Issuer is the iss tokens carry.
func (m *Minter) Issuer() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.issuer
}

func (m *Minter) setIssuer(url string) {
	m.mu.Lock()
	m.issuer = url
	m.mu.Unlock()
}

// Audience is the audience tokens carry by default.
func (m *Minter) Audience() string { return m.audience }

// Tenant is the Tenant tokens belong to by default.
func (m *Minter) Tenant() string { return m.tenant }

// ForeignTenant is the other Tenant, the one of a foreign-Tenant token.
func (m *Minter) ForeignTenant() string { return m.foreign }

// Now is the Minter's clock.
func (m *Minter) Now() time.Time { return m.now() }

// KeyID is the kid of the key tokens are signed with now.
func (m *Minter) KeyID() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.signKid
}

// SigningKey is the private key tokens are signed with now, for tests that
// need to sign something of their own, such as a client assertion. It is a
// test key: never publish it anywhere a production verifier trusts.
func (m *Minter) SigningKey() *ecdsa.PrivateKey {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.signKey
}

// JWKS is the public key set a verifier needs: every published key.
func (m *Minter) JWKS() jose.JSONWebKeySet {
	m.mu.Lock()
	defer m.mu.Unlock()
	var set jose.JSONWebKeySet
	for _, kid := range m.kidOrder {
		set.Keys = append(set.Keys, jose.JSONWebKey{Key: &m.published[kid].PublicKey, KeyID: kid, Algorithm: "ES256", Use: "sig"})
	}
	return set
}

// Rotate publishes a new key and signs with it from now on; the old keys
// stay published. It returns the new kid.
func (m *Minter) Rotate() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	kid := fmt.Sprintf("iamtest-key-%d", len(m.kidOrder)+1)
	if m.vectorKeys {
		kid = fmt.Sprintf("vec-key-%d", len(m.kidOrder)+1)
	}
	k := mustKey()
	m.published[kid] = k
	m.kidOrder = append(m.kidOrder, kid)
	m.signKid, m.signKey = kid, k
	return kid
}

// ---- token options --------------------------------------------------------

type spec struct {
	claims map[string]any
	now    time.Time
}

// TokenOption changes a token's claims from the defaults of [Minter.Token].
type TokenOption func(*spec)

// WithTenant sets tenant_id.
func WithTenant(id string) TokenOption { return func(s *spec) { s.claims["tenant_id"] = id } }

// WithAccount sets sub.
func WithAccount(sub string) TokenOption { return func(s *spec) { s.claims["sub"] = sub } }

// WithClientID sets client_id.
func WithClientID(id string) TokenOption { return func(s *spec) { s.claims["client_id"] = id } }

// WithAudiences sets aud to these audiences (an array).
func WithAudiences(aud ...string) TokenOption {
	return func(s *spec) { s.claims["aud"] = append([]string{}, aud...) }
}

// WithPermissions sets the permissions claim (and keeps the roles scope).
func WithPermissions(perms ...string) TokenOption {
	return func(s *spec) { s.claims["permissions"] = nonNil(perms) }
}

// WithRoles sets the roles claim.
func WithRoles(roles ...string) TokenOption {
	return func(s *spec) { s.claims["roles"] = nonNil(roles) }
}

// WithoutAuthority leaves roles and permissions out, as a token whose Client
// did not ask for the roles scope.
func WithoutAuthority() TokenOption {
	return func(s *spec) {
		delete(s.claims, "roles")
		delete(s.claims, "permissions")
		s.claims["scope"] = "openid"
	}
}

// WithACR sets acr and a matching amr (pwd; pwd and otp for mfa; pwd and a
// passkey for phr).
func WithACR(acr string) TokenOption {
	return func(s *spec) {
		s.claims["acr"] = acr
		switch acr {
		case ACRMFA:
			s.claims["amr"] = []string{"pwd", "otp"}
		case ACRPhishingResistant:
			s.claims["amr"] = []string{"pwd", "hwk"}
		default:
			s.claims["amr"] = []string{"pwd"}
		}
	}
}

// WithAMR sets amr.
func WithAMR(amr ...string) TokenOption { return func(s *spec) { s.claims["amr"] = nonNil(amr) } }

// WithSession sets sid.
func WithSession(sid string) TokenOption { return func(s *spec) { s.claims["sid"] = sid } }

// WithScopes sets scope.
func WithScopes(scopes ...string) TokenOption {
	return func(s *spec) {
		out := ""
		for i, sc := range scopes {
			if i > 0 {
				out += " "
			}
			out += sc
		}
		s.claims["scope"] = out
	}
}

// WithJTI sets jti.
func WithJTI(jti string) TokenOption { return func(s *spec) { s.claims["jti"] = jti } }

// WithExpiresIn sets exp relative to the Minter's clock; a negative value
// makes an expired token.
func WithExpiresIn(d time.Duration) TokenOption {
	return func(s *spec) { s.claims["exp"] = s.now.Add(d).Unix() }
}

// WithNotBefore sets nbf.
func WithNotBefore(t time.Time) TokenOption { return func(s *spec) { s.claims["nbf"] = t.Unix() } }

// WithClaim sets any claim, a mapped claim for example.
func WithClaim(name string, value any) TokenOption { return func(s *spec) { s.claims[name] = value } }

// WithoutClaim removes a claim.
func WithoutClaim(name string) TokenOption { return func(s *spec) { delete(s.claims, name) } }

func nonNil(l []string) []string {
	if l == nil {
		return []string{}
	}
	return append([]string{}, l...)
}

// claims are the claims of a good access token (docs/13 §2.2) with opts applied.
func (m *Minter) claims(opts []TokenOption) map[string]any {
	now := m.now()
	m.mu.Lock()
	iss := m.issuer
	m.mu.Unlock()
	s := &spec{now: now, claims: map[string]any{
		"iss": iss, "sub": Account, "aud": []string{m.audience}, "client_id": m.audience,
		"exp": now.Add(m.ttl).Unix(), "iat": now.Add(-time.Minute).Unix(), "nbf": now.Add(-time.Minute).Unix(),
		"jti": nextJTI("iamtest"), "scope": "openid roles inventory:read", "tenant_id": m.tenant, "sid": SessionID,
		"acr": ACRPassword, "amr": []string{"pwd"}, "auth_time": now.Add(-time.Minute).Unix(),
		"roles": []string{"inventory-manager"}, "permissions": []string{"inventory:read", "inventory:write"},
	}}
	for _, o := range opts {
		o(s)
	}
	return s.claims
}

// Token returns a good access token: signed with the current key, typ
// at+jwt, valid for the Minter's issuer, audience and Tenant, with the
// default claims changed by opts.
func (m *Minter) Token(opts ...TokenOption) string {
	m.mu.Lock()
	kid, key := m.signKid, m.signKey
	m.mu.Unlock()
	return es256(kid, key, "at+jwt", m.claims(opts))
}

var jtiCounter atomic.Uint64

// nextJTI is a token ID that is unique within the process, whatever the
// clock says (a test clock may stand still).
func nextJTI(prefix string) string { return fmt.Sprintf("%s-%d", prefix, jtiCounter.Add(1)) }

// ---- JWS building ----------------------------------------------------------

type header map[string]any

func hdr(alg, typ, kid string) header {
	h := header{"alg": alg}
	if typ != "" {
		h["typ"] = typ
	}
	if kid != "" {
		h["kid"] = kid
	}
	return h
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(fmt.Sprintf("iamtest: %v", err))
	}
	return b
}

// compact builds header.payload.signature with the given signer.
func compact(h header, claims any, sign func(input string) []byte) string {
	input := b64(mustJSON(h)) + "." + b64(mustJSON(claims))
	return input + "." + b64(sign(input))
}

// ecdsaRaw signs input with ES256 and returns the JWS form: r and s, 32
// bytes each.
func ecdsaRaw(k *ecdsa.PrivateKey, input string) []byte {
	h := sha256.Sum256([]byte(input))
	der, err := ecdsa.SignASN1(rand.Reader, k, h[:])
	if err != nil {
		panic(fmt.Sprintf("iamtest: signing: %v", err))
	}
	var sig struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &sig); err != nil {
		panic(fmt.Sprintf("iamtest: signing: %v", err))
	}
	out := make([]byte, 64)
	sig.R.FillBytes(out[:32])
	sig.S.FillBytes(out[32:])
	return out
}

func es256(kid string, key *ecdsa.PrivateKey, typ string, claims any) string {
	return compact(hdr("ES256", typ, kid), claims, func(in string) []byte { return ecdsaRaw(key, in) })
}
