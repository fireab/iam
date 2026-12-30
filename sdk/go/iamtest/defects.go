package iamtest

import (
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// Defect is one way a token can be wrong. [Minter.Bad] makes a token with
// exactly that defect and nothing else wrong with it, so a service that
// accepts it is missing one specific check. The names are those of the
// negative cases in the shared test vectors (sdk/testvectors/v1), and a test
// keeps the two in step.
type Defect string

// The defects, grouped by what a service must check.
const (
	// Time.
	Expired     Defect = "expired"       // exp passed two minutes ago, beyond the 60 s skew
	NotYetValid Defect = "not_yet_valid" // nbf two minutes ahead
	MissingExp  Defect = "missing_exp"   // no exp at all

	// Issuer and audience.
	WrongIssuer         Defect = "wrong_issuer"          // iss is another issuer
	IssuerTrailingSlash Defect = "issuer_trailing_slash" // iss differs only by a trailing slash
	WrongAudience       Defect = "wrong_audience"        // aud is someone else
	MissingAudience     Defect = "missing_audience"      // no aud
	EmptyAudienceArray  Defect = "empty_audience_array"  // aud is []

	// Token kind (typ and claims).
	ServiceClientToken Defect = "service_client_token"     // #nosec G101 -- a defect name, not a credential     // a Management API token: aud is the issuer
	IDTokenAsAccess    Defect = "id_token_as_access_token" // #nosec G101 -- a defect name, not a credential: an ID token (typ JWT) used as an access token
	WrongTypLogout     Defect = "wrong_typ_logout"         // typ logout+jwt
	TypUppercase       Defect = "typ_uppercase"            // typ AT+JWT
	TypApplicationJWT  Defect = "typ_application_at_jwt"   // typ application/at+jwt
	MissingTyp         Defect = "missing_typ"              // no typ header

	// Keys and signature.
	MissingKid           Defect = "missing_kid"                    // no kid header
	UnknownKid           Defect = "unknown_kid"                    // kid names no published key
	BadSignature         Defect = "bad_signature"                  // signed by a key that is not published
	WrongKeyForKid       Defect = "wrong_key_for_kid"              // signed by published key 2, kid says key 1
	AlgNone              Defect = "alg_none"                       // alg none, empty signature
	AlgNoneWithSignature Defect = "alg_none_with_signature_part"   // alg none, with a real signature part
	AlgNoneUppercase     Defect = "alg_none_uppercase"             // alg NONE
	AlgHS256PublicKey    Defect = "alg_hs256_public_key_as_secret" // HS256 keyed with the public key
	AlgRS256OnECKey      Defect = "alg_rs256_on_ec_key"            // RS256 header, EC key
	AlgES384             Defect = "alg_es384"                      // an algorithm outside the allow-list
	HeaderJku            Defect = "header_jku"                     // a jku header
	HeaderEmbeddedJWK    Defect = "header_embedded_jwk"            // a jwk header carrying a key
	HeaderX5u            Defect = "header_x5u"                     // an x5u header
	HeaderX5c            Defect = "header_x5c"                     // an x5c header
	HeaderCritUnknown    Defect = "header_crit_unknown"            // a crit header naming an unknown extension
	TamperedPayload      Defect = "tampered_payload"               // payload replaced after signing

	// Form.
	NotAJWT    Defect = "not_a_jwt"   // not a JWT at all
	TwoParts   Defect = "two_parts"   // two parts only
	FourParts  Defect = "four_parts"  // four parts
	JWEShaped  Defect = "jwe_shaped"  // five parts, as a JWE
	MissingSub Defect = "missing_sub" // no sub
	EmptySub   Defect = "empty_sub"   // an empty sub

	// The Tenant.
	MissingTenantID       Defect = "missing_tenant_id"        // no tenant_id
	EmptyTenantID         Defect = "empty_tenant_id"          // tenant_id ""
	TenantIDNotAString    Defect = "tenant_id_not_a_string"   // tenant_id 42
	TenantIDWithoutPrefix Defect = "tenant_id_without_prefix" // a bare UUID
	TenantIDSlug          Defect = "tenant_id_slug"           // "acme"
	TenantIDUppercase     Defect = "tenant_id_uppercase"      // TEN_ prefix
	TenantIDUppercaseHex  Defect = "tenant_id_uppercase_hex"  // uppercase hex digits
	TenantIDPadded        Defect = "tenant_id_padded"         // trailing whitespace
	ForeignTenant         Defect = "foreign_tenant"           // a good token of another Tenant
)

var descriptions = map[Defect]string{ // #nosec G101 -- text about tokens, not credentials
	Expired: "exp passed two minutes ago, beyond the 60 s skew", NotYetValid: "nbf is two minutes ahead, beyond the 60 s skew",
	MissingExp: "no exp: a token without an expiry is never accepted", WrongIssuer: "iss names another issuer",
	IssuerTrailingSlash: "iss differs only by a trailing slash: the comparison is exact", WrongAudience: "aud does not contain this API's audience",
	MissingAudience: "no aud", EmptyAudienceArray: "aud is an empty array",
	ServiceClientToken: "a Service Client token: aud is the issuer, for the Management API only",
	IDTokenAsAccess:    "an ID token (typ JWT) presented as an access token", WrongTypLogout: "typ logout+jwt presented as an access token",
	TypUppercase: "typ AT+JWT: the comparison is exact and lowercase", TypApplicationJWT: "typ application/at+jwt, never issued here",
	MissingTyp: "no typ header", MissingKid: "no kid header", UnknownKid: "kid names a key that is not published",
	BadSignature: "signed by a key that is not published", WrongKeyForKid: "signed by one published key under the kid of another",
	AlgNone: "alg none with an empty signature", AlgNoneWithSignature: "alg none with a real ES256 signature in the signature part",
	AlgNoneUppercase: "alg NONE", AlgHS256PublicKey: "HS256 keyed with the PEM of the public key (algorithm confusion)",
	AlgRS256OnECKey: "RS256 in the header, an EC key: the algorithm does not fit the key", AlgES384: "ES384 is not in the allow-list",
	HeaderJku: "a jku header: keys named by the token are never used", HeaderEmbeddedJWK: "a jwk header carrying a key: never used",
	HeaderX5u: "an x5u header: never used", HeaderX5c: "an x5c header: never used", HeaderCritUnknown: "a crit header naming an extension the verifier does not understand",
	TamperedPayload: "the payload was replaced after signing (another Tenant, more permissions)",
	NotAJWT:         "not a JWT at all", TwoParts: "two parts only", FourParts: "four parts", JWEShaped: "five parts, as a JWE",
	MissingSub: "no sub", EmptySub: "an empty sub", MissingTenantID: "no tenant_id: mandatory in every access token",
	EmptyTenantID: "an empty tenant_id", TenantIDNotAString: "tenant_id is a number", TenantIDWithoutPrefix: "tenant_id is a bare UUID, without ten_",
	TenantIDSlug: "tenant_id is a slug, not ten_<uuid>", TenantIDUppercase: "tenant_id with an uppercase prefix", TenantIDUppercaseHex: "tenant_id with uppercase hex digits",
	TenantIDPadded: "tenant_id with trailing whitespace",
	ForeignTenant:  "a good token of another Tenant, used on this Tenant's data: authenticated, but the Tenant does not match",
}

// All lists every defect, in a stable order.
func All() []Defect {
	return []Defect{
		Expired, NotYetValid, MissingExp,
		WrongIssuer, IssuerTrailingSlash, WrongAudience, MissingAudience, EmptyAudienceArray,
		ServiceClientToken, IDTokenAsAccess, WrongTypLogout, TypUppercase, TypApplicationJWT, MissingTyp,
		MissingKid, UnknownKid, BadSignature, WrongKeyForKid, AlgNone, AlgNoneWithSignature, AlgNoneUppercase,
		AlgHS256PublicKey, AlgRS256OnECKey, AlgES384, HeaderJku, HeaderEmbeddedJWK, HeaderX5u, HeaderX5c, HeaderCritUnknown, TamperedPayload,
		NotAJWT, TwoParts, FourParts, JWEShaped, MissingSub, EmptySub,
		MissingTenantID, EmptyTenantID, TenantIDNotAString, TenantIDWithoutPrefix, TenantIDSlug, TenantIDUppercase, TenantIDUppercaseHex, TenantIDPadded,
		ForeignTenant,
	}
}

// ParseDefect finds a defect by its name.
func ParseDefect(name string) (Defect, bool) {
	for _, d := range All() {
		if string(d) == name {
			return d, true
		}
	}
	return "", false
}

// Description says in a sentence what is wrong with the token.
func (d Defect) Description() string { return descriptions[d] }

// Outcome is what a conforming service does with a token or request.
type Outcome struct {
	Status int    // 401 or 403
	Error  string // the error of WWW-Authenticate
}

// Expect is the answer the contract requires for a request carrying a token
// with this defect: 401 invalid_token, except for a foreign Tenant, which
// is authenticated but not allowed here: 403 insufficient_scope.
func (d Defect) Expect() Outcome {
	if d == ForeignTenant {
		return Outcome{Status: 403, Error: "insufficient_scope"}
	}
	return Outcome{Status: 401, Error: "invalid_token"}
}

// Bad returns an access token with exactly the given defect. opts change the
// token it starts from (a different audience, say), as for [Minter.Token],
// and the defect is applied last. ServiceClientToken and IDTokenAsAccess are
// other kinds of token with claims of their own: opts do not apply to them.
// An unknown defect panics.
func (m *Minter) Bad(d Defect, opts ...TokenOption) string {
	m.mu.Lock()
	kid, key := m.signKid, m.signKey
	other := firstOtherKey(m, kid)
	outsider := m.outsider
	m.mu.Unlock()

	c := m.claims(opts)
	now := m.now()
	good := func() string { return es256(kid, key, "at+jwt", c) }
	withClaims := func(f func(map[string]any)) string { f(c); return good() }

	switch d {
	case Expired:
		return withClaims(func(c map[string]any) { c["exp"] = now.Add(-2 * time.Minute).Unix() })
	case NotYetValid:
		return withClaims(func(c map[string]any) { c["nbf"] = now.Add(2 * time.Minute).Unix() })
	case MissingExp:
		return withClaims(func(c map[string]any) { delete(c, "exp") })
	case WrongIssuer:
		return withClaims(func(c map[string]any) { c["iss"] = "https://evil.example.test" })
	case IssuerTrailingSlash:
		return withClaims(func(c map[string]any) { c["iss"] = m.Issuer() + "/" })
	case WrongAudience:
		return withClaims(func(c map[string]any) { c["aud"] = []string{"someone-else"} })
	case MissingAudience:
		return withClaims(func(c map[string]any) { delete(c, "aud") })
	case EmptyAudienceArray:
		return withClaims(func(c map[string]any) { c["aud"] = []string{} })
	case ServiceClientToken:
		sc := map[string]any{
			"iss": m.Issuer(), "sub": "svc-ci", "aud": m.Issuer(), "client_id": "svc-ci", "tenant_id": m.tenant, "scope": "users:read",
			"exp": now.Add(m.ttl).Unix(), "iat": now.Add(-time.Minute).Unix(), "nbf": now.Add(-time.Minute).Unix(), "jti": "iamtest-service",
		}
		return es256(kid, key, "at+jwt", sc)
	case IDTokenAsAccess:
		id := map[string]any{
			"iss": m.Issuer(), "sub": Account, "aud": []string{m.audience}, "azp": m.audience, "exp": now.Add(5 * time.Minute).Unix(), "iat": now.Add(-time.Minute).Unix(),
			"nonce": "n-0S6_WzA2Mj", "sid": SessionID, "tenant_id": m.tenant, "acr": ACRPassword, "amr": []string{"pwd"}, "at_hash": "JsTUCacKLDibKIsHLVrVog",
		}
		return es256(kid, key, "JWT", id)
	case WrongTypLogout:
		return es256(kid, key, "logout+jwt", c)
	case TypUppercase:
		return es256(kid, key, "AT+JWT", c)
	case TypApplicationJWT:
		return es256(kid, key, "application/at+jwt", c)
	case MissingTyp:
		return es256(kid, key, "", c)
	case MissingKid:
		return es256("", key, "at+jwt", c)
	case UnknownKid:
		return es256("iamtest-key-unknown", key, "at+jwt", c)
	case BadSignature:
		return es256(kid, outsider, "at+jwt", c)
	case WrongKeyForKid:
		return es256(kid, other, "at+jwt", c)
	case AlgNone:
		return compact(hdr("none", "at+jwt", kid), c, func(string) []byte { return nil })
	case AlgNoneWithSignature:
		return compact(hdr("none", "at+jwt", kid), c, func(in string) []byte { return ecdsaRaw(key, in) })
	case AlgNoneUppercase:
		return compact(hdr("NONE", "at+jwt", kid), c, func(string) []byte { return nil })
	case AlgHS256PublicKey:
		der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
		if err != nil {
			panic(fmt.Sprintf("iamtest: %v", err))
		}
		secret := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
		return compact(hdr("HS256", "at+jwt", kid), c, func(in string) []byte {
			mac := hmac.New(sha256.New, secret)
			mac.Write([]byte(in))
			return mac.Sum(nil)
		})
	case AlgRS256OnECKey:
		return compact(hdr("RS256", "at+jwt", kid), c, func(in string) []byte { return ecdsaRaw(key, in) })
	case AlgES384:
		return compact(hdr("ES384", "at+jwt", kid), c, func(in string) []byte { return ecdsaRaw(key, in) })
	case HeaderJku:
		h := hdr("ES256", "at+jwt", kid)
		h["jku"] = "https://evil.example.test/jwks.json"
		return compact(h, c, func(in string) []byte { return ecdsaRaw(key, in) })
	case HeaderEmbeddedJWK:
		h := hdr("ES256", "at+jwt", kid)
		pub, err := jose.JSONWebKey{Key: &outsider.PublicKey, KeyID: kid, Algorithm: "ES256", Use: "sig"}.MarshalJSON()
		if err != nil {
			panic(fmt.Sprintf("iamtest: %v", err))
		}
		var jwk map[string]any
		_ = json.Unmarshal(pub, &jwk)
		h["jwk"] = jwk
		return compact(h, c, func(in string) []byte { return ecdsaRaw(outsider, in) })
	case HeaderX5u:
		h := hdr("ES256", "at+jwt", kid)
		h["x5u"] = "https://evil.example.test/cert.pem"
		return compact(h, c, func(in string) []byte { return ecdsaRaw(key, in) })
	case HeaderX5c:
		h := hdr("ES256", "at+jwt", kid)
		h["x5c"] = []string{"MIIBdummycertificatebase64"}
		return compact(h, c, func(in string) []byte { return ecdsaRaw(key, in) })
	case HeaderCritUnknown:
		h := hdr("ES256", "at+jwt", kid)
		h["crit"] = []string{"exp-ext"}
		h["exp-ext"] = true
		return compact(h, c, func(in string) []byte { return ecdsaRaw(key, in) })
	case TamperedPayload:
		parts := strings.Split(good(), ".")
		forged := m.claims(opts)
		forged["tenant_id"] = m.foreign
		forged["permissions"] = []string{"inventory:read", "inventory:write", "inventory:admin"}
		return parts[0] + "." + b64(mustJSON(forged)) + "." + parts[2]
	case NotAJWT:
		return "not-a-token"
	case TwoParts:
		return strings.Join(strings.Split(good(), ".")[:2], ".")
	case FourParts:
		return good() + ".extra"
	case JWEShaped:
		return "a.b.c.d.e"
	case MissingSub:
		return withClaims(func(c map[string]any) { delete(c, "sub") })
	case EmptySub:
		return withClaims(func(c map[string]any) { c["sub"] = "" })
	case MissingTenantID:
		return withClaims(func(c map[string]any) { delete(c, "tenant_id") })
	case EmptyTenantID:
		return withClaims(func(c map[string]any) { c["tenant_id"] = "" })
	case TenantIDNotAString:
		return withClaims(func(c map[string]any) { c["tenant_id"] = 42 })
	case TenantIDWithoutPrefix:
		return withClaims(func(c map[string]any) { c["tenant_id"] = strings.TrimPrefix(m.tenant, "ten_") })
	case TenantIDSlug:
		return withClaims(func(c map[string]any) { c["tenant_id"] = "acme" })
	case TenantIDUppercase:
		return withClaims(func(c map[string]any) { c["tenant_id"] = "TEN_" + strings.TrimPrefix(m.tenant, "ten_") })
	case TenantIDUppercaseHex:
		return withClaims(func(c map[string]any) {
			c["tenant_id"] = "ten_" + strings.ToUpper(strings.TrimPrefix(m.tenant, "ten_"))
		})
	case TenantIDPadded:
		return withClaims(func(c map[string]any) { c["tenant_id"] = m.tenant + " " })
	case ForeignTenant:
		return withClaims(func(c map[string]any) { c["tenant_id"] = m.foreign })
	}
	panic(fmt.Sprintf("iamtest: unknown defect %q", string(d)))
}

// firstOtherKey is a published key other than the signing one (the second
// published key), for a signature that is genuine but under the wrong kid.
// The caller holds m.mu.
func firstOtherKey(m *Minter, signKid string) *ecdsa.PrivateKey {
	for _, kid := range m.kidOrder {
		if kid != signKid {
			return m.published[kid]
		}
	}
	return m.outsider
}
