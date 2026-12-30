// Command contractvectors generates the shared test vectors of the
// resource-server contract (docs/13): good and bad access tokens, the public
// JWKS they verify with, a fixed verifier clock and the expected result of
// each. The Go middleware, every recipe and the iam-conformance CLI run the
// same file.
//
//	go run ./tools/contractvectors            # writes sdk/testvectors/v1/vectors.json
//	go run ./tools/contractvectors -out FILE
//
// The signing keys are derived from fixed seeds, so no private key is stored
// anywhere. ECDSA signatures are randomised, so a regenerated file differs
// byte for byte but not in meaning; the committed file is the reference.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"math/big"
	"os"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// Version is the contract version the vectors belong to (docs/13).
const Version = "1.0"

const (
	issuer   = "https://iam.example.test"
	audience = "inventory-web"
	tenantA  = "ten_01900000-0000-7000-8000-00000000000a" // the Tenant that owns the requested data
	tenantB  = "ten_01900000-0000-7000-8000-00000000000b" // another Tenant
	account  = "acc_01900000-0000-7000-8000-0000000000a1"
	session  = "01900000-0000-7000-8000-0000000000e1"

	acrPwd = "urn:iam:acr:pwd" // #nosec G101 -- an ACR identifier, not a credential
	acrMFA = "urn:iam:acr:mfa"
	acrPHR = "urn:iam:acr:phr"

	noHeader = "<none>" // Authorization value for "send no Authorization header"
)

// now is the verifier's clock for every case.
var now = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)

// Vectors is the file.
type Vectors struct {
	ContractVersion string         `json:"contract_version"`
	Description     string         `json:"description"`
	Issuer          string         `json:"issuer"`
	Audience        string         `json:"audience"`
	Now             int64          `json:"now"`
	Tenants         map[string]any `json:"tenants"`
	JWKS            map[string]any `json:"jwks"`
	Cases           []Case         `json:"cases"`
}

// Case is one request and what a conforming resource server does with it.
type Case struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Token       string `json:"token"`
	// Authorization is the header value, {token} replaced by Token; the
	// string "<none>" means no Authorization header at all.
	Authorization   string   `json:"authorization"`
	TenantOfRequest string   `json:"tenant_of_request"`
	Require         *Require `json:"require,omitempty"`
	Expect          Expect   `json:"expect"`
}

// Require is what the endpoint demands beyond a valid token.
type Require struct {
	Permission string `json:"permission,omitempty"`
	Role       string `json:"role,omitempty"`
	ACR        string `json:"acr,omitempty"`
}

// Expect is the outcome. Result is "accept" or "reject".
type Expect struct {
	Result    string     `json:"result"`
	Status    int        `json:"status,omitempty"`
	Error     *string    `json:"error,omitempty"`      // the WWW-Authenticate error; null: none
	ACRValues string     `json:"acr_values,omitempty"` // the acr_values attribute of WWW-Authenticate (RFC 9470)
	Principal *Principal `json:"principal,omitempty"`
}

// Principal is what the verifier hands the application on accept.
type Principal struct {
	AccountID   string   `json:"account_id"`
	TenantID    string   `json:"tenant_id"`
	ClientID    string   `json:"client_id"`
	SessionID   string   `json:"session_id,omitempty"`
	Roles       []string `json:"roles"`
	Permissions []string `json:"permissions"`
	AMR         []string `json:"amr,omitempty"`
	ACR         string   `json:"acr,omitempty"`
}

func str(s string) *string { return &s }

type keys struct {
	k1, k2, outsider *ecdsa.PrivateKey
}

func derive(seed string) *ecdsa.PrivateKey {
	sum := sha256.Sum256([]byte(seed))
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), sum[:])
	if err != nil {
		panic(fmt.Sprintf("seed %q gives no key: %v", seed, err))
	}
	return k
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// ecdsaRaw signs with ES256 and returns the JWS form: r and s, 32 bytes each.
func ecdsaRaw(k *ecdsa.PrivateKey, input string) []byte {
	h := sha256.Sum256([]byte(input))
	der, err := ecdsa.SignASN1(rand.Reader, k, h[:])
	if err != nil {
		panic(err)
	}
	var sig struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &sig); err != nil {
		panic(err)
	}
	out := make([]byte, 64)
	sig.R.FillBytes(out[:32])
	sig.S.FillBytes(out[32:])
	return out
}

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

// compact builds header.payload.signature with the given signer.
func compact(h header, claims map[string]any, sign func(input string) []byte) string {
	input := b64(mustJSON(h)) + "." + b64(mustJSON(claims))
	return input + "." + b64(sign(input))
}

func (k keys) es256(kid string, key *ecdsa.PrivateKey, typ string, claims map[string]any) string {
	return compact(hdr("ES256", typ, kid), claims, func(in string) []byte { return ecdsaRaw(key, in) })
}

// accessClaims are the claims of a good access token (docs/13 §2.2).
func accessClaims() map[string]any {
	return map[string]any{
		"iss": issuer, "sub": account, "aud": []string{audience}, "client_id": audience,
		"exp": now.Unix() + 600, "iat": now.Unix() - 60, "nbf": now.Unix() - 60, "jti": "01900000-0000-7000-8000-00000000f001",
		"scope": "openid roles inventory:read", "tenant_id": tenantA, "sid": session,
		"acr": acrPwd, "amr": []string{"pwd"}, "auth_time": now.Unix() - 60,
		"roles": []string{"inventory-manager"}, "permissions": []string{"inventory:read", "inventory:write"},
	}
}

func principal(claims map[string]any) *Principal {
	p := &Principal{
		AccountID: claims["sub"].(string), TenantID: claims["tenant_id"].(string), ClientID: claims["client_id"].(string),
		Roles: []string{}, Permissions: []string{},
	}
	if v, ok := claims["sid"].(string); ok {
		p.SessionID = v
	}
	if v, ok := claims["roles"].([]string); ok {
		p.Roles = v
	}
	if v, ok := claims["permissions"].([]string); ok {
		p.Permissions = v
	}
	if v, ok := claims["amr"].([]string); ok {
		p.AMR = v
	}
	if v, ok := claims["acr"].(string); ok {
		p.ACR = v
	}
	return p
}

// build returns the vectors.
func build() Vectors {
	k := keys{k1: derive("iam resource-server contract vectors v1: key 1"), k2: derive("iam resource-server contract vectors v1: key 2"),
		outsider: derive("iam resource-server contract vectors v1: key that is not published")}
	jwk := func(kid string, key *ecdsa.PrivateKey) any {
		b, err := jose.JSONWebKey{Key: &key.PublicKey, KeyID: kid, Algorithm: "ES256", Use: "sig"}.MarshalJSON()
		if err != nil {
			panic(err)
		}
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		return m
	}
	jwks := map[string]any{"keys": []any{jwk("vec-key-1", k.k1), jwk("vec-key-2", k.k2)}}
	pubDER, err := x509.MarshalPKIXPublicKey(&k.k1.PublicKey)
	if err != nil {
		panic(err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})

	var cases []Case
	add := func(c Case) {
		if c.Authorization == "" {
			c.Authorization = "Bearer {token}"
		}
		if c.TenantOfRequest == "" {
			c.TenantOfRequest = tenantA
		}
		cases = append(cases, c)
	}
	// mod changes the claims of a good token and signs it with key 1.
	mod := func(f func(c map[string]any)) string {
		c := accessClaims()
		f(c)
		return k.es256("vec-key-1", k.k1, "at+jwt", c)
	}
	accept := func(name, desc string, claims map[string]any, token string, req *Require) {
		add(Case{Name: name, Description: desc, Token: token, Require: req,
			Expect: Expect{Result: "accept", Principal: principal(claims)}})
	}
	reject := func(name, desc, token string, status int, errCode *string) {
		add(Case{Name: name, Description: desc, Token: token, Expect: Expect{Result: "reject", Status: status, Error: errCode}})
	}
	invalid := func(name, desc, token string) { reject(name, desc, token, 401, str("invalid_token")) }

	// --- accepted -------------------------------------------------------
	good := accessClaims()
	accept("valid", "A good access token: right issuer, audience, Tenant, typ and signature.", good, k.es256("vec-key-1", k.k1, "at+jwt", good), nil)
	{
		c := accessClaims()
		accept("valid_second_key", "Signed by a second published key (key rotation): the verifier picks the key by kid.", c, k.es256("vec-key-2", k.k2, "at+jwt", c), nil)
	}
	{
		c := accessClaims()
		c["aud"] = []string{"another-api", audience}
		accept("valid_audience_array", "aud lists several audiences; one of them is ours.", c, k.es256("vec-key-1", k.k1, "at+jwt", c), nil)
	}
	{
		c := accessClaims()
		c["aud"] = audience
		accept("valid_audience_string", "aud is a plain string equal to our audience.", c, k.es256("vec-key-1", k.k1, "at+jwt", c), nil)
	}
	{
		c := accessClaims()
		c["exp"] = now.Unix() - 30
		accept("valid_expired_within_skew", "exp passed 30 s ago: inside the 60 s skew, still accepted.", c, k.es256("vec-key-1", k.k1, "at+jwt", c), nil)
	}
	{
		c := accessClaims()
		c["nbf"] = now.Unix() + 30
		accept("valid_nbf_within_skew", "nbf is 30 s ahead: inside the 60 s skew, still accepted.", c, k.es256("vec-key-1", k.k1, "at+jwt", c), nil)
	}
	{
		c := accessClaims()
		c["employee_id"] = "E-1042"
		c["tenant"] = "acme"
		c["future_claim"] = map[string]any{"nested": []int{1, 2}}
		accept("valid_unknown_claims", "Claims the verifier does not know (a mapped claim, a future claim) are ignored.", c, k.es256("vec-key-1", k.k1, "at+jwt", c), nil)
	}
	{
		c := accessClaims()
		delete(c, "roles")
		delete(c, "permissions")
		c["scope"] = "openid"
		accept("valid_without_roles_scope", "A token without the roles scope has no roles or permissions claims: authenticated, with an empty Principal authority.", c, k.es256("vec-key-1", k.k1, "at+jwt", c), nil)
	}
	{
		c := accessClaims()
		add(Case{Name: "valid_bearer_lowercase", Description: "The auth scheme name is case-insensitive (RFC 7235): 'bearer' is accepted.",
			Token: k.es256("vec-key-1", k.k1, "at+jwt", c), Authorization: "bearer {token}", Expect: Expect{Result: "accept", Principal: principal(c)}})
	}
	accept("valid_permission_held", "The endpoint requires inventory:write; the token has it.", good, k.es256("vec-key-1", k.k1, "at+jwt", good), &Require{Permission: "inventory:write"})
	accept("valid_role_held", "The endpoint requires the role inventory-manager; the token has it.", good, k.es256("vec-key-1", k.k1, "at+jwt", good), &Require{Role: "inventory-manager"})
	{
		c := accessClaims()
		c["acr"], c["amr"] = acrMFA, []string{"pwd", "otp"}
		accept("valid_acr_met", "The endpoint requires urn:iam:acr:mfa; the token reached it.", c, k.es256("vec-key-1", k.k1, "at+jwt", c), &Require{ACR: acrMFA})
	}
	{
		c := accessClaims()
		c["acr"], c["amr"] = acrPHR, []string{"pwd", "hwk"}
		accept("valid_acr_stronger", "A phishing-resistant login (phr) satisfies a requirement of mfa: pwd < mfa < phr.", c, k.es256("vec-key-1", k.k1, "at+jwt", c), &Require{ACR: acrMFA})
	}

	// --- rejected: the token (401 invalid_token) -------------------------
	invalid("expired", "exp passed 2 minutes ago: beyond the 60 s skew.", mod(func(c map[string]any) { c["exp"] = now.Unix() - 120 }))
	invalid("not_yet_valid", "nbf is 2 minutes ahead: beyond the 60 s skew.", mod(func(c map[string]any) { c["nbf"] = now.Unix() + 120 }))
	invalid("missing_exp", "No exp: a token without an expiry is never accepted.", mod(func(c map[string]any) { delete(c, "exp") }))
	invalid("wrong_issuer", "iss names another issuer.", mod(func(c map[string]any) { c["iss"] = "https://evil.example.test" }))
	invalid("issuer_trailing_slash", "iss differs only by a trailing slash: the comparison is exact, no normalisation.", mod(func(c map[string]any) { c["iss"] = issuer + "/" }))
	invalid("wrong_audience", "aud does not contain our audience.", mod(func(c map[string]any) { c["aud"] = []string{"someone-else"} }))
	invalid("missing_audience", "No aud.", mod(func(c map[string]any) { delete(c, "aud") }))
	invalid("empty_audience_array", "aud is an empty array.", mod(func(c map[string]any) { c["aud"] = []string{} }))
	{
		c := map[string]any{
			"iss": issuer, "sub": "svc-ci", "aud": issuer, "client_id": "svc-ci", "tenant_id": tenantA, "scope": "users:read",
			"exp": now.Unix() + 600, "iat": now.Unix() - 60, "nbf": now.Unix() - 60, "jti": "01900000-0000-7000-8000-00000000f002",
		}
		invalid("service_client_token", "A Service Client token: aud is the issuer, for the Management API only. Never accepted by a resource server.", k.es256("vec-key-1", k.k1, "at+jwt", c))
	}
	{
		c := map[string]any{
			"iss": issuer, "sub": account, "aud": []string{audience}, "azp": audience, "exp": now.Unix() + 300, "iat": now.Unix() - 60,
			"nonce": "n-0S6_WzA2Mj", "sid": session, "tenant_id": tenantA, "acr": acrPwd, "amr": []string{"pwd"}, "at_hash": "JsTUCacKLDibKIsHLVrVog",
		}
		invalid("id_token_as_access_token", "An ID token (typ JWT) presented as an access token. Right issuer, audience and signature, wrong typ.", k.es256("vec-key-1", k.k1, "JWT", c))
	}
	{
		c := accessClaims()
		invalid("wrong_typ_logout", "A logout token typ presented as an access token.", k.es256("vec-key-1", k.k1, "logout+jwt", c))
		invalid("missing_typ", "No typ header.", k.es256("vec-key-1", k.k1, "", c))
		invalid("missing_kid", "No kid header: the key cannot be found.", k.es256("", k.k1, "at+jwt", c))
		invalid("unknown_kid", "kid names a key that is not in the JWKS.", k.es256("vec-key-unknown", k.k1, "at+jwt", c))
		invalid("bad_signature", "Signed by a key that is not published, with the kid of a published one.", k.es256("vec-key-1", k.outsider, "at+jwt", c))
		invalid("wrong_key_for_kid", "Signed by published key 2 but claiming kid vec-key-1.", k.es256("vec-key-1", k.k2, "at+jwt", c))

		// alg none: header and payload only, empty signature.
		none := compact(hdr("none", "at+jwt", "vec-key-1"), c, func(string) []byte { return nil })
		invalid("alg_none", "alg none with an empty signature.", none)
		invalid("alg_none_with_signature_part", "alg none, but the signature part holds a real ES256 signature over the signing input.",
			compact(hdr("none", "at+jwt", "vec-key-1"), c, func(in string) []byte { return ecdsaRaw(k.k1, in) }))
		invalid("alg_none_uppercase", "alg 'NONE': allow-lists are exact, and none in any spelling is rejected.", compact(hdr("NONE", "at+jwt", "vec-key-1"), c, func(string) []byte { return nil }))
		// HS256 confusion: signed with the public key as the HMAC secret.
		invalid("alg_hs256_public_key_as_secret", "HS256 signed with the PEM of the public key as the HMAC secret (algorithm confusion).",
			compact(hdr("HS256", "at+jwt", "vec-key-1"), c, func(in string) []byte {
				m := hmac.New(sha256.New, pubPEM)
				m.Write([]byte(in))
				return m.Sum(nil)
			}))
		invalid("alg_rs256_on_ec_key", "RS256 in the header, an ES256 signature, an EC key: the algorithm does not fit the key.",
			compact(hdr("RS256", "at+jwt", "vec-key-1"), c, func(in string) []byte { return ecdsaRaw(k.k1, in) }))
		invalid("alg_es384", "ES384 is not in the allow-list.", compact(hdr("ES384", "at+jwt", "vec-key-1"), c, func(in string) []byte { return ecdsaRaw(k.k1, in) }))

		hd := hdr("ES256", "at+jwt", "vec-key-1")
		hd["jku"] = "https://evil.example.test/jwks.json"
		invalid("header_jku", "A jku header: keys named by the token are never used. (Valid signature, right key.)", compact(hd, c, func(in string) []byte { return ecdsaRaw(k.k1, in) }))
		hd = hdr("ES256", "at+jwt", "vec-key-1")
		hd["jwk"] = jwk("vec-key-1", k.outsider)
		invalid("header_embedded_jwk", "A jwk header carrying a key: never used, the token is rejected.", compact(hd, c, func(in string) []byte { return ecdsaRaw(k.outsider, in) }))
		hd = hdr("ES256", "at+jwt", "vec-key-1")
		hd["x5u"] = "https://evil.example.test/cert.pem"
		invalid("header_x5u", "An x5u header: a certificate URL named by the token is never used. (Valid signature, right key.)", compact(hd, c, func(in string) []byte { return ecdsaRaw(k.k1, in) }))
		hd = hdr("ES256", "at+jwt", "vec-key-1")
		hd["x5c"] = []string{"MIIBdummycertificatebase64"}
		invalid("header_x5c", "An x5c header carrying a certificate chain: never used. (Valid signature, right key.)", compact(hd, c, func(in string) []byte { return ecdsaRaw(k.k1, in) }))
		invalid("typ_uppercase", "typ 'AT+JWT': the comparison is exact and lowercase.", k.es256("vec-key-1", k.k1, "AT+JWT", c))
		invalid("typ_application_at_jwt", "typ 'application/at+jwt', allowed by RFC 9068 but never issued here: rejected.", k.es256("vec-key-1", k.k1, "application/at+jwt", c))
		hd = hdr("ES256", "at+jwt", "vec-key-1")
		hd["crit"] = []string{"exp-ext"}
		hd["exp-ext"] = true
		invalid("header_crit_unknown", "A crit header naming an extension the verifier does not understand.", compact(hd, c, func(in string) []byte { return ecdsaRaw(k.k1, in) }))
	}
	{
		// Payload swapped after signing: signature of Tenant A's token, claims of Tenant B.
		a := accessClaims()
		tok := strings.Split(k.es256("vec-key-1", k.k1, "at+jwt", a), ".")
		b := accessClaims()
		b["tenant_id"] = tenantB
		b["permissions"] = []string{"inventory:read", "inventory:write", "inventory:admin"}
		invalid("tampered_payload", "The payload was replaced after signing (another Tenant, more permissions); the signature no longer fits.", tok[0]+"."+b64(mustJSON(b))+"."+tok[2])
	}
	valid := k.es256("vec-key-1", k.k1, "at+jwt", accessClaims())
	invalid("not_a_jwt", "Not a JWT at all.", "not-a-token")
	invalid("two_parts", "Two parts only.", strings.Join(strings.Split(valid, ".")[:2], "."))
	invalid("four_parts", "Four parts.", valid+".extra")
	invalid("jwe_shaped", "Five parts, as a JWE: only JWS compact serialization is accepted.", "a.b.c.d.e")
	invalid("missing_sub", "No sub.", mod(func(c map[string]any) { delete(c, "sub") }))
	invalid("empty_sub", "An empty sub.", mod(func(c map[string]any) { c["sub"] = "" }))

	// --- rejected: the Tenant ----------------------------------------------
	invalid("missing_tenant_id", "No tenant_id: mandatory in every access token.", mod(func(c map[string]any) { delete(c, "tenant_id") }))
	invalid("empty_tenant_id", "An empty tenant_id.", mod(func(c map[string]any) { c["tenant_id"] = "" }))
	invalid("tenant_id_not_a_string", "tenant_id is a number.", mod(func(c map[string]any) { c["tenant_id"] = 42 }))
	invalid("tenant_id_without_prefix", "tenant_id is a bare UUID: the ten_ prefix is part of the value.", mod(func(c map[string]any) { c["tenant_id"] = strings.TrimPrefix(tenantA, "ten_") }))
	invalid("tenant_id_slug", "tenant_id is a slug, not a ten_<uuid>.", mod(func(c map[string]any) { c["tenant_id"] = "acme" }))
	invalid("tenant_id_uppercase", "tenant_id with an uppercase UUID: the form is lowercase only.", mod(func(c map[string]any) { c["tenant_id"] = strings.ToUpper(tenantA[:4]) + tenantA[4:] }))
	invalid("tenant_id_uppercase_hex", "Uppercase hex digits in the UUID.", mod(func(c map[string]any) { c["tenant_id"] = "ten_" + strings.ToUpper(strings.TrimPrefix(tenantA, "ten_")) }))
	invalid("tenant_id_padded", "tenant_id with trailing whitespace.", mod(func(c map[string]any) { c["tenant_id"] = tenantA + " " }))
	add(Case{Name: "foreign_tenant", Description: "A good token of Tenant B used on data of Tenant A: authenticated, but the Tenant does not match. 403, revealing nothing about A.",
		Token: mod(func(c map[string]any) { c["tenant_id"] = tenantB }), Expect: Expect{Result: "reject", Status: 403, Error: str("insufficient_scope")}})
	add(Case{Name: "foreign_tenant_request", Description: "A good token of Tenant A used on data of Tenant B.",
		Token: valid, TenantOfRequest: tenantB, Expect: Expect{Result: "reject", Status: 403, Error: str("insufficient_scope")}})

	// --- rejected: authorization -------------------------------------------
	forbid := func(name, desc string, claims map[string]any, req *Require) {
		add(Case{Name: name, Description: desc, Token: k.es256("vec-key-1", k.k1, "at+jwt", claims), Require: req,
			Expect: Expect{Result: "reject", Status: 403, Error: str("insufficient_scope")}})
	}
	forbid("missing_permission", "The endpoint requires inventory:admin; the token does not have it.", accessClaims(), &Require{Permission: "inventory:admin"})
	{
		c := accessClaims()
		c["permissions"] = []string{"Inventory:Write"}
		forbid("permission_case_sensitive", "Permissions match exactly: 'Inventory:Write' is not 'inventory:write'.", c, &Require{Permission: "inventory:write"})
		c = accessClaims()
		c["permissions"] = []string{"inventory:write:all"}
		forbid("permission_prefix_not_enough", "A longer Permission does not satisfy a shorter one: no prefix matching.", c, &Require{Permission: "inventory:write"})
		c = accessClaims()
		c["permissions"] = []string{"inventory:*"}
		forbid("permission_wildcard_not_honoured", "No wildcards: 'inventory:*' grants nothing by itself.", c, &Require{Permission: "inventory:write"})
		c = accessClaims()
		delete(c, "permissions")
		delete(c, "roles")
		c["scope"] = "openid"
		forbid("permission_required_no_claims", "The endpoint requires a Permission; the token has no permissions claim (no roles scope).", c, &Require{Permission: "inventory:read"})
		c = accessClaims()
		c["permissions"] = "inventory:write"
		forbid("permissions_not_an_array", "permissions is a string, not an array: nothing is granted.", c, &Require{Permission: "inventory:write"})
	}
	forbid("missing_role", "The endpoint requires the role auditor; the token has inventory-manager.", accessClaims(), &Require{Role: "auditor"})
	{
		c := accessClaims()
		add(Case{Name: "acr_too_low", Description: "The endpoint requires urn:iam:acr:mfa; the token is a password login. 401 insufficient_user_authentication with the needed acr_values (RFC 9470).",
			Token: k.es256("vec-key-1", k.k1, "at+jwt", c), Require: &Require{ACR: acrMFA},
			Expect: Expect{Result: "reject", Status: 401, Error: str("insufficient_user_authentication"), ACRValues: acrMFA}})
	}
	// The stages answer in a fixed order: Tenant before Permission before assurance.
	{
		c := accessClaims()
		c["tenant_id"] = tenantB
		add(Case{Name: "order_tenant_before_assurance", Description: "Foreign Tenant and too low an assurance at once: the Tenant is decided first, 403.",
			Token: k.es256("vec-key-1", k.k1, "at+jwt", c), Require: &Require{ACR: acrMFA}, Expect: Expect{Result: "reject", Status: 403, Error: str("insufficient_scope")}})
		c = accessClaims()
		add(Case{Name: "order_permission_before_assurance", Description: "A missing Permission and too low an assurance at once: the Permission is decided first, 403 (a Step-up would not help).",
			Token: k.es256("vec-key-1", k.k1, "at+jwt", c), Require: &Require{Permission: "inventory:admin", ACR: acrMFA}, Expect: Expect{Result: "reject", Status: 403, Error: str("insufficient_scope")}})
	}

	// --- rejected: transport -------------------------------------------------
	add(Case{Name: "no_authorization_header", Description: "No Authorization header: 401 with WWW-Authenticate: Bearer and no error code (RFC 6750 §3.1).",
		Token: valid, Authorization: noHeader, Expect: Expect{Result: "reject", Status: 401}})
	add(Case{Name: "basic_scheme", Description: "Another scheme (Basic): not a Bearer credential, no error code.",
		Token: valid, Authorization: "Basic dXNlcjpwYXNz", Expect: Expect{Result: "reject", Status: 401}})
	add(Case{Name: "bearer_without_token", Description: "'Bearer' with nothing after it.",
		Token: "", Authorization: "Bearer", Expect: Expect{Result: "reject", Status: 401}})

	return Vectors{
		ContractVersion: Version,
		Description:     "Test vectors of the IAM resource-server contract (docs/13). Generated by tools/contractvectors; see sdk/testvectors/v1/README.md.",
		Issuer:          issuer, Audience: audience, Now: now.Unix(),
		Tenants: map[string]any{"data_owner": tenantA, "other": tenantB},
		JWKS:    jwks, Cases: cases,
	}
}

func main() {
	out := flag.String("out", "sdk/testvectors/v1/vectors.json", "file to write")
	flag.Parse()
	b, err := json.MarshalIndent(build(), "", "  ")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := os.WriteFile(*out, append(b, '\n'), 0o644); err != nil { // #nosec G306 -- public test data
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("wrote %s (%d cases)\n", *out, len(build().Cases))
}
