package main

import (
	"crypto/ecdsa"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"
)

// structural cases are not tokens a signature check can say anything about.
// header_crit_unknown is one too: go-jose itself refuses a token with a crit
// header it does not understand, before any signature check; the token is
// signed correctly by construction.
var structural = []string{
	"not_a_jwt", "two_parts", "four_parts", "jwe_shaped", "empty_token",
	"no_authorization_header", "basic_scheme", "bearer_without_token", "header_crit_unknown",
}

// brokenSignature are the cases whose point is that the signature does not
// verify under the published key of their kid (or that the algorithm is not
// a signature algorithm we accept).
var brokenSignature = []string{
	"bad_signature", "wrong_key_for_kid", "tampered_payload", "alg_none", "alg_none_with_signature_part",
	"alg_none_uppercase", "alg_hs256_public_key_as_secret", "alg_rs256_on_ec_key", "alg_es384", "header_embedded_jwk",
}

func publicKeys(t *testing.T, jwks map[string]any) map[string]*ecdsa.PublicKey {
	t.Helper()
	b, err := json.Marshal(jwks)
	if err != nil {
		t.Fatal(err)
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(b, &set); err != nil {
		t.Fatal(err)
	}
	out := map[string]*ecdsa.PublicKey{}
	for _, k := range set.Keys {
		pub, ok := k.Key.(*ecdsa.PublicKey)
		if !ok || k.IsPublic() == false {
			t.Fatalf("key %s is not a public EC key", k.KeyID)
		}
		out[k.KeyID] = pub
	}
	return out
}

// verifies reports whether the token's ES256 signature is valid under the
// published key named by `kid`, or under any published key when kid is "".
func verifies(token, kid string, keys map[string]*ecdsa.PublicKey) bool {
	jws, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		return false
	}
	for id, pub := range keys {
		if kid != "" && id != kid {
			continue
		}
		if _, err := jws.Verify(pub); err == nil {
			return true
		}
	}
	return false
}

func kidOf(token string) string {
	jws, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{jose.ES256, jose.RS256, jose.ES384, jose.HS256})
	if err != nil || len(jws.Signatures) == 0 {
		return ""
	}
	return jws.Signatures[0].Header.KeyID
}

func checkVectors(t *testing.T, v Vectors) {
	t.Helper()
	if v.ContractVersion != Version || v.Issuer != issuer || v.Audience != audience || v.Now != now.Unix() {
		t.Errorf("header of the vectors: %+v", v.ContractVersion)
	}
	keys := publicKeys(t, v.JWKS)
	if len(keys) != 2 {
		t.Fatalf("%d published keys, want 2", len(keys))
	}
	seen := map[string]bool{}
	for _, c := range v.Cases {
		if seen[c.Name] {
			t.Errorf("duplicate case %s", c.Name)
		}
		seen[c.Name] = true
		if c.Description == "" || c.Authorization == "" || c.TenantOfRequest == "" {
			t.Errorf("%s: incomplete case", c.Name)
		}
		switch c.Expect.Result {
		case "accept":
			if c.Expect.Status != 0 || c.Expect.Principal == nil || c.Expect.Error != nil {
				t.Errorf("%s: an accept has a status or error, or no Principal", c.Name)
			}
			if !verifies(c.Token, "", keys) {
				t.Errorf("%s: an accepted token does not verify", c.Name)
			}
		case "reject":
			if c.Expect.Status != 401 && c.Expect.Status != 403 || c.Expect.Principal != nil {
				t.Errorf("%s: a reject needs 401 or 403 and no Principal", c.Name)
			}
		default:
			t.Errorf("%s: result %q", c.Name, c.Expect.Result)
		}
		switch {
		case slices.Contains(structural, c.Name):
		case slices.Contains(brokenSignature, c.Name):
			if verifies(c.Token, kidOf(c.Token), keys) {
				t.Errorf("%s: its signature must not verify, but does", c.Name)
			}
		case c.Expect.Result == "reject":
			// Every other rejection differs from a good token in one way
			// that is not the signature: so the signature is intact.
			if !verifies(c.Token, "", keys) {
				t.Errorf("%s: a rejection for a reason other than the signature, but the signature does not verify", c.Name)
			}
		}
		if c.Expect.Status == 403 && (c.Expect.Error == nil || *c.Expect.Error != "insufficient_scope") {
			t.Errorf("%s: a 403 is insufficient_scope", c.Name)
		}
	}
	// The cases the contract names must all be there.
	for _, name := range []string{"valid", "expired", "alg_none", "alg_hs256_public_key_as_secret", "unknown_kid", "missing_tenant_id",
		"foreign_tenant", "missing_permission", "wrong_audience", "wrong_issuer", "tampered_payload", "acr_too_low"} {
		if !seen[name] {
			t.Errorf("missing case %s", name)
		}
	}
}

func TestGeneratedVectors(t *testing.T) { checkVectors(t, build()) }

// TestCommittedVectorsAreCurrent: the committed file is what the generator
// would write, in the cases it has (tokens differ by their random
// signatures, nothing else), and its tokens verify.
func TestCommittedVectorsAreCurrent(t *testing.T) {
	raw, err := os.ReadFile("../../sdk/testvectors/v1/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var committed Vectors
	if err := json.Unmarshal(raw, &committed); err != nil {
		t.Fatal(err)
	}
	checkVectors(t, committed)
	fresh := build()
	var a, b []string
	for _, c := range committed.Cases {
		a = append(a, c.Name+"|"+c.Description+"|"+c.Expect.Result+"|"+c.Authorization)
	}
	for _, c := range fresh.Cases {
		b = append(b, c.Name+"|"+c.Description+"|"+c.Expect.Result+"|"+c.Authorization)
	}
	if !slices.Equal(a, b) {
		t.Fatalf("sdk/testvectors/v1/vectors.json is out of date: run `make vectors`\n committed %d cases, generator %d", len(a), len(b))
	}
	if strings.Contains(string(raw), "PRIVATE KEY") {
		t.Error("a private key in the vectors")
	}
}
