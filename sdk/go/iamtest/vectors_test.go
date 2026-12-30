package iamtest_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/fireab/iam/sdk/go/iammw"
	"github.com/fireab/iam/sdk/go/iamtest"
)

type vectorFile struct {
	Issuer   string          `json:"issuer"`
	Audience string          `json:"audience"`
	Now      int64           `json:"now"`
	JWKS     json.RawMessage `json:"jwks"`
	Cases    []struct {
		Name   string `json:"name"`
		Expect struct {
			Result string  `json:"result"`
			Status int     `json:"status"`
			Error  *string `json:"error"`
		} `json:"expect"`
	} `json:"cases"`
}

// Rejections of the vectors that are about the request or the endpoint,
// not about a token a Minter can make bad: a test must name them, so a new
// vector forces a decision.
var notTokenDefects = []string{
	"foreign_tenant_request", "missing_permission", "permission_case_sensitive", "permission_prefix_not_enough",
	"permission_wildcard_not_honoured", "permission_required_no_claims", "permissions_not_an_array", "missing_role",
	"acr_too_low", "order_tenant_before_assurance", "order_permission_before_assurance",
	"no_authorization_header", "basic_scheme", "bearer_without_token",
}

func loadVectors(t *testing.T) vectorFile {
	t.Helper()
	raw, err := os.ReadFile("../../testvectors/v1/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectorFile
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

var errAttr = regexp.MustCompile(`error="([^"]*)"`)

// TestBadTokensMatchTheSharedVectors: every negative token case of the
// shared vectors has a Defect of the same name, and the token Bad makes is
// refused by the real middleware exactly as the vector says (same status,
// same error). So the helpers and the vectors cannot drift apart.
func TestBadTokensMatchTheSharedVectors(t *testing.T) {
	v := loadVectors(t)
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(v.JWKS, &set); err != nil {
		t.Fatal(err)
	}
	at := time.Unix(v.Now, 0)
	m := iamtest.NewMinter(iamtest.WithVectorKeys(), iamtest.WithIssuer(v.Issuer), iamtest.WithAudience(v.Audience), iamtest.WithClock(func() time.Time { return at }))
	ver, err := iammw.New(context.Background(), iammw.Config{
		Issuer: v.Issuer, Audience: v.Audience, JWKS: &set, Clock: func() time.Time { return at },
		TenantOf: func(*http.Request) (string, error) { return iamtest.TenantA, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	// The Minter publishes the very keys of the vectors.
	if got, _ := json.Marshal(m.JWKS()); !strings.Contains(string(got), `"vec-key-1"`) {
		t.Fatalf("vector keys: %s", got)
	}

	vectorRejects := map[string]bool{}
	for _, c := range v.Cases {
		if c.Expect.Result != "reject" {
			continue
		}
		vectorRejects[c.Name] = true
		d, ok := iamtest.ParseDefect(c.Name)
		if !ok {
			if !slices.Contains(notTokenDefects, c.Name) {
				t.Errorf("vector %q is a rejection with no Defect and is not on the list of request-level cases", c.Name)
			}
			continue
		}
		t.Run(c.Name, func(t *testing.T) {
			var reached bool
			h := ver.Authenticate(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Header.Set("Authorization", "Bearer "+m.Bad(d))
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if reached {
				t.Fatalf("a token with defect %s reached the handler", d)
			}
			want := d.Expect()
			if rec.Code != c.Expect.Status || rec.Code != want.Status {
				t.Fatalf("status %d; the vector says %d, Expect() says %d", rec.Code, c.Expect.Status, want.Status)
			}
			got := ""
			if mm := errAttr.FindStringSubmatch(rec.Header().Get("WWW-Authenticate")); mm != nil {
				got = mm[1]
			}
			if c.Expect.Error == nil || got != *c.Expect.Error || got != want.Error {
				t.Fatalf("error %q; the vector says %v, Expect() says %q", got, c.Expect.Error, want.Error)
			}
		})
	}
	for _, d := range iamtest.All() {
		if !vectorRejects[string(d)] {
			t.Errorf("defect %q has no negative case in the shared vectors", d)
		}
		if d.Description() == "" {
			t.Errorf("defect %q has no description", d)
		}
	}
	if len(iamtest.All()) < 45 {
		t.Errorf("only %d defects", len(iamtest.All()))
	}
}

// A good token from the Minter is accepted with the vectors' keys.
func TestGoodTokenWithVectorKeys(t *testing.T) {
	v := loadVectors(t)
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(v.JWKS, &set); err != nil {
		t.Fatal(err)
	}
	at := time.Unix(v.Now, 0)
	m := iamtest.NewMinter(iamtest.WithVectorKeys(), iamtest.WithIssuer(v.Issuer), iamtest.WithAudience(v.Audience), iamtest.WithClock(func() time.Time { return at }))
	ver, err := iammw.New(context.Background(), iammw.Config{Issuer: v.Issuer, Audience: v.Audience, JWKS: &set, Clock: func() time.Time { return at }, AcceptAnyTenant: true})
	if err != nil {
		t.Fatal(err)
	}
	p, err := ver.Verify(context.Background(), m.Token(iamtest.WithPermissions("x:y"), iamtest.WithTenant(iamtest.TenantB), iamtest.WithACR(iamtest.ACRMFA)))
	if err != nil || p.TenantID != iamtest.TenantB || !p.HasPermission("x:y") || p.ACR != iamtest.ACRMFA || len(p.AMR) != 2 {
		t.Fatalf("%+v %v", p, err)
	}
}
