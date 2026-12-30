package iammw_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/fireab/iam/sdk/go/iammw"
)

// The shared vectors of the resource-server contract (docs/13 §10).
type vectorFile struct {
	ContractVersion string          `json:"contract_version"`
	Issuer          string          `json:"issuer"`
	Audience        string          `json:"audience"`
	Now             int64           `json:"now"`
	JWKS            json.RawMessage `json:"jwks"`
	Cases           []vectorCase    `json:"cases"`
}

type vectorCase struct {
	Name            string `json:"name"`
	Token           string `json:"token"`
	Authorization   string `json:"authorization"`
	TenantOfRequest string `json:"tenant_of_request"`
	Require         *struct {
		Permission string `json:"permission"`
		Role       string `json:"role"`
		ACR        string `json:"acr"`
	} `json:"require"`
	Expect struct {
		Result    string  `json:"result"`
		Status    int     `json:"status"`
		Error     *string `json:"error"`
		ACRValues string  `json:"acr_values"`
		Principal *struct {
			AccountID   string   `json:"account_id"`
			TenantID    string   `json:"tenant_id"`
			ClientID    string   `json:"client_id"`
			SessionID   string   `json:"session_id"`
			Roles       []string `json:"roles"`
			Permissions []string `json:"permissions"`
			AMR         []string `json:"amr"`
			ACR         string   `json:"acr"`
		} `json:"principal"`
	} `json:"expect"`
}

func loadVectors(t testing.TB) vectorFile {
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

func vectorVerifier(t testing.TB, v vectorFile, tenantOf func(*http.Request) (string, error)) *iammw.Verifier {
	t.Helper()
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(v.JWKS, &set); err != nil {
		t.Fatal(err)
	}
	ver, err := iammw.New(context.Background(), iammw.Config{
		Issuer: v.Issuer, Audience: v.Audience, JWKS: &set, TenantOf: tenantOf,
		Clock: func() time.Time { return time.Unix(v.Now, 0) },
	})
	if err != nil {
		t.Fatal(err)
	}
	return ver
}

var errorAttr = regexp.MustCompile(`error="([^"]*)"`)
var acrAttr = regexp.MustCompile(`acr_values="([^"]*)"`)

func TestSharedVectors(t *testing.T) {
	v := loadVectors(t)
	if v.ContractVersion != "1.0" || len(v.Cases) < 60 {
		t.Fatalf("vectors: version %q, %d cases", v.ContractVersion, len(v.Cases))
	}
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			owner := c.TenantOfRequest
			ver := vectorVerifier(t, v, func(*http.Request) (string, error) { return owner, nil })

			var got *iammw.Principal
			var final http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got = iammw.PrincipalFrom(r.Context())
				w.WriteHeader(http.StatusOK)
			})
			if q := c.Require; q != nil {
				final = ver.Require(iammw.Need{Permission: q.Permission, Role: q.Role, ACR: q.ACR})(final)
			}
			h := ver.Authenticate(final)

			req := httptest.NewRequest(http.MethodGet, "/t/x/items", nil)
			if c.Authorization != "<none>" {
				req.Header.Set("Authorization", strings.ReplaceAll(c.Authorization, "{token}", c.Token))
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if c.Expect.Result == "accept" {
				if rec.Code != http.StatusOK || got == nil {
					t.Fatalf("status %d, principal %v; want accepted", rec.Code, got)
				}
				want := c.Expect.Principal
				if got.AccountID != want.AccountID || got.TenantID != want.TenantID || got.ClientID != want.ClientID ||
					got.SessionID != want.SessionID || got.ACR != want.ACR ||
					!reflect.DeepEqual(norm(got.Roles), norm(want.Roles)) || !reflect.DeepEqual(norm(got.Permissions), norm(want.Permissions)) ||
					!reflect.DeepEqual(norm(got.AMR), norm(want.AMR)) {
					t.Fatalf("principal %+v, want %+v", got, want)
				}
				return
			}
			if got != nil {
				t.Fatalf("the handler ran for a request that must be refused")
			}
			if rec.Code != c.Expect.Status {
				t.Fatalf("status %d, want %d", rec.Code, c.Expect.Status)
			}
			challenge := rec.Header().Get("WWW-Authenticate")
			if rec.Code == 401 || rec.Code == 403 {
				if !strings.HasPrefix(challenge, "Bearer") {
					t.Fatalf("WWW-Authenticate %q", challenge)
				}
				m := errorAttr.FindStringSubmatch(challenge)
				switch {
				case c.Expect.Error == nil && m != nil:
					t.Fatalf("WWW-Authenticate %q has an error, none expected", challenge)
				case c.Expect.Error != nil && (m == nil || m[1] != *c.Expect.Error):
					t.Fatalf("WWW-Authenticate %q, want error %q", challenge, *c.Expect.Error)
				}
				if a := acrAttr.FindStringSubmatch(challenge); c.Expect.ACRValues != "" && (a == nil || a[1] != c.Expect.ACRValues) {
					t.Fatalf("WWW-Authenticate %q, want acr_values %q", challenge, c.Expect.ACRValues)
				}
			}
			if strings.Contains(rec.Body.String(), c.Token) && c.Token != "" {
				t.Fatal("the response echoes the token")
			}
		})
	}
}

func norm(s []string) []string {
	if len(s) == 0 {
		return []string{}
	}
	return s
}
