package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/httpapi/apigen"
	"github.com/fireab/iam/internal/oidcprovider"
)

// stub implements the operations the tests serve; any other call panics.
type stub struct {
	apigen.StrictServerInterface
	calls int
	err   error
}

func (s *stub) GetMember(ctx context.Context, _ apigen.GetMemberRequestObject) (apigen.GetMemberResponseObject, error) {
	s.calls++
	if _, ok := CallerFrom(ctx); !ok {
		return nil, errors.New("no caller")
	}
	return nil, s.err
}

// served returns the contract's operations with the named ones served.
func served(t *testing.T, names ...string) Operations {
	t.Helper()
	ops, err := ContractOperations()
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		op, ok := ops[n]
		if !ok {
			t.Fatalf("no operation %s", n)
		}
		op.Served = true
		ops[n] = op
	}
	return ops
}

func send(h http.Handler, method, path, authorization string) (*httptest.ResponseRecorder, apigen.Problem) {
	r := httptest.NewRequest(method, path, http.NoBody)
	if authorization != "" {
		r.Header.Set("Authorization", authorization)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	var p apigen.Problem
	_ = json.Unmarshal(rec.Body.Bytes(), &p)
	return rec, p
}

func TestAuthorize(t *testing.T) {
	const member = "/api/v1/members/mem_0192f0c1-7a3e-7c5b-9d42-5f1e8a6b3c09"
	verify := func(_ context.Context, raw string) (oidcprovider.ServiceCaller, error) {
		switch raw {
		case "reader":
			return oidcprovider.ServiceCaller{TenantID: uuid.New(), Scopes: []string{"users:read"}}, nil
		case "all":
			return oidcprovider.ServiceCaller{TenantID: uuid.New(), Scopes: clients.APIScopes}, nil
		case "broken":
			return oidcprovider.ServiceCaller{}, errors.New("password=hunter2 refused")
		}
		return oidcprovider.ServiceCaller{}, oidcprovider.ErrTokenRefused
	}
	s := &stub{err: ErrNotFound}
	h, err := NewHandler(Config{Issuer: "https://iam.example.com/", Verify: verify, Server: s, Operations: served(t,
		"GET /api/v1/members/{mem}", "DELETE /api/v1/members/{mem}", "GET /api/v1/platform/keys", "GET /api/v1/me")})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, method, path, auth string
		status                   int
		code, challenge          string
	}{
		{"no token", "GET", member, "", 401, "unauthenticated", `Bearer realm="iam"`},
		{"another scheme", "GET", member, "Basic cmVhZGVy", 401, "unauthenticated", `Bearer realm="iam"`},
		{"token in the query", "GET", member + "?access_token=reader", "", 401, "unauthenticated", `Bearer realm="iam"`},
		{"refused token", "GET", member, "Bearer nope", 401, "unauthenticated", `Bearer realm="iam", error="invalid_token"`},
		{"cannot check", "GET", member, "Bearer broken", 500, "internal_error", ""},
		{"scope missing", "DELETE", member, "Bearer reader", 403, "insufficient_scope", ""},
		// Before the parameters are read: X-IAM-Reason is missing too.
		{"platform operation", "GET", "/api/v1/platform/keys", "Bearer all", 403, "insufficient_scope", ""},
		{"account operation", "GET", "/api/v1/me", "Bearer all", 401, "unauthenticated", `Bearer realm="iam"`},
		{"planned", "GET", "/api/v1/policy", "Bearer all", 404, "not_found", ""},
		{"unknown path", "GET", "/api/v1/nope", "Bearer all", 404, "not_found", ""},
		{"unknown method", "PUT", member, "Bearer all", 404, "not_found", ""},
		{"handler's refusal", "GET", member, "bearer reader", 404, "not_found", ""},
	} {
		rec, p := send(h, c.method, c.path, c.auth)
		if rec.Code != c.status || p.Status != c.status || p.Type != "https://iam.example.com/errors/"+c.code || p.Title == "" {
			t.Errorf("%s = %d %+v, want %d %s", c.name, rec.Code, p, c.status, c.code)
		}
		if got := rec.Header().Get("WWW-Authenticate"); got != c.challenge {
			t.Errorf("%s: challenge %q", c.name, got)
		}
		if ct := rec.Header().Get("Content-Type"); ct != "application/problem+json" {
			t.Errorf("%s: content type %q", c.name, ct)
		}
		if strings.Contains(rec.Body.String(), "hunter2") {
			t.Errorf("%s: the answer has the internal error", c.name)
		}
	}
	if s.calls != 1 {
		t.Errorf("the handler ran %d times, want once", s.calls)
	}
}

// TestEveryOperationIsGuarded serves the whole contract: without a token no
// operation gets past the check (the nil server would panic).
func TestEveryOperationIsGuarded(t *testing.T) {
	ops := served(t)
	for name, op := range ops {
		op.Served = true
		ops[name] = op
	}
	h, err := NewHandler(Config{Issuer: "https://iam.example.com", Operations: ops, Server: &stub{},
		Verify: func(context.Context, string) (oidcprovider.ServiceCaller, error) {
			return oidcprovider.ServiceCaller{TenantID: uuid.New()}, nil // valid, no scope
		}})
	if err != nil {
		t.Fatal(err)
	}
	param := regexp.MustCompile(`\{\w+\}`)
	for name, op := range ops {
		method, path, _ := strings.Cut(name, " ")
		path = param.ReplaceAllString(path, "x")
		if rec, _ := send(h, method, path, ""); rec.Code != http.StatusUnauthorized {
			t.Errorf("%s without a token = %d", name, rec.Code)
		}
		want := http.StatusForbidden
		if len(op.Scopes) == 0 {
			want = http.StatusUnauthorized // /me takes no token
		}
		if rec, _ := send(h, method, path, "Bearer x"); rec.Code != want {
			t.Errorf("%s without its scope = %d, want %d", name, rec.Code, want)
		}
	}
}

func TestNewHandlerNeedsAnImplementation(t *testing.T) {
	c := Config{Issuer: "https://iam.example.com", Verify: func(context.Context, string) (oidcprovider.ServiceCaller, error) {
		return oidcprovider.ServiceCaller{}, nil
	}, Operations: served(t, "GET /api/v1/policy")}
	if _, err := NewHandler(c); err == nil {
		t.Error("an operation is served without an implementation")
	}
}

func TestOperationAllows(t *testing.T) {
	op := Operation{Scopes: [][]string{{"a", "b"}, {"c"}}}
	for granted, want := range map[string]bool{"": false, "a": false, "b x": false, "a b": true, "c": true, "x c": true} {
		if got := op.allows(strings.Fields(granted)); got != want {
			t.Errorf("allows(%q) = %v", granted, got)
		}
	}
	if (Operation{}).allows([]string{"a"}) {
		t.Error("an operation without scopes lets a token in")
	}
	if got := served(t)["PATCH /api/v1/members/{mem}"].needs(); got != "Required scope: users:update, or attributes:write" {
		t.Errorf("needs = %q", got)
	}
}

func TestParseOperationsRefuses(t *testing.T) {
	for name, security := range map[string]string{
		"nothing":     "[]",
		"no scope":    "[{managementToken: []}]",
		"or a cookie": "[{managementToken: [a]}, {sessionCookie: []}]",
		"unknown":     "[{apiKey: []}]",
		"optional":    "[{managementToken: [a]}, {}]",
	} {
		if ops, err := parseOperations([]byte("paths: {/api/v1/x: {get: {security: " + security + "}}}")); err == nil {
			t.Errorf("%s: accepted as %v", name, ops)
		}
	}
}
