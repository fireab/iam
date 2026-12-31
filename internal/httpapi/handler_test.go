package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/google/uuid"
	"go.yaml.in/yaml/v3"

	"github.com/fireab/iam/api"
	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/httpapi/apigen"
	"github.com/fireab/iam/internal/oidcprovider"
	"github.com/fireab/iam/internal/platformadmin"
	"github.com/fireab/iam/internal/session"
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
// noSession is the session check of a browser that is not signed in.
func noSession(*http.Request) (session.Session, error) { return session.Session{}, session.ErrNotFound }

func noConsole(*http.Request) (session.Session, error) {
	return session.Session{}, platformadmin.ErrNotAdmin
}

func noCSRF(*http.Request, uuid.UUID) bool { return false }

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
	ops := served(t, "GET /api/v1/members/{mem}", "DELETE /api/v1/members/{mem}", "GET /api/v1/platform/keys", "GET /api/v1/me")
	const planned = "GET /api/v1/platform/tenants"
	op := ops[planned]
	op.Served = false
	ops[planned] = op
	h, err := NewHandler(Config{Issuer: "https://iam.example.com/", Verify: verify, Server: s, Session: noSession, CSRF: noCSRF, Platform: noConsole, PlatformCSRF: noCSRF, Idempotency: NewIdempotency(nil, nil), Operations: ops})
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
		// No token opens it, whatever its scopes, and X-IAM-Reason is missing too.
		{"platform operation", "GET", "/api/v1/platform/keys", "Bearer all", 401, "unauthenticated", ""},
		{"account operation", "GET", "/api/v1/me", "Bearer all", 401, "unauthenticated", ""},
		{"planned", "GET", "/api/v1/platform/tenants", "Bearer all", 404, "not_found", ""},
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
	h, err := NewHandler(Config{Issuer: "https://iam.example.com", Operations: ops, Server: &stub{}, Session: noSession, CSRF: noCSRF, Platform: noConsole, PlatformCSRF: noCSRF, Idempotency: NewIdempotency(nil, nil),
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

// TestBodyIsNotReadWithoutOne: an operation that takes no body ignores one,
// whatever its size and type.
func TestBodyIsNotReadWithoutOne(t *testing.T) {
	h, err := NewHandler(Config{Issuer: "https://iam.example.com", Operations: served(t), Server: &stub{err: ErrNotFound}, Session: noSession, CSRF: noCSRF, Platform: noConsole, PlatformCSRF: noCSRF,
		Idempotency: NewIdempotency(nil, nil), Verify: func(context.Context, string) (oidcprovider.ServiceCaller, error) {
			return oidcprovider.ServiceCaller{TenantID: uuid.New(), Scopes: clients.APIScopes}, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/members/mem_x", strings.NewReader(strings.Repeat("a", maxBody+1)))
	r.Header.Set("Authorization", "Bearer x")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	wantProblem(t, "a large body", rec, http.StatusNotFound, "not_found")
}

func TestNewHandlerNeedsAnImplementation(t *testing.T) {
	c := Config{Issuer: "https://iam.example.com", Verify: func(context.Context, string) (oidcprovider.ServiceCaller, error) {
		return oidcprovider.ServiceCaller{}, nil
	}, Operations: served(t, "GET /api/v1/policy")}
	if _, err := NewHandler(c); err == nil {
		t.Error("an operation is served without an implementation")
	}
	c.Operations, c.Server = served(t, "POST /api/v1/users"), &stub{}
	if _, err := NewHandler(c); err == nil {
		t.Error("a POST is served without a store for its Idempotency-Key")
	}
	c.Operations, c.Server, c.Idempotency = Operations{"GET /api/v1/me": {Served: true}}, &stub{}, NewIdempotency(nil, nil)
	if _, err := NewHandler(c); err == nil {
		t.Error("a /me operation is served without a session check")
	}
}

// TestServedOperationsAreImplemented: Server has its own method for each
// operation the contract calls implemented, not the nil interface's.
func TestServedOperationsAreImplemented(t *testing.T) {
	var doc struct {
		Paths map[string]map[string]struct {
			ID     string `yaml:"operationId"`
			Status string `yaml:"x-status"`
		} `yaml:"paths"`
	}
	if err := yaml.Unmarshal(api.OpenAPI, &doc); err != nil {
		t.Fatal(err)
	}
	n := 0
	for path, item := range doc.Paths {
		for method, op := range item {
			if op.Status != "implemented" || !strings.HasPrefix(path, pathPrefix) {
				continue
			}
			n++
			m, ok := reflect.TypeFor[*Server]().MethodByName(strings.ToUpper(op.ID[:1]) + op.ID[1:])
			if !ok {
				t.Errorf("%s %s: no method for %s", method, path, op.ID)
				continue
			}
			// A method promoted from the embedded interface is a generated wrapper.
			if file, _ := runtime.FuncForPC(m.Func.Pointer()).FileLine(m.Func.Pointer()); file == "<autogenerated>" {
				t.Errorf("%s %s is served, but Server does not implement %s", method, path, op.ID)
			}
		}
	}
	if n == 0 {
		t.Error("no operation is implemented")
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
		"or console":  "[{managementToken: [a]}, {platformSession: [a]}]",
		"optional":    "[{managementToken: [a]}, {}]",
	} {
		if ops, err := parseOperations([]byte("paths: {/api/v1/x: {get: {security: " + security + "}}}")); err == nil {
			t.Errorf("%s: accepted as %v", name, ops)
		}
	}
}
