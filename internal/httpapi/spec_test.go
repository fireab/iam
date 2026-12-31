package httpapi_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/events/webhooks"
	"github.com/fireab/iam/internal/httpapi"
	"github.com/fireab/iam/internal/httpapi/apigen"
	"github.com/fireab/iam/internal/oidcprovider"
	"github.com/fireab/iam/internal/platform/spectest"
	"github.com/fireab/iam/internal/platform/telemetry"
	"github.com/fireab/iam/internal/platformadmin"
	"github.com/fireab/iam/internal/server"
	"github.com/fireab/iam/internal/session"
)

const specFile = "../../api/openapi.yaml"

// tenantScopes and platformScopes are the scopes of docs/03 §6.
var (
	tenantScopes = strings.Fields(`users:read users:create users:update memberships:manage roles:assign
		sessions:revoke attributes:write clients:manage policy:manage branding:manage audit:read webhooks:manage`)
	platformScopes = strings.Fields(`platform:tenants platform:accounts platform:clients platform:admins
		platform:keys platform:audit`)
	pathParam = regexp.MustCompile(`\{(\w+)\}`)
	errorCode = regexp.MustCompile("(?m)^- `([0-9]{3}) ([a-z_]+)`: ")
	tableCode = regexp.MustCompile("(?m)^\\| ([0-9]{3}) \\| `([a-z_]+)` \\|")
)

// managementOps are the operations under /api/v1.
func managementOps(t *testing.T) (spectest.Object, []spectest.Operation) {
	t.Helper()
	doc, all := spectest.Load(t, specFile)
	ops := slices.DeleteFunc(all, func(op spectest.Operation) bool { return !strings.HasPrefix(op.Path, "/api/v1/") })
	if len(ops) < 100 {
		t.Fatalf("only %d operations under /api/v1", len(ops))
	}
	return doc, ops
}

func isPlatform(op spectest.Operation) bool { return strings.HasPrefix(op.Path, "/api/v1/platform/") }

func isMe(op spectest.Operation) bool {
	rest, ok := strings.CutPrefix(op.Path, "/api/v1/me")
	return ok && (rest == "" || rest[0] == '/' || rest[0] == ':')
}

func schemas(doc spectest.Object) spectest.Object {
	return doc["components"].(spectest.Object)["schemas"].(spectest.Object)
}

// refs are the names of the shared components a list of $refs points to.
func refs(list any) []string {
	var out []string
	items, _ := list.([]any)
	for _, i := range items {
		ref, _ := i.(spectest.Object)["$ref"].(string)
		out = append(out, ref[strings.LastIndex(ref, "/")+1:])
	}
	return out
}

// TestSpecRules holds every operation to the rules of docs/07: scopes, the
// tenant_id rule, the shared headers and errors, and examples.
func TestSpecRules(t *testing.T) {
	doc, ops := managementOps(t)
	problem := schemas(doc)["Problem"].(spectest.Object)
	codes := map[string]bool{}
	for _, m := range tableCode.FindAllStringSubmatch(problem["description"].(string), -1) {
		codes[m[1]+" "+m[2]] = true
	}
	for _, op := range ops {
		t.Run(op.Method+" "+op.Path, func(t *testing.T) {
			write := op.Method != http.MethodGet
			desc, _ := op.Object["description"].(string)
			prose := strings.Join(strings.Fields(desc), " ") // as if not wrapped
			params, responses := refs(op.Object["parameters"]), op.Object["responses"].(spectest.Object)

			checkSecurity(t, op, write)
			want := []string{"400", "401", "403", "429", "500"}
			if pathParam.MatchString(op.Path) {
				want = append(want, "404")
			}
			wantParam := func(name string, needed bool) {
				if slices.Contains(params, name) != needed {
					t.Errorf("parameter %s: present = %v, want %v", name, !needed, needed)
				}
			}
			wantParam("Reason", isPlatform(op))
			wantParam("IdempotencyKey", op.Method == http.MethodPost)
			wantParam("IfMatch", op.Method == http.MethodPatch || op.Method == http.MethodPut)
			switch op.Method {
			case http.MethodPost:
				want = append(want, "409", "422")
			case http.MethodPatch, http.MethodPut:
				want = append(want, "412", "422")
			}
			for _, code := range want {
				if responses[code] == nil {
					t.Errorf("response %s is not documented", code)
				}
			}
			for code, r := range responses {
				r := r.(spectest.Object)
				if code[0] == '2' {
					checkSuccess(t, code, r, slices.Contains(params, "Cursor"))
					continue
				}
				ref, _ := r["$ref"].(string)
				name, shared := strings.CutPrefix(ref, "#/components/responses/")
				if !shared {
					t.Errorf("response %s is not a shared component", code)
					continue
				}
				component := doc["components"].(spectest.Object)["responses"].(spectest.Object)[name].(spectest.Object)
				if headers, _ := component["headers"].(spectest.Object); (headers["RateLimit-Limit"] != nil) != (code != "401") {
					t.Errorf("response %s: rate limit headers documented = %v", code, headers["RateLimit-Limit"] != nil)
				}
			}

			if !isPlatform(op) && !isMe(op) && !strings.Contains(prose, "`tenant_id` comes from the token only") {
				t.Error("the tenant_id rule is missing")
			}
			if regexp.MustCompile(`\{(mem|inv|rol|prm|cli|whk|whd|atr)\}`).MatchString(op.Path) && !isPlatform(op) && !isMe(op) &&
				!strings.Contains(prose, "another Tenant answers `404`, never `403`") {
				t.Error("the cross-tenant 404 rule is missing")
			}
			for _, m := range errorCode.FindAllStringSubmatch(desc, -1) {
				if !codes[m[1]+" "+m[2]] {
					t.Errorf("error %s %s is not in the table of Problem", m[1], m[2])
				}
				if responses[m[1]] == nil {
					t.Errorf("error %s %s has no response %s", m[1], m[2], m[1])
				}
			}
			if op.Object["x-status"] == "planned" && op.Object["x-ticket"] == nil {
				t.Error("planned without a ticket")
			}
		})
	}
}

func checkSecurity(t *testing.T, op spectest.Operation, write bool) {
	t.Helper()
	alternatives, _ := op.Object["security"].([]any)
	if len(alternatives) == 0 {
		t.Fatal("no security requirement")
	}
	for _, a := range alternatives {
		req := a.(spectest.Object)
		if isMe(op) {
			_, session := req["sessionCookie"]
			_, csrf := req["csrfToken"]
			if !session || csrf != write || req["managementToken"] != nil {
				t.Errorf("security = %v", req)
			}
			continue
		}
		known, scheme, schemes := tenantScopes, "managementToken", 1
		if isPlatform(op) {
			known, scheme = platformScopes, "platformSession"
			if write {
				schemes = 2
				if req["csrfToken"] == nil {
					t.Error("a write without a CSRF token")
				}
			}
		}
		scopes, _ := req[scheme].([]any)
		if len(scopes) == 0 || len(req) != schemes {
			t.Errorf("security = %v, want %s with scopes", req, scheme)
		}
		for _, s := range scopes {
			if !slices.Contains(known, s.(string)) {
				t.Errorf("scope %v does not belong here", s)
			}
		}
	}
}

func checkSuccess(t *testing.T, code string, r spectest.Object, paginated bool) {
	t.Helper()
	headers, _ := r["headers"].(spectest.Object)
	if headers["RateLimit-Limit"] == nil || headers["RateLimit-Remaining"] == nil || headers["RateLimit-Reset"] == nil {
		t.Errorf("response %s lacks the rate limit headers", code)
	}
	content, _ := r["content"].(spectest.Object)
	if (len(content) == 0) != (code == "204") {
		t.Errorf("response %s: content = %v", code, content)
	}
	for ct, c := range content {
		c := c.(spectest.Object)
		if c["example"] == nil && c["examples"] == nil {
			t.Errorf("response %s %s has no example", code, ct)
		}
		ref, _ := c["schema"].(spectest.Object)["$ref"].(string)
		if strings.HasSuffix(ref, "Page") != paginated {
			t.Errorf("response %s: schema %q, paginated = %v", code, ref, paginated)
		}
	}
}

// TestSpecScopes: the scopes a Service Client can be given are the ones the
// operations use.
func TestSpecScopes(t *testing.T) {
	doc, ops := managementOps(t)
	used := map[string]bool{}
	for _, op := range ops {
		for _, a := range op.Object["security"].([]any) {
			req := a.(spectest.Object)
			token, _ := req["managementToken"].([]any)
			console, _ := req["platformSession"].([]any)
			for _, s := range slices.Concat(token, console) {
				used[s.(string)] = true
			}
		}
	}
	var enum []string
	for _, s := range schemas(doc)["TenantScope"].(spectest.Object)["enum"].([]any) {
		enum = append(enum, s.(string))
	}
	if !slices.Equal(enum, tenantScopes) {
		t.Errorf("TenantScope = %v, want %v", enum, tenantScopes)
	}
	if !slices.Equal(clients.APIScopes, tenantScopes) {
		t.Errorf("clients.APIScopes = %v, want %v", clients.APIScopes, tenantScopes)
	}
	for _, s := range slices.Concat(tenantScopes, platformScopes) {
		if !used[s] {
			t.Errorf("no operation needs %s", s)
		}
	}
}

// TestSpecErrorCodes: every code in the table of Problem is one an operation,
// a parameter or a shared response names.
func TestSpecErrorCodes(t *testing.T) {
	doc, _ := managementOps(t)
	problem := schemas(doc)["Problem"].(spectest.Object)
	table := tableCode.FindAllStringSubmatch(problem["description"].(string), -1)
	if len(table) < 20 {
		t.Fatalf("read only %d codes from the table of Problem", len(table))
	}
	delete(problem, "description")
	rest, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range table {
		if !regexp.MustCompile(`([0-9]{3} |/errors/)` + m[2] + `\b`).Match(rest) {
			t.Errorf("nothing answers %s %s", m[1], m[2])
		}
	}
}

// TestSpecRequestBodiesAreClosed: an unknown member is refused, so every
// request schema says so (docs/07 §2).
func TestSpecRequestBodiesAreClosed(t *testing.T) {
	doc, ops := managementOps(t)
	for _, op := range ops {
		body, _ := op.Object["requestBody"].(spectest.Object)
		if body == nil {
			continue
		}
		content, _ := body["content"].(spectest.Object)["application/json"].(spectest.Object)
		if content == nil {
			continue // an image
		}
		ref := content["schema"].(spectest.Object)["$ref"].(string)
		s := schemas(doc)[ref[strings.LastIndex(ref, "/")+1:]].(spectest.Object)
		if s["additionalProperties"] != false && s["unevaluatedProperties"] != false {
			t.Errorf("%s %s takes %s, which is open to unknown members", op.Method, op.Path, ref)
		}
	}
}

// TestSpecPages: every list shares the Page schema.
func TestSpecPages(t *testing.T) {
	doc, _ := managementOps(t)
	for name, s := range schemas(doc) {
		if !strings.HasSuffix(name, "Page") || name == "Page" {
			continue
		}
		if all := s.(spectest.Object)["allOf"].([]any); all[0].(spectest.Object)["$ref"] != "#/components/schemas/Page" {
			t.Errorf("%s does not build on Page", name)
		}
	}
}

// TestSpecPolicyMatchesSchema: the Policies in the spec are the schemas the
// policy package validates with.
func TestSpecPolicyMatchesSchema(t *testing.T) {
	doc, _ := managementOps(t)
	for component, file := range map[string]string{
		"TenantPolicyDocument": "tenant-policy.v1.json", "ClientPolicyDocument": "client-policy.v1.json",
	} {
		b, err := os.ReadFile("../policy/schema/" + file)
		if err != nil {
			t.Fatal(err)
		}
		// Keywords that are not JSON Schema's own have an x- in OpenAPI.
		b = []byte(strings.NewReplacer(`"minDuration"`, `"x-minDuration"`, `"maxDuration"`, `"x-maxDuration"`).Replace(string(b)))
		var want, got map[string]any
		if err := json.Unmarshal(b, &want); err != nil {
			t.Fatal(err)
		}
		delete(want, "$schema")
		delete(want, "$id")
		delete(want, "description") // about the code, not for API callers
		spec, err := json.Marshal(schemas(doc)[component])
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(spec, &got); err != nil {
			t.Fatal(err)
		}
		delete(got, "x-go-type")
		delete(got, "x-go-type-import")
		delete(got, "description")
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s in api/openapi.yaml differs from internal/policy/schema/%s", component, file)
		}
	}
}

// TestGeneratedRoutesMatchSpec: the generated router has the spec's
// operations and no other, and a request for each reaches it. The latter
// matters for the paths with a verb after an ID (`{ten}:suspend`).
func TestGeneratedRoutesMatchSpec(t *testing.T) {
	_, ops := managementOps(t)
	var want []string
	for _, op := range ops {
		want = append(want, op.Method+" "+op.Path)
	}
	router := chi.NewRouter()
	apigen.HandlerWithOptions(apigen.Unimplemented{}, apigen.ChiServerOptions{
		BaseRouter: router,
		Middlewares: []apigen.MiddlewareFunc{func(http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				c := chi.RouteContext(r.Context())
				_, _ = fmt.Fprint(w, r.Method, " ", c.RoutePattern())
				for _, p := range pathParam.FindAllStringSubmatch(c.RoutePattern(), -1) {
					_, _ = fmt.Fprint(w, " ", c.URLParam(p[1]))
				}
			})
		}},
	})
	var got []string
	if err := chi.Walk(router, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		got = append(got, method+" "+route)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("generated routes and spec differ:\n got %v\nwant %v", got, want)
	}

	for _, op := range ops {
		answer := op.Method + " " + op.Path
		target := pathParam.ReplaceAllStringFunc(op.Path, func(p string) string {
			v := strings.Trim(p, "{}") + "_1"
			answer += " " + v
			return v
		})
		req := httptest.NewRequestWithContext(t.Context(), op.Method, target+"?format=json", http.NoBody)
		req.Header.Set("Idempotency-Key", "k")
		req.Header.Set("If-Match", `"1"`)
		req.Header.Set("X-IAM-Reason", "test")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Body.String() != answer {
			t.Errorf("%s %s reached %d %q, want %q", op.Method, target, rec.Code, rec.Body, answer)
		}
	}
}

// TestSpecStatusMatchesServer: what the spec calls implemented is served by
// the public handler, and what it calls planned is not.
func TestSpecStatusMatchesServer(t *testing.T) {
	_, ops := spectest.Load(t, specFile)
	contract, err := httpapi.ContractOperations()
	if err != nil {
		t.Fatal(err)
	}
	api, err := httpapi.NewHandler(httpapi.Config{
		Issuer: "https://iam.example.com", Operations: contract, Server: &httpapi.Server{}, Idempotency: httpapi.NewIdempotency(nil, nil),
		Verify: func(context.Context, string) (oidcprovider.ServiceCaller, error) {
			return oidcprovider.ServiceCaller{}, oidcprovider.ErrTokenRefused
		},
		Session: func(*http.Request) (session.Session, error) { return session.Session{}, session.ErrNotFound },
		CSRF:    func(*http.Request, uuid.UUID) bool { return false },
		Platform: func(*http.Request) (session.Session, error) {
			return session.Session{}, platformadmin.ErrNotAdmin
		},
		PlatformCSRF: func(*http.Request, uuid.UUID) bool { return false },
	})
	if err != nil {
		t.Fatal(err)
	}
	handler := server.NewHandler(server.Deps{Metrics: telemetry.NewMetrics(), Readiness: telemetry.NewReadiness(time.Second), API: api})
	for _, op := range ops {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), op.Method, pathParam.ReplaceAllString(op.Path, "x"), http.NoBody))
		served := rec.Code != http.StatusNotFound && rec.Code != http.StatusMethodNotAllowed
		switch status := op.Object["x-status"]; status {
		case "implemented", "planned":
			if served != (status == "implemented") {
				t.Errorf("%s %s is %s but answers %d", op.Method, op.Path, status, rec.Code)
			}
		default:
			t.Errorf("%s %s: x-status = %v", op.Method, op.Path, status)
		}
	}
}

// TestWebhookEventTypes: the contract offers exactly the events that are sent.
func TestWebhookEventTypes(t *testing.T) {
	doc, _ := managementOps(t)
	var got []string
	for _, v := range schemas(doc)["WebhookEventType"].(spectest.Object)["enum"].([]any) {
		got = append(got, v.(string))
	}
	if !slices.Equal(got, webhooks.EventTypes) {
		t.Errorf("contract %v, code %v", got, webhooks.EventTypes)
	}
}
