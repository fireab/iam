package spectest

import (
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const spec = "../../../api/openapi.yaml"

// TestProblemMatchesSpec: the errors are checked against the members the
// contract has.
func TestProblemMatchesSpec(t *testing.T) {
	doc, _ := Load(t, spec)
	schemas := doc["components"].(Object)["schemas"].(Object)
	members := func(v reflect.Type) (out []string) {
		for i := range v.NumField() {
			out = append(out, v.Field(i).Tag.Get("json"))
		}
		slices.Sort(out)
		return out
	}
	p := reflect.TypeFor[problem]()
	field, _ := p.FieldByName("Errors")
	for name, have := range map[string]reflect.Type{"Problem": p, "FieldError": field.Type.Elem()} {
		want := slices.Sorted(maps.Keys(schemas[name].(Object)["properties"].(Object)))
		if got := members(have); !slices.Equal(got, want) {
			t.Errorf("%s: checked %v, contract %v", name, got, want)
		}
	}
	if got := schemas["Problem"].(Object)["properties"].(Object)["type"].(Object)["pattern"]; got != strings.NewReplacer("(", "", ")", "").Replace(problemType.String()) {
		t.Errorf("type: checked %s, contract %v", problemType, got)
	}
}

// recorded collects what CheckAnswers reports.
type recorded struct {
	testing.TB
	faults int
}

func (r *recorded) Errorf(string, ...any) { r.faults++ }

func TestCheckAnswers(t *testing.T) {
	const good = `{"type":"https://iam.example.com/errors/insufficient_scope","title":"No","status":403}`
	for name, c := range map[string]struct {
		status  int
		body    string
		headers []string
		faults  int
	}{
		"right":                {403, good, []string{"RateLimit-Limit", "RateLimit-Remaining", "RateLimit-Reset"}, 0},
		"no limit headers":     {403, good, nil, 1},
		"unknown code":         {403, strings.Replace(good, "insufficient_scope", "nope", 1), []string{"RateLimit-Limit", "RateLimit-Remaining", "RateLimit-Reset"}, 1},
		"unknown member":       {403, strings.Replace(good, `"title"`, `"x":1,"title"`, 1), []string{"RateLimit-Limit", "RateLimit-Remaining", "RateLimit-Reset"}, 1},
		"undocumented status":  {418, strings.Replace(good, "403", "418", 1), nil, 2}, // and no such code
		"500 before the count": {500, `{"type":"https://iam.example.com/errors/internal_error","title":"Oops","status":500}`, nil, 0},
	} {
		rec := &recorded{TB: t}
		h := CheckAnswers(rec, spec, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Pattern = "GET /api/v1/members"
			w.Header().Set("Content-Type", "application/problem+json")
			for _, n := range c.headers {
				w.Header().Set(n, "1")
			}
			w.WriteHeader(c.status)
			_, _ = w.Write([]byte(c.body))
		}))
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/members", http.NoBody))
		if rec.faults != c.faults {
			t.Errorf("%s: %d faults, want %d", name, rec.faults, c.faults)
		}
	}
}
