package isolationtest

import (
	"net/http"
	"testing"
)

// recorder collects the failures ExpectNotFound reports.
type recorder struct {
	testing.TB
	failed []string
}

func (r *recorder) Helper()                        {}
func (r *recorder) Errorf(format string, _ ...any) { r.failed = append(r.failed, format) }

// TestExpectNotFound checks the M5 harness itself until real endpoints use
// it: 404 without leaks passes; 403, or a 404 that names the other
// Tenant's resource, fails.
func TestExpectNotFound(t *testing.T) {
	leak := []string{"acc_secret-b"}
	req := Request{Method: http.MethodGet, Path: "/v1/users/acc_secret-b"}
	for _, c := range []struct {
		name    string
		handler http.HandlerFunc
		fails   int
	}{
		{"404", func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, `{"error":"not_found"}`, http.StatusNotFound)
		}, 0},
		{"403", func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, `{"error":"forbidden"}`, http.StatusForbidden)
		}, 1},
		{"leaky 404", func(w http.ResponseWriter, r *http.Request) { http.Error(w, "no "+r.URL.Path, http.StatusNotFound) }, 1},
		{"leaky header", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}, 1},
	} {
		rec := &recorder{TB: t}
		ExpectNotFound(rec, c.handler, leak, req)
		if len(rec.failed) != c.fails {
			t.Errorf("%s: %d failures %v, want %d", c.name, len(rec.failed), rec.failed, c.fails)
		}
	}
}
