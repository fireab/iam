// Package isolationtest is the harness other packages use to add
// cross-tenant isolation cases (internal/isolation/README.md).
package isolationtest

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Request is one HTTP request of a cross-tenant case: made with Tenant A's
// credentials, it names something of Tenant B (an ID in the path, the
// query or the body).
type Request struct {
	Method string
	Path   string // with query, e.g. /v1/users/acc_...?expand=memberships
	Body   string // JSON, sent with Content-Type: application/json
	Header http.Header
}

// ExpectNotFound sends each request to h and fails unless the answer is
// 404 (docs/07 §1: another Tenant's resource is reported as missing, never
// as forbidden, so its existence does not leak) and the body does not
// contain any of the leak strings (B's IDs, names, emails). It is the
// harness for the Management API cases (M5); see README.md.
func ExpectNotFound(t testing.TB, h http.Handler, leak []string, reqs ...Request) {
	t.Helper()
	for _, r := range reqs {
		var body io.Reader
		if r.Body != "" {
			body = strings.NewReader(r.Body)
		}
		req := httptest.NewRequestWithContext(t.Context(), r.Method, r.Path, body)
		for k, v := range r.Header {
			req.Header[k] = append([]string(nil), v...)
		}
		if r.Body != "" && req.Header.Get("Content-Type") == "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s %s = %d, want 404 for another Tenant's resource", r.Method, r.Path, rec.Code)
		}
		// Headers too: a Location or a Link can name the resource.
		seen := rec.Body.String()
		for k, v := range rec.Header() {
			seen += "\n" + k + ": " + strings.Join(v, ", ")
		}
		for _, s := range leak {
			if s != "" && strings.Contains(seen, s) {
				t.Errorf("%s %s: response mentions %q of another Tenant", r.Method, r.Path, s)
			}
		}
	}
}
