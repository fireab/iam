package oidcprovider

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/fireab/iam/internal/platform/spectest"
)

// TestSpecMatchesRoutes keeps api/oidc.yaml honest: every documented
// operation is served by the real public handler (the library's routes
// cannot be found by a route scanner), and the library's own extra routes
// stay unreachable.
func TestSpecMatchesRoutes(t *testing.T) {
	o := newTestOP(t) // serves the full public handler
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	_, ops := spectest.Load(t, "../../api/oidc.yaml")
	if len(ops) < 20 {
		t.Fatalf("only %d operations in api/oidc.yaml", len(ops))
	}
	for _, op := range ops {
		req, _ := http.NewRequest(op.Method, o.server.URL+op.Path, strings.NewReader(url.Values{}.Encode()))
		if op.Method == http.MethodPost {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed {
			t.Errorf("%s %s is documented but answers %d", op.Method, op.Path, resp.StatusCode)
		}
	}
	for _, p := range []string{"/healthz", "/ready", "/device_authorization"} {
		resp, err := c.Get(o.server.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("undocumented library route %s answers %d", p, resp.StatusCode)
		}
	}
}
