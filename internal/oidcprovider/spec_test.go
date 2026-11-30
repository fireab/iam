package oidcprovider

import (
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
)

// specOperations reads the documented operations of an OpenAPI file: path
// keys at two spaces under "paths:", method keys at four spaces.
func specOperations(t *testing.T, file string) map[string][]string {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	ops := map[string][]string{}
	pathRe := regexp.MustCompile(`^  (/\S*):$`)
	methodRe := regexp.MustCompile(`^    (get|post|put|patch|delete):$`)
	inPaths, current := false, ""
	for _, line := range strings.Split(string(b), "\n") {
		switch {
		case line == "paths:":
			inPaths = true
		case inPaths && len(line) > 0 && line[0] != ' ':
			inPaths = false
		case inPaths && pathRe.MatchString(line):
			current = pathRe.FindStringSubmatch(line)[1]
		case inPaths && current != "" && methodRe.MatchString(line):
			ops[current] = append(ops[current], strings.ToUpper(methodRe.FindStringSubmatch(line)[1]))
		}
	}
	return ops
}

// TestSpecMatchesRoutes keeps api/oidc.yaml honest: every documented
// operation is served by the real public handler (the library's routes
// cannot be found by a route scanner), and the library's own extra routes
// stay unreachable.
func TestSpecMatchesRoutes(t *testing.T) {
	o := newTestOP(t) // serves the full public handler
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	ops := specOperations(t, "../../api/oidc.yaml")
	if len(ops) < 10 {
		t.Fatalf("parsed only %d paths from api/oidc.yaml", len(ops))
	}
	for p, methods := range ops {
		for _, m := range methods {
			req, _ := http.NewRequest(m, o.server.URL+p, strings.NewReader(url.Values{}.Encode()))
			if m == http.MethodPost {
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			}
			resp, err := c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed {
				t.Errorf("%s %s is documented but answers %d", m, p, resp.StatusCode)
			}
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
