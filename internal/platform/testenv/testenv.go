// Package testenv reads the service URLs integration tests need.
package testenv

import (
	"os"
	"testing"
)

// RequireVar is set (to anything) where tests must not pass by skipping,
// such as the isolation suite in CI: a missing service URL then fails.
const RequireVar = "IAM_TEST_REQUIRE_SERVICES"

// Get returns the environment variable name, or skips the test when it is
// unset, or fails it when RequireVar is set.
func Get(t testing.TB, name string) string {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		if os.Getenv(RequireVar) != "" {
			t.Fatalf("%s not set but %s is", name, RequireVar)
		}
		t.Skipf("%s not set (run `make test-integration` with the dev stack up)", name)
	}
	return v
}
