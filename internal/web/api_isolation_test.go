package web_test

import (
	"testing"

	"github.com/fireab/iam/internal/httpapi"
)

// isolationCases are the cross-tenant tests of the served operations of the
// Management API (internal/isolation/README.md).
var isolationCases = map[string]func(*testing.T){
	"GET /api/v1/members":                        TestIsolationMembers,
	"GET /api/v1/members/{mem}":                  TestIsolationMembers,
	"PATCH /api/v1/members/{mem}":                TestIsolationMembers,
	"DELETE /api/v1/members/{mem}":               TestIsolationMembers,
	"POST /api/v1/members/{mem}/roles":           TestIsolationMembers,
	"DELETE /api/v1/members/{mem}/roles/{rol}":   TestIsolationMembers,
	"GET /api/v1/members/{mem}/sessions":         TestIsolationMembers,
	"POST /api/v1/members/{mem}/sessions:revoke": TestIsolationMembers,
	"POST /api/v1/users":                         TestIsolationCreateUser,
	"GET /api/v1/invitations":                    TestIsolationInvitations,
	"POST /api/v1/invitations/{inv}/resend":      TestIsolationInvitations,
	"DELETE /api/v1/invitations/{inv}":           TestIsolationInvitations,
	"POST /api/v1/me/invitations/{inv}:accept":   TestIsolationMyInvitations,
	"POST /api/v1/me/invitations/{inv}:decline":  TestIsolationMyInvitations,
}

// TestIsolationEveryRouteHasACase is the route coverage guard.
func TestIsolationEveryRouteHasACase(t *testing.T) {
	ops, err := httpapi.ContractOperations()
	if err != nil {
		t.Fatal(err)
	}
	for name, op := range ops {
		if op.Served != (isolationCases[name] != nil) {
			t.Errorf("%s: served %v, has a cross-tenant case %v", name, op.Served, isolationCases[name] != nil)
		}
	}
	for name := range isolationCases {
		if _, ok := ops[name]; !ok {
			t.Errorf("%s is not in the contract", name)
		}
	}
}
