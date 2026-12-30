package web_test

import (
	"testing"

	"github.com/fireab/iam/internal/httpapi"
)

// isolationCases are the cross-tenant tests of the served operations of the
// Management API (internal/isolation/README.md).
var isolationCases = map[string]func(*testing.T){
	"GET /api/v1/members":                             TestIsolationMembers,
	"GET /api/v1/members/{mem}":                       TestIsolationMembers,
	"PATCH /api/v1/members/{mem}":                     TestIsolationMembers,
	"DELETE /api/v1/members/{mem}":                    TestIsolationMembers,
	"POST /api/v1/members/{mem}/roles":                TestIsolationMembers,
	"DELETE /api/v1/members/{mem}/roles/{rol}":        TestIsolationMembers,
	"GET /api/v1/members/{mem}/sessions":              TestIsolationMembers,
	"POST /api/v1/members/{mem}/sessions:revoke":      TestIsolationMembers,
	"POST /api/v1/users":                              TestIsolationCreateUser,
	"GET /api/v1/invitations":                         TestIsolationInvitations,
	"POST /api/v1/invitations/{inv}/resend":           TestIsolationInvitations,
	"DELETE /api/v1/invitations/{inv}":                TestIsolationInvitations,
	"POST /api/v1/me/invitations/{inv}:accept":        TestIsolationMyInvitations,
	"POST /api/v1/me/invitations/{inv}:decline":       TestIsolationMyInvitations,
	"GET /api/v1/policy":                              TestIsolationTenantConfiguration,
	"PUT /api/v1/policy":                              TestIsolationTenantConfiguration,
	"GET /api/v1/attribute-definitions":               TestIsolationTenantConfiguration,
	"POST /api/v1/attribute-definitions":              TestIsolationTenantConfiguration,
	"GET /api/v1/attribute-definitions/{atr}":         TestIsolationTenantConfiguration,
	"PATCH /api/v1/attribute-definitions/{atr}":       TestIsolationTenantConfiguration,
	"DELETE /api/v1/attribute-definitions/{atr}":      TestIsolationTenantConfiguration,
	"GET /api/v1/clients":                             TestIsolationTenantConfiguration,
	"POST /api/v1/clients":                            TestIsolationTenantConfiguration,
	"GET /api/v1/clients/{cli}":                       TestIsolationTenantConfiguration,
	"PATCH /api/v1/clients/{cli}":                     TestIsolationTenantConfiguration,
	"DELETE /api/v1/clients/{cli}":                    TestIsolationTenantConfiguration,
	"POST /api/v1/clients/{cli}:reset-secret":         TestIsolationTenantConfiguration,
	"GET /api/v1/clients/{cli}/claim-mappings":        TestIsolationTenantConfiguration,
	"PUT /api/v1/clients/{cli}/claim-mappings":        TestIsolationTenantConfiguration,
	"GET /api/v1/clients/{cli}/policy":                TestIsolationTenantConfiguration,
	"PUT /api/v1/clients/{cli}/policy":                TestIsolationTenantConfiguration,
	"GET /api/v1/clients/{cli}/roles":                 TestIsolationTenantConfiguration,
	"POST /api/v1/clients/{cli}/roles":                TestIsolationTenantConfiguration,
	"GET /api/v1/clients/{cli}/roles/{rol}":           TestIsolationTenantConfiguration,
	"PATCH /api/v1/clients/{cli}/roles/{rol}":         TestIsolationTenantConfiguration,
	"DELETE /api/v1/clients/{cli}/roles/{rol}":        TestIsolationTenantConfiguration,
	"GET /api/v1/clients/{cli}/permissions":           TestIsolationTenantConfiguration,
	"POST /api/v1/clients/{cli}/permissions":          TestIsolationTenantConfiguration,
	"GET /api/v1/clients/{cli}/permissions/{prm}":     TestIsolationTenantConfiguration,
	"PATCH /api/v1/clients/{cli}/permissions/{prm}":   TestIsolationTenantConfiguration,
	"DELETE /api/v1/clients/{cli}/permissions/{prm}":  TestIsolationTenantConfiguration,
	"GET /api/v1/platform-clients":                    TestIsolationTenantConfiguration,
	"PUT /api/v1/platform-clients/{cli}/enablement":   TestIsolationTenantConfiguration,
	"GET /api/v1/branding":                            TestIsolationTenantConfiguration,
	"PUT /api/v1/branding":                            TestIsolationTenantConfiguration,
	"POST /api/v1/assets":                             TestIsolationTenantConfiguration,
	"GET /api/v1/templates/{kind}/{channel}/{locale}": TestIsolationTenantConfiguration,
	"PUT /api/v1/templates/{kind}/{channel}/{locale}": TestIsolationTenantConfiguration,
	"GET /api/v1/webhooks":                            TestIsolationWebhooks,
	"POST /api/v1/webhooks":                           TestIsolationWebhooks,
	"GET /api/v1/webhooks/{whk}":                      TestIsolationWebhooks,
	"PATCH /api/v1/webhooks/{whk}":                    TestIsolationWebhooks,
	"DELETE /api/v1/webhooks/{whk}":                   TestIsolationWebhooks,
	"POST /api/v1/webhooks/{whk}/test":                TestIsolationWebhooks,
	"GET /api/v1/webhooks/{whk}/deliveries":           TestIsolationWebhooks,
	"POST /api/v1/webhooks/deliveries/{whd}/replay":   TestIsolationWebhooks,

	"GET /api/v1/audit-events":        TestIsolationAudit,
	"GET /api/v1/audit-events:export": TestIsolationAudit,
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
