package web_test

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/fireab/iam/internal/httpapi"
	"github.com/fireab/iam/internal/mfa/passkeytest"
)

// isolationCases are the cross-tenant tests of the served operations of the
// Management API (internal/isolation/README.md).
var isolationCases = map[string]func(*testing.T){
	"GET /api/v1/members":                                      TestIsolationMembers,
	"GET /api/v1/members/{mem}":                                TestIsolationMembers,
	"PATCH /api/v1/members/{mem}":                              TestIsolationMembers,
	"DELETE /api/v1/members/{mem}":                             TestIsolationMembers,
	"POST /api/v1/members/{mem}/roles":                         TestIsolationMembers,
	"DELETE /api/v1/members/{mem}/roles/{rol}":                 TestIsolationMembers,
	"GET /api/v1/members/{mem}/sessions":                       TestIsolationMembers,
	"POST /api/v1/members/{mem}/sessions:revoke":               TestIsolationMembers,
	"POST /api/v1/users":                                       TestIsolationCreateUser,
	"GET /api/v1/invitations":                                  TestIsolationInvitations,
	"POST /api/v1/invitations/{inv}/resend":                    TestIsolationInvitations,
	"DELETE /api/v1/invitations/{inv}":                         TestIsolationInvitations,
	"POST /api/v1/me/invitations/{inv}:accept":                 TestIsolationMyInvitations,
	"POST /api/v1/me/invitations/{inv}:decline":                TestIsolationMyInvitations,
	"GET /api/v1/policy":                                       TestIsolationTenantConfiguration,
	"PUT /api/v1/policy":                                       TestIsolationTenantConfiguration,
	"GET /api/v1/attribute-definitions":                        TestIsolationTenantConfiguration,
	"POST /api/v1/attribute-definitions":                       TestIsolationTenantConfiguration,
	"GET /api/v1/attribute-definitions/{atr}":                  TestIsolationTenantConfiguration,
	"PATCH /api/v1/attribute-definitions/{atr}":                TestIsolationTenantConfiguration,
	"DELETE /api/v1/attribute-definitions/{atr}":               TestIsolationTenantConfiguration,
	"GET /api/v1/clients":                                      TestIsolationTenantConfiguration,
	"POST /api/v1/clients":                                     TestIsolationTenantConfiguration,
	"GET /api/v1/clients/{cli}":                                TestIsolationTenantConfiguration,
	"PATCH /api/v1/clients/{cli}":                              TestIsolationTenantConfiguration,
	"DELETE /api/v1/clients/{cli}":                             TestIsolationTenantConfiguration,
	"POST /api/v1/clients/{cli}:reset-secret":                  TestIsolationTenantConfiguration,
	"GET /api/v1/clients/{cli}/claim-mappings":                 TestIsolationTenantConfiguration,
	"PUT /api/v1/clients/{cli}/claim-mappings":                 TestIsolationTenantConfiguration,
	"GET /api/v1/clients/{cli}/policy":                         TestIsolationTenantConfiguration,
	"PUT /api/v1/clients/{cli}/policy":                         TestIsolationTenantConfiguration,
	"GET /api/v1/clients/{cli}/roles":                          TestIsolationTenantConfiguration,
	"POST /api/v1/clients/{cli}/roles":                         TestIsolationTenantConfiguration,
	"GET /api/v1/clients/{cli}/roles/{rol}":                    TestIsolationTenantConfiguration,
	"PATCH /api/v1/clients/{cli}/roles/{rol}":                  TestIsolationTenantConfiguration,
	"DELETE /api/v1/clients/{cli}/roles/{rol}":                 TestIsolationTenantConfiguration,
	"GET /api/v1/clients/{cli}/permissions":                    TestIsolationTenantConfiguration,
	"POST /api/v1/clients/{cli}/permissions":                   TestIsolationTenantConfiguration,
	"GET /api/v1/clients/{cli}/permissions/{prm}":              TestIsolationTenantConfiguration,
	"PATCH /api/v1/clients/{cli}/permissions/{prm}":            TestIsolationTenantConfiguration,
	"DELETE /api/v1/clients/{cli}/permissions/{prm}":           TestIsolationTenantConfiguration,
	"GET /api/v1/platform-clients":                             TestIsolationTenantConfiguration,
	"PUT /api/v1/platform-clients/{cli}/enablement":            TestIsolationTenantConfiguration,
	"GET /api/v1/branding":                                     TestIsolationTenantConfiguration,
	"PUT /api/v1/branding":                                     TestIsolationTenantConfiguration,
	"POST /api/v1/assets":                                      TestIsolationTenantConfiguration,
	"GET /api/v1/templates/{kind}/{channel}/{locale}":          TestIsolationTenantConfiguration,
	"PUT /api/v1/templates/{kind}/{channel}/{locale}":          TestIsolationTenantConfiguration,
	"POST /api/v1/templates/{kind}/{channel}/{locale}/preview": TestIsolationTenantConfiguration,
	"POST /api/v1/templates/{kind}/{channel}/{locale}/test":    TestIsolationTenantConfiguration,
	"GET /api/v1/webhooks":                                     TestIsolationWebhooks,
	"POST /api/v1/webhooks":                                    TestIsolationWebhooks,
	"GET /api/v1/webhooks/{whk}":                               TestIsolationWebhooks,
	"PATCH /api/v1/webhooks/{whk}":                             TestIsolationWebhooks,
	"DELETE /api/v1/webhooks/{whk}":                            TestIsolationWebhooks,
	"POST /api/v1/webhooks/{whk}/test":                         TestIsolationWebhooks,
	"GET /api/v1/webhooks/{whk}/deliveries":                    TestIsolationWebhooks,
	"POST /api/v1/webhooks/deliveries/{whd}/replay":            TestIsolationWebhooks,

	"GET /api/v1/me":                                        TestIsolationMe,
	"PATCH /api/v1/me":                                      TestIsolationMe,
	"POST /api/v1/me:delete":                                TestIsolationMe,
	"POST /api/v1/me/username:change":                       TestIsolationMe,
	"GET /api/v1/me/identifiers":                            TestIsolationMe,
	"POST /api/v1/me/identifiers":                           TestIsolationMe,
	"POST /api/v1/me/identifiers:verify":                    TestIsolationMe,
	"POST /api/v1/me/identifiers/{idf}:make-primary":        TestIsolationMe,
	"DELETE /api/v1/me/identifiers/{idf}":                   TestIsolationMe,
	"GET /api/v1/me/credentials":                            TestIsolationMe,
	"POST /api/v1/me/credentials/password:change":           TestIsolationMe,
	"POST /api/v1/me/credentials/totp":                      TestIsolationMe,
	"POST /api/v1/me/credentials/totp/{crd}:confirm":        TestIsolationMe,
	"DELETE /api/v1/me/credentials/totp/{crd}":              TestIsolationMe,
	"POST /api/v1/me/credentials/passkeys:begin":            TestIsolationMe,
	"POST /api/v1/me/credentials/passkeys":                  TestIsolationMe,
	"DELETE /api/v1/me/credentials/passkeys/{crd}":          TestIsolationMe,
	"POST /api/v1/me/credentials/sms":                       TestIsolationMe,
	"DELETE /api/v1/me/credentials/sms":                     TestIsolationMe,
	"POST /api/v1/me/credentials/recovery-codes:regenerate": TestIsolationMe,
	"GET /api/v1/me/sessions":                               TestIsolationMe,
	"DELETE /api/v1/me/sessions":                            TestIsolationMe,
	"DELETE /api/v1/me/sessions/{ses}":                      TestIsolationMe,
	"GET /api/v1/me/memberships":                            TestIsolationMe,
	"PATCH /api/v1/me/memberships/{mem}":                    TestIsolationMe,
	"DELETE /api/v1/me/memberships/{mem}":                   TestIsolationMe,
	"GET /api/v1/me/consents":                               TestIsolationMe,
	"DELETE /api/v1/me/consents/{ten}/{cli}":                TestIsolationMe,
	"GET /api/v1/me/activity":                               TestIsolationMe,

	"GET /api/v1/audit-events":        TestIsolationAudit,
	"GET /api/v1/audit-events:export": TestIsolationAudit,

	"GET /api/v1/platform/tenants":                         TestIsolationPlatform,
	"POST /api/v1/platform/tenants":                        TestIsolationPlatform,
	"GET /api/v1/platform/tenants/{ten}":                   TestIsolationPlatform,
	"PATCH /api/v1/platform/tenants/{ten}":                 TestIsolationPlatform,
	"POST /api/v1/platform/tenants/{ten}:suspend":          TestIsolationPlatform,
	"POST /api/v1/platform/tenants/{ten}:restore":          TestIsolationPlatform,
	"POST /api/v1/platform/tenants/{ten}:delete":           TestIsolationPlatform,
	"POST /api/v1/platform/tenants/{ten}/members":          TestIsolationPlatform,
	"GET /api/v1/platform/accounts/{acc}":                  TestIsolationPlatform,
	"POST /api/v1/platform/accounts/{acc}:disable":         TestIsolationPlatform,
	"POST /api/v1/platform/accounts/{acc}:enable":          TestIsolationPlatform,
	"POST /api/v1/platform/accounts/{acc}:reset-mfa":       TestIsolationPlatform,
	"POST /api/v1/platform/accounts/{acc}:revoke-sessions": TestIsolationPlatform,
	"GET /api/v1/platform/clients":                         TestIsolationPlatform,
	"POST /api/v1/platform/clients":                        TestIsolationPlatform,
	"GET /api/v1/platform/clients/{cli}":                   TestIsolationPlatform,
	"PATCH /api/v1/platform/clients/{cli}":                 TestIsolationPlatform,
	"PATCH /api/v1/platform/clients/{cli}/first-party":     TestIsolationPlatform,
	"GET /api/v1/platform/admins":                          TestIsolationPlatform,
	"POST /api/v1/platform/admins":                         TestIsolationPlatform,
	"DELETE /api/v1/platform/admins/{acc}":                 TestIsolationPlatform,
	"GET /api/v1/platform/keys":                            TestIsolationPlatform,
	"POST /api/v1/platform/keys:rotate":                    TestIsolationPlatform,
	"GET /api/v1/platform/audit-events":                    TestIsolationPlatform,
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

// TestIsolationMe: under /me an Account reaches its own things only. One
// tries every operation with the IDs of another, a Member of the same Tenant.
func TestIsolationMe(t *testing.T) {
	e := newEnv(t, fastArgon2)
	const theirs = "victim@example.com"
	victimID := e.newAccount(t, theirs)
	h := e.api(t)
	victim := meAPI{b: e.browser(t), h: h}
	page := victim.b.do(t, "GET", "/account/sign-in", nil, nil)
	victim.b.do(t, "POST", "/account/sign-in", url.Values{"csrf": {csrfOf(t, page.body)}, "identifier": {theirs}, "password": {userPassword}}, nil)

	// What the other one has, and has begun.
	var pending, totp struct{ ID, Secret string }
	var ceremony struct {
		CeremonyID string         `json:"ceremony_id"`
		PublicKey  map[string]any `json:"public_key"`
	}
	enroll := func() string {
		t.Helper()
		victim.want(t, 200, "", "POST", "/credentials/passkeys:begin", "", "", &ceremony)
		body, _ := json.Marshal(map[string]any{"ceremony_id": ceremony.CeremonyID, "credential": json.RawMessage(passkeytest.New(e.srv.URL, rpID).Create(t, ceremony.PublicKey)), "label": "Key"})
		return string(body)
	}
	victim.want(t, 201, "", "POST", "/credentials/passkeys", enroll(), "", nil)
	answer := enroll()
	victim.want(t, 201, "", "POST", "/credentials/totp", `{"label":"App"}`, "", &totp)
	victim.want(t, 200, "", "POST", "/credentials/totp/"+totp.ID+":confirm", `{"code":"`+totpAt(t, totp.Secret, 0)+`"}`, "", nil)
	victim.want(t, 201, "", "POST", "/credentials/totp", `{"label":"Next"}`, "", &pending)
	e.addPhone(t, victimID, userPhone)
	phone := "idf_" + e.query(t, `SELECT id::text FROM account_identifiers WHERE account_id = $1 AND kind = 'phone'`, victimID)
	victim.want(t, 200, "", "POST", "/credentials/sms", `{"identifier_id":"`+phone+`"}`, "", nil)
	var verification struct{ ID string }
	victim.want(t, 202, "", "POST", "/identifiers", `{"kind":"email","value":"next@example.com"}`, "", &verification)
	mails := e.sentEmails()
	code := regexp.MustCompile(`\b\d{6}\b`).FindString(mails[len(mails)-1])

	client := e.query(t, `SELECT id::text FROM clients WHERE client_id = $1`, e.clientID)
	e.thirdParty(t, "openid")
	e.exec(t, `INSERT INTO consents (account_id, client_id, tenant_id, scopes) VALUES ($1, $2, $3, '{openid}')`, victimID, client, e.tenantID)

	var identifiers, memberships struct{ Data []struct{ ID string } }
	var sessions struct{ Data []struct{ ID string } }
	var credentials credentialsDTO
	victim.want(t, 200, "", "GET", "/identifiers", "", "", &identifiers)
	victim.want(t, 200, "", "GET", "/memberships", "", "", &memberships)
	victim.want(t, 200, "", "GET", "/sessions", "", "", &sessions)
	victim.want(t, 200, "", "GET", "/credentials", "", "", &credentials)
	if len(identifiers.Data) != 2 || len(memberships.Data) != 1 || len(sessions.Data) != 1 || len(credentials.Passkeys) != 1 {
		t.Fatalf("%+v %+v %+v %+v", identifiers, memberships, sessions, credentials)
	}
	state := func() string {
		t.Helper()
		var all []json.RawMessage
		for _, path := range []string{"", "/identifiers", "/memberships", "/consents", "/credentials"} {
			var one json.RawMessage
			victim.want(t, 200, "", "GET", path, "", "", &one)
			all = append(all, one)
		}
		out, _ := json.Marshal(all)
		return string(out)
	}
	before := state()

	m := e.meAPI(t)
	for _, path := range []string{"", "/identifiers", "/memberships", "/consents", "/credentials", "/sessions", "/activity"} {
		var got json.RawMessage
		m.want(t, 200, "", "GET", path, "", "", &got)
		for _, secret := range []string{victimID.String(), theirs, userPhone, credentials.Passkeys[0].ID, memberships.Data[0].ID, sessions.Data[0].ID, client} {
			if strings.Contains(string(got), secret) {
				t.Errorf("GET %s shows %s of another Account", path, secret)
			}
		}
	}
	for _, i := range identifiers.Data {
		m.want(t, 404, "not_found", "POST", "/identifiers/"+i.ID+":make-primary", "", "", nil)
		m.want(t, 404, "not_found", "DELETE", "/identifiers/"+i.ID, "", "", nil)
	}
	m.want(t, 422, "code_invalid", "POST", "/identifiers:verify", `{"verification_id":"`+verification.ID+`","code":"`+code+`"}`, "", nil)
	m.want(t, 422, "validation_failed", "POST", "/credentials/sms", `{"identifier_id":"`+phone+`"}`, "", nil)
	m.want(t, 404, "not_found", "POST", "/credentials/totp/"+pending.ID+":confirm", `{"code":"`+totpAt(t, pending.Secret, 0)+`"}`, "", nil)
	m.want(t, 404, "not_found", "DELETE", "/credentials/totp/"+totp.ID, "", "", nil)
	m.want(t, 422, "passkey_refused", "POST", "/credentials/passkeys", answer, "", nil)
	m.want(t, 404, "not_found", "DELETE", "/credentials/passkeys/"+credentials.Passkeys[0].ID, "", "", nil)
	m.want(t, 404, "not_found", "DELETE", "/sessions/"+sessions.Data[0].ID, "", "", nil)
	m.want(t, 404, "not_found", "PATCH", "/memberships/"+memberships.Data[0].ID, `{"attributes":{}}`, `"1"`, nil)
	m.want(t, 404, "not_found", "DELETE", "/memberships/"+memberships.Data[0].ID, "", "", nil)

	m.want(t, 404, "not_found", "DELETE", "/consents/ten_"+e.tenantID.String()+"/cli_"+client, "", "", nil)

	// Those that name nothing change the caller alone.
	var me struct{ Etag string }
	m.want(t, 200, "", "GET", "", "", "", &me)
	m.want(t, 200, "", "PATCH", "", `{"name":"Someone else"}`, me.Etag, nil)
	m.want(t, 200, "", "POST", "/username:change", `{"username":"someone"}`, "", nil)
	m.want(t, 201, "", "POST", "/credentials/totp", `{}`, "", nil)
	m.want(t, 200, "", "POST", "/credentials/passkeys:begin", "", "", nil)
	m.want(t, 409, "invalid_state", "POST", "/credentials/recovery-codes:regenerate", "", "", nil)
	m.want(t, 204, "", "DELETE", "/credentials/sms", "", "", nil)
	m.want(t, 202, "", "POST", "/identifiers", `{"kind":"email","value":"another@example.com"}`, "", nil)
	m.want(t, 204, "", "POST", "/credentials/password:change", `{"current_password":"`+userPassword+`","new_password":"`+newPassword+`"}`, "", nil)
	if after := state(); after != before {
		t.Errorf("another Account changed:\n%s\n%s", before, after)
	}
	m.want(t, 204, "", "DELETE", "/sessions", "", "", nil)
	m = meAPI{b: e.browser(t), h: h}
	m.b.openPortal(t, "", newPassword)
	m.want(t, 202, "", "POST", ":delete", "", "", nil)
	if after := state(); after != before {
		t.Errorf("another Account changed with the deletion:\n%s\n%s", before, after)
	}
}
