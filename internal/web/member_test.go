package web_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/tenancy"
)

// memberAPI is a Service Client that manages the Members of a Tenant.
type memberAPI struct {
	svc backend
	h   http.Handler
	tok string // every scope of the Member operations
}

const memberScopes = "users:read users:update attributes:write memberships:manage roles:assign sessions:revoke"

func (e *env) memberAPI(t *testing.T, tenantID uuid.UUID) memberAPI {
	t.Helper()
	svc := e.newBackend(t, tenantID, func(n *clients.NewClient) { n.Service.APIScopes = strings.Fields(memberScopes) })
	return memberAPI{svc: svc, h: e.api(t), tok: svc.token(t, memberScopes)}
}

// answered is an answer of the API.
type answered struct {
	status int
	code   string // of a problem
	body   string
	etag   string
	// location is the path of what was created.
	location string
}

func (a memberAPI) call(t *testing.T, method, path, body string, header ...string) answered {
	t.Helper()
	return sendAPI(a.h, a.tok, method, "/api/v1/members"+path, body, header...)
}

// sendAPI sends a request of a Service Client to the Management API.
func sendAPI(h http.Handler, tok, method, path, body string, header ...string) answered {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header = bearer(tok)
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	if method == http.MethodPost {
		r.Header.Set("Idempotency-Key", uuid.NewString())
	}
	for i := 0; i < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	var p struct{ Type string }
	if rec.Code >= 400 { // else type is the resource's
		_ = json.Unmarshal(rec.Body.Bytes(), &p)
	}
	return answered{rec.Code, p.Type[strings.LastIndex(p.Type, "/")+1:], rec.Body.String(), rec.Header().Get("ETag"), rec.Header().Get("Location")}
}

func (a memberAPI) want(t *testing.T, status int, code, method, path, body string, header ...string) answered {
	t.Helper()
	got := a.call(t, method, path, body, header...)
	if got.status != status || got.code != code {
		t.Errorf("%s %s %s = %d %s, want %d %s", method, path, body, got.status, got.body, status, code)
	}
	return got
}

type apiMember struct {
	ID          string
	AccountID   *string `json:"account_id"`
	Status      string
	Profile     map[string]string
	Identifiers []struct{ Kind, Value string }
	Roles       []struct{ ID, Name string }
	Attributes  map[string]any
	Etag        string
}

func memberOf(t *testing.T, a answered) apiMember {
	t.Helper()
	var m apiMember
	if err := json.Unmarshal([]byte(a.body), &m); err != nil {
		t.Fatalf("%v: %s", err, a.body)
	}
	if a.etag != m.Etag || m.Etag == "" {
		t.Errorf("ETag %q, etag %q", a.etag, m.Etag)
	}
	return m
}

// list follows the cursors and returns the Members' IDs.
func (a memberAPI) list(t *testing.T, query string) []string {
	t.Helper()
	ids, cursor := []string{}, ""
	for {
		var page struct {
			Data       []apiMember
			NextCursor *string `json:"next_cursor"`
		}
		got := a.want(t, 200, "", "GET", "?"+cursor+query, "")
		if err := json.Unmarshal([]byte(got.body), &page); err != nil {
			t.Fatal(err)
		}
		for _, m := range page.Data {
			ids = append(ids, m.ID)
		}
		if page.NextCursor == nil {
			return ids
		}
		if strings.HasPrefix(query, "cursor=") {
			_, query, _ = strings.Cut(query, "&") // the page started from
		}
		cursor = "cursor=" + *page.NextCursor + "&"
	}
}

// defineAttributes: region (text), hectares (number), vip (bool), required
// staff_id.
func (e *env) defineAttributes(t *testing.T, tenantID uuid.UUID) {
	t.Helper()
	e.inTenantID(t, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		for _, d := range []tenancy.AttributeDef{
			{Key: "region", Type: tenancy.AttributeString}, {Key: "hectares", Type: tenancy.AttributeNumber},
			{Key: "vip", Type: tenancy.AttributeBool}, {Key: "staff_id", Type: tenancy.AttributeString, Required: true},
		} {
			if _, err := tenancy.DefineAttribute(ctx, tx, tenantID, d, system); err != nil {
				return err
			}
		}
		return nil
	})
}

// roleIn defines a Role on a new Client of the Tenant.
func (e *env) roleIn(t *testing.T, tenantID uuid.UUID, name string) string {
	t.Helper()
	app := e.newBackend(t, tenantID, func(n *clients.NewClient) {
		n.Type, n.Service, n.RedirectURIs = clients.TypeConfidential, nil, []string{"https://app.example.com/callback"}
	})
	var id uuid.UUID
	e.inTenantID(t, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		r, err := clients.DefineRole(ctx, tx, app.client, clients.NewRole{Name: name}, system)
		id = r.ID
		return err
	})
	return "rol_" + id.String()
}

func TestGetMember(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.memberAPI(t, e.tenantID)
	e.exec(t, `UPDATE accounts SET display_name = 'Ana Bekele', given_name = 'Ana', locale = 'am' WHERE id = $1`, e.acct.ID)
	path := "/" + e.memberID(t, e.tenantID, e.acct.ID)
	m := memberOf(t, a.want(t, 200, "", "GET", path, ""))
	if m.AccountID == nil || *m.AccountID != "acc_"+e.acct.ID.String() || m.Status != "active" || m.Etag != `"1"` ||
		m.Profile["name"] != "Ana Bekele" || m.Profile["locale"] != "am" || len(m.Profile) != 3 ||
		len(m.Identifiers) != 1 || m.Identifiers[0].Value != userEmail || m.Roles == nil || m.Attributes == nil {
		t.Errorf("%+v", m)
	}
	for _, id := range []string{"x", "mem_x", "inv_" + path[5:], strings.ToUpper(path[1:]), "mem_" + uuid.NewString()} {
		a.want(t, 404, "not_found", "GET", "/"+id, "")
	}
}

// TestPendingMemberShowsOnlyTheRequest: a Tenant cannot tell from a pending
// Member whether the person had an Account.
func TestPendingMemberShowsOnlyTheRequest(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.memberAPI(t, e.tenantID)
	inv := e.inviteAPI(t, e.tenantID)
	known := e.stranger(t, "known@example.com")
	e.exec(t, `UPDATE accounts SET display_name = 'Their Own Name', family_name = 'Secret' WHERE id = $1`, known)
	e.exec(t, `INSERT INTO account_identifiers (id, account_id, kind, value_norm, is_primary, verified_at) VALUES ($1, $2, 'phone', '+251911000001', true, now())`, uuid.New(), known)
	const profile = `,"profile":{"name":"As Given"}`
	_, k := inv.create(t, byEmail("known@example.com", profile))
	_, n := inv.create(t, byEmail("new@example.com", profile))

	shown := func(id uuid.UUID, address string) string {
		body := a.want(t, 200, "", "GET", "/mem_"+id.String(), "").body
		for _, cut := range []string{id.String(), address} {
			body = strings.ReplaceAll(body, cut, "")
		}
		var m map[string]any
		_ = json.Unmarshal([]byte(body), &m)
		delete(m, "created_at")
		delete(m, "updated_at")
		out, _ := json.Marshal(m)
		return string(out)
	}
	one, two := shown(k, "known@example.com"), shown(n, "new@example.com")
	if one != two || strings.Contains(one, "account_id") || !strings.Contains(one, "As Given") {
		t.Errorf("a known person's:\n%s\na new person's:\n%s", one, two)
	}
	for _, path := range []string{"/mem_" + k.String(), "/mem_" + n.String()} {
		a.want(t, 200, "", "GET", path+"/sessions", "")
		if got := a.want(t, 200, "", "POST", path+"/sessions:revoke", ""); !strings.Contains(got.body, `"revoked_grants":0`) {
			t.Errorf("revoke: %s", got.body)
		}
		a.want(t, 409, "invalid_state", "PATCH", path, `{"status":"suspended"}`, "If-Match", `"1"`)
		a.want(t, 409, "invalid_state", "PATCH", path, `{"status":"active"}`, "If-Match", `"1"`)
	}
	if n := e.count(t, `SELECT count(*) FROM audit_events WHERE action = 'grants.revoked'`); n != 0 {
		t.Error("revoking for a pending Member names the Account in the audit log")
	}
	// Found by what the request gave, and nothing else of the Account.
	if got := a.list(t, "identifier=known@example.com"); !slices.Equal(got, []string{"mem_" + k.String()}) {
		t.Errorf("by the invited address: %v", got)
	}
	if got := a.list(t, "identifier=%2B251911000001"); len(got) != 0 {
		t.Errorf("by an address of the Account: %v", got)
	}
	// Accepted, the Member is shown with the Account.
	e.exec(t, `UPDATE memberships SET status = 'active' WHERE id = $1`, k)
	if m := memberOf(t, a.want(t, 200, "", "GET", "/mem_"+k.String(), "")); m.AccountID == nil || m.Profile["name"] != "Their Own Name" || len(m.Identifiers) != 2 {
		t.Errorf("active: %+v", m)
	}
	if got := a.list(t, "identifier=%2B251911000001"); len(got) != 1 {
		t.Errorf("active, by phone: %v", got)
	}
	// Removing a pending one ends its Invitation.
	a.want(t, 204, "", "DELETE", "/mem_"+n.String(), "")
	if c := e.count(t, `SELECT count(*) FROM invitations WHERE membership_id = $1`, n); c != 0 {
		t.Error("the Invitation is still there")
	}
	if p := e.event(t, "membership.removed", n); strings.Contains(p, "account_id") || !strings.Contains(p, `"reason": "removed"`) {
		t.Errorf("membership.removed: %s", p)
	}
}

func TestListMembers(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.memberAPI(t, e.tenantID)
	ids := []string{e.memberID(t, e.tenantID, e.acct.ID)}
	for i := range 4 {
		ids = append(ids, e.memberID(t, e.tenantID, e.newAccount(t, fmt.Sprintf("m%d@example.com", i))))
	}
	e.defineAttributes(t, e.tenantID)
	e.exec(t, `UPDATE memberships SET attributes = '{"region":"Oro:mia","hectares":2.5,"vip":true}' WHERE id = $1`, uuid.MustParse(ids[1][4:]))
	e.exec(t, `UPDATE memberships SET status = 'suspended', attributes = '{"region":"Oro:mia"}' WHERE id = $1`, uuid.MustParse(ids[2][4:]))
	role := e.roleIn(t, e.tenantID, "field-agent")
	a.want(t, 200, "", "POST", "/"+ids[3]+"/roles", `{"role_id":"`+role+`"}`)

	for query, want := range map[string][]string{
		"":                                    ids,
		"limit=2":                             ids,
		"limit=5":                             ids,
		"status=suspended":                    {ids[2]},
		"status=active&limit=1":               {ids[0], ids[1], ids[3], ids[4]},
		"status=pending":                      {},
		"role=" + role:                        {ids[3]},
		"role=rol_" + uuid.NewString():        {},
		"role=rol_" + uuid.Nil.String():       {},
		"attribute=region:Oro:mia":            {ids[1], ids[2]},
		"attribute=region:Oro:mia&limit=1":    {ids[1], ids[2]},
		"attribute=region:oro:mia":            {},
		"attribute=hectares:2.50":             {ids[1]},
		"attribute=vip:true":                  {ids[1]},
		"attribute=vip:false":                 {},
		"attribute=vip:true&status=suspended": {},
		"identifier=M2@example.com":           {ids[3]},
		"identifier=nobody@example.com":       {},
	} {
		if got := a.list(t, query); !slices.Equal(got, want) {
			t.Errorf("%q = %v, want %v", query, got, want)
		}
	}
	for _, q := range []string{
		"limit=0", "cursor=x", "status=deleted", "role=field-agent", "role=" + ids[0], "attribute=region", "attribute=region:", "attribute=:x",
		"attribute=unknown:x", "attribute=hectares:many", "attribute=vip:yes", "attribute=hectares:1e3", "identifier=x", "identifier=0911000001",
	} {
		a.want(t, 400, "invalid_request", "GET", "?"+q, "")
	}
	// Members added while someone pages do not move the others.
	first := a.want(t, 200, "", "GET", "?limit=2", "")
	var page struct {
		NextCursor string `json:"next_cursor"`
	}
	_ = json.Unmarshal([]byte(first.body), &page)
	e.exec(t, `DELETE FROM tenant_attribute_defs WHERE key = 'staff_id'`) // required of new Members
	late := e.memberID(t, e.tenantID, e.newAccount(t, "late@example.com"))
	e.exec(t, `DELETE FROM memberships WHERE id = $1`, uuid.MustParse(ids[1][4:])) // the one the cursor names
	if got := a.list(t, "cursor="+page.NextCursor+"&limit=2"); !slices.Equal(got, append(slices.Clone(ids[2:]), late)) {
		t.Errorf("after the first page: %v", got)
	}
}

func TestUpdateMember(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.memberAPI(t, e.tenantID)
	e.defineAttributes(t, e.tenantID)
	id := e.memberID(t, e.tenantID, e.acct.ID)
	path, member := "/"+id, uuid.MustParse(id[4:])
	tag := a.want(t, 200, "", "GET", path, "").etag

	m := memberOf(t, a.want(t, 200, "", "PATCH", path, `{"attributes":{"region":"Oromia","hectares":12345678901234567.5,"staff_id":"7"}}`, "If-Match", tag))
	if m.Attributes["region"] != "Oromia" || m.Etag == tag {
		t.Errorf("%+v", m)
	}
	if raw := e.queryString(t, `SELECT attributes->>'hectares' FROM memberships WHERE id = '`+member.String()+`'`); raw != "12345678901234567.5" {
		t.Errorf("the number was stored as %s", raw)
	}
	// Based on the version before.
	a.want(t, 412, "precondition_failed", "PATCH", path, `{"status":"suspended"}`, "If-Match", tag)
	for _, stale := range []string{`"0"`, `"99"`, `"x"`, `"02"`, `"9999999999999999999999"`} {
		a.want(t, 412, "precondition_failed", "PATCH", path, `{"status":"suspended"}`, "If-Match", stale)
	}
	for _, bad := range []string{"*", "2", `W/"2"`, `"2", "3"`, `""`} {
		a.want(t, 400, "invalid_request", "PATCH", path, `{"status":"suspended"}`, "If-Match", bad)
	}
	a.want(t, 400, "if_match_missing", "PATCH", path, `{"status":"suspended"}`)

	tag = m.Etag
	for body, status := range map[string]int{
		`{}`: 422, `{"status":"pending"}`: 422, `{"status":"gone"}`: 422, `{"attributes":{"nope":1}}`: 422, `{"attributes":{"hectares":"two"}}`: 422,
		`{"attributes":{"region":{"a":1}}}`: 422, `{"attributes":{"staff_id":null}}`: 422, `{"attributes":{"region":"x","nope":1},"status":"suspended"}`: 422,
		`{"tenant_id":"ten_x","status":"suspended"}`: 400, `{"status":1}`: 400, `[]`: 400,
	} {
		code := map[int]string{422: "validation_failed", 400: "invalid_request"}[status]
		a.want(t, status, code, "PATCH", path, body, "If-Match", tag)
	}
	// Nothing changed, nor does a change to what is there already.
	if m := memberOf(t, a.want(t, 200, "", "PATCH", path, `{"status":"active","attributes":{"region":"Oromia"}}`, "If-Match", tag)); m.Etag != tag {
		t.Errorf("no change made version %s of %s", m.Etag, tag)
	}
	if n := e.count(t, `SELECT count(*) FROM audit_events WHERE action = 'membership.updated'`); n != 1 {
		t.Errorf("%d audit events membership.updated, want 1", n)
	}

	m = memberOf(t, a.want(t, 200, "", "PATCH", path, `{"status":"suspended","attributes":{"region":null}}`, "If-Match", tag))
	if m.Status != "suspended" || m.Attributes["region"] != nil || m.Attributes["staff_id"] != "7" {
		t.Errorf("%+v", m)
	}
	m = memberOf(t, a.want(t, 200, "", "PATCH", path, `{"status":"active"}`, "If-Match", m.Etag))
	if m.Status != "active" {
		t.Errorf("%+v", m)
	}
	if p := e.event(t, "membership.updated", member); !strings.Contains(p, `"status": "active"`) || !strings.Contains(p, `["region"]`) || strings.Contains(p, "Oromia") {
		t.Errorf("membership.updated: %s", p)
	}
	if n := e.count(t, `SELECT count(*) FROM audit_events WHERE action IN ('membership.updated', 'membership.suspended') AND actor_type = 'service_client' AND actor_id = $1`, a.svc.client.ID); n != 4 {
		t.Errorf("%d audit events by the Service Client, want 4", n)
	}

	// Each part needs its own scope.
	low := a
	low.tok = a.svc.token(t, "users:update")
	low.want(t, 403, "insufficient_scope", "PATCH", path, `{"attributes":{"region":"x"}}`, "If-Match", m.Etag)
	low.want(t, 403, "insufficient_scope", "PATCH", path, `{"status":"suspended","attributes":{}}`, "If-Match", m.Etag)
	low.tok = a.svc.token(t, "attributes:write")
	low.want(t, 403, "insufficient_scope", "PATCH", path, `{"status":"suspended"}`, "If-Match", m.Etag)
	low.want(t, 200, "", "PATCH", path, `{"attributes":{"region":"x"}}`, "If-Match", m.Etag)
}

// TestUpdateMemberAtOnce: of changes based on one version, one is made.
func TestUpdateMemberAtOnce(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.memberAPI(t, e.tenantID)
	e.defineAttributes(t, e.tenantID)
	role := e.roleIn(t, e.tenantID, "field-agent")
	path := "/" + e.memberID(t, e.tenantID, e.acct.ID)
	for round := range 4 {
		tag := a.want(t, 200, "", "GET", path, "").etag
		got := make([]int, 6)
		var wg sync.WaitGroup
		for i := range got {
			wg.Go(func() {
				got[i] = a.call(t, "PATCH", path, fmt.Sprintf(`{"attributes":{"region":"r%d-%d"}}`, round, i), "If-Match", tag).status
			})
		}
		wg.Wait()
		slices.Sort(got)
		if !slices.Equal(got, []int{200, 412, 412, 412, 412, 412}) {
			t.Fatalf("round %d: %v", round, got)
		}
		// Changes of Roles and attributes wait for each other.
		tag = a.want(t, 200, "", "GET", path, "").etag
		for i := range 6 {
			wg.Go(func() {
				var s int
				switch i % 3 {
				case 0:
					s = a.call(t, "POST", path+"/roles", `{"role_id":"`+role+`"}`).status
				case 1:
					s = a.call(t, "DELETE", path+"/roles/"+role, "").status
				default:
					s = a.call(t, "PATCH", path, `{"attributes":{"region":"z"}}`, "If-Match", tag).status
				}
				if s >= 500 {
					t.Errorf("change %d = %d", i, s)
				}
			})
		}
		wg.Wait()
	}
}

func TestMemberRoles(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.memberAPI(t, e.tenantID)
	other, _ := e.newTenant(t, "other")
	role, foreign := e.roleIn(t, e.tenantID, "field-agent"), e.roleIn(t, other, "field-agent")
	id := e.memberID(t, e.tenantID, e.acct.ID)
	path := "/" + id
	before := a.want(t, 200, "", "GET", path, "").etag

	body := `{"role_id":"` + role + `"}`
	first := a.want(t, 200, "", "POST", path+"/roles", body, "Idempotency-Key", "k1")
	if m := memberOf(t, first); len(m.Roles) != 1 || m.Roles[0].ID != role || m.Roles[0].Name != "field-agent" || m.Etag == before {
		t.Errorf("%+v", m)
	}
	if again := a.want(t, 200, "", "POST", path+"/roles", body, "Idempotency-Key", "k1"); again != first {
		t.Errorf("the same request again: %+v, want %+v", again, first)
	}
	if again := a.want(t, 200, "", "POST", path+"/roles", body); again.etag != first.etag {
		t.Errorf("a Role held already made version %s of %s", again.etag, first.etag)
	}
	// A change based on the version before the Role came is refused.
	a.want(t, 412, "precondition_failed", "PATCH", path, `{"status":"suspended"}`, "If-Match", before)

	for _, r := range []string{foreign, "rol_" + uuid.NewString()} {
		a.want(t, 422, "role_not_assignable", "POST", path+"/roles", `{"role_id":"`+r+`"}`)
		a.want(t, 404, "not_found", "DELETE", path+"/roles/"+r, "")
	}
	for _, r := range []string{"", "field-agent", id} {
		a.want(t, 422, "validation_failed", "POST", path+"/roles", `{"role_id":"`+r+`"}`)
	}
	a.want(t, 404, "not_found", "DELETE", path+"/roles/x", "")
	a.want(t, 400, "idempotency_key_missing", "POST", path+"/roles", body, "Idempotency-Key", "")

	a.want(t, 204, "", "DELETE", path+"/roles/"+role, "")
	a.want(t, 204, "", "DELETE", path+"/roles/"+role, "")
	if m := memberOf(t, a.want(t, 200, "", "GET", path, "")); len(m.Roles) != 0 {
		t.Errorf("%+v", m)
	}
	for _, typ := range []string{"role.assigned", "role.unassigned"} {
		audited := e.count(t, `SELECT count(*) FROM audit_events WHERE action = $1 AND actor_id = $2`, typ, a.svc.client.ID)
		published := e.count(t, `SELECT count(*) FROM outbox_events WHERE type = $1`, typ)
		if audited != 1 || published != 1 {
			t.Errorf("%s: %d audited, %d published, want 1", typ, audited, published)
		}
	}
}

// TestMemberSessions (F10): revoking and suspending end this Tenant's
// Grants only, at the next refresh.
func TestMemberSessions(t *testing.T) {
	se := newStepUpEnv(t)
	se.setPolicy(t, se.beta.ID, `{}`)
	a, b := se.memberAPI(t, se.login.ID), se.memberAPI(t, se.beta.ID)
	path := "/" + se.memberID(t, se.login.ID, se.acct.ID)
	inBeta := "/" + se.memberID(t, se.beta.ID, se.acct.ID)
	first, second := se.signIn(t, "login", "beta"), se.signIn(t, "login")

	type grants struct {
		Data []struct {
			ID         string
			ClientName string `json:"client_name"`
			Scopes     []string
		}
		NextCursor *string `json:"next_cursor"`
	}
	list := func(a memberAPI, path, query string) (g grants) {
		t.Helper()
		if err := json.Unmarshal([]byte(a.want(t, 200, "", "GET", path+"/sessions"+query, "").body), &g); err != nil {
			t.Fatal(err)
		}
		return g
	}
	if g := list(a, path, ""); len(g.Data) != 2 || g.NextCursor != nil || g.Data[0].ClientName == "" || !slices.Contains(g.Data[0].Scopes, "openid") {
		t.Fatalf("grants: %+v", g)
	}
	one := list(a, path, "?limit=1")
	if one.NextCursor == nil {
		t.Fatal("no cursor after the first of two")
	}
	if two := list(a, path, "?limit=1&cursor="+url.QueryEscape(*one.NextCursor)); len(two.Data) != 1 || two.Data[0].ID == one.Data[0].ID || two.NextCursor != nil {
		t.Errorf("page 2: %+v", two)
	}
	if g := list(b, inBeta, ""); len(g.Data) != 1 {
		t.Errorf("beta's grants: %+v", g)
	}

	if got := a.want(t, 200, "", "POST", path+"/sessions:revoke", ""); got.body != "{\"revoked_grants\":2}\n" {
		t.Errorf("revoked: %s", got.body)
	}
	if first.refreshes(t, "login") || second.refreshes(t, "login") || !first.refreshes(t, "beta") {
		t.Error("revoking ended the wrong Grants")
	}
	if g := list(a, path, ""); len(g.Data) != 0 {
		t.Errorf("after revoking: %+v", g)
	}
	for _, typ := range []string{"grant.revoked", "logout.backchannel"} {
		if n := se.count(t, `SELECT count(*) FROM outbox_events WHERE type = $1 AND tenant_id = $2`, typ, se.login.ID); n != 2 {
			t.Errorf("%d events %s, want 2", n, typ)
		}
	}
	if n := se.count(t, `SELECT count(*) FROM audit_events WHERE action = 'grants.revoked' AND actor_id = $1 AND tenant_id = $2`, a.svc.client.ID, se.login.ID); n != 1 {
		t.Errorf("%d audit events", n)
	}

	third := se.signIn(t, "login", "beta")
	tag := a.want(t, 200, "", "GET", path, "").etag
	a.want(t, 200, "", "PATCH", path, `{"status":"suspended"}`, "If-Match", tag)
	if third.refreshes(t, "login") || !third.refreshes(t, "beta") {
		t.Error("suspending ended the wrong Grants")
	}
	// Active again, what was revoked stays revoked.
	tag = a.want(t, 200, "", "GET", path, "").etag
	a.want(t, 200, "", "PATCH", path, `{"status":"active"}`, "If-Match", tag)
	if third.refreshes(t, "login") {
		t.Error("a revoked Grant came back")
	}
	fourth := se.signIn(t, "login", "beta")
	a.want(t, 204, "", "DELETE", path, "")
	if fourth.refreshes(t, "login") || !fourth.refreshes(t, "beta") {
		t.Error("removing ended the wrong Grants")
	}
	a.want(t, 404, "not_found", "GET", path, "")
	a.want(t, 404, "not_found", "DELETE", path, "")
	if n := se.count(t, `SELECT count(*) FROM accounts WHERE id = $1 AND status = 'active'`, se.acct.ID); n != 1 {
		t.Error("removing the Member changed the Account")
	}
}

// TestRevokeWhileRefreshing: suspending with an attribute change and
// revoking, while the Member refreshes and signs in, neither deadlock nor
// leave a Grant behind.
func TestRevokeWhileRefreshing(t *testing.T) {
	se := newStepUpEnv(t)
	a := se.memberAPI(t, se.login.ID)
	se.inTenantID(t, se.login.ID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tenancy.DefineAttribute(ctx, tx, se.login.ID, tenancy.AttributeDef{Key: "region", Type: tenancy.AttributeString}, system)
		return err
	})
	path := "/" + se.memberID(t, se.login.ID, se.acct.ID)
	for round := range 6 {
		tag := a.want(t, 200, "", "PATCH", path, `{"status":"active"}`, "If-Match", a.want(t, 200, "", "GET", path, "").etag).etag
		devices := make([]signedIn, 3)
		for i := range devices {
			devices[i] = se.signIn(t, "login")
		}
		var wg sync.WaitGroup
		for i := range devices {
			wg.Go(func() {
				for range 300 {
					tr := devices[i].b.refresh(t, devices[i].rt["login"])
					if tr.status != http.StatusOK {
						if tr.status != http.StatusBadRequest || tr.Error != "invalid_grant" {
							t.Errorf("round %d: refresh = %d %s", round, tr.status, tr.Error)
						}
						return
					}
					devices[i].rt["login"] = tr.RefreshToken
				}
			})
		}
		wg.Go(func() {
			if got := a.call(t, "POST", path+"/sessions:revoke", ""); got.status != 200 {
				t.Errorf("round %d: revoke = %d %s", round, got.status, got.body)
			}
		})
		wg.Go(func() {
			got := a.call(t, "PATCH", path, fmt.Sprintf(`{"status":"suspended","attributes":{"region":"r%d"}}`, round), "If-Match", tag)
			if got.status != 200 {
				t.Errorf("round %d: suspend = %d %s", round, got.status, got.body)
			}
		})
		wg.Wait()
		if n := se.count(t, `SELECT count(*) FROM grants WHERE tenant_id = $1 AND account_id = $2 AND status = 'active'`, se.login.ID, se.acct.ID); n != 0 {
			t.Fatalf("round %d: %d Grants left", round, n)
		}
	}
}

// TestCodeDoesNotOutliveRevocation: a code from before the Member was
// suspended, removed or cut off gives no tokens after it, not even when the
// Member is active again.
func TestCodeDoesNotOutliveRevocation(t *testing.T) {
	se := newStepUpEnv(t)
	a := se.memberAPI(t, se.login.ID)
	path := "/" + se.memberID(t, se.login.ID, se.acct.ID)
	set := func(status string) {
		t.Helper()
		tag := a.want(t, 200, "", "GET", path, "").etag
		a.want(t, 200, "", "PATCH", path, `{"status":"`+status+`"}`, "If-Match", tag)
	}
	for name, end := range map[string]func(){
		"revoked":                  func() { a.want(t, 200, "", "POST", path+"/sessions:revoke", "") },
		"suspended":                func() { set("suspended") },
		"suspended and back again": func() { set("suspended"); set("active") },
	} {
		s := se.signIn(t, "login")
		_, loc := se.enter(t, s.b, "login", offline)
		back, err := url.Parse(s.b.do(t, "GET", loc, nil, nil).header.Get("Location"))
		if err != nil || back.Query().Get("code") == "" {
			t.Fatalf("%s: no code: %v %v", name, back, err)
		}
		// Its Grants were for another Client: this code would make the first
		// for its own.
		se.exec(t, `UPDATE grants SET client_id = $1 WHERE session_id = $2`, a.svc.client.ID, s.sid)
		end()
		if tr := s.b.exchange(t, back.Query().Get("code")); tr.status != http.StatusBadRequest || tr.Error != "invalid_grant" {
			t.Errorf("%s: the code gave %d %s", name, tr.status, tr.Error)
		}
		if name == "suspended" {
			set("active")
		}
	}
}

// TestHeldMembership: a revocation waits for the exchange that holds the
// Membership, and takes its Grant.
func TestHeldMembership(t *testing.T) {
	se := newStepUpEnv(t)
	a := se.memberAPI(t, se.login.ID)
	path := "/" + se.memberID(t, se.login.ID, se.acct.ID)
	s := se.signIn(t, "login")
	held, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	in := session.GrantInput{
		SessionID: s.sid, AccountID: se.acct.ID, TenantID: se.login.ID, Scopes: []string{"openid"},
		Hold: func(ctx context.Context, tx pgx.Tx) (bool, error) {
			err := tenancy.HoldMembership(ctx, tx, se.login.ID, se.acct.ID)
			close(held)
			<-release
			return err == nil, err
		},
	}
	if err := se.d.Pool.InPlatformTx(t.Context(), func(tx pgx.Tx) error {
		return tx.QueryRow(t.Context(), `SELECT client_id FROM grants WHERE session_id = $1`, s.sid).Scan(&in.ClientID)
	}); err != nil {
		t.Fatal(err)
	}
	go func() {
		_, err := se.store().Authorize(context.Background(), in, true)
		done <- err
	}()
	<-held
	revoked := make(chan answered, 1)
	go func() { revoked <- a.call(t, "POST", path+"/sessions:revoke", "") }()
	select {
	case got := <-revoked:
		t.Errorf("revoked while the exchange held the Membership: %+v", got)
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	if err := <-done; err != nil {
		t.Errorf("the exchange: %v", err)
	}
	if got := <-revoked; got.status != 200 {
		t.Errorf("revoke = %+v", got)
	}
	if n := se.count(t, `SELECT count(*) FROM grants WHERE tenant_id = $1 AND status = 'active'`, se.login.ID); n != 0 {
		t.Errorf("%d Grants left", n)
	}
}

// TestIsolationMembers: another Tenant's Members, Roles and Grants cannot be
// seen or changed, and answer like ones that do not exist.
func TestIsolationMembers(t *testing.T) {
	e := newEnv(t, fastArgon2)
	other, foreign := e.newTenant(t, "other")
	e.exec(t, `DELETE FROM memberships WHERE tenant_id = $1 AND account_id <> $2`, e.tenantID, e.acct.ID) // its person is only there
	a, o := e.memberAPI(t, e.tenantID), e.memberAPI(t, other)
	e.defineAttributes(t, other)
	own := e.memberID(t, e.tenantID, e.acct.ID)
	role, theirs := e.roleIn(t, e.tenantID, "field-agent"), e.roleIn(t, other, "clerk")
	o.want(t, 200, "", "POST", "/"+foreign+"/roles", `{"role_id":"`+theirs+`"}`)
	// The same person in both Tenants shows nothing of the other's.
	e.inTenantID(t, other, func(ctx context.Context, tx pgx.Tx) error { return addMemberWith(ctx, tx, other, e.acct.ID) })
	both := e.memberID(t, other, e.acct.ID)
	o.want(t, 200, "", "POST", "/"+both+"/roles", `{"role_id":"`+theirs+`"}`)

	state := func() string {
		return e.queryString(t, `SELECT string_agg(m::text, ' ' ORDER BY id) || (SELECT string_agg(r::text, ' ' ORDER BY r::text) FROM membership_roles r WHERE r.tenant_id = '`+
			other.String()+`') FROM memberships m WHERE tenant_id = '`+other.String()+`'`)
	}
	before := state()
	unknown := "mem_" + uuid.NewString()
	for _, c := range [][3]string{
		{"GET", "", ""}, {"PATCH", "", `{"status":"suspended"}`}, {"DELETE", "", ""}, {"GET", "/sessions", ""}, {"POST", "/sessions:revoke", ""},
		{"POST", "/roles", `{"role_id":"` + role + `"}`}, {"POST", "/roles", `{"role_id":"` + theirs + `"}`}, {"DELETE", "/roles/" + theirs, ""}, {"DELETE", "/roles/" + role, ""},
	} {
		for _, mem := range []string{foreign, both} {
			got := a.want(t, 404, "not_found", c[0], "/"+mem+c[1], c[2], "If-Match", `"2"`)
			if want := a.want(t, 404, "not_found", c[0], "/"+unknown+c[1], c[2], "If-Match", `"2"`); got != want {
				t.Errorf("%v: another tenant's %+v, one that does not exist %+v", c, got, want)
			}
		}
	}
	if after := state(); after != before {
		t.Errorf("the other tenant changed:\n%s\n%s", before, after)
	}
	if got := a.list(t, ""); !slices.Equal(got, []string{own}) {
		t.Errorf("list = %v, want only %s", got, own)
	}
	for _, q := range []string{"identifier=other@example.com", "role=" + theirs} {
		if got := a.list(t, q); len(got) != 0 {
			t.Errorf("%s = %v", q, got)
		}
	}
	a.want(t, 400, "invalid_request", "GET", "?attribute=region:x", "") // the other Tenant's definition
	if m := memberOf(t, a.want(t, 200, "", "GET", "/"+own, "")); len(m.Roles) != 0 {
		t.Errorf("roles held in the other tenant: %+v", m.Roles)
	}
	if n := e.count(t, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND actor_id = $2`, other, a.svc.client.ID); n != 0 {
		t.Errorf("%d audit events in the other tenant", n)
	}
}

func addMemberWith(ctx context.Context, tx pgx.Tx, tenantID, accountID uuid.UUID) error {
	_, err := tenancy.AddMember(ctx, tx, tenancy.NewMembership{
		TenantID: tenantID, AccountID: accountID, Status: tenancy.MembershipActive, AddedVia: tenancy.AddedViaSeed,
		Attributes: tenancy.Attributes{"staff_id": "1"},
	}, system)
	return err
}
