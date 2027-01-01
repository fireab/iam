package web_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/events"
	"github.com/fireab/iam/internal/locale"
	"github.com/fireab/iam/internal/onboarding"
	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/policy"
	"github.com/fireab/iam/internal/tenancy"
)

// userAPI calls POST /users as a Service Client of the env's Tenant, whose
// Policy allows every Onboarding Method.
type userAPI struct {
	e   *env
	h   http.Handler
	tok string
}

func (e *env) allowMethods(t *testing.T, tenantID uuid.UUID, p string) {
	t.Helper()
	doc, err := policy.Decode([]byte(`{"onboarding":` + p + `}`))
	if err != nil {
		t.Fatal(err)
	}
	e.inTenantID(t, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := policy.SetTenant(ctx, tx, system, tenantID, doc)
		return err
	})
}

const allMethods = `{"allowed_methods":["email_link","sms_code","temp_password"]}`

func (e *env) userAPI(t *testing.T) userAPI {
	t.Helper()
	e.allowMethods(t, e.tenantID, allMethods)
	return userAPI{e: e, h: e.api(t), tok: e.newBackend(t, e.tenantID, nil).token(t, "users:create")}
}

func (a userAPI) post(body string) (int, string) {
	r := httptest.NewRequest(http.MethodPost, "/api/v1/users", strings.NewReader(body))
	r.Header = bearer(a.tok)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Idempotency-Key", uuid.NewString())
	rec := httptest.NewRecorder()
	a.h.ServeHTTP(rec, r)
	return rec.Code, rec.Body.String()
}

var uuids = regexp.MustCompile(`[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}`)

// create returns the IDs of the Invitation and the Membership.
func (a userAPI) create(t *testing.T, body string) (invitation, membership uuid.UUID) {
	t.Helper()
	status, answer := a.post(body)
	if got, want := uuids.ReplaceAllString(answer, "X"), `{"invitation_id":"inv_X","membership_id":"mem_X","status":"pending"}`; status != 202 || strings.TrimSpace(got) != want {
		t.Fatalf("create %s = %d %s", body, status, answer)
	}
	ids := uuids.FindAllString(answer, -1)
	return uuid.MustParse(ids[0]), uuid.MustParse(ids[1])
}

func (a userAPI) refused(t *testing.T, name, body string, status int, code, pointer string) {
	t.Helper()
	got, answer := a.post(body)
	var p struct {
		Type   string
		Errors []struct{ Pointer string }
	}
	_ = json.Unmarshal([]byte(answer), &p)
	if got != status || !strings.HasSuffix(p.Type, "/errors/"+code) {
		t.Errorf("%s = %d %s, want %d %s", name, got, answer, status, code)
	}
	if pointer != "" && (len(p.Errors) != 1 || p.Errors[0].Pointer != pointer) {
		t.Errorf("%s: errors %+v, want one at %s", name, p.Errors, pointer)
	}
}

func (e *env) sendInvitations(t *testing.T) {
	t.Helper()
	d := events.NewDispatcher(e.d.Pool)
	d.Handle(tenancy.EventInvitationSend, onboarding.NewSender(e.d.Pool, e.contact, e.srv.URL).Handle)
	for {
		n, err := d.DispatchOnce(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			return
		}
	}
}

// stranger is an Account that is not a Member of the env's Tenant.
func (e *env) stranger(t *testing.T, email string) uuid.UUID {
	t.Helper()
	id := e.newAccount(t, email)
	e.exec(t, `DELETE FROM memberships WHERE account_id = $1 AND tenant_id = $2`, id, e.tenantID)
	return id
}

func byEmail(address, more string) string {
	return fmt.Sprintf(`{"identifier":{"kind":"email","value":%q}%s}`, address, more)
}

func byPhone(number, more string) string {
	return fmt.Sprintf(`{"identifier":{"kind":"phone","value":%q}%s}`, number, more)
}

const tempPassword = "a-Temporary-pass-9137"

var withTemp = `,"onboarding_method":"temp_password","temp_password":"` + tempPassword + `"`

// invited is what the database has of a person after createUser.
func (e *env) invited(t *testing.T, invitation uuid.UUID) (accountStatus, membership, method string, credentials, mustChange int) {
	t.Helper()
	if err := e.d.Pool.InPlatformTx(t.Context(), func(tx pgx.Tx) error {
		return tx.QueryRow(t.Context(), `SELECT a.status, m.status, i.onboarding_method,
		(SELECT count(*) FROM password_credentials p WHERE p.account_id = a.id), (SELECT count(*) FROM password_credentials p WHERE p.account_id = a.id AND p.must_change)
		FROM invitations i JOIN memberships m ON m.id = i.membership_id JOIN accounts a ON a.id = m.account_id WHERE i.id = $1`, invitation).
			Scan(&accountStatus, &membership, &method, &credentials, &mustChange)
	}); err != nil {
		t.Fatal(err)
	}
	return
}

// TestCreateUser is F7 for each Onboarding Method.
func TestCreateUser(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.userAPI(t)
	link := regexp.MustCompile(regexp.QuoteMeta(e.srv.URL) + `/invite/([A-Za-z0-9_-]{43})\b`)
	for _, c := range []struct {
		method, body string
		credentials  int
	}{
		{"email_link", byEmail("New.Person@Example.com", `,"profile":{"name":"New Person","given_name":"New","family_name":"Person","locale":"am"}`), 0},
		{"sms_code", byPhone("+251922000001", `,"onboarding_method":"sms_code"`), 0},
		{"temp_password", byEmail("temp@example.com", withTemp), 1},
		{"temp_password", byPhone("+251922000002", withTemp), 1},
	} {
		inv, _ := a.create(t, c.body)
		acc, mem, method, creds, must := e.invited(t, inv)
		if acc != "pending" || mem != "pending" || method != c.method || creds != c.credentials || must != c.credentials {
			t.Errorf("%s: account %s, membership %s, method %s, %d credentials, %d to change", c.body, acc, mem, method, creds, must)
		}
	}
	if n := e.count(t, `SELECT count(*) FROM accounts WHERE display_name = 'New Person' AND given_name = 'New' AND family_name = 'Person' AND locale = 'am'`); n != 1 {
		t.Errorf("%d accounts have the profile", n)
	}
	if n := e.count(t, `SELECT count(*) FROM invitations WHERE token_hash IS NOT NULL`); n != 0 {
		t.Errorf("%d tokens exist before anything is sent", n)
	}

	e.sendInvitations(t)
	mails := e.sentEmails()
	if len(mails) != 2 || len(e.out.sms) != 2 {
		t.Fatalf("sent %d emails and %d sms, want 2 and 2", len(mails), len(e.out.sms))
	}
	for _, text := range append(mails, e.out.sms[0].Text, e.out.sms[1].Text) {
		m := link.FindStringSubmatch(text)
		if m == nil || strings.Contains(text, tempPassword) {
			t.Fatalf("message: %q", text)
		}
		if n := e.count(t, `SELECT count(*) FROM invitations WHERE token_hash = sha256($1::bytea) AND last_sent_at IS NOT NULL`, []byte(m[1])); n != 1 {
			t.Errorf("the link's token opens %d invitations", n)
		}
	}
	if !slices.ContainsFunc(mails, func(m string) bool { return strings.Contains(m, "ጋብዞዎታል") }) {
		t.Error("the invitation is not in the person's language")
	}
}

// TestInvitationInTenantLanguage: a person who chose no language is invited in
// the Tenant's, dates included.
func TestInvitationInTenantLanguage(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.userAPI(t) // it sets a policy
	c := e.configAPI(t, e.tenantID)
	c.want(t, 200, "", "PUT", "/branding", `{"default_locale":"am-ET"}`, "If-Match", c.want(t, 200, "", "GET", "/branding", "").etag)
	a.create(t, byEmail("new@example.com", ""))
	a.create(t, byEmail("english@example.com", `,"profile":{"locale":"en"}`))
	e.sendInvitations(t)
	mails := e.sentEmails()
	if len(mails) != 2 {
		t.Fatalf("sent %d", len(mails))
	}
	for _, m := range mails {
		lang := "am"
		if strings.HasPrefix(m, "english@") {
			lang = "en"
		}
		expires := locale.Date(lang, time.Now().Add(72*time.Hour))
		if strings.Contains(m, "ጋብዞዎታል") != (lang == "am") || !strings.Contains(m, expires) {
			t.Errorf("not in %s, or without %s: %s", lang, expires, m)
		}
	}
}

// TestCreateUserLooksTheSame: whether the person had an Account shows
// nowhere the Tenant can look, and an existing Account is left alone.
func TestCreateUserLooksTheSame(t *testing.T) {
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(old)

	e := newEnv(t, fastArgon2)
	a := e.userAPI(t)
	known := e.stranger(t, "known@example.com")
	before := e.queryString(t, `SELECT string_agg(a::text, ',' ORDER BY id) FROM accounts a`) + e.queryString(t, `SELECT coalesce(string_agg(p::text, ','), '') FROM password_credentials p`)

	profile := `,"profile":{"name":"Somebody Else"}` + withTemp
	inv, member := a.create(t, byEmail("known@example.com", profile))
	after := e.queryString(t, `SELECT string_agg(a::text, ',' ORDER BY id) FROM accounts a`) + e.queryString(t, `SELECT coalesce(string_agg(p::text, ','), '') FROM password_credentials p`)
	if before != after {
		t.Errorf("an existing account changed:\n%s\n%s", before, after)
	}
	if ok, err := e.passwords.Verify(t.Context(), known, tempPassword); err != nil || ok {
		t.Errorf("the temporary password was set on an existing account: %v %v", ok, err)
	}
	inv2, member2 := a.create(t, byEmail("unknown@example.com", profile))

	// The Tenant's events are the same too, and name no Account.
	eventsOf := func(inv, mem uuid.UUID) string {
		s := e.queryString(t, `SELECT string_agg(type || ' ' || payload::text, E'\n' ORDER BY id) FROM outbox_events
			WHERE tenant_id IS NOT NULL AND (payload->>'membership_id' = '`+mem.String()+`' OR payload->>'invitation_id' = '`+inv.String()+`')`)
		return strings.NewReplacer(inv.String(), "INV", mem.String(), "MEM").Replace(s)
	}
	one, two := eventsOf(inv, member), eventsOf(inv2, member2)
	if one != two || !strings.Contains(one, "membership.invited") || strings.Contains(one, "account_id") {
		t.Errorf("events differ, or name the account:\n%s\n%s", one, two)
	}
	for _, body := range []string{byEmail("known@example.com", ""), byEmail("unknown@example.com", ""), byEmail(userEmail, "")} {
		a.refused(t, body, body, 409, "already_member", "")
	}

	// Nor does the temporary password show anywhere.
	e.sendInvitations(t)
	for _, table := range []string{"audit_events", "outbox_events", "invitations", "idempotency_keys", "accounts", "password_credentials"} {
		if n := e.count(t, `SELECT count(*) FROM `+table+` x WHERE x::text LIKE '%`+tempPassword+`%' OR x::text LIKE '%`+fmt.Sprintf("%x", tempPassword)+`%'`); n != 0 {
			t.Errorf("%s has the temporary password", table)
		}
	}
	if strings.Contains(logs.String(), tempPassword) {
		t.Error("the log has the temporary password")
	}
	if n := e.count(t, `SELECT count(*) FROM audit_events WHERE action = 'account.created' AND tenant_id IS NULL`); n < 1 {
		t.Error("the new account is not audited")
	}
	if n := e.count(t, `SELECT count(*) FROM account_identifiers WHERE value_norm LIKE '%decoy%'`) + e.count(t, `SELECT count(*) FROM outbox_events WHERE payload::text LIKE '%decoy%'`); n != 0 {
		t.Errorf("%d rows of a decoy stayed", n)
	}
}

func TestCreateUserRefusals(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.userAPI(t)
	e.inTenant(t, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tenancy.DefineAttribute(ctx, tx, e.tenantID, tenancy.AttributeDef{Key: "region", Type: tenancy.AttributeString}, system)
		return err
	})
	people := e.count(t, `SELECT count(*) FROM accounts`)
	e.stranger(t, "known@example.com")
	for _, who := range []string{"known@example.com", "new@example.com"} { // the same for both
		for _, c := range []struct {
			name, more string
			code, at   string
		}{
			{"method for a phone", `,"onboarding_method":"sms_code"`, "validation_failed", "/onboarding_method"},
			{"unknown method", `,"onboarding_method":"pigeon"`, "validation_failed", "/onboarding_method"},
			{"no temporary password", `,"onboarding_method":"temp_password"`, "validation_failed", "/temp_password"},
			{"temporary password without its method", `,"temp_password":"` + tempPassword + `"`, "validation_failed", "/temp_password"},
			{"short temporary password", `,"onboarding_method":"temp_password","temp_password":"short"`, "validation_failed", "/temp_password"},
			{"common temporary password", `,"onboarding_method":"temp_password","temp_password":"password123"`, "password_refused", "/temp_password"},
			{"unknown attribute", `,"attributes":{"a/b":"x"}`, "validation_failed", "/attributes/a~1b"},
			{"invalid attribute", `,"attributes":{"region":7}`, "validation_failed", "/attributes/region"},
			{"unknown role", `,"roles":["nobody"]`, "role_not_assignable", "/roles/0"},
			{"unknown role ID", `,"roles":["rol_` + uuid.NewString() + `"]`, "role_not_assignable", "/roles/0"},
			{"role twice", `,"roles":["x","x"]`, "validation_failed", "/roles/1"},
			{"picture", `,"profile":{"picture":"javascript:alert(1)"}`, "validation_failed", "/profile/picture"},
			{"locale", `,"profile":{"locale":"xx"}`, "validation_failed", "/profile/locale"},
		} {
			a.refused(t, c.name, byEmail(who, c.more), 422, c.code, c.at)
		}
	}
	a.refused(t, "not an email", byEmail("nobody", ""), 422, "validation_failed", "/identifier/value")
	a.refused(t, "not a phone", byPhone("0911", `,"onboarding_method":"sms_code"`), 422, "validation_failed", "/identifier/value")
	a.refused(t, "kind", `{"identifier":{"kind":"fax","value":"1"}}`, 422, "validation_failed", "/identifier/kind")
	a.refused(t, "phone abroad", byPhone("+254711000000", `,"onboarding_method":"sms_code"`), 422, "validation_failed", "/identifier/value")
	if n := e.count(t, `SELECT count(*) FROM invitations`); n != 0 {
		t.Errorf("refused requests made %d invitations", n)
	}
	if n := e.count(t, `SELECT count(*) FROM accounts`); n != people+1 {
		t.Errorf("refused requests made %d accounts", n-people-1)
	}
}

// TestCreateUserMethods: request ⊆ Service Client ⊆ Tenant Policy.
func TestCreateUserMethods(t *testing.T) {
	e := newEnv(t, fastArgon2)
	h := e.api(t)
	// By default a Policy does not allow temporary passwords.
	d := userAPI{e: e, h: h, tok: e.newBackend(t, e.tenantID, nil).token(t, "users:create")}
	d.refused(t, "default policy", byEmail("a@example.com", withTemp), 422, "onboarding_method_not_allowed", "/onboarding_method")

	e.allowMethods(t, e.tenantID, `{"allowed_methods":["email_link","temp_password"],"default_method":"email_link"}`)
	for i, c := range []struct {
		name    string
		methods []string
		more    string
		ok      bool
	}{
		{"inherits", nil, withTemp, true},
		{"outside the policy", nil, `,"onboarding_method":"sms_code"`, false},
		{"the client's only", []string{"temp_password"}, withTemp, true},
		{"not the client's", []string{"email_link"}, withTemp, false},
		{"the default is not the client's", []string{"temp_password"}, "", false},
		{"the client's, not the policy's", []string{"sms_code"}, `,"onboarding_method":"sms_code"`, false},
		{"none", []string{}, "", false},
	} {
		svc := e.newBackend(t, e.tenantID, func(n *clients.NewClient) { n.Service.OnboardingMethods = c.methods })
		api := userAPI{e: e, h: h, tok: svc.token(t, "users:create")}
		body := byEmail(fmt.Sprintf("p%d@example.com", i), c.more)
		if c.ok {
			api.create(t, body)
		} else {
			api.refused(t, c.name, body, 422, "onboarding_method_not_allowed", "/onboarding_method")
		}
	}
}

// TestIsolationCreateUser: nothing of another Tenant can be named, seen or
// changed through POST /users.
func TestIsolationCreateUser(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.userAPI(t)
	other, _ := e.newTenant(t, "other")
	role := func(tenantID uuid.UUID, name string) uuid.UUID {
		var id uuid.UUID
		svc := e.newBackend(t, tenantID, func(n *clients.NewClient) {
			n.Type, n.Service = clients.TypeConfidential, nil
			n.RedirectURIs = []string{"https://app.example.com/callback"}
		})
		e.inTenantID(t, tenantID, func(ctx context.Context, tx pgx.Tx) error {
			r, err := clients.DefineRole(ctx, tx, svc.client, clients.NewRole{Name: name}, system)
			id = r.ID
			return err
		})
		return id
	}
	own, foreign := role(e.tenantID, "agent"), role(other, "agent")
	role(other, "secret-role")
	role(e.tenantID, "twice")
	role(e.tenantID, "twice")

	a.refused(t, "a foreign role's ID", byEmail("p@example.com", `,"roles":["agent","rol_`+foreign.String()+`"]`), 422, "role_not_assignable", "/roles/1")
	a.refused(t, "a foreign role's name", byEmail("p@example.com", `,"roles":["secret-role"]`), 422, "role_not_assignable", "/roles/0")
	a.refused(t, "a role of two clients", byEmail("p@example.com", `,"roles":["twice"]`), 422, "role_ambiguous", "/roles/0")
	a.refused(t, "a tenant in the body", byEmail("p@example.com", `,"tenant_id":"ten_`+other.String()+`"`), 400, "invalid_request", "")

	// Both Tenants' name "agent": only the caller's Role is given.
	e.exec(t, `DELETE FROM memberships WHERE tenant_id = $1 AND account_id <> $2`, e.tenantID, e.acct.ID) // newTenant adds its Member here too
	inv, member := a.create(t, byEmail("other@example.com", `,"roles":["agent"]`))                        // a Member of the other Tenant
	if got := e.queryString(t, `SELECT string_agg(role_id::text, ',') FROM membership_roles WHERE membership_id = '`+member.String()+`'`); got != own.String() {
		t.Errorf("roles = %s, want %s", got, own)
	}
	if n := e.count(t, `SELECT count(*) FROM invitations WHERE id = $1 AND tenant_id = $2`, inv, e.tenantID); n != 1 {
		t.Error("the invitation is not the caller's tenant's")
	}
	if n := e.count(t, `SELECT count(*) FROM memberships WHERE tenant_id = $1`, other); n != 1 {
		t.Errorf("the other tenant has %d members, want 1", n)
	}
	// Its events carry no Account ID, also for the Role.
	if n := e.count(t, `SELECT count(*) FROM outbox_events WHERE tenant_id = $1 AND payload->>'membership_id' = $2 AND payload ? 'account_id'`, e.tenantID, member.String()); n != 0 {
		t.Errorf("%d events name the account of a pending member", n)
	}
	// The other Tenant's Policy and Service Clients do not count here.
	e.allowMethods(t, other, `{"allowed_methods":["sms_code"],"default_method":"sms_code"}`)
	a.create(t, byEmail("q@example.com", ""))
}

// TestCreateUserAtTheSameTime: one Account, and one Membership per Tenant.
func TestCreateUserAtTheSameTime(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.userAPI(t)
	other, _ := e.newTenant(t, "other")
	b := userAPI{e: e, h: a.h, tok: e.newBackend(t, other, nil).token(t, "users:create")}
	var wg sync.WaitGroup
	var mu sync.Mutex
	got := map[int]int{}
	for i := range 12 {
		api := a
		if i%2 == 1 {
			api = b
		}
		wg.Go(func() {
			status, _ := api.post(byEmail("race@example.com", ""))
			mu.Lock()
			got[status]++
			mu.Unlock()
		})
	}
	wg.Wait()
	if got[202] != 2 || got[409] != 10 {
		t.Errorf("answers %v, want 2 created and 10 already members", got)
	}
	if n := e.count(t, `SELECT count(*) FROM account_identifiers WHERE value_norm = 'race@example.com'`); n != 1 {
		t.Errorf("%d accounts", n)
	}
}

// TestInvitationSender: each send makes a new link, and a closed Invitation
// is not sent.
func TestInvitationSender(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.userAPI(t)
	again, _ := a.create(t, byEmail("again@example.com", ""))
	revoked, _ := a.create(t, byEmail("revoked@example.com", ""))
	expired, _ := a.create(t, byEmail("expired@example.com", ""))
	e.exec(t, `UPDATE invitations SET status = 'revoked' WHERE id = $1`, revoked)
	e.exec(t, `UPDATE invitations SET expires_at = now() WHERE id = $1`, expired)
	e.sendInvitations(t)
	if n := len(e.sentEmails()); n != 1 {
		t.Fatalf("%d emails sent, want 1", n)
	}
	hash := func() string {
		return e.queryString(t, `SELECT encode(token_hash, 'hex') FROM invitations WHERE id = '`+again.String()+`'`)
	}
	first := hash()
	e.inTenant(t, func(ctx context.Context, tx pgx.Tx) error {
		_, err := events.Publish(ctx, tx, events.Event{TenantID: &e.tenantID, Type: tenancy.EventInvitationSend, Payload: map[string]any{"invitation_id": again}})
		return err
	})
	e.sendInvitations(t)
	if n := e.count(t, `SELECT count(*) FROM audit_events WHERE action = 'invitation.sent' AND tenant_id = $1 AND subject_account_id IS NULL`, e.tenantID); n != 2 {
		t.Errorf("%d sends audited, want 2", n)
	}
	if len(e.sentEmails()) != 2 || hash() == first {
		t.Error("sending again did not make a new link")
	}
	if ident := e.count(t, `SELECT count(*) FROM account_identifiers WHERE value_norm = 'again@example.com' AND verified_at IS NOT NULL`); ident != 0 {
		t.Error("an invitation verified the address")
	}
}

// TestCreateUserAtOnceLooksTheSame: a second request sent while the first
// still runs waits as long, and gets the same answer, whether or not the
// person had an Account.
func TestCreateUserAtOnceLooksTheSame(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.userAPI(t)
	e.stranger(t, "known@example.com")
	for _, who := range []string{"known@example.com", "new@example.com"} {
		// The first one stops at the Tenant's audit chain, near its end.
		release, held := make(chan struct{}), make(chan struct{})
		var wg sync.WaitGroup
		wg.Go(func() {
			if err := e.d.Pool.InPlatformTx(context.Background(), func(tx pgx.Tx) error {
				_, err := tx.Exec(context.Background(), `SELECT pg_advisory_xact_lock($1, hashtext($2))`, db.LockNamespaceAudit, e.tenantID.String())
				held <- struct{}{}
				<-release
				return err
			}); err != nil {
				t.Error(err)
			}
		})
		<-held
		first := make(chan int, 1)
		wg.Go(func() { s, _ := a.post(byEmail(who, "")); first <- s })
		if !e.lockWaiters(t, 1) {
			t.Errorf("%s: the first did not reach the audit chain", who)
		}
		second := make(chan string, 2)
		for _, body := range []string{byEmail(who, `,"attributes":{"nope":1}`), byEmail(userEmail, "")} {
			wg.Go(func() { s, b := a.post(body); second <- fmt.Sprint(s, strings.Contains(b, "/already_member")) })
		}
		if !e.lockWaiters(t, 3) || len(second) != 0 {
			t.Errorf("%s: a request did not wait for the first", who)
		}
		close(release)
		wg.Wait()
		if s := <-first; s != 202 {
			t.Errorf("%s: the first = %d", who, s)
		}
		for range 2 {
			if got := <-second; got != "409 true" {
				t.Errorf("%s: a request meanwhile = %s, want 409 already_member", who, got)
			}
		}
	}
}

// lockWaiters reports whether n sessions of this database come to wait for
// an advisory lock within a few seconds.
func (e *env) lockWaiters(t *testing.T, n int) bool {
	t.Helper()
	for range 150 {
		if e.count(t, `SELECT count(*) FROM pg_locks WHERE NOT granted AND locktype = 'advisory' AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`) >= n {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}
