package web_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/account"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/tenancy"
)

// meAPI is the /me operations as the browser's signed-in Account.
type meAPI struct {
	b *browser
	h http.Handler
}

func (e *env) meAPI(t *testing.T) meAPI {
	t.Helper()
	b := e.browser(t)
	b.signedIn(t)
	return meAPI{b: b, h: e.api(t)}
}

// want calls an operation with the session cookie and CSRF token, and with
// If-Match when etag is set, and decodes the answer into out.
func (m meAPI) want(t *testing.T, status int, code, method, path, body, etag string, out any) {
	t.Helper()
	r := httptest.NewRequest(method, "/api/v1/me"+path, strings.NewReader(body))
	u, _ := url.Parse(m.b.e.srv.URL)
	for _, c := range m.b.c.Jar.Cookies(u) {
		r.AddCookie(c)
	}
	if method != http.MethodGet {
		sess, err := m.b.e.login.RequestSession(r)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Origin", m.b.e.srv.URL)
		r.Header.Set("X-CSRF-Token", m.b.e.login.APICSRF(r, sess.ID))
	}
	if method == http.MethodPost {
		r.Header.Set("Idempotency-Key", uuid.NewString())
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	if etag != "" {
		r.Header.Set("If-Match", etag)
	}
	got, gotCode, answer := serveAPI(m.h, r)
	if got != status || gotCode != code {
		t.Fatalf("%s %s %s = %d %s, want %d %s", method, path, body, got, answer, status, code)
	}
	if out != nil {
		if err := json.Unmarshal([]byte(answer), out); err != nil {
			t.Fatal(err)
		}
	}
}

// caller is the browser's signed-in Account, as the handlers see it.
func (m meAPI) caller(t *testing.T) account.Caller {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
	u, _ := url.Parse(m.b.e.srv.URL)
	for _, c := range m.b.c.Jar.Cookies(u) {
		r.AddCookie(c)
	}
	sess, err := m.b.e.login.RequestSession(r)
	if err != nil {
		t.Fatal(err)
	}
	return account.CallerOf(r, sess)
}

func TestMyProfile(t *testing.T) {
	e := newEnv(t, fastArgon2)
	m := e.meAPI(t)
	type me struct {
		ID, Status, Etag string
		Profile          map[string]string
	}
	var got me
	m.want(t, 200, "", "GET", "", "", "", &got)
	if got.ID != "acc_"+e.acct.ID.String() || got.Status != "active" || got.Etag != `"1"` || len(got.Profile) != 0 {
		t.Errorf("%+v", got)
	}
	got = me{}
	m.want(t, 200, "", "PATCH", "", `{"name":"Ana Bekele","locale":"am","picture":"https://img.example.com/a.png"}`, `"1"`, &got)
	if got.Etag != `"2"` || got.Profile["name"] != "Ana Bekele" || got.Profile["locale"] != "am" {
		t.Errorf("%+v", got)
	}
	// Nothing changes: no new version, no audit event.
	m.want(t, 200, "", "PATCH", "", `{"locale":"am"}`, `"2"`, &got)
	if got.Etag != `"2"` {
		t.Errorf("etag after no change = %s", got.Etag)
	}
	got = me{}
	m.want(t, 200, "", "PATCH", "", `{"picture":null,"locale":null}`, `"2"`, &got)
	if len(got.Profile) != 1 || got.Profile["name"] != "Ana Bekele" {
		t.Errorf("after clearing: %+v", got)
	}
	m.want(t, 412, "precondition_failed", "PATCH", "", `{"name":"Old"}`, `"1"`, nil)
	for _, body := range []string{`{"locale":""}`, `{"picture":"javascript:alert(1)"}`, `{"picture":"http://img.example.com/a.png"}`, `{"name":"` + strings.Repeat("አ", 201) + `"}`, `{"locale":"fr"}`} {
		m.want(t, 422, "validation_failed", "PATCH", "", body, `"3"`, nil)
	}
	if n := e.count(t, `SELECT count(*) FROM audit_events WHERE action = 'account.updated' AND actor_id = $1 AND details::text NOT LIKE '%Ana%'`, e.acct.ID); n != 2 {
		t.Errorf("account.updated events = %d, want 2", n)
	}
}

func TestMySessions(t *testing.T) {
	e := newEnv(t, fastArgon2)
	m, other := e.meAPI(t), e.browser(t)
	tok := other.exchange(t, other.code(t, "openid offline_access"))
	type session struct {
		ID      string
		Current bool
	}
	var list struct{ Data []session }
	m.want(t, 200, "", "GET", "/sessions", "", "", &list)
	i := slices.IndexFunc(list.Data, func(s session) bool { return !s.Current })
	if len(list.Data) != 2 || i < 0 || !list.Data[1-i].Current {
		t.Fatalf("%+v", list)
	}
	m.want(t, 204, "", "DELETE", "/sessions/"+list.Data[i].ID, "", "", nil)
	if r := other.refresh(t, tok.RefreshToken); r.status == http.StatusOK {
		t.Error("the ended session's Grant still refreshes")
	}
	// Ended already, another Account's and malformed ones look the same.
	stranger := e.newAccount(t, "stranger@example.com")
	foreign := uuid.New()
	e.exec(t, `INSERT INTO iam_sessions (id, token_hash, account_id, auth_time, amr, acr, idle_timeout_s, absolute_s, idle_expires_at, expires_at, login_kind)
		VALUES ($1, sha256('x'), $2, now(), '{pwd}', '1', 3600, 3600, now() + interval '1 hour', now() + interval '1 hour', 'email')`, foreign, stranger)
	for _, id := range []string{list.Data[i].ID, "ses_" + foreign.String(), "ses_x"} {
		m.want(t, 404, "not_found", "DELETE", "/sessions/"+id, "", "", nil)
	}
	if n := e.count(t, `SELECT count(*) FROM iam_sessions WHERE id = $1 AND status = 'active'`, foreign); n != 1 {
		t.Error("another Account's session was ended")
	}
}

func TestMyMemberships(t *testing.T) {
	e := newEnv(t, fastArgon2)
	m := e.meAPI(t)
	e.inTenant(t, func(ctx context.Context, tx pgx.Tx) error {
		for _, d := range []tenancy.AttributeDef{{Key: "region", Type: tenancy.AttributeString, UserEditable: true}, {Key: "vip", Type: tenancy.AttributeBool}} {
			if _, err := tenancy.DefineAttribute(ctx, tx, e.tenantID, d, system); err != nil {
				return err
			}
		}
		return nil
	})
	pendingIn, foreign := e.newTenant(t, "other")
	inv, _ := e.inviteAPI(t, pendingIn).create(t, byEmail(userEmail, ""))
	type membership struct {
		ID, Status, Etag   string
		InvitationID       string `json:"invitation_id"`
		Tenant             struct{ Slug string }
		Attributes         map[string]any
		EditableAttributes []string `json:"editable_attributes"`
	}
	var list struct{ Data []membership }
	m.want(t, 200, "", "GET", "/memberships", "", "", &list)
	if len(list.Data) != 2 || list.Data[0].Tenant.Slug != "login" || list.Data[0].Status != "active" || list.Data[0].InvitationID != "" ||
		!slices.Equal(list.Data[0].EditableAttributes, []string{"region"}) ||
		list.Data[1].Status != "pending" || list.Data[1].InvitationID != "inv_"+inv.String() {
		t.Fatalf("%+v", list)
	}
	active, pending := "/memberships/"+list.Data[0].ID, "/memberships/"+list.Data[1].ID
	tag := list.Data[0].Etag
	var got membership
	m.want(t, 200, "", "PATCH", active, `{"attributes":{"region":"Oromia"}}`, tag, &got)
	if got.Attributes["region"] != "Oromia" || got.Etag == tag {
		t.Errorf("%+v", got)
	}
	m.want(t, 412, "precondition_failed", "PATCH", active, `{"attributes":{"region":"Afar"}}`, tag, nil)
	m.want(t, 422, "attribute_not_editable", "PATCH", active, `{"attributes":{"vip":true}}`, got.Etag, nil)
	m.want(t, 409, "invalid_state", "PATCH", pending, `{"attributes":{"region":"Afar"}}`, list.Data[1].Etag, nil)
	m.want(t, 409, "invalid_state", "DELETE", pending, "", "", nil)
	m.want(t, 404, "not_found", "PATCH", "/memberships/"+foreign, `{"attributes":{"region":"Afar"}}`, `"1"`, nil)
	m.want(t, 404, "not_found", "DELETE", "/memberships/"+foreign, "", "", nil)

	other := e.browser(t)
	tok := other.exchange(t, other.code(t, "openid offline_access"))
	m.want(t, 204, "", "DELETE", active, "", "", nil)
	m.want(t, 404, "not_found", "DELETE", active, "", "", nil)
	if r := other.refresh(t, tok.RefreshToken); r.status == http.StatusOK {
		t.Error("the Tenant's Grant still refreshes")
	}
	if p := e.event(t, "membership.removed", uuid.MustParse(strings.TrimPrefix(list.Data[0].ID, "mem_"))); !strings.Contains(p, `"reason": "left"`) {
		t.Errorf("membership.removed = %s", p)
	}
	// The Account and its IAM Session stay.
	m.want(t, 200, "", "GET", "", "", "", nil)
}

func TestMyIdentifiersAndActivity(t *testing.T) {
	e := newEnv(t, fastArgon2)
	stranger := e.newAccount(t, "stranger@example.com")
	m := e.meAPI(t)
	if err := e.d.Pool.InAccountTx(context.Background(), func(tx pgx.Tx) error {
		_, err := identity.AddEmail(context.Background(), tx, e.acct.ID, "second@example.com", system)
		if err != nil {
			return err
		}
		_, err = identity.AddEmail(context.Background(), tx, stranger, "theirs@example.com", system)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var idents struct {
		Data []struct {
			Value             string
			Verified, Primary bool
		}
	}
	m.want(t, 200, "", "GET", "/identifiers", "", "", &idents)
	if len(idents.Data) != 2 || !idents.Data[0].Verified || !idents.Data[0].Primary || idents.Data[1].Verified {
		t.Errorf("%+v", idents)
	}

	e.inTenant(t, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tenancy.SuspendMember(ctx, tx, e.tenantID, e.acct.ID, system)
		return err
	})
	type event struct {
		ID, Action string
		ByYou      bool `json:"by_you"`
		IP         *string
		Tenant     *struct{ Slug string }
	}
	type page struct {
		Data       []event
		NextCursor *string `json:"next_cursor"`
	}
	var all page
	m.want(t, 200, "", "GET", "/activity", "", "", &all)
	if all.NextCursor != nil || len(all.Data) < 4 {
		t.Fatalf("%+v", all)
	}
	if first := all.Data[0]; first.Action != "membership.suspended" || first.ByYou || first.IP != nil || first.Tenant == nil || first.Tenant.Slug != "login" {
		t.Errorf("newest = %+v", first)
	}
	if !slices.ContainsFunc(all.Data, func(a event) bool { return a.Action == "login.succeeded" && a.ByYou && a.IP != nil }) {
		t.Errorf("no sign-in in %+v", all.Data)
	}
	// Pages of one give the same list.
	var ids []string
	for query := "?limit=1"; ; {
		var p page
		m.want(t, 200, "", "GET", "/activity"+query, "", "", &p)
		ids = append(ids, p.Data[0].ID)
		if p.NextCursor == nil {
			break
		}
		query = "?limit=1&cursor=" + *p.NextCursor
	}
	if len(ids) != len(all.Data) || !slices.EqualFunc(ids, all.Data, func(id string, a event) bool { return id == a.ID }) {
		t.Errorf("pages = %v, want %v", ids, all.Data)
	}
	m.want(t, 400, "invalid_request", "GET", "/activity?cursor=x", "", "", nil)
}
