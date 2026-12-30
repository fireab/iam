package web_test

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/httpapi"
	"github.com/fireab/iam/internal/ratelimit"
	"github.com/fireab/iam/internal/tenancy"
)

// auditAPI reads the log of a Tenant.
type auditAPI struct {
	svc backend
	h   http.Handler
	tok string
}

func (e *env) auditAPI(t *testing.T, tenantID uuid.UUID) auditAPI {
	t.Helper()
	svc := e.newBackend(t, tenantID, func(n *clients.NewClient) { n.Service.APIScopes = []string{"audit:read"} })
	return auditAPI{svc: svc, h: e.api(t), tok: svc.token(t, "audit:read")}
}

type apiEvent struct {
	ID         string
	OccurredAt time.Time `json:"occurred_at"`
	TenantID   string    `json:"tenant_id"`
	Actor      struct {
		Type string
		ID   *string
	}
	Action string
	Target *struct {
		Type string
		ID   *string
	}
	Subject   *string `json:"subject_account_id"`
	Result    string
	Reason    *string
	IP        *string
	UserAgent *string `json:"user_agent"`
	Details   map[string]any
}

func (a auditAPI) want(t *testing.T, status int, code, path string) answered {
	t.Helper()
	got := sendAPI(a.h, a.tok, "GET", "/api/v1/audit-events"+path, "")
	if got.status != status || got.code != code {
		t.Errorf("GET %s = %d %.400s, want %d %s", path, got.status, got.body, status, code)
	}
	return got
}

// list follows the cursors and returns every event.
func (a auditAPI) list(t *testing.T, query string) []apiEvent {
	t.Helper()
	var all []apiEvent
	for cursor := ""; ; {
		var p struct {
			Data []apiEvent
			Next *string `json:"next_cursor"`
		}
		if err := json.Unmarshal([]byte(a.want(t, 200, "", "?"+query+cursor).body), &p); err != nil {
			t.Fatal(err)
		}
		all = append(all, p.Data...)
		if p.Next == nil {
			return all
		}
		if len(p.Data) == 0 {
			t.Fatal("an empty page has a cursor")
		}
		cursor = "&cursor=" + *p.Next
	}
}

func idsOf(events []apiEvent) []string {
	out := []string{}
	for _, e := range events {
		out = append(out, e.ID)
	}
	return out
}

// record appends events to a Tenant's log.
func (e *env) record(t *testing.T, tenantID uuid.UUID, events ...audit.Event) {
	t.Helper()
	e.inTenantID(t, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		for _, ev := range events {
			ev.TenantID = &tenantID
			if _, err := audit.Append(ctx, tx, ev); err != nil {
				return err
			}
		}
		return nil
	})
}

func TestAuditEvents(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.auditAPI(t, e.tenantID)
	ip, member, client, admin := netip.MustParseAddr("192.0.2.7"), e.acct.ID, uuid.New(), uuid.New()
	e.record(t, e.tenantID,
		audit.Event{ActorType: audit.ActorAccount, ActorID: &member, Action: "test.one", TargetType: "account", TargetID: &member, SubjectAccountID: &member,
			Result: audit.Failure, IP: &ip, UserAgent: "Mozilla", Details: map[string]any{"n": 1}},
		audit.Event{ActorType: audit.ActorServiceClient, ActorID: &client, Action: "test.two", TargetType: "webhook", TargetID: &client, Result: audit.Success},
		audit.Event{ActorType: audit.ActorPlatformAdmin, ActorID: &admin, Action: "test.three", SubjectAccountID: &member, Result: audit.Success, Reason: "INC-1"},
		audit.Event{ActorType: audit.ActorSystem, Action: "test.four", Result: audit.Success})
	all := a.list(t, "limit=200")
	if len(all) < 4 {
		t.Fatalf("%d events", len(all))
	}
	four, three, two, one := all[0], all[1], all[2], all[3]
	acc := "acc_" + member.String()
	if one.Action != "test.one" || *one.Actor.ID != acc || one.Target.Type != "account" || *one.Target.ID != acc || *one.Subject != acc || one.Result != "failure" ||
		*one.IP != "192.0.2.7" || *one.UserAgent != "Mozilla" || one.Details["n"] != 1.0 || one.TenantID != "ten_"+e.tenantID.String() || one.Reason != nil {
		t.Errorf("one = %+v", one)
	}
	if two.Action != "test.two" || *two.Actor.ID != "cli_"+client.String() || *two.Target.ID != "whk_"+client.String() || two.Subject != nil || two.IP != nil {
		t.Errorf("two = %+v", two)
	}
	if three.Actor.Type != "platform_admin" || *three.Actor.ID != "acc_"+admin.String() || three.Target != nil || *three.Reason != "INC-1" {
		t.Errorf("three = %+v", three)
	}
	if four.Actor.Type != "system" || four.Actor.ID != nil || four.Details == nil {
		t.Errorf("four = %+v", four)
	}
	if got := idsOf(a.list(t, "limit=1")); !slices.Equal(got, idsOf(all)) {
		t.Errorf("one at a time: %v\nwant %v", got, idsOf(all))
	}

	at := func(ev apiEvent) string { return url.QueryEscape(ev.OccurredAt.Format(time.RFC3339Nano)) }
	for query, want := range map[string][]string{
		"action=test.two":                       {two.ID},
		"actor=cli_" + client.String():          {two.ID},
		"actor=acc_" + admin.String():           {three.ID},
		"actor=acc_" + client.String():          {},
		"subject=acc_" + uuid.NewString():       {},
		"actor=" + acc + "&result=failure":      {one.ID},
		"from=" + at(two) + "&to=" + at(four):   {three.ID, two.ID},
		"subject=" + acc + "&action=test.one":   {one.ID},
		"subject=" + acc + "&from=" + at(two):   {three.ID},
		"action=test.one&result=success":        {},
		"action=test.four&to=" + at(four):       {},
		"from=" + at(four) + "&action=test.one": {},
	} {
		if got := idsOf(a.list(t, query)); !slices.Equal(got, want) {
			t.Errorf("%s = %v, want %v", query, got, want)
		}
	}
	for _, query := range []string{"limit=0", "limit=201", "cursor=x", "cursor=AAAAAAAAAAA", "cursor=__________8", "from=yesterday", "from=0001-01-01T00:00:00Z", "to=0001-01-01T00:00:00Z", "action=A%20B", "action=",
		"actor=" + uuid.NewString(), "actor=mem_" + uuid.NewString(), "actor=acc_" + uuid.Nil.String(), "actor=cli_" + uuid.Nil.String(), "subject=cli_" + uuid.NewString(),
		"result=maybe", "from=" + at(four) + "&to=" + at(one), "from=" + at(one) + "&to=" + at(one)} {
		a.want(t, 400, "invalid_request", "?"+query)
	}
	if got := sendAPI(a.h, e.newBackend(t, e.tenantID, nil).token(t, "users:create"), "GET", "/api/v1/audit-events", ""); got.status != 403 {
		t.Errorf("without audit:read = %d", got.status)
	}

	// An SMS the Tenant pays for may be of a reset that has no Tenant.
	e.record(t, e.tenantID, audit.Event{ActorType: audit.ActorAccount, ActorID: &member, Action: "sms.sent", SubjectAccountID: &member,
		Result: audit.Success, IP: &ip, UserAgent: "Mozilla"})
	if sms := a.list(t, "action=sms.sent"); len(sms) != 1 || sms[0].Subject == nil || sms[0].IP != nil || sms[0].UserAgent != nil {
		t.Errorf("sms = %+v", sms)
	}
}

// TestAuditHidesPendingAccounts: the log of a Tenant does not tell whether
// somebody it invited had an Account before.
func TestAuditHidesPendingAccounts(t *testing.T) {
	e := newEnv(t, fastArgon2)
	inv, a := e.inviteAPI(t, e.tenantID), e.auditAPI(t, e.tenantID)
	known := e.stranger(t, "known@example.com")
	knownID := "acc_" + known.String()

	// Nothing in the answers may name an Account that is or stayed pending.
	hidden := func(when string, accounts ...uuid.UUID) {
		t.Helper()
		list, export := a.want(t, 200, "", "?limit=200").body, a.want(t, 200, "", ":export?format=csv").body
		for _, id := range accounts {
			if strings.Contains(list, id.String()) || strings.Contains(export, id.String()) {
				t.Errorf("%s: %s is named\n%s", when, id, list)
			}
			for _, filter := range []string{"subject", "actor"} {
				if got := a.list(t, filter+"=acc_"+id.String()); len(got) != 0 {
					t.Errorf("%s: %s finds %+v", when, filter, got)
				}
			}
		}
	}
	shape := func(membership uuid.UUID) (out []string) { // what the log says of an Invitation
		for _, ev := range a.list(t, "limit=200") {
			if ev.Target == nil || ev.Target.ID == nil || *ev.Target.ID != "mem_"+membership.String() {
				continue
			}
			var keys []string
			for k := range ev.Details {
				keys = append(keys, k)
			}
			slices.Sort(keys)
			out = append(out, fmt.Sprint(ev.Action, keys, ev.Subject == nil))
		}
		return out
	}

	_, ofKnown := inv.create(t, byEmail("known@example.com", ""))
	_, ofNew := inv.create(t, byEmail("new@example.com", ""))
	hidden("invited", known, e.accountOf(t, "new@example.com"))
	if k, n := shape(ofKnown), shape(ofNew); len(k) == 0 || !slices.Equal(k, n) {
		t.Errorf("an existing Account reads %v, a new one %v", k, n)
	}

	respond := func(decision string) {
		t.Helper()
		link, b := e.link(t, "known@example.com"), e.browser(t)
		b.invite(t, link, "/sign-in", url.Values{"password": {userPassword}})
		if r := b.invite(t, link, "/answer", answer(decision)); r.status != http.StatusOK {
			t.Fatalf("%s = %d %s", decision, r.status, r.body)
		}
	}
	respond("decline")
	hidden("declined", known)
	removed := a.list(t, "action=membership.removed")
	if len(removed) != 1 || removed[0].Actor.Type != "account" || removed[0].Actor.ID != nil || removed[0].IP != nil || removed[0].UserAgent != nil {
		t.Errorf("declined: %+v", removed)
	}

	// Accepted, its Account is known from this Invitation on, and not before.
	_, second := inv.create(t, byEmail("known@example.com", ""))
	respond("accept")
	accepted := a.list(t, "subject="+knownID)
	if len(accepted) < 2 {
		t.Fatalf("accepted: %+v", accepted)
	}
	for _, ev := range a.list(t, "limit=200") {
		if ev.Target != nil && ev.Target.ID != nil && *ev.Target.ID == "mem_"+ofKnown.String() && (ev.Subject != nil || ev.Actor.Type == "account" && ev.Actor.ID != nil) {
			t.Errorf("the declined Invitation names its Account now: %+v", ev)
		}
		if ev.Action == "membership.invited" && *ev.Target.ID == "mem_"+second.String() && ev.Subject == nil {
			t.Errorf("the accepted Invitation does not: %+v", ev)
		}
	}

	// Removed, it stays known for that time. Invited again, by whatever address,
	// the new Invitation names nobody and the old events do not change.
	e.memberAPI(t, e.tenantID).want(t, 204, "", "DELETE", "/mem_"+second.String(), "")
	before := a.list(t, "subject="+knownID)
	if len(before) != len(accepted)+1 && len(before) != len(accepted)+2 {
		t.Errorf("removed: %d events, %d before", len(before), len(accepted))
	}
	_, third := inv.create(t, byEmail("known@example.com", ""))
	if after := a.list(t, "subject="+knownID); !slices.Equal(idsOf(after), idsOf(before)) {
		t.Errorf("inviting a former Member changed %v to %v", idsOf(before), idsOf(after))
	}
	for _, line := range shape(third) {
		if !strings.HasSuffix(line, "true") {
			t.Errorf("pending again: %s", line)
		}
	}
	// What is recorded after the end names nobody.
	e.record(t, e.tenantID, audit.Event{ActorType: audit.ActorSystem, Action: "test.late", SubjectAccountID: &known, Result: audit.Success})
	if late := a.list(t, "action=test.late"); len(late) != 1 || late[0].Subject != nil {
		t.Errorf("late: %+v", late)
	}
}

func TestAuditExport(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.auditAPI(t, e.tenantID)
	evil := `=HYPERLINK("http://x.example","y")`
	events := []audit.Event{{ActorType: audit.ActorAccount, ActorID: &e.acct.ID, Action: "test.evil", Result: audit.Failure, UserAgent: evil, Details: map[string]any{"a": "b,\"c\"\nd"}}}
	for _, agent := range []string{"+1", "-1", "@SUM(A1)", "\tx", "\rx", "fine=1"} {
		events = append(events, audit.Event{ActorType: audit.ActorSystem, Action: "test.cell", Result: audit.Success, UserAgent: agent})
	}
	for range 1200 { // three pages
		events = append(events, audit.Event{ActorType: audit.ActorSystem, Action: "test.many", Result: audit.Success})
	}
	e.record(t, e.tenantID, events...)
	want := idsOf(a.list(t, "limit=200"))

	var asJSON []apiEvent
	if err := json.Unmarshal([]byte(a.want(t, 200, "", ":export?format=json").body), &asJSON); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(idsOf(asJSON), want) {
		t.Errorf("JSON has %d events, the list %d", len(asJSON), len(want))
	}
	rows := func(query string) [][]string {
		t.Helper()
		rows, err := csv.NewReader(strings.NewReader(a.want(t, 200, "", ":export?format=csv"+query).body)).ReadAll()
		if err != nil {
			t.Fatal(err)
		}
		return rows
	}
	all := rows("")
	var ids []string
	for _, r := range all[1:] {
		ids = append(ids, r[0])
	}
	if !slices.Equal(ids, want) {
		t.Errorf("CSV has %d events, the list %d", len(ids), len(want))
	}
	got := rows("&action=test.evil")
	if len(got) != 2 || got[0][12] != "user_agent" || got[1][12] != "'"+evil || got[1][13] != `{"a":"b,\"c\"\nd"}` || got[1][4] != "acc_"+e.acct.ID.String() || got[1][9] != "failure" {
		t.Errorf("evil = %q", got)
	}
	var cells []string
	for _, r := range rows("&action=test.cell")[1:] {
		cells = append(cells, r[12])
	}
	if !slices.Equal(cells, []string{"fine=1", "'\rx", "'\tx", "'@SUM(A1)", "'-1", "'+1"}) {
		t.Errorf("cells = %q", cells)
	}
	if got := rows("&action=test.none"); len(got) != 1 {
		t.Errorf("nothing = %q", got)
	}
	if got := a.want(t, 200, "", ":export?format=json&action=test.none").body; strings.Join(strings.Fields(got), "") != "[]" {
		t.Errorf("nothing = %q", got)
	}

	now := time.Now().UTC()
	day := func(n int) string { return now.AddDate(0, 0, n).Format(time.RFC3339) }
	for _, query := range []string{"", "?format=xml", "?format=csv&from=" + day(-400), "?format=csv&from=0001-01-01T00:00:00Z", "?format=csv&to=0001-01-01T00:00:00Z", "?format=csv&from=" + day(1), "?format=csv&from=" + day(-1) + "&to=" + day(-2)} {
		a.want(t, 400, "invalid_request", ":export"+query)
	}
	a.want(t, 200, "", ":export?format=csv&action=test.none&from="+day(-365))

	// Without from it is the last 31 days.
	e.exec(t, `INSERT INTO audit_events (id, occurred_at, chain_key, seq, tenant_id, actor_type, action, result, details, prev_hash, hash)
		SELECT gen_random_uuid(), occurred_at - interval '1 second' * extract(epoch FROM occurred_at - $2::timestamptz), chain_key, seq + 1000000, tenant_id, actor_type, 'test.old', result, details, prev_hash, hash
		FROM audit_events WHERE tenant_id = $1 AND action = 'test.many' LIMIT 1`, e.tenantID, now.AddDate(0, 0, -32))
	if got := rows("&action=test.old"); len(got) != 1 {
		t.Errorf("32 days ago = %q", got)
	}
	if got := rows("&action=test.old&from=" + day(-33)); len(got) != 2 {
		t.Errorf("from 33 days ago = %q", got)
	}
}

// TestAuditExportStreams: the file comes in parts while it is read, and one
// that cannot be finished does not look finished.
func TestAuditExportStreams(t *testing.T) {
	e := newEnv(t, fastArgon2)
	svc := e.newBackend(t, e.tenantID, func(n *clients.NewClient) { n.Service.APIScopes = []string{"audit:read"} })
	tok := svc.token(t, "audit:read")
	events := make([]audit.Event, 1200)
	for i := range events {
		events[i] = audit.Event{ActorType: audit.ActorSystem, Action: "test.many", Result: audit.Success, Details: map[string]any{"pad": strings.Repeat("x", 1000)}}
	}
	e.record(t, e.tenantID, events...)

	h := e.uncheckedAPI(t, httpapi.Limits{Limiter: ratelimit.New(e.rdb), PerClient: roomy, PerAccount: roomy})
	var flushes int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(&flushCounter{ResponseWriter: w, onFlush: func() {
			flushes++
		}}, r)
	}))
	defer srv.Close()
	get := func() (int, error) {
		t.Helper()
		flushes = 0
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/api/v1/audit-events:export?format=json&action=test.many", http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		req.Header = bearer(tok)
		res, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		if res.StatusCode != 200 || res.ContentLength != -1 {
			t.Errorf("%s, length %d", res.Status, res.ContentLength)
		}
		n, err := io.Copy(io.Discard, res.Body)
		return int(n), err
	}
	if n, err := get(); err != nil || n < 1_200_000 || flushes != 2 {
		t.Errorf("read %d bytes in %d flushes, %v", n, flushes, err)
	}

	// The oldest event, on the last page, cannot be read.
	e.exec(t, `INSERT INTO audit_events (id, occurred_at, chain_key, seq, tenant_id, actor_type, action, result, details, prev_hash, hash)
		SELECT gen_random_uuid(), occurred_at, chain_key, 0, tenant_id, actor_type, action, result, '[]', prev_hash, hash
		FROM audit_events WHERE tenant_id = $1 AND action = 'test.many' LIMIT 1`, e.tenantID)
	if n, err := get(); err == nil {
		t.Errorf("a broken export ended well after %d bytes", n)
	} else if n < 1_000_000 {
		t.Errorf("it broke off after %d bytes, before the last page", n)
	}
}

type flushCounter struct {
	http.ResponseWriter
	onFlush func()
}

func (f *flushCounter) Unwrap() http.ResponseWriter { return f.ResponseWriter }

func (f *flushCounter) FlushError() error {
	f.onFlush()
	return http.NewResponseController(f.ResponseWriter).Flush()
}

// TestIsolationAudit: a Tenant reads its own log only, whatever it asks for.
func TestIsolationAudit(t *testing.T) {
	e := newEnv(t, fastArgon2)
	otherTenant, _ := e.newTenant(t, "other")
	foreign := e.accountOf(t, "other@example.com")
	e.exec(t, `DELETE FROM memberships WHERE account_id = $1 AND tenant_id = $2`, foreign, e.tenantID)
	client := uuid.New()
	for _, tenantID := range []uuid.UUID{e.tenantID, otherTenant} {
		e.record(t, tenantID,
			audit.Event{ActorType: audit.ActorServiceClient, ActorID: &client, Action: "test.shared", SubjectAccountID: &e.acct.ID, Result: audit.Success},
			audit.Event{ActorType: audit.ActorAccount, ActorID: &foreign, Action: "test.shared", SubjectAccountID: &foreign, Result: audit.Success})
	}
	if err := e.d.Pool.InPlatformTx(t.Context(), func(tx pgx.Tx) error {
		_, err := audit.Append(t.Context(), tx, audit.Event{ActorType: audit.ActorAccount, ActorID: &e.acct.ID, Action: "test.shared", SubjectAccountID: &e.acct.ID, Result: audit.Success})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	own, other := e.auditAPI(t, e.tenantID), e.auditAPI(t, otherTenant)
	otherEvents := idsOf(other.list(t, "limit=200"))
	mine := own.list(t, "limit=200")
	for _, ev := range mine {
		if ev.TenantID != "ten_"+e.tenantID.String() || slices.Contains(otherEvents, ev.ID) {
			t.Errorf("foreign event %+v", ev)
		}
	}
	for query, n := range map[string]int{
		"action=test.shared": 2, "actor=cli_" + client.String(): 1, "subject=acc_" + foreign.String(): 0, "actor=acc_" + foreign.String(): 0,
		"action=test.shared&subject=acc_" + e.acct.ID.String(): 1, "action=test.shared&tenant_id=ten_" + otherTenant.String(): 2,
	} {
		if got := own.list(t, query); len(got) != n {
			t.Errorf("%s: %d events, want %d", query, len(got), n)
		}
	}
	if body := own.want(t, 200, "", ":export?format=csv").body; strings.Contains(body, otherTenant.String()) || strings.Contains(body, foreign.String()) {
		t.Error("the export has the other Tenant or its Member")
	}
	// Each log names the Members of its own Tenant only.
	e.inTenantID(t, otherTenant, func(ctx context.Context, tx pgx.Tx) error {
		k, err := tenancy.KnownAccounts(ctx, tx, otherTenant, []uuid.UUID{foreign, e.acct.ID})
		if len(k) != 1 || len(k[foreign]) != 1 {
			t.Errorf("known in the other Tenant: %v", k)
		}
		return err
	})
}
