package web_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/events"
	"github.com/fireab/iam/internal/events/webhooks"
)

func (e *env) webhookAPI(t *testing.T, tenantID uuid.UUID) configAPI {
	t.Helper()
	svc := e.newBackend(t, tenantID, func(n *clients.NewClient) { n.Service.APIScopes = []string{"webhooks:manage", "users:read"} })
	return configAPI{svc: svc, h: e.api(t), tok: svc.token(t, "webhooks:manage")}
}

const hook = `{"url":"https://hooks.example.com/iam","event_types":["role.deleted","membership.created","role.deleted"]}`

func TestWebhookEndpoints(t *testing.T) {
	e := newEnv(t, fastArgon2)
	a := e.webhookAPI(t, e.tenantID)
	path, m := a.made(t, "/webhooks", hook)
	secret := fmt.Sprint(m["secret"])
	if !strings.HasPrefix(secret, "whsec_") || m["enabled"] != true || fmt.Sprint(m["event_types"]) != "[membership.created role.deleted]" {
		t.Errorf("created %v", m)
	}

	// The secret is in no other answer.
	got := a.want(t, 200, "", "GET", path, "")
	tag := got.etag
	list := a.want(t, 200, "", "GET", "/webhooks", "")
	changed := a.want(t, 200, "", "PATCH", path, `{"enabled":false}`, "If-Match", tag)
	for _, b := range []answered{got, list, changed} {
		if strings.Contains(b.body, "secret") {
			t.Errorf("shows a secret: %s", b.body)
		}
	}
	if object(t, changed)["enabled"] != false || !strings.Contains(list.body, fmt.Sprint(m["id"])) {
		t.Errorf("changed %s, listed %s", changed.body, list.body)
	}

	a.want(t, 412, "precondition_failed", "PATCH", path, `{"enabled":true}`, "If-Match", tag)
	a.want(t, 400, "if_match_missing", "PATCH", path, `{"enabled":true}`)
	tag = changed.etag
	if same := a.want(t, 200, "", "PATCH", path, `{"enabled":false}`, "If-Match", tag); same.etag != tag {
		t.Error("a change that changes nothing has a new ETag")
	}
	for _, c := range [][3]string{
		{`{}`, "validation_failed", ""}, {`{"event_types":[]}`, "validation_failed", "/event_types"},
		{`{"event_types":["role.deleted","login.succeeded"]}`, "validation_failed", "/event_types/1"},
		{`{"event_types":["webhook.test"]}`, "validation_failed", "/event_types/0"},
		{`{"url":"http://hooks.example.com"}`, "url_not_allowed", "/url"}, {`{"url":"https://10.1.2.3/"}`, "url_not_allowed", "/url"},
		{`{"url":"http://localhost:8080/"}`, "url_not_allowed", "/url"}, {`{"url":null}`, "validation_failed", "/url"},
	} {
		a.refused(t, c[1], c[2], "PATCH", path, c[0], "If-Match", tag)
	}
	a.refused(t, "url_not_allowed", "/url", "POST", "/webhooks", `{"url":"https://127.0.0.1/","event_types":["role.deleted"]}`)

	a.want(t, 409, "invalid_state", "POST", path+"/test", "")
	a.want(t, 200, "", "PATCH", path, `{"enabled":true}`, "If-Match", tag)
	var d struct {
		ID, Status, EventType string
		WebhookID             string  `json:"webhook_id"`
		Type                  string  `json:"event_type"`
		NextAttemptAt         *string `json:"next_attempt_at"`
		LastError             *string `json:"last_error"`
	}
	tested := a.want(t, 202, "", "POST", path+"/test", "")
	if err := json.Unmarshal([]byte(tested.body), &d); err != nil || d.Status != "pending" || d.Type != "webhook.test" || d.NextAttemptAt == nil || d.LastError != nil || d.WebhookID != m["id"] {
		t.Errorf("tested %s", tested.body)
	}
	a.want(t, 409, "invalid_state", "POST", "/webhooks/deliveries/"+d.ID+"/replay", "")
	e.exec(t, `UPDATE webhook_deliveries SET status = 'failed', next_attempt_at = NULL, attempt = 9, last_error = 'x'`)
	if n := len(e.deliveries(t, a, path+"/deliveries?status=failed")); n != 1 {
		t.Errorf("%d failed", n)
	}
	a.want(t, 202, "", "POST", "/webhooks/deliveries/"+d.ID+"/replay", "")
	if n := len(e.deliveries(t, a, path+"/deliveries?status=failed")); n != 0 {
		t.Errorf("%d failed after the replay", n)
	}
	a.want(t, 400, "invalid_request", "GET", path+"/deliveries?status=lost", "")

	// The log is newest first, in pages.
	for range 4 {
		a.want(t, 202, "", "POST", path+"/test", "")
	}
	all := e.deliveries(t, a, path+"/deliveries?limit=2")
	if len(all) != 5 || all[4] != d.ID {
		t.Errorf("log %v, the first was %s", all, d.ID)
	}
	for i := 1; i < len(all); i++ {
		if all[i] >= all[i-1] {
			t.Errorf("not newest first: %v", all)
		}
	}

	a.want(t, 204, "", "DELETE", path, "")
	a.want(t, 404, "not_found", "GET", path, "")
	a.want(t, 404, "not_found", "GET", path+"/deliveries", "")
	if n := e.count(t, `SELECT count(*) FROM webhook_deliveries`); n != 0 {
		t.Errorf("%d deliveries left", n)
	}
	for action, want := range map[string]int{"webhook.created": 1, "webhook.updated": 2, "webhook.tested": 5, "webhook.replayed": 1, "webhook.deleted": 1} {
		if n := e.audited(t, e.tenantID, action); n != want {
			t.Errorf("%d %s, want %d", n, action, want)
		}
	}
	a.tok = a.svc.token(t, "users:read")
	a.want(t, 403, "insufficient_scope", "GET", "/webhooks", "")
}

// deliveries follows the cursors of a delivery log and returns the IDs.
func (e *env) deliveries(t *testing.T, a configAPI, path string) []string {
	t.Helper()
	var ids []string
	for cursor := ""; ; {
		var page struct {
			Data       []struct{ ID string }
			NextCursor *string `json:"next_cursor"`
		}
		if err := json.Unmarshal([]byte(a.want(t, 200, "", "GET", path+cursor, "").body), &page); err != nil {
			t.Fatal(err)
		}
		for _, d := range page.Data {
			ids = append(ids, d.ID)
		}
		if page.NextCursor == nil {
			return ids
		}
		cursor = "&cursor=" + *page.NextCursor
	}
}

func TestIsolationWebhooks(t *testing.T) {
	e := newEnv(t, fastArgon2)
	other, _ := e.newTenant(t, "other")
	a, o := e.webhookAPI(t, e.tenantID), e.webhookAPI(t, other)
	path, _ := o.made(t, "/webhooks", hook)
	o.want(t, 202, "", "POST", path+"/test", "")
	e.exec(t, `UPDATE webhook_deliveries SET status = 'failed', next_attempt_at = NULL`)
	id := e.deliveries(t, o, path+"/deliveries?limit=10")[0]
	state := func() string {
		return e.queryString(t, `SELECT string_agg(x::text, ' ') FROM webhook_endpoints x`) + e.queryString(t, `SELECT string_agg(x::text, ' ') FROM webhook_deliveries x`)
	}
	before := state()
	none := "whk_" + uuid.NewString()
	for _, c := range [][4]string{
		{"GET", path, "", "/webhooks/" + none}, {"PATCH", path, `{"enabled":false}`, "/webhooks/" + none}, {"DELETE", path, "", "/webhooks/" + none},
		{"POST", path + "/test", "", "/webhooks/" + none + "/test"}, {"GET", path + "/deliveries", "", "/webhooks/" + none + "/deliveries"},
		{"POST", "/webhooks/deliveries/" + id + "/replay", "", "/webhooks/deliveries/whd_" + uuid.NewString() + "/replay"},
	} {
		got := a.want(t, 404, "not_found", c[0], c[1], c[2], "If-Match", `"1"`)
		if want := a.want(t, 404, "not_found", c[0], c[3], c[2], "If-Match", `"1"`); got != want {
			t.Errorf("%s %s: %+v, one that does not exist %+v", c[0], c[1], got, want)
		}
	}
	if b := a.want(t, 200, "", "GET", "/webhooks", "").body; strings.Contains(b, "whk_") {
		t.Errorf("lists the other Tenant's: %s", b)
	}
	if after := state(); after != before {
		t.Errorf("the other Tenant changed:\n%s\n%s", before, after)
	}
	// An event of the caller's Tenant is queued for its own endpoint only.
	mine, _ := a.made(t, "/webhooks", `{"url":"https://hooks.example.com/","event_types":["role.deleted"]}`)
	o.want(t, 200, "", "PATCH", path, `{"event_types":["role.deleted"]}`, "If-Match", `"1"`)
	e.inTenantID(t, e.tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := events.Publish(ctx, tx, events.Event{TenantID: &e.tenantID, Type: "role.deleted", Payload: map[string]any{}})
		return err
	})
	d := events.NewDispatcher(e.d.Pool, events.WithBatchSize(1000))
	for _, typ := range webhooks.EventTypes {
		d.Handle(typ, webhooks.FanOut)
	}
	if _, err := d.DispatchOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if m, o := len(e.deliveries(t, a, mine+"/deliveries?limit=9")), len(e.deliveries(t, o, path+"/deliveries?limit=9")); m != 1 || o != 1 {
		t.Errorf("own %d, other's %d; want 1 and 1", m, o)
	}
}
