package webhooks

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/events"
	"github.com/fireab/iam/internal/platform/crypto"
	"github.com/fireab/iam/internal/platform/db/dbtest"
)

var system = audit.Actor{Type: audit.ActorSystem}

// receiver is a reference receiver: it checks each request as docs/10 §6
// tells a Tenant to, without any code of this package.
type receiver struct {
	*httptest.Server
	mu     sync.Mutex
	secret string
	answer func(w http.ResponseWriter)
	got    []received
}

type received struct {
	id, typ, body string
}

func newReceiver(t *testing.T) *receiver {
	r := &receiver{answer: func(w http.ResponseWriter) { w.WriteHeader(http.StatusNoContent) }}
	r.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		r.mu.Lock()
		secret, answer := r.secret, r.answer
		r.got = append(r.got, received{req.Header.Get("X-IAM-Event-Id"), req.Header.Get("X-IAM-Event-Type"), string(body)})
		r.mu.Unlock()
		ts := req.Header.Get("X-IAM-Timestamp")
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(ts + "." + string(body)))
		if want := "v1=" + hex.EncodeToString(mac.Sum(nil)); !hmac.Equal([]byte(want), []byte(req.Header.Get("X-IAM-Signature"))) {
			t.Errorf("signature %q, want %q", req.Header.Get("X-IAM-Signature"), want)
		}
		if sec, err := strconv.ParseInt(ts, 10, 64); err != nil || time.Since(time.Unix(sec, 0)).Abs() > 5*time.Minute {
			t.Errorf("timestamp %q", ts)
		}
		if req.Header.Get("Content-Type") != "application/json" || req.Method != http.MethodPost {
			t.Errorf("%s %s", req.Method, req.Header.Get("Content-Type"))
		}
		answer(w)
	}))
	t.Cleanup(r.Close)
	return r
}

func (r *receiver) answers(f func(w http.ResponseWriter)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.answer = f
}

func (r *receiver) all() []received {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]received(nil), r.got...)
}

type world struct {
	*testing.T
	d          *dbtest.DB
	svc        *Service
	sender     *Sender
	dispatcher *events.Dispatcher
	a, b       uuid.UUID
}

func newWorld(t *testing.T) *world {
	line, err := crypto.GenerateKeyLine(1)
	if err != nil {
		t.Fatal(err)
	}
	keyring, err := crypto.ParseKeyring([]byte(line))
	if err != nil {
		t.Fatal(err)
	}
	d := dbtest.New(t)
	w := &world{T: t, d: d, svc: New(keyring, true), sender: NewSender(d.Pool, keyring, true), dispatcher: events.NewDispatcher(d.Pool), a: uuid.New(), b: uuid.New()}
	for _, typ := range EventTypes {
		w.dispatcher.Handle(typ, FanOut)
	}
	w.dispatcher.Handle(EventTest, func(context.Context, pgx.Tx, events.Delivery) error { return nil })
	w.exec(`INSERT INTO tenants (id, slug, name) VALUES ($1, 'a', 'A'), ($2, 'b', 'B')`, w.a, w.b)
	return w
}

func (w *world) exec(sql string, args ...any) {
	w.Helper()
	if err := w.d.Pool.InPlatformTx(context.Background(), func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), sql, args...)
		return err
	}); err != nil {
		w.Fatal(err)
	}
}

func (w *world) in(tenant uuid.UUID, fn func(ctx context.Context, tx pgx.Tx) error) error {
	return w.d.Pool.InTenantTx(context.Background(), tenant, func(tx pgx.Tx) error { return fn(context.Background(), tx) })
}

func (w *world) must(tenant uuid.UUID, fn func(ctx context.Context, tx pgx.Tx) error) {
	w.Helper()
	if err := w.in(tenant, fn); err != nil {
		w.Fatal(err)
	}
}

// register gives r an endpoint of the Tenant for the event types.
func (w *world) register(tenant uuid.UUID, r *receiver, types ...string) Endpoint {
	w.Helper()
	var e Endpoint
	w.must(tenant, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		var secret string
		e, secret, err = w.svc.Create(ctx, tx, tenant, Settings{URL: r.URL + "/hook?token=t0p", EventTypes: types, Enabled: true}, system)
		r.mu.Lock()
		r.secret = secret
		r.mu.Unlock()
		return err
	})
	return e
}

func (w *world) publish(tenant uuid.UUID, typ string, payload any) uuid.UUID {
	w.Helper()
	var id uuid.UUID
	w.must(tenant, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		id, err = events.Publish(ctx, tx, events.Event{TenantID: &tenant, Type: typ, Payload: payload})
		return err
	})
	return id
}

// deliver hands out every event and sends what is due.
func (w *world) deliver() {
	w.Helper()
	w.queue()
	w.send()
}

func (w *world) send() {
	w.Helper()
	w.drain(w.sender)
}

// drain sends until nothing is due.
func (w *world) drain(s *Sender) {
	w.Helper()
	for n := 1; n > 0; {
		n = w.once(s)
	}
}

// once claims once, waits for the attempts and returns how many it claimed.
func (w *world) once(s *Sender) int {
	w.Helper()
	n, err := s.start(context.Background())
	if err != nil {
		w.Error(err)
	}
	s.wg.Wait()
	return n
}

// queue hands out every event without sending.
func (w *world) queue() {
	w.Helper()
	for {
		n, err := w.dispatcher.DispatchOnce(context.Background())
		if err != nil {
			w.Fatal(err)
		}
		if n == 0 {
			return
		}
	}
}

func (w *world) deliveries(tenant uuid.UUID, e Endpoint) []Delivery {
	w.Helper()
	var out []Delivery
	w.must(tenant, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = ListDeliveries(ctx, tx, tenant, e.ID, uuid.Nil, "", 100)
		return err
	})
	return out
}

// due makes every pending delivery due now, as if queued ago before.
func (w *world) due(ago time.Duration) {
	w.exec(`UPDATE webhook_deliveries SET next_attempt_at = now(), queued_at = now() - make_interval(secs => $1) WHERE status = 'pending'`, ago.Seconds())
}

func TestDeliver(t *testing.T) {
	w, r := newWorld(t), newReceiver(t)
	e := w.register(w.a, r, "membership.created", "client.updated")
	account, membership, client := uuid.New(), uuid.New(), uuid.New()
	id := w.publish(w.a, "membership.created", map[string]any{"membership_id": membership, "account_id": account, "n": 9007199254740993})
	w.publish(w.a, "client.updated", map[string]any{"id": client, "client_id": "abc", "version": 2})
	w.publish(w.a, "membership.removed", map[string]any{}) // not subscribed
	w.deliver()
	got := r.all()
	if len(got) != 2 {
		t.Fatalf("received %+v", got)
	}
	for _, g := range got {
		var body struct {
			ID, Type   string
			TenantID   string    `json:"tenant_id"`
			OccurredAt time.Time `json:"occurred_at"`
			Data       json.RawMessage
		}
		if err := json.Unmarshal([]byte(g.body), &body); err != nil {
			t.Fatal(err)
		}
		want := `{"client_id":"abc","id":"cli_` + client.String() + `","version":2}`
		if g.typ == "membership.created" {
			want = `{"account_id":"acc_` + account.String() + `","membership_id":"mem_` + membership.String() + `","n":9007199254740993}`
			if g.id != "evt_"+id.String() {
				t.Errorf("event ID %s", g.id)
			}
		}
		if string(body.Data) != want || body.ID != g.id || body.Type != g.typ || body.TenantID != "ten_"+w.a.String() || time.Since(body.OccurredAt) > time.Minute {
			t.Errorf("body %s, want data %s", g.body, want)
		}
	}
	for _, d := range w.deliveries(w.a, e) {
		if d.Status != Delivered || d.Attempts != 1 || d.NextAttemptAt != nil || d.LastStatusCode == nil || *d.LastStatusCode != 204 || d.LastError != "" {
			t.Errorf("delivery %+v", d)
		}
	}
	if n := testutil.ToFloat64(w.sender.sent.WithLabelValues("delivered")); n != 2 {
		t.Errorf("metric = %v", n)
	}
	// An event handed out twice is one delivery.
	w.exec(`UPDATE outbox_events SET processed_at = NULL`)
	w.deliver()
	if n := len(r.all()); n != 2 {
		t.Errorf("received %d after a second dispatch", n)
	}
}

// TestRetry: what is not a 2xx in time is tried again, later each time, and
// failed after 24 hours; a replay sends the same event again.
func TestRetry(t *testing.T) {
	w, r := newWorld(t), newReceiver(t)
	w.sender.local.Timeout = 300 * time.Millisecond
	e := w.register(w.a, r, "role.deleted")
	w.publish(w.a, "role.deleted", map[string]any{"role": "clerk"})
	only := func() Delivery {
		t.Helper()
		all := w.deliveries(w.a, e)
		if len(all) != 1 {
			t.Fatalf("deliveries %+v", all)
		}
		return all[0]
	}
	for i, c := range []struct {
		answer func(http.ResponseWriter)
		code   int
		err    string
	}{
		{func(w http.ResponseWriter) { w.WriteHeader(503) }, 503, "the endpoint answered 503"},
		{func(w http.ResponseWriter) { w.Header().Set("Location", "/x"); w.WriteHeader(307) }, 307, "the endpoint answered 307"},
		{func(http.ResponseWriter) { time.Sleep(500 * time.Millisecond) }, 0, whyTimeout},
		{func(http.ResponseWriter) { panic(http.ErrAbortHandler) }, 0, whyConnect},
	} {
		r.answers(c.answer)
		w.deliver()
		d := only()
		code := 0
		if d.LastStatusCode != nil {
			code = *d.LastStatusCode
		}
		wait := events.Backoff(i + 1)
		if d.Status != Pending || d.Attempts != i+1 || code != c.code || d.LastError != c.err || d.NextAttemptAt == nil ||
			time.Until(*d.NextAttemptAt) > wait || time.Until(*d.NextAttemptAt) < wait-5*time.Second {
			t.Errorf("attempt %d: %+v (code %d), want %d %q in %s", i+1, d, code, c.code, c.err, wait)
		}
		w.due(0)
	}
	w.due(retryWindow)
	r.answers(func(w http.ResponseWriter) { w.WriteHeader(500) })
	w.send()
	if d := only(); d.Status != Failed || d.NextAttemptAt != nil || d.Attempts != 5 {
		t.Errorf("after 24 h: %+v", d)
	}
	if n := testutil.ToFloat64(w.sender.sent.WithLabelValues("failed")); n != 1 {
		t.Errorf("failed metric = %v", n)
	}
	sent := len(r.all())
	w.send()
	if len(r.all()) != sent {
		t.Error("a failed delivery was sent again")
	}

	r.answers(func(w http.ResponseWriter) { w.WriteHeader(200) })
	replay := func() error {
		return w.in(w.a, func(ctx context.Context, tx pgx.Tx) error {
			_, err := Replay(ctx, tx, w.a, only().ID, system)
			return err
		})
	}
	for range 2 { // one that failed, then one that was delivered
		if err := replay(); err != nil {
			t.Fatal(err)
		}
		if err := replay(); !errors.Is(err, ErrPending) {
			t.Errorf("replayed while pending: %v", err)
		}
		w.send()
		if d := only(); d.Status != Delivered || d.Attempts != 1 || d.LastError != "" {
			t.Errorf("after the replay: %+v", d)
		}
	}
	got := r.all()
	if len(got) != sent+2 {
		t.Errorf("%d requests, want %d", len(got), sent+2)
	}
	for _, g := range got {
		if g != got[0] {
			t.Errorf("%+v differs from the first %+v", g, got[0])
		}
	}
}

// TestIsolationDelivery: an endpoint gets its own Tenant's events only.
func TestIsolationDelivery(t *testing.T) {
	w, ra, rb := newWorld(t), newReceiver(t), newReceiver(t)
	ea := w.register(w.a, ra, EventTypes...)
	w.register(w.b, rb, EventTypes...)
	for _, typ := range EventTypes {
		w.publish(w.a, typ, map[string]any{"of": "a"})
		w.publish(w.b, typ, map[string]any{"of": "b"})
	}
	w.exec(`INSERT INTO outbox_events (id, type, payload) VALUES (gen_random_uuid(), 'client.updated', '{"of":"platform"}')`)
	w.deliver()
	for of, r := range map[string]*receiver{"a": ra, "b": rb} {
		got := r.all()
		if len(got) != len(EventTypes) {
			t.Errorf("%s received %d, want %d", of, len(got), len(EventTypes))
		}
		for _, g := range got {
			if !strings.Contains(g.body, `"data":{"of":"`+of+`"}`) {
				t.Errorf("%s received %s", of, g.body)
			}
		}
	}
	mine := w.deliveries(w.a, ea)[0].ID
	w.must(w.b, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := Replay(ctx, tx, w.b, mine, system); !errors.Is(err, ErrNotFound) {
			t.Errorf("replayed another Tenant's: %v", err)
		}
		if _, err := Test(ctx, tx, w.b, ea.ID, system); !errors.Is(err, ErrNotFound) {
			t.Errorf("tested another Tenant's: %v", err)
		}
		return nil
	})
}

// TestSecretSealed: the secret is stored encrypted, bound to its endpoint,
// and the audit log has neither it nor the URL's path and query.
func TestSecretSealed(t *testing.T) {
	w, r := newWorld(t), newReceiver(t)
	e := w.register(w.a, r, "role.deleted")
	other := w.register(w.a, newReceiver(t), "role.deleted")
	var stored, audited string
	w.must(w.a, func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT encode(secret_enc, 'escape') FROM webhook_endpoints WHERE id = $1`, e.ID).Scan(&stored); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT string_agg(a::text, ' ') FROM audit_events a WHERE action = 'webhook.created'`).Scan(&audited)
	})
	if !strings.HasPrefix(r.secret, "whsec_") || strings.Contains(stored, r.secret) || strings.Contains(audited, r.secret) || strings.Contains(audited, "t0p") {
		t.Errorf("secret %d characters, stored %q, audited %s", len(r.secret), stored, audited)
	}
	w.exec(`UPDATE webhook_endpoints SET secret_enc = (SELECT secret_enc FROM webhook_endpoints WHERE id = $1) WHERE id = $2`, other.ID, e.ID)
	w.publish(w.a, "role.deleted", map[string]any{})
	w.deliver()
	if d := w.deliveries(w.a, e)[0]; d.LastError != whySecret || len(r.all()) != 0 {
		t.Errorf("signed with another endpoint's secret: %+v", d)
	}
}

func TestURLs(t *testing.T) {
	w := newWorld(t)
	prod := New(w.svc.keyring, false)
	try := func(s *Service, url string) error {
		return w.in(w.a, func(ctx context.Context, tx pgx.Tx) error {
			if _, _, err := s.Create(ctx, tx, w.a, Settings{URL: url, EventTypes: []string{"role.deleted"}}, system); err != nil {
				return err
			}
			return errors.New("made") // roll back
		})
	}
	for _, u := range []string{
		"http://hooks.example.com", "https://127.0.0.1/", "https://localhost/", "http://localhost:8080/", "https://10.0.0.1/", "https://192.168.1.1/",
		"https://169.254.169.254/latest", "https://[::1]/", "https://[fd00::1]/", "https://[::ffff:10.0.0.1]/", "https://u:p@example.com/", "https://example.com/#f",
		"ftp://example.com/", "/hook", "", "https://example.com/" + strings.Repeat("a", maxURL),
	} {
		if err := try(prod, u); !errors.Is(err, ErrURL) {
			t.Errorf("%.60q: %v", u, err)
		}
	}
	if err := try(prod, "https://hooks.example.com:8443/iam?x=1"); err == nil || err.Error() != "made" {
		t.Errorf("a public URL: %v", err)
	}
	for _, u := range []string{"https://10.0.0.1/", "http://example.com/"} {
		if err := try(w.svc, u); !errors.Is(err, ErrURL) {
			t.Errorf("dev %q: %v", u, err)
		}
	}

	// Stored all the same, or a name that points inside later: no connection
	// is made, and the log does not say what was found.
	r := newReceiver(t)
	e := w.register(w.a, r, "role.deleted")
	w.sender.dev = false
	w.publish(w.a, "role.deleted", map[string]any{})
	w.deliver()
	if d := w.deliveries(w.a, e)[0]; d.LastError != whyAddress || len(r.all()) != 0 {
		t.Errorf("sent to loopback in production: %+v", d)
	}
}

// TestDisableRefusedURL: an endpoint whose URL is no longer allowed can be
// disabled, but not enabled again.
func TestDisableRefusedURL(t *testing.T) {
	w := newWorld(t)
	e := w.register(w.a, newReceiver(t), "role.deleted") // loopback
	prod := New(w.svc.keyring, false)
	w.must(w.a, func(ctx context.Context, tx pgx.Tx) error {
		in := Settings{URL: e.URL, EventTypes: e.EventTypes}
		off, err := prod.Update(ctx, tx, w.a, e, in, system)
		if err != nil || off.Enabled {
			t.Errorf("disable: %+v, %v", off, err)
		}
		in.Enabled = true
		if _, err := prod.Update(ctx, tx, w.a, off, in, system); !errors.Is(err, ErrURL) {
			t.Errorf("enable: %v", err)
		}
		return nil
	})
}

func TestDisabledAndDeleted(t *testing.T) {
	w, r := newWorld(t), newReceiver(t)
	e := w.register(w.a, r, "role.deleted")
	disable := func(enabled bool) {
		w.must(w.a, func(ctx context.Context, tx pgx.Tx) error {
			e, err := Lock(ctx, tx, w.a, e.ID)
			if err != nil {
				return err
			}
			_, err = w.svc.Update(ctx, tx, w.a, e, Settings{URL: e.URL, EventTypes: e.EventTypes, Enabled: enabled}, system)
			return err
		})
	}
	w.publish(w.a, "role.deleted", map[string]any{})
	if _, err := w.dispatcher.DispatchOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	disable(false)
	w.publish(w.a, "role.deleted", map[string]any{}) // not queued at all
	w.deliver()
	all := w.deliveries(w.a, e)
	if len(all) != 1 || all[0].Status != Failed || all[0].LastError != whyDisabled || len(r.all()) != 0 {
		t.Fatalf("disabled: %+v", all)
	}
	w.must(w.a, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := Replay(ctx, tx, w.a, all[0].ID, system); !errors.Is(err, ErrDisabled) {
			t.Errorf("replay: %v", err)
		}
		if _, err := Test(ctx, tx, w.a, e.ID, system); !errors.Is(err, ErrDisabled) {
			t.Errorf("test: %v", err)
		}
		return nil
	})
	disable(true)
	w.must(w.a, func(ctx context.Context, tx pgx.Tx) error {
		_, err := Test(ctx, tx, w.a, e.ID, system)
		return err
	})
	w.deliver()
	if got := r.all(); len(got) != 1 || got[0].typ != EventTest || !strings.Contains(got[0].body, `"webhook_id":"whk_`+e.ID.String()) {
		t.Errorf("test event: %+v", got)
	}

	// A delivery written just after its endpoint went is dropped.
	w.must(w.a, func(ctx context.Context, tx pgx.Tx) error { return Delete(ctx, tx, w.a, e, system) })
	w.exec(`INSERT INTO webhook_deliveries (id, endpoint_id, tenant_id, event_id) SELECT gen_random_uuid(), $1, $2, id FROM outbox_events LIMIT 1`, e.ID, w.a)
	w.send()
	if left := w.deliveries(w.a, e); len(left) != 0 || len(r.all()) != 1 {
		t.Errorf("after deletion: %+v", left)
	}
}

// TestClaimSharesAndLeases: a batch takes a share of a long queue, two
// workers never take the same delivery, and one a worker lost is due again
// after its lease.
func TestClaimSharesAndLeases(t *testing.T) {
	w, ra, rb := newWorld(t), newReceiver(t), newReceiver(t)
	w.register(w.a, ra, "role.deleted")
	w.register(w.b, rb, "role.deleted")
	for range 30 {
		w.publish(w.a, "role.deleted", map[string]any{})
	}
	w.publish(w.b, "role.deleted", map[string]any{})
	w.queue()
	if n := w.once(w.sender); n != perEndpoint+1 || len(rb.all()) != 1 {
		t.Errorf("claimed %d, the other Tenant received %d", n, len(rb.all()))
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			other := NewSender(w.d.Pool, w.svc.keyring, true) // another worker
			w.drain(other)
		})
	}
	wg.Wait()
	w.send()
	seen := map[string]int{}
	for _, g := range ra.all() {
		seen[g.id]++
	}
	if len(seen) != 30 || len(ra.all()) != 30 {
		t.Errorf("%d events in %d requests, want 30 in 30", len(seen), len(ra.all()))
	}

	// Claimed by a worker that died.
	w.exec(`UPDATE webhook_deliveries SET status = 'pending', next_attempt_at = now() + interval '30 seconds' WHERE tenant_id = $1`, w.b)
	w.send()
	if len(rb.all()) != 1 {
		t.Error("sent while leased")
	}
	w.due(0)
	w.send()
	if len(rb.all()) != 2 {
		t.Error("a lost delivery was not sent again")
	}
}

// TestSlowReceivers: endpoints that hang, with long queues, hold up neither
// the Tenant's other endpoints nor other Tenants.
func TestSlowReceivers(t *testing.T) {
	w, slow, ra, rb := newWorld(t), newReceiver(t), newReceiver(t), newReceiver(t)
	release := make(chan struct{})
	slow.answers(func(http.ResponseWriter) { <-release })
	w.register(w.a, slow, "role.deleted")
	for range 40 {
		w.publish(w.a, "role.deleted", map[string]any{})
	}
	w.queue()
	w.register(w.a, ra, "client.updated")
	w.register(w.b, rb, "client.updated")
	for range 20 {
		w.publish(w.a, "client.updated", map[string]any{})
		w.publish(w.b, "client.updated", map[string]any{})
	}
	w.queue()
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() { defer close(stopped); w.sender.Run(ctx) }()
	for end := time.Now().Add(timeout - 2*time.Second); len(ra.all()) < 20 || len(rb.all()) < 20; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Errorf("beside a slow endpoint: %d and %d of 20 received", len(ra.all()), len(rb.all()))
			break
		}
	}
	if n := len(slow.all()); n != perEndpoint {
		t.Errorf("%d attempts at the slow endpoint at once, want %d", n, perEndpoint)
	}
	cancel()
	close(release)
	<-stopped
	if left := w.sender.running; len(left) != 0 {
		t.Errorf("stopped with %d attempts running", len(left))
	}
}

// TestLateAnswer: an attempt whose lease ran out does not overwrite the
// result of the next one.
func TestLateAnswer(t *testing.T) {
	w, r := newWorld(t), newReceiver(t)
	e := w.register(w.a, r, "role.deleted")
	w.publish(w.a, "role.deleted", map[string]any{})
	r.answers(func(rw http.ResponseWriter) {
		w.exec(`UPDATE webhook_deliveries SET attempt = attempt + 1, status = 'delivered', next_attempt_at = NULL`)
		rw.WriteHeader(500)
	})
	w.deliver()
	if d := w.deliveries(w.a, e)[0]; d.Status != Delivered {
		t.Errorf("%+v", d)
	}

	// The same after a replay whose first attempt has the same number.
	w.publish(w.a, "role.deleted", map[string]any{})
	r.answers(func(rw http.ResponseWriter) {
		w.exec(`UPDATE webhook_deliveries SET queued_at = now(), next_attempt_at = now() + interval '1 minute' WHERE status = 'pending'`)
		rw.WriteHeader(500)
	})
	w.deliver()
	if d := w.deliveries(w.a, e)[0]; d.Status != Pending || d.LastStatusCode != nil {
		t.Errorf("after a replay: %+v", d)
	}
}

func TestPurge(t *testing.T) {
	w, r := newWorld(t), newReceiver(t)
	e := w.register(w.a, r, "role.deleted")
	for range 3 {
		w.publish(w.a, "role.deleted", map[string]any{})
	}
	w.deliver()
	all := w.deliveries(w.a, e)
	w.exec(`UPDATE webhook_deliveries SET created_at = now() - interval '31 days', queued_at = now() - interval '31 days' WHERE id = ANY($1)`, []uuid.UUID{all[0].ID, all[1].ID})
	w.exec(`UPDATE webhook_deliveries SET created_at = now() - interval '31 days' WHERE id = $1`, all[2].ID) // replayed since
	w.exec(`UPDATE webhook_deliveries SET status = 'pending', next_attempt_at = now() WHERE id = $1`, all[1].ID)
	if err := w.d.Pool.InPlatformTx(context.Background(), func(tx pgx.Tx) error { _, err := Purge(context.Background(), tx, time.Now()); return err }); err != nil {
		t.Fatal(err)
	}
	left := w.deliveries(w.a, e)
	if len(left) != 2 || left[0].ID != all[1].ID || left[1].ID != all[2].ID {
		t.Errorf("left %+v of %+v", left, all)
	}
}

func TestTooMany(t *testing.T) {
	w, r := newWorld(t), newReceiver(t)
	var wg sync.WaitGroup
	var mu sync.Mutex
	made := 0
	for range MaxEndpoints + 5 {
		wg.Go(func() {
			err := w.in(w.a, func(ctx context.Context, tx pgx.Tx) error {
				_, _, err := w.svc.Create(ctx, tx, w.a, Settings{URL: r.URL, EventTypes: []string{"role.deleted"}}, system)
				return err
			})
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				made++
			} else if !errors.Is(err, ErrTooMany) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if made != MaxEndpoints {
		t.Errorf("made %d", made)
	}
}
