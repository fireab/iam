package httpapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/httpapi/apigen"
	"github.com/fireab/iam/internal/oidcprovider"
	"github.com/fireab/iam/internal/platform/crypto"
	"github.com/fireab/iam/internal/platform/db/dbtest"
)

// creator answers createUser with a new ID each time it runs.
type creator struct {
	apigen.StrictServerInterface
	runs    int
	left    time.Duration // the time the last run had
	body    *apigen.UserCreate
	err     error
	started chan struct{} // when set, a run tells it started and waits for finish
	finish  chan struct{}
}

func (c *creator) CreateUser(ctx context.Context, r apigen.CreateUserRequestObject) (apigen.CreateUserResponseObject, error) {
	c.runs++
	if until, ok := ctx.Deadline(); ok {
		c.left = time.Until(until)
	}
	c.body = r.Body
	if c.started != nil {
		c.started <- struct{}{}
		<-c.finish
	}
	if c.err != nil {
		return nil, c.err
	}
	return apigen.CreateUser202JSONResponse{InvitationId: "inv_" + uuid.NewString(), Status: "pending"}, nil
}

func newPoster(t *testing.T, s *creator) (post func(auth, key, contentType, body string) *httptest.ResponseRecorder, d *dbtest.DB) {
	t.Helper()
	d = dbtest.New(t)
	line, err := crypto.GenerateKeyLine(1)
	if err != nil {
		t.Fatal(err)
	}
	keyring, err := crypto.ParseKeyring([]byte(line))
	if err != nil {
		t.Fatal(err)
	}
	callers := map[string]uuid.UUID{"one": uuid.New(), "two": uuid.New()}
	h, err := NewHandler(Config{Session: noSession, CSRF: noCSRF, Platform: noConsole, PlatformCSRF: noCSRF,
		Issuer: "https://iam.example.com", Server: s, Operations: served(t), Idempotency: NewIdempotency(d.Pool, keyring),
		Verify: func(_ context.Context, raw string) (oidcprovider.ServiceCaller, error) {
			return oidcprovider.ServiceCaller{ID: callers[raw], TenantID: uuid.New(), Scopes: []string{"users:create"}}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return func(auth, key, contentType, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/users", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+auth)
		r.Header.Set("Content-Type", contentType)
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}, d
}

const (
	jsonType = "application/json"
	person   = `{"identifier":{"kind":"email","value":"a@example.com"}}`
)

func wantProblem(t *testing.T, name string, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if rec.Code != status || !strings.Contains(rec.Body.String(), `/errors/`+code+`"`) {
		t.Errorf("%s = %d %s, want %d %s", name, rec.Code, rec.Body, status, code)
	}
}

func TestIdempotencyKey(t *testing.T) {
	s := &creator{}
	post, d := newPoster(t, s)
	for name, key := range map[string]string{"missing": "", "with a space": "a b", "too long": strings.Repeat("k", 256), "not ASCII": "clé"} {
		wantProblem(t, name, post("one", key, jsonType, person), 400, "idempotency_key_missing")
	}
	first := post("one", "k1", jsonType, person)
	again := post("one", "k1", jsonType, person)
	if first.Code != 202 || again.Code != 202 || first.Body.String() != again.Body.String() || s.runs != 1 {
		t.Errorf("repeated: %d %s, then %d %s, %d runs", first.Code, first.Body, again.Code, again.Body, s.runs)
	}
	// A run ends before its key is free again.
	if s.left <= 0 || s.left >= idempotencyLease {
		t.Errorf("a POST may run for %s, its key is held for %s", s.left, idempotencyLease)
	}
	if again.Header().Get("Content-Type") != first.Header().Get("Content-Type") {
		t.Errorf("repeated content type %q", again.Header().Get("Content-Type"))
	}
	wantProblem(t, "another body", post("one", "k1", jsonType, strings.Replace(person, "a@", "b@", 1)), 422, "idempotency_key_reused")
	if other := post("two", "k1", jsonType, person); other.Code != 202 || other.Body.String() == first.Body.String() {
		t.Errorf("another caller's key: %d %s", other.Code, other.Body)
	}

	// A refusal is kept, a failure on our side is not.
	s.err = &Error{Status: 422, Code: "validation_failed", Title: "No"}
	wantProblem(t, "refused", post("one", "k2", jsonType, person), 422, "validation_failed")
	s.err = errors.New("broken")
	wantProblem(t, "refused again", post("one", "k2", jsonType, person), 422, "validation_failed")
	wantProblem(t, "failed", post("one", "k3", jsonType, person), 500, "internal_error")
	s.err = nil
	if rec := post("one", "k3", jsonType, person); rec.Code != 202 {
		t.Errorf("retry after a failure = %d %s", rec.Code, rec.Body)
	}

	// Nothing stored is readable, and an expired key is free again.
	var leaks int
	query := func(sql string, into ...any) error {
		return d.Pool.InPlatformTx(t.Context(), func(tx pgx.Tx) error {
			if len(into) == 0 {
				_, err := tx.Exec(t.Context(), sql)
				return err
			}
			return tx.QueryRow(t.Context(), sql).Scan(into...)
		})
	}
	if err := query(`SELECT count(*) FROM idempotency_keys k WHERE k::text LIKE '%inv_%' OR position('inv_'::bytea IN response_enc) > 0`, &leaks); err != nil || leaks != 0 {
		t.Errorf("readable answers: %d %v", leaks, err)
	}
	if err := query(`UPDATE idempotency_keys SET expires_at = now() - interval '1s'`); err != nil {
		t.Fatal(err)
	}
	if rec := post("one", "k1", jsonType, strings.Replace(person, "a@", "b@", 1)); rec.Code != 202 {
		t.Errorf("expired key = %d %s", rec.Code, rec.Body)
	}
}

func TestIdempotencyKeyInProgress(t *testing.T) {
	s := &creator{started: make(chan struct{}), finish: make(chan struct{})}
	post, _ := newPoster(t, s)
	done := make(chan *httptest.ResponseRecorder)
	go func() { done <- post("one", "k", jsonType, person) }()
	<-s.started
	wantProblem(t, "while it runs", post("one", "k", jsonType, person), 409, "idempotency_in_progress")
	close(s.finish)
	first := <-done
	if again := post("one", "k", jsonType, person); again.Code != 202 || again.Body.String() != first.Body.String() || s.runs != 1 {
		t.Errorf("after it ran: %d %s, %d runs", again.Code, again.Body, s.runs)
	}
}

func TestBodyIsReadStrictly(t *testing.T) {
	s := &creator{}
	post, _ := newPoster(t, s)
	for _, c := range []struct {
		name, contentType, body string
		status                  int
		code                    string
	}{
		{"unknown member", jsonType, `{"identifier":{"kind":"email","value":"a@example.com"},"tenant_id":"ten_x"}`, 400, "invalid_request"},
		{"unknown nested member", jsonType, `{"identifier":{"kind":"email","value":"a@example.com","x":1}}`, 400, "invalid_request"},
		{"two documents", jsonType, person + person, 400, "invalid_request"},
		{"empty", jsonType, "", 400, "invalid_request"},
		{"wrong type", jsonType, `{"identifier":{"kind":"email","value":"a@example.com"},"temp_password":{"hunter2":1}}`, 400, "invalid_request"},
		{"not JSON", "text/plain", person, 415, "unsupported_media_type"},
		{"no content type", "", person, 415, "unsupported_media_type"},
		{"too large", jsonType, `{"temp_password":"` + strings.Repeat("a", maxBody) + `"}`, 413, "payload_too_large"},
	} {
		rec := post("one", uuid.NewString(), c.contentType, c.body)
		wantProblem(t, c.name, rec, c.status, c.code)
		if strings.Contains(rec.Body.String(), "hunter2") {
			t.Errorf("%s: the answer repeats the body", c.name)
		}
	}
	if s.runs != 0 {
		t.Errorf("a refused body ran %d times", s.runs)
	}
	if rec := post("one", "n", "application/json; charset=utf-8", `{"identifier":{"kind":"email","value":"a@example.com"},"attributes":{"n":12345678901234567890}}`); rec.Code != 202 {
		t.Fatalf("a charset is refused: %d %s", rec.Code, rec.Body)
	}
	if n, ok := (*s.body.Attributes)["n"].(interface{ String() string }); !ok || n.String() != "12345678901234567890" {
		t.Errorf("a long number became %v", (*s.body.Attributes)["n"])
	}
}
