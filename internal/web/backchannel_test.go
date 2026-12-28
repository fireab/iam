package web_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/backchannel"
	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/events"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/token"
)

// fixedKeys hands the backchannel Sender the test signer.
type fixedKeys struct{ s token.Signer }

func (k fixedKeys) LoadSigner(context.Context) (token.Signer, error) { return k.s, nil }

// relyingParties records the logout tokens POSTed to /<client_id>; a path
// in down answers 503 until it is taken out.
type relyingParties struct {
	mu       sync.Mutex
	received map[string][]string
	down     map[string]bool
}

func (rp *relyingParties) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rp.mu.Lock()
	defer rp.mu.Unlock()
	if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	id := r.URL.Path[1:]
	if rp.down[id] {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	rp.received[id] = append(rp.received[id], r.PostFormValue("logout_token"))
	w.WriteHeader(http.StatusOK)
}

func (rp *relyingParties) tokens(id string) []string {
	rp.mu.Lock()
	defer rp.mu.Unlock()
	return rp.received[id]
}

// app registers a Client of the login Tenant with an optional
// back-channel logout URI.
func (e *env) app(t *testing.T, logoutURI string) string {
	t.Helper()
	ctx := context.Background()
	id := "app-" + uuid.NewString()[:8]
	if logoutURI != "" {
		logoutURI += "/" + id
	}
	err := e.d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		_, _, err := clients.Create(ctx, tx, clients.NewClient{
			ClientID: id, Name: id, Type: clients.TypePublic, AuthMethod: clients.AuthNone, OwnerTenantID: &e.tenantID,
			Development: true, FirstParty: true, RedirectURIs: []string{redirectURI}, PostLogoutRedirectURIs: []string{postLogoutURI},
			AllowedScopes: []string{"openid", "email", "offline_access"}, BackchannelLogoutURI: logoutURI,
		}, audit.Actor{Type: audit.ActorSystem})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// as returns the browser, same cookies, acting for another Client.
func (b *browser) as(clientID string) *browser {
	e := *b.e
	e.clientID = clientID
	return &browser{e: &e, c: b.c}
}

// TestBackchannelLogout (F9): logging out of App 1 sends a valid logout
// token to App 1 and App 2, after the redirect and retried while App 2 is
// down; App 3, with no back-channel URI, is skipped.
func TestBackchannelLogout(t *testing.T) {
	e := newEnv(t, fastArgon2)
	rp := &relyingParties{received: map[string][]string{}, down: map[string]bool{}}
	rpSrv := httptest.NewServer(rp)
	t.Cleanup(rpSrv.Close)

	app1, app2, app3 := e.app(t, rpSrv.URL), e.app(t, rpSrv.URL), e.app(t, "")
	rp.down[app2] = true
	b := e.browser(t)
	var idToken string
	for _, app := range []string{app1, app2, app3} {
		ba := b.as(app)
		tr := ba.exchange(t, ba.code(t, "openid email offline_access"))
		if tr.status != http.StatusOK {
			t.Fatalf("sign in to %s: %+v", app, tr)
		}
		if app == app1 {
			idToken = tr.IDToken
		}
	}
	sid := uuid.MustParse(e.queryString(t, `SELECT id::text FROM iam_sessions WHERE status = 'active'`))

	r := b.as(app1).logout(t, url.Values{"id_token_hint": {idToken}, "post_logout_redirect_uri": {postLogoutURI}})
	if r.status != http.StatusFound && r.status != http.StatusSeeOther || r.header.Get("Location") != postLogoutURI {
		t.Fatalf("logout = %d %s", r.status, r.header.Get("Location"))
	}
	if len(rp.tokens(app1)) != 0 {
		t.Fatal("logout waited for the back-channel delivery")
	}
	if n := e.count(t, `SELECT count(*) FROM outbox_events WHERE type = $1`, session.EventBackchannelLogout); n != 3 {
		t.Fatalf("%d logout.backchannel events, want one per Grant (3)", n)
	}

	d := events.NewDispatcher(e.d.Pool)
	d.Handle(session.EventBackchannelLogout, backchannel.New(e.d.Pool, fixedKeys{e.signer}, e.srv.URL).Handle)
	dispatch := func() {
		t.Helper()
		if _, err := d.DispatchOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	dispatch()
	if got := rp.tokens(app1); len(got) != 1 {
		t.Fatalf("App 1 got %d logout tokens", len(got))
	}
	if n := e.count(t, `SELECT count(*) FROM audit_events WHERE action = $1 AND result = 'failure'`, backchannel.ActionFailed); n != 1 {
		t.Fatalf("%d failed deliveries audited, want 1 (App 2 down)", n)
	}
	if n := e.count(t, `SELECT count(*) FROM outbox_events WHERE type = $1 AND processed_at IS NULL AND attempts = 1 AND next_attempt_at > now()`,
		session.EventBackchannelLogout); n != 1 {
		t.Fatalf("%d deliveries waiting for a retry, want 1", n)
	}

	// App 2 comes back; the retry (made due now) delivers.
	rp.mu.Lock()
	delete(rp.down, app2)
	rp.mu.Unlock()
	if err := e.d.Pool.InPlatformTx(context.Background(), func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `UPDATE outbox_events SET next_attempt_at = now() WHERE processed_at IS NULL`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	dispatch()
	if got := rp.tokens(app2); len(got) != 1 {
		t.Fatalf("App 2 got %d logout tokens after the retry", len(got))
	}
	if len(rp.tokens(app3)) != 0 {
		t.Fatal("App 3 has no back-channel URI but was called")
	}
	if n := e.count(t, `SELECT count(*) FROM outbox_events WHERE type = $1 AND processed_at IS NULL`, session.EventBackchannelLogout); n != 0 {
		t.Fatalf("%d logout.backchannel events still pending", n)
	}
	if n := e.count(t, `SELECT count(*) FROM audit_events WHERE action = $1`, backchannel.ActionSent); n != 2 {
		t.Fatalf("%d deliveries audited, want 2", n)
	}

	// sub and sid are those of the ID token the RP holds (§2.6 step 5).
	idClaims := unverifiedClaims(t, idToken)
	if idClaims["sid"] != sid.String() {
		t.Fatalf("ID token sid %v, session %s", idClaims["sid"], sid)
	}
	for _, app := range []string{app1, app2} {
		e.checkLogoutToken(t, rp.tokens(app)[0], app, sid, idClaims["sub"].(string))
	}
}

// checkLogoutToken runs the OIDC Back-Channel Logout 1.0 §2.6 validation
// an RP does: signature by a published key, typ, iss, aud, iat/exp, the
// event, sid and sub present, no nonce.
func (e *env) checkLogoutToken(t *testing.T, raw, clientID string, sid uuid.UUID, sub string) {
	t.Helper()
	jws, err := jose.ParseSignedCompact(raw, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	set := e.jwks(t)
	keys := set.Key(jws.Signatures[0].Header.KeyID)
	if len(keys) != 1 {
		t.Fatalf("logout token kid %q not in the JWKS", jws.Signatures[0].Header.KeyID)
	}
	if typ := jws.Signatures[0].Header.ExtraHeaders[jose.HeaderType]; typ != token.TypeLogoutToken {
		t.Errorf("typ = %v", typ)
	}
	payload, err := jws.Verify(keys[0].Key)
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		Iss    string                     `json:"iss"`
		Aud    string                     `json:"aud"`
		Sub    string                     `json:"sub"`
		Sid    string                     `json:"sid"`
		Jti    string                     `json:"jti"`
		Iat    int64                      `json:"iat"`
		Exp    int64                      `json:"exp"`
		Nonce  *string                    `json:"nonce"`
		Events map[string]json.RawMessage `json:"events"`
	}
	if err := json.Unmarshal(payload, &c); err != nil {
		t.Fatal(err)
	}
	if c.Iss != e.srv.URL || c.Aud != clientID || c.Sid != sid.String() || c.Sub != sub || c.Jti == "" ||
		c.Nonce != nil || c.Exp <= c.Iat || string(c.Events[token.BackchannelLogoutEvent]) != "{}" {
		t.Fatalf("logout token claims for %s: %s", clientID, payload)
	}
}

// unverifiedClaims decodes a JWT's claims without checking it.
func unverifiedClaims(t *testing.T, jwt string) map[string]any {
	t.Helper()
	parts := strings.Split(jwt, ".")
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var c map[string]any
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

func (e *env) queryString(t *testing.T, sql string) string {
	t.Helper()
	ctx := context.Background()
	var s string
	if err := e.d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error { return tx.QueryRow(ctx, sql).Scan(&s) }); err != nil {
		t.Fatal(err)
	}
	return s
}
