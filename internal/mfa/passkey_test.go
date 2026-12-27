package mfa_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/mfa"
	"github.com/fireab/iam/internal/mfa/passkeytest"
	"github.com/fireab/iam/internal/platform/config"
	"github.com/fireab/iam/internal/platform/db/dbtest"
	"github.com/fireab/iam/internal/platform/redis"
	"github.com/fireab/iam/internal/platform/testenv"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/token"
)

const (
	rpID   = "iam.example.com"
	origin = "https://iam.example.com"
)

type passkeyWorld struct {
	*mfa.Passkeys
	d   *dbtest.DB
	acc uuid.UUID
	by  audit.Actor
}

func newPasskeyWorld(t *testing.T) passkeyWorld {
	t.Helper()
	rdb, err := redis.Open(config.Secret(testenv.Get(t, "IAM_TEST_REDIS_URL")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rdb.Close() })
	w := passkeyWorld{d: dbtest.New(t)}
	if w.Passkeys, err = mfa.NewPasskeys(w.d.Pool, rdb, mfa.PasskeyConfig{RPID: rpID, Origin: origin, Name: "Central IAM"}); err != nil {
		t.Fatal(err)
	}
	w.acc = w.account(t, "ana@example.com")
	w.by = audit.Actor{Type: audit.ActorAccount, ID: &w.acc}
	return w
}

func (w passkeyWorld) account(t *testing.T, email string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := w.d.Pool.InPlatformTx(context.Background(), func(tx pgx.Tx) error {
		acc, _, err := identity.CreateAccount(context.Background(), tx, identity.NewAccount{Email: email, Status: identity.StatusActive}, audit.Actor{Type: audit.ActorSystem})
		id = acc.ID
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return id
}

func (w passkeyWorld) session(t *testing.T, acc uuid.UUID) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := w.d.Pool.InAccountTx(t.Context(), func(tx pgx.Tx) error {
		sess, _, err := session.NewStore(w.d.Pool, nil).Create(t.Context(), tx, session.New{AccountID: acc, AuthTime: time.Now(), AMR: []string{token.AMRPassword}, ACR: token.ACRPassword})
		id = sess.ID
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return id
}

const request = "request-1"

func (w passkeyWorld) enroll(t *testing.T, acc uuid.UUID, key *passkeytest.Authenticator) (mfa.Passkey, error) {
	t.Helper()
	o, err := w.BeginEnroll(context.Background(), acc, "ana@example.com", request)
	if err != nil {
		t.Fatal(err)
	}
	return w.Enroll(context.Background(), acc, w.session(t, acc), mfa.Answer{Request: request, ID: o.ID, JSON: key.Create(t, o.PublicKey)}, "Test", audit.Actor{Type: audit.ActorAccount, ID: &acc})
}

func (w passkeyWorld) verify(t *testing.T, kind mfa.Ceremony, key *passkeytest.Authenticator) (mfa.Passkey, error) {
	t.Helper()
	ctx := context.Background()
	if kind == mfa.CeremonyLogin {
		o, err := w.BeginLogin(ctx, request)
		if err != nil {
			t.Fatal(err)
		}
		return w.Login(ctx, mfa.Answer{Request: request, ID: o.ID, JSON: key.Get(t, o.PublicKey)}, audit.Actor{Type: audit.ActorAccount})
	}
	o, err := w.BeginVerify(ctx, kind, w.acc, request)
	if err != nil {
		t.Fatal(err)
	}
	return w.Verify(ctx, kind, w.acc, mfa.Answer{Request: request, ID: o.ID, JSON: key.Get(t, o.PublicKey)}, w.by)
}

func (w passkeyWorld) count(t *testing.T, q string, args ...any) int {
	t.Helper()
	var n int
	if err := w.d.Pool.InPlatformTx(context.Background(), func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), q, args...).Scan(&n)
	}); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestPasskeyEnrollAndVerify(t *testing.T) {
	w := newPasskeyWorld(t)
	ctx := context.Background()
	hard, synced := passkeytest.New(origin, rpID), passkeytest.New(origin, rpID)
	hard.Count, synced.Synced = 1, true
	for _, tc := range []struct {
		key  *passkeytest.Authenticator
		want string
	}{{hard, token.AMRHardwareKey}, {synced, token.AMRSoftwareKey}} {
		made, err := w.enroll(t, w.acc, tc.key)
		if err != nil || made.Method != tc.want {
			t.Fatalf("enroll = %+v, %v", made, err)
		}
		for _, kind := range []mfa.Ceremony{mfa.CeremonyLogin, mfa.CeremonyFactor, mfa.CeremonyReauthenticate} {
			got, err := w.verify(t, kind, tc.key)
			if err != nil || got != made || got.AccountID != w.acc {
				t.Errorf("%s = %+v, %v; want %+v", kind, got, err, made)
			}
		}
	}
	if n := w.count(t, `SELECT count(*) FROM webauthn_credentials WHERE last_used_at IS NOT NULL AND label = 'Test' AND transports = '{internal}'`); n != 2 {
		t.Errorf("%d passkeys stored and used, want 2", n)
	}
	if n := w.count(t, `SELECT count(*) FROM outbox_events WHERE type = 'mfa.enrolled' AND payload->>'factor' = 'passkey'`); n != 2 {
		t.Errorf("%d mfa.enrolled events", n)
	}
	// Only the public key is stored, in COSE form.
	var pub []byte
	_ = w.d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT public_key FROM webauthn_credentials WHERE credential_id = $1`, hard.ID).Scan(&pub)
	})
	if !bytes.Equal(pub, hard.PublicKey()) {
		t.Error("the stored key is not the public key")
	}

	// An MFA reset removes them.
	if err := mfa.NewService(w.d.Pool, nil, nil, "", session.NewStore(w.d.Pool, nil)).Reset(ctx, w.acc, uuid.Nil, w.by); err != nil {
		t.Fatal(err)
	}
	if _, err := w.verify(t, mfa.CeremonyLogin, hard); !errors.Is(err, mfa.ErrPasskey) {
		t.Errorf("after an MFA reset: %v", err)
	}
	if _, err := w.BeginVerify(ctx, mfa.CeremonyFactor, w.acc, request); !errors.Is(err, mfa.ErrNotFound) {
		t.Errorf("no passkey left: %v", err)
	}
}

func TestPasskeyRefused(t *testing.T) {
	w := newPasskeyWorld(t)
	key := passkeytest.New(origin, rpID)
	if _, err := w.enroll(t, w.acc, key); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*passkeytest.Authenticator){
		"wrong origin":     func(a *passkeytest.Authenticator) { a.Origin = "https://iam.example.com.evil.test" },
		"origin with port": func(a *passkeytest.Authenticator) { a.Origin = origin + ":8443" },
		"http origin":      func(a *passkeytest.Authenticator) { a.Origin = "http://iam.example.com" },
		"wrong rp.id":      func(a *passkeytest.Authenticator) { a.RPID = "example.com" },
		"sync flag moved":  func(a *passkeytest.Authenticator) { a.Synced = true },
	} {
		bad := *key
		change(&bad)
		for _, kind := range []mfa.Ceremony{mfa.CeremonyLogin, mfa.CeremonyFactor} {
			if _, err := w.verify(t, kind, &bad); !errors.Is(err, mfa.ErrPasskey) {
				t.Errorf("%s: %s = %v", name, kind, err)
			}
		}
		if name == "sync flag moved" {
			continue // a valid enrollment
		}
		if _, err := w.enroll(t, w.acc, &bad); !errors.Is(err, mfa.ErrPasskey) {
			t.Errorf("%s: enroll = %v", name, err)
		}
	}

	// Possession alone is a second factor, never a login.
	bad := *key
	bad.NoUV = true
	if _, err := w.verify(t, mfa.CeremonyFactor, &bad); err != nil {
		t.Errorf("factor without user verification: %v", err)
	}
	for _, kind := range []mfa.Ceremony{mfa.CeremonyLogin, mfa.CeremonyReauthenticate} {
		if _, err := w.verify(t, kind, &bad); !errors.Is(err, mfa.ErrPasskey) {
			t.Errorf("%s without user verification = %v", kind, err)
		}
	}

	ctx := context.Background()
	// Another Account's passkey is no factor of this one.
	other := passkeytest.New(origin, rpID)
	if _, err := w.enroll(t, w.account(t, "beti@example.com"), other); err != nil {
		t.Fatal(err)
	}
	if _, err := w.verify(t, mfa.CeremonyFactor, other); !errors.Is(err, mfa.ErrPasskey) {
		t.Errorf("another account's passkey = %v", err)
	}

	// An answer works once, for its own request and step.
	begin := func() (mfa.Options, mfa.Answer) {
		o, err := w.BeginVerify(ctx, mfa.CeremonyFactor, w.acc, request)
		if err != nil {
			t.Fatal(err)
		}
		return o, mfa.Answer{Request: request, ID: o.ID, JSON: key.Get(t, o.PublicKey)}
	}
	_, a := begin()
	if _, err := w.Verify(ctx, mfa.CeremonyFactor, w.acc, a, w.by); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Verify(ctx, mfa.CeremonyFactor, w.acc, a, w.by); !errors.Is(err, mfa.ErrPasskey) {
		t.Errorf("replay = %v", err)
	}
	_, a = begin()
	a.Request = "request-2"
	if _, err := w.Verify(ctx, mfa.CeremonyFactor, w.acc, a, w.by); !errors.Is(err, mfa.ErrPasskey) {
		t.Errorf("another request = %v", err)
	}
	_, a = begin()
	if _, err := w.Verify(ctx, mfa.CeremonyReauthenticate, w.acc, a, w.by); !errors.Is(err, mfa.ErrPasskey) {
		t.Errorf("another step = %v", err)
	}
	o1, _ := begin()
	_, a = begin()
	a.ID = o1.ID // answers another challenge
	if _, err := w.Verify(ctx, mfa.CeremonyFactor, w.acc, a, w.by); !errors.Is(err, mfa.ErrPasskey) {
		t.Errorf("another challenge = %v", err)
	}
	o1, _ = begin()
	if _, err := w.Verify(ctx, mfa.CeremonyFactor, w.acc, mfa.Answer{Request: request, ID: o1.ID, JSON: []byte("{}")}, w.by); !errors.Is(err, mfa.ErrPasskey) {
		t.Errorf("no answer = %v", err)
	}
	if n := w.count(t, `SELECT count(*) FROM audit_events WHERE action = 'mfa.verified' AND result = 'failure' AND details->>'factor' = 'passkey'`); n == 0 {
		t.Error("refusals are not audited")
	}

	// A disabled Account does not sign in.
	w.count(t, `WITH x AS (UPDATE accounts SET status = 'disabled' WHERE id = $1 RETURNING 1) SELECT count(*) FROM x`, w.acc)
	if _, err := w.verify(t, mfa.CeremonyLogin, key); !errors.Is(err, mfa.ErrPasskey) {
		t.Errorf("disabled account = %v", err)
	}
}

// TestPasskeySignCount: a counter that does not grow is flagged in the audit
// log; the passkey still works, and the highest count is kept.
func TestPasskeySignCount(t *testing.T) {
	w := newPasskeyWorld(t)
	key := passkeytest.New(origin, rpID)
	key.Count = 10
	if _, err := w.enroll(t, w.acc, key); err != nil {
		t.Fatal(err)
	}
	const flagged = `SELECT count(*) FROM audit_events WHERE action = 'mfa.passkey_sign_count_regression' AND subject_account_id = $1`
	copied := *key
	if _, err := w.verify(t, mfa.CeremonyLogin, key); err != nil || w.count(t, flagged, w.acc) != 0 {
		t.Fatalf("growing count: %v", err)
	}
	if _, err := w.verify(t, mfa.CeremonyLogin, &copied); err != nil {
		t.Fatalf("copy: %v", err)
	}
	if n := w.count(t, flagged, w.acc); n != 1 {
		t.Errorf("flagged %d times, want 1", n)
	}
	if n := w.count(t, `SELECT sign_count FROM webauthn_credentials WHERE account_id = $1`, w.acc); n != 11 {
		t.Errorf("sign_count = %d, want 11", n)
	}
}

func TestPasskeysNeedADomain(t *testing.T) {
	for _, host := range []string{"10.0.0.1", "https://iam.example.com"} {
		if _, err := mfa.NewPasskeys(nil, nil, mfa.PasskeyConfig{RPID: host, Origin: origin, Name: "x"}); err == nil {
			t.Errorf("%q is accepted", host)
		}
	}
}

// TestPasskeyEnrollAfterReset: an enrollment that an MFA reset overtakes
// stores nothing, or the passkey would outlive the reset.
func TestPasskeyEnrollAfterReset(t *testing.T) {
	w := newPasskeyWorld(t)
	ctx := t.Context()
	sess := w.session(t, w.acc)
	o, err := w.BeginEnroll(ctx, w.acc, "ana@example.com", request)
	if err != nil {
		t.Fatal(err)
	}
	if err := mfa.NewService(w.d.Pool, nil, nil, "", session.NewStore(w.d.Pool, nil)).Reset(ctx, w.acc, uuid.Nil, w.by); err != nil {
		t.Fatal(err)
	}
	a := mfa.Answer{Request: request, ID: o.ID, JSON: passkeytest.New(origin, rpID).Create(t, o.PublicKey)}
	if _, err := w.Enroll(ctx, w.acc, sess, a, "", w.by); !errors.Is(err, mfa.ErrPasskey) {
		t.Errorf("enroll after a reset = %v", err)
	}
	if n := w.count(t, `SELECT count(*) FROM webauthn_credentials`); n != 0 {
		t.Errorf("%d passkeys stored", n)
	}
}
