package mfa

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/platform/config"
	iamcrypto "github.com/fireab/iam/internal/platform/crypto"
	"github.com/fireab/iam/internal/platform/db/dbtest"
	"github.com/fireab/iam/internal/platform/redis"
	"github.com/fireab/iam/internal/platform/testenv"
	"github.com/fireab/iam/internal/ratelimit"
	"github.com/fireab/iam/internal/session"
)

var self = audit.Actor{Type: audit.ActorSystem}

type fixture struct {
	d       *dbtest.DB
	svc     *Service
	account uuid.UUID
	clock   time.Time
}

func newFixture(t *testing.T, limiter *ratelimit.Limiter) *fixture {
	t.Helper()
	f := &fixture{d: dbtest.New(t), account: uuid.Must(uuid.NewV7()), clock: time.Unix(1_800_000_000, 0)}
	line, err := iamcrypto.GenerateKeyLine(1)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := iamcrypto.ParseKeyring([]byte(line))
	if err != nil {
		t.Fatal(err)
	}
	f.svc = NewService(f.d.Pool, keys, limiter, "Central IAM", session.NewStore(f.d.Pool, nil))
	f.svc.now = func() time.Time { return f.clock }
	err = f.d.Pool.InPlatformTx(context.Background(), func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `INSERT INTO accounts (id, status) VALUES ($1, 'active')`, f.account)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// code is what the app shows for e's seed at the fixture's clock plus d
// steps.
func (f *fixture) code(t *testing.T, e Enrollment, d int64) string {
	t.Helper()
	secret, err := b32.DecodeString(e.Secret)
	if err != nil {
		t.Fatal(err)
	}
	return totpCode(secret, step(f.clock)+d)
}

func (f *fixture) enroll(t *testing.T) (Enrollment, Confirmed) {
	t.Helper()
	ctx := context.Background()
	e, err := f.svc.BeginTOTP(ctx, f.account, "alice@example.com", "Phone")
	if err != nil {
		t.Fatal(err)
	}
	c, err := f.svc.ConfirmTOTP(ctx, f.account, e.ID, f.code(t, e, 0), self)
	if err != nil {
		t.Fatalf("confirm with the app's code: %v", err)
	}
	return e, c
}

func (f *fixture) count(t *testing.T, sql string, args ...any) int {
	t.Helper()
	var n int
	if err := f.d.Pool.InPlatformTx(context.Background(), func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), sql, args...).Scan(&n)
	}); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestEnrollmentNeedsTheAppsCode(t *testing.T) {
	f := newFixture(t, nil)
	ctx := context.Background()
	e, err := f.svc.BeginTOTP(ctx, f.account, "alice@example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	if has, _ := f.svc.HasTOTP(ctx, f.account); has {
		t.Fatal("an unconfirmed enrollment counts as a factor")
	}
	if err := f.svc.VerifyTOTP(ctx, f.account, f.code(t, e, 0), self); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("verify against an unconfirmed enrollment: %v, want ErrInvalidCode", err)
	}
	if _, err := f.svc.ConfirmTOTP(ctx, f.account, e.ID, f.code(t, e, 2), self); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("confirm with a code 2 steps ahead: %v, want ErrInvalidCode", err)
	}
	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE action = 'mfa.enrolled' AND result = 'failure'`); n != 1 {
		t.Errorf("%d failed confirmations audited, want 1", n)
	}
	c, err := f.svc.ConfirmTOTP(ctx, f.account, e.ID, f.code(t, e, 0), self)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.RecoveryCodes) != 10 {
		t.Fatalf("%d recovery codes on the first factor, want 10", len(c.RecoveryCodes))
	}
	for _, rc := range c.RecoveryCodes {
		if len(strings.ReplaceAll(rc, "-", "")) != 10 {
			t.Errorf("recovery code %q is not 10 characters", rc)
		}
	}
	if has, _ := f.svc.HasTOTP(ctx, f.account); !has {
		t.Error("confirmed factor not reported")
	}
	if _, err := f.svc.ConfirmTOTP(ctx, f.account, e.ID, f.code(t, e, 1), self); !errors.Is(err, ErrNotFound) {
		t.Errorf("confirming twice: %v, want ErrNotFound", err)
	}
	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE action = 'mfa.enrolled' AND result = 'success' AND subject_account_id = $1`, f.account); n != 1 {
		t.Errorf("%d mfa.enrolled audit events, want 1", n)
	}
	if n := f.count(t, `SELECT count(*) FROM outbox_events WHERE type = 'mfa.enrolled'`); n != 1 {
		t.Errorf("%d mfa.enrolled outbox events, want 1", n)
	}

	// A second factor gets no new recovery codes.
	_, c2 := f.enroll(t)
	if c2.RecoveryCodes != nil {
		t.Error("recovery codes issued again on the second factor")
	}
}

func TestSecretEncryptedAtRest(t *testing.T) {
	f := newFixture(t, nil)
	e, _ := f.enroll(t)
	secret, _ := b32.DecodeString(e.Secret)
	var enc []byte
	if err := f.d.Pool.InPlatformTx(context.Background(), func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `SELECT secret_enc FROM totp_credentials WHERE id = $1`, e.ID).Scan(&enc)
	}); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(enc, secret) || bytes.Contains(enc, []byte(e.Secret)) {
		t.Error("secret_enc holds the seed in plain text")
	}
}

func TestVerifyBlocksReplayAndOldCodes(t *testing.T) {
	f := newFixture(t, nil)
	ctx := context.Background()
	e, _ := f.enroll(t) // uses the current step

	f.clock = f.clock.Add(time.Minute) // two steps later
	if err := f.svc.VerifyTOTP(ctx, f.account, f.code(t, e, -2), self); !errors.Is(err, ErrInvalidCode) {
		t.Errorf("code 2 steps old: %v, want ErrInvalidCode", err)
	}
	if err := f.svc.VerifyTOTP(ctx, f.account, f.code(t, e, 2), self); !errors.Is(err, ErrInvalidCode) {
		t.Errorf("code 2 steps ahead: %v, want ErrInvalidCode", err)
	}
	if err := f.svc.VerifyTOTP(ctx, f.account, f.code(t, e, -1), self); err != nil {
		t.Fatalf("code 1 step old: %v", err)
	}
	if err := f.svc.VerifyTOTP(ctx, f.account, f.code(t, e, -1), self); !errors.Is(err, ErrInvalidCode) {
		t.Errorf("same code again: %v, want ErrInvalidCode", err)
	}
	if err := f.svc.VerifyTOTP(ctx, f.account, f.code(t, e, 0), self); err != nil {
		t.Fatalf("next step's code: %v", err)
	}
	// An older step, still inside the window, is a replay too.
	if err := f.svc.VerifyTOTP(ctx, f.account, f.code(t, e, -1), self); !errors.Is(err, ErrInvalidCode) {
		t.Errorf("an older step after a newer one: %v, want ErrInvalidCode", err)
	}
	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE action = 'mfa.verified' AND result = 'failure'`); n != 4 {
		t.Errorf("%d failed verifications audited, want 4", n)
	}
}

func TestRecoveryCodesWorkOnce(t *testing.T) {
	f := newFixture(t, nil)
	ctx := context.Background()
	_, c := f.enroll(t)
	var stored []byte
	if err := f.d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT string_agg(code_hash, '') FROM recovery_codes WHERE account_id = $1`, f.account).Scan(&stored)
	}); err != nil {
		t.Fatal(err)
	}
	for _, rc := range c.RecoveryCodes {
		if bytes.Contains(stored, []byte(normalizeRecoveryCode(rc))) {
			t.Fatalf("recovery code %s stored in plain text", rc)
		}
	}
	left, err := f.svc.UseRecoveryCode(ctx, f.account, strings.ToLower(c.RecoveryCodes[3]), self)
	if err != nil || left != 9 {
		t.Fatalf("first use: left %d, err %v; want 9, nil", left, err)
	}
	if _, err := f.svc.UseRecoveryCode(ctx, f.account, c.RecoveryCodes[3], self); !errors.Is(err, ErrInvalidCode) {
		t.Errorf("second use: %v, want ErrInvalidCode", err)
	}
	if _, err := f.svc.UseRecoveryCode(ctx, f.account, "AAAAA-AAAAA", self); !errors.Is(err, ErrInvalidCode) {
		t.Errorf("unknown code: %v, want ErrInvalidCode", err)
	}
	if _, err := f.svc.UseRecoveryCode(ctx, uuid.Must(uuid.NewV7()), c.RecoveryCodes[0], self); !errors.Is(err, ErrInvalidCode) {
		t.Errorf("another Account's code: %v, want ErrInvalidCode", err)
	}
}

func TestRemoveTOTP(t *testing.T) {
	f := newFixture(t, nil)
	ctx := context.Background()
	_, c := f.enroll(t)
	if err := f.svc.RemoveTOTP(ctx, uuid.Must(uuid.NewV7()), c.CredentialID, uuid.Nil, self); !errors.Is(err, ErrNotFound) {
		t.Errorf("removing as another Account: %v, want ErrNotFound", err)
	}
	if err := f.svc.RemoveTOTP(ctx, f.account, c.CredentialID, uuid.Nil, self); err != nil {
		t.Fatal(err)
	}
	if has, _ := f.svc.HasTOTP(ctx, f.account); has {
		t.Error("factor still there")
	}
	if n := f.count(t, `SELECT count(*) FROM outbox_events WHERE type = 'mfa.removed'`); n != 1 {
		t.Errorf("%d mfa.removed outbox events, want 1", n)
	}
	if n := f.count(t, `SELECT count(*) FROM recovery_codes WHERE account_id = $1`, f.account); n != 0 {
		t.Errorf("%d recovery codes left after the last factor went, want 0", n)
	}
	// Enrolling again issues a new set.
	if _, c := f.enroll(t); len(c.RecoveryCodes) != 10 {
		t.Errorf("%d recovery codes after re-enrolling, want 10", len(c.RecoveryCodes))
	}
}

func TestSpentRecoveryCodesAreReissued(t *testing.T) {
	f := newFixture(t, nil)
	ctx := context.Background()
	_, c := f.enroll(t)
	for _, rc := range c.RecoveryCodes {
		if _, err := f.svc.UseRecoveryCode(ctx, f.account, rc, self); err != nil {
			t.Fatal(err)
		}
	}
	_, c2 := f.enroll(t)
	if len(c2.RecoveryCodes) != 10 {
		t.Fatalf("%d new recovery codes once all were spent, want 10", len(c2.RecoveryCodes))
	}
	if left, err := f.svc.UseRecoveryCode(ctx, f.account, c2.RecoveryCodes[0], self); err != nil || left != 9 {
		t.Errorf("new code: left %d, %v", left, err)
	}
}

// A seed that no longer opens (its master key version retired) must not
// block the Account's other factors.
func TestUnreadableSeedDoesNotBlockOtherFactors(t *testing.T) {
	f := newFixture(t, nil)
	ctx := context.Background()
	_, broken := f.enroll(t)
	good, _ := f.enroll(t)
	if err := f.d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE totp_credentials SET key_version = 9 WHERE id = $1`, broken.CredentialID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	f.clock = f.clock.Add(time.Minute)
	if err := f.svc.VerifyTOTP(ctx, f.account, f.code(t, good, 0), self); err != nil {
		t.Errorf("the readable factor: %v", err)
	}
}

func TestStringsRedactSecrets(t *testing.T) {
	e := Enrollment{Secret: "GEZDGNBVGY3TQOJQ", URI: "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ"}
	c := Confirmed{RecoveryCodes: []string{"ABCDE-FGHJK"}}
	for _, s := range []string{fmt.Sprint(e), fmt.Sprintf("%+v", e), fmt.Sprint(c), fmt.Sprintf("%+v", c)} {
		if strings.Contains(s, "GEZDGNBV") || strings.Contains(s, "ABCDE") {
			t.Errorf("fmt output leaks a secret: %s", s)
		}
	}
}

func TestRepeatedFailuresAreLimited(t *testing.T) {
	rdb, err := redis.Open(config.Secret(testenv.Get(t, "IAM_TEST_REDIS_URL")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rdb.Close() })
	f := newFixture(t, ratelimit.New(rdb))
	ctx := context.Background()
	e, _ := f.enroll(t)
	var limited *TooManyAttemptsError
	for i := 0; i < FailurePolicy.BackoffAfter+1; i++ {
		err := f.svc.VerifyTOTP(ctx, f.account, "000000", self)
		if errors.As(err, &limited) {
			break
		}
	}
	if limited == nil || limited.RetryAfter <= 0 {
		t.Fatal("wrong codes were never limited")
	}
	// While backed off even the right code is refused, and recovery codes
	// share the limit.
	if err := f.svc.VerifyTOTP(ctx, f.account, f.code(t, e, 1), self); !errors.As(err, &limited) {
		t.Errorf("right code while limited: %v, want TooManyAttemptsError", err)
	}
	if _, err := f.svc.UseRecoveryCode(ctx, f.account, "AAAAA-AAAAA", self); !errors.As(err, &limited) {
		t.Errorf("recovery code while limited: %v, want TooManyAttemptsError", err)
	}
}
