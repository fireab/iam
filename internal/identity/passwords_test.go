package identity

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/platform/db/dbtest"
)

func newPasswords(t *testing.T, d *dbtest.DB, p Argon2Params) *Passwords {
	t.Helper()
	return NewPasswords(d.Pool, newTestHasher(t, p, DefaultPool), NewBreachCheck(nil), nil)
}

func TestSetAndVerifyPassword(t *testing.T) {
	d := dbtest.New(t)
	ctx := context.Background()
	acc, _ := create(t, d, "pw@example.com")
	pw := newPasswords(t, d, fastArgon2)
	const secret = "tef bunna arat kilo"

	if err := pw.Set(ctx, acc.ID, secret, 0, system); err != nil {
		t.Fatal(err)
	}
	// Only the hash and the length are stored.
	_ = d.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		var row string
		var length int
		if err := tx.QueryRow(ctx, `SELECT password_credentials::text, length_at_set FROM password_credentials WHERE account_id = $1`, acc.ID).Scan(&row, &length); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(row, "bunna") || !strings.Contains(row, "$argon2id$") || length != 19 {
			t.Errorf("stored row %q length %d", row, length)
		}
		var events int
		_ = tx.QueryRow(ctx, `SELECT count(*) FROM outbox_events WHERE type = 'credential.changed' AND payload->>'account_id' = $1`, acc.ID.String()).Scan(&events)
		if events != 1 {
			t.Errorf("%d credential.changed outbox events", events)
		}
		return nil
	})
	if n := auditCount(t, d, "credential.changed", acc.ID); n != 1 {
		t.Errorf("%d credential.changed audit events", n)
	}
	if info, err := pw.Info(ctx, acc.ID); err != nil || info.LengthAtSet != 19 || info.MustChange {
		t.Errorf("info = %+v, %v", info, err)
	}

	if ok, err := pw.Verify(ctx, acc.ID, secret); !ok || err != nil {
		t.Fatalf("right password: %v %v", ok, err)
	}
	if ok, err := pw.Verify(ctx, acc.ID, "tef bunna arat kil0"); ok || err != nil {
		t.Fatalf("wrong password: %v %v", ok, err)
	}
	// An Account without a password, and an unknown one, simply fail.
	other, _ := create(t, d, "nopw@example.com")
	if ok, err := pw.Verify(ctx, other.ID, secret); ok || err != nil {
		t.Fatalf("account without password: %v %v", ok, err)
	}
	if ok, err := pw.Verify(ctx, uuid.New(), secret); ok || err != nil {
		t.Fatalf("unknown account: %v %v", ok, err)
	}
	if err := pw.VerifyUnknown(ctx, secret); err != nil {
		t.Fatal(err)
	}
	// The same password typed with combining marks is the same password.
	if err := pw.Set(ctx, acc.ID, "pässwörd-ናሙና", 8, system); err != nil {
		t.Fatal(err)
	}
	if ok, err := pw.Verify(ctx, acc.ID, "pa\u0308sswo\u0308rd-ናሙና"); !ok || err != nil {
		t.Fatalf("decomposed spelling: %v %v", ok, err)
	}
}

func TestSetPasswordPolicy(t *testing.T) {
	d := dbtest.New(t)
	ctx := context.Background()
	acc, _ := create(t, d, "policy@example.com")
	pw := newPasswords(t, d, fastArgon2)
	for pass, want := range map[string]error{
		"short":           ErrPasswordTooShort,
		"Password123":     ErrPasswordBreached,
		"qwertyuiop":      ErrPasswordBreached,
		"long enough now": nil,
	} {
		if err := pw.Set(ctx, acc.ID, pass, 8, system); !errors.Is(err, want) {
			t.Errorf("Set(%q) = %v, want %v", pass, err, want)
		}
	}
	// A Tenant minimum of 16 rejects a 15-character password.
	if err := pw.Set(ctx, acc.ID, "fifteen chars!!", 16, system); !errors.Is(err, ErrPasswordTooShort) {
		t.Errorf("tenant minimum: %v", err)
	}
	if err := pw.Set(ctx, uuid.New(), "long enough now", 8, system); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown account: %v", err)
	}
}

func TestChangePassword(t *testing.T) {
	d := dbtest.New(t)
	ctx := context.Background()
	acc, _ := create(t, d, "change@example.com")
	pw := newPasswords(t, d, fastArgon2)
	if err := pw.Set(ctx, acc.ID, "first passphrase", 8, system); err != nil {
		t.Fatal(err)
	}
	if err := pw.Change(ctx, acc.ID, "not the current", "second passphrase", 8, uuid.Nil, system); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("change with wrong current: %v", err)
	}
	if err := pw.Change(ctx, acc.ID, "first passphrase", "second passphrase", 8, uuid.Nil, system); err != nil {
		t.Fatal(err)
	}
	if ok, _ := pw.Verify(ctx, acc.ID, "first passphrase"); ok {
		t.Error("old password still works")
	}
	if ok, _ := pw.Verify(ctx, acc.ID, "second passphrase"); !ok {
		t.Error("new password does not work")
	}
}

// TestUnchanged: what stood on the old password is refused once it changed,
// and a change waits for a transaction that relies on it.
func TestUnchanged(t *testing.T) {
	d := dbtest.New(t)
	ctx := context.Background()
	acc, _ := create(t, d, "unchanged@example.com")
	pw := newPasswords(t, d, fastArgon2)
	if err := pw.Set(ctx, acc.ID, "first passphrase", 8, system); err != nil {
		t.Fatal(err)
	}
	ok, setAt, err := pw.VerifySetAt(ctx, acc.ID, "first passphrase")
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	changed := make(chan error, 1)
	if err := d.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		if err := pw.Unchanged(ctx, tx, acc.ID, setAt); err != nil {
			return err
		}
		go func() { changed <- pw.Set(ctx, acc.ID, "second passphrase", 8, system) }()
		select {
		case err := <-changed:
			t.Errorf("the change did not wait: %v", err)
		case <-time.After(300 * time.Millisecond):
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := <-changed; err != nil {
		t.Fatal(err)
	}
	if err := d.Pool.InAccountTx(ctx, func(tx pgx.Tx) error { return pw.Unchanged(ctx, tx, acc.ID, setAt) }); !errors.Is(err, ErrPasswordChanged) {
		t.Errorf("after a change: %v", err)
	}
	claimed := false
	err = pw.Reset(ctx, ResetProof{AccountID: acc.ID, PasswordSetAt: setAt, Claim: func(context.Context) error { claimed = true; return nil }}, "third passphrase", 8, system)
	if !errors.Is(err, ErrPasswordChanged) || claimed {
		t.Errorf("reset with an old proof: %v, claimed %v", err, claimed)
	}
}

func TestVerifyRehashesOldParameters(t *testing.T) {
	d := dbtest.New(t)
	ctx := context.Background()
	acc, _ := create(t, d, "rehash@example.com")
	old := newPasswords(t, d, fastArgon2)
	if err := old.Set(ctx, acc.ID, "an older passphrase", 8, system); err != nil {
		t.Fatal(err)
	}
	current := newPasswords(t, d, DefaultArgon2)
	if ok, err := current.Verify(ctx, acc.ID, "an older passphrase"); !ok || err != nil {
		t.Fatalf("verify: %v %v", ok, err)
	}
	// The rehash runs in the background, after the login returned.
	var hash string
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		_ = d.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT hash FROM password_credentials WHERE account_id = $1`, acc.ID).Scan(&hash)
		})
		if strings.Contains(hash, "m=65536,t=3,p=1") {
			break
		}
	}
	if !strings.Contains(hash, "m=65536,t=3,p=1") {
		t.Errorf("hash not upgraded: %s", hash)
	}
	if ok, _ := current.Verify(ctx, acc.ID, "an older passphrase"); !ok {
		t.Error("password stopped working after the rehash")
	}
}
