package identity

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/platform/db/dbtest"
)

type countingRevoker struct{ calls atomic.Int32 }

func (r *countingRevoker) RevokeOtherSessions(context.Context, uuid.UUID) error {
	r.calls.Add(1)
	return nil
}

func newPasswords(t *testing.T, d *dbtest.DB, p Argon2Params, rev SessionRevoker) *Passwords {
	t.Helper()
	return NewPasswords(d.Pool, newTestHasher(t, p, DefaultPool), NewBreachCheck(nil), rev)
}

func TestSetAndVerifyPassword(t *testing.T) {
	d := dbtest.New(t)
	ctx := context.Background()
	acc, _ := create(t, d, "pw@example.com")
	rev := &countingRevoker{}
	pw := newPasswords(t, d, fastArgon2, rev)
	const secret = "tef bunna arat kilo"

	if err := pw.Set(ctx, acc.ID, secret, 0, system); err != nil {
		t.Fatal(err)
	}
	if rev.calls.Load() != 1 {
		t.Error("other sessions not revoked after a password change")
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
}

func TestSetPasswordPolicy(t *testing.T) {
	d := dbtest.New(t)
	ctx := context.Background()
	acc, _ := create(t, d, "policy@example.com")
	pw := newPasswords(t, d, fastArgon2, nil)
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
	pw := newPasswords(t, d, fastArgon2, nil)
	if err := pw.Set(ctx, acc.ID, "first passphrase", 8, system); err != nil {
		t.Fatal(err)
	}
	if err := pw.Change(ctx, acc.ID, "not the current", "second passphrase", 8, system); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("change with wrong current: %v", err)
	}
	if err := pw.Change(ctx, acc.ID, "first passphrase", "second passphrase", 8, system); err != nil {
		t.Fatal(err)
	}
	if ok, _ := pw.Verify(ctx, acc.ID, "first passphrase"); ok {
		t.Error("old password still works")
	}
	if ok, _ := pw.Verify(ctx, acc.ID, "second passphrase"); !ok {
		t.Error("new password does not work")
	}
}

func TestVerifyRehashesOldParameters(t *testing.T) {
	d := dbtest.New(t)
	ctx := context.Background()
	acc, _ := create(t, d, "rehash@example.com")
	old := newPasswords(t, d, fastArgon2, nil)
	if err := old.Set(ctx, acc.ID, "an older passphrase", 8, system); err != nil {
		t.Fatal(err)
	}
	current := newPasswords(t, d, DefaultArgon2, nil)
	if ok, err := current.Verify(ctx, acc.ID, "an older passphrase"); !ok || err != nil {
		t.Fatalf("verify: %v %v", ok, err)
	}
	_ = d.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		var hash string
		_ = tx.QueryRow(ctx, `SELECT hash FROM password_credentials WHERE account_id = $1`, acc.ID).Scan(&hash)
		if !strings.Contains(hash, "m=65536,t=3,p=1") {
			t.Errorf("hash not upgraded: %s", hash)
		}
		return nil
	})
	if ok, _ := current.Verify(ctx, acc.ID, "an older passphrase"); !ok {
		t.Error("password stopped working after the rehash")
	}
}
