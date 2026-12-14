package session_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/platform/config"
	"github.com/fireab/iam/internal/platform/db/dbtest"
	"github.com/fireab/iam/internal/platform/redis"
	"github.com/fireab/iam/internal/platform/testenv"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/token"
)

func TestAddFactorRaisesACR(t *testing.T) {
	d := dbtest.New(t)
	rdb, err := redis.Open(config.Secret(testenv.Get(t, "IAM_TEST_REDIS_URL")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rdb.Close() })
	ctx := context.Background()
	store := session.NewStore(d.Pool, rdb)
	account := uuid.Must(uuid.NewV7())
	authTime := time.Now().Add(-time.Minute).Truncate(time.Microsecond)
	var sess session.Session
	var tok string
	err = d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO accounts (id, status) VALUES ($1, 'active')`, account); err != nil {
			return err
		}
		sess, tok, err = store.Create(ctx, tx, session.New{AccountID: account, AuthTime: authTime, AMR: []string{"pwd"}, ACR: token.ACRPassword})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	store.Cache(ctx, tok, sess)

	for range 2 { // the second time changes nothing
		got, err := store.AddFactor(ctx, tok, account, token.AMRTOTP)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got.AMR, []string{"pwd", "otp"}) || got.ACR != token.ACRMFA || !got.AuthTime.Equal(authTime) {
			t.Fatalf("after otp: amr %v acr %s auth_time %v (was %v)", got.AMR, got.ACR, got.AuthTime, authTime)
		}
	}
	// The cached copy is the new one.
	if got, err := store.Lookup(ctx, tok); err != nil || got.ACR != token.ACRMFA {
		t.Errorf("lookup after AddFactor: acr %q, %v", got.ACR, err)
	}
	if _, err := store.AddFactor(ctx, "not-a-session", account, token.AMRTOTP); !errors.Is(err, session.ErrNotFound) {
		t.Errorf("unknown token: %v, want ErrNotFound", err)
	}
	if _, err := store.AddFactor(ctx, tok, uuid.Must(uuid.NewV7()), token.AMRTOTP); !errors.Is(err, session.ErrNotFound) {
		t.Errorf("another Account: %v, want ErrNotFound", err)
	}
	if _, err := store.AddFactor(ctx, tok, account, "mfa"); !errors.Is(err, session.ErrUnknownMethod) {
		t.Errorf("unknown method: %v, want ErrUnknownMethod", err)
	}

	// Concurrent factors build on each other: acr ends at the strongest.
	var wg sync.WaitGroup
	for _, m := range []string{token.AMRHardwareKey, token.AMRRecoveryCode, token.AMRSMS} {
		wg.Go(func() {
			if _, err := store.AddFactor(ctx, tok, account, m); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	got, err := store.Lookup(ctx, tok)
	if err != nil || len(got.AMR) != 5 || got.ACR != token.ACRPhishingResistant {
		t.Errorf("after concurrent factors: amr %v acr %s (%v)", got.AMR, got.ACR, err)
	}
}
