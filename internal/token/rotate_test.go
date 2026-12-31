package token

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/platform/db/dbtest"
)

// TestRotate: the next key signs only once every verifier can have it, the old
// one stays published, and running instances follow.
func TestRotate(t *testing.T) {
	d := dbtest.New(t)
	ctx := context.Background()
	store := NewKeyStore(d.Pool, testKeyring(t))
	rotate := func() error {
		return d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
			return store.Rotate(ctx, tx, audit.Actor{Type: audit.ActorSystem})
		})
	}
	if _, err := store.EnsureActiveKey(ctx); err != nil {
		t.Fatal(err)
	}
	if err := rotate(); !errors.Is(err, ErrNextKeyTooNew) {
		t.Fatalf("without a next key: %v", err)
	}
	var wg sync.WaitGroup // several instances start at once
	for range 8 {
		wg.Go(func() {
			if err := store.EnsureNextKey(ctx); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	signer, err := NewRotatingSigner(ctx, store)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(signer.JWKS().Keys); n != 2 {
		t.Fatalf("%d published keys, want the active and the next", n)
	}
	first := signer.Current()
	if err := rotate(); !errors.Is(err, ErrNextKeyTooNew) {
		t.Fatalf("a key published just now signs: %v", err)
	}

	store.now = func() time.Time { return time.Now().Add(AnnounceWindow + time.Second) }
	// Two Platform Admins at once: whatever happens, one key is active after it.
	results := make(chan error, 2)
	for range 2 {
		wg.Go(func() { results <- rotate() })
	}
	wg.Wait()
	close(results)
	done := 0
	for err := range results {
		if err == nil {
			done++
		} else if !errors.Is(err, ErrNextKeyTooNew) {
			t.Error(err)
		}
	}
	if done == 0 {
		t.Fatal("no rotation")
	}
	if signer.KeyID() != first.KeyID() {
		t.Error("the signer changed before its reload")
	}
	if err := signer.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	if signer.KeyID() == first.KeyID() || Current(signer).KeyID() != signer.KeyID() || Current(first) != first {
		t.Error("the signer did not follow")
	}
	set, err := store.PublishedJWKS(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Key(first.KeyID())) != 1 || len(set.Key(signer.KeyID())) != 1 {
		t.Error("the old or the new key is not published")
	}
	if err := d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		keys, err := store.Keys(ctx, tx)
		if err != nil {
			return err
		}
		n := map[string]int{}
		for _, k := range keys {
			n[k.Status]++
			if (k.Status == "retired") == k.RetiredAt.IsZero() || (k.Status == "next") != k.ActivatedAt.IsZero() {
				t.Errorf("times of %+v", k)
			}
		}
		if n["active"] != 1 || n["next"] != 1 || n["retired"] != done {
			t.Errorf("keys = %v", n)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
