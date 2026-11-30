package identity

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// fastArgon2 keeps unit tests quick; production uses DefaultArgon2.
var fastArgon2 = Argon2Params{Memory: 8 * 1024, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32}

func newTestHasher(t *testing.T, p Argon2Params, pool PoolConfig) *Hasher {
	t.Helper()
	h, err := NewHasher(p, pool)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestHashFormatAndVerify(t *testing.T) {
	h := newTestHasher(t, DefaultArgon2, DefaultPool)
	ctx := context.Background()
	phc, err := h.Hash(ctx, "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	// docs/08 §2: argon2id, m=64 MiB, t=3, p=1.
	if !strings.HasPrefix(phc, "$argon2id$v=19$m=65536,t=3,p=1$") || strings.Contains(phc, "horse") {
		t.Fatalf("phc = %s", phc)
	}
	if again, _ := h.Hash(ctx, "correct horse battery staple"); again == phc {
		t.Fatal("same hash twice: salt is not random")
	}
	if ok, rehash, err := h.Verify(ctx, phc, "correct horse battery staple"); !ok || rehash || err != nil {
		t.Fatalf("verify right = %v %v %v", ok, rehash, err)
	}
	if ok, _, err := h.Verify(ctx, phc, "correct horse battery stapl"); ok || err != nil {
		t.Fatalf("verify wrong = %v %v", ok, err)
	}
	// A hash made with older parameters verifies and asks for a rehash.
	old := newTestHasher(t, fastArgon2, DefaultPool)
	oldPHC, _ := old.Hash(ctx, "pw-from-before")
	if ok, rehash, err := h.Verify(ctx, oldPHC, "pw-from-before"); !ok || !rehash || err != nil {
		t.Fatalf("verify old params = %v %v %v", ok, rehash, err)
	}
}

func TestMalformedHashesRefused(t *testing.T) {
	h := newTestHasher(t, fastArgon2, DefaultPool)
	for _, phc := range []string{
		"", "plain", "$argon2i$v=19$m=8192,t=1,p=1$c2FsdHNhbHRzYWx0$a2V5a2V5a2V5a2V5a2V5a2V5",
		"$argon2id$v=16$m=8192,t=1,p=1$c2FsdHNhbHRzYWx0$a2V5a2V5a2V5a2V5a2V5a2V5",
		"$argon2id$v=19$m=99999999,t=1,p=1$c2FsdHNhbHRzYWx0$a2V5a2V5a2V5a2V5a2V5a2V5", // 95 GiB
		"$argon2id$v=19$m=8192,t=1000,p=1$c2FsdHNhbHRzYWx0$a2V5a2V5a2V5a2V5a2V5a2V5",
		"$argon2id$v=19$m=8192,t=1,p=0$c2FsdHNhbHRzYWx0$a2V5a2V5a2V5a2V5a2V5a2V5",
		"$argon2id$v=19$m=8192,t=1,p=1$!!!$a2V5a2V5a2V5a2V5a2V5a2V5",
	} {
		if ok, _, err := h.Verify(context.Background(), phc, "x"); ok || !errors.Is(err, errBadHash) {
			t.Errorf("%q: ok=%v err=%v", phc, ok, err)
		}
	}
}

func TestPoolNeverExceedsWorkers(t *testing.T) {
	h := newTestHasher(t, fastArgon2, PoolConfig{Workers: 2, Queue: 100, Wait: 30 * time.Second})
	var wg sync.WaitGroup
	stop := make(chan struct{})
	result := make(chan int)
	go func() {
		seen := 0
		for {
			select {
			case <-stop:
				result <- seen
				return
			default:
				seen = max(seen, len(h.slots))
			}
		}
	}()
	for range 40 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := h.Hash(context.Background(), "password-flood"); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	close(stop)
	if maxSeen := <-result; maxSeen > 2 {
		t.Fatalf("%d hashes ran at once with 2 workers", maxSeen)
	}
}

func TestPoolRefusesWhenFull(t *testing.T) {
	// One worker, no queue: while it is busy, the next request is refused
	// at once.
	h := newTestHasher(t, DefaultArgon2, PoolConfig{Workers: 1, Queue: 0, Wait: time.Second})
	started := make(chan struct{})
	done := make(chan struct{})
	go func() {
		close(started)
		_, _ = h.Hash(context.Background(), "first-request")
		close(done)
	}()
	<-started
	time.Sleep(10 * time.Millisecond) // let it take the worker
	start := time.Now()
	if _, err := h.Hash(context.Background(), "second-request"); !errors.Is(err, ErrHasherBusy) {
		t.Fatalf("second request: %v, want ErrHasherBusy", err)
	}
	if time.Since(start) > 20*time.Millisecond {
		t.Errorf("refusal took %v; it must not wait", time.Since(start))
	}
	<-done

	// A queued request gives up after the wait.
	h2 := newTestHasher(t, DefaultArgon2, PoolConfig{Workers: 1, Queue: 4, Wait: 5 * time.Millisecond})
	go func() { _, _ = h2.Hash(context.Background(), "holds-the-worker") }()
	time.Sleep(10 * time.Millisecond)
	if _, err := h2.Hash(context.Background(), "waits-too-long"); !errors.Is(err, ErrHasherBusy) {
		t.Fatalf("queued request: %v, want ErrHasherBusy after the wait", err)
	}
}

func TestDummyVerifyTakesAsLongAsReal(t *testing.T) {
	h := newTestHasher(t, DefaultArgon2, DefaultPool)
	ctx := context.Background()
	phc, _ := h.Hash(ctx, "a real password")
	timeIt := func(f func()) time.Duration {
		var total time.Duration
		for range 5 {
			s := time.Now()
			f()
			total += time.Since(s)
		}
		return total / 5
	}
	realDur := timeIt(func() { _, _, _ = h.Verify(ctx, phc, "a wrong password") })
	dummy := timeIt(func() { _ = h.VerifyDummy(ctx, "a wrong password") })
	t.Logf("verify %v, dummy %v", realDur, dummy)
	if ratio := float64(dummy) / float64(realDur); ratio < 0.7 || ratio > 1.4 {
		t.Errorf("dummy verify %v vs real %v: timing differs (ratio %.2f)", dummy, realDur, ratio)
	}
	// docs/08 §2: about 50–100 ms per verify (tuned per deployment).
	if realDur < 20*time.Millisecond || realDur > 500*time.Millisecond {
		t.Errorf("verify takes %v, far from the 50–100 ms target", realDur)
	}
}

// TestFloodLeavesCPUForTokens: a burst of logins saturates only the pool's
// workers, so other work (here an ES256 signature, what the token endpoint
// does) keeps its latency.
func TestFloodLeavesCPUForTokens(t *testing.T) {
	if testing.Short() {
		t.Skip("timing test")
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	digest := sha256.Sum256([]byte("token"))
	p95 := func() time.Duration {
		var d []time.Duration
		for range 200 {
			s := time.Now()
			_, _, _ = ecdsa.Sign(rand.Reader, key, digest[:])
			d = append(d, time.Since(s))
		}
		slices.Sort(d)
		return d[189]
	}
	baseline := p95()

	h := newTestHasher(t, DefaultArgon2, DefaultPool)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for range 200 { // 200 logins at once (docs/02 §6 peak: 200/s)
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = h.VerifyDummy(ctx, "flood")
		}()
	}
	time.Sleep(50 * time.Millisecond)
	underFlood := p95()
	cancel()
	wg.Wait()
	t.Logf("ES256 sign p95: %v idle, %v during a login flood", baseline, underFlood)
	if underFlood > 5*baseline+2*time.Millisecond {
		t.Errorf("signing p95 rose from %v to %v during the flood", baseline, underFlood)
	}
}
