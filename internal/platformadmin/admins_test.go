package platformadmin

import (
	"context"
	"errors"
	"strings"
	"sync"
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
)

const origin, rpID = "https://iam.example.com", "iam.example.com"

func TestValidReason(t *testing.T) {
	for in, want := range map[string]string{"  why ": "why", "ጥያቄ": "ጥያቄ", strings.Repeat("ጥ", MaxReason): strings.Repeat("ጥ", MaxReason)} {
		if got, ok := ValidReason(in); !ok || got != want {
			t.Errorf("ValidReason(%.20q) = %.20q %v", in, got, ok)
		}
	}
	for _, in := range []string{"", " \t ", "a\nb", "a\x7fb", "\xff", strings.Repeat("x", MaxReason+1)} {
		if _, ok := ValidReason(in); ok {
			t.Errorf("ValidReason(%.20q) accepts it", in)
		}
	}
}

func newService(t *testing.T) *Service {
	t.Helper()
	rdb, err := redis.Open(config.Secret(testenv.Get(t, "IAM_TEST_REDIS_URL")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rdb.Close() })
	d := dbtest.New(t)
	passkeys, err := mfa.NewPasskeys(d.Pool, rdb, mfa.PasskeyConfig{RPID: rpID, Origin: origin, Name: "Test"})
	if err != nil {
		t.Fatal(err)
	}
	return New(Deps{Pool: d.Pool, Redis: rdb, Sessions: session.NewStore(d.Pool, rdb), Passkeys: passkeys})
}

// account creates an active Account, with a passkey if asked.
func (s *Service) account(t *testing.T, email string, passkey bool) uuid.UUID {
	t.Helper()
	ctx := t.Context()
	system := audit.Actor{Type: audit.ActorSystem}
	var id uuid.UUID
	if err := s.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		acc, _, err := identity.CreateAccount(ctx, tx, identity.NewAccount{Email: email, Status: identity.StatusActive}, system)
		id = acc.ID
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if passkey {
		o, err := s.Passkeys.BeginEnroll(ctx, id, email, "test")
		if err != nil {
			t.Fatal(err)
		}
		answer := mfa.Answer{Request: "test", ID: o.ID, JSON: passkeytest.New(origin, rpID).Create(t, o.PublicKey)}
		if _, err := s.Passkeys.EnrollFirst(ctx, id, answer, "Key", system, func(context.Context, pgx.Tx) error { return nil }); err != nil {
			t.Fatal(err)
		}
	}
	return id
}

func callerFor(id uuid.UUID) Caller {
	return Caller{AccountID: id, AuthTime: time.Now(), Actor: audit.Actor{Type: audit.ActorPlatformAdmin, ID: &id, Reason: "test"}}
}

// TestLastAdmin: two Platform Admins who remove each other at the same moment
// do not lock everybody out, and one without a passkey does not count.
func TestLastAdmin(t *testing.T) {
	s := newService(t)
	ctx := t.Context()
	a, b := s.account(t, "a@example.com", true), s.account(t, "b@example.com", true)
	bare := s.account(t, "bare@example.com", false)
	if err := s.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		for _, id := range []uuid.UUID{a, b, bare} {
			if _, err := grant(ctx, tx, id, nil, audit.Actor{Type: audit.ActorSystem}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var errA, errB error
	var wg sync.WaitGroup
	wg.Go(func() { errA = s.RevokeAdmin(ctx, callerFor(a), b) })
	wg.Go(func() { errB = s.RevokeAdmin(ctx, callerFor(b), a) })
	wg.Wait()
	if (errA == nil) == (errB == nil) || !errors.Is(errors.Join(errA, errB), ErrLastAdmin) {
		t.Errorf("removals = %v and %v, want one of them ErrLastAdmin", errA, errB)
	}
}

// TestNothingWithoutAReason: the service refuses what the pages and the API
// must never let through.
func TestNothingWithoutAReason(t *testing.T) {
	s := newService(t)
	ctx := t.Context()
	id := s.account(t, "a@example.com", true)
	c := callerFor(id)
	c.Actor.Reason = ""
	for name, err := range map[string]error{
		"RevokeAdmin": s.RevokeAdmin(ctx, c, id),
		"GrantAdmin":  func() error { _, err := s.GrantAdmin(ctx, c, id); return err }(),
		"Admins":      func() error { _, err := s.Admins(ctx, c, uuid.Nil, 1); return err }(),
		"AddMember":   func() error { _, err := s.AddMember(ctx, c, DirectMember{}); return err }(),
		"SignIn": s.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
			_, _, err := s.SignIn(ctx, tx, mfa.Passkey{AccountID: id}, c.Actor)
			return err
		}),
	} {
		if !errors.Is(err, session.ErrReasonRequired) {
			t.Errorf("%s = %v", name, err)
		}
	}
	c = callerFor(id)
	c.AuthTime = time.Now().Add(-RecentSignIn - time.Second)
	if _, err := s.GrantAdmin(ctx, c, id); !errors.Is(err, ErrReauthenticate) {
		t.Errorf("an old sign-in = %v", err)
	}
}

// TestBootstrap: the link is for the first Platform Admin only, and a new one
// can be made until somebody has a passkey.
func TestBootstrap(t *testing.T) {
	s := newService(t)
	ctx := t.Context()
	first, err := s.Bootstrap(ctx, "root@example.com")
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.Bootstrap(ctx, "root@example.com")
	if err != nil || second == first {
		t.Fatalf("again = %v", err)
	}
	if _, err := s.Setup(ctx, second); err != nil {
		t.Error(err)
	}
	if _, err := s.Setup(ctx, "nope"); !errors.Is(err, ErrNotAdmin) {
		t.Errorf("an unknown link = %v", err)
	}
	other := s.account(t, "other@example.com", true)
	if err := s.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		_, err := grant(ctx, tx, other, nil, audit.Actor{Type: audit.ActorSystem})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, link := range []string{first, second} {
		if _, err := s.Setup(ctx, link); !errors.Is(err, ErrNotAdmin) {
			t.Errorf("a link once somebody can open the console = %v", err)
		}
	}
	if _, err := s.Bootstrap(ctx, "root@example.com"); !errors.Is(err, ErrBootstrapped) {
		t.Errorf("bootstrap = %v", err)
	}
}
