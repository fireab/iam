package token

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/platform/db/dbgen"
)

const (
	// AnnounceWindow is how long a key is published before it signs. By then
	// every verifier has it: one may keep our JWKS for 5 minutes (docs/03),
	// and our own copies are up to 2 * JWKSTTL old.
	AnnounceWindow = 10 * time.Minute
	// SignerReload is how often a RotatingSigner looks for a new active key.
	SignerReload = time.Minute
)

// ErrNextKeyTooNew means the next key was published less than AnnounceWindow
// ago, so some verifiers may not have it yet.
var ErrNextKeyTooNew = errors.New("token: the next signing key was published too recently")

// KeyInfo is what can be told about a signing key.
type KeyInfo struct {
	KID, Alg    string
	Status      string    // next, active, retired or revoked
	ActivatedAt time.Time // zero: not yet
	RetiredAt   time.Time // zero: not yet
	CreatedAt   time.Time
}

// Keys lists every signing key, newest first. tx is platform-scoped.
func (s *KeyStore) Keys(ctx context.Context, tx pgx.Tx) ([]KeyInfo, error) {
	rows, err := dbgen.New(tx).ListSigningKeys(ctx)
	if err != nil {
		return nil, fmt.Errorf("token: list signing keys: %w", err)
	}
	out := make([]KeyInfo, len(rows))
	for i, r := range rows {
		out[i] = KeyInfo{KID: r.Kid, Alg: r.Alg, Status: string(r.Status),
			ActivatedAt: r.ActivatedAt.Time, RetiredAt: r.RetiredAt.Time, CreatedAt: r.CreatedAt.Time}
	}
	return out, nil
}

// EnsureNextKey makes sure a key is announced, so that Rotate has one to
// promote. Like EnsureActiveKey it is safe when several instances start.
func (s *KeyStore) EnsureNextKey(ctx context.Context) error {
	return s.pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		if err := lockKeys(ctx, q); err != nil {
			return err
		}
		if _, err := q.GetNextSigningKey(ctx); !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		return s.insertNext(ctx, q)
	})
}

// Rotate makes the next key sign, retires the active one, which stays in the
// JWKS for RetiredKeyWindow, and announces a new next key. Audited as
// signing_key.rotated. tx is platform-scoped. Running instances sign with the
// new key within SignerReload. ErrNextKeyTooNew.
func (s *KeyStore) Rotate(ctx context.Context, tx pgx.Tx, by audit.Actor) error {
	q := dbgen.New(tx)
	if err := lockKeys(ctx, q); err != nil {
		return err
	}
	next, err := q.GetNextSigningKey(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNextKeyTooNew // none is announced at all
	}
	if err != nil {
		return fmt.Errorf("token: read next signing key: %w", err)
	}
	if s.now().Sub(next.CreatedAt.Time) < AnnounceWindow {
		return ErrNextKeyTooNew
	}
	old, err := q.RetireActiveSigningKey(ctx)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("token: retire signing key: %w", err)
	}
	kid, err := q.PromoteNextSigningKey(ctx)
	if err != nil {
		return fmt.Errorf("token: promote signing key: %w", err)
	}
	if err := s.insertNext(ctx, q); err != nil {
		return err
	}
	if _, err := audit.AppendBy(ctx, tx, by, audit.Event{
		Action: "signing_key.rotated", TargetType: "signing_key", Result: audit.Success,
		Details: map[string]any{"kid": kid, "retired_kid": old},
	}); err != nil {
		return fmt.Errorf("token: %w", err)
	}
	return nil
}

func (s *KeyStore) insertNext(ctx context.Context, q *dbgen.Queries) error {
	params, err := s.newKey(dbgen.KeyStatusNext)
	if err != nil {
		return err
	}
	if err := q.InsertSigningKey(ctx, params); err != nil {
		return fmt.Errorf("insert next signing key: %w", err)
	}
	return nil
}

func lockKeys(ctx context.Context, q *dbgen.Queries) error {
	if err := q.AdvisoryXactLock(ctx, dbgen.AdvisoryXactLockParams{Namespace: db.LockNamespace, Key: db.LockSigningKeys}); err != nil {
		return fmt.Errorf("lock signing keys: %w", err)
	}
	return nil
}

// RotatingSigner is a Signer that follows rotations: Run reloads the active
// key. Whoever needs more than one answer from it takes Current first, since
// the key can change between two calls.
type RotatingSigner struct {
	store *KeyStore
	cur   atomic.Pointer[Signer]
}

// NewRotatingSigner loads the active key.
func NewRotatingSigner(ctx context.Context, store *KeyStore) (*RotatingSigner, error) {
	r := &RotatingSigner{store: store}
	return r, r.Reload(ctx)
}

// Reload reads the active key again. On an error the signer keeps its key.
func (r *RotatingSigner) Reload(ctx context.Context) error {
	s, err := r.store.LoadSigner(ctx)
	if err != nil {
		return err
	}
	if old := r.cur.Swap(&s); old != nil && (*old).KeyID() != s.KeyID() {
		slog.InfoContext(ctx, "signing key changed", "kid", s.KeyID(), "previous_kid", (*old).KeyID())
	}
	return nil
}

// Run reloads the key every SignerReload until ctx ends.
func (r *RotatingSigner) Run(ctx context.Context) {
	t := time.NewTicker(SignerReload)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := r.Reload(ctx); err != nil && ctx.Err() == nil {
				slog.WarnContext(ctx, "signing key reload failed; keeping the current key", "err", err)
			}
		}
	}
}

// Current is the Signer of the key that is active now; it does not change.
func (r *RotatingSigner) Current() Signer { return *r.cur.Load() }

// Sign implements Signer.
func (r *RotatingSigner) Sign(ctx context.Context, payload []byte) (string, error) {
	return r.Current().Sign(ctx, payload)
}

// SignPayload implements Signer.
func (r *RotatingSigner) SignPayload(ctx context.Context, in []byte) ([]byte, error) {
	return r.Current().SignPayload(ctx, in)
}

// Algorithm implements Signer.
func (r *RotatingSigner) Algorithm() jose.SignatureAlgorithm { return r.Current().Algorithm() }

// PublicKey implements Signer.
func (r *RotatingSigner) PublicKey() jose.JSONWebKey { return r.Current().PublicKey() }

// KeyID implements Signer.
func (r *RotatingSigner) KeyID() string { return r.Current().KeyID() }

// JWKS implements Signer.
func (r *RotatingSigner) JWKS() jose.JSONWebKeySet { return r.Current().JWKS() }

// Current returns the one-key Signer behind s, so that the kid and the
// signature of a token come from the same key.
func Current(s Signer) Signer {
	if r, ok := s.(*RotatingSigner); ok {
		return r.Current()
	}
	return s
}
