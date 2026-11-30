package identity

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/crypto/argon2"
)

// ErrHasherBusy is returned when the hashing pool's queue is full or a
// request waited too long for a worker. Login handlers answer "try again".
var ErrHasherBusy = errors.New("identity: password hashing is busy, try again")

// errBadHash is returned for a stored hash that is not a PHC string we
// produce.
var errBadHash = errors.New("identity: stored password hash is malformed")

// Argon2Params are argon2id parameters (docs/08-security.md §2).
type Argon2Params struct {
	Memory  uint32 // KiB
	Time    uint32 // iterations
	Threads uint8
	SaltLen uint32
	KeyLen  uint32
}

// DefaultArgon2 is docs/08 §2: m = 64 MiB, t = 3, p = 1 (about 75–105 ms
// on current hardware; tune per deployment).
var DefaultArgon2 = Argon2Params{Memory: 64 * 1024, Time: 3, Threads: 1, SaltLen: 16, KeyLen: 32}

// PoolConfig bounds the hashing work (docs/02 §6): at most Workers hashes
// run at once (each holds Memory KiB), at most Queue requests wait, each for
// at most Wait.
type PoolConfig struct {
	Workers int
	Queue   int
	Wait    time.Duration
}

// DefaultPool keeps hashing to a few cores, so a burst of logins leaves the
// rest of the CPU to the token endpoint. 4 × 64 MiB = 256 MiB of memory.
var DefaultPool = PoolConfig{Workers: 4, Queue: 256, Wait: 2 * time.Second}

// Hasher hashes and verifies passwords with argon2id on a bounded pool.
type Hasher struct {
	params  Argon2Params
	slots   chan struct{} // one token per worker
	waiting chan struct{} // one token per queued request
	wait    time.Duration
	dummy   string // a real hash of a random value, for unknown Accounts

	queueDepth prometheus.Gauge
	busy       prometheus.Counter
	duration   prometheus.Histogram

	// testHook, when set, runs while a worker slot is held (tests only).
	testHook func()
}

// NewHasher returns a Hasher. It computes one hash at start (the dummy for
// unknown Accounts), so a bad configuration fails at startup.
func NewHasher(params Argon2Params, pool PoolConfig) (*Hasher, error) {
	if params.Memory < 8*1024 || params.Time < 1 || params.Threads < 1 || params.SaltLen < 16 || params.KeyLen < 16 {
		return nil, errors.New("identity: argon2id parameters below the minimum (8 MiB, t=1, p=1, 16-byte salt and key)")
	}
	if pool.Workers < 1 || pool.Queue < 0 || pool.Wait <= 0 {
		return nil, errors.New("identity: argon2 pool needs at least one worker and a positive wait")
	}
	h := &Hasher{
		params:  params,
		slots:   make(chan struct{}, pool.Workers),
		waiting: make(chan struct{}, pool.Workers+pool.Queue),
		wait:    pool.Wait,
		queueDepth: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "iam_argon2_queue_depth",
			Help: "Password hashing requests waiting for a worker.",
		}),
		busy: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "iam_argon2_busy_total",
			Help: "Password hashing requests refused because the pool was full or the wait ran out.",
		}),
		duration: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "iam_argon2_duration_seconds",
			Help:    "Time to compute one argon2id hash, excluding the queue.",
			Buckets: []float64{0.025, 0.05, 0.075, 0.1, 0.15, 0.2, 0.3, 0.5, 1},
		}),
	}
	random := make([]byte, 32)
	_, _ = rand.Read(random)
	dummy, err := h.Hash(context.Background(), string(random))
	if err != nil {
		return nil, err
	}
	h.dummy = dummy
	return h, nil
}

// Collectors returns the hasher's metrics.
func (h *Hasher) Collectors() []prometheus.Collector {
	return []prometheus.Collector{h.queueDepth, h.busy, h.duration}
}

// Hash returns the PHC string of password under the current parameters:
// $argon2id$v=19$m=65536,t=3,p=1$<salt>$<key> (base64 without padding).
func (h *Hasher) Hash(ctx context.Context, password string) (string, error) {
	salt := make([]byte, h.params.SaltLen)
	_, _ = rand.Read(salt)
	key, err := h.compute(ctx, password, salt, h.params)
	if err != nil {
		return "", err
	}
	return encodePHC(h.params, salt, key), nil
}

// Verify reports whether password matches the PHC string. needsRehash is
// true when the hash was made with other parameters than the current ones;
// the caller then stores a fresh Hash.
func (h *Hasher) Verify(ctx context.Context, phc, password string) (ok, needsRehash bool, err error) {
	p, salt, want, err := h.decodePHC(phc)
	if err != nil {
		return false, false, err
	}
	got, err := h.compute(ctx, password, salt, p)
	if err != nil {
		return false, false, err
	}
	ok = subtle.ConstantTimeCompare(got, want) == 1
	return ok, ok && p != h.params, nil
}

// maxStoredFactor bounds what a stored hash may ask for, relative to the
// current parameters, so a tampered row cannot make one verify use far more
// memory or time than the pool was sized for.
const maxStoredFactor = 4

// VerifyDummy does the work of a Verify that fails, for an Account that does
// not exist or has no password: a login takes the same time either way
// (docs/08 §5).
func (h *Hasher) VerifyDummy(ctx context.Context, password string) error {
	_, _, err := h.Verify(ctx, h.dummy, password)
	return err
}

// compute runs argon2id on a pool worker. It waits for a worker at most
// h.wait (and never past ctx); with the queue full it refuses at once.
func (h *Hasher) compute(ctx context.Context, password string, salt []byte, p Argon2Params) ([]byte, error) {
	select {
	case h.waiting <- struct{}{}:
	default:
		h.busy.Inc()
		return nil, ErrHasherBusy
	}
	defer func() { <-h.waiting }()

	h.queueDepth.Inc()
	timer := time.NewTimer(h.wait)
	defer timer.Stop()
	select {
	case h.slots <- struct{}{}:
		h.queueDepth.Dec()
	case <-timer.C:
		h.queueDepth.Dec()
		h.busy.Inc()
		return nil, ErrHasherBusy
	case <-ctx.Done():
		h.queueDepth.Dec()
		return nil, ctx.Err()
	}
	defer func() { <-h.slots }()
	// select picks at random among ready cases: a request cancelled while
	// a slot was free must still not hash.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if h.testHook != nil {
		h.testHook()
	}

	start := time.Now()
	key := argon2.IDKey([]byte(password), salt, p.Time, p.Memory, p.Threads, p.KeyLen)
	h.duration.Observe(time.Since(start).Seconds())
	return key, nil
}

var b64 = base64.RawStdEncoding

func encodePHC(p Argon2Params, salt, key []byte) string {
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, p.Memory, p.Time, p.Threads, b64.EncodeToString(salt), b64.EncodeToString(key))
}

// decodePHC parses a PHC string we produce, strictly, and refuses
// parameters beyond maxStoredFactor times the current ones.
func (h *Hasher) decodePHC(phc string) (Argon2Params, []byte, []byte, error) {
	parts := strings.Split(phc, "$")
	// "", "argon2id", "v=19", "m=..,t=..,p=..", salt, key
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v="+strconv.Itoa(argon2.Version) {
		return Argon2Params{}, nil, nil, errBadHash
	}
	fields := strings.Split(parts[3], ",")
	if len(fields) != 3 {
		return Argon2Params{}, nil, nil, errBadHash
	}
	var vals [3]uint64
	for i, name := range []string{"m=", "t=", "p="} {
		v, ok := strings.CutPrefix(fields[i], name)
		n, err := strconv.ParseUint(v, 10, 32)
		if !ok || err != nil || n == 0 {
			return Argon2Params{}, nil, nil, errBadHash
		}
		vals[i] = n
	}
	salt, err1 := b64.DecodeString(parts[4])
	key, err2 := b64.DecodeString(parts[5])
	if err1 != nil || err2 != nil || len(salt) < 8 || len(salt) > 64 || len(key) < 16 || len(key) > 64 ||
		vals[0] > maxStoredFactor*uint64(h.params.Memory) ||
		vals[1] > maxStoredFactor*uint64(h.params.Time) ||
		vals[2] > maxStoredFactor {
		return Argon2Params{}, nil, nil, errBadHash
	}
	p := Argon2Params{
		Memory: uint32(vals[0]), Time: uint32(vals[1]), Threads: uint8(vals[2]), // #nosec G115 -- bounded above
		SaltLen: uint32(len(salt)), KeyLen: uint32(len(key)), // #nosec G115 -- at most 64
	}
	return p, salt, key, nil
}
