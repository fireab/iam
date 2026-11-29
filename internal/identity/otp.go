package identity

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"time"

	goredis "github.com/redis/go-redis/v9"

	"github.com/fireab/iam/internal/platform/crypto"
	"github.com/fireab/iam/internal/platform/redis"
)

// One-time code errors. ErrCodeInvalid covers wrong, expired and unknown
// codes alike, so a caller cannot tell them apart.
var (
	ErrCodeInvalid    = errors.New("identity: code is invalid or expired")
	ErrCodeLocked     = errors.New("identity: too many wrong codes; request a new code later")
	ErrResendTooSoon  = errors.New("identity: a code was sent recently; wait before asking again")
	ErrTooManyResends = errors.New("identity: too many codes requested; try again later")
)

// OTP limits (docs/08-security.md §2: 6 digits, hashed, 5 attempts, 5–15 min
// TTL, resend throttled).
const (
	otpDigits      = 6
	otpTTL         = 10 * time.Minute
	otpMaxAttempts = 5
	otpResendAfter = time.Minute
	otpMaxSends    = 5
)

// OTPs issues and checks email/SMS one-time codes. A code lives in Redis
// under redis.OTPKey(purpose, identifier) as a hash with the fields
//
//	h  HMAC-SHA256 of the code (never the code itself)
//	a  wrong attempts against the current code
//	s  codes sent while the entry lives
//	t  Unix time of the last send
//
// The HMAC key is derived from the master key, so a Redis dump does not let
// anyone recover a code by trying all 10^6 of them. Each send extends the
// entry's life to the TTL; the send counter and a lock outlive single codes,
// so asking for a new code never resets the lock or the throttle.
type OTPs struct {
	rdb *redis.Client
	key []byte
	now func() time.Time
}

// NewOTPs returns the code store.
func NewOTPs(rdb *redis.Client, keyring *crypto.Keyring) (*OTPs, error) {
	key, err := keyring.DeriveKey(crypto.PurposeOTP)
	if err != nil {
		return nil, err
	}
	return &OTPs{rdb: rdb, key: key, now: time.Now}, nil
}

// TTL is how long a new code stays valid.
func (o *OTPs) TTL() time.Duration { return otpTTL }

// Issue creates a new code for identifier (already normalised) and returns
// it for delivery; the previous code stops working. It refuses while the
// entry is locked or the resend throttle applies.
func (o *OTPs) Issue(ctx context.Context, purpose redis.OTPPurpose, identifier string) (string, error) {
	code, err := newCode()
	if err != nil {
		return "", err
	}
	key := redis.OTPKey(purpose, identifier)
	sum := o.mac(purpose, identifier, code)
	err = o.update(ctx, key, func(e otpEntry) (func(goredis.Pipeliner), error) {
		now := o.now()
		switch {
		case e.attempts >= otpMaxAttempts:
			return nil, ErrCodeLocked
		case e.exists && now.Sub(time.Unix(e.sentAt, 0)) < otpResendAfter:
			return nil, ErrResendTooSoon
		case e.sends >= otpMaxSends:
			return nil, ErrTooManyResends
		}
		return func(p goredis.Pipeliner) {
			p.HSet(ctx, key, "h", hex.EncodeToString(sum), "a", 0, "s", e.sends+1, "t", now.Unix())
			p.Expire(ctx, key, otpTTL)
		}, nil
	})
	if err != nil {
		return "", err
	}
	return code, nil
}

// Check consumes code if it is the current one. A wrong code counts an
// attempt; the fifth wrong attempt locks the entry until it expires.
func (o *OTPs) Check(ctx context.Context, purpose redis.OTPPurpose, identifier, code string) error {
	key := redis.OTPKey(purpose, identifier)
	sum := o.mac(purpose, identifier, code)
	var result error
	err := o.update(ctx, key, func(e otpEntry) (func(goredis.Pipeliner), error) {
		switch {
		case !e.exists || len(e.sum) == 0:
			return nil, ErrCodeInvalid
		case e.attempts >= otpMaxAttempts:
			return nil, ErrCodeLocked
		case hmac.Equal(e.sum, sum):
			// Single use: the entry goes, with its counters. The resend
			// throttle no longer matters once the code was right.
			return func(p goredis.Pipeliner) { p.Del(ctx, key) }, nil
		}
		result = ErrCodeInvalid
		if e.attempts+1 >= otpMaxAttempts {
			result = ErrCodeLocked
		}
		return func(p goredis.Pipeliner) {
			p.HIncrBy(ctx, key, "a", 1)
			// Keep the lock until the entry expires; a failed guess must not
			// extend it, so no EXPIRE here.
		}, nil
	})
	if err != nil {
		return err
	}
	return result
}

type otpEntry struct {
	exists   bool
	sum      []byte
	attempts int
	sends    int
	sentAt   int64
}

// update runs fn on the current entry and applies its writes atomically
// (WATCH/MULTI), retrying a few times if a concurrent request changed the
// entry in between. fn returns a refusal or the writes to apply.
func (o *OTPs) update(ctx context.Context, key string, fn func(otpEntry) (func(goredis.Pipeliner), error)) error {
	for range 5 {
		var refusal error
		err := o.rdb.Watch(ctx, func(tx *goredis.Tx) error {
			vals, err := tx.HGetAll(ctx, key).Result()
			if err != nil {
				return err
			}
			e := otpEntry{exists: len(vals) > 0}
			e.sum, _ = hex.DecodeString(vals["h"])
			e.attempts, _ = strconv.Atoi(vals["a"])
			e.sends, _ = strconv.Atoi(vals["s"])
			e.sentAt, _ = strconv.ParseInt(vals["t"], 10, 64)
			var writes func(goredis.Pipeliner)
			writes, refusal = fn(e)
			if refusal != nil || writes == nil {
				return nil
			}
			_, err = tx.TxPipelined(ctx, func(p goredis.Pipeliner) error { writes(p); return nil })
			return err
		}, key)
		if errors.Is(err, goredis.TxFailedErr) {
			continue // the entry changed under us; read it again
		}
		if err != nil {
			return fmt.Errorf("identity: otp store: %w", err)
		}
		return refusal
	}
	return errors.New("identity: otp store: too much contention")
}

// mac binds the code to its purpose and Identifier, so a code issued for one
// cannot be replayed against another even if the keys were swapped.
func (o *OTPs) mac(purpose redis.OTPPurpose, identifier, code string) []byte {
	m := hmac.New(sha256.New, o.key)
	for _, part := range []string{string(purpose), identifier, code} {
		m.Write([]byte(strconv.Itoa(len(part))))
		m.Write([]byte{':'})
		m.Write([]byte(part))
	}
	return m.Sum(nil)
}

// newCode returns a uniformly random, zero-padded 6-digit code.
func newCode() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		return "", fmt.Errorf("identity: random code: %w", err)
	}
	return fmt.Sprintf("%0*d", otpDigits, n.Int64()), nil
}
