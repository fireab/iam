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

// OTP limits (docs/08-security.md §2: 5 wrong attempts then locked, resend
// throttled).
const (
	otpMaxAttempts = 5
	otpResendAfter = time.Minute
	otpMaxSends    = 5
)

// OTPs issues and checks email/SMS one-time codes. An entry lives in Redis
// under redis.OTPKey(purpose, pseudonym of the Identifier) as a hash:
//
//	h  HMAC-SHA256 of the current code (never the code itself)
//	a  wrong attempts while the entry lives, across resends
//	s  codes sent while the entry lives
//	t  Unix time of the last send
//
// Both HMAC keys are derived from the master key, so a Redis dump reveals
// neither the codes (10^6 or 10^8 candidates are easy to try against a plain hash)
// nor which Identifiers have entries. Each send extends the entry to
// its TTL; wrong attempts do not. The counters belong to the entry, not
// the code, so asking for a new code never buys more guesses: after five
// wrong attempts the entry is locked until it expires.
type OTPs struct {
	rdb     *redis.Client
	codeKey []byte
	idKey   []byte
	now     func() time.Time
}

// NewOTPs returns the code store.
func NewOTPs(rdb *redis.Client, keyring *crypto.Keyring) (*OTPs, error) {
	codeKey, err := keyring.DeriveKey(crypto.PurposeOTPCode)
	if err != nil {
		return nil, err
	}
	idKey, err := keyring.DeriveKey(crypto.PurposeOTPIdentifier)
	if err != nil {
		return nil, err
	}
	return &OTPs{rdb: rdb, codeKey: codeKey, idKey: idKey, now: time.Now}, nil
}

// TTL is how long a new code stays valid.
func (o *OTPs) TTL(purpose redis.OTPPurpose) time.Duration {
	return formatOf(purpose).ttl
}

// codeFormat is how long a purpose's codes are and work.
type codeFormat struct {
	digits int
	ttl    time.Duration
}

// formatOf: a password reset code alone replaces the password and anyone
// can ask for one, so it is harder to guess.
func formatOf(purpose redis.OTPPurpose) codeFormat {
	if purpose == redis.OTPRecovery {
		return codeFormat{digits: 8, ttl: redis.RecoveryTTL}
	}
	return codeFormat{digits: 6, ttl: redis.OTPTTL}
}

// Issue creates a new code for identifier (already normalised) and returns
// it for delivery; the previous code stops working. It refuses while the
// entry is locked or the resend throttle applies.
func (o *OTPs) Issue(ctx context.Context, purpose redis.OTPPurpose, identifier string) (string, error) {
	code, err := newCode(formatOf(purpose).digits)
	if err != nil {
		return "", err
	}
	if err := o.send(ctx, purpose, identifier, o.mac(purpose, identifier, code)); err != nil {
		return "", err
	}
	return code, nil
}

// Throttle applies the same limits and records a send as Issue does, but
// stores no code. Callers use it for Identifiers that get no code (unknown
// or already verified), so throttling and locking behave the same whether or
// not an Account exists (docs/08 §5).
func (o *OTPs) Throttle(ctx context.Context, purpose redis.OTPPurpose, identifier string) error {
	return o.send(ctx, purpose, identifier, nil)
}

// Withdraw drops a code that could not be delivered and lets a new one be
// asked for at once. The counters stay.
func (o *OTPs) Withdraw(ctx context.Context, purpose redis.OTPPurpose, identifier string) error {
	key := o.key(purpose, identifier)
	return o.update(ctx, key, func(e otpEntry) (func(goredis.Pipeliner), error) {
		if !e.exists {
			return nil, nil
		}
		return func(p goredis.Pipeliner) { p.HSet(ctx, key, "h", "", "t", 0) }, nil
	})
}

func (o *OTPs) send(ctx context.Context, purpose redis.OTPPurpose, identifier string, sum []byte) error {
	key := o.key(purpose, identifier)
	return o.update(ctx, key, func(e otpEntry) (func(goredis.Pipeliner), error) {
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
			p.HSet(ctx, key, "h", hex.EncodeToString(sum), "s", e.sends+1, "t", now.Unix())
			p.Expire(ctx, key, o.TTL(purpose))
		}, nil
	})
}

// Check consumes code if it is the current one. A wrong code counts an
// attempt, also on an entry that holds no code (see Throttle); the fifth
// wrong attempt locks the entry until it expires.
func (o *OTPs) Check(ctx context.Context, purpose redis.OTPPurpose, identifier, code string) error {
	key := o.key(purpose, identifier)
	sum := o.mac(purpose, identifier, code)
	var result error
	err := o.update(ctx, key, func(e otpEntry) (func(goredis.Pipeliner), error) {
		switch {
		case !e.exists:
			return nil, ErrCodeInvalid
		case e.attempts >= otpMaxAttempts:
			return nil, ErrCodeLocked
		case len(e.sum) > 0 && hmac.Equal(e.sum, sum):
			// Single use: the entry goes, with its counters.
			return func(p goredis.Pipeliner) { p.Del(ctx, key) }, nil
		}
		result = ErrCodeInvalid
		if e.attempts+1 >= otpMaxAttempts {
			result = ErrCodeLocked
		}
		// No EXPIRE: a wrong guess must not extend the entry or its lock.
		return func(p goredis.Pipeliner) { p.HIncrBy(ctx, key, "a", 1) }, nil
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
// entry in between. fn returns the writes to apply or a refusal.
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

// key is the entry's Redis key: the Identifier appears only as an HMAC.
func (o *OTPs) key(purpose redis.OTPPurpose, identifier string) string {
	return redis.OTPKey(purpose, o.pseudonym(identifier))
}

func (o *OTPs) pseudonym(identifier string) []byte {
	m := hmac.New(sha256.New, o.idKey)
	m.Write([]byte(identifier))
	return m.Sum(nil)
}

// Pseudonym is the keyed hash that stands for an Identifier in Redis.
func (o *OTPs) Pseudonym(identifier string) string {
	return hex.EncodeToString(o.pseudonym(identifier))
}

// mac binds the code to its purpose and Identifier, so a code issued for one
// cannot be replayed against another even if entries were swapped.
func (o *OTPs) mac(purpose redis.OTPPurpose, identifier, code string) []byte {
	m := hmac.New(sha256.New, o.codeKey)
	for _, part := range []string{string(purpose), identifier, code} {
		m.Write([]byte(strconv.Itoa(len(part))))
		m.Write([]byte{':'})
		m.Write([]byte(part))
	}
	return m.Sum(nil)
}

// newCode returns a uniformly random, zero-padded code of length digits.
func newCode(length int) (string, error) {
	limit := new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(length)), nil)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return "", fmt.Errorf("identity: random code: %w", err)
	}
	return fmt.Sprintf("%0*d", length, n.Int64()), nil
}
