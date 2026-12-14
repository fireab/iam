// Package mfa owns second factors of the global Account (ADR 0002): TOTP
// and recovery codes (docs/04 F13, docs/08 §2). Passkeys follow in their
// own ticket. Step-up (docs/06 §4) asks this package to verify a factor and
// records the result on the IAM Session (session.Store.AddFactor).
package mfa

import (
	"crypto/hmac"
	"crypto/sha1" // #nosec G505 -- RFC 6238 TOTP: HMAC-SHA1 is what authenticator apps implement; not used for collision resistance
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// TOTP parameters (RFC 6238 defaults, which every authenticator app reads
// from the otpauth URI): HMAC-SHA1, 6 digits, 30 s steps, a 160-bit seed.
const (
	totpDigits  = 6
	totpPeriod  = 30 * time.Second
	secretBytes = 20
	// totpWindow is how many steps either side of now a code may come from
	// (docs/08 §2: ±1), for clock drift and typing time.
	totpWindow = 1
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// step is the RFC 6238 time step of t.
func step(t time.Time) int64 { return t.Unix() / int64(totpPeriod/time.Second) }

// totpCode is the RFC 4226 HOTP value of secret at counter, as RFC 6238
// uses it with the time step as the counter.
func totpCode(secret []byte, counter int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(counter)) // #nosec G115 -- time steps are positive
	mac := hmac.New(sha1.New, secret)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	bin := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%0*d", totpDigits, bin%1_000_000)
}

// matchStep returns the step within the window around now whose code is
// code, trying now first, or -1. The comparison is constant-time.
func matchStep(secret []byte, code string, now time.Time) int64 {
	code = normalizeDigits(code)
	if len(code) != totpDigits {
		return -1
	}
	cur := step(now)
	for d := int64(0); d <= totpWindow; d++ {
		for _, st := range []int64{cur - d, cur + d} {
			if subtle.ConstantTimeCompare([]byte(totpCode(secret, st)), []byte(code)) == 1 {
				return st
			}
		}
	}
	return -1
}

// normalizeDigits drops the spaces apps show in the middle of a code.
func normalizeDigits(s string) string {
	return strings.Map(func(r rune) rune {
		if r == ' ' || r == '-' {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
}

// otpauthURI is the key URI authenticator apps read from the QR code
// (Google Authenticator "Key Uri Format"): the issuer prefixes the label
// and is repeated as a parameter.
func otpauthURI(issuer, accountName string, secret []byte) string {
	label := url.PathEscape(issuer) + ":" + url.PathEscape(accountName)
	q := url.Values{}
	q.Set("secret", b32.EncodeToString(secret))
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprint(totpDigits))
	q.Set("period", fmt.Sprint(int(totpPeriod/time.Second)))
	return "otpauth://totp/" + label + "?" + q.Encode()
}
