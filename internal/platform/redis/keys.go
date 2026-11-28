package redis

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"time"
)

// Prefix starts every key, so the IAM can share a Redis instance and its keys
// are easy to find. Key shapes and TTLs follow docs/05-data-model.md §4;
// build keys only through these functions. ID arguments are server-generated
// (UUIDs), so they never contain the ':' separator.
const Prefix = "iam:"

// TTLs for the keys below.
const (
	AuthRequestTTL = 10 * time.Minute
	CodeTTL        = 60 * time.Second
	OTPTTL         = 15 * time.Minute // upper bound; flows may use as little as 5 minutes
	PolicyTTL      = 10 * time.Minute
	ClientTTL      = 10 * time.Minute
	WebAuthnTTL    = 5 * time.Minute
	// Sessions use their idle timeout and rate limits their window; JWKS lives
	// until the next key rotation.
)

// AuthRequestKey holds an OIDC AuthRequest by its ID.
func AuthRequestKey(id string) string { return Prefix + "ar:" + id }

// CodeKey holds an authorization code by the SHA-256 of the code, so a dump
// of Redis does not contain usable codes. Consume with GETDEL.
func CodeKey(codeSHA256 []byte) string { return Prefix + "code:" + hex.EncodeToString(codeSHA256) }

// SessionKey caches an IAM Session by its ID.
func SessionKey(id string) string { return Prefix + "ses:" + id }

// OTPPurpose is what a one-time code is for. Only these values build keys.
type OTPPurpose string

// The OTP purposes.
const (
	OTPLogin    OTPPurpose = "login"
	OTPVerify   OTPPurpose = "verify"
	OTPRecovery OTPPurpose = "recovery"
)

// OTPKey holds the hash of an email/SMS one-time code and its attempt count.
// The Identifier (an email or phone number) is pseudonymised with an unsalted
// SHA-256, so it is not readable in key listings; it could still be guessed
// by someone with Redis access, for whom the keys live at most 15 minutes.
// TODO(M3): switch to an HMAC under a key derived from the master key.
func OTPKey(purpose OTPPurpose, identifier string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(identifier))))
	return Prefix + "otp:" + string(purpose) + ":" + hex.EncodeToString(sum[:])
}

// RateLimitScope is what a rate limit counts. Only these values build keys.
type RateLimitScope string

// The rate-limit scopes.
const (
	RateLimitIP         RateLimitScope = "ip"
	RateLimitIdentifier RateLimitScope = "identifier"
	RateLimitClient     RateLimitScope = "client"
)

// RateLimitKey holds a sliding-window counter for one subject. Pass an IP, a
// Client ID, or the hash of an Identifier, never a raw email or phone number.
func RateLimitKey(scope RateLimitScope, subject string) string {
	return Prefix + "rl:" + string(scope) + ":" + subject
}

// PolicyKey caches the effective Policy for a Tenant and Client at a version.
func PolicyKey(tenantID, clientID string, version int64) string {
	return Prefix + "pol:" + tenantID + ":" + clientID + ":" + strconv.FormatInt(version, 10)
}

// ClientKey caches a Client's configuration at a version.
func ClientKey(clientID string, version int64) string {
	return Prefix + "cli:" + clientID + ":" + strconv.FormatInt(version, 10)
}

// WebAuthnKey holds a WebAuthn ceremony challenge.
func WebAuthnKey(id string) string { return Prefix + "wa:" + id }

// JWKSKey caches the public JWKS document.
func JWKSKey() string { return Prefix + "jwks" }
