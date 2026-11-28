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
// build keys only through these functions.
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

// OTPKey holds the hash of an email/SMS one-time code and its attempt count.
// The Identifier (an email or phone number) is hashed, so key listings never
// show personal data. purpose is a fixed word such as "login" or "verify".
func OTPKey(purpose, identifier string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(identifier))))
	return Prefix + "otp:" + purpose + ":" + hex.EncodeToString(sum[:])
}

// RateLimitKey holds a sliding-window counter. scope names what is limited
// ("ip", "identifier", "client"); key is the value (hash Identifiers first).
func RateLimitKey(scope, key string) string { return Prefix + "rl:" + scope + ":" + key }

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
