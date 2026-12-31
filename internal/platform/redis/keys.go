package redis

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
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
	OTPTTL         = 10 * time.Minute // from the last send (docs/08 §2: 5–15 min)
	RecoveryTTL    = 15 * time.Minute // a password reset code, and then its ticket (docs/04 F12)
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

// SessionKey caches an IAM Session by the hex SHA-256 of its cookie token,
// so the token itself is never a key.
func SessionKey(id string) string { return Prefix + "ses:" + id }

// OTPPurpose is what a one-time code is for. Only these values build keys.
type OTPPurpose string

// The OTP purposes.
const (
	OTPLogin    OTPPurpose = "login"
	OTPVerify   OTPPurpose = "verify"
	OTPRecovery OTPPurpose = "recovery"
)

// OTPKey holds the hash of an email/SMS one-time code and its counters.
// pseudonym is a keyed hash (HMAC) of the normalised Identifier, made by the
// identity package with a key derived from the master key, so neither the
// Identifier nor a guess of it can be checked against a key listing.
func OTPKey(purpose OTPPurpose, pseudonym []byte) string {
	return Prefix + "otp:" + string(purpose) + ":" + hex.EncodeToString(pseudonym)
}

// ResetTicketKey holds a password reset whose code was right, by the SHA-256
// of the browser's ticket. Consume with GETDEL.
func ResetTicketKey(ticketSHA256 []byte) string {
	return Prefix + "reset:" + hex.EncodeToString(ticketSHA256)
}

// IdentifierKey holds an email address or phone number an Account wants to
// add, until its code is entered.
func IdentifierKey(id string) string { return Prefix + "idf:" + id }

// KeepAccountKey names the Account that its owner may keep from deletion.
func KeepAccountKey(ticketSHA256 [32]byte) string {
	return Prefix + "keep:" + hex.EncodeToString(ticketSHA256[:])
}

// PlatformSetupKey names the first Platform Admin's Account, by the SHA-256 of
// the setup link's token.
func PlatformSetupKey(tokenSHA256 [32]byte) string {
	return Prefix + "psetup:" + hex.EncodeToString(tokenSHA256[:])
}

// RateLimitScope is what a rate limit counts. Only these values build keys.
type RateLimitScope string

// The rate-limit scopes.
const (
	RateLimitIP         RateLimitScope = "ip"
	RateLimitIdentifier RateLimitScope = "identifier"
	RateLimitClient     RateLimitScope = "client"
	RateLimitAccount    RateLimitScope = "account"
	RateLimitCountry    RateLimitScope = "country"
)

// RateLimitKey holds a sliding window for one rule (name, e.g. "token") and
// subject: an IP, a Client ID, an Account ID, or the pseudonym of an Identifier, never a
// raw email or phone number. The subject is hashed: IPv6 addresses contain
// ':' and Client IDs come from the request, so the key stays well-formed
// and short whatever is sent.
func RateLimitKey(scope RateLimitScope, name, subject string) string {
	sum := sha256.Sum256([]byte(subject))
	return Prefix + "rl:" + string(scope) + ":" + name + ":" + hex.EncodeToString(sum[:16])
}

// PolicyKey caches the effective Policy for a Tenant and Client at a version,
// on top of the platform defaults that defaults identifies.
func PolicyKey(tenantID, clientID, defaults string, version int64) string {
	return Prefix + "pol:" + tenantID + ":" + clientID + ":" + defaults + ":" + strconv.FormatInt(version, 10)
}

// ClientKey caches a Client's configuration at a version.
func ClientKey(clientID string, version int64) string {
	return Prefix + "cli:" + clientID + ":" + strconv.FormatInt(version, 10)
}

// WebAuthnKey holds a WebAuthn ceremony challenge.
func WebAuthnKey(id string) string { return Prefix + "wa:" + id }

// JWKSKey caches the public JWKS document.
func JWKSKey() string { return Prefix + "jwks" }
