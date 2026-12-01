package crypto

import (
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
	"fmt"
)

// deriveSalt separates derived keys from every other use of the master key.
const deriveSalt = "iam/master-key/derive/v1"

// KeyPurpose names what a derived key is for. Each purpose gets an
// independent key; only the constants below are used, so a key is never
// shared between two uses by accident.
type KeyPurpose string

// The key purposes.
const (
	// PurposeOTPCode keys the HMAC of email/SMS one-time codes.
	PurposeOTPCode KeyPurpose = "otp-code"
	// PurposeOTPIdentifier keys the pseudonym of an Identifier in OTP keys.
	PurposeOTPIdentifier KeyPurpose = "otp-identifier"
	// PurposeOIDCCode keys zitadel/oidc's authorization code construction.
	// Codes live 60 s, so a master key rotation only fails codes in flight.
	PurposeOIDCCode KeyPurpose = "oidc-code"
	// PurposeLoginCSRF keys the login pages' CSRF tokens.
	PurposeLoginCSRF KeyPurpose = "login-csrf"
	// PurposeRateLimitIdentifier keys the Identifier pseudonyms of
	// failed-login counters.
	PurposeRateLimitIdentifier KeyPurpose = "ratelimit-identifier"
)

// DeriveKey returns a 32-byte key for purpose, derived with HKDF-SHA256 from
// the current master key version. It is for short-lived secrets (one-time
// code hashes) where it is acceptable that rotating the master key changes
// the key: anything derived before the rotation stops matching.
func (k *Keyring) DeriveKey(purpose KeyPurpose) ([]byte, error) {
	if purpose == "" {
		return nil, errors.New("crypto: derive: purpose is required")
	}
	prk, ok := k.prks[k.current]
	if !ok {
		return nil, errors.New("crypto: derive: no current master key")
	}
	key, err := hkdf.Expand(sha256.New, prk, "iam/"+string(purpose), KeySize)
	if err != nil {
		return nil, fmt.Errorf("crypto: derive: %w", err)
	}
	return key, nil
}
