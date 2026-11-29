package crypto

import (
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
	"fmt"
)

// deriveSalt separates derived keys from every other use of the master key.
const deriveSalt = "iam/master-key/derive/v1"

// Purposes for DeriveKey. Each purpose gets an independent key; add new ones
// here so they are never reused by accident.
const (
	// PurposeOTP keys the HMAC of email/SMS one-time codes.
	PurposeOTP = "otp-code"
)

// DeriveKey returns a 32-byte key for purpose, derived with HKDF-SHA256 from
// the current master key version. It is for short-lived secrets (one-time
// code hashes) where it is acceptable that rotating the master key changes
// the key: anything derived before the rotation stops matching.
func (k *Keyring) DeriveKey(purpose string) ([]byte, error) {
	if purpose == "" {
		return nil, errors.New("crypto: derive: purpose is required")
	}
	prk, ok := k.prks[k.current]
	if !ok {
		return nil, errors.New("crypto: derive: no current master key")
	}
	key, err := hkdf.Expand(sha256.New, prk, "iam/"+purpose, KeySize)
	if err != nil {
		return nil, fmt.Errorf("crypto: derive: %w", err)
	}
	return key, nil
}
