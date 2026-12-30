package ratelimit

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

// Subjects turns Identifiers into rate-limit subjects: a keyed pseudonym
// (HMAC), so that Redis never holds the value itself. Its value is the key,
// derived from the master key.
type Subjects []byte

// Of is the subject of a normalised Identifier.
func (s Subjects) Of(identifier string) string {
	m := hmac.New(sha256.New, s)
	m.Write([]byte(identifier))
	return hex.EncodeToString(m.Sum(nil))
}
