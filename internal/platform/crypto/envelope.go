// Package crypto provides envelope encryption under the versioned master key
// (docs/08-security.md §3). Signing private keys, TOTP seeds, webhook
// secrets and provider credentials are stored only as ciphertext produced
// here.
//
// The master key is read from a file (a Docker secret), never from an
// environment variable, an image, a log or the database.
package crypto

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// KeySize is the master key length (AES-256).
const KeySize = 32

// MaxKeyVersion bounds master key versions so they fit the int column that
// stores them next to each ciphertext.
const MaxKeyVersion = 1<<31 - 1

// DevMarker in a key file marks it as a development key. Keyrings loaded from
// such a file are refused outside dev.
const DevMarker = "DEV ONLY"

// knownDevKeys are SHA-256 fingerprints of master keys committed to the
// repository (deploy/compose/dev-master-key). They are public, so a keyring
// containing one is a dev keyring even if the marker comment was dropped.
var knownDevKeys = map[[32]byte]bool{
	mustHex("452d8f1b99c278d7085c8ab6374162038ecb458adf5ec00aeb2d32ce401f1076"): true,
}

func mustHex(s string) [32]byte {
	var out [32]byte
	if _, err := hex.Decode(out[:], []byte(s)); err != nil {
		panic(err)
	}
	return out
}

// ErrDecrypt is returned for any decryption failure (wrong key version,
// tampered ciphertext or wrong associated data), without saying which.
var ErrDecrypt = errors.New("crypto: cannot decrypt")

// Keyring holds the master key versions. New data is sealed with the highest
// version; any version present can open. During master key rotation both the
// old and the new version are present.
type Keyring struct {
	aeads   map[int]cipher.AEAD
	prks    map[int][]byte // HKDF pseudorandom keys, for DeriveKey
	current int
	dev     bool
}

// LoadKeyringFile reads a key file: one key per line as
// "<version>:<base64 of 32 random bytes>"; blank lines and lines starting
// with # are ignored. A file containing DevMarker is a development key.
func LoadKeyringFile(path string) (*Keyring, error) {
	if path == "" {
		return nil, errors.New("crypto: IAM_MASTER_KEY_FILE is required")
	}
	b, err := os.ReadFile(path) // #nosec G304 -- path is operator configuration (a Docker secret mount)
	if err != nil {
		return nil, fmt.Errorf("crypto: read master key file: %w", err)
	}
	return ParseKeyring(b)
}

// ParseKeyring parses key file contents (see LoadKeyringFile). Errors never
// include key material.
func ParseKeyring(content []byte) (*Keyring, error) {
	kr := &Keyring{aeads: map[int]cipher.AEAD{}, prks: map[int][]byte{}, dev: bytes.Contains(content, []byte(DevMarker))}
	sc := bufio.NewScanner(bytes.NewReader(content))
	for line := 1; sc.Scan(); line++ {
		text := strings.TrimSpace(sc.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		vs, enc, ok := strings.Cut(text, ":")
		if !ok {
			return nil, fmt.Errorf("crypto: master key file line %d: want <version>:<base64 key>", line)
		}
		version, err := strconv.Atoi(strings.TrimSpace(vs))
		if err != nil || version < 1 || version > MaxKeyVersion {
			return nil, fmt.Errorf("crypto: master key file line %d: version must be an integer from 1 to %d", line, MaxKeyVersion)
		}
		key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(enc))
		if err != nil || len(key) != KeySize {
			return nil, fmt.Errorf("crypto: master key file line %d: key must be %d bytes, base64-encoded", line, KeySize)
		}
		if _, dup := kr.aeads[version]; dup {
			return nil, fmt.Errorf("crypto: master key file line %d: duplicate version %d", line, version)
		}
		if knownDevKeys[sha256.Sum256(key)] {
			kr.dev = true
		}
		aead, err := newAEAD(key)
		prk, perr := hkdf.Extract(sha256.New, key, []byte(deriveSalt))
		clear(key)
		if err == nil {
			err = perr
		}
		if err != nil {
			return nil, err
		}
		kr.aeads[version] = aead
		kr.prks[version] = prk
		if version > kr.current {
			kr.current = version
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("crypto: read master key file: %w", err)
	}
	if len(kr.aeads) == 0 {
		return nil, errors.New("crypto: master key file contains no keys")
	}
	return kr, nil
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("crypto: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("crypto: %w", err)
	}
	return aead, nil
}

// IsDev reports whether the keyring is a development keyring: its file is
// marked DevMarker or it contains a key committed to the repository.
func (k *Keyring) IsDev() bool { return k.dev }

// CurrentVersion is the version new data is sealed with.
func (k *Keyring) CurrentVersion() int { return k.current }

// Seal encrypts plaintext with the current master key version. Nonces are
// random 96-bit values, which is safe up to about 2^32 seals per key version;
// rotate the master key long before that (the IAM seals a few values per key,
// Tenant or credential, far below the limit). aad binds the
// ciphertext to where it is stored (e.g. "signing_key:<kid>"), so it cannot
// be moved to another row. Store the returned version with the ciphertext.
// Output: 12-byte random nonce || AES-256-GCM ciphertext and tag.
func (k *Keyring) Seal(plaintext, aad []byte) (ciphertext []byte, version int, err error) {
	aead := k.aeads[k.current]
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, 0, fmt.Errorf("crypto: nonce: %w", err)
	}
	return aead.Seal(nonce, nonce, plaintext, aad), k.current, nil
}

// Open decrypts ciphertext sealed with the given master key version and aad.
func (k *Keyring) Open(ciphertext []byte, version int, aad []byte) ([]byte, error) {
	aead, ok := k.aeads[version]
	if !ok || len(ciphertext) < aead.NonceSize()+aead.Overhead() {
		return nil, ErrDecrypt
	}
	nonce, body := ciphertext[:aead.NonceSize()], ciphertext[aead.NonceSize():]
	plain, err := aead.Open(nil, nonce, body, aad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return plain, nil
}

// GenerateKeyLine returns a new key file line for the given version, for
// `iam admin gen-master-key` style tooling and tests.
func GenerateKeyLine(version int) (string, error) {
	key := make([]byte, KeySize)
	if _, err := rand.Read(key); err != nil {
		return "", fmt.Errorf("crypto: %w", err)
	}
	return strconv.Itoa(version) + ":" + base64.StdEncoding.EncodeToString(key), nil
}
