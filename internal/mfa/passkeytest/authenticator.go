// Package passkeytest is a software passkey for tests: it answers WebAuthn
// ceremonies as a browser with an authenticator does.
package passkeytest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
)

// Authenticator holds one passkey. Change its fields to misbehave.
type Authenticator struct {
	Origin string // what the browser reports
	RPID   string // what the browser scopes the passkey to
	Synced bool   // backup eligible, as in a password manager
	NoUV   bool   // does not verify the user (a security key without PIN)
	Count  uint32 // the signature counter; 0 stays 0

	ID         []byte
	userHandle []byte
	key        *ecdsa.PrivateKey
	cose       []byte
}

// PublicKey is the passkey's public key in COSE form.
func (a *Authenticator) PublicKey() []byte { return a.cose }

// New returns an authenticator without a passkey.
func New(origin, rpID string) *Authenticator {
	return &Authenticator{Origin: origin, RPID: rpID}
}

type options struct {
	Challenge string `json:"challenge"`
	User      struct {
		ID string `json:"id"`
	} `json:"user"`
}

func parse(t *testing.T, publicKey any) options {
	t.Helper()
	b, err := json.Marshal(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	var o options
	if err := json.Unmarshal(b, &o); err != nil || o.Challenge == "" {
		t.Fatalf("options %s: %v", b, err)
	}
	return o
}

var b64 = base64.RawURLEncoding

func (a *Authenticator) clientData(kind, challenge string) []byte {
	b, _ := json.Marshal(map[string]any{"type": kind, "challenge": challenge, "origin": a.Origin, "crossOrigin": false})
	return b
}

func (a *Authenticator) authData(attested []byte) []byte {
	flags := byte(1) // user present
	if !a.NoUV {
		flags |= 1 << 2
	}
	if a.Synced {
		flags |= 1<<3 | 1<<4
	}
	if attested != nil {
		flags |= 1 << 6
	}
	rp := sha256.Sum256([]byte(a.RPID))
	out := append(rp[:], flags)
	out = binary.BigEndian.AppendUint32(out, a.Count)
	return append(out, attested...)
}

// Create answers navigator.credentials.create with a new passkey.
func (a *Authenticator) Create(t *testing.T, publicKey any) []byte {
	t.Helper()
	o := parse(t, publicKey)
	var err error
	if a.key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		t.Fatal(err)
	}
	if a.userHandle, err = b64.DecodeString(o.User.ID); err != nil {
		t.Fatal(err)
	}
	a.ID = make([]byte, 32)
	_, _ = rand.Read(a.ID)
	point, err := a.key.PublicKey.Bytes() // 4, x, y
	if err != nil {
		t.Fatal(err)
	}
	cose, err := webauthncbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: point[1:33], -3: point[33:]})
	if err != nil {
		t.Fatal(err)
	}
	a.cose = cose
	attested := make([]byte, 16)                                          // no AAGUID
	attested = binary.BigEndian.AppendUint16(attested, uint16(len(a.ID))) // #nosec G115 -- 32
	attested = append(append(attested, a.ID...), cose...)
	object, err := webauthncbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": a.authData(attested)})
	if err != nil {
		t.Fatal(err)
	}
	return a.answer(map[string]any{
		"clientDataJSON": b64.EncodeToString(a.clientData("webauthn.create", o.Challenge)), "attestationObject": b64.EncodeToString(object),
		"transports": []string{"internal"},
	})
}

// Get answers navigator.credentials.get with the passkey.
func (a *Authenticator) Get(t *testing.T, publicKey any) []byte {
	t.Helper()
	o := parse(t, publicKey)
	if a.Count > 0 {
		a.Count++
	}
	client, auth := a.clientData("webauthn.get", o.Challenge), a.authData(nil)
	hash := sha256.Sum256(client)
	digest := sha256.Sum256(append(auth, hash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return a.answer(map[string]any{
		"clientDataJSON": b64.EncodeToString(client), "authenticatorData": b64.EncodeToString(auth),
		"signature": b64.EncodeToString(sig), "userHandle": b64.EncodeToString(a.userHandle),
	})
}

func (a *Authenticator) answer(response map[string]any) []byte {
	id := b64.EncodeToString(a.ID)
	b, _ := json.Marshal(map[string]any{
		"id": id, "rawId": id, "type": "public-key", "response": response, "clientExtensionResults": map[string]any{},
	})
	return b
}
