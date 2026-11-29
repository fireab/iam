package crypto

import (
	"bytes"
	"testing"
)

func TestDeriveKey(t *testing.T) {
	kr := keyring(t, 1)
	a, err := kr.DeriveKey(PurposeOTPCode)
	if err != nil || len(a) != KeySize {
		t.Fatalf("derive = %d bytes, %v", len(a), err)
	}
	if b, _ := kr.DeriveKey(PurposeOTPCode); !bytes.Equal(a, b) {
		t.Error("derivation is not deterministic")
	}
	if other, _ := kr.DeriveKey(PurposeOTPIdentifier); bytes.Equal(a, other) {
		t.Error("different purposes share a key")
	}
	// A new master key version changes derived keys.
	if rotated, _ := keyring(t, 1, 2).DeriveKey(PurposeOTPCode); bytes.Equal(a, rotated) {
		t.Error("derived key did not change with the master key")
	}
	if _, err := kr.DeriveKey(""); err == nil {
		t.Error("empty purpose accepted")
	}
}
