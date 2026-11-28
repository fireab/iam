package crypto

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func keyring(t *testing.T, versions ...int) *Keyring {
	t.Helper()
	var lines []string
	for _, v := range versions {
		l, err := GenerateKeyLine(v)
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, l)
	}
	kr, err := ParseKeyring([]byte(strings.Join(lines, "\n")))
	if err != nil {
		t.Fatal(err)
	}
	return kr
}

func TestSealOpenRoundTrip(t *testing.T) {
	kr := keyring(t, 1)
	ct, v, err := kr.Seal([]byte("private key bytes"), []byte("signing_key:k1"))
	if err != nil {
		t.Fatal(err)
	}
	if v != 1 || bytes.Contains(ct, []byte("private key bytes")) {
		t.Fatalf("version %d, ciphertext contains plaintext: %v", v, bytes.Contains(ct, []byte("private")))
	}
	pt, err := kr.Open(ct, v, []byte("signing_key:k1"))
	if err != nil || string(pt) != "private key bytes" {
		t.Fatalf("open = %q, %v", pt, err)
	}
	ct2, _, _ := kr.Seal([]byte("private key bytes"), []byte("signing_key:k1"))
	if bytes.Equal(ct, ct2) {
		t.Error("two seals of the same plaintext are identical (nonce reuse)")
	}
}

func TestOpenFailsClosed(t *testing.T) {
	kr := keyring(t, 1)
	ct, v, _ := kr.Seal([]byte("secret"), []byte("row:a"))

	tampered := append([]byte(nil), ct...)
	tampered[len(tampered)-1] ^= 1
	cases := map[string]func() ([]byte, error){
		"wrong aad (moved row)": func() ([]byte, error) { return kr.Open(ct, v, []byte("row:b")) },
		"tampered":              func() ([]byte, error) { return kr.Open(tampered, v, []byte("row:a")) },
		"unknown version":       func() ([]byte, error) { return kr.Open(ct, 99, []byte("row:a")) },
		"truncated":             func() ([]byte, error) { return kr.Open(ct[:5], v, []byte("row:a")) },
		"other keyring":         func() ([]byte, error) { return keyring(t, 1).Open(ct, v, []byte("row:a")) },
	}
	for name, open := range cases {
		if pt, err := open(); !errors.Is(err, ErrDecrypt) || pt != nil {
			t.Errorf("%s: got %q, %v; want ErrDecrypt", name, pt, err)
		}
	}
}

func TestRotationKeepsOldVersionReadable(t *testing.T) {
	line1, _ := GenerateKeyLine(1)
	line2, _ := GenerateKeyLine(2)
	old, err := ParseKeyring([]byte(line1))
	if err != nil {
		t.Fatal(err)
	}
	ct, v, _ := old.Seal([]byte("seed"), nil)

	// The rotated file holds v1 (old) and v2 (new): v1 data stays readable,
	// new data is sealed with v2.
	rotated, err := ParseKeyring([]byte(line1 + "\n" + line2))
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := rotated.Open(ct, v, nil); err != nil || string(pt) != "seed" {
		t.Fatalf("old data after rotation: %q, %v", pt, err)
	}
	if _, nv, _ := rotated.Seal([]byte("x"), nil); nv != 2 {
		t.Errorf("new data sealed with v%d, want v2", nv)
	}
}

func TestParseKeyringErrorsHideKeys(t *testing.T) {
	good, _ := GenerateKeyLine(1)
	secret := strings.SplitN(good, ":", 2)[1]
	cases := map[string]string{
		"empty":        "# only comments\n",
		"no colon":     secret,
		"bad version":  "x:" + secret,
		"zero version": "0:" + secret,
		"short key":    "1:" + secret[:20],
		"duplicate":    good + "\n" + good,
		"not base64":   "1:%%%%",
	}
	for name, content := range cases {
		_, err := ParseKeyring([]byte(content))
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if strings.Contains(err.Error(), secret[:12]) {
			t.Errorf("%s: error leaks key material: %v", name, err)
		}
	}
}

func TestLoadKeyringFileAndDevMarker(t *testing.T) {
	line, _ := GenerateKeyLine(3)
	dir := t.TempDir()
	prod := filepath.Join(dir, "prod")
	dev := filepath.Join(dir, "dev")
	if err := os.WriteFile(prod, []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dev, []byte("# "+DevMarker+"\n"+line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	kr, err := LoadKeyringFile(prod)
	if err != nil || kr.IsDev() || kr.CurrentVersion() != 3 {
		t.Fatalf("prod keyring: %v dev=%v v=%d", err, kr != nil && kr.IsDev(), kr.CurrentVersion())
	}
	kr, err = LoadKeyringFile(dev)
	if err != nil || !kr.IsDev() {
		t.Fatalf("dev keyring: %v", err)
	}
	if _, err := LoadKeyringFile(""); err == nil {
		t.Error("empty path accepted")
	}
	if _, err := LoadKeyringFile(filepath.Join(dir, "missing")); err == nil {
		t.Error("missing file accepted")
	}
}

func TestCommittedDevKeyIsDevWithoutMarker(t *testing.T) {
	content, err := os.ReadFile("../../../deploy/compose/dev-master-key")
	if err != nil {
		t.Fatal(err)
	}
	var keyLine string
	for _, l := range strings.Split(string(content), "\n") {
		if l != "" && !strings.HasPrefix(l, "#") {
			keyLine = l
		}
	}
	kr, err := ParseKeyring([]byte(keyLine)) // marker comment stripped
	if err != nil {
		t.Fatal(err)
	}
	if !kr.IsDev() {
		t.Fatal("the committed dev key is not recognised without its marker")
	}
}
