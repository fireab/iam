package token

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"math/big"
	"strings"
	"sync"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"

	iamcrypto "github.com/fireab/iam/internal/platform/crypto"
	"github.com/fireab/iam/internal/platform/db/dbgen"
	"github.com/fireab/iam/internal/platform/db/dbtest"
)

func testKeyring(t *testing.T) *iamcrypto.Keyring {
	t.Helper()
	line, err := iamcrypto.GenerateKeyLine(1)
	if err != nil {
		t.Fatal(err)
	}
	kr, err := iamcrypto.ParseKeyring([]byte(line))
	if err != nil {
		t.Fatal(err)
	}
	return kr
}

func TestKeyStoreSignAndVerify(t *testing.T) {
	d := dbtest.New(t)
	ctx := context.Background()
	store := NewKeyStore(d.Pool, testKeyring(t))

	// Several instances starting at once create exactly one active key.
	var wg sync.WaitGroup
	var mu sync.Mutex
	createdCount := 0
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			created, err := store.EnsureActiveKey(ctx)
			if err != nil {
				t.Errorf("EnsureActiveKey: %v", err)
				return
			}
			if created {
				mu.Lock()
				createdCount++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if createdCount != 1 {
		t.Fatalf("created %d keys, want exactly 1", createdCount)
	}

	signer, err := store.LoadSigner(ctx)
	if err != nil {
		t.Fatal(err)
	}
	jws, err := signer.Sign(ctx, []byte(`{"sub":"acc_1","tenant_id":"ten_1"}`))
	if err != nil {
		t.Fatal(err)
	}

	// The JWS verifies with the published key named by its kid.
	parsed, err := jose.ParseSignedCompact(jws, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	kid := parsed.Signatures[0].Header.KeyID
	if kid != signer.KeyID() {
		t.Fatalf("kid %q, want %q", kid, signer.KeyID())
	}
	jwks := signer.JWKS()
	keys := jwks.Key(kid)
	if len(keys) != 1 {
		t.Fatalf("JWKS has %d keys for kid %q, want 1", len(keys), kid)
	}
	if !keys[0].IsPublic() {
		t.Fatal("JWKS contains a private key")
	}
	payload, err := parsed.Verify(keys[0])
	if err != nil || !strings.Contains(string(payload), "tenant_id") {
		t.Fatalf("verify: %v (%s)", err, payload)
	}
}

func TestEnsureActiveKeyPromotesNext(t *testing.T) {
	d := dbtest.New(t)
	ctx := context.Background()
	store := NewKeyStore(d.Pool, testKeyring(t))
	params, err := store.newKey(dbgen.KeyStatusNext)
	if err != nil {
		t.Fatal(err)
	}
	err = d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error { return dbgen.New(tx).InsertSigningKey(ctx, params) })
	if err != nil {
		t.Fatal(err)
	}
	created, err := store.EnsureActiveKey(ctx)
	if err != nil || created {
		t.Fatalf("EnsureActiveKey = created %v, %v; want the next key promoted", created, err)
	}
	signer, err := store.LoadSigner(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if signer.KeyID() != params.Kid {
		t.Fatalf("active kid %s, want promoted %s", signer.KeyID(), params.Kid)
	}
}

func TestPrivateKeyIsOnlyStoredEncrypted(t *testing.T) {
	d := dbtest.New(t)
	ctx := context.Background()
	kr := testKeyring(t)
	store := NewKeyStore(d.Pool, kr)
	if _, err := store.EnsureActiveKey(ctx); err != nil {
		t.Fatal(err)
	}

	var enc []byte
	var version int32
	var kid string
	err := d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT kid, private_enc, master_key_version FROM signing_keys`).Scan(&kid, &enc, &version)
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x509.ParsePKCS8PrivateKey(enc); err == nil {
		t.Fatal("private_enc is a plain PKCS#8 key")
	}
	if bytes.Contains(enc, []byte("PRIVATE KEY")) {
		t.Fatal("private_enc contains PEM")
	}
	// It opens with the right kid only (the AAD binds it to its row).
	if _, err := kr.Open(enc, int(version), keyAAD(kid)); err != nil {
		t.Fatalf("open with own kid: %v", err)
	}
	if _, err := kr.Open(enc, int(version), keyAAD("other")); err == nil {
		t.Fatal("ciphertext opened under another kid")
	}

	// A row whose ciphertext belongs to another kid is refused: re-label the
	// key's ciphertext under a fake kid and the AAD check fails.
	err = d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE signing_keys SET kid = 'forged-kid'`)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.LoadSigner(ctx); err == nil {
		t.Fatal("signer loaded a key under a forged kid")
	}

	// Another master key cannot load the signer.
	if _, err := NewKeyStore(d.Pool, testKeyring(t)).LoadSigner(ctx); err == nil {
		t.Fatal("signer loaded with the wrong master key")
	}
}

func TestSignPayloadIsRawES256(t *testing.T) {
	d := dbtest.New(t)
	ctx := context.Background()
	store := NewKeyStore(d.Pool, testKeyring(t))
	if _, err := store.EnsureActiveKey(ctx); err != nil {
		t.Fatal(err)
	}
	signer, err := store.LoadSigner(ctx)
	if err != nil {
		t.Fatal(err)
	}
	pub, ok := signer.PublicKey().Key.(*ecdsa.PublicKey)
	if !ok || signer.Algorithm() != jose.ES256 || signer.PublicKey().KeyID != signer.KeyID() {
		t.Fatalf("public key %+v alg %s", signer.PublicKey(), signer.Algorithm())
	}
	// r and s are each left-padded to 32 bytes (RFC 7518 §3.4), also when
	// short; many signatures make a short one likely to occur.
	for range 200 {
		sig, err := signer.SignPayload(ctx, []byte("header.payload"))
		if err != nil || len(sig) != 64 {
			t.Fatalf("signature length %d, %v", len(sig), err)
		}
		digest := sha256.Sum256([]byte("header.payload"))
		if !ecdsa.Verify(pub, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
			t.Fatal("signature does not verify")
		}
	}
	// The opaque adapter refuses another alg.
	if _, err := OpaqueSigner(ctx, signer).SignPayload([]byte("x"), jose.RS256); err == nil {
		t.Error("RS256 signed with an ES256 key")
	}
}
