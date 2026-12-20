package token

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/fireab/iam/internal/platform/db/dbtest"
)

// TestLogoutToken: the claims and header OIDC Back-Channel Logout 1.0 §2.4
// asks for, signed with the active key.
func TestLogoutToken(t *testing.T) {
	ctx := context.Background()
	store := NewKeyStore(dbtest.New(t).Pool, testKeyring(t))
	if _, err := store.EnsureActiveKey(ctx); err != nil {
		t.Fatal(err)
	}
	s, err := store.LoadSigner(ctx)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	raw, err := LogoutToken(ctx, s, Logout{Issuer: "https://iam.test", ClientID: "app-1", Subject: "acc_1", SessionID: "sess-1"}, now)
	if err != nil {
		t.Fatal(err)
	}
	jws, err := jose.ParseSignedCompact(raw, []jose.SignatureAlgorithm{s.Algorithm()})
	if err != nil {
		t.Fatal(err)
	}
	h := jws.Signatures[0].Header
	if h.ExtraHeaders[jose.HeaderType] != TypeLogoutToken || h.KeyID != s.KeyID() {
		t.Fatalf("header typ %v kid %q", h.ExtraHeaders[jose.HeaderType], h.KeyID)
	}
	pub := s.PublicKey()
	payload, err := jws.Verify(pub.Key)
	if err != nil {
		t.Fatal(err)
	}
	var c map[string]any
	if err := json.Unmarshal(payload, &c); err != nil {
		t.Fatal(err)
	}
	events, _ := c["events"].(map[string]any)
	if c["iss"] != "https://iam.test" || c["aud"] != "app-1" || c["sub"] != "acc_1" || c["sid"] != "sess-1" ||
		c["jti"] == "" || c["nonce"] != nil || events[BackchannelLogoutEvent] == nil ||
		int64(c["iat"].(float64)) != now.Unix() || int64(c["exp"].(float64)) != now.Add(LogoutTokenLifetime).Unix() {
		t.Fatalf("claims %v", c)
	}
}
