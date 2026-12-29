package clients

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/platform/config"
	"github.com/fireab/iam/internal/platform/db/dbtest"
	"github.com/fireab/iam/internal/platform/redis"
	"github.com/fireab/iam/internal/platform/testenv"
	"github.com/fireab/iam/internal/tenancy"
)

var system = audit.Actor{Type: audit.ActorSystem}

const tokenEndpoint = "https://iam.example.com/oauth/token"

func testRedis(t *testing.T) *redis.Client {
	t.Helper()
	url := testenv.Get(t, "IAM_TEST_REDIS_URL")
	c, err := redis.Open(config.Secret(url))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// setup returns a database with one Tenant, and a unique client_id prefix
// (the Redis cache is shared between test databases).
func setup(t *testing.T) (*dbtest.DB, uuid.UUID, string) {
	t.Helper()
	d := dbtest.New(t)
	var tenant tenancy.Tenant
	err := d.Pool.InPlatformTx(context.Background(), func(tx pgx.Tx) error {
		var err error
		tenant, err = tenancy.CreateTenant(context.Background(), tx, "acme", "Acme", system)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return d, tenant.ID, fmt.Sprintf("t%d", time.Now().UnixNano())
}

func create(t *testing.T, d *dbtest.DB, in NewClient) (Client, string) {
	t.Helper()
	var c Client
	var secret string
	err := d.Pool.InPlatformTx(context.Background(), func(tx pgx.Tx) error {
		var err error
		c, secret, err = Create(context.Background(), tx, in, system)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return c, secret
}

func publicClient(id string, tenant uuid.UUID) NewClient {
	return NewClient{
		ClientID: id, Name: "SPA", Type: TypePublic, AuthMethod: AuthNone, OwnerTenantID: &tenant,
		RedirectURIs: []string{"https://spa.example.com/cb"}, AllowedScopes: []string{"openid"},
	}
}

func TestCreateValidates(t *testing.T) {
	d, tenant, p := setup(t)
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	private, _ := json.Marshal(jose.JSONWebKey{Key: ecKey, KeyID: "k1", Algorithm: "ES256"})
	public, _ := json.Marshal(jose.JSONWebKey{Key: &ecKey.PublicKey, KeyID: "k1", Algorithm: "ES256"})
	noAlg, _ := json.Marshal(jose.JSONWebKey{Key: &ecKey.PublicKey, KeyID: "k1"})

	base := publicClient(p+"-ok", tenant)
	cases := map[string]func(*NewClient){
		"public with secret":        func(c *NewClient) { c.AuthMethod = AuthClientSecretBasic },
		"confidential without auth": func(c *NewClient) { c.Type = TypeConfidential },
		"looks like an Account":     func(c *NewClient) { c.ClientID = identity.Subject(uuid.New()) },
		"service settings":          func(c *NewClient) { c.Service = &ServiceSettings{APIScopes: []string{"users:read"}} },
		"no redirect URI":           func(c *NewClient) { c.RedirectURIs = nil },
		"http redirect":             func(c *NewClient) { c.RedirectURIs = []string{"http://localhost/cb"} },
		"bad post-logout URI":       func(c *NewClient) { c.PostLogoutRedirectURIs = []string{"https://x.example.com/#a"} },
		"bad client_id":             func(c *NewClient) { c.ClientID = "has space" },
		"private backchannel URI":   func(c *NewClient) { c.BackchannelLogoutURI = "https://10.0.0.7/logout" },
		"http backchannel URI":      func(c *NewClient) { c.BackchannelLogoutURI = "http://rp.example.com/logout" },
		"loopback backchannel URI":  func(c *NewClient) { c.BackchannelLogoutURI = "https://127.0.0.1/logout" },
		"bad scope":                 func(c *NewClient) { c.AllowedScopes = []string{"open id"} },
		"keys without jwt auth":     func(c *NewClient) { c.Keys = []json.RawMessage{public} },
		"public introspection":      func(c *NewClient) { c.IntrospectionEnabled = true },
		"public PKCE optional":      func(c *NewClient) { c.PKCEOptional = true },
		"jwt without keys": func(c *NewClient) {
			c.Type, c.AuthMethod = TypeConfidential, AuthPrivateKeyJWT
		},
		"private key registered": func(c *NewClient) {
			c.Type, c.AuthMethod, c.Keys = TypeConfidential, AuthPrivateKeyJWT, []json.RawMessage{private}
		},
		"key without alg": func(c *NewClient) {
			c.Type, c.AuthMethod, c.Keys = TypeConfidential, AuthPrivateKeyJWT, []json.RawMessage{noAlg}
		},
	}
	for name, mutate := range cases {
		in := base
		mutate(&in)
		err := d.Pool.InPlatformTx(context.Background(), func(tx pgx.Tx) error {
			_, _, err := Create(context.Background(), tx, in, system)
			return err
		})
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A confidential Client may make PKCE optional; it is stored and read back.
	conf := base
	conf.ClientID, conf.Type, conf.AuthMethod, conf.PKCEOptional = p+"-nopkce", TypeConfidential, AuthClientSecretBasic, true
	create(t, d, conf)
	_ = d.Pool.InPlatformTx(context.Background(), func(tx pgx.Tx) error {
		if got, err := Lookup(context.Background(), tx, conf.ClientID); err != nil || !got.PKCEOptional {
			t.Errorf("pkce_optional not stored: %v %v", got.PKCEOptional, err)
		}
		if got, err := Lookup(context.Background(), tx, base.ClientID); err == nil && got.PKCEOptional {
			t.Error("PKCE optional by default")
		}
		return nil
	})
	// A development Client may use http on loopback, back-channel URI too.
	dev := base
	dev.ClientID, dev.Development, dev.RedirectURIs = p+"-dev", true, []string{"http://localhost:3000/cb"}
	dev.BackchannelLogoutURI = "http://localhost:3000/backchannel"
	create(t, d, dev)
	_ = d.Pool.InPlatformTx(context.Background(), func(tx pgx.Tx) error {
		if got, err := Lookup(context.Background(), tx, dev.ClientID); err != nil || got.BackchannelLogoutURI != dev.BackchannelLogoutURI {
			t.Errorf("backchannel_logout_uri not stored: %q %v", got.BackchannelLogoutURI, err)
		}
		return nil
	})
	// client_id is unique.
	create(t, d, base)
	err := d.Pool.InPlatformTx(context.Background(), func(tx pgx.Tx) error {
		_, _, err := Create(context.Background(), tx, base, system)
		return err
	})
	if !errors.Is(err, ErrClientIDTaken) {
		t.Errorf("duplicate client_id: %v", err)
	}
	// The database refuses pkce_optional on a public Client too (constraint).
	err = d.Pool.InPlatformTx(context.Background(), func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `UPDATE clients SET pkce_optional = true WHERE client_id = $1`, base.ClientID)
		return err
	})
	if err == nil {
		t.Error("database accepted pkce_optional on a public client")
	}
}

func TestSecretStoredHashedAndShownOnce(t *testing.T) {
	d, tenant, p := setup(t)
	in := publicClient(p+"-web", tenant)
	in.Type, in.AuthMethod = TypeConfidential, AuthClientSecretBasic
	c, secret := create(t, d, in)
	if len(secret) != 43 {
		t.Fatalf("secret %q: want 43 base64url characters (256 bits)", secret)
	}
	_ = d.Pool.InPlatformTx(context.Background(), func(tx pgx.Tx) error {
		var hash []byte
		if err := tx.QueryRow(context.Background(), `SELECT secret_hash FROM client_secrets WHERE client_id = $1`, c.ID).Scan(&hash); err != nil {
			t.Fatal(err)
		}
		want := sha256.Sum256([]byte(secret))
		if string(hash) != string(want[:]) {
			t.Error("stored value is not the SHA-256 of the secret")
		}
		// Reading the Client back never yields the secret.
		got, err := Lookup(context.Background(), tx, c.ClientID)
		if err != nil {
			t.Fatal(err)
		}
		if b, _ := json.Marshal(got); strings.Contains(string(b), secret) {
			t.Error("client representation contains the secret")
		}
		var details string
		_ = tx.QueryRow(context.Background(), `SELECT details::text FROM audit_events WHERE action = 'client.created' AND target_id = $1`, c.ID).Scan(&details)
		if details == "" || strings.Contains(details, secret) {
			t.Errorf("client.created audit details = %q", details)
		}
		return nil
	})
}

func TestRegistryCacheFollowsVersion(t *testing.T) {
	d, tenant, p := setup(t)
	rdb := testRedis(t)
	ctx := context.Background()
	c, _ := create(t, d, publicClient(p+"-spa", tenant))
	reg := NewRegistry(d.Pool, rdb)

	got, err := reg.Get(ctx, c.ClientID)
	if err != nil || got.Version != c.Version || !got.RedirectURIAllowed("https://spa.example.com/cb") {
		t.Fatalf("get = %+v, %v", got, err)
	}
	key := redis.ClientKey(c.ClientID, c.Version)
	if n, _ := rdb.Exists(ctx, key).Result(); n != 1 {
		t.Fatal("client not cached")
	}
	// Prove reads come from the cache: change the cached copy.
	got.Name = "from cache"
	b, _ := json.Marshal(got)
	rdb.Set(ctx, key, b, time.Minute)
	if again, _ := reg.Get(ctx, c.ClientID); again.Name != "from cache" {
		t.Fatalf("second get did not use the cache: %q", again.Name)
	}

	// A change bumps the version; the next read ignores the old entry.
	err = d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		_, err := Update(ctx, tx, c, Change{RedirectURIs: &[]string{"https://spa.example.com/new"}}, system)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := reg.Get(ctx, c.ClientID)
	if err != nil || fresh.Version <= c.Version || fresh.Name != "SPA" || fresh.RedirectURIAllowed("https://spa.example.com/cb") || !fresh.RedirectURIAllowed("https://spa.example.com/new") {
		t.Fatalf("after change = %+v, %v", fresh, err)
	}

	// Any write bumps the version, even manual SQL (trigger), so the cache
	// never serves the old configuration.
	_ = d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE clients SET name = 'Renamed' WHERE id = $1`, c.ID)
		return err
	})
	if renamed, err := reg.Get(ctx, c.ClientID); err != nil || renamed.Name != "Renamed" || renamed.Version <= fresh.Version {
		t.Fatalf("after manual SQL = %+v, %v", renamed, err)
	}
	// Without Redis the registry still works.
	if c2, err := NewRegistry(d.Pool, nil).Get(ctx, c.ClientID); err != nil || c2.Name != "Renamed" {
		t.Fatalf("no-cache get = %+v, %v", c2, err)
	}
	if _, err := reg.Get(ctx, "nope-"+p); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown client: %v", err)
	}
	if _, err := reg.Get(ctx, "bad:id"); !errors.Is(err, ErrNotFound) {
		t.Errorf("malformed client_id: %v", err)
	}
}

func TestAuthenticateNoneAndSecret(t *testing.T) {
	d, tenant, p := setup(t)
	ctx := context.Background()
	pub, _ := create(t, d, publicClient(p+"-spa", tenant))
	in := publicClient(p+"-web", tenant)
	in.Type, in.AuthMethod = TypeConfidential, AuthClientSecretBasic
	web, secret := create(t, d, in)
	auth, err := NewAuthenticator(NewRegistry(d.Pool, nil), d.Pool, tokenEndpoint)
	if err != nil {
		t.Fatal(err)
	}

	if c, err := auth.Authenticate(ctx, Credentials{ClientID: pub.ClientID}); err != nil || c.ID != pub.ID {
		t.Fatalf("public: %v", err)
	}
	if c, err := auth.Authenticate(ctx, Credentials{ClientID: web.ClientID, Secret: secret, SecretVia: SecretInBasicHeader}); err != nil || c.ID != web.ID {
		t.Fatalf("right secret: %v", err)
	}
	// The secret must come where the Client's method says (Basic header).
	if _, err := auth.Authenticate(ctx, Credentials{ClientID: web.ClientID, Secret: secret, SecretVia: SecretInFormBody}); !errors.Is(err, ErrInvalidClient) {
		t.Fatalf("basic client, secret in the form body: %v", err)
	}
	if _, err := auth.Authenticate(ctx, Credentials{ClientID: web.ClientID, Secret: secret}); !errors.Is(err, ErrInvalidClient) {
		t.Fatalf("basic client, unknown transport: %v", err)
	}
	postIn := publicClient(p+"-post", tenant)
	postIn.Type, postIn.AuthMethod = TypeConfidential, AuthClientSecretPost
	postClient, postSecret := create(t, d, postIn)
	if c, err := auth.Authenticate(ctx, Credentials{ClientID: postClient.ClientID, Secret: postSecret, SecretVia: SecretInFormBody}); err != nil || c.ID != postClient.ID {
		t.Fatalf("client_secret_post: %v", err)
	}
	if _, err := auth.Authenticate(ctx, Credentials{ClientID: postClient.ClientID, Secret: postSecret, SecretVia: SecretInBasicHeader}); !errors.Is(err, ErrInvalidClient) {
		t.Fatalf("post client, secret in the Basic header: %v", err)
	}
	// A failed authentication returns no Client.
	if c, err := auth.Authenticate(ctx, Credentials{ClientID: web.ClientID, Secret: "wrong", SecretVia: SecretInBasicHeader}); err == nil || c.ID != uuid.Nil {
		t.Fatalf("wrong secret returned %+v, %v", c, err)
	}
	for name, cr := range map[string]Credentials{
		"public with secret":  {ClientID: pub.ClientID, Secret: "x"},
		"wrong secret":        {ClientID: web.ClientID, Secret: secret + "x"},
		"missing secret":      {ClientID: web.ClientID},
		"unknown client":      {ClientID: "nobody-" + p, Secret: secret},
		"no client_id":        {Secret: secret},
		"other client secret": {ClientID: pub.ClientID, Secret: secret},
	} {
		if _, err := auth.Authenticate(ctx, cr); !errors.Is(err, ErrInvalidClient) {
			t.Errorf("%s: %v, want invalid_client", name, err)
		}
	}
	// A disabled Client fails even with the right secret.
	_ = d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE clients SET enabled = false WHERE id = $1`, web.ID)
		return err
	})
	if _, err := auth.Authenticate(ctx, Credentials{ClientID: web.ClientID, Secret: secret, SecretVia: SecretInBasicHeader}); !errors.Is(err, ErrInvalidClient) {
		t.Errorf("disabled client: %v", err)
	}
}

func TestChangesWriteAuditAndOutbox(t *testing.T) {
	d, tenant, p := setup(t)
	ctx := context.Background()
	in := publicClient(p+"-web", tenant)
	in.Type, in.AuthMethod = TypeConfidential, AuthClientSecretBasic
	c, oldSecret := create(t, d, in)
	var newSecret string
	err := d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		var err error
		newSecret, err = ResetSecret(ctx, tx, c, system)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	auth, _ := NewAuthenticator(NewRegistry(d.Pool, nil), d.Pool, tokenEndpoint)
	if _, err := auth.Authenticate(ctx, Credentials{ClientID: c.ClientID, Secret: oldSecret, SecretVia: SecretInBasicHeader}); !errors.Is(err, ErrInvalidClient) {
		t.Errorf("old secret after reset: %v", err)
	}
	if _, err := auth.Authenticate(ctx, Credentials{ClientID: c.ClientID, Secret: newSecret, SecretVia: SecretInBasicHeader}); err != nil {
		t.Errorf("new secret: %v", err)
	}
	_ = d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		for _, typ := range []string{"tenant.created", "client.created", "client.secret_reset"} {
			var events, audits int
			_ = tx.QueryRow(ctx, `SELECT count(*) FROM outbox_events WHERE type = $1`, typ).Scan(&events)
			_ = tx.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action = $1`, typ).Scan(&audits)
			if events != 1 || audits != 1 {
				t.Errorf("%s: %d outbox events, %d audit events; want 1 and 1", typ, events, audits)
			}
		}
		var leaked int
		_ = tx.QueryRow(ctx, `SELECT count(*) FROM outbox_events WHERE strpos(payload::text, $1) > 0 OR strpos(payload::text, $2) > 0`, oldSecret, newSecret).Scan(&leaked)
		if leaked != 0 {
			t.Error("a secret reached the outbox")
		}
		return nil
	})
}

func TestAuthenticatePrivateKeyJWT(t *testing.T) {
	d, tenant, p := setup(t)
	ctx := context.Background()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pub, _ := json.Marshal(jose.JSONWebKey{Key: &key.PublicKey, KeyID: "k1", Algorithm: "ES256", Use: "sig"})
	in := publicClient(p+"-jwt", tenant)
	in.Type, in.AuthMethod, in.Keys = TypeConfidential, AuthPrivateKeyJWT, []json.RawMessage{pub}
	c, secret := create(t, d, in)
	if secret != "" {
		t.Fatal("private_key_jwt client got a secret")
	}
	other := publicClient(p+"-jwt2", tenant)
	other.Type, other.AuthMethod, other.Keys = TypeConfidential, AuthPrivateKeyJWT, []json.RawMessage{pub}
	c2, _ := create(t, d, other)

	auth, err := NewAuthenticator(NewRegistry(d.Pool, nil), d.Pool, tokenEndpoint, "https://iam.example.com")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	sign := func(signer *ecdsa.PrivateKey, kid string, mutate func(*jwt.Claims)) string {
		cl := jwt.Claims{
			Issuer: c.ClientID, Subject: c.ClientID, Audience: jwt.Audience{tokenEndpoint},
			Expiry: jwt.NewNumericDate(now.Add(2 * time.Minute)), IssuedAt: jwt.NewNumericDate(now),
			ID: uuid.NewString(),
		}
		if mutate != nil {
			mutate(&cl)
		}
		s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: signer},
			(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", kid))
		if err != nil {
			t.Fatal(err)
		}
		out, err := jwt.Signed(s).Claims(cl).Serialize()
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	try := func(assertion string, clientID string) error {
		_, err := auth.Authenticate(ctx, Credentials{ClientID: clientID, Assertion: assertion, AssertionType: AssertionType})
		return err
	}

	good := sign(key, "k1", nil)
	if err := try(good, ""); err != nil { // client_id taken from sub
		t.Fatalf("valid assertion: %v", err)
	}
	if err := try(good, ""); !errors.Is(err, ErrInvalidClient) || !strings.Contains(err.Error(), "reused") {
		t.Fatalf("reused jti: %v", err)
	}
	// The same jti is fine for another Client.
	shared := uuid.NewString()
	if err := try(sign(key, "k1", func(cl *jwt.Claims) { cl.ID = shared }), ""); err != nil {
		t.Fatal(err)
	}
	asOther := sign(key, "k1", func(cl *jwt.Claims) { cl.ID, cl.Issuer, cl.Subject = shared, c2.ClientID, c2.ClientID })
	if err := try(asOther, c2.ClientID); err != nil {
		t.Fatalf("same jti, other client: %v", err)
	}
	// The issuer is an accepted audience too.
	if err := try(sign(key, "k1", func(cl *jwt.Claims) { cl.Audience = jwt.Audience{"https://iam.example.com"} }), ""); err != nil {
		t.Fatalf("issuer audience: %v", err)
	}

	wrongKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for name, a := range map[string]string{
		"wrong aud":           sign(key, "k1", func(cl *jwt.Claims) { cl.Audience = jwt.Audience{"https://evil.example.com/token"} }),
		"exp over 5 min":      sign(key, "k1", func(cl *jwt.Claims) { cl.Expiry = jwt.NewNumericDate(now.Add(6 * time.Minute)) }),
		"aud array with ours": sign(key, "k1", func(cl *jwt.Claims) { cl.Audience = jwt.Audience{"https://evil.example.com", tokenEndpoint} }),
		"exp 5m15s ahead":     sign(key, "k1", func(cl *jwt.Claims) { cl.Expiry = jwt.NewNumericDate(now.Add(5*time.Minute + 15*time.Second)) }),
		"no exp":              sign(key, "k1", func(cl *jwt.Claims) { cl.Expiry = nil }),
		"expired":             sign(key, "k1", func(cl *jwt.Claims) { cl.Expiry = jwt.NewNumericDate(now.Add(-2 * time.Minute)) }),
		"no jti":              sign(key, "k1", func(cl *jwt.Claims) { cl.ID = "" }),
		"iss differs":         sign(key, "k1", func(cl *jwt.Claims) { cl.Issuer = "someone" }),
		"future iat":          sign(key, "k1", func(cl *jwt.Claims) { cl.IssuedAt = jwt.NewNumericDate(now.Add(3 * time.Minute)) }),
		"unknown kid":         sign(key, "k9", nil),
		"wrong signing key":   sign(wrongKey, "k1", nil),
		"garbage":             "not.a.jwt",
		"sub of other client": sign(key, "k1", func(cl *jwt.Claims) { cl.Subject = c2.ClientID }),
	} {
		if err := try(a, ""); !errors.Is(err, ErrInvalidClient) {
			t.Errorf("%s: %v, want invalid_client", name, err)
		}
	}
	if err := try(sign(key, "k1", nil), c2.ClientID); !errors.Is(err, ErrInvalidClient) {
		t.Errorf("client_id differs from sub: %v", err)
	}
	if _, err := auth.Authenticate(ctx, Credentials{ClientID: c.ClientID, Assertion: sign(key, "k1", nil), AssertionType: "other"}); !errors.Is(err, ErrInvalidClient) {
		t.Errorf("wrong assertion type: %v", err)
	}
	if _, err := auth.Authenticate(ctx, Credentials{ClientID: c.ClientID, Secret: "x", SecretVia: SecretInBasicHeader}); !errors.Is(err, ErrInvalidClient) {
		t.Errorf("jwt client with a secret: %v", err)
	}
}
