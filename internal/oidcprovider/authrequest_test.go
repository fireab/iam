package oidcprovider

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/fireab/iam/internal/platform/config"
	"github.com/fireab/iam/internal/platform/redis"
	"github.com/fireab/iam/internal/session"
)

func testRedis(t *testing.T) *redis.Client {
	t.Helper()
	url := os.Getenv("IAM_TEST_REDIS_URL")
	if url == "" {
		t.Skip("IAM_TEST_REDIS_URL not set (run `make test-integration` with the dev stack up)")
	}
	c, err := redis.Open(config.Secret(url))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func sampleRequest() *oidc.AuthRequest {
	return &oidc.AuthRequest{
		Scopes: oidc.SpaceDelimitedArray{"openid", "email"}, ResponseType: oidc.ResponseTypeCode,
		ClientID: "sample-spa", RedirectURI: "http://localhost:3000/callback", State: "st", Nonce: "n",
		CodeChallenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", CodeChallengeMethod: oidc.CodeChallengeMethodS256,
	}
}

func TestAuthRequestLifecycle(t *testing.T) {
	rdb := testRedis(t)
	s := newAuthRequests(rdb)
	ctx := context.Background()

	ar, err := s.create(ctx, sampleRequest(), "", "acme")
	if err != nil {
		t.Fatal(err)
	}
	if len(ar.ID) < 22 || ar.Done() || ar.authenticated() {
		t.Fatalf("new request %+v", ar)
	}
	if ttl := rdb.TTL(ctx, redis.AuthRequestKey(ar.ID)).Val(); ttl <= 0 || ttl > redis.AuthRequestTTL {
		t.Fatalf("auth request ttl = %v, want at most %v", ttl, redis.AuthRequestTTL)
	}
	got, err := s.get(ctx, ar.ID)
	if err != nil || got.GetCodeChallenge().Method != oidc.CodeChallengeMethodS256 || got.State != "st" || got.TenantHint != "acme" {
		t.Fatalf("get = %+v, %v", got, err)
	}

	// No code before the login is done.
	if err := s.saveCode(ctx, ar.ID, "code-0"); !errors.Is(err, errNotDone) {
		t.Fatalf("code before login: %v", err)
	}
	login := Login{SessionID: uuid.New(), Subject: "acc-1", AuthTime: time.Now(), AMR: []string{"pwd"}}
	done, err := s.complete(ctx, ar.ID, login)
	if err != nil || done.Subject != "acc-1" || done.TenantHint != "acme" {
		t.Fatalf("complete = %+v, %v", done, err)
	}
	if _, err := s.complete(ctx, ar.ID, Login{SessionID: uuid.New(), Subject: "acc-2"}); err == nil {
		t.Fatal("request completed twice")
	}
	// Authenticated, but no code until the Active Tenant is resolved.
	if err := s.saveCode(ctx, ar.ID, "code-0"); !errors.Is(err, errNotDone) {
		t.Fatalf("code before tenant: %v", err)
	}
	tenantID := uuid.New()
	if err := s.setTenant(ctx, ar.ID, tenantID); err != nil {
		t.Fatal(err)
	}
	if err := s.setTenant(ctx, ar.ID, uuid.New()); !errors.Is(err, errAlreadyCompleted) {
		t.Fatalf("tenant set twice: %v", err)
	}
	// Tenant resolved, but no code until the session meets its Policy.
	if err := s.saveCode(ctx, ar.ID, "code-0"); !errors.Is(err, errNotDone) {
		t.Fatalf("code before step-up: %v", err)
	}
	if err := s.steppedUp(ctx, ar.ID, session.Session{ID: uuid.New(), AuthTime: time.Now(), AMR: []string{"pwd"}, ACR: "urn:iam:acr:pwd"}, true); !errors.Is(err, errNotDone) {
		t.Fatalf("step-up of another session: %v", err)
	}
	if err := s.steppedUp(ctx, ar.ID, session.Session{ID: login.SessionID, AuthTime: time.Now(), AMR: []string{"pwd", "otp"}, ACR: "urn:iam:acr:mfa"}, true); err != nil {
		t.Fatal(err)
	}
	if err := s.steppedUp(ctx, ar.ID, session.Session{ID: login.SessionID}, true); !errors.Is(err, errAlreadyCompleted) {
		t.Fatalf("step-up recorded twice: %v", err)
	}
	if _, err := s.abandon(ctx, ar.ID, (*authRequest).Done); !errors.Is(err, errAlreadyCompleted) {
		t.Fatalf("abandon a request with its tenant: %v", err)
	}
	// Completing keeps the original 10-minute deadline.
	if ttl := rdb.TTL(ctx, redis.AuthRequestKey(ar.ID)).Val(); ttl <= time.Minute {
		t.Fatalf("ttl after login = %v", ttl)
	}

	// One code per request, valid 60 s, stored by hash only.
	if err := s.saveCode(ctx, ar.ID, "code-1"); err != nil {
		t.Fatal(err)
	}
	if err := s.saveCode(ctx, ar.ID, "code-2"); !errors.Is(err, errCodeAlreadyIssued) {
		t.Fatalf("second code: %v", err)
	}
	if n := rdb.Exists(ctx, redis.Prefix+"code:code-1").Val(); n != 0 {
		t.Fatal("code stored in clear")
	}
	if ttl := rdb.TTL(ctx, redis.CodeKey(codeHash("code-1"))).Val(); ttl <= 0 || ttl > redis.CodeTTL {
		t.Fatalf("code ttl = %v", ttl)
	}
	if ttl := rdb.TTL(ctx, redis.AuthRequestKey(ar.ID)).Val(); ttl > redis.CodeTTL {
		t.Fatalf("auth request outlives its code: %v", ttl)
	}

	// The code works once.
	byCode, err := s.byCode(ctx, "code-1")
	if err != nil || byCode.Subject != "acc-1" || byCode.ClientID != "sample-spa" || byCode.TenantID != tenantID || byCode.ACR != "urn:iam:acr:mfa" {
		t.Fatalf("by code = %+v, %v", byCode, err)
	}
	if _, err := s.byCode(ctx, "code-1"); !errors.Is(err, errCodeNotFound) {
		t.Fatalf("code reused: %v", err)
	}
	if _, err := s.byCode(ctx, "never-issued"); !errors.Is(err, errCodeNotFound) {
		t.Fatalf("unknown code: %v", err)
	}

	if err := s.delete(ctx, ar.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.get(ctx, ar.ID); !errors.Is(err, errAuthRequestNotFound) {
		t.Fatalf("deleted request: %v", err)
	}
}

func TestCodeNeverExtendsTheRequest(t *testing.T) {
	rdb := testRedis(t)
	s := newAuthRequests(rdb)
	ctx := context.Background()
	ar, _ := s.create(ctx, sampleRequest(), "", "")
	// Ten seconds left of the request's ten minutes.
	rdb.Expire(ctx, redis.AuthRequestKey(ar.ID), 10*time.Second)
	sid := uuid.New()
	if _, err := s.complete(ctx, ar.ID, Login{SessionID: sid, Subject: "acc-1"}); err != nil {
		t.Fatal(err)
	}
	if err := s.setTenant(ctx, ar.ID, uuid.New()); err != nil {
		t.Fatal(err)
	}
	if err := s.steppedUp(ctx, ar.ID, session.Session{ID: sid, AuthTime: time.Now(), AMR: []string{"pwd"}}, true); err != nil {
		t.Fatal(err)
	}
	if err := s.saveCode(ctx, ar.ID, "late-code"); err != nil {
		t.Fatal(err)
	}
	if ttl := rdb.TTL(ctx, redis.AuthRequestKey(ar.ID)).Val(); ttl > 10*time.Second {
		t.Fatalf("issuing a code extended the request to %v", ttl)
	}
}

func TestAuthRequestAndCodeExpire(t *testing.T) {
	rdb := testRedis(t)
	s := newAuthRequests(rdb)
	ctx := context.Background()

	ar, _ := s.create(ctx, sampleRequest(), "", "")
	rdb.PExpire(ctx, redis.AuthRequestKey(ar.ID), time.Millisecond)
	time.Sleep(20 * time.Millisecond)
	if _, err := s.get(ctx, ar.ID); !errors.Is(err, errAuthRequestNotFound) {
		t.Fatalf("expired request: %v", err)
	}
	if _, err := s.complete(ctx, ar.ID, Login{SessionID: uuid.New(), Subject: "acc-1"}); !errors.Is(err, errAuthRequestNotFound) {
		t.Fatalf("complete expired request: %v", err)
	}

	ar2, _ := s.create(ctx, sampleRequest(), "", "")
	sid := uuid.New()
	_, _ = s.complete(ctx, ar2.ID, Login{SessionID: sid, Subject: "acc-1"})
	_ = s.setTenant(ctx, ar2.ID, uuid.New())
	_ = s.steppedUp(ctx, ar2.ID, session.Session{ID: sid, AuthTime: time.Now(), AMR: []string{"pwd"}}, true)
	if err := s.saveCode(ctx, ar2.ID, "code-x"); err != nil {
		t.Fatal(err)
	}
	rdb.PExpire(ctx, redis.CodeKey(codeHash("code-x")), time.Millisecond)
	time.Sleep(20 * time.Millisecond)
	if _, err := s.byCode(ctx, "code-x"); !errors.Is(err, errCodeNotFound) {
		t.Fatalf("expired code: %v", err)
	}
}

func TestAbandonPendingRequest(t *testing.T) {
	rdb := testRedis(t)
	s := newAuthRequests(rdb)
	ctx := context.Background()
	ar, _ := s.create(ctx, sampleRequest(), "", "")
	if _, err := s.complete(ctx, ar.ID, Login{SessionID: uuid.New(), Subject: "acc-1"}); err != nil {
		t.Fatal(err)
	}
	// LoginRequired keeps an authenticated request (its Tenant is being
	// resolved); ending a login after it was resolved to no Tenant does not.
	if _, err := s.abandon(ctx, ar.ID, (*authRequest).authenticated); !errors.Is(err, errAlreadyCompleted) {
		t.Fatalf("abandon an authenticated request for login_required: %v", err)
	}
	got, err := s.abandon(ctx, ar.ID, (*authRequest).Done)
	if err != nil || got.State != "st" {
		t.Fatalf("abandon = %+v, %v", got, err)
	}
	if _, err := s.get(ctx, ar.ID); !errors.Is(err, errAuthRequestNotFound) {
		t.Fatalf("abandoned request still there: %v", err)
	}
}
