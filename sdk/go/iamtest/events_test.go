package iamtest_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/fireab/iam/sdk/go/iammw"
	"github.com/fireab/iam/sdk/go/iamtest"
)

const secret = "whsec_0123456789abcdef"

func TestWebhookHelpers(t *testing.T) {
	ev, err := iammw.VerifyWebhook(secret, iamtest.SignedWebhook(secret, iamtest.WebhookType("role.assigned"), iamtest.WebhookID("evt_42")))
	if err != nil || ev.ID != "evt_42" || ev.Type != "role.assigned" {
		t.Fatalf("a good delivery: %+v %v", ev, err)
	}
	body, err := ev.Payload()
	if err != nil || body.TenantID != iamtest.TenantA {
		t.Fatalf("payload %+v %v", body, err)
	}
	for d, want := range map[iamtest.WebhookDefect]error{
		iamtest.WebhookWrongSecret:   iammw.ErrWebhookSignature,
		iamtest.WebhookStale:         iammw.ErrWebhookTimestamp,
		iamtest.WebhookFuture:        iammw.ErrWebhookTimestamp,
		iamtest.WebhookTamperedBody:  iammw.ErrWebhookSignature,
		iamtest.WebhookSignatureV2:   iammw.ErrWebhookSignature,
		iamtest.WebhookNoSignature:   iammw.ErrWebhookMalformed,
		iamtest.WebhookFreshIDHeader: iammw.ErrWebhookMalformed,
	} {
		if _, err := iammw.VerifyWebhook(secret, iamtest.BadWebhook(secret, d)); !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", d, err, want)
		}
	}
	// Tampering still changes the body when the envelope is already the other Tenant's.
	if _, err := iammw.VerifyWebhook(secret, iamtest.BadWebhook(secret, iamtest.WebhookTamperedBody, iamtest.WebhookTenant(iamtest.TenantB))); !errors.Is(err, iammw.ErrWebhookSignature) {
		t.Errorf("tampered body of Tenant B: %v", err)
	}
	// Stale and future are relative to the delivery's own time.
	at := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	clock := iammw.WithWebhookClock(func() time.Time { return at })
	if _, err := iammw.VerifyWebhook(secret, iamtest.SignedWebhook(secret, iamtest.WebhookTime(at)), clock); err != nil {
		t.Errorf("a delivery at the receiver's time: %v", err)
	}
	if _, err := iammw.VerifyWebhook(secret, iamtest.BadWebhook(secret, iamtest.WebhookStale, iamtest.WebhookTime(at)), clock); !errors.Is(err, iammw.ErrWebhookTimestamp) {
		t.Errorf("stale at a controlled time: %v", err)
	}
	defer func() {
		if recover() == nil {
			t.Error("an unknown webhook defect did not panic")
		}
	}()
	iamtest.BadWebhook(secret, "nonsense")
}

func TestLogoutTokenHelpers(t *testing.T) {
	iss := iamtest.NewIssuer(t)
	v := iss.Verifier(t, iammw.Config{AcceptAnyTenant: true})
	if lt, err := v.VerifyLogoutToken(context.Background(), iss.LogoutToken("web-app", iamtest.LogoutSession("sid-5"), iamtest.LogoutSubject("acc_5")), "web-app"); err != nil || lt.SessionID != "sid-5" || lt.Subject != "acc_5" {
		t.Fatalf("a good logout token: %+v %v", lt, err)
	}
	for _, d := range []iamtest.LogoutDefect{
		iamtest.LogoutWrongTyp, iamtest.LogoutWrongAudience, iamtest.LogoutWrongIssuer, iamtest.LogoutHasNonce, iamtest.LogoutNoEvents,
		iamtest.LogoutWrongEvent, iamtest.LogoutNoSession, iamtest.LogoutNoJTI, iamtest.LogoutExpired, iamtest.LogoutIssuedAhead, iamtest.LogoutBadSignature,
	} {
		if _, err := v.VerifyLogoutToken(context.Background(), iss.BadLogoutToken(d, "web-app"), "web-app"); err == nil {
			t.Errorf("logout defect %s was accepted", d)
		}
	}
	// Through the handler: the good one ends the session once.
	var ended []string
	h := v.BackchannelLogout(iammw.LogoutConfig{ClientID: "web-app", End: func(_ context.Context, sid, _ string) error { ended = append(ended, sid); return nil }})
	post := func(tok string) int {
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(url.Values{"logout_token": {tok}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	good := iss.LogoutToken("web-app", iamtest.LogoutJTI("once"))
	first, repeat := post(good), post(good) // the IAM may deliver a token twice; the sessions end once
	if first != 200 || repeat != 200 || len(ended) != 1 {
		t.Errorf("first %d, repeat %d, ended %v", first, repeat, ended)
	}
	if post(iss.BadLogoutToken(iamtest.LogoutNoSession, "web-app")) != 400 {
		t.Error("a bad token was not 400")
	}
	defer func() {
		if recover() == nil {
			t.Error("an unknown logout defect did not panic")
		}
	}()
	iss.BadLogoutToken("nonsense", "web-app")
}
