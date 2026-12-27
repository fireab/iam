package web_test

import (
	"net/http"
	"testing"
)

// TestUserinfoPhoneScope: the phone claims need the phone scope and a phone.
func TestUserinfoPhoneScope(t *testing.T) {
	e := newEnv(t, fastArgon2)
	e.exec(t, `UPDATE clients SET allowed_scopes = allowed_scopes || '{phone}' WHERE client_id = $1`, e.clientID)
	b := e.browser(t)
	claims := func(scope string) map[string]any {
		t.Helper()
		status, body, _ := b.userinfo(t, "GET", b.exchange(t, b.code(t, scope)).AccessToken)
		if status != http.StatusOK {
			t.Fatalf("userinfo = %d", status)
		}
		return body
	}
	if _, has := claims("openid phone")["phone_number"]; has {
		t.Error("a phone claim for an Account without a phone")
	}
	e.addPhone(t, e.acct.ID, userPhone)
	if c := claims("openid phone"); c["phone_number"] != userPhone || c["phone_number_verified"] != true {
		t.Errorf("claims = %v", c)
	}
	if _, has := claims("openid email")["phone_number"]; has {
		t.Error("a phone claim without the phone scope")
	}
}
