package web_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/fireab/iam/internal/account"
	"github.com/fireab/iam/internal/events"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/mfa/passkeytest"
	"github.com/fireab/iam/internal/notice"
	"github.com/fireab/iam/internal/platform/config"
	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/platform/redis"
	"github.com/fireab/iam/internal/ratelimit"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/web"
)

// age makes the browser's sign-in too old for a sensitive change.
func (e *env) age(t *testing.T) {
	t.Helper()
	e.exec(t, `UPDATE iam_sessions SET auth_time = now() - interval '11 minutes' WHERE account_id = $1`, e.acct.ID)
	e.forgetSessions(t)
}

// forgetSessions drops the Account's cached sessions, as after a change in
// SQL. Other test runs share the Redis, so it leaves every other key alone.
func (e *env) forgetSessions(t *testing.T) {
	t.Helper()
	hashes := strings.Fields(e.query(t, `SELECT coalesce(string_agg(encode(token_hash, 'hex'), ' '), '') FROM iam_sessions WHERE account_id = $1`, e.acct.ID))
	for _, h := range hashes {
		if err := e.rdb.Del(t.Context(), redis.SessionKey(h)).Err(); err != nil {
			t.Fatal(err)
		}
	}
}

func (e *env) auditedOwn(t *testing.T, action string) int {
	t.Helper()
	return e.count(t, `SELECT count(*) FROM audit_events WHERE action = $1 AND subject_account_id = $2 AND result = 'success'`, action, e.acct.ID)
}

type identifierDTO struct {
	ID, Kind, Value   string
	Verified, Primary bool
}

type verificationDTO struct {
	VerificationID string `json:"verification_id"`
}

// TestAddAndRemoveMyIdentifiers: a new address is added once its code is
// entered, and the last verified one stays.
func TestAddAndRemoveMyIdentifiers(t *testing.T) {
	e := newEnv(t, fastArgon2)
	m := e.meAPI(t)
	e.newAccount(t, "taken@example.com")
	add := func(value string) (string, string) {
		t.Helper()
		var v verificationDTO
		m.want(t, 202, "", "POST", "/identifiers", fmt.Sprintf(`{"kind":"email","value":%q}`, value), "", &v)
		sent := e.sentEmails()
		return v.VerificationID, sixDigits.FindString(sent[len(sent)-1])
	}
	verify := func(status int, code, id, otp string, out any) {
		t.Helper()
		m.want(t, status, code, "POST", "/identifiers:verify", fmt.Sprintf(`{"verification_id":%q,"code":%q}`, id, otp), "", out)
	}

	m.want(t, 422, "validation_failed", "POST", "/identifiers", `{"kind":"email","value":"nope"}`, "", nil)
	id, code := add("Second@Example.com")
	verify(422, "code_invalid", id, wrongCode(code), nil)
	verify(422, "code_invalid", "unknown", code, nil)
	var second identifierDTO
	verify(201, "", id, code, &second)
	if second.Kind != "email" || second.Value != "second@example.com" || !second.Verified || second.Primary {
		t.Errorf("added %+v", second)
	}
	if n := e.count(t, `SELECT count(*) FROM outbox_events WHERE type = 'account.security_notice' AND payload->>'notice' = 'identifier_added'`); n != 1 {
		t.Errorf("%d notices of the new address, want 1", n)
	}
	// Only whoever has the code learns that another Account has the address.
	id, code = add("taken@example.com")
	verify(409, "identifier_taken", id, code, nil)

	var primary identifierDTO
	m.want(t, 200, "", "POST", "/identifiers/"+second.ID+":make-primary", "", "", &primary)
	if !primary.Primary {
		t.Error("not primary")
	}
	m.want(t, 404, "not_found", "DELETE", "/identifiers/idf_"+uuid.NewString(), "", "", nil)
	m.want(t, 204, "", "DELETE", "/identifiers/"+second.ID, "", "", nil)
	var list struct{ Data []identifierDTO }
	m.want(t, 200, "", "GET", "/identifiers", "", "", &list)
	if len(list.Data) != 1 || !list.Data[0].Primary {
		t.Fatalf("after removing the primary: %+v", list.Data)
	}
	m.want(t, 409, "in_use", "DELETE", "/identifiers/"+list.Data[0].ID, "", "", nil)

	// A username signs in, but does not count as a way to reach the Account.
	m.want(t, 422, "validation_failed", "POST", "/username:change", `{"username":"0911234567"}`, "", nil)
	m.want(t, 200, "", "POST", "/username:change", `{"username":"Ana.Bekele"}`, "", nil)
	var username identifierDTO
	m.want(t, 200, "", "POST", "/username:change", `{"username":"ana_b"}`, "", &username)
	if username.Value != "ana_b" || !username.Verified {
		t.Errorf("%+v", username)
	}
	m.want(t, 409, "in_use", "DELETE", "/identifiers/"+list.Data[0].ID, "", "", nil)
	if n := e.count(t, `SELECT count(*) FROM account_identifiers WHERE kind = 'username'`); n != 1 {
		t.Errorf("%d usernames, want the last one", n)
	}
	other := e.browser(t)
	id = other.start(t, nil)
	page := other.toPassword(t, id, "ANA_B")
	if ok := other.do(t, "POST", "/login/password", url.Values{"authRequest": {id}, "csrf": {csrfOf(t, page.body)}, "identifier": {"ana_b"}, "password": {userPassword}}, nil); ok.status != 303 {
		t.Errorf("sign-in with a username = %d", ok.status)
	}

	e.age(t)
	m.want(t, 403, "reauthentication_required", "POST", "/identifiers", `{"kind":"email","value":"third@example.com"}`, "", nil)
	m.want(t, 403, "reauthentication_required", "POST", "/username:change", `{"username":"other"}`, "", nil)
	m.want(t, 403, "reauthentication_required", "DELETE", "/identifiers/"+username.ID, "", "", nil)
	for action, want := range map[string]int{"identifier.added": 3, "identifier.removed": 2, "identifier.primary_changed": 2} {
		if n := e.auditedOwn(t, action); n < want {
			t.Errorf("%s audited %d times, want %d", action, n, want)
		}
	}
}

type credentialsDTO struct {
	Password          *struct{}
	Totp, Passkeys    []struct{ ID, Label string }
	SmsIdentifierID   *string `json:"sms_identifier_id"`
	RecoveryCodesLeft int     `json:"recovery_codes_left"`
}

// TestMyCredentials: factors come and go, and removing one, like a new
// password, signs the other browsers out (docs/04 F10).
func TestMyCredentials(t *testing.T) {
	e := newEnv(t, fastArgon2)
	m := e.meAPI(t)
	others := func() int {
		t.Helper()
		return e.count(t, `SELECT count(*) FROM iam_sessions WHERE account_id = $1 AND status = 'active'`, e.acct.ID) - 1
	}

	m.want(t, 422, "password_incorrect", "POST", "/credentials/password:change", `{"current_password":"wrong","new_password":"`+newPassword+`"}`, "", nil)
	m.want(t, 422, "password_refused", "POST", "/credentials/password:change", `{"current_password":"`+userPassword+`","new_password":"short"}`, "", nil)
	e.browser(t).signedIn(t)
	m.want(t, 204, "", "POST", "/credentials/password:change", `{"current_password":"`+userPassword+`","new_password":"`+newPassword+`"}`, "", nil)
	if n := others(); n != 0 {
		t.Errorf("%d other sessions after the password changed", n)
	}

	m.want(t, 409, "invalid_state", "POST", "/credentials/recovery-codes:regenerate", "", "", nil)
	var totp struct{ ID, Secret string }
	m.want(t, 201, "", "POST", "/credentials/totp", `{"label":"Phone"}`, "", &totp)
	m.want(t, 422, "code_invalid", "POST", "/credentials/totp/"+totp.ID+":confirm", `{"code":"000000"}`, "", nil)
	var codes struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}
	m.want(t, 200, "", "POST", "/credentials/totp/"+totp.ID+":confirm", `{"code":"`+totpAt(t, totp.Secret, 0)+`"}`, "", &codes)
	if len(codes.RecoveryCodes) != 10 {
		t.Fatalf("%d recovery codes", len(codes.RecoveryCodes))
	}
	first := codes.RecoveryCodes[0]
	// This session just used the app, so it may go on.
	m.want(t, 200, "", "POST", "/credentials/recovery-codes:regenerate", "", "", &codes)
	if len(codes.RecoveryCodes) != 10 || codes.RecoveryCodes[0] == first {
		t.Error("the recovery codes were not replaced")
	}

	key := passkeytest.New(e.srv.URL, rpID)
	var o struct {
		CeremonyID string         `json:"ceremony_id"`
		PublicKey  map[string]any `json:"public_key"`
	}
	m.want(t, 200, "", "POST", "/credentials/passkeys:begin", "", "", &o)
	body, _ := json.Marshal(map[string]any{"ceremony_id": o.CeremonyID, "credential": json.RawMessage(key.Create(t, o.PublicKey)), "label": "Laptop"})
	m.want(t, 201, "", "POST", "/credentials/passkeys", string(body), "", nil)
	m.want(t, 422, "passkey_refused", "POST", "/credentials/passkeys", string(body), "", nil) // a ceremony works once

	var list credentialsDTO
	m.want(t, 200, "", "GET", "/credentials", "", "", &list)
	if list.Password == nil || len(list.Totp) != 1 || list.Totp[0].Label != "Phone" || len(list.Passkeys) != 1 || list.Passkeys[0].Label != "Laptop" ||
		list.RecoveryCodesLeft != 10 || list.SmsIdentifierID != nil {
		t.Fatalf("%+v", list)
	}

	// Another browser knows the password only: it cannot take the factors away.
	thief := meAPI{b: e.browser(t), h: m.h}
	id := thief.b.start(t, nil)
	thief.b.submitPassword(t, id, thief.b.toPassword(t, id, userEmail), userEmail, newPassword)
	thief.want(t, 403, "reauthentication_required", "DELETE", "/credentials/totp/"+totp.ID, "", "", nil)
	thief.want(t, 403, "reauthentication_required", "DELETE", "/credentials/passkeys/"+list.Passkeys[0].ID, "", "", nil)
	thief.want(t, 403, "reauthentication_required", "POST", "/credentials/password:change", `{"current_password":"`+newPassword+`","new_password":"another-long-password-1"}`, "", nil)
	thief.want(t, 403, "reauthentication_required", "POST", "/credentials/recovery-codes:regenerate", "", "", nil)
	thief.want(t, 403, "reauthentication_required", "POST", ":delete", "", "", nil)

	m.want(t, 204, "", "DELETE", "/credentials/totp/"+totp.ID, "", "", nil)
	if n := others(); n != 0 {
		t.Errorf("%d other sessions after a factor was removed", n)
	}
	m.want(t, 404, "not_found", "DELETE", "/credentials/totp/"+totp.ID, "", "", nil)
	m.want(t, 204, "", "DELETE", "/credentials/passkeys/"+list.Passkeys[0].ID, "", "", nil)

	// SMS: only a verified phone that a Tenant sends to. In a new session: the
	// other one has passed a second factor.
	m = meAPI{b: e.browser(t), h: m.h}
	id = m.b.start(t, nil)
	m.b.submitPassword(t, id, m.b.toPassword(t, id, userEmail), userEmail, newPassword)
	e.addPhone(t, e.acct.ID, userPhone)
	var idents struct{ Data []identifierDTO }
	m.want(t, 200, "", "GET", "/identifiers", "", "", &idents)
	for _, i := range idents.Data {
		if i.Kind == "email" {
			m.want(t, 422, "validation_failed", "POST", "/credentials/sms", `{"identifier_id":"`+i.ID+`"}`, "", nil)
			continue
		}
		m.want(t, 200, "", "POST", "/credentials/sms", `{"identifier_id":"`+i.ID+`"}`, "", &list)
		if list.SmsIdentifierID == nil || *list.SmsIdentifierID != i.ID {
			t.Errorf("sms factor = %v", list.SmsIdentifierID)
		}
		m.want(t, 403, "reauthentication_required", "DELETE", "/credentials/sms", "", "", nil) // now it is asked for
		if err := e.accounts.SendSMSCode(t.Context(), m.caller(t)); err != nil {
			t.Fatal(err)
		}
		_, code := e.out.lastSMS(t, 1)
		if err := e.accounts.CheckSMSCode(t.Context(), m.caller(t), code); err != nil {
			t.Fatal(err)
		}
		m.want(t, 409, "in_use", "DELETE", "/identifiers/"+i.ID, "", "", nil)
		m.want(t, 204, "", "DELETE", "/credentials/sms", "", "", nil)
		m.want(t, 204, "", "DELETE", "/credentials/sms", "", "", nil) // off already
	}
	for _, action := range []string{"credential.changed", "mfa.enrolled", "mfa.removed", "mfa.recovery_codes.regenerated"} {
		if e.auditedOwn(t, action) == 0 {
			t.Errorf("%s is not audited", action)
		}
	}
}

// TestDeleteMe: a deletion signs out, ends the Memberships and can be taken
// back (docs/04 F15).
func TestDeleteMe(t *testing.T) {
	e := newEnv(t, fastArgon2)
	m := e.meAPI(t)
	tok := m.b.exchange(t, m.b.code(t, "openid offline_access"))
	e.age(t)
	m.want(t, 403, "reauthentication_required", "POST", ":delete", "", "", nil)
	e.exec(t, `UPDATE iam_sessions SET auth_time = now() WHERE account_id = $1`, e.acct.ID)
	e.forgetSessions(t)
	var out struct {
		Status string
	}
	m.want(t, 202, "", "POST", ":delete", "", "", &out)
	if out.Status != "pending_deletion" {
		t.Errorf("%+v", out)
	}
	if r := m.b.refresh(t, tok.RefreshToken); r.status == 200 {
		t.Error("a Grant still refreshes")
	}
	for query, want := range map[string]int{
		`SELECT count(*) FROM iam_sessions WHERE account_id = $1 AND status = 'active'`:                                                                                 0,
		`SELECT count(*) FROM memberships WHERE account_id = $1`:                                                                                                        0,
		`SELECT count(*) FROM outbox_events WHERE type = 'membership.removed' AND payload->>'reason' = 'account_deleted' AND payload->>'account_id' = $1::text`:         1,
		`SELECT count(*) FROM outbox_events WHERE type = 'account.security_notice' AND payload->>'notice' = 'deletion_requested' AND payload->>'account_id' = $1::text`: 1,
	} {
		if n := e.count(t, query, e.acct.ID); n != want {
			t.Errorf("%s = %d, want %d", query, n, want)
		}
	}
	if e.auditedOwn(t, "account.deletion_requested") != 1 {
		t.Error("not audited")
	}
}

func TestEndMySessions(t *testing.T) {
	e := newEnv(t, fastArgon2)
	m := e.meAPI(t)
	e.browser(t).signedIn(t)
	m.want(t, 204, "", "DELETE", "/sessions", "", "", nil)
	if n := e.count(t, `SELECT count(*) FROM iam_sessions WHERE account_id = $1 AND status = 'active'`, e.acct.ID); n != 0 {
		t.Errorf("%d sessions left", n)
	}
	if r := m.b.do(t, "GET", web.LoginPath+"?authRequest="+m.b.start(t, nil), nil, nil); r.status != 200 || !strings.Contains(r.body, `name="identifier"`) {
		t.Errorf("the ended session still signs in: %d", r.status)
	}
}

// TestDeletionNoticeBySMS: an Account with only a phone hears of its
// deletion, though no Tenant is left to pay for the message.
func TestDeletionNoticeBySMS(t *testing.T) {
	e := newEnv(t, fastArgon2)
	m := e.meAPI(t)
	e.addPhone(t, e.acct.ID, userPhone)
	e.exec(t, `DELETE FROM account_identifiers WHERE account_id = $1 AND kind = 'email'`, e.acct.ID)
	m.want(t, 202, "", "POST", ":delete", "", "", nil)
	d := events.NewDispatcher(e.d.Pool)
	d.Handle(session.EventSecurityNotice, notice.New(e.contact).Handle)
	if _, err := d.DispatchOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := len(e.out.sms); n != 1 || e.out.sms[0].To != userPhone {
		t.Errorf("sms: %+v", e.out.sms)
	}
}

// TestStaleEnrollment: what was begun with the password alone cannot be
// completed once the Account has a second factor.
func TestStaleEnrollment(t *testing.T) {
	e := newEnv(t, fastArgon2)
	thief, owner := e.meAPI(t), e.meAPI(t)
	var stale, totp struct{ ID, Secret string }
	thief.want(t, 201, "", "POST", "/credentials/totp", `{"label":"Thief"}`, "", &stale)
	var o struct {
		CeremonyID string         `json:"ceremony_id"`
		PublicKey  map[string]any `json:"public_key"`
	}
	thief.want(t, 200, "", "POST", "/credentials/passkeys:begin", "", "", &o)
	passkey, _ := json.Marshal(map[string]any{"ceremony_id": o.CeremonyID, "credential": json.RawMessage(passkeytest.New(e.srv.URL, rpID).Create(t, o.PublicKey)), "label": "Thief"})

	e.addPhone(t, e.acct.ID, userPhone)
	phone := "idf_" + e.query(t, `SELECT id::text FROM account_identifiers WHERE account_id = $1 AND kind = 'phone'`, e.acct.ID)
	owner.want(t, 200, "", "POST", "/credentials/sms", `{"identifier_id":"`+phone+`"}`, "", nil)

	thief.want(t, 403, "reauthentication_required", "POST", "/credentials/totp/"+stale.ID+":confirm", `{"code":"`+totpAt(t, stale.Secret, 0)+`"}`, "", nil)
	thief.want(t, 403, "reauthentication_required", "POST", "/credentials/passkeys", string(passkey), "", nil)
	thief.want(t, 403, "reauthentication_required", "POST", "/credentials/totp", `{}`, "", &totp)
	var idents struct{ Data []identifierDTO }
	thief.want(t, 200, "", "GET", "/identifiers", "", "", &idents)
	for _, i := range idents.Data {
		if i.Value == userPhone {
			t.Error("the phone of the codes is shown before the second factor")
		}
	}
}

// TestUncheckedPasswordIsNoSuccess: when a password could not be checked, the
// wrong ones before it still count, here and on the sign-in form.
func TestUncheckedPasswordIsNoSuccess(t *testing.T) {
	e := newEnv(t, fastArgon2)
	c := e.meAPI(t).caller(t)
	deps := e.accounts.Deps
	// Test runs share the Redis: a key of its own, so that none counts another's.
	deps.Attempts = account.Attempts{Limiter: ratelimit.New(e.rdb), Subjects: ratelimit.Subjects(uuid.NewString()), Policy: ratelimit.FailurePolicy{
		Window: 15 * time.Minute, BackoffAfter: 3, BackoffBase: time.Minute, BackoffMax: time.Minute, LockAfter: 3, LockFor: 15 * time.Minute,
	}}
	works := account.New(deps)
	pool, err := db.Open(t.Context(), config.Secret(e.d.AppURL))
	if err != nil {
		t.Fatal(err)
	}
	pool.Close()
	hasher, err := identity.NewHasher(fastArgon2, identity.PoolConfig{Workers: 1, Wait: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	deps.Passwords = identity.NewPasswords(pool, hasher, identity.NewBreachCheck(nil), nil)
	broken := account.New(deps)

	for range 2 {
		if err := works.ChangePassword(t.Context(), c, "wrong", newPassword); !errors.Is(err, identity.ErrWrongPassword) {
			t.Fatalf("wrong password: %v", err)
		}
	}
	if err := broken.ChangePassword(t.Context(), c, "wrong", newPassword); err == nil || errors.Is(err, identity.ErrWrongPassword) {
		t.Fatalf("without a database: %v", err)
	}
	var limited *account.TooManyAttemptsError
	if err := works.ChangePassword(t.Context(), c, userPassword, newPassword); !errors.As(err, &limited) {
		t.Errorf("the count was cleared: %v", err)
	}
}
