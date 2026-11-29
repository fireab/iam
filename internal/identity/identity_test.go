package identity

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/notify"
	"github.com/fireab/iam/internal/platform/config"
	"github.com/fireab/iam/internal/platform/crypto"
	"github.com/fireab/iam/internal/platform/db/dbtest"
	"github.com/fireab/iam/internal/platform/redis"
)

var system = audit.Actor{Type: audit.ActorSystem}

func create(t *testing.T, d *dbtest.DB, email string) (Account, Identifier) {
	t.Helper()
	var acc Account
	var ident Identifier
	err := d.Pool.InAccountTx(context.Background(), func(tx pgx.Tx) error {
		var err error
		acc, ident, err = CreateAccount(context.Background(), tx, NewAccount{Email: email}, system)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return acc, ident
}

func auditCount(t *testing.T, d *dbtest.DB, action string, account uuid.UUID) int {
	t.Helper()
	var n int
	err := d.Pool.InPlatformTx(context.Background(), func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(),
			`SELECT count(*) FROM audit_events WHERE action = $1 AND subject_account_id = $2`, action, account).Scan(&n)
	})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestEmailIsGloballyUniqueCaseInsensitive(t *testing.T) {
	d := dbtest.New(t)
	ctx := context.Background()
	acc, ident := create(t, d, "Ana@Example.com")
	if ident.Value != "ana@example.com" || !ident.Primary || ident.Verified() || acc.Status != StatusPending || acc.Locale != "en" {
		t.Fatalf("account %+v identifier %+v", acc, ident)
	}
	err := d.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		_, _, err := CreateAccount(ctx, tx, NewAccount{Email: " ANA@example.COM "}, system)
		return err
	})
	if !errors.Is(err, ErrIdentifierTaken) {
		t.Fatalf("second account with the same email: %v, want ErrIdentifierTaken", err)
	}
	// Adding it to another Account is refused too.
	other, _ := create(t, d, "bob@example.com")
	err = d.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		_, err := AddEmail(ctx, tx, other.ID, "ana@EXAMPLE.com", system)
		return err
	})
	if !errors.Is(err, ErrIdentifierTaken) {
		t.Fatalf("AddEmail with a taken email: %v", err)
	}
	// The database itself refuses an unnormalised value.
	err = d.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO account_identifiers (id, account_id, kind, value_norm) VALUES ($1, $2, 'email', 'Ana@Example.com')`, uuid.New(), other.ID)
		return err
	})
	if err == nil {
		t.Fatal("database accepted an unnormalised email")
	}
	// Lookup works with any spelling.
	_ = d.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		got, err := LookupEmail(ctx, tx, "ANA@example.com")
		if err != nil || got.AccountID != acc.ID {
			t.Errorf("lookup = %+v, %v", got, err)
		}
		if _, err := LookupEmail(ctx, tx, "nobody@example.com"); !errors.Is(err, ErrNotFound) {
			t.Errorf("unknown lookup = %v", err)
		}
		return nil
	})
}

func TestConcurrentSignupsGetOneAccount(t *testing.T) {
	d := dbtest.New(t)
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins, taken := 0, 0
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := d.Pool.InAccountTx(context.Background(), func(tx pgx.Tx) error {
				_, _, err := CreateAccount(context.Background(), tx, NewAccount{Email: "race@example.com"}, system)
				return err
			})
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				wins++
			case errors.Is(err, ErrIdentifierTaken):
				taken++
			default:
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if wins != 1 || taken != 7 {
		t.Fatalf("wins=%d taken=%d, want 1 and 7", wins, taken)
	}
}

func TestCreateAccountAuditedInSameTransaction(t *testing.T) {
	d := dbtest.New(t)
	ctx := context.Background()
	acc, _ := create(t, d, "audited@example.com")
	if n := auditCount(t, d, "account.created", acc.ID); n != 1 {
		t.Fatalf("%d account.created events, want 1", n)
	}
	// The outbox event commits with it, carrying no email.
	_ = d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		var payload string
		if err := tx.QueryRow(ctx, `SELECT payload::text FROM outbox_events WHERE type = 'account.created' AND payload->>'account_id' = $1`, acc.ID.String()).Scan(&payload); err != nil {
			t.Fatalf("account.created outbox event: %v", err)
		}
		if strings.Contains(payload, "audited@") {
			t.Errorf("outbox payload contains the email: %s", payload)
		}
		return nil
	})
	// A rolled-back creation leaves neither the Account nor its event.
	var rolled uuid.UUID
	errAbort := errors.New("abort")
	err := d.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		a, _, err := CreateAccount(ctx, tx, NewAccount{Email: "rolled@example.com"}, system)
		rolled = a.ID
		if err != nil {
			return err
		}
		return errAbort
	})
	if !errors.Is(err, errAbort) {
		t.Fatal(err)
	}
	if n := auditCount(t, d, "account.created", rolled); n != 0 {
		t.Errorf("rolled-back account left %d audit events", n)
	}
	_ = d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		var n int
		_ = tx.QueryRow(ctx, `SELECT count(*) FROM outbox_events WHERE payload->>'account_id' = $1`, rolled.String()).Scan(&n)
		if n != 0 {
			t.Errorf("rolled-back account left %d outbox events", n)
		}
		return nil
	})
	_ = d.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		if _, err := GetAccount(ctx, tx, rolled); !errors.Is(err, ErrNotFound) {
			t.Errorf("rolled-back account exists: %v", err)
		}
		return nil
	})
	// No email address in the audit log.
	_ = d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		var details string
		if err := tx.QueryRow(ctx, `SELECT details::text FROM audit_events WHERE subject_account_id = $1`, acc.ID).Scan(&details); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(details, "audited@") {
			t.Errorf("audit details contain the email: %s", details)
		}
		return nil
	})
}

func TestVerifyAndSetPrimary(t *testing.T) {
	d := dbtest.New(t)
	ctx := context.Background()
	acc, first := create(t, d, "first@example.com")
	err := d.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		second, err := AddEmail(ctx, tx, acc.ID, "second@example.com", system)
		if err != nil {
			return err
		}
		if second.Primary {
			t.Error("added email is primary")
		}
		if err := SetPrimary(ctx, tx, acc.ID, second, system); !errors.Is(err, ErrNotVerified) {
			t.Errorf("SetPrimary unverified = %v", err)
		}
		if second, err = MarkVerified(ctx, tx, second.ID, system); err != nil {
			return err
		}
		if _, err := MarkVerified(ctx, tx, second.ID, system); err != nil { // idempotent, even from a stale copy
			return err
		}
		if err := SetPrimary(ctx, tx, uuid.New(), second, system); !errors.Is(err, ErrNotFound) {
			t.Errorf("SetPrimary for another account = %v", err)
		}
		return SetPrimary(ctx, tx, acc.ID, second, system)
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = d.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		ids, err := ListIdentifiers(ctx, tx, acc.ID)
		if err != nil {
			t.Fatal(err)
		}
		for _, i := range ids {
			if (i.ID == first.ID) == i.Primary {
				t.Errorf("identifier %s primary=%v after switching", i.Value, i.Primary)
			}
		}
		return nil
	})
	if n := auditCount(t, d, "identifier.verified", acc.ID); n != 1 {
		t.Errorf("%d identifier.verified events, want 1 (second verify is a no-op)", n)
	}
	if n := auditCount(t, d, "identifier.primary_changed", acc.ID); n != 1 {
		t.Errorf("%d identifier.primary_changed events, want 1", n)
	}
}

// --- one-time codes (need Redis) ---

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

func testOTPs(t *testing.T) (*OTPs, *redis.Client) {
	t.Helper()
	rdb := testRedis(t)
	line, err := crypto.GenerateKeyLine(1)
	if err != nil {
		t.Fatal(err)
	}
	kr, err := crypto.ParseKeyring([]byte(line))
	if err != nil {
		t.Fatal(err)
	}
	o, err := NewOTPs(rdb, kr)
	if err != nil {
		t.Fatal(err)
	}
	return o, rdb
}

func uniqueEmail(t *testing.T) string {
	return fmt.Sprintf("%s-%d@example.com", strings.ToLower(t.Name()), time.Now().UnixNano())
}

func TestCodeIsSingleUseAndHashed(t *testing.T) {
	o, rdb := testOTPs(t)
	ctx := context.Background()
	email := uniqueEmail(t)
	code, err := o.Issue(ctx, redis.OTPVerify, email)
	if err != nil || len(code) != 6 {
		t.Fatalf("issue = %q, %v", code, err)
	}
	stored, err := rdb.HGetAll(ctx, o.key(redis.OTPVerify, email)).Result()
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range stored {
		if strings.Contains(v, code) {
			t.Errorf("field %s stores the code: %q", k, v)
		}
	}
	if ttl := rdb.TTL(ctx, o.key(redis.OTPVerify, email)).Val(); ttl <= 0 || ttl > redis.OTPTTL {
		t.Errorf("ttl = %v", ttl)
	}
	// Bound to purpose: the same code does not work for login.
	if err := o.Check(ctx, redis.OTPLogin, email, code); !errors.Is(err, ErrCodeInvalid) {
		t.Errorf("code accepted for another purpose: %v", err)
	}
	if err := o.Check(ctx, redis.OTPVerify, email, code); err != nil {
		t.Fatalf("right code: %v", err)
	}
	if err := o.Check(ctx, redis.OTPVerify, email, code); !errors.Is(err, ErrCodeInvalid) {
		t.Fatalf("code reused: %v", err)
	}
}

func TestCodeExpires(t *testing.T) {
	o, rdb := testOTPs(t)
	ctx := context.Background()
	email := uniqueEmail(t)
	code, err := o.Issue(ctx, redis.OTPVerify, email)
	if err != nil {
		t.Fatal(err)
	}
	// Fast-forward expiry.
	rdb.PExpire(ctx, o.key(redis.OTPVerify, email), time.Millisecond)
	time.Sleep(20 * time.Millisecond)
	if err := o.Check(ctx, redis.OTPVerify, email, code); !errors.Is(err, ErrCodeInvalid) {
		t.Fatalf("expired code: %v", err)
	}
}

func TestCodeLocksAfterFiveWrongAttempts(t *testing.T) {
	o, _ := testOTPs(t)
	ctx := context.Background()
	email := uniqueEmail(t)
	code, err := o.Issue(ctx, redis.OTPVerify, email)
	if err != nil {
		t.Fatal(err)
	}
	wrong := "000000"
	if wrong == code {
		wrong = "111111"
	}
	for i := 1; i <= otpMaxAttempts; i++ {
		err := o.Check(ctx, redis.OTPVerify, email, wrong)
		want := ErrCodeInvalid
		if i == otpMaxAttempts {
			want = ErrCodeLocked
		}
		if !errors.Is(err, want) {
			t.Fatalf("attempt %d: %v, want %v", i, err, want)
		}
	}
	if err := o.Check(ctx, redis.OTPVerify, email, code); !errors.Is(err, ErrCodeLocked) {
		t.Fatalf("right code after lock: %v", err)
	}
	// A new code cannot be requested to escape the lock.
	o.now = func() time.Time { return time.Now().Add(time.Hour) }
	if _, err := o.Issue(ctx, redis.OTPVerify, email); !errors.Is(err, ErrCodeLocked) {
		t.Fatalf("issue while locked: %v", err)
	}
}

func TestResendDoesNotResetAttempts(t *testing.T) {
	o, _ := testOTPs(t)
	ctx := context.Background()
	email := uniqueEmail(t)
	now := time.Now()
	o.now = func() time.Time { return now }
	code, err := o.Issue(ctx, redis.OTPVerify, email)
	if err != nil {
		t.Fatal(err)
	}
	wrong := "000000"
	if wrong == code {
		wrong = "111111"
	}
	for range otpMaxAttempts - 1 {
		_ = o.Check(ctx, redis.OTPVerify, email, wrong)
	}
	now = now.Add(otpResendAfter)
	code, err = o.Issue(ctx, redis.OTPVerify, email)
	if err != nil {
		t.Fatal(err)
	}
	if code == wrong {
		wrong = "222222"
	}
	if err := o.Check(ctx, redis.OTPVerify, email, wrong); !errors.Is(err, ErrCodeLocked) {
		t.Fatalf("fifth wrong attempt after a resend: %v, want locked", err)
	}
	if err := o.Check(ctx, redis.OTPVerify, email, code); !errors.Is(err, ErrCodeLocked) {
		t.Fatalf("new code after lock: %v", err)
	}
}

func TestConcurrentGuessesCountEveryAttempt(t *testing.T) {
	o, _ := testOTPs(t)
	ctx := context.Background()
	email := uniqueEmail(t)
	code, err := o.Issue(ctx, redis.OTPVerify, email)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	accepted := 0
	for i := range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			guess := fmt.Sprintf("%06d", i)
			if guess == code {
				guess = "999999"
			}
			if err := o.Check(ctx, redis.OTPVerify, email, guess); err == nil {
				mu.Lock()
				accepted++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if accepted != 0 {
		t.Fatalf("%d wrong guesses accepted", accepted)
	}
	if err := o.Check(ctx, redis.OTPVerify, email, code); !errors.Is(err, ErrCodeLocked) {
		t.Fatalf("after 50 parallel guesses the entry is not locked: %v", err)
	}
}

func TestResendIsThrottled(t *testing.T) {
	o, _ := testOTPs(t)
	ctx := context.Background()
	email := uniqueEmail(t)
	now := time.Now()
	o.now = func() time.Time { return now }
	first, err := o.Issue(ctx, redis.OTPVerify, email)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := o.Issue(ctx, redis.OTPVerify, email); !errors.Is(err, ErrResendTooSoon) {
		t.Fatalf("immediate resend: %v", err)
	}
	var last string
	for i := 2; i <= otpMaxSends; i++ {
		now = now.Add(otpResendAfter)
		if last, err = o.Issue(ctx, redis.OTPVerify, email); err != nil {
			t.Fatalf("send %d: %v", i, err)
		}
	}
	now = now.Add(otpResendAfter)
	if _, err := o.Issue(ctx, redis.OTPVerify, email); !errors.Is(err, ErrTooManyResends) {
		t.Fatalf("send %d: %v", otpMaxSends+1, err)
	}
	// Only the newest code works.
	if first != last {
		if err := o.Check(ctx, redis.OTPVerify, email, first); !errors.Is(err, ErrCodeInvalid) {
			t.Errorf("old code still works: %v", err)
		}
	}
	if err := o.Check(ctx, redis.OTPVerify, email, last); err != nil {
		t.Errorf("newest code: %v", err)
	}
}

// --- email verification end to end ---

type capturedMail struct {
	mu   sync.Mutex
	sent []notify.Email
}

func (c *capturedMail) SendEmail(_ context.Context, e notify.Email) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sent = append(c.sent, e)
	return nil
}

func TestEmailVerificationFlow(t *testing.T) {
	d := dbtest.New(t)
	o, _ := testOTPs(t)
	ctx := context.Background()
	mail := &capturedMail{}
	v := NewEmailVerification(d.Pool, o, mail)
	email := uniqueEmail(t)
	acc, _ := create(t, d, strings.ToUpper(email))

	// Unknown addresses get no email, but the same answers as real ones,
	// including the throttle on a second request.
	unknown := "nobody-" + email
	if err := v.Send(ctx, unknown); err != nil || len(mail.sent) != 0 {
		t.Fatalf("send to unknown = %v, %d emails", err, len(mail.sent))
	}
	if err := v.Send(ctx, unknown); !errors.Is(err, ErrResendTooSoon) {
		t.Fatalf("second send to unknown = %v, want ErrResendTooSoon", err)
	}
	for i := 1; i <= otpMaxAttempts; i++ {
		_, err := v.Verify(ctx, unknown, "123456", audit.Actor{})
		if want := map[bool]error{true: ErrCodeLocked, false: ErrCodeInvalid}[i == otpMaxAttempts]; !errors.Is(err, want) {
			t.Fatalf("verify unknown attempt %d = %v, want %v", i, err, want)
		}
	}
	if err := v.Send(ctx, email); err != nil {
		t.Fatal(err)
	}
	if err := v.Send(ctx, email); !errors.Is(err, ErrResendTooSoon) {
		t.Fatalf("second send to a real address = %v, want ErrResendTooSoon", err)
	}
	if len(mail.sent) != 1 || mail.sent[0].To != email {
		t.Fatalf("sent %+v", mail.sent)
	}
	code := regexp.MustCompile(`\b\d{6}\b`).FindString(mail.sent[0].Text)
	if code == "" || strings.Contains(mail.sent[0].Subject, code) {
		t.Fatalf("code %q: must be in the body only (subject %q)", code, mail.sent[0].Subject)
	}
	// A wrong code changes nothing in the database.
	wrong := "000000"
	if wrong == code {
		wrong = "111111"
	}
	if _, err := v.Verify(ctx, email, wrong, audit.Actor{}); !errors.Is(err, ErrCodeInvalid) {
		t.Fatalf("wrong code: %v", err)
	}
	if n := auditCount(t, d, "identifier.verified", acc.ID); n != 0 {
		t.Fatalf("wrong code wrote %d identifier.verified events", n)
	}
	if _, err := v.Verify(ctx, email, "12345", audit.Actor{}); !errors.Is(err, ErrCodeInvalid) {
		t.Errorf("short code: %v", err)
	}
	ident, err := v.Verify(ctx, email, code, audit.Actor{})
	if err != nil || !ident.Verified() {
		t.Fatalf("verify = %+v, %v", ident, err)
	}
	if n := auditCount(t, d, "identifier.verified", acc.ID); n != 1 {
		t.Errorf("%d identifier.verified events, want 1", n)
	}
	// The event is the Account's own action, so it is on the Account's chain.
	_ = d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		var actorType, chain string
		if err := tx.QueryRow(ctx, `SELECT actor_type, chain_key FROM audit_events WHERE action = 'identifier.verified' AND subject_account_id = $1`, acc.ID).Scan(&actorType, &chain); err != nil {
			t.Fatal(err)
		}
		if actorType != "account" || chain != "account:"+acc.ID.String() {
			t.Errorf("actor %s chain %s", actorType, chain)
		}
		return nil
	})
	// Once verified, no more codes are sent (the entry was consumed, so no
	// throttle applies).
	if err := v.Send(ctx, email); err != nil || len(mail.sent) != 1 {
		t.Errorf("send after verify = %v, %d emails", err, len(mail.sent))
	}
}
