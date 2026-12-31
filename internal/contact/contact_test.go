package contact

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/notify"
	"github.com/fireab/iam/internal/platform/config"
	"github.com/fireab/iam/internal/platform/crypto"
	"github.com/fireab/iam/internal/platform/db/dbtest"
	"github.com/fireab/iam/internal/platform/redis"
	"github.com/fireab/iam/internal/platform/testenv"
	"github.com/fireab/iam/internal/policy"
	"github.com/fireab/iam/internal/ratelimit"
	"github.com/fireab/iam/internal/tenancy"
)

type gateway struct {
	last  notify.SMS
	email notify.Email
	n     int
	err   error
}

func (g *gateway) SendSMS(_ context.Context, m notify.SMS) error {
	g.last, g.n = m, g.n+1
	return g.err
}

func (g *gateway) SendEmail(_ context.Context, m notify.Email) error { g.email = m; return g.err }

type world struct {
	*Service
	d       *dbtest.DB
	rdb     *redis.Client
	gw      *gateway
	tenant  uuid.UUID
	account uuid.UUID
}

func newWorld(t *testing.T, limits Limits) world {
	t.Helper()
	rdb, err := redis.Open(config.Secret(testenv.Get(t, "IAM_TEST_REDIS_URL")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rdb.Close() })
	ctx := context.Background()
	w := world{d: dbtest.New(t), rdb: rdb, gw: &gateway{}}
	system := audit.Actor{Type: audit.ActorSystem}
	if err := w.d.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		ten, err := tenancy.CreateTenant(ctx, tx, "acme", "Acme", system)
		if err != nil {
			return err
		}
		acc, _, err := identity.CreateAccount(ctx, tx, identity.NewAccount{Email: "ana@example.com", Status: identity.StatusActive}, system)
		w.tenant, w.account = ten.ID, acc.ID
		return err
	}); err != nil {
		t.Fatal(err)
	}
	line, _ := crypto.GenerateKeyLine(1)
	keyring, _ := crypto.ParseKeyring([]byte(line))
	otps, err := identity.NewOTPs(rdb, keyring)
	if err != nil {
		t.Fatal(err)
	}
	// The country counter is shared by every run on this Redis.
	_ = rdb.Del(ctx, redis.RateLimitKey(redis.RateLimitCountry, "sms", "ET")).Err()
	w.Service = New(w.d.Pool, otps, notify.Notifier{Email: w.gw, SMS: w.gw}, ratelimit.New(rdb), limits)
	return w
}

var numbers atomic.Int64

// phone returns a new recipient (each has its own one-minute throttle).
func (w world) phone() To {
	n := numbers.Add(1)
	return To{AccountID: w.account, Kind: identity.KindPhone, Value: "+2519112345" + string(rune('0'+n/10)) + string(rune('0'+n%10))}
}

func (w world) in(budget int) Origin {
	return Origin{TenantID: w.tenant, About: w.tenant, SMS: &policy.SMS{AllowedCountries: []string{"ET"}, DailyBudget: &budget},
		Locale: "en", RemoteIP: uuid.NewString(), By: audit.Actor{Type: audit.ActorAccount, ID: &w.account}}
}

var roomy = ratelimit.Rule{Limit: 1000, Window: time.Hour}

// TestSignedOutBudget: messages to people who are not signed in use at most
// half of the Tenant's budget.
func TestSignedOutBudget(t *testing.T) {
	w := newWorld(t, Limits{roomy, roomy, roomy})
	c := w.in(4)
	c.SignedOut = true
	to := w.phone()
	data := notify.CodeData{Code: "04213312", Minutes: 15}
	for i, want := range []error{nil, nil, ErrBudget} {
		if err := w.Message(context.Background(), to, c, notify.KindReset, data); !errors.Is(err, want) {
			t.Errorf("signed out %d: %v, want %v", i, err, want)
		}
	}
	c.SignedOut = false
	if err := w.Message(context.Background(), to, c, notify.KindReset, data); err != nil {
		t.Errorf("signed in: %v", err)
	}
}

func TestDailyBudget(t *testing.T) {
	w := newWorld(t, Limits{roomy, roomy, roomy})
	ctx := context.Background()
	for range 2 {
		if err := w.Send(ctx, w.phone(), w.in(2)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Send(ctx, w.phone(), w.in(2)); !errors.Is(err, ErrBudget) || w.gw.n != 2 {
		t.Errorf("over the budget: %v, %d sent", err, w.gw.n)
	}
	if err := w.Send(ctx, w.phone(), w.in(0)); !errors.Is(err, ErrBudget) || w.gw.n != 2 {
		t.Errorf("budget 0: %v, %d sent", err, w.gw.n)
	}
	// A failed delivery stays counted: it may have been charged.
	w.gw.err = errors.New("down")
	if err := w.Send(ctx, w.phone(), w.in(3)); err == nil || errors.Is(err, ErrBudget) {
		t.Errorf("gateway down: %v", err)
	}
	w.gw.err = nil
	if err := w.Send(ctx, w.phone(), w.in(3)); !errors.Is(err, ErrBudget) {
		t.Errorf("after the failure: %v", err)
	}
	// Email is not part of it.
	if err := w.Send(ctx, To{AccountID: w.account, Kind: identity.KindEmail, Value: "ana@example.com"}, w.in(0)); err != nil || !strings.Contains(w.gw.email.Text, "10 minutes") {
		t.Errorf("email: %v %+v", err, w.gw.email)
	}
	// Audited on the Tenant's chain, without the number.
	var n, leaks int
	if err := w.d.Pool.InTenantTx(ctx, w.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE details::text LIKE '%2519%') FROM audit_events WHERE action = 'sms.sent'`).Scan(&n, &leaks)
	}); err != nil || n != 3 || leaks != 0 {
		t.Errorf("audit: %d events, %d with a number, %v", n, leaks, err)
	}
}

func TestSMSLimits(t *testing.T) {
	one := ratelimit.Rule{Limit: 1, Window: time.Hour}
	ctx := context.Background()
	limited := func(t *testing.T, w world, first, second To, a, b Origin) {
		t.Helper()
		if err := w.Send(ctx, first, a); err != nil {
			t.Fatal(err)
		}
		var le *LimitedError
		if err := w.Send(ctx, second, b); !errors.As(err, &le) || le.RetryAfter <= 0 || w.gw.n != 1 {
			t.Errorf("second SMS: %v, %d sent", err, w.gw.n)
		}
	}
	t.Run("number, from another Account", func(t *testing.T) {
		w := newWorld(t, Limits{one, roomy, roomy})
		a := w.phone()
		b := a
		b.AccountID = uuid.New()
		limited(t, w, a, b, w.in(9), w.in(9))
	})
	t.Run("account, to another number", func(t *testing.T) {
		w := newWorld(t, Limits{one, roomy, roomy})
		limited(t, w, w.phone(), w.phone(), w.in(9), w.in(9))
	})
	t.Run("ip", func(t *testing.T) {
		w := newWorld(t, Limits{roomy, one, roomy})
		c := w.in(9)
		limited(t, w, w.phone(), w.phone(), c, c)
	})
	t.Run("country", func(t *testing.T) {
		w := newWorld(t, Limits{roomy, roomy, one})
		limited(t, w, w.phone(), w.phone(), w.in(9), w.in(9))
	})
	t.Run("without Redis nothing is sent", func(t *testing.T) {
		w := newWorld(t, Limits{roomy, roomy, roomy})
		_ = w.rdb.Close()
		if err := w.admit(ctx, w.phone(), "ET", w.in(9), notify.KindCode); err == nil {
			t.Error("admitted")
		}
	})
}

func TestCountryAndProvider(t *testing.T) {
	w := newWorld(t, Limits{roomy, roomy, roomy})
	ctx := context.Background()
	kenya := To{AccountID: w.account, Kind: identity.KindPhone, Value: "+254712345678"}
	if err := w.Send(ctx, kenya, w.in(9)); !errors.Is(err, ErrCountry) {
		t.Errorf("Kenya: %v", err)
	}
	w.notifier = notify.Notifier{}
	if err := w.Send(ctx, w.phone(), w.in(9)); !errors.Is(err, ErrUnavailable) || w.Sends(identity.KindPhone) || w.Sends(identity.KindEmail) {
		t.Errorf("no provider: %v", err)
	}
	var none *Service
	if none.Sends(identity.KindPhone) || w.gw.n != 0 {
		t.Error("a nil service sends")
	}
}

func TestCodeWorksOnceForItsAccount(t *testing.T) {
	w := newWorld(t, Limits{roomy, roomy, roomy})
	ctx := context.Background()
	to := w.phone()
	if err := w.Send(ctx, to, w.in(9)); err != nil {
		t.Fatal(err)
	}
	code := regexp.MustCompile(`\d{6}`).FindString(w.gw.last.Text)
	other := to
	other.AccountID = uuid.New()
	if err := w.Check(ctx, other, code); !errors.Is(err, identity.ErrCodeInvalid) {
		t.Errorf("another Account: %v", err)
	}
	if err := w.Check(ctx, to, code); err != nil {
		t.Errorf("right code: %v", err)
	}
	if err := w.Check(ctx, to, code); !errors.Is(err, identity.ErrCodeInvalid) {
		t.Errorf("second use: %v", err)
	}
}

func TestUndeliveredCodeIsWithdrawn(t *testing.T) {
	w := newWorld(t, Limits{roomy, roomy, roomy})
	ctx := context.Background()
	to := w.phone()
	w.gw.err = errors.New("down")
	if err := w.Send(ctx, to, w.in(9)); err == nil {
		t.Fatal("a failed delivery succeeded")
	}
	code := regexp.MustCompile(`\d{6}`).FindString(w.gw.last.Text)
	if err := w.Check(ctx, to, code); !errors.Is(err, identity.ErrCodeInvalid) {
		t.Errorf("undelivered code: %v", err)
	}
	// No minute to wait for a code that never left, but it counted.
	for range 4 {
		if err := w.Send(ctx, to, w.in(9)); err == nil || errors.Is(err, identity.ErrResendTooSoon) {
			t.Errorf("again: %v", err)
		}
	}
	if err := w.Send(ctx, to, w.in(9)); !errors.Is(err, identity.ErrTooManyResends) {
		t.Errorf("sixth send: %v", err)
	}
}

func TestTenantTemplates(t *testing.T) {
	w := newWorld(t, Limits{roomy, roomy, roomy})
	ctx := context.Background()
	set := func(locale, body string) {
		t.Helper()
		if err := w.d.Pool.InTenantTx(ctx, w.tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO notification_templates (id, tenant_id, kind, channel, locale, body) VALUES ($1, $2, 'code', 'sms', $3, $4)
				ON CONFLICT (tenant_id, kind, channel, locale) DO UPDATE SET body = EXCLUDED.body`, uuid.New(), w.tenant, locale, body)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	send := func(locale string) string {
		t.Helper()
		c := w.in(100)
		c.Locale = locale
		if err := w.Send(ctx, w.phone(), c); err != nil {
			t.Fatal(err)
		}
		return w.gw.last.Text
	}
	set("en", "Acme code {{.Code}}")
	if got := send("en"); !strings.HasPrefix(got, "Acme code ") {
		t.Errorf("en = %q", got)
	}
	// The user's language wins over the Tenant's text in another one.
	if got := send("am"); !strings.Contains(got, "የማረጋገጫ") {
		t.Errorf("am = %q", got)
	}
	// A locale the platform has no text for: the Tenant's English.
	if got := send("fr"); !strings.HasPrefix(got, "Acme code ") {
		t.Errorf("fr = %q", got)
	}
	// Whoever only pays for an SMS has no say in its text.
	c := w.in(100)
	c.About = uuid.Nil
	if err := w.Send(ctx, w.phone(), c); err != nil || !strings.Contains(w.gw.last.Text, "is your verification code") {
		t.Errorf("not about the Tenant = %q %v", w.gw.last.Text, err)
	}
	set("en", "{{.Code}}"+strings.Repeat("x", 400))
	if got := send("en"); !strings.Contains(got, "is your verification code") {
		t.Errorf("too long = %q", got)
	}
	// A broken text falls back instead of locking Members out.
	set("en", "{{.Secret}} {{.Code}}")
	if got := send("en"); !strings.Contains(got, "is your verification code") {
		t.Errorf("broken = %q", got)
	}
}
