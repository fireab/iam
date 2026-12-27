// Package contact proves that an Account controls an email address or phone
// number by sending a one-time code to it (docs/08 §2), and guards what is
// sent by SMS against toll fraud (docs/08 §5): SMS costs money, and an
// attacker who controls the numbers earns some of it.
package contact

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/notify"
	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/platform/db/dbgen"
	"github.com/fireab/iam/internal/platform/redis"
	"github.com/fireab/iam/internal/policy"
	"github.com/fireab/iam/internal/ratelimit"
)

// ActionSMSSent audits each SMS about to be handed to the gateway, on the Tenant's
// chain: it is the Tenant's budget.
const ActionSMSSent = "sms.sent"

// Why a code is not sent. Errors of the code store (identity.ErrCodeLocked,
// ErrResendTooSoon, ErrTooManyResends) are returned as they are.
var (
	// ErrUnavailable means no provider is configured for the channel.
	ErrUnavailable = errors.New("contact: no provider for this channel")
	// ErrCountry means the Tenant does not send SMS to the number's country.
	ErrCountry = errors.New("contact: sms to this country is not allowed")
	// ErrBudget means the Tenant's daily SMS budget is spent.
	ErrBudget = errors.New("contact: the tenant's daily sms budget is spent")
)

// LimitedError refuses a message over one of the platform's limits.
type LimitedError struct{ RetryAfter time.Duration }

func (e *LimitedError) Error() string { return "contact: too many messages; retry later" }

// Limits are the platform's limits, across all Tenants. PerNumber applies
// per number and per Account (there also to email codes), so one Account cannot get
// around it by entering many numbers.
type Limits struct {
	PerNumber, PerIP, PerCountry ratelimit.Rule
}

// Service sends and checks one-time codes.
type Service struct {
	pool     *db.Pool
	otps     *identity.OTPs
	notifier notify.Notifier
	limiter  *ratelimit.Limiter
	limits   Limits
	sms      *prometheus.CounterVec
}

// New returns the service. A nil limiter sets no platform limits (tests).
func New(pool *db.Pool, otps *identity.OTPs, notifier notify.Notifier, limiter *ratelimit.Limiter, limits Limits) *Service {
	return &Service{pool: pool, otps: otps, notifier: notifier, limiter: limiter, limits: limits,
		sms: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "iam_sms_total",
			Help: "One-time code SMS by country and result: sent, failed, or why it was refused (country, number, account, ip, country_rate, budget).",
		}, []string{"result", "country"}),
	}
}

// Collectors returns the service's metrics.
func (s *Service) Collectors() []prometheus.Collector { return []prometheus.Collector{s.sms} }

// Sends reports whether codes can be sent to Identifiers of this kind.
func (s *Service) Sends(kind identity.Kind) bool {
	if s == nil {
		return false
	}
	switch kind {
	case identity.KindEmail:
		return s.notifier.Email != nil
	case identity.KindPhone:
		return s.notifier.SMS != nil
	default:
		return false
	}
}

// maxSMSLength bounds a Tenant's own SMS text: longer ones are sent, and
// charged, as many parts, while the budget counts messages.
const maxSMSLength = 320

// To is where a code goes and for whom: Value is an email address or phone
// number (Kind), normalised, that AccountID says it controls. The code works
// for this Account only.
type To struct {
	AccountID uuid.UUID
	Kind      identity.Kind
	Value     string
}

// subject is the code store's key: per Account as well as per value, so a
// code one Account asked for never proves the number to another, and one
// Account's wrong guesses do not lock another out.
func (t To) subject() string { return t.Value + "|" + t.AccountID.String() }

// SignIn is the sign-in a code is sent in: the Tenant being entered pays
// for its SMS under its Policy.
type SignIn struct {
	TenantID uuid.UUID
	SMS      *policy.SMS // the Tenant's effective sms settings
	Locale   string
	RemoteIP string // the rate limit's subject (ratelimit.PeerIP)
	By       audit.Actor
}

// Send sends a new code; the previous one stops working. The checks go from
// free to costly, and the Tenant's budget is counted last, so refused
// attempts never use it up. A message the gateway fails to take stays
// counted: it may have been charged.
func (s *Service) Send(ctx context.Context, to To, c SignIn) error {
	if !s.Sends(to.Kind) {
		return ErrUnavailable
	}
	country := ""
	if to.Kind == identity.KindPhone {
		country = identity.PhoneCountry(to.Value)
		if c.SMS == nil || !slices.Contains(c.SMS.AllowedCountries, country) {
			s.sms.WithLabelValues("country", country).Inc()
			return ErrCountry
		}
	}
	code, err := s.otps.Issue(ctx, redis.OTPLogin, to.subject())
	if err != nil {
		return err
	}
	if err := s.deliver(ctx, to, country, c, notify.CodeData{Code: code, Minutes: int(s.otps.TTL().Minutes())}); err != nil {
		// Not sent: the user must not be told to look for it. Counted all
		// the same, so failing sends cannot be repeated without end.
		if werr := s.otps.Withdraw(context.WithoutCancel(ctx), redis.OTPLogin, to.subject()); werr != nil {
			slog.WarnContext(ctx, "withdraw undelivered code", "err", werr)
		}
		return err
	}
	return nil
}

// deliver renders the message and hands it to the provider, an SMS only
// once admitted.
func (s *Service) deliver(ctx context.Context, to To, country string, c SignIn, data notify.CodeData) error {
	if to.Kind != identity.KindPhone {
		// Not to flood other people's mailboxes from one Account.
		if err := s.allow(ctx, redis.RateLimitIdentifier, "email", to.AccountID.String(), s.limits.PerNumber); err != nil {
			return err
		}
		subject, body, err := s.text(ctx, c, notify.ChannelEmail, data)
		if err != nil {
			return err
		}
		if err := s.notifier.Email.SendEmail(ctx, notify.Email{To: to.Value, Subject: subject, Text: body}); err != nil {
			return fmt.Errorf("contact: send email: %w", err)
		}
		return nil
	}
	_, body, err := s.text(ctx, c, notify.ChannelSMS, data)
	if err != nil {
		return err
	}
	if err := s.admit(ctx, to, country, c); err != nil {
		return err
	}
	if err := s.notifier.SMS.SendSMS(ctx, notify.SMS{To: to.Value, Text: body}); err != nil {
		s.sms.WithLabelValues("failed", country).Inc()
		return fmt.Errorf("contact: send sms: %w", err)
	}
	s.sms.WithLabelValues("sent", country).Inc()
	return nil
}

// admit applies the platform's limits and then takes one SMS from the
// Tenant's budget, auditing it in the same transaction. Unlike the sign-in
// limits these fail closed: without Redis nothing is sent.
func (s *Service) admit(ctx context.Context, to To, country string, c SignIn) error {
	for _, l := range []struct {
		result  string
		scope   redis.RateLimitScope
		subject string
		rule    ratelimit.Rule
	}{
		{"number", redis.RateLimitIdentifier, s.otps.Pseudonym(to.Value), s.limits.PerNumber},
		{"account", redis.RateLimitIdentifier, to.AccountID.String(), s.limits.PerNumber},
		{"ip", redis.RateLimitIP, c.RemoteIP, s.limits.PerIP},
		{"country_rate", redis.RateLimitCountry, country, s.limits.PerCountry},
	} {
		if err := s.allow(ctx, l.scope, "sms", l.subject, l.rule); err != nil {
			var limited *LimitedError
			if errors.As(err, &limited) {
				s.sms.WithLabelValues(l.result, country).Inc()
			}
			return err
		}
	}
	budget := 0
	if c.SMS.DailyBudget != nil {
		budget = *c.SMS.DailyBudget
	}
	err := pgx.ErrNoRows
	if budget > 0 {
		err = s.pool.InTenantTx(ctx, c.TenantID, func(tx pgx.Tx) error {
			sent, err := dbgen.New(tx).ReserveSMS(ctx, dbgen.ReserveSMSParams{TenantID: c.TenantID, Budget: int32(budget)}) // #nosec G115 -- bounded by policy validation
			if err != nil {
				return err
			}
			if int(sent) == budget {
				slog.WarnContext(ctx, "tenant sms budget spent for today", "tenant_id", c.TenantID, "budget", budget)
			}
			_, err = audit.AppendBy(ctx, tx, c.By, audit.Event{
				Action: ActionSMSSent, TenantID: &c.TenantID, TargetType: "account", TargetID: &to.AccountID, SubjectAccountID: &to.AccountID,
				Result: audit.Success, Details: map[string]any{"country": country, "sent_today": sent},
			})
			return err
		})
	}
	if errors.Is(err, pgx.ErrNoRows) {
		s.sms.WithLabelValues("budget", country).Inc()
		return ErrBudget
	}
	if err != nil {
		return fmt.Errorf("contact: sms budget: %w", err)
	}
	return nil
}

// allow counts a message against a limit: a *LimitedError once it is over.
func (s *Service) allow(ctx context.Context, scope redis.RateLimitScope, name, subject string, rule ratelimit.Rule) error {
	d, err := s.limiter.AllowStrict(ctx, scope, name, subject, rule)
	if err != nil {
		return fmt.Errorf("contact: limits: %w", err)
	}
	if !d.Allowed {
		return &LimitedError{RetryAfter: d.RetryAfter}
	}
	return nil
}

// Check consumes the code if it is the last one sent to to. Otherwise it is
// identity.ErrCodeInvalid, or ErrCodeLocked from the fifth wrong attempt
// until the code expires.
func (s *Service) Check(ctx context.Context, to To, code string) error {
	return s.otps.Check(ctx, redis.OTPLogin, to.subject(), code)
}

// text is the Tenant's own text for the locale if it has one, else the
// platform's. A Tenant text that cannot be used is logged and skipped: a
// bad template must not lock a Tenant's Members out.
func (s *Service) text(ctx context.Context, c SignIn, ch notify.Channel, data notify.CodeData) (subject, body string, err error) {
	for _, locale := range notify.Locales(c.Locale) {
		var row dbgen.GetNotificationTemplateRow
		err := s.pool.InTenantTx(ctx, c.TenantID, func(tx pgx.Tx) error {
			var err error
			row, err = dbgen.New(tx).GetNotificationTemplate(ctx, dbgen.GetNotificationTemplateParams{
				TenantID: c.TenantID, Kind: string(notify.KindCode), Channel: string(ch), Locale: locale,
			})
			return err
		})
		if err == nil {
			subject, body, err = notify.Message{Subject: row.Subject.String, Body: row.Body}.Render(data)
			if err == nil && ch == notify.ChannelSMS && utf8.RuneCountInString(body) > maxSMSLength {
				err = fmt.Errorf("sms longer than %d characters", maxSMSLength)
			}
			if err == nil {
				return subject, body, nil
			}
			slog.WarnContext(ctx, "tenant message template skipped", "tenant_id", c.TenantID, "channel", ch, "locale", locale, "err", err)
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return "", "", fmt.Errorf("contact: message template: %w", err)
		}
		// The platform's text in the user's language comes before the
		// Tenant's in another one.
		if m, ok := notify.DefaultIn(notify.KindCode, ch, locale); ok {
			return m.Render(data)
		}
	}
	return "", "", errors.New("contact: no message template")
}
