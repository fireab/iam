// Package recovery resets a forgotten password (docs/04 F12): a one-time
// code to a verified Identifier, then a new password. Until the code is
// proved right, nothing tells an Identifier that has an Account from one
// that has none: not the answers, nor how long they take (docs/08 §5).
package recovery

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/contact"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/notify"
	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/platform/db/dbgen"
	"github.com/fireab/iam/internal/platform/redis"
	"github.com/fireab/iam/internal/policy"
	"github.com/fireab/iam/internal/ratelimit"
	"github.com/fireab/iam/internal/tenancy"
)

// Audit actions. The reset itself is credential.changed with reset = true.
const (
	ActionRequested = "password.reset_requested" // a code is about to be sent; on the Account's chain
	ActionFailed    = "password.reset_failed"    // a wrong code; names no Account, so on the platform's chain
)

// ErrTicketInvalid means the ticket is unknown, expired or used, or the
// Account can no longer be reset with it: start again.
var ErrTicketInvalid = errors.New("recovery: ticket is invalid or expired")

// LimitedError refuses a request over a limit.
type LimitedError struct{ RetryAfter time.Duration }

func (e *LimitedError) Error() string { return "recovery: too many requests; retry later" }

// Limits bound the codes asked for, known Identifier or not. PerIdentifier
// also bounds guessing: each code allows five wrong tries.
type Limits struct{ PerIdentifier, PerIP ratelimit.Rule }

// Deps are what the service works with. A nil Limiter limits nothing (tests).
type Deps struct {
	Pool      *db.Pool
	Redis     *redis.Client
	OTPs      *identity.OTPs
	Contact   *contact.Service
	Passwords *identity.Passwords
	Limiter   *ratelimit.Limiter
	Limits    Limits
}

// Service resets passwords.
type Service struct {
	Deps
	policies *policy.Resolver
	sending  sync.WaitGroup
	slots    chan struct{} // bounds the codes being sent at once
}

// New returns the service.
func New(d Deps) *Service {
	return &Service{Deps: d, policies: policy.NewResolver(d.Pool, nil), slots: make(chan struct{}, 16)}
}

// Wait returns once every code being sent is sent or given up.
func (s *Service) Wait() { s.sending.Wait() }

// Available reports whether codes can be sent at all.
func (s *Service) Available() bool {
	return s != nil && (s.Contact.Sends(identity.KindEmail) || s.Contact.Sends(identity.KindPhone))
}

// CodeTTL is how long a code, and then the ticket for it, works.
func (s *Service) CodeTTL() time.Duration { return s.OTPs.TTL(redis.OTPRecovery) }

// sendTimeout bounds one delivery, with its wait for a slot.
const sendTimeout = 30 * time.Second

// Start makes a code for the Identifier (normalised) and, if it belongs to
// an Account that can be reset with it, sends it. The caller learns only of
// the limits, which count every Identifier alike. Finding the Account and
// sending happen after Start returns, so they do not show in its time, and
// a code that is not sent is only logged. locale is the page's language.
func (s *Service) Start(ctx context.Context, kind identity.Kind, value, locale, remoteIP string, by audit.Actor) error {
	limits := []struct {
		scope   redis.RateLimitScope
		subject string
		rule    ratelimit.Rule
	}{
		{redis.RateLimitIP, remoteIP, s.Limits.PerIP},
		{redis.RateLimitIdentifier, s.OTPs.Pseudonym(value), s.Limits.PerIdentifier},
	}
	for _, l := range limits {
		if d := s.Limiter.Check(ctx, l.scope, "reset", l.subject, l.rule); !d.Allowed {
			return &LimitedError{RetryAfter: d.RetryAfter}
		}
	}
	code, err := s.OTPs.Issue(ctx, redis.OTPRecovery, value)
	if err != nil {
		return err // too soon, too many, locked: the same for every Identifier
	}
	for _, l := range limits {
		s.Limiter.Record(ctx, l.scope, "reset", l.subject, l.rule)
	}
	ctx = context.WithoutCancel(ctx)
	s.sending.Go(func() {
		ctx, cancel := context.WithTimeout(ctx, sendTimeout)
		defer cancel()
		select {
		case s.slots <- struct{}{}:
			defer func() { <-s.slots }()
		case <-ctx.Done():
			slog.ErrorContext(ctx, "password reset code not sent: too many at once")
			return
		}
		if err := s.send(ctx, kind, value, code, contact.Origin{Locale: locale, RemoteIP: remoteIP, SignedOut: true, By: by}); err != nil {
			slog.WarnContext(ctx, "password reset code not sent", "kind", kind, "err", err)
		}
	})
	return nil
}

func (s *Service) send(ctx context.Context, kind identity.Kind, value, code string, c contact.Origin) error {
	ident, err := s.lookup(ctx, kind, value)
	if errors.Is(err, identity.ErrNotFound) {
		return nil // nobody to tell; the page says "if"
	}
	if err != nil {
		return err
	}
	c.By.ID = &ident.AccountID
	if err := s.record(ctx, c.By, ActionRequested, audit.Success, &ident.AccountID, kind); err != nil {
		return err
	}
	to := contact.To{AccountID: ident.AccountID, Kind: kind, Value: value}
	if kind == identity.KindPhone {
		if c, err = s.Contact.Payer(ctx, to, c); err != nil {
			return err
		}
	}
	return s.Contact.Message(ctx, to, c, notify.KindReset, notify.CodeData{Code: code, Minutes: int(s.CodeTTL().Minutes())})
}

// lookup is resettable for an Identifier as typed.
func (s *Service) lookup(ctx context.Context, kind identity.Kind, value string) (identity.Identifier, error) {
	return s.resettable(ctx, func(tx pgx.Tx) (identity.Identifier, error) { return identity.Lookup(ctx, tx, kind, value) })
}

// resettable returns the Identifier find finds if a password can be reset
// with it: verified, on an active Account, and not the phone of its SMS
// factor. That phone alone would otherwise be both proofs, the reset and the
// second factor after it. Else identity.ErrNotFound.
func (s *Service) resettable(ctx context.Context, find func(pgx.Tx) (identity.Identifier, error)) (identity.Identifier, error) {
	var ident identity.Identifier
	err := s.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		var err error
		if ident, err = find(tx); err != nil {
			return err
		}
		acc, err := identity.GetAccount(ctx, tx, ident.AccountID)
		if err != nil {
			return err
		}
		if !ident.Verified() || acc.Status != identity.StatusActive {
			return identity.ErrNotFound
		}
		factor, err := dbgen.New(tx).GetSMSFactorPhone(ctx, ident.AccountID)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return nil
		case err != nil:
			return fmt.Errorf("recovery: sms factor: %w", err)
		case factor.ID == ident.ID:
			return identity.ErrNotFound
		}
		return nil
	})
	return ident, err
}

// ticket is what a right code proved.
type ticket struct {
	AccountID    uuid.UUID `json:"account_id"`
	IdentifierID uuid.UUID `json:"identifier_id"`
	// PasswordSetAt ends the ticket when the password changes otherwise,
	// as by a reset with another ticket.
	PasswordSetAt time.Time `json:"password_set_at"`
}

// Verify uses up the code sent to the Identifier and returns a ticket to set
// a new password with, once. Wrong, expired and unknown are all
// identity.ErrCodeInvalid, or ErrCodeLocked from the fifth wrong one.
func (s *Service) Verify(ctx context.Context, kind identity.Kind, value, code string, by audit.Actor) (string, error) {
	err := s.OTPs.Check(ctx, redis.OTPRecovery, value, code)
	if errors.Is(err, identity.ErrCodeInvalid) || errors.Is(err, identity.ErrCodeLocked) {
		// Without the Account: looking it up here would take longer for
		// some Identifiers than for others.
		by.ID = nil
		if rerr := s.record(ctx, by, ActionFailed, audit.Failure, nil, kind); rerr != nil {
			return "", rerr
		}
	}
	if err != nil {
		return "", err
	}
	ident, err := s.lookup(ctx, kind, value)
	if errors.Is(err, identity.ErrNotFound) {
		return "", identity.ErrCodeInvalid // a lucky guess: nobody was sent this code
	}
	if err != nil {
		return "", err
	}
	info, err := s.Passwords.Info(ctx, ident.AccountID)
	if err != nil && !errors.Is(err, identity.ErrNotFound) { // none: a zero time
		return "", err
	}
	raw := make([]byte, 32)
	_, _ = rand.Read(raw) // never fails (Go 1.24+)
	t := base64.RawURLEncoding.EncodeToString(raw)
	b, err := json.Marshal(ticket{AccountID: ident.AccountID, IdentifierID: ident.ID, PasswordSetAt: info.SetAt})
	if err != nil {
		return "", err
	}
	if err := s.Redis.Set(ctx, ticketKey(t), b, redis.RecoveryTTL).Err(); err != nil {
		return "", fmt.Errorf("recovery: store ticket: %w", err)
	}
	return t, nil
}

func ticketKey(t string) string {
	sum := sha256.Sum256([]byte(t))
	return redis.ResetTicketKey(sum[:])
}

// MinLength is the password length a ticket's Account needs: the longest any
// of its Tenants asks, so entering one of them does not ask for another
// change at once (docs/06 §4 rule 6). ErrTicketInvalid if it cannot be used.
func (s *Service) MinLength(ctx context.Context, t string) (int, error) {
	tk, err := s.open(ctx, t)
	if err != nil {
		return 0, err
	}
	return s.AccountMinLength(ctx, tk.AccountID)
}

// AccountMinLength is how long a password of the Account must be: the
// longest any of its Tenants asks.
func (s *Service) AccountMinLength(ctx context.Context, accountID uuid.UUID) (int, error) {
	longest := *policy.Defaults().Password.MinLength
	tenants, err := tenancy.ActiveTenants(ctx, s.Pool, accountID)
	if err != nil {
		return 0, err
	}
	for _, id := range tenants {
		p, err := s.policies.Tenant(ctx, id)
		if err != nil {
			return 0, fmt.Errorf("recovery: %w", err)
		}
		longest = max(longest, *p.Password.MinLength)
	}
	return longest, nil
}

func (s *Service) open(ctx context.Context, t string) (ticket, error) {
	b, err := s.Redis.Get(ctx, ticketKey(t)).Bytes()
	if redis.IsNil(err) {
		return ticket{}, ErrTicketInvalid
	}
	if err != nil {
		return ticket{}, fmt.Errorf("recovery: read ticket: %w", err)
	}
	var tk ticket
	if err := json.Unmarshal(b, &tk); err != nil {
		return ticket{}, fmt.Errorf("recovery: ticket: %w", err)
	}
	return tk, nil
}

// Reset sets the ticket's Account's new password and ends all its IAM
// Sessions (identity.Passwords.Reset). Every other ticket and code for the
// Account stops working, so whoever else asked for one cannot set the
// password again. A password the checks refuse
// (identity.ErrPassword...) leaves the ticket usable. It returns the
// Identifier the reset was proved with.
func (s *Service) Reset(ctx context.Context, t, password string, by audit.Actor) (identity.Identifier, error) {
	tk, err := s.open(ctx, t)
	if err != nil {
		return identity.Identifier{}, err
	}
	var idents []identity.Identifier
	ident, err := s.resettable(ctx, func(tx pgx.Tx) (identity.Identifier, error) {
		var err error
		if idents, err = identity.ListIdentifiers(ctx, tx, tk.AccountID); err != nil {
			return identity.Identifier{}, err
		}
		for _, i := range idents {
			if i.ID == tk.IdentifierID {
				return i, nil
			}
		}
		return identity.Identifier{}, identity.ErrNotFound
	})
	if errors.Is(err, identity.ErrNotFound) {
		return identity.Identifier{}, ErrTicketInvalid
	}
	if err != nil {
		return identity.Identifier{}, err
	}
	minLength, err := s.AccountMinLength(ctx, tk.AccountID)
	if err != nil {
		return identity.Identifier{}, err
	}
	by.ID = &tk.AccountID
	err = s.Passwords.Reset(ctx, identity.ResetProof{AccountID: tk.AccountID, PasswordSetAt: tk.PasswordSetAt, Claim: func(ctx context.Context) error {
		for _, i := range idents {
			if err := s.OTPs.Withdraw(ctx, redis.OTPRecovery, i.Value); err != nil {
				return err
			}
		}
		err := s.Redis.GetDel(ctx, ticketKey(t)).Err()
		if redis.IsNil(err) {
			return ErrTicketInvalid // used in a parallel request
		}
		if err != nil {
			return fmt.Errorf("recovery: use ticket: %w", err)
		}
		return nil
	}}, password, minLength, by)
	if errors.Is(err, identity.ErrPasswordChanged) {
		err = ErrTicketInvalid
	}
	return ident, err
}

func (s *Service) record(ctx context.Context, by audit.Actor, action string, result audit.Result, account *uuid.UUID, kind identity.Kind) error {
	return s.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		if _, err := audit.AppendBy(ctx, tx, by, audit.Event{
			Action: action, SubjectAccountID: account, Result: result, Details: map[string]any{"identifier_kind": string(kind)},
		}); err != nil {
			return fmt.Errorf("recovery: %w", err)
		}
		return nil
	})
}
