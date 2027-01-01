// Package account is what a signed-in Account does to itself: the account
// portal's pages (internal/web) and the /me operations (internal/httpapi) are
// two ways to the same functions. It decides what a sensitive change needs
// (docs/08 §4) and puts the modules together; each keeps its own tables.
package account

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	goredis "github.com/redis/go-redis/v9"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/contact"
	"github.com/fireab/iam/internal/events"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/mfa"
	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/platform/redis"
	"github.com/fireab/iam/internal/ratelimit"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/tenancy"
	"github.com/fireab/iam/internal/token"
)

// Via is what the audit events of a sign-in name when it was in the account
// portal instead of a Client's sign-in request.
const Via = "account_portal"

// RecentSignIn is how old a sign-in may be for a sensitive change.
const RecentSignIn = 10 * time.Minute

var (
	// ErrReauthenticate means Needs is not met: sign in again, or pass the
	// second factor.
	ErrReauthenticate = errors.New("account: a recent sign-in is needed")
	// ErrSMSPhone means the phone is that of the SMS factor.
	ErrSMSPhone = errors.New("account: the phone is the sms factor's")
	// ErrNotAPhone is for an SMS factor on anything but a verified phone of
	// the Account.
	ErrNotAPhone = errors.New("account: not a verified phone of the account")
)

// TooManyAttemptsError is returned after too many wrong passwords.
type TooManyAttemptsError struct{ RetryAfter time.Duration }

func (e *TooManyAttemptsError) Error() string { return "account: too many wrong passwords" }

// Attempts counts wrong passwords, together with the sign-in form.
type Attempts struct {
	Limiter  *ratelimit.Limiter
	Policy   ratelimit.FailurePolicy
	Subjects ratelimit.Subjects
}

// Deps are what the Service puts together.
type Deps struct {
	Pool      *db.Pool
	Redis     *redis.Client
	Passwords *identity.Passwords
	MFA       *mfa.Service
	Passkeys  *mfa.Passkeys
	Contact   *contact.Service
	Sessions  *session.Store
	// MinPassword is how long a password of the Account must be.
	MinPassword func(ctx context.Context, accountID uuid.UUID) (int, error)
	// PhoneRegion is the country of phone numbers typed without one.
	PhoneRegion string
	Attempts    Attempts
	// Admins protects the Accounts of Platform Admins. nil protects none.
	Admins PlatformAdmins
}

// PlatformAdmins refuses changes to the Account of a Platform Admin. Its
// errors are returned as they are.
type PlatformAdmins interface {
	// MayLeave refuses the deletion of the last one's Account.
	MayLeave(ctx context.Context, tx pgx.Tx, accountID uuid.UUID) error
	// MayChangePasskeys refuses to add or remove their passkeys here, where a
	// password can be enough: a passkey opens the Platform console.
	MayChangePasskeys(ctx context.Context, accountID uuid.UUID) error
}

// Service changes an Account for its owner.
type Service struct{ Deps }

// New returns the Service.
func New(d Deps) *Service { return &Service{Deps: d} }

// Caller is a signed-in Account and the IAM Session it calls with.
type Caller struct {
	AccountID uuid.UUID
	SessionID uuid.UUID
	Token     string // the session cookie's value
	AuthTime  time.Time
	ACR       string
	RemoteIP  string // the rate limits' subject (ratelimit.PeerIP)
	Actor     audit.Actor
	Locale    string // of the page, for messages to an Account that chose none
}

// CallerOf is the Account signed in with the IAM Session sess of a request.
func CallerOf(r *http.Request, sess session.Session) Caller {
	c := Caller{
		AccountID: sess.AccountID, SessionID: sess.ID, AuthTime: sess.AuthTime, ACR: sess.ACR, RemoteIP: ratelimit.PeerIP(r),
		Actor: audit.Actor{Type: audit.ActorAccount, ID: &sess.AccountID, UserAgent: r.UserAgent()},
	}
	if ip, err := netip.ParseAddr(c.RemoteIP); err == nil {
		c.Actor.IP = &ip
	}
	if cookie, err := r.Cookie(session.CookieName); err == nil {
		c.Token = cookie.Value
	}
	return c
}

// request binds a passkey ceremony to the caller's IAM Session.
func (c Caller) request() string { return "account:" + c.SessionID.String() }

// Needs is what a caller must do before a sensitive change.
type Needs struct {
	SignIn  bool // the sign-in is older than RecentSignIn
	Factor  bool // the Account has a second factor and this session did not pass it
	Factors mfa.Factors
}

// Any reports whether there is something to do first.
func (n Needs) Any() bool { return n.SignIn || n.Factor }

// Needs tells what c must do first. Without the second factor, whoever
// learned the password could remove the factor that protects against that.
func (s *Service) Needs(ctx context.Context, c Caller) (Needs, error) {
	f, err := s.MFA.Factors(ctx, c.AccountID)
	if err != nil {
		return Needs{}, err
	}
	return Needs{SignIn: time.Since(c.AuthTime) > RecentSignIn, Factor: f.Any() && c.ACR == token.ACRPassword, Factors: f}, nil
}

// confirmed returns ErrReauthenticate unless c may make a sensitive change.
func (s *Service) confirmed(ctx context.Context, c Caller) error {
	n, err := s.Needs(ctx, c)
	if err != nil {
		return err
	}
	if n.Any() {
		return ErrReauthenticate
	}
	return nil
}

// factorPassed returns ErrReauthenticate while c has yet to pass the second
// factor. It is also checked where something begun earlier completes: the
// Account may have got its factor in between.
func (s *Service) factorPassed(ctx context.Context, c Caller) error {
	n, err := s.Needs(ctx, c)
	if err != nil {
		return err
	}
	if n.Factor {
		return ErrReauthenticate
	}
	return nil
}

func (s *Service) mayChangePasskeys(ctx context.Context, c Caller) error {
	if s.Admins == nil {
		return nil
	}
	return s.Admins.MayChangePasskeys(ctx, c.AccountID)
}

// Identifiers lists those of the caller. Until it has passed the second
// factor, phone numbers are masked: one of them may be what receives it.
func (s *Service) Identifiers(ctx context.Context, c Caller) ([]identity.Identifier, error) {
	n, err := s.Needs(ctx, c)
	if err != nil {
		return nil, err
	}
	var all []identity.Identifier
	if err := s.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		all, err = identity.ListIdentifiers(ctx, tx, c.AccountID)
		return err
	}); err != nil {
		return nil, err
	}
	for i := range all {
		if n.Factor && all[i].Kind == identity.KindPhone {
			all[i].Value = identity.MaskPhone(all[i].Value)
		}
	}
	return all, nil
}

// change runs fn with the Account locked: one change of it at a time, and
// none once it is disabled or being deleted.
func (s *Service) change(ctx context.Context, c Caller, fn func(pgx.Tx) error) error {
	return s.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		if err := identity.LockActive(ctx, tx, c.AccountID); err != nil {
			return err
		}
		return fn(tx)
	})
}

// Verification is an Identifier waiting for the code sent to it.
type Verification struct {
	ID        string
	Kind      identity.Kind
	Value     string // normalised
	ExpiresAt time.Time
}

// waiting is a Verification in Redis.
type waiting struct {
	AccountID uuid.UUID     `json:"account_id"`
	Kind      identity.Kind `json:"kind"`
	Value     string        `json:"value"`
}

// AddIdentifier sends a code to an email address or phone number that the
// Account wants to add. Nothing is stored in the database, and the result
// does not tell whether another Account has it: until the code is entered,
// anyone could ask.
func (s *Service) AddIdentifier(ctx context.Context, c Caller, kind identity.Kind, raw string) (Verification, error) {
	if err := s.confirmed(ctx, c); err != nil {
		return Verification{}, err
	}
	value, err := identity.Normalize(kind, raw, s.PhoneRegion)
	if err != nil {
		return Verification{}, err
	}
	if err := s.SendCode(ctx, c, kind, value); err != nil {
		return Verification{}, err
	}
	b, err := json.Marshal(waiting{AccountID: c.AccountID, Kind: kind, Value: value})
	if err != nil {
		return Verification{}, fmt.Errorf("account: %w", err)
	}
	v := Verification{ID: randomID(), Kind: kind, Value: value, ExpiresAt: time.Now().Add(redis.OTPTTL)}
	if err := s.Redis.Set(ctx, redis.IdentifierKey(v.ID), b, redis.OTPTTL).Err(); err != nil {
		return Verification{}, fmt.Errorf("account: store verification: %w", err)
	}
	return v, nil
}

// SendCode sends a one-time code to an address of, or claimed by, the caller.
// An SMS is paid by one of the Account's Tenants (contact.Payer).
func (s *Service) SendCode(ctx context.Context, c Caller, kind identity.Kind, value string) error {
	var acc identity.Account
	if err := s.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		var err error
		acc, err = identity.GetAccount(ctx, tx, c.AccountID)
		return err
	}); err != nil {
		return err
	}
	to := contact.To{AccountID: c.AccountID, Kind: kind, Value: value}
	origin := contact.Origin{Locale: cmp.Or(acc.Locale, c.Locale), RemoteIP: c.RemoteIP, By: c.Actor}
	if kind == identity.KindPhone {
		var err error
		if origin, err = s.Contact.Payer(ctx, to, origin); err != nil {
			return err
		}
	}
	return s.Contact.Send(ctx, to, origin)
}

// Verification returns one that AddIdentifier began for the caller, or
// identity.ErrCodeInvalid.
func (s *Service) Verification(ctx context.Context, c Caller, id string) (Verification, error) {
	b, err := s.Redis.Get(ctx, redis.IdentifierKey(id)).Bytes()
	if errors.Is(err, goredis.Nil) {
		return Verification{}, identity.ErrCodeInvalid
	}
	if err != nil {
		return Verification{}, fmt.Errorf("account: get verification: %w", err)
	}
	var w waiting
	if err := json.Unmarshal(b, &w); err != nil {
		return Verification{}, fmt.Errorf("account: verification: %w", err)
	}
	if w.AccountID != c.AccountID {
		return Verification{}, identity.ErrCodeInvalid
	}
	return Verification{ID: id, Kind: w.Kind, Value: w.Value}, nil
}

// VerifyIdentifier adds the Identifier whose code it is, and tells the
// Account's other address: a new one can reset the password.
// identity.ErrCodeInvalid or ErrCodeLocked for a wrong code;
// identity.ErrIdentifierTaken if another Account has it.
func (s *Service) VerifyIdentifier(ctx context.Context, c Caller, id, code string) (identity.Identifier, error) {
	if err := s.factorPassed(ctx, c); err != nil {
		return identity.Identifier{}, err
	}
	v, err := s.Verification(ctx, c, id)
	if err != nil {
		return identity.Identifier{}, err
	}
	if err := s.Contact.Check(ctx, contact.To{AccountID: c.AccountID, Kind: v.Kind, Value: v.Value}, code); err != nil {
		return identity.Identifier{}, err
	}
	var out identity.Identifier
	err = s.change(ctx, c, func(tx pgx.Tx) error {
		before, err := identity.ListIdentifiers(ctx, tx, c.AccountID)
		if err != nil {
			return err
		}
		if out, err = identity.AddVerified(ctx, tx, c.AccountID, v.Kind, v.Value, c.Actor); err != nil {
			return err
		}
		if slices.ContainsFunc(before, func(i identity.Identifier) bool { return i.ID == out.ID && i.Verified() }) {
			return nil // it had it already
		}
		details := map[string]any{}
		for _, kind := range []identity.Kind{identity.KindPhone, identity.KindEmail} {
			if i, ok := identity.Preferred(before, kind); ok && i.Verified() {
				details["identifier_id"] = i.ID
			}
		}
		return session.PublishNotice(ctx, tx, nil, c.AccountID, session.NoticeIdentifierAdded, "", details)
	})
	return out, err
}

// MakePrimary makes a verified Identifier the one messages of its kind go to.
// identity.ErrNotFound or ErrNotVerified if it cannot be.
func (s *Service) MakePrimary(ctx context.Context, c Caller, id uuid.UUID) (identity.Identifier, error) {
	if err := s.confirmed(ctx, c); err != nil {
		return identity.Identifier{}, err
	}
	var out identity.Identifier
	err := s.change(ctx, c, func(tx pgx.Tx) error {
		var err error
		if out, err = own(ctx, tx, c, id); err != nil {
			return err
		}
		if err := identity.SetPrimary(ctx, tx, c.AccountID, out, c.Actor); err != nil {
			return err
		}
		out.Primary = true
		return nil
	})
	return out, err
}

// own is the caller's Identifier with this ID, or identity.ErrNotFound.
func own(ctx context.Context, tx pgx.Tx, c Caller, id uuid.UUID) (identity.Identifier, error) {
	all, err := identity.ListIdentifiers(ctx, tx, c.AccountID)
	if err != nil {
		return identity.Identifier{}, err
	}
	i := slices.IndexFunc(all, func(x identity.Identifier) bool { return x.ID == id })
	if i < 0 {
		return identity.Identifier{}, identity.ErrNotFound
	}
	return all[i], nil
}

// RemoveIdentifier removes one of the caller's Identifiers.
// identity.ErrLastIdentifier or ErrSMSPhone if something still needs it.
func (s *Service) RemoveIdentifier(ctx context.Context, c Caller, id uuid.UUID) error {
	if err := s.confirmed(ctx, c); err != nil {
		return err
	}
	return s.change(ctx, c, func(tx pgx.Tx) error {
		phone, err := mfa.SMSIdentifier(ctx, tx, c.AccountID)
		if err != nil {
			return err
		}
		if phone == id && id != uuid.Nil {
			return ErrSMSPhone
		}
		return identity.RemoveIdentifier(ctx, tx, c.AccountID, id, c.Actor)
	})
}

// SetUsername gives the caller a username, in place of the one it has.
// identity.ErrInvalidUsername or ErrIdentifierTaken if it cannot have it.
func (s *Service) SetUsername(ctx context.Context, c Caller, raw string) (identity.Identifier, error) {
	if err := s.confirmed(ctx, c); err != nil {
		return identity.Identifier{}, err
	}
	name, err := identity.NormalizeUsername(raw)
	if err != nil {
		return identity.Identifier{}, err
	}
	var out identity.Identifier
	err = s.change(ctx, c, func(tx pgx.Tx) error {
		out, err = identity.SetUsername(ctx, tx, c.AccountID, name, c.Actor)
		return err
	})
	return out, err
}

// ChangePassword replaces the caller's password and ends its other IAM
// Sessions. It asks for the current password, so the sign-in need not be
// recent, but the second factor must have been passed.
// identity.ErrWrongPassword or TooManyAttemptsError for the current one; the
// password errors of internal/identity for the new one.
func (s *Service) ChangePassword(ctx context.Context, c Caller, current, next string) error {
	if err := s.factorPassed(ctx, c); err != nil {
		return err
	}
	shortest, err := s.MinPassword(ctx, c.AccountID)
	if err != nil {
		return err
	}
	return s.attempt(ctx, c, func() error {
		return s.Passwords.Change(ctx, c.AccountID, current, next, shortest, c.SessionID, c.Actor)
	})
}

// attempt runs a check of the caller's password under the limit it shares
// with the sign-in form (docs/08 §5). Wrong ones are audited.
func (s *Service) attempt(ctx context.Context, c Caller, check func() error) error {
	name, err := s.Name(ctx, c.AccountID)
	if err != nil {
		return err
	}
	subject := s.Attempts.Subjects.Of(name)
	if d := s.Attempts.Limiter.Attempt(ctx, subject, s.Attempts.Policy); !d.Allowed {
		return &TooManyAttemptsError{RetryAfter: d.RetryAfter}
	}
	err = check()
	if err == nil || newPasswordRefused(err) {
		s.Attempts.Limiter.Succeeded(ctx, subject)
		return err
	}
	if !errors.Is(err, identity.ErrWrongPassword) {
		return err // not judged (the hasher is busy, say): it proves nothing
	}
	if rerr := s.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		details := map[string]any{"via": Via, "reason": "bad_credentials"}
		if _, err := audit.AppendBy(ctx, tx, c.Actor, audit.Event{
			Action: "login.failed", SubjectAccountID: &c.AccountID, Result: audit.Failure, Details: details,
		}); err != nil {
			return err
		}
		_, err := events.Publish(ctx, tx, events.Event{Type: "login.failed", Payload: map[string]any{
			"via": Via, "reason": "bad_credentials", "account_id": c.AccountID,
		}})
		return err
	}); rerr != nil {
		return fmt.Errorf("account: %w", rerr)
	}
	return err
}

// newPasswordRefused reports an error about the new password, which is only
// looked at once the current one was right.
func newPasswordRefused(err error) bool {
	return errors.Is(err, identity.ErrPasswordTooShort) || errors.Is(err, identity.ErrPasswordTooLong) ||
		errors.Is(err, identity.ErrPasswordBreached) || errors.Is(err, identity.ErrPasswordInvalid)
}

// Name is what the Account is called where it must be told from others: its
// email address, or its phone number when it has none.
func (s *Service) Name(ctx context.Context, accountID uuid.UUID) (string, error) {
	var idents []identity.Identifier
	if err := s.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		var err error
		idents, err = identity.ListIdentifiers(ctx, tx, accountID)
		return err
	}); err != nil {
		return "", err
	}
	return identity.Name(idents), nil
}

// Delete starts the deletion of the caller's Account (docs/04 F15): its
// Memberships and IAM Sessions end now, and its data is purged at the time
// returned unless Keep is called before.
func (s *Service) Delete(ctx context.Context, c Caller) (time.Time, error) {
	if err := s.confirmed(ctx, c); err != nil {
		return time.Time{}, err
	}
	notice, err := s.deletionNotice(ctx, c)
	if err != nil {
		return time.Time{}, err
	}
	var purge time.Time
	err = s.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		// Before the Account is locked: it takes the Platform Admins' lock,
		// which others take first too.
		if s.Admins != nil {
			if err := s.Admins.MayLeave(ctx, tx, c.AccountID); err != nil {
				return err
			}
		}
		if err := identity.LockActive(ctx, tx, c.AccountID); err != nil {
			return err
		}
		var err error
		if purge, err = identity.RequestDeletion(ctx, tx, c.AccountID, c.Actor); err != nil {
			return err
		}
		if err := tenancy.EndMemberships(ctx, tx, c.AccountID, c.Actor); err != nil {
			return err
		}
		if _, err := s.Sessions.EndAccountSessions(ctx, tx, c.AccountID, uuid.Nil, session.ReasonAccountDeleted, c.Actor); err != nil {
			return err
		}
		return session.PublishNotice(ctx, tx, nil, c.AccountID, session.NoticeDeletionRequested, "", notice)
	})
	return purge, err
}

// deletionNotice are the details of the notice of a deletion. An Account
// with only a phone gets it by SMS, which one of its Tenants pays for, and
// none is left to choose from once its Memberships have ended.
func (s *Service) deletionNotice(ctx context.Context, c Caller) (map[string]any, error) {
	var idents []identity.Identifier
	if err := s.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		var err error
		idents, err = identity.ListIdentifiers(ctx, tx, c.AccountID)
		return err
	}); err != nil {
		return nil, err
	}
	if i, ok := identity.Preferred(idents, identity.KindEmail); ok && i.Verified() {
		return nil, nil
	}
	phone, ok := identity.Preferred(idents, identity.KindPhone)
	if !ok || !phone.Verified() {
		return nil, nil
	}
	origin, err := s.Contact.Payer(ctx, contact.To{AccountID: c.AccountID, Kind: phone.Kind, Value: phone.Value}, contact.Origin{})
	if errors.Is(err, contact.ErrCountry) {
		return nil, nil // it cannot be sent
	}
	return map[string]any{"payer_id": origin.TenantID}, err
}

// OfferKeep returns a ticket for Keep, for an Account that is being deleted
// and whose owner just entered its password.
func (s *Service) OfferKeep(ctx context.Context, accountID uuid.UUID) (string, error) {
	ticket := randomID()
	if err := s.Redis.Set(ctx, redis.KeepAccountKey(sha256.Sum256([]byte(ticket))), accountID.String(), redis.AuthRequestTTL).Err(); err != nil {
		return "", fmt.Errorf("account: store ticket: %w", err)
	}
	return ticket, nil
}

// Keep cancels a deletion with the ticket of OfferKeep, which works once. The
// Account's Memberships do not come back. identity.ErrNotFound if the ticket
// is unknown, or it is too late.
func (s *Service) Keep(ctx context.Context, ticket string, by audit.Actor) error {
	v, err := s.Redis.GetDel(ctx, redis.KeepAccountKey(sha256.Sum256([]byte(ticket)))).Result()
	if errors.Is(err, goredis.Nil) {
		return identity.ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("account: take ticket: %w", err)
	}
	id, err := uuid.Parse(v)
	if err != nil {
		return fmt.Errorf("account: ticket: %w", err)
	}
	by.ID = &id
	return s.Pool.InAccountTx(ctx, func(tx pgx.Tx) error { return identity.CancelDeletion(ctx, tx, id, time.Now(), by) })
}

// randomID is an unguessable name for something kept in Redis.
func randomID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b) // never fails (Go 1.24+)
	return base64.RawURLEncoding.EncodeToString(b)
}
