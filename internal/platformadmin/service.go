// Package platformadmin is what Platform Admins can do (ADR 0005, docs/04
// F14, F15, docs/08 §6). The Platform console's pages and /api/v1/platform
// both use it, so both follow the same rules: a reason for everything, also
// for reading; an audit event for every call; a notice to whoever a change
// affects. Nothing here lets a Platform Admin act as another Account.
package platformadmin

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/mfa"
	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/platform/db/dbgen"
	"github.com/fireab/iam/internal/platform/redis"
	"github.com/fireab/iam/internal/ratelimit"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/tenancy"
	"github.com/fireab/iam/internal/token"
)

// The console's sessions (docs/06 §4), whatever any Policy says.
const (
	IdleTimeout      = 15 * time.Minute
	AbsoluteLifetime = time.Hour
	// RecentSignIn is how old the passkey sign-in may be for the actions that
	// give access or cannot be undone.
	RecentSignIn = 10 * time.Minute
	// auditReadTimeout bounds the search for a page of the audit log: a filter
	// that matches little goes through the whole log.
	auditReadTimeout = 15 * time.Second
	// MaxReason is the longest reason, in characters.
	MaxReason = 500
)

// SetupPath is where the link of Bootstrap leads, followed by its token, which
// is a secret.
const SetupPath = "/platform/setup/"

// Errors of this package; those of the modules it uses pass through.
var (
	// ErrNotAdmin means the session is not one of the console, has ended, or
	// its Account is not an active Platform Admin.
	ErrNotAdmin = errors.New("platformadmin: not a Platform Admin's session")
	// ErrReauthenticate means the passkey sign-in is older than RecentSignIn.
	ErrReauthenticate = errors.New("platformadmin: sign in again first")
	// ErrIsAdmin means the Account is a Platform Admin: the role goes first.
	ErrIsAdmin = errors.New("platformadmin: the account is a Platform Admin")
	// ErrAlreadyAdmin means the Account has the role already.
	ErrAlreadyAdmin = errors.New("platformadmin: already a Platform Admin")
	// ErrNotEligible means the Account cannot be given the role: it does not
	// exist, is not active or has no passkey.
	ErrNotEligible = errors.New("platformadmin: the account cannot be a Platform Admin")
	// ErrLastAdmin means nobody else could open the console.
	ErrLastAdmin = errors.New("platformadmin: the last Platform Admin")
	// ErrChanged means the version the change is based on is not the current one.
	ErrChanged = errors.New("platformadmin: changed meanwhile")
	// ErrBeingDeleted means the owner asked to delete the Account.
	ErrBeingDeleted = errors.New("platformadmin: the account is being deleted")
)

// Deps are what a Service needs.
type Deps struct {
	Pool     *db.Pool
	Redis    *redis.Client
	Sessions *session.Store
	MFA      *mfa.Service
	Passkeys *mfa.Passkeys
	Keys     *token.KeyStore
}

// Service does what Platform Admins ask for.
type Service struct {
	Deps
	now func() time.Time
}

// New returns a Service.
func New(d Deps) *Service { return &Service{Deps: d, now: time.Now} }

// Caller is a signed-in Platform Admin with the reason for this call.
type Caller struct {
	AccountID uuid.UUID
	SessionID uuid.UUID
	AuthTime  time.Time   // of the passkey sign-in
	Actor     audit.Actor // with the reason
}

// Via names the console in the records of sign-ins.
const Via = "platform_console"

func (c Caller) request() string { return "platform:" + c.SessionID.String() }

// BeginConfirm asks for a passkey of the caller, for Confirm.
func (s *Service) BeginConfirm(ctx context.Context, c Caller) (mfa.Options, error) {
	return s.Passkeys.BeginVerify(ctx, mfa.CeremonyReauthenticate, c.AccountID, c.request())
}

// Confirm makes the sign-in of the session of a cookie token recent again,
// with a passkey. mfa.ErrPasskey, session.ErrNotFound.
func (s *Service) Confirm(ctx context.Context, c Caller, cookie, ceremony string, credential []byte) error {
	pk, err := s.Passkeys.Verify(ctx, mfa.CeremonyReauthenticate, c.AccountID, mfa.Answer{Request: c.request(), ID: ceremony, JSON: credential}, c.Actor)
	if err != nil {
		return err
	}
	_, err = s.Sessions.Reauthenticate(ctx, cookie, c.AccountID, s.now(), func(tx pgx.Tx, sess session.Session) error {
		return record(ctx, tx, c.Actor, "login.reauthenticated", target{kind: "session", id: &sess.ID, account: &c.AccountID},
			map[string]any{"via": Via, "amr": []string{pk.Method}})
	})
	return err
}

// SignOut ends the caller's session of the console.
func (s *Service) SignOut(ctx context.Context, c Caller) error {
	_, err := s.Sessions.End(ctx, []uuid.UUID{c.SessionID}, c.AccountID, session.ReasonLogout, c.Actor)
	return err
}

// ValidReason returns the reason without the spaces around it; false if it is
// empty, too long or has control characters.
func ValidReason(s string) (string, bool) {
	s = strings.TrimSpace(s)
	control := func(r rune) bool { return r < ' ' || r == 0x7f }
	return s, s != "" && utf8.ValidString(s) && utf8.RuneCountInString(s) <= MaxReason && !strings.ContainsFunc(s, control)
}

// Authorize returns the console session of a cookie token, if its Account is
// still an active Platform Admin; else ErrNotAdmin. It counts as a use of the
// session.
func (s *Service) Authorize(ctx context.Context, cookie string) (session.Session, error) {
	sess, err := s.Sessions.LookupPlatform(ctx, cookie)
	if errors.Is(err, session.ErrNotFound) {
		return session.Session{}, ErrNotAdmin
	}
	if err != nil {
		return session.Session{}, err
	}
	err = s.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error { return mayOpen(ctx, tx, sess.AccountID) })
	return sess, err
}

// mayOpen returns ErrNotAdmin unless the Account is an active Platform Admin.
func mayOpen(ctx context.Context, tx pgx.Tx, accountID uuid.UUID) error {
	switch is, err := isAdmin(ctx, tx, accountID); {
	case err != nil:
		return err
	case !is:
		return ErrNotAdmin
	}
	acc, err := identity.GetAccount(ctx, tx, accountID)
	if err != nil {
		return err
	}
	if acc.Status != identity.StatusActive {
		return ErrNotAdmin
	}
	return nil
}

// SignIn creates a session of the console for whoever just signed in with a
// passkey, inside tx (platform scope), and audits platform.signed_in with the
// reason. ErrNotAdmin if the Account is not an active Platform Admin.
func (s *Service) SignIn(ctx context.Context, tx pgx.Tx, pk mfa.Passkey, by audit.Actor) (session.Session, string, error) {
	if err := session.RequireReason(by); err != nil {
		return session.Session{}, "", err
	}
	if err := lockAdmins(ctx, tx); err != nil { // the role is not removed meanwhile
		return session.Session{}, "", err
	}
	if err := mayOpen(ctx, tx, pk.AccountID); err != nil {
		return session.Session{}, "", err
	}
	// It counts as a login: an Account nobody uses is purged (docs/04 F15).
	if err := identity.RecordLogin(ctx, tx, pk.AccountID); err != nil {
		return session.Session{}, "", err
	}
	if err := s.Passkeys.Hold(ctx, tx, pk.ID); err != nil {
		return session.Session{}, "", err
	}
	amr := []string{pk.Method}
	in := session.New{
		AccountID: pk.AccountID, AuthTime: s.now(), AMR: amr, ACR: token.ACRFor(amr), UserAgent: by.UserAgent, IP: by.IP,
		Timeouts: session.Timeouts{Idle: IdleTimeout, Absolute: AbsoluteLifetime}, PlatformReason: by.Reason,
	}
	sess, cookie, err := s.Sessions.Create(ctx, tx, in)
	if err != nil {
		return session.Session{}, "", err
	}
	return sess, cookie, record(ctx, tx, by, "platform.signed_in", target{kind: "session", id: &sess.ID, account: &pk.AccountID}, nil)
}

// recent returns ErrReauthenticate if the sign-in is too long ago.
func (s *Service) recent(c Caller) error {
	if s.now().Sub(c.AuthTime) > RecentSignIn {
		return ErrReauthenticate
	}
	return nil
}

// Recent reports whether the sign-in is recent enough for every action.
func (s *Service) Recent(c Caller) bool { return s.recent(c) == nil }

// do runs one call in a platform-scoped transaction. Every Platform Admin
// call goes through do or an own transaction that checks the reason too.
func (s *Service) do(ctx context.Context, c Caller, f func(tx pgx.Tx) error) error {
	if c.Actor.Type != audit.ActorPlatformAdmin || c.Actor.Reason == "" {
		return session.ErrReasonRequired
	}
	return s.Pool.InPlatformTx(ctx, f)
}

// target is what an audit event of this package is about.
type target struct {
	kind    string
	id      *uuid.UUID
	account *uuid.UUID // the subject
}

// record audits an event on the platform chain.
func record(ctx context.Context, tx pgx.Tx, by audit.Actor, action string, t target, details map[string]any) error {
	if _, err := audit.AppendBy(ctx, tx, by, audit.Event{
		Action: action, TargetType: t.kind, TargetID: t.id, SubjectAccountID: t.account, Result: audit.Success, Details: details,
	}); err != nil {
		return fmt.Errorf("platformadmin: %w", err)
	}
	return nil
}

// tellAdmins sends the Tenant's Tenant Admins a notice, in tx, but not the
// Account except.
func tellAdmins(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, notice string, by audit.Actor, except uuid.UUID) error {
	ids, err := tenancy.TenantAdmins(ctx, tx, tenantID)
	if err != nil {
		return err
	}
	for _, id := range ids {
		if id == except {
			continue
		}
		if err := session.NotifyAccount(ctx, tx, &tenantID, id, notice, by, nil); err != nil {
			return err
		}
	}
	return nil
}

func isAdmin(ctx context.Context, tx pgx.Tx, accountID uuid.UUID) (bool, error) {
	_, err := dbgen.New(tx).GetPlatformAdmin(ctx, accountID)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("platformadmin: get admin: %w", err)
	}
	return true, nil
}

func lockAdmins(ctx context.Context, tx pgx.Tx) error {
	if err := dbgen.New(tx).AdvisoryXactLock(ctx, dbgen.AdvisoryXactLockParams{Namespace: db.LockNamespace, Key: db.LockPlatformAdmins}); err != nil {
		return fmt.Errorf("platformadmin: lock: %w", err)
	}
	return nil
}

// CallerOf is the Platform Admin of a session that Authorize returned, who
// makes request r for this reason.
func CallerOf(r *http.Request, sess session.Session, reason string) Caller {
	c := Caller{AccountID: sess.AccountID, SessionID: sess.ID, AuthTime: sess.AuthTime, Actor: audit.Actor{
		Type: audit.ActorPlatformAdmin, ID: &sess.AccountID, Reason: reason, UserAgent: r.UserAgent(),
	}}
	if ip, err := netip.ParseAddr(ratelimit.PeerIP(r)); err == nil {
		c.Actor.IP = &ip
	}
	return c
}
