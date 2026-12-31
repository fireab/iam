package oidcprovider

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/platform/db/dbgen"
	"github.com/fireab/iam/internal/policy"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/stepup"
)

// StepUpPath is the login UI's Step-up page (docs/04 F2), with the
// AuthRequest ID in the authRequest query parameter.
const StepUpPath = "/login/stepup"

// Audit actions of the Step-up (on the Tenant's chain).
const (
	actionStepUpRequired = "login.step_up_required"
	actionStepUpDenied   = "login.step_up_denied"
)

// stepUpDeniedText describes a Step-up the IAM cannot run (e.g. no provider
// sends the code), or one prompt=none forbids.
const stepUpDeniedText = "the tenant's policy requires a sign-in step that cannot be completed"

// StepUp is the state of a request waiting for its Step-up: the step the
// login UI shows next, or, once nothing is left (or the step cannot be
// run), where the browser goes.
type StepUp struct {
	ID        string // the AuthRequest
	ClientID  string
	UILocales []string
	AccountID uuid.UUID
	TenantID  uuid.UUID   // the Active Tenant, whose budget an SMS uses
	SMS       *policy.SMS // its effective sms settings
	Step      stepup.Step
	// Devices are the Account's other sessions in the session limit's
	// scope, oldest first, for a SessionLimit step (F11, deny_new).
	Devices []session.Device
	// Next is set when the request is done with Step-up: the callback
	// (NextCallback), the Consent page (NextConsent) or the Client with an
	// error (NextClient).
	Next *Next
}

// tenantSet records the Active Tenant on the request, then runs the Step-up
// decision (docs/06 §4). Every way of resolving the Tenant (CompleteLogin,
// ChooseTenant, a tenant switch) ends here, before a code can be issued.
// A reused IAM Session is read from PostgreSQL (its factors may have
// changed since the login UI's cached copy); a new login's session row is
// written only after this, so its decision uses the request's own
// authentication, which the row will copy.
func (p *Provider) tenantSet(ctx context.Context, id string, tenantID uuid.UUID, newSession bool) (Next, error) {
	if err := p.storage.requests.setTenant(ctx, id, tenantID); err != nil {
		return Next{}, loginGone(err)
	}
	ar, err := p.storage.requests.get(ctx, id)
	if err != nil {
		return Next{}, loginGone(err)
	}
	auth, err := p.storage.sessions.Get(ctx, ar.SessionID)
	switch {
	case errors.Is(err, session.ErrNotFound) && newSession:
		// A new login: its session row is created once the login UI has
		// the Next (with the lifetimes to create it with).
		auth = session.Session{ID: ar.SessionID, AuthTime: ar.AuthTime, LastSeen: ar.AuthTime, AMR: ar.AMR, ACR: ar.ACR, LoginKind: ar.LoginKind}
	case errors.Is(err, session.ErrNotFound):
		// A reused session that ended meanwhile (logout, revocation,
		// expiry): the login cannot go on with it.
		return Next{}, ErrLoginRequestNotFound
	case err != nil:
		return Next{}, err
	}
	accountID, err := identity.ParseSubject(ar.Subject)
	if err != nil {
		return Next{}, fmt.Errorf("oidcprovider: auth request subject: %w", err)
	}
	d, err := p.evaluate(ctx, ar, accountID, auth)
	if err != nil {
		return Next{}, err
	}
	if d.need && d.step.Supported && !slices.Contains(ar.Prompt, oidc.PromptNone) {
		// Audited once per request, here; the Step-up page re-evaluates on
		// every view and form without writing.
		p.recordStepUp(ctx, ar, accountID, actionStepUpRequired, d.step)
	}
	return p.nextFor(ctx, ar, accountID, auth, d)
}

// StepUp re-evaluates a request waiting for its Step-up against the
// browser's IAM Session (sessionID, the one the login was recorded with):
// after each step the login UI calls it to learn the next one. A request
// of another session, or not waiting, is ErrLoginRequestNotFound.
func (p *Provider) StepUp(ctx context.Context, id string, sessionID uuid.UUID) (StepUp, error) {
	ar, accountID, err := p.waiting(ctx, id, sessionID, (*authRequest).waitingForStepUp)
	if err != nil {
		return StepUp{}, err
	}
	sess, err := p.storage.sessions.Get(ctx, sessionID)
	if errors.Is(err, session.ErrNotFound) {
		return StepUp{}, ErrLoginRequestNotFound
	}
	if err != nil {
		return StepUp{}, err
	}
	d, err := p.evaluate(ctx, ar, accountID, sess)
	if err != nil {
		return StepUp{}, err
	}
	out := StepUp{ID: ar.ID, ClientID: ar.ClientID, UILocales: ar.UILocales, AccountID: accountID, TenantID: ar.TenantID, SMS: d.sms, Step: d.step}
	if d.step.Kind == stepup.SessionLimit {
		out.Devices = d.devices
	}
	next, err := p.nextFor(ctx, ar, accountID, sess, d)
	if err != nil {
		return StepUp{}, err
	}
	if next.Step != NextStepUp {
		out.Next = &next
	}
	return out, nil
}

// decision is the Step-up result for a request, with the session
// lifetimes of the effective Policy it was decided under.
type decision struct {
	client   clients.Client
	step     stepup.Step
	need     bool
	timeouts session.Timeouts
	sms      *policy.SMS
	devices  []session.Device // the other sessions in the session limit's scope
}

// nextFor turns a Step-up decision into where the browser goes: the
// callback when nothing is needed (recording the session's authentication
// on the request and that the session was used in this Tenant), or first
// the Consent page (consent_required with prompt=none); the
// Step-up page for a step the IAM can run, else the Client with an error
// (audited as login.step_up_denied; the request ends, so once).
func (p *Provider) nextFor(ctx context.Context, ar *authRequest, accountID uuid.UUID, sess session.Session, d decision) (Next, error) {
	step := d.step
	promptNone := slices.Contains(ar.Prompt, oidc.PromptNone)
	if !d.need {
		// The session entered the Tenant: its idle time starts over and its
		// lifetimes grow to this Policy's (docs/06 §4 "Session lifetimes"). Only now, after
		// the checks: touching first would hide the idle time from the
		// Step-up page's re-evaluation. A new login has no row yet; it is
		// created with Next.SessionTimeouts.
		var expires time.Time
		if !sess.CreatedAt.IsZero() {
			touched, err := p.storage.sessions.Touch(ctx, sess.ID, d.timeouts)
			if errors.Is(err, session.ErrNotFound) {
				return Next{}, ErrLoginRequestNotFound // ended meanwhile (logout, revocation)
			}
			if err != nil {
				return Next{}, err
			}
			sess, expires = touched, touched.ExpiresAt
		}
		var needed []string
		if err := p.storage.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
			var err error
			needed, err = consentNeeded(ctx, tx, d.client, consentKey(d.client, accountID, ar.TenantID), ar)
			return err
		}); err != nil {
			return Next{}, fmt.Errorf("oidcprovider: consent needed: %w", err)
		}
		if err := p.storage.requests.steppedUp(ctx, ar.ID, sess, len(needed) == 0); err != nil {
			return Next{}, loginGone(err)
		}
		next := Next{Step: NextCallback, URL: p.callbackURL(ctx, ar.ID), SessionTimeouts: d.timeouts, SessionExpires: expires}
		if len(needed) > 0 {
			if promptNone {
				return p.endRequest(ctx, ar.ID, errConsentRequired, "the user must consent")
			}
			next.Step, next.URL = NextConsent, p.consentURL(ar.ID)
		}
		return next, nil
	}
	if !step.Supported || promptNone {
		p.recordStepUp(ctx, ar, accountID, actionStepUpDenied, step)
	}
	switch {
	case promptNone:
		return p.endRequest(ctx, ar.ID, string(oidc.InteractionRequired), "the user must complete a sign-in step")
	case !step.Supported:
		return p.endRequest(ctx, ar.ID, string(oidc.AccessDenied), stepUpDeniedText)
	}
	return Next{
		Step: NextStepUp, URL: p.issuer + StepUpPath + "?authRequest=" + url.QueryEscape(ar.ID),
		SessionTimeouts: d.timeouts,
	}, nil
}

// callbackURL is the provider's callback, which issues the request's code.
func (p *Provider) callbackURL(ctx context.Context, id string) string {
	return op.AuthCallbackURL(p.op)(op.ContextWithIssuer(ctx, p.issuer), id)
}

// evaluate gathers the Step-up inputs (docs/06 §4) for the request and the
// session's authentication, and decides.
func (p *Provider) evaluate(ctx context.Context, ar *authRequest, accountID uuid.UUID, sess session.Session) (decision, error) {
	c, err := p.storage.registry.Get(ctx, ar.ClientID)
	if err != nil {
		return decision{}, fmt.Errorf("oidcprovider: get client: %w", err)
	}
	pol, err := p.storage.policies.Effective(ctx, ar.TenantID, c.ID)
	if err != nil {
		return decision{}, fmt.Errorf("oidcprovider: effective policy: %w", err)
	}
	in := p.sessionInput(sess, pol)
	in.ACRValues, in.RequestStart = ar.ACRValues, ar.CreatedAt
	if in.RevokedInTenant, err = p.storage.sessions.TenantRevocation(ctx, sess.ID, ar.TenantID); err != nil {
		return decision{}, err
	}
	// Rule 7 (F11): under deny_new the login stops before a code is issued
	// if the Account already fills a session limit. The code exchange
	// enforces the limits again, atomically, and does the evict_oldest
	// eviction, so under evict_oldest nothing is counted here.
	limits, err := p.storage.sessionLimits(ctx, pol, accountID, ar.TenantID, c.ID)
	if err != nil {
		return decision{}, err
	}
	var devices []session.Device
	if denyNew(limits) {
		lim, others, err := p.storage.exceededLimit(ctx, limits, sess.ID)
		if err != nil {
			return decision{}, err
		}
		in.OverSessionLimit, devices = lim != nil, others
	}
	if ar.MaxAge != nil && *ar.MaxAge < uint(session.MaxLifetime/time.Second) {
		d := time.Duration(*ar.MaxAge) * time.Second // #nosec G115 -- bounded above
		in.MaxAge = &d
	}
	if err := p.accountInput(ctx, &in, accountID, sess); err != nil {
		return decision{}, err
	}
	step, need := stepup.Evaluate(in)
	idle, absolute := pol.Session.Lifetimes()
	return decision{client: c, step: step, need: need, timeouts: session.Timeouts{Idle: idle, Absolute: absolute}, sms: pol.SMS, devices: devices}, nil
}

// sessionInput is what the Step-up engine looks at of the session and Policy.
func (p *Provider) sessionInput(sess session.Session, pol policy.Policy) stepup.Input {
	return stepup.Input{
		Now: time.Now(), Policy: pol, AuthTime: sess.AuthTime, LastSeen: sess.LastSeen, AMR: sess.AMR,
		LoginKinds: []string{cmp.Or(sess.LoginKind, string(identity.KindEmail))}, // empty: recorded before phones could sign in
		SendsEmail: p.storage.sends(identity.KindEmail), SendsSMS: p.storage.sends(identity.KindPhone) && pol.SMS.On(),
	}
}

// accountInput adds what it looks at of the Account.
func (p *Provider) accountInput(ctx context.Context, in *stepup.Input, accountID uuid.UUID, sess session.Session) error {
	err := p.storage.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		n, err := q.CountConfirmedTOTP(ctx, accountID)
		if err != nil {
			return err
		}
		in.HasTOTP = n > 0
		if n, err = q.CountPasskeys(ctx, accountID); err != nil {
			return err
		}
		in.HasPasskey = n > 0
		factor, err := q.GetSMSFactorPhone(ctx, accountID)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		in.HasSMS = err == nil
		cred, err := q.GetPasswordCredential(ctx, accountID)
		switch {
		case err == nil:
			in.PasswordLength, in.MustChangePassword, in.MFAPending = int(cred.LengthAtSet), cred.MustChange, cred.MfaPending
		case !errors.Is(err, pgx.ErrNoRows):
			return err
		}
		idents, err := identity.ListIdentifiers(ctx, tx, accountID)
		if err != nil {
			return err
		}
		for _, i := range idents {
			if !i.Verified() {
				continue
			}
			if !slices.Contains(in.VerifiedKinds, string(i.Kind)) {
				in.VerifiedKinds = append(in.VerifiedKinds, string(i.Kind))
			}
			if slices.Contains(sess.Verified, i.ID) {
				in.LoginKinds = append(in.LoginKinds, string(i.Kind))
			}
		}
		// Codes go to the phone the Account has: in a country this Tenant
		// does not send to, the step is refused instead of never finishing.
		phone := factor.ValueNorm
		if i, ok := identity.Preferred(idents, identity.KindPhone); phone == "" && ok && i.Verified() {
			phone = i.Value
		}
		if phone != "" && !in.Policy.SMS.Reaches(identity.PhoneCountry(phone)) {
			in.SendsSMS = false
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("oidcprovider: step-up inputs: %w", err)
	}
	return nil
}

// recordStepUp audits a Step-up the session needs, or one refused, on the
// Tenant's chain. Best effort, like the other login audit records written
// outside the login's own transaction: losing one must not block or
// change the login's outcome.
func (p *Provider) recordStepUp(ctx context.Context, ar *authRequest, accountID uuid.UUID, action string, step stepup.Step) {
	tenantID := ar.TenantID
	err := p.storage.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		_, err := audit.AppendBy(ctx, tx, audit.Actor{Type: audit.ActorAccount, ID: &accountID}, audit.Event{
			Action: action, TenantID: &tenantID, TargetType: "session", TargetID: &ar.SessionID, SubjectAccountID: &accountID,
			Result: resultOf(action), Details: map[string]any{"client_id": ar.ClientID, "step": string(step.Kind)},
		})
		return err
	})
	if err != nil {
		slog.ErrorContext(ctx, "audit step-up", "action", action, "err", err)
	}
}

func resultOf(action string) audit.Result {
	if action == actionStepUpDenied {
		return audit.Failure
	}
	return audit.Success
}
