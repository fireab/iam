package oidcprovider

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/tenancy"
)

// Audit actions of Active Tenant resolution.
const (
	actionTenantResolved = "login.tenant_resolved"
	actionTenantDenied   = "login.tenant_denied"
)

// accessDeniedText describes every Tenant refusal alike: it must not tell
// which Tenants exist.
const accessDeniedText = "the user cannot use this client in the requested tenant"

// tenantParam is the authorization request's tenant parameter (docs/03 §5).
// zitadel/oidc does not parse it, so the authorize handler passes it on in
// the context.
const tenantParam = "tenant"

type tenantHintKey struct{}

// tenantHint returns the tenant parameter put in the context by the
// authorize handler.
func tenantHint(ctx context.Context) string {
	h, _ := ctx.Value(tenantHintKey{}).(string)
	return h
}

// NextStep is where the browser goes once a login is recorded.
type NextStep int

// The steps after a login.
const (
	// NextCallback: Next.URL is the provider's callback (on the issuer),
	// which issues the code.
	NextCallback NextStep = iota
	// NextClient: Next.URL is the Client's registered redirect URI carrying
	// an OAuth error (access_denied, interaction_required); the request is
	// gone.
	NextClient
	// NextChooseTenant: the user picks the Active Tenant (tenant chooser,
	// F4). The request waits, authenticated, for ChooseTenant.
	NextChooseTenant
	// NextStepUp: Next.URL is the Step-up page (StepUpPath, on the issuer):
	// the IAM Session must meet the Tenant's Policy first (F2).
	NextStepUp
)

// Next is the result of CompleteLogin.
type Next struct {
	Step NextStep
	URL  string // for NextCallback, NextClient and NextStepUp
	// SessionTimeouts are the effective Policy's session lifetimes, for
	// NextCallback and NextStepUp: a new login creates its IAM Session
	// with them.
	SessionTimeouts session.Timeouts
	// SessionExpires is the IAM Session's absolute end after it entered
	// the Tenant (NextCallback of a session that already existed), when
	// it may have grown: the login UI extends the cookie to it.
	SessionExpires time.Time
}

// CompleteLogin records a finished login on the AuthRequest, then resolves
// the Active Tenant (docs/03 §5, F1) and says where the browser goes next.
// The login UI calls it.
func (p *Provider) CompleteLogin(ctx context.Context, authRequestID string, l Login) (Next, error) {
	ar, err := p.storage.requests.complete(ctx, authRequestID, l)
	if err != nil {
		return Next{}, loginGone(err)
	}
	res, err := p.storage.resolveTenant(ctx, ar, l.Actor)
	var next Next
	if err == nil && res.Outcome == tenancy.Resolved {
		if next, err = p.tenantSet(ctx, ar.ID, res.Tenant.ID, l.NewSession); errors.Is(err, ErrLoginRequestNotFound) {
			return Next{}, err
		}
	}
	if err != nil {
		// The request is authenticated but has no Tenant: end it, so the
		// Client hears of the failure instead of waiting for it to expire.
		slog.ErrorContext(ctx, "active tenant resolution failed", "err", err)
		if next, endErr := p.endRequest(ctx, ar.ID, string(oidc.ServerError), "the sign-in could not be completed"); endErr == nil {
			return next, nil
		}
		return Next{}, err
	}
	switch res.Outcome {
	case tenancy.Resolved:
		return next, nil
	case tenancy.ChooserNeeded:
		if !slices.Contains(ar.Prompt, oidc.PromptNone) {
			return Next{Step: NextChooseTenant}, nil
		}
		// prompt=none forbids the chooser (OIDC Core §3.1.2.6).
		return p.endRequest(ctx, ar.ID, string(oidc.InteractionRequired), "the user must choose a tenant")
	default:
		// The same answer whether the Tenant is unknown, foreign or
		// suspended: it must not tell which Tenants exist.
		return p.endRequest(ctx, ar.ID, string(oidc.AccessDenied), accessDeniedText)
	}
}

// endRequest discards an authenticated request that gets no code and sends
// the error to the Client.
func (p *Provider) endRequest(ctx context.Context, id, errType, description string) (Next, error) {
	// Kept only once its Tenant is set: its code may be on the way.
	ar, err := p.storage.requests.abandon(ctx, id, (*authRequest).Done)
	if err != nil {
		return Next{}, loginGone(err)
	}
	u, err := errorRedirect(ar, errType, description)
	if err != nil {
		return Next{}, err
	}
	return Next{Step: NextClient, URL: u}, nil
}

// loginGone maps the request store's "no such pending request" refusals
// to ErrLoginRequestNotFound.
func loginGone(err error) error {
	if errors.Is(err, errAuthRequestNotFound) || errors.Is(err, errAlreadyCompleted) {
		return ErrLoginRequestNotFound
	}
	return err
}

// resolveTenant decides the Active Tenant of an authenticated request,
// remembers a resolved one as the Account's last used with the Client, and
// audits the decision; a ChooserNeeded outcome is audited once the user has
// chosen.
func (s *Storage) resolveTenant(ctx context.Context, ar *authRequest, actor audit.Actor) (tenancy.Resolution, error) {
	accountID, err := identity.ParseSubject(ar.Subject)
	if err != nil {
		return tenancy.Resolution{}, fmt.Errorf("oidcprovider: auth request subject: %w", err)
	}
	c, err := s.registry.Get(ctx, ar.ClientID)
	if err != nil {
		return tenancy.Resolution{}, fmt.Errorf("oidcprovider: get client: %w", err)
	}
	hint, err := tenancy.ParseTenantHint(ar.TenantHint) // stored canonical at authorize
	if err != nil {
		return tenancy.Resolution{}, fmt.Errorf("oidcprovider: stored tenant hint: %w", err)
	}
	choice := tenancy.Choice{
		OwnerTenantID: c.OwnerTenantID, Hint: hint,
		SelectAccount: slices.Contains(ar.Prompt, oidc.PromptSelectAccount),
	}
	if actor.Type == "" {
		actor.Type = audit.ActorAccount
	}
	actor.ID = &accountID
	var res tenancy.Resolution
	err = s.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		var err error
		if choice.Eligible, err = tenancy.EligibleTenants(ctx, tx, accountID, c.ID, c.OwnerTenantID); err != nil {
			return err
		}
		if choice.LastUsed, err = tenancy.LastUsedTenant(ctx, tx, accountID, c.ID); err != nil {
			return err
		}
		res = tenancy.Resolve(choice)
		details := map[string]any{"client_id": c.ClientID, "tenant_param": ar.TenantHint != ""}
		switch res.Outcome {
		case tenancy.Resolved:
			details["via"] = string(res.Via)
			return recordResolved(ctx, tx, actor, accountID, c.ID, res.Tenant.ID, details)
		case tenancy.Denied:
			return recordDenied(ctx, tx, actor, accountID, c.ID, details)
		}
		return nil
	})
	if err != nil {
		return tenancy.Resolution{}, fmt.Errorf("oidcprovider: resolve tenant: %w", err)
	}
	return res, nil
}

// recordResolved remembers the Tenant as the Account's last used with the
// Client and audits the resolution on the Tenant's chain.
func recordResolved(ctx context.Context, tx pgx.Tx, actor audit.Actor, accountID, clientID, tenantID uuid.UUID, details map[string]any) error {
	if err := tenancy.SetLastUsedTenant(ctx, tx, accountID, clientID, tenantID); err != nil {
		return err
	}
	_, err := audit.AppendBy(ctx, tx, actor, audit.Event{
		TenantID: &tenantID, Action: actionTenantResolved, TargetType: "tenant", TargetID: &tenantID,
		SubjectAccountID: &accountID, Result: audit.Success, Details: details,
	})
	return err
}

// recordDenied audits a refusal on the platform chain: the requested
// Tenant may not exist.
func recordDenied(ctx context.Context, tx pgx.Tx, actor audit.Actor, accountID, clientID uuid.UUID, details map[string]any) error {
	_, err := audit.AppendBy(ctx, tx, actor, audit.Event{
		Action: actionTenantDenied, TargetType: "client", TargetID: &clientID,
		SubjectAccountID: &accountID, Result: audit.Failure, Details: details,
	})
	return err
}

// errNotEligible: the Account may not (or no longer) enter the Tenant with
// the Client.
var errNotEligible = errors.New("oidcprovider: tenant not eligible")

// notEligibleText is the invalid_grant description of errNotEligible.
const notEligibleText = "the account can no longer use this client in the tenant"

// eligibleTenant checks, at the code exchange, that the Account may still
// enter the Tenant with the Client: a Membership suspended or a Client
// disabled for the Tenant since the login gives errNotEligible. It returns
// the Tenant (for the ID token's slug). A refresh does the same inside its
// rotation (Storage.refreshCheck).
func (s *Storage) eligibleTenant(ctx context.Context, accountID, clientID, tenantID uuid.UUID, ownerTenantID *uuid.UUID) (tenancy.Tenant, error) {
	var t tenancy.Tenant
	err := s.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		var err error
		t, err = findEligible(ctx, tx, accountID, clientID, tenantID, ownerTenantID)
		return err
	})
	return t, err
}

// findEligible returns the Tenant among the Account's eligible ones for the
// Client, or errNotEligible.
func findEligible(ctx context.Context, tx pgx.Tx, accountID, clientID, tenantID uuid.UUID, ownerTenantID *uuid.UUID) (tenancy.Tenant, error) {
	eligible, err := tenancy.EligibleTenants(ctx, tx, accountID, clientID, ownerTenantID)
	if err != nil {
		return tenancy.Tenant{}, err
	}
	i := slices.IndexFunc(eligible, func(t tenancy.Tenant) bool { return t.ID == tenantID })
	if i < 0 {
		return tenancy.Tenant{}, errNotEligible
	}
	return eligible[i], nil
}
