package oidcprovider

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/tenancy"
)

// Audit actions of Active Tenant resolution.
const (
	actionTenantResolved = "login.tenant_resolved"
	actionTenantDenied   = "login.tenant_denied"
)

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

// authorizeParams handles what zitadel/oidc leaves out of the authorization
// request: it answers request_uri_not_supported (OIDC Core §6.2; the library
// would otherwise go on with the plain parameters as if it had not been
// sent), and passes the tenant parameter on to CreateAuthRequest.
func authorizeParams(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err == nil {
			if r.Form.Has("request_uri") {
				http.Error(w, "request_uri_not_supported", http.StatusBadRequest)
				return
			}
			if h := r.Form.Get(tenantParam); h != "" {
				r = r.WithContext(context.WithValue(r.Context(), tenantHintKey{}, h))
			}
		}
		next.ServeHTTP(w, r)
	})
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
)

// Next is the result of CompleteLogin.
type Next struct {
	Step NextStep
	URL  string // for NextCallback and NextClient
}

// CompleteLogin records a finished login on the AuthRequest, then resolves
// the Active Tenant (docs/03 §5, F1) and says where the browser goes next.
// The login UI calls it.
func (p *Provider) CompleteLogin(ctx context.Context, authRequestID string, l Login) (Next, error) {
	ar, err := p.storage.requests.complete(ctx, authRequestID, l)
	if errors.Is(err, errAuthRequestNotFound) || errors.Is(err, errAlreadyCompleted) {
		return Next{}, ErrLoginRequestNotFound
	}
	if err != nil {
		return Next{}, err
	}
	res, err := p.storage.resolveTenant(ctx, ar, l.Actor)
	if err != nil {
		return Next{}, err
	}
	switch res.Outcome {
	case tenancy.Resolved:
		if err := p.storage.requests.setTenant(ctx, ar.ID, res.Tenant.ID); err != nil {
			if errors.Is(err, errAuthRequestNotFound) || errors.Is(err, errAlreadyCompleted) {
				return Next{}, ErrLoginRequestNotFound
			}
			return Next{}, err
		}
		return Next{Step: NextCallback, URL: op.AuthCallbackURL(p.op)(op.ContextWithIssuer(ctx, p.issuer), ar.ID)}, nil
	case tenancy.ChooserNeeded:
		if !slices.Contains(ar.Prompt, oidc.PromptNone) {
			return Next{Step: NextChooseTenant}, nil
		}
		// prompt=none forbids the chooser (OIDC Core §3.1.2.6).
		return p.endRequest(ctx, ar.ID, string(oidc.InteractionRequired), "the user must choose a tenant")
	default:
		// The same answer whether the Tenant is unknown, foreign or
		// suspended: it must not tell which Tenants exist.
		return p.endRequest(ctx, ar.ID, string(oidc.AccessDenied), "the user cannot use this client in the requested tenant")
	}
}

// endRequest discards an authenticated request that gets no code and sends
// the error to the Client.
func (p *Provider) endRequest(ctx context.Context, id, errType, description string) (Next, error) {
	ar, err := p.storage.requests.abandon(ctx, id)
	if errors.Is(err, errAuthRequestNotFound) || errors.Is(err, errAlreadyCompleted) {
		return Next{}, ErrLoginRequestNotFound
	}
	if err != nil {
		return Next{}, err
	}
	u, err := errorRedirect(ar, errType, description)
	if err != nil {
		return Next{}, err
	}
	return Next{Step: NextClient, URL: u}, nil
}

// resolveTenant decides the Active Tenant of an authenticated request and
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
	// Stored canonical at authorize; a value that no longer parses names
	// no Tenant.
	hint, hintErr := tenancy.ParseTenantHint(ar.TenantHint)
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
		if hintErr != nil {
			res = tenancy.Resolution{Outcome: tenancy.Denied}
		}
		details := map[string]any{"client_id": c.ClientID, "tenant_param": ar.TenantHint != ""}
		switch res.Outcome {
		case tenancy.Resolved:
			details["via"] = string(res.Via)
			_, err = audit.AppendBy(ctx, tx, actor, audit.Event{
				TenantID: &res.Tenant.ID, Action: actionTenantResolved, TargetType: "tenant", TargetID: &res.Tenant.ID,
				SubjectAccountID: &accountID, Result: audit.Success, Details: details,
			})
		case tenancy.Denied:
			// On the platform chain: the requested Tenant may not exist.
			_, err = audit.AppendBy(ctx, tx, actor, audit.Event{
				Action: actionTenantDenied, TargetType: "client", TargetID: &c.ID,
				SubjectAccountID: &accountID, Result: audit.Failure, Details: details,
			})
		}
		return err
	})
	if err != nil {
		return tenancy.Resolution{}, fmt.Errorf("oidcprovider: resolve tenant: %w", err)
	}
	return res, nil
}

// stillEligible checks, at the code exchange, that the Account may still
// enter the request's Tenant with the Client: a Membership suspended or a
// Client disabled for the Tenant since the login stops the exchange.
func (s *Storage) stillEligible(ctx context.Context, accountID, clientID, tenantID uuid.UUID, ownerTenantID *uuid.UUID) (bool, error) {
	var ok bool
	err := s.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		eligible, err := tenancy.EligibleTenants(ctx, tx, accountID, clientID, ownerTenantID)
		ok = slices.ContainsFunc(eligible, func(t tenancy.Tenant) bool { return t.ID == tenantID })
		return err
	})
	return ok, err
}
