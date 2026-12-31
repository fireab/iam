package oidcprovider

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/session"
)

// ConsentPath is the login UI's Consent page (docs/04 F1), with the
// AuthRequest ID in the authRequest query parameter.
const ConsentPath = "/login/consent"

// errConsentRequired is the OIDC Core §3.1.2.6 error the library lacks.
const errConsentRequired = "consent_required"

const actionConsentDeclined = "consent.declined"

// ErrConsentChanged is returned by GiveConsent when the page the user
// answered no longer says what is asked: show it again.
var ErrConsentChanged = errors.New("oidcprovider: the consent asked for has changed")

// ConsentRequest is what the Consent page shows for a request of a
// Third-party Client that needs the Account's agreement.
type ConsentRequest struct {
	ID        string // the AuthRequest
	UILocales []string
	Client    string // its name
	Tenant    string // the Active Tenant's name
	TenantID  uuid.UUID
	Scopes    []ConsentScope
	// Next is set when nothing is asked any more: the callback, or the
	// Client with access_denied when the Tenant is no longer eligible.
	Next *Next
}

// ConsentScope is one scope the Account is asked to agree to.
type ConsentScope struct {
	Name string
	// Description is a Permission's, as the Client's owner wrote it; empty
	// without one and for the IAM's own scopes, which the page words.
	Description string
}

// consentPending is a request waiting for Consent.
type consentPending struct {
	ar     *authRequest
	client clients.Client
	key    session.ConsentKey
}

func consentKey(c clients.Client, accountID, tenantID uuid.UUID) session.ConsentKey {
	return session.ConsentKey{AccountID: accountID, ClientID: c.ID, ClientRef: c.ClientID, TenantID: tenantID}
}

// consentNeeded returns the requested scopes the Account must still agree
// to: none for a First-party Client, all of them with prompt=consent, else
// those its Consent does not cover.
func consentNeeded(ctx context.Context, tx pgx.Tx, c clients.Client, k session.ConsentKey, ar *authRequest) ([]string, error) {
	switch {
	case c.FirstParty:
		return nil, nil
	case slices.Contains(ar.Prompt, oidc.PromptConsent):
		return ar.Scopes, nil
	}
	return session.WithoutConsent(ctx, tx, k, ar.Scopes)
}

// consentCovers reports whether the Account's Consent, as it is now, covers
// scopes given before; always for a First-party Client.
func consentCovers(ctx context.Context, tx pgx.Tx, c clients.Client, accountID, tenantID uuid.UUID, scopes []string) (bool, error) {
	if c.FirstParty {
		return true, nil
	}
	missing, err := session.WithoutConsent(ctx, tx, consentKey(c, accountID, tenantID), scopes)
	return len(missing) == 0, err
}

// waitingForConsent returns the request if it waits for Consent and was
// authenticated with the browser's IAM Session; anything else is
// ErrLoginRequestNotFound, as in waitingForTenant.
func (p *Provider) waitingForConsent(ctx context.Context, id string, sessionID uuid.UUID) (consentPending, error) {
	ar, accountID, err := p.waiting(ctx, id, sessionID, (*authRequest).waitingForConsent)
	if err != nil {
		return consentPending{}, err
	}
	c, err := p.storage.registry.Get(ctx, ar.ClientID)
	if err != nil {
		return consentPending{}, fmt.Errorf("oidcprovider: get client: %w", err)
	}
	return consentPending{ar: ar, client: c, key: consentKey(c, accountID, ar.TenantID)}, nil
}

// Consent returns what the Consent page asks, computed now. sessionID is
// the browser's IAM Session. When the Account agreed meanwhile (another
// tab) the login goes on; when it can no longer enter the Tenant, the
// refusal is audited and the request ends (ConsentRequest.Next).
func (p *Provider) Consent(ctx context.Context, id string, sessionID uuid.UUID, actor audit.Actor) (ConsentRequest, error) {
	w, err := p.waitingForConsent(ctx, id, sessionID)
	if err != nil {
		return ConsentRequest{}, err
	}
	out := ConsentRequest{ID: w.ar.ID, UILocales: w.ar.UILocales, Client: w.client.Name, TenantID: w.key.TenantID}
	actor.Type, actor.ID = audit.ActorAccount, &w.key.AccountID
	denied := false
	err = p.storage.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		ten, err := findEligible(ctx, tx, w.key.AccountID, w.client.ID, w.key.TenantID, w.client.OwnerTenantID)
		if errors.Is(err, errNotEligible) {
			denied = true
			return recordDenied(ctx, tx, actor, w.key.AccountID, w.client.ID, map[string]any{"client_id": w.client.ClientID, "via": "consent"})
		}
		if err != nil {
			return err
		}
		out.Tenant = ten.Name
		needed, err := consentNeeded(ctx, tx, w.client, w.key, w.ar)
		if err != nil {
			return err
		}
		described, err := clients.PermissionDescriptions(ctx, tx, w.client.ID, needed)
		if err != nil {
			return err
		}
		for _, sc := range needed {
			out.Scopes = append(out.Scopes, ConsentScope{Name: sc, Description: described[sc]})
		}
		return nil
	})
	if err != nil {
		return ConsentRequest{}, fmt.Errorf("oidcprovider: consent: %w", err)
	}
	var next Next
	switch {
	case denied:
		next, err = p.endRequest(ctx, w.ar.ID, string(oidc.AccessDenied), accessDeniedText)
	case len(out.Scopes) == 0:
		next, err = p.consented(ctx, w.ar.ID)
	default:
		return out, nil
	}
	if err != nil {
		return ConsentRequest{}, err
	}
	out.Next = &next
	return out, nil
}

// GiveConsent records that the user agreed to the scopes the page showed
// and continues at the callback. If more is asked by now (the Consent was
// withdrawn meanwhile), or the Tenant is no longer eligible, nothing is
// recorded: ErrConsentChanged. The answer is claimed on the request before
// it is recorded, so of two at once (a double click, Allow and Decline)
// only one counts.
func (p *Provider) GiveConsent(ctx context.Context, id string, sessionID uuid.UUID, shown []string, actor audit.Actor) (Next, error) {
	w, err := p.waitingForConsent(ctx, id, sessionID)
	if err != nil {
		return Next{}, err
	}
	actor.Type, actor.ID = audit.ActorAccount, &w.key.AccountID
	var next Next
	claimed := false
	err = p.storage.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		_, err := findEligible(ctx, tx, w.key.AccountID, w.client.ID, w.key.TenantID, w.client.OwnerTenantID)
		if errors.Is(err, errNotEligible) {
			return ErrConsentChanged
		}
		if err != nil {
			return err
		}
		needed, err := consentNeeded(ctx, tx, w.client, w.key, w.ar)
		if err != nil {
			return err
		}
		if slices.ContainsFunc(needed, func(sc string) bool { return !slices.Contains(shown, sc) }) {
			return ErrConsentChanged
		}
		if next, err = p.consented(ctx, w.ar.ID); err != nil {
			return err
		}
		claimed = true
		if len(needed) == 0 {
			return nil
		}
		return session.GiveConsent(ctx, tx, w.key, needed, actor)
	})
	if err != nil {
		if claimed {
			// As in ChooseTenant: no code yet, so the request can still end.
			if _, abErr := p.storage.requests.abandon(ctx, w.ar.ID, func(*authRequest) bool { return false }); abErr != nil {
				slog.ErrorContext(ctx, "end request after failed record", "err", abErr)
			}
		}
		return Next{}, fmt.Errorf("oidcprovider: give consent: %w", err)
	}
	return next, nil
}

// DeclineConsent ends the request: the Client gets access_denied. A Consent
// given before stays.
func (p *Provider) DeclineConsent(ctx context.Context, id string, sessionID uuid.UUID, actor audit.Actor) (Next, error) {
	w, err := p.waitingForConsent(ctx, id, sessionID)
	if err != nil {
		return Next{}, err
	}
	next, err := p.endRequest(ctx, w.ar.ID, string(oidc.AccessDenied), "the user did not consent")
	if err != nil {
		return Next{}, err
	}
	// Best effort, as recordStepUp: nothing changed, and the answer to the
	// Client must not depend on it.
	actor.Type, actor.ID = audit.ActorAccount, &w.key.AccountID
	if err := p.storage.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		needed, err := consentNeeded(ctx, tx, w.client, w.key, w.ar)
		if err != nil {
			return err
		}
		_, err = audit.AppendBy(ctx, tx, actor, audit.Event{
			TenantID: &w.key.TenantID, Action: actionConsentDeclined, TargetType: "client", TargetID: &w.client.ID,
			SubjectAccountID: &w.key.AccountID, Result: audit.Failure,
			Details: map[string]any{"client_id": w.client.ClientID, "scopes": needed},
		})
		return err
	}); err != nil {
		slog.ErrorContext(ctx, "audit declined consent", "err", err)
	}
	return next, nil
}

// consented lets the request go on to the callback.
func (p *Provider) consented(ctx context.Context, id string) (Next, error) {
	if err := p.storage.requests.consented(ctx, id); err != nil {
		return Next{}, loginGone(err)
	}
	return Next{Step: NextCallback, URL: p.callbackURL(ctx, id)}, nil
}

func (p *Provider) consentURL(id string) string {
	return p.issuer + ConsentPath + "?authRequest=" + url.QueryEscape(id)
}
