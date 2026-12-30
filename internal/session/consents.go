package session

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/events"
	"github.com/fireab/iam/internal/platform/db/dbgen"
)

// Audit actions and outbox events of Consent (docs/03 §9).
const (
	actionConsentGiven     = "consent.given"
	actionConsentWithdrawn = "consent.withdrawn"
)

// ReasonConsentWithdrawn is why an Account's Grants for a Client in a Tenant
// ended when it withdrew its Consent.
const ReasonConsentWithdrawn = "consent_withdrawn"

// ErrNoConsent means the Account has no Consent for the Client in the Tenant, or
// (Authorize) none that covers the scopes.
var ErrNoConsent = errors.New("session: the account has not consented")

// ConsentKey names a Consent: one per Account, Client and Tenant.
type ConsentKey struct {
	AccountID uuid.UUID
	ClientID  uuid.UUID // the Client's row ID
	ClientRef string    // its public client_id, for audit details and events
	TenantID  uuid.UUID
}

// Consent is what an Account agreed to, as the account portal shows it.
type Consent struct {
	Key                    ConsentKey
	ClientName             string
	TenantSlug, TenantName string
	Scopes                 []string
	GrantedAt              time.Time // when it last agreed to a scope
}

// Consents lists the Account's Consents to Third-party Clients, in every
// Tenant. tx is account-scoped.
func Consents(ctx context.Context, tx pgx.Tx, accountID uuid.UUID) ([]Consent, error) {
	rows, err := dbgen.New(tx).ListOwnConsents(ctx, accountID)
	if err != nil {
		return nil, fmt.Errorf("session: list consents: %w", err)
	}
	out := make([]Consent, len(rows))
	for i, r := range rows {
		out[i] = Consent{
			Key:        ConsentKey{AccountID: accountID, ClientID: r.ClientID, ClientRef: r.ClientRef, TenantID: r.TenantID},
			ClientName: r.ClientName, TenantSlug: r.TenantSlug, TenantName: r.TenantName, Scopes: r.Scopes, GrantedAt: r.GrantedAt.Time,
		}
	}
	return out, nil
}

// WithoutConsent returns those of scopes the Account has not consented to,
// in their order. tx is account-scoped, or scoped to the Tenant.
func WithoutConsent(ctx context.Context, tx pgx.Tx, k ConsentKey, scopes []string) ([]string, error) {
	have, err := dbgen.New(tx).GetConsent(ctx, dbgen.GetConsentParams{AccountID: k.AccountID, ClientID: k.ClientID, TenantID: k.TenantID})
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("session: read consent: %w", err)
	}
	return without(scopes, have), nil
}

func without(scopes, have []string) []string {
	return slices.DeleteFunc(slices.Clone(scopes), func(s string) bool { return slices.Contains(have, s) })
}

// GiveConsent records that the Account agreed to scopes, on top of those it
// agreed to before, inside tx, with its audit record (on the Tenant's
// chain) and event.
func GiveConsent(ctx context.Context, tx pgx.Tx, k ConsentKey, scopes []string, by audit.Actor) error {
	all, err := dbgen.New(tx).AddConsent(ctx, dbgen.AddConsentParams{
		AccountID: k.AccountID, ClientID: k.ClientID, TenantID: k.TenantID, Scopes: scopes,
	})
	if err != nil {
		return fmt.Errorf("session: record consent: %w", err)
	}
	return consentChanged(ctx, tx, k, actionConsentGiven, by, map[string]any{"client_id": k.ClientRef, "scopes": scopes, "all_scopes": all})
}

// holdConsent checks inside tx that the Account's Consent covers scopes,
// and keeps it from being withdrawn before tx ends: ErrNoConsent if not.
func holdConsent(ctx context.Context, q *dbgen.Queries, k ConsentKey, scopes []string) error {
	have, err := q.HoldConsent(ctx, dbgen.HoldConsentParams{AccountID: k.AccountID, ClientID: k.ClientID, TenantID: k.TenantID})
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("session: read consent: %w", err)
	}
	if len(without(scopes, have)) > 0 {
		return ErrNoConsent
	}
	return nil
}

// WithdrawConsent forgets the Account's Consent and revokes its Grants for
// the Client in the Tenant with their refresh tokens, whatever the IAM
// Session, in one transaction (internal/account). The next login with
// the Client asks again. ErrNoConsent if there is none. It returns how many
// Grants were revoked.
func (s *Store) WithdrawConsent(ctx context.Context, k ConsentKey, by audit.Actor) (int, error) {
	var n int
	err := s.pool.InTenantTx(ctx, k.TenantID, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		// The Consent first: a code exchange holds it until its Grant is
		// committed, and is then seen below.
		scopes, err := q.DeleteConsent(ctx, dbgen.DeleteConsentParams{AccountID: k.AccountID, ClientID: k.ClientID, TenantID: k.TenantID})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoConsent
		}
		if err != nil {
			return fmt.Errorf("session: withdraw consent: %w", err)
		}
		rows, err := q.RevokeAccountClientGrants(ctx, dbgen.RevokeAccountClientGrantsParams{
			Reason: pgtype.Text{String: ReasonConsentWithdrawn, Valid: true}, TenantID: k.TenantID, AccountID: k.AccountID, ClientID: k.ClientID,
		})
		if err != nil {
			return fmt.Errorf("session: revoke grants: %w", err)
		}
		n = len(rows)
		revoked := make([]grantRevoked, n)
		for i, g := range rows {
			revoked[i] = grantRevoked{
				tenantID: k.TenantID, grantID: g.ID, accountID: k.AccountID, sessionID: g.SessionID,
				clientRowID: k.ClientID, clientRef: k.ClientRef, reason: ReasonConsentWithdrawn,
			}
		}
		if err := finishRevoke(ctx, tx, revoked); err != nil {
			return err
		}
		return consentChanged(ctx, tx, k, actionConsentWithdrawn, by, map[string]any{"client_id": k.ClientRef, "scopes": scopes, "grants": n})
	})
	if err != nil {
		return 0, err
	}
	return n, nil
}

// consentChanged audits a Consent given or withdrawn and publishes the
// event of the same name to the Tenant.
func consentChanged(ctx context.Context, tx pgx.Tx, k ConsentKey, action string, by audit.Actor, details map[string]any) error {
	if _, err := audit.AppendBy(ctx, tx, by, audit.Event{
		TenantID: &k.TenantID, Action: action, TargetType: "client", TargetID: &k.ClientID,
		SubjectAccountID: &k.AccountID, Result: audit.Success, Details: details,
	}); err != nil {
		return fmt.Errorf("session: %w", err)
	}
	if _, err := events.Publish(ctx, tx, events.Event{TenantID: &k.TenantID, Type: action, Payload: map[string]any{
		"account_id": k.AccountID, "client_id": k.ClientRef, "scopes": details["scopes"],
	}}); err != nil {
		return fmt.Errorf("session: %w", err)
	}
	return nil
}
