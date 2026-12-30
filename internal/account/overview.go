package account

import (
	"context"
	"errors"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/tenancy"
)

// EndSession signs one browser or device of the caller out. session.ErrNotFound
// if it is not an active IAM Session of the caller.
func (s *Service) EndSession(ctx context.Context, c Caller, id uuid.UUID) error {
	ended, err := s.Sessions.End(ctx, []uuid.UUID{id}, c.AccountID, session.ReasonLogout, c.Actor)
	if err == nil && len(ended) == 0 {
		err = session.ErrNotFound
	}
	return err
}

// SignOutEverywhere ends every IAM Session of the caller, this one too.
func (s *Service) SignOutEverywhere(ctx context.Context, c Caller) error {
	return s.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		_, err := s.Sessions.EndAccountSessions(ctx, tx, c.AccountID, uuid.Nil, session.ReasonLogout, c.Actor)
		return err
	})
}

// Memberships lists the Tenants the caller belongs to or is invited to.
func (s *Service) Memberships(ctx context.Context, c Caller) ([]tenancy.OwnMembership, error) {
	var all []tenancy.OwnMembership
	err := s.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		var err error
		all, err = tenancy.OwnMemberships(ctx, tx, c.AccountID)
		return err
	})
	return all, err
}

// Membership is the caller's Membership with this ID, or
// tenancy.ErrMembershipNotFound.
func (s *Service) Membership(ctx context.Context, c Caller, id uuid.UUID) (tenancy.OwnMembership, error) {
	all, err := s.Memberships(ctx, c)
	if err != nil {
		return tenancy.OwnMembership{}, err
	}
	i := slices.IndexFunc(all, func(m tenancy.OwnMembership) bool { return m.ID == id })
	if i < 0 {
		return tenancy.OwnMembership{}, tenancy.ErrMembershipNotFound
	}
	return all[i], nil
}

// Leave ends the caller's Membership. tenancy.ErrMembershipPending if it is not
// active: an Invitation is declined instead.
func (s *Service) Leave(ctx context.Context, c Caller, id uuid.UUID) error {
	if err := s.confirmed(ctx, c); err != nil { // only the Tenant can undo it
		return err
	}
	m, err := s.Membership(ctx, c, id)
	if err != nil {
		return err
	}
	if m.Status != tenancy.MembershipActive {
		return tenancy.ErrMembershipPending
	}
	return s.Pool.InTenantTx(ctx, m.TenantID, func(tx pgx.Tx) error {
		_, err := tenancy.LeaveTenant(ctx, tx, m.TenantID, c.AccountID, c.Actor)
		return err
	})
}

// Consent is one the caller gave, with its scopes described.
type Consent struct {
	session.Consent
	Scopes []ConsentScope
}

// ConsentScope is one scope of a Consent. Description is a Permission's, as
// the Client's owner wrote it; empty without one and for the IAM's own scopes.
type ConsentScope struct{ Name, Description string }

// Consents lists what the caller agreed that Third-party Clients may have.
func (s *Service) Consents(ctx context.Context, c Caller) ([]Consent, error) {
	var out []Consent
	err := s.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		all, err := session.Consents(ctx, tx, c.AccountID)
		if err != nil {
			return err
		}
		out = make([]Consent, len(all))
		for i, one := range all {
			described, err := clients.PermissionDescriptions(ctx, tx, one.Key.ClientID, one.Scopes)
			if err != nil {
				return err
			}
			out[i] = Consent{Consent: one, Scopes: make([]ConsentScope, len(one.Scopes))}
			for j, name := range one.Scopes {
				out[i].Scopes[j] = ConsentScope{Name: name, Description: described[name]}
			}
		}
		return nil
	})
	return out, err
}

// WithdrawConsent takes back the caller's Consent for a Client in a Tenant,
// which ends its Grants there. session.ErrNoConsent if there is none. It needs
// no recent sign-in: it only takes access away, and the Client can ask again.
func (s *Service) WithdrawConsent(ctx context.Context, c Caller, tenantID, clientID uuid.UUID) error {
	var all []session.Consent
	if err := s.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		var err error
		all, err = session.Consents(ctx, tx, c.AccountID)
		return err
	}); err != nil {
		return err
	}
	i := slices.IndexFunc(all, func(x session.Consent) bool { return x.Key.TenantID == tenantID && x.Key.ClientID == clientID })
	if i < 0 {
		return session.ErrNoConsent
	}
	_, err := s.Sessions.WithdrawConsent(ctx, all[i].Key, c.Actor)
	return err
}

// ActivityActions are the audit events the Account's own activity shows. The
// account portal has a text for each (locales, "activity.<action>"). Left out
// is what a sign-in writes on its way (login.tenant_resolved, mfa.verified,
// token.issued) and what others did about the Account before it was a Member.
var ActivityActions = []string{
	"account.activated", "account.created", "account.deletion_cancelled", "account.deletion_requested",
	"account.disabled", "account.updated",
	"consent.given", "consent.withdrawn", "credential.changed", "grants.revoked",
	"identifier.added", "identifier.primary_changed", "identifier.removed", "identifier.verified",
	"login.failed", "login.reauthenticated", "login.succeeded",
	"membership.created", "membership.removed", "membership.suspended", "membership.updated",
	"mfa.enrolled", "mfa.passkey_sign_count_regression", "mfa.recovery_code.used", "mfa.recovery_codes.regenerated",
	"mfa.removed", "mfa.reset",
	"password.reset_requested", "role.assigned", "role.unassigned", "session.revoked",
}

// Activity is one page of what happened to an Account, newest first.
type Activity struct {
	Entries []audit.Entry
	Tenants map[uuid.UUID]tenancy.Tenant // those the entries are about
	Next    *audit.Position              // nil on the last page
}

// ByCaller reports whether the caller did it. Where an admin works from is not
// the Account's to know.
func (c Caller) ByCaller(e audit.Entry) bool {
	return e.ActorType == audit.ActorAccount && e.ActorID != nil && *e.ActorID == c.AccountID
}

// Activity lists limit events of the caller before a position.
func (s *Service) Activity(ctx context.Context, c Caller, before audit.Position, limit int) (Activity, error) {
	a := Activity{Tenants: map[uuid.UUID]tenancy.Tenant{}}
	err := s.Pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		rows, err := audit.Activity(ctx, tx, c.AccountID, ActivityActions, before, int32(limit)+1) // #nosec G115 -- a page size
		if err != nil {
			return err
		}
		if len(rows) > limit {
			rows = rows[:limit]
			a.Next = &audit.Position{At: rows[limit-1].OccurredAt, ID: rows[limit-1].ID}
		}
		a.Entries = rows
		for _, e := range rows {
			if e.TenantID == nil {
				continue
			}
			if _, seen := a.Tenants[*e.TenantID]; seen {
				continue
			}
			t, err := tenancy.GetTenant(ctx, tx, *e.TenantID)
			if err != nil && !errors.Is(err, tenancy.ErrNotFound) {
				return err
			}
			a.Tenants[*e.TenantID] = t
		}
		return nil
	})
	return a, err
}
