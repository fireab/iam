package onboarding

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/policy"
	"github.com/fireab/iam/internal/tenancy"
)

// Open finds the Invitation a link's token leads to; see
// tenancy.OpenInvitation for its errors.
func (s *Service) Open(ctx context.Context, token string) (tenancy.OpenedInvitation, error) {
	var inv tenancy.OpenedInvitation
	err := s.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		var err error
		inv, err = tenancy.OpenInvitation(ctx, tx, token)
		return err
	})
	return inv, err
}

// RecordExpiredLink audits that the link of an expired Invitation was opened.
func (s *Service) RecordExpiredLink(ctx context.Context, tenantID, id uuid.UUID, by audit.Actor) error {
	return s.pool.InTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		return tenancy.RecordExpiredLink(ctx, tx, tenantID, id, by)
	})
}

// Rules are what the Tenant Policy asks of someone who joins.
type Rules struct {
	MinPassword  int
	SecondFactor bool // asked for by Step-up when they first sign in there
}

// Rules returns the Tenant's.
func (s *Service) Rules(ctx context.Context, tenantID uuid.UUID) (Rules, error) {
	p, err := s.policies.Tenant(ctx, tenantID)
	if err != nil {
		return Rules{}, fmt.Errorf("onboarding: %w", err)
	}
	return Rules{MinPassword: *p.Password.MinLength, SecondFactor: *p.MFA.Required != policy.MFANone}, nil
}

// KindOf is the kind of the Identifier an Invitation's channel reaches.
func KindOf(via string) identity.Kind {
	if via == string(channel(identity.KindPhone)) {
		return identity.KindPhone
	}
	return identity.KindEmail
}

// Activate gives the pending Account of an open Invitation its password and
// makes it active; the link proves its Identifier. temporary is ignored
// unless the Invitation asks for it. The Invitation stays to be answered.
func (s *Service) Activate(ctx context.Context, inv tenancy.OpenedInvitation, password, temporary string, by audit.Actor) error {
	rules, err := s.Rules(ctx, inv.TenantID)
	if err != nil {
		return err
	}
	a := identity.Activation{
		AccountID: inv.AccountID, Kind: KindOf(inv.Channel), Value: inv.Identifier, Password: password, MinLength: rules.MinPassword,
		Claim: func(ctx context.Context, tx pgx.Tx) error {
			_, _, err := tenancy.HoldInvitation(ctx, tx, inv.TenantID, inv.ID, inv.AccountID)
			return err
		},
	}
	if inv.AsksTemporary {
		a.Temporary = &temporary
	}
	return s.passwords.Activate(ctx, a, by)
}

// Accepted is a Membership as its Account sees it.
type Accepted struct {
	Membership tenancy.Membership
	Tenant     tenancy.Tenant
	Roles      []tenancy.RoleRef
}

// Accept accepts the Account's Invitation: its Membership becomes active.
// tenancy.ErrInvitationNotFound for anyone else's, ErrInvitationClosed if it
// is not open.
func (s *Service) Accept(ctx context.Context, id, accountID uuid.UUID, by audit.Actor) (Accepted, error) {
	var out Accepted
	err := s.answer(ctx, id, accountID, func(tx pgx.Tx, tenantID uuid.UUID) error {
		var err error
		if out.Membership, err = tenancy.AcceptInvitation(ctx, tx, tenantID, id, accountID, by); err != nil {
			return err
		}
		if out.Tenant, err = tenancy.GetTenant(ctx, tx, tenantID); err != nil {
			return err
		}
		out.Roles, err = tenancy.MembershipRoles(ctx, tx, tenantID, out.Membership.ID)
		return err
	})
	if err != nil {
		return Accepted{}, err
	}
	return out, nil
}

// Decline declines the Account's Invitation: the Membership is removed.
// Errors as for Accept.
func (s *Service) Decline(ctx context.Context, id, accountID uuid.UUID, by audit.Actor) error {
	return s.answer(ctx, id, accountID, func(tx pgx.Tx, tenantID uuid.UUID) error {
		return tenancy.DeclineInvitation(ctx, tx, tenantID, id, accountID, by)
	})
}

// answer runs fn in the Tenant of the Account's Invitation.
func (s *Service) answer(ctx context.Context, id, accountID uuid.UUID, fn func(tx pgx.Tx, tenantID uuid.UUID) error) error {
	var tenantID uuid.UUID
	if err := s.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		var err error
		tenantID, err = tenancy.AccountInvitationTenant(ctx, tx, id, accountID)
		return err
	}); err != nil {
		return err
	}
	return s.pool.InTenantTx(ctx, tenantID, func(tx pgx.Tx) error { return fn(tx, tenantID) })
}

// List returns a page of the caller's Tenant's Invitations.
func (s *Service) List(ctx context.Context, c Caller, page tenancy.InvitationQuery) ([]tenancy.InvitationDetails, error) {
	var out []tenancy.InvitationDetails
	err := s.pool.InTenantTx(ctx, c.TenantID, func(tx pgx.Tx) error {
		var err error
		out, err = tenancy.ListInvitations(ctx, tx, c.TenantID, page)
		return err
	})
	return out, err
}

// Resend has an Invitation of the caller's Tenant sent again, with a new
// link and lifetime. tenancy.ErrResendLimit once the Tenant Policy's daily
// limit is used up, ErrInvitationNotFound if it was answered already.
func (s *Service) Resend(ctx context.Context, c Caller, id uuid.UUID, by audit.Actor) (tenancy.InvitationDetails, error) {
	p, err := s.policies.Effective(ctx, c.TenantID, c.ClientID)
	if err != nil {
		return tenancy.InvitationDetails{}, fmt.Errorf("onboarding: %w", err)
	}
	var out tenancy.InvitationDetails
	err = s.pool.InTenantTx(ctx, c.TenantID, func(tx pgx.Tx) error {
		var err error
		out, err = tenancy.ResendInvitation(ctx, tx, c.TenantID, id, p.Onboarding.LinkTTL.D(), *p.Onboarding.ResendLimitPerDay, by)
		return err
	})
	return out, err
}

// Cancel removes an Invitation of the caller's Tenant and its Membership.
func (s *Service) Cancel(ctx context.Context, c Caller, id uuid.UUID, by audit.Actor) error {
	return s.pool.InTenantTx(ctx, c.TenantID, func(tx pgx.Tx) error {
		return tenancy.CancelInvitation(ctx, tx, c.TenantID, id, by)
	})
}

// Closed reports whether err means a link or Invitation can no longer be
// used, for whatever reason.
func Closed(err error) bool {
	return errors.Is(err, tenancy.ErrInvitationNotFound) || errors.Is(err, tenancy.ErrInvitationClosed) || errors.Is(err, identity.ErrNotPending)
}
