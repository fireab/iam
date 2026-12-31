package platformadmin

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/tenancy"
)

// Tenants lists a page of all Tenants, by ID.
func (s *Service) Tenants(ctx context.Context, c Caller, status tenancy.TenantStatus, after uuid.UUID, limit int32) ([]tenancy.Tenant, error) {
	var out []tenancy.Tenant
	err := s.do(ctx, c, func(tx pgx.Tx) error {
		var err error
		if out, err = tenancy.ListTenants(ctx, tx, status, after, limit); err != nil {
			return err
		}
		return record(ctx, tx, c.Actor, "platform.tenants.viewed", target{}, nil)
	})
	return out, err
}

// Tenant returns one Tenant.
func (s *Service) Tenant(ctx context.Context, c Caller, id uuid.UUID) (tenancy.Tenant, error) {
	var out tenancy.Tenant
	err := s.do(ctx, c, func(tx pgx.Tx) error {
		var err error
		if out, err = tenancy.GetTenant(ctx, tx, id); err != nil {
			return err
		}
		return record(ctx, tx, c.Actor, "platform.tenants.viewed", target{kind: "tenant", id: &id}, nil)
	})
	return out, err
}

// AssignableRoles lists the Roles AddMember can give in the Tenant.
func (s *Service) AssignableRoles(ctx context.Context, c Caller, tenantID uuid.UUID) ([]clients.AssignableRole, error) {
	var out []clients.AssignableRole
	err := s.do(ctx, c, func(tx pgx.Tx) error {
		var err error
		out, err = clients.AssignableRoles(ctx, tx, tenantID)
		return err
	})
	return out, err
}

// CreateTenant creates a Tenant. It has no Members yet.
// tenancy.ErrInvalidTenant, tenancy.ErrSlugTaken.
func (s *Service) CreateTenant(ctx context.Context, c Caller, slug, name string) (tenancy.Tenant, error) {
	var out tenancy.Tenant
	err := s.do(ctx, c, func(tx pgx.Tx) error {
		var err error
		out, err = tenancy.CreateTenant(ctx, tx, slug, name, c.Actor)
		return err
	})
	return out, err
}

// TenantChange is what UpdateTenant changes; nil leaves it as it is.
type TenantChange struct {
	Version    int64 // the one the change is based on
	Slug, Name *string
}

// UpdateTenant changes a Tenant's slug and name and tells its Tenant Admins.
// tenancy.ErrNotFound (also for a deleted one), ErrChanged,
// tenancy.ErrInvalidTenant, tenancy.ErrSlugTaken.
func (s *Service) UpdateTenant(ctx context.Context, c Caller, id uuid.UUID, ch TenantChange) (tenancy.Tenant, error) {
	var out tenancy.Tenant
	err := s.do(ctx, c, func(tx pgx.Tx) error {
		t, err := tenancy.LockTenant(ctx, tx, id)
		if err != nil {
			return err
		}
		if t.Status == tenancy.TenantDeleted {
			return tenancy.ErrNotFound
		}
		if t.Version != ch.Version {
			return ErrChanged
		}
		slug, name := t.Slug, t.Name
		if ch.Slug != nil {
			slug = *ch.Slug
		}
		if ch.Name != nil {
			name = *ch.Name
		}
		if out, err = tenancy.RenameTenant(ctx, tx, t, slug, name, c.Actor); err != nil || out.Version == t.Version {
			return err
		}
		return tellAdmins(ctx, tx, id, session.NoticeTenantUpdated, c.Actor)
	})
	return out, err
}

// SuspendTenant suspends a Tenant (tenancy.SuspendTenant) and tells its Tenant
// Admins.
func (s *Service) SuspendTenant(ctx context.Context, c Caller, id uuid.UUID) (tenancy.Tenant, error) {
	return s.changeStatus(ctx, c, id, session.NoticeTenantSuspended, func(tx pgx.Tx) error {
		_, err := tenancy.SuspendTenant(ctx, tx, id, s.now(), c.Actor)
		return err
	})
}

// RestoreTenant restores a suspended Tenant (tenancy.RestoreTenant) and tells
// its Tenant Admins.
func (s *Service) RestoreTenant(ctx context.Context, c Caller, id uuid.UUID) (tenancy.Tenant, error) {
	return s.changeStatus(ctx, c, id, session.NoticeTenantRestored, func(tx pgx.Tx) error {
		return tenancy.RestoreTenant(ctx, tx, id, s.now(), c.Actor)
	})
}

func (s *Service) changeStatus(ctx context.Context, c Caller, id uuid.UUID, notice string, change func(pgx.Tx) error) (tenancy.Tenant, error) {
	var out tenancy.Tenant
	err := s.do(ctx, c, func(tx pgx.Tx) error {
		if err := change(tx); err != nil {
			return err
		}
		if err := tellAdmins(ctx, tx, id, notice, c.Actor); err != nil {
			return err
		}
		var err error
		out, err = tenancy.GetTenant(ctx, tx, id)
		return err
	})
	return out, err
}

// DeleteTenant deletes a suspended Tenant's data now, without waiting for its
// SuspensionGrace, and tells those who were its Tenant Admins. It needs a
// recent sign-in (ErrReauthenticate): nothing brings the data back.
// tenancy.ErrNotRestorable if the Tenant is not suspended.
func (s *Service) DeleteTenant(ctx context.Context, c Caller, id uuid.UUID) (tenancy.Tenant, error) {
	var out tenancy.Tenant
	err := s.do(ctx, c, func(tx pgx.Tx) error {
		if err := s.recent(c); err != nil {
			return err
		}
		if _, err := tenancy.GetTenant(ctx, tx, id); err != nil {
			return err
		}
		admins, err := tenancy.TenantAdmins(ctx, tx, id)
		if err != nil {
			return err
		}
		switch done, err := tenancy.PurgeTenant(ctx, tx, id, s.now(), c.Actor); {
		case err != nil:
			return err
		case !done:
			return tenancy.ErrNotRestorable
		}
		if out, err = tenancy.GetTenant(ctx, tx, id); err != nil {
			return err
		}
		for _, a := range admins {
			if err := session.NotifyAccount(ctx, tx, nil, a, session.NoticeTenantDeleted, c.Actor, map[string]any{"tenant_name": out.Name}); err != nil {
				return err
			}
		}
		return nil
	})
	return out, err
}

// DirectMember is a Membership given without an Invitation (docs/04 F14).
type DirectMember struct {
	TenantID, AccountID uuid.UUID
	Roles               []uuid.UUID
	Attributes          tenancy.Attributes
	TenantAdmin         bool
}

// RoleError is a refusal of one of DirectMember.Roles.
type RoleError struct {
	Index int
	Err   error
}

func (e *RoleError) Error() string { return fmt.Sprintf("role %d: %v", e.Index, e.Err) }
func (e *RoleError) Unwrap() error { return e.Err }

// AddMember creates an active Membership with its Roles, audited also as
// platform.membership.assigned, and tells the Tenant Admins and the Account.
// It needs a recent sign-in (ErrReauthenticate). tenancy.ErrNotFound,
// tenancy.ErrNotActive, identity.ErrNotFound, identity.ErrNotActive,
// tenancy.ErrAlreadyMember, *RoleError, and the errors of Attributes.
func (s *Service) AddMember(ctx context.Context, c Caller, in DirectMember) (tenancy.Member, error) {
	if err := session.RequireReason(c.Actor); err != nil {
		return tenancy.Member{}, err
	}
	if err := s.recent(c); err != nil {
		return tenancy.Member{}, err
	}
	var out tenancy.Member
	err := s.Pool.InTenantTx(ctx, in.TenantID, func(tx pgx.Tx) error {
		if _, err := tenancy.GetTenant(ctx, tx, in.TenantID); err != nil {
			return err
		}
		if err := tenancy.HoldActiveTenant(ctx, tx, in.TenantID); err != nil {
			return err
		}
		if err := identity.LockActive(ctx, tx, in.AccountID); err != nil {
			return err
		}
		m, err := tenancy.AddMember(ctx, tx, tenancy.NewMembership{
			TenantID: in.TenantID, AccountID: in.AccountID, Status: tenancy.MembershipActive,
			AddedVia: tenancy.AddedViaPlatformAdmin, AddedBy: &c.AccountID, Attributes: in.Attributes, TenantAdmin: in.TenantAdmin,
		}, c.Actor)
		if err != nil {
			return err
		}
		for i, r := range in.Roles {
			if err := clients.AssignRole(ctx, tx, in.TenantID, m.ID, r, c.Actor); err != nil {
				return &RoleError{Index: i, Err: err}
			}
		}
		if err := assigned(ctx, tx, in, m.ID, c.Actor); err != nil {
			return err
		}
		// The new Member hears it as the Account.
		if err := session.NotifyAccount(ctx, tx, &in.TenantID, in.AccountID, session.NoticeMembershipAssigned, c.Actor, nil); err != nil {
			return err
		}
		admins, err := tenancy.TenantAdmins(ctx, tx, in.TenantID)
		if err != nil {
			return err
		}
		for _, a := range admins {
			if a == in.AccountID {
				continue
			}
			if err := session.NotifyAccount(ctx, tx, &in.TenantID, a, session.NoticeTenantMemberAdded, c.Actor, nil); err != nil {
				return err
			}
		}
		out, err = tenancy.GetMember(ctx, tx, in.TenantID, m.ID)
		return err
	})
	return out, err
}
