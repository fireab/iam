package httpapi

import (
	"context"
	"errors"
	"net/http"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/tenancy"
)

// What the Tenant console needs besides the operations of the contract. The
// console (internal/web) calls those as methods of Server, so a Tenant Admin
// gets the same rules and refusals as a Service Client.

// AsTenantAdmin makes by the caller of the tenant operations in tenantID. The
// console checks first that by is a Tenant Admin there. It has every tenant
// scope: the platform:* ones are not among them.
func AsTenantAdmin(ctx context.Context, tenantID uuid.UUID, by audit.Actor) context.Context {
	return context.WithValue(ctx, callerKey{}, Caller{TenantID: tenantID, Actor: by, Scopes: clients.APIScopes})
}

// WithBody gives an operation the bytes of its body, for those that read them
// besides the decoded one (a Policy, and what a body left out).
func WithBody(ctx context.Context, raw []byte) context.Context {
	return context.WithValue(ctx, bodyKey{}, raw)
}

// mayEnd refuses a Tenant Admin who suspends or removes themselves, or is not
// one any more. A Service Client may end every Membership.
func (c Caller) mayEnd(ctx context.Context, tx pgx.Tx, m tenancy.Member) error {
	if c.Actor.Type != audit.ActorAccount {
		return nil
	}
	if *c.Actor.ID == m.AccountID {
		return errOwnMembership
	}
	err := tenancy.HoldTenantAdmin(ctx, tx, c.TenantID, c.Actor)
	if errors.Is(err, tenancy.ErrNotTenantAdmin) {
		return ErrNotFound
	}
	return err
}

// errOwnMembership keeps a Tenant Admin from locking themselves out. As only
// another one can do it, a Tenant never loses its last one in the console.
var errOwnMembership = &Error{Status: http.StatusConflict, Code: "own_membership", Title: "Another Tenant Admin must do this"}

// SetTenantAdmin makes a Member a Tenant Admin, or takes that away. It is not
// in the contract: no Service Client may choose who runs the Tenant.
func (s *Server) SetTenantAdmin(ctx context.Context, mem, ifMatch string, admin bool) error {
	c, err := caller(ctx)
	if err != nil {
		return err
	}
	if c.Actor.Type != audit.ActorAccount {
		return errNoCaller
	}
	version, err := versionOf(ifMatch)
	if err != nil {
		return err
	}
	return s.inMember(ctx, mem, func(tx pgx.Tx, m tenancy.Member) error {
		err := tenancy.SetTenantAdmin(ctx, tx, c.TenantID, m.ID, version, admin, c.Actor)
		if errors.Is(err, tenancy.ErrOwnMembership) {
			return errOwnMembership
		}
		if errors.Is(err, tenancy.ErrNotTenantAdmin) {
			return ErrNotFound
		}
		return memberError(err)
	})
}

// AssignableRoles lists the Roles the caller's Tenant can give a Member, of all
// Clients it can use.
func (s *Server) AssignableRoles(ctx context.Context) ([]clients.AssignableRole, error) {
	var out []clients.AssignableRole
	err := s.inTenant(ctx, func(tx pgx.Tx, by Caller) error {
		var err error
		out, err = clients.AssignableRoles(ctx, tx, by.TenantID)
		return err
	})
	return out, err
}
