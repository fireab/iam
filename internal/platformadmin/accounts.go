package platformadmin

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/mfa"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/tenancy"
)

// AccountView is an Account as a Platform Admin sees it: never a Credential.
type AccountView struct {
	identity.Account
	Identifiers   []identity.Identifier
	Factors       mfa.Factors
	Memberships   []tenancy.OwnMembership // in active Tenants
	PlatformAdmin bool
}

// Account returns one Account. identity.ErrNotFound.
func (s *Service) Account(ctx context.Context, c Caller, id uuid.UUID) (AccountView, error) {
	if err := s.do(ctx, c, func(tx pgx.Tx) error {
		if _, err := identity.GetAccount(ctx, tx, id); err != nil {
			return err
		}
		return record(ctx, tx, c.Actor, "platform.accounts.viewed", target{kind: "account", id: &id, account: &id}, nil)
	}); err != nil {
		return AccountView{}, err
	}
	return s.view(ctx, id)
}

// view reads an Account after a call that was audited.
func (s *Service) view(ctx context.Context, id uuid.UUID) (AccountView, error) {
	var v AccountView
	err := s.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		var err error
		if v.Account, err = identity.GetAccount(ctx, tx, id); err != nil {
			return err
		}
		if v.Identifiers, err = identity.ListIdentifiers(ctx, tx, id); err != nil {
			return err
		}
		if v.Memberships, err = tenancy.OwnMemberships(ctx, tx, id); err != nil {
			return err
		}
		v.PlatformAdmin, err = isAdmin(ctx, tx, id)
		return err
	})
	if err != nil {
		return AccountView{}, err
	}
	v.Factors, err = s.MFA.Factors(ctx, id)
	return v, err
}

// FindAccount returns the ID of the Account with exactly this Identifier. The
// search is audited, found or not, without what was searched for.
// identity.ErrNotFound.
func (s *Service) FindAccount(ctx context.Context, c Caller, kind identity.Kind, value string) (uuid.UUID, error) {
	var found identity.Identifier
	err := s.do(ctx, c, func(tx pgx.Tx) error {
		var err error
		if found, err = identity.Lookup(ctx, tx, kind, value); err != nil {
			return err
		}
		return record(ctx, tx, c.Actor, "platform.accounts.searched", target{kind: "account", id: &found.AccountID, account: &found.AccountID},
			map[string]any{"identifier_kind": string(kind), "found": true})
	})
	if errors.Is(err, identity.ErrNotFound) {
		if rerr := s.do(ctx, c, func(tx pgx.Tx) error {
			return record(ctx, tx, c.Actor, "platform.accounts.searched", target{}, map[string]any{"identifier_kind": string(kind), "found": false})
		}); rerr != nil {
			return uuid.Nil, rerr
		}
	}
	return found.AccountID, err
}

// change runs a change of an Account that is not a Platform Admin
// (ErrIsAdmin): who may open the console is changed by RevokeAdmin only.
func (s *Service) change(ctx context.Context, c Caller, id uuid.UUID, f func(tx pgx.Tx, acc identity.Account) error) (AccountView, error) {
	err := s.do(ctx, c, func(tx pgx.Tx) error {
		acc, err := ordinary(ctx, tx, id)
		if err != nil {
			return err
		}
		return f(tx, acc)
	})
	if err != nil {
		return AccountView{}, err
	}
	return s.view(ctx, id)
}

// DisableAccount disables an Account and ends its IAM Sessions
// (identity.DisableAccount), which tells the Account. ErrIsAdmin,
// ErrBeingDeleted, identity.ErrAlreadyDisabled, identity.ErrNotFound.
func (s *Service) DisableAccount(ctx context.Context, c Caller, id uuid.UUID) (AccountView, error) {
	return s.change(ctx, c, id, func(tx pgx.Tx, acc identity.Account) error {
		if acc.Status == identity.StatusPendingDeletion {
			return ErrBeingDeleted
		}
		_, err := identity.DisableAccount(ctx, tx, id, c.Actor.Reason, s.Sessions, c.Actor)
		return err
	})
}

// EnableAccount enables a disabled Account (identity.EnableAccount), which
// tells the Account. identity.ErrNotDisabled, identity.ErrNotFound.
func (s *Service) EnableAccount(ctx context.Context, c Caller, id uuid.UUID) (AccountView, error) {
	return s.change(ctx, c, id, func(tx pgx.Tx, _ identity.Account) error {
		_, err := identity.EnableAccount(ctx, tx, id, c.Actor)
		return err
	})
}

// ResetMFA removes every second factor of an Account and ends its IAM Sessions
// (docs/04 F12, mfa.Service.Reset), which tells the Account. ErrIsAdmin,
// identity.ErrNotFound.
func (s *Service) ResetMFA(ctx context.Context, c Caller, id uuid.UUID) (AccountView, error) {
	if err := s.MFA.ResetIf(ctx, id, uuid.Nil, c.Actor, func(tx pgx.Tx) error {
		_, err := ordinary(ctx, tx, id)
		return err
	}); err != nil {
		return AccountView{}, err
	}
	return s.view(ctx, id)
}

// RevokeSessions ends every IAM Session of an Account with their Grants in
// every Tenant (docs/04 F10) and tells the Account. It returns how many there
// were. It works for a Platform Admin too: that locks nobody out.
// identity.ErrNotFound.
func (s *Service) RevokeSessions(ctx context.Context, c Caller, id uuid.UUID) (int, error) {
	n := 0
	err := s.do(ctx, c, func(tx pgx.Tx) error {
		if _, err := identity.GetAccount(ctx, tx, id); err != nil {
			return err
		}
		ended, err := s.endSessions(ctx, tx, id, c.Actor)
		if err != nil {
			return err
		}
		n = ended
		if n == 0 {
			return nil
		}
		return session.NotifyAccount(ctx, tx, nil, id, session.NoticeSessionRevoked, c.Actor, nil)
	})
	return n, err
}

func (s *Service) endSessions(ctx context.Context, tx pgx.Tx, id uuid.UUID, by audit.Actor) (int, error) {
	ended, err := s.Sessions.EndAccountSessions(ctx, tx, id, uuid.Nil, session.ReasonRevokedByAdmin, by)
	if err != nil {
		return 0, fmt.Errorf("platformadmin: %w", err)
	}
	// Also when there was none: the Platform Admin did it.
	return len(ended), record(ctx, tx, by, "platform.sessions.revoked", target{kind: "account", id: &id, account: &id}, map[string]any{"sessions": len(ended)})
}

// ordinary returns the Account unless it is a Platform Admin's (ErrIsAdmin).
// It does not become one until tx ends.
func ordinary(ctx context.Context, tx pgx.Tx, id uuid.UUID) (identity.Account, error) {
	if err := lockAdmins(ctx, tx); err != nil {
		return identity.Account{}, err
	}
	acc, err := identity.GetAccount(ctx, tx, id)
	if err != nil {
		return acc, err
	}
	is, err := isAdmin(ctx, tx, id)
	if err == nil && is {
		err = ErrIsAdmin
	}
	return acc, err
}
