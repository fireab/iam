package platformadmin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	goredis "github.com/redis/go-redis/v9"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/mfa"
	"github.com/fireab/iam/internal/platform/db/dbgen"
	"github.com/fireab/iam/internal/platform/redis"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/tenancy"
)

// Admin is a Platform Admin.
type Admin struct {
	identity.Account
	Email     string
	GrantedBy *uuid.UUID // nil: the first one
	GrantedAt time.Time
}

// Admins lists a page of the Platform Admins, by Account ID.
func (s *Service) Admins(ctx context.Context, c Caller, after uuid.UUID, limit int32) ([]Admin, error) {
	var out []Admin
	err := s.do(ctx, c, func(tx pgx.Tx) error {
		rows, err := dbgen.New(tx).ListPlatformAdmins(ctx, dbgen.ListPlatformAdminsParams{After: after, PageSize: limit})
		if err != nil {
			return fmt.Errorf("platformadmin: list admins: %w", err)
		}
		for _, r := range rows {
			a, err := adminOf(ctx, tx, r)
			if err != nil {
				return err
			}
			out = append(out, a)
		}
		return record(ctx, tx, c.Actor, "platform.admins.viewed", target{}, nil)
	})
	return out, err
}

func adminOf(ctx context.Context, tx pgx.Tx, r dbgen.PlatformAdmin) (Admin, error) {
	a := Admin{GrantedAt: r.GrantedAt.Time}
	if r.GrantedBy.Valid {
		a.GrantedBy = &r.GrantedBy.UUID
	}
	var err error
	if a.Account, err = identity.GetAccount(ctx, tx, r.AccountID); err != nil {
		return Admin{}, err
	}
	idents, err := identity.ListIdentifiers(ctx, tx, r.AccountID)
	if err != nil {
		return Admin{}, err
	}
	if i, ok := identity.Preferred(idents, identity.KindEmail); ok {
		a.Email = i.Value
	}
	return a, nil
}

// GrantAdmin makes an Account a Platform Admin and tells it. It needs a recent
// sign-in (ErrReauthenticate). ErrNotEligible, ErrAlreadyAdmin.
func (s *Service) GrantAdmin(ctx context.Context, c Caller, id uuid.UUID) (Admin, error) {
	var out Admin
	err := s.do(ctx, c, func(tx pgx.Tx) error {
		if err := s.recent(c); err != nil {
			return err
		}
		if err := lockAdmins(ctx, tx); err != nil {
			return err
		}
		switch ok, err := usable(ctx, tx, id); {
		case err != nil:
			return err
		case !ok:
			return ErrNotEligible
		}
		row, err := grant(ctx, tx, id, &c.AccountID, c.Actor)
		if err != nil {
			return err
		}
		if err := session.NotifyAccount(ctx, tx, nil, id, session.NoticeAdminGranted, c.Actor, nil); err != nil {
			return err
		}
		out, err = adminOf(ctx, tx, row)
		return err
	})
	return out, err
}

func grant(ctx context.Context, tx pgx.Tx, id uuid.UUID, grantedBy *uuid.UUID, by audit.Actor) (dbgen.PlatformAdmin, error) {
	p := dbgen.InsertPlatformAdminParams{AccountID: id}
	if grantedBy != nil {
		p.GrantedBy = uuid.NullUUID{UUID: *grantedBy, Valid: true}
	}
	row, err := dbgen.New(tx).InsertPlatformAdmin(ctx, p)
	if errors.Is(err, pgx.ErrNoRows) {
		return row, ErrAlreadyAdmin
	}
	if err != nil {
		return row, fmt.Errorf("platformadmin: grant: %w", err)
	}
	return row, record(ctx, tx, by, "platform_admin.granted", target{kind: "account", id: &id, account: &id}, nil)
}

// RevokeAdmin takes the role away, ends the Account's IAM Sessions and tells
// it. ErrNotAdmin if it is not a Platform Admin; ErrLastAdmin if nobody else
// could open the console.
func (s *Service) RevokeAdmin(ctx context.Context, c Caller, id uuid.UUID) error {
	return s.do(ctx, c, func(tx pgx.Tx) error {
		if err := lockAdmins(ctx, tx); err != nil {
			return err
		}
		q := dbgen.New(tx)
		n, err := q.DeletePlatformAdmin(ctx, id)
		if err != nil {
			return fmt.Errorf("platformadmin: revoke: %w", err)
		}
		if n == 0 {
			return ErrNotAdmin
		}
		switch left, err := anyUsable(ctx, tx, uuid.Nil); {
		case err != nil:
			return err
		case !left:
			return ErrLastAdmin
		}
		if err := record(ctx, tx, c.Actor, "platform_admin.revoked", target{kind: "account", id: &id, account: &id}, nil); err != nil {
			return err
		}
		if _, err := s.endSessions(ctx, tx, id, c.Actor); err != nil {
			return err
		}
		return session.NotifyAccount(ctx, tx, nil, id, session.NoticeAdminRevoked, c.Actor, nil)
	})
}

// usable reports whether the Account could open the console with the role: it
// is active and has a passkey. An active one stays so until tx ends.
func usable(ctx context.Context, tx pgx.Tx, id uuid.UUID) (bool, error) {
	err := identity.LockActive(ctx, tx, id)
	if errors.Is(err, identity.ErrNotFound) || errors.Is(err, identity.ErrNotActive) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return mfa.HasPasskey(ctx, tx, id)
}

// anyUsable reports whether some Platform Admin can open the console.
func anyUsable(ctx context.Context, tx pgx.Tx, except uuid.UUID) (bool, error) {
	after := uuid.Nil
	for {
		rows, err := dbgen.New(tx).ListPlatformAdmins(ctx, dbgen.ListPlatformAdminsParams{After: after, PageSize: 100})
		if err != nil {
			return false, fmt.Errorf("platformadmin: list admins: %w", err)
		}
		for _, r := range rows {
			after = r.AccountID
			if r.AccountID == except {
				continue
			}
			if ok, err := usable(ctx, tx, r.AccountID); err != nil || ok {
				return ok, err
			}
		}
		if len(rows) < 100 {
			return false, nil
		}
	}
}

// MayLeave refuses the deletion of the last Platform Admin's Account by its
// owner with ErrLastAdmin.
func (s *Service) MayLeave(ctx context.Context, tx pgx.Tx, id uuid.UUID) error {
	if err := lockAdmins(ctx, tx); err != nil {
		return err
	}
	_, err := dbgen.New(tx).GetPlatformAdmin(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("platformadmin: get admin: %w", err)
	}
	switch left, err := anyUsable(ctx, tx, id); {
	case err != nil:
		return err
	case !left:
		return ErrLastAdmin
	}
	return nil
}

// setupTTL is how long the first Platform Admin's setup link works.
const setupTTL = 24 * time.Hour

// ErrBootstrapped means a Platform Admin can open the console already.
var ErrBootstrapped = errors.New("platformadmin: there is a Platform Admin already")

// Bootstrap makes the Account with this email the first Platform Admin,
// creating the Account if there is none, and returns the token of a link that
// registers its passkey (docs/11 §4). The operator vouches for the address, so
// it counts as verified. Run again it replaces the link, until somebody can
// open the console: then ErrBootstrapped. ErrNotEligible if the Account exists
// and is not active.
func (s *Service) Bootstrap(ctx context.Context, email string) (string, error) {
	by := audit.Actor{Type: audit.ActorSystem}
	var id uuid.UUID
	err := s.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error {
		if err := lockAdmins(ctx, tx); err != nil {
			return err
		}
		switch any, err := anyUsable(ctx, tx, uuid.Nil); {
		case err != nil:
			return err
		case any:
			return ErrBootstrapped
		}
		ident, err := identity.LookupEmail(ctx, tx, email)
		if errors.Is(err, identity.ErrNotFound) {
			_, ident, err = identity.CreateAccount(ctx, tx, identity.NewAccount{Email: email, Status: identity.StatusActive}, by)
		}
		if err != nil {
			return err
		}
		id = ident.AccountID
		if err := identity.LockActive(ctx, tx, id); err != nil {
			if errors.Is(err, identity.ErrNotActive) {
				return ErrNotEligible
			}
			return err
		}
		if _, err := identity.MarkVerified(ctx, tx, ident.ID, by); err != nil {
			return err
		}
		if _, err := grant(ctx, tx, id, nil, by); err != nil && !errors.Is(err, ErrAlreadyAdmin) {
			return err
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	raw := make([]byte, 32)
	_, _ = rand.Read(raw) // never fails (Go 1.24+)
	link := base64.RawURLEncoding.EncodeToString(raw)
	if err := s.Redis.Set(ctx, setupKey(link), id.String(), setupTTL).Err(); err != nil {
		return "", fmt.Errorf("platformadmin: store setup link: %w", err)
	}
	return link, nil
}

func setupKey(link string) string { return redis.PlatformSetupKey(sha256.Sum256([]byte(link))) }

// Setup returns the Account a setup link is for. ErrNotAdmin if it leads
// nowhere: unknown, used or expired.
func (s *Service) Setup(ctx context.Context, link string) (uuid.UUID, error) {
	v, err := s.Redis.Get(ctx, setupKey(link)).Result()
	if errors.Is(err, goredis.Nil) {
		return uuid.Nil, ErrNotAdmin
	}
	if err != nil {
		return uuid.Nil, fmt.Errorf("platformadmin: read setup link: %w", err)
	}
	id, err := uuid.Parse(v)
	if err != nil {
		return uuid.Nil, fmt.Errorf("platformadmin: setup link: %w", err)
	}
	if err := s.Pool.InPlatformTx(ctx, func(tx pgx.Tx) error { return s.maySetUp(ctx, tx, id) }); err != nil {
		return uuid.Nil, err
	}
	return id, nil
}

// maySetUp returns ErrNotAdmin unless the Account is an active Platform Admin
// and nobody can open the console yet.
func (s *Service) maySetUp(ctx context.Context, tx pgx.Tx, id uuid.UUID) error {
	if err := lockAdmins(ctx, tx); err != nil {
		return err
	}
	if err := mayOpen(ctx, tx, id); err != nil {
		return err
	}
	if any, err := anyUsable(ctx, tx, uuid.Nil); err != nil || any {
		if any {
			err = ErrNotAdmin
		}
		return err
	}
	return nil
}

// FinishSetup registers the first Platform Admin's passkey, made for a
// ceremony of Passkeys.BeginEnroll. The link then stops working. ErrNotAdmin,
// mfa.ErrPasskey.
func (s *Service) FinishSetup(ctx context.Context, link string, a mfa.Answer, label string, by audit.Actor) error {
	id, err := s.Setup(ctx, link)
	if err != nil {
		return err
	}
	by.Type, by.ID = audit.ActorAccount, &id
	if _, err := s.Passkeys.EnrollFirst(ctx, id, a, label, by, func(ctx context.Context, tx pgx.Tx) error {
		return s.maySetUp(ctx, tx, id)
	}); err != nil {
		return err
	}
	return s.Redis.Del(ctx, setupKey(link)).Err()
}

// assigned audits platform.membership.assigned on the Tenant's chain.
func assigned(ctx context.Context, tx pgx.Tx, in DirectMember, membershipID uuid.UUID, by audit.Actor) error {
	roles := in.Roles
	if roles == nil {
		roles = []uuid.UUID{}
	}
	if _, err := audit.AppendBy(ctx, tx, by, audit.Event{
		TenantID: &in.TenantID, Action: "platform.membership.assigned", TargetType: "membership", TargetID: &membershipID,
		SubjectAccountID: &in.AccountID, Result: audit.Success,
		Details: map[string]any{"roles": roles, "tenant_admin": in.TenantAdmin, "added_via": string(tenancy.AddedViaPlatformAdmin)},
	}); err != nil {
		return fmt.Errorf("platformadmin: %w", err)
	}
	return nil
}
