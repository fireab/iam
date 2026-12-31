// Package onboarding adds people to a Tenant (docs/04 F7): a pending
// Membership and an Invitation, and an Account when the Identifier has none.
// The caller never learns which it was: not from the answer, the errors, the
// Tenant's events, nor how long it takes (docs/08 §5, ADR 0002).
package onboarding

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/notify"
	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/policy"
	"github.com/fireab/iam/internal/tenancy"
)

// Why a request is refused, besides the errors of identity (the Identifier,
// the temporary password) and tenancy (attributes, ErrAlreadyMember). None
// depends on whether an Account exists.
var (
	ErrMethodNotAllowed = errors.New("onboarding: the onboarding method is not allowed")
	// ErrMethodIdentifier: a link needs an email address, a code a phone number.
	ErrMethodIdentifier = errors.New("onboarding: the onboarding method does not fit the identifier")
	// ErrUnreachable: no message can be sent to this Identifier.
	ErrUnreachable = errors.New("onboarding: no message can be sent to this identifier")
	// ErrTempPassword: a temporary password without its method, or the reverse.
	ErrTempPassword = errors.New("onboarding: temp_password goes with the method temp_password only")
)

// RoleError refuses one of the Roles: clients.ErrRoleNotFound or
// clients.ErrRoleAmbiguous.
type RoleError struct {
	Index int // in Request.Roles
	Err   error
}

func (e *RoleError) Error() string { return fmt.Sprintf("onboarding: role %d: %v", e.Index, e.Err) }
func (e *RoleError) Unwrap() error { return e.Err }

// RoleRef names a Role by its ID or its name.
type RoleRef struct {
	ID   uuid.UUID
	Name string
}

// Profile is the start of a new Account's Global Profile.
type Profile struct{ Name, GivenName, FamilyName, Picture, Locale string }

func (p Profile) given() map[string]string {
	out := map[string]string{}
	for k, v := range map[string]string{
		"name": p.Name, "given_name": p.GivenName, "family_name": p.FamilyName, "picture": p.Picture, "locale": p.Locale,
	} {
		if v != "" {
			out[k] = v
		}
	}
	return out
}

// Request is a person to add.
type Request struct {
	Kind         identity.Kind
	Identifier   string // as given
	Profile      Profile
	Attributes   tenancy.Attributes
	Roles        []RoleRef
	Method       string // default: the Policy's
	TempPassword string // for the method temp_password only
}

// Caller is the Service Client or Tenant Admin asking. Its Tenant is the only
// one touched.
type Caller struct {
	TenantID uuid.UUID
	ClientID uuid.UUID // uuid.Nil: a Tenant Admin
	// Methods the caller may use; nil: all of the Policy's.
	Methods []string
}

// Created names what the request made.
type Created struct{ InvitationID, MembershipID uuid.UUID }

// Service adds people to Tenants.
type Service struct {
	pool      *db.Pool
	passwords *identity.Passwords
	policies  *policy.Resolver
	sends     func(identity.Kind) bool
}

// New returns the service. sends tells whether messages can be sent to a
// kind of Identifier (contact.Service.Sends).
func New(pool *db.Pool, passwords *identity.Passwords, sends func(identity.Kind) bool) *Service {
	return &Service{pool: pool, passwords: passwords, policies: policy.NewResolver(pool, nil), sends: sends}
}

// Create adds a person to the caller's Tenant. All of it commits together:
// the Account if there is none, the Membership with its Roles, the
// Invitation, their audit events, and the event that has the message sent.
// An existing Account gets only the Invitation; its Credentials and Global
// Profile stay as they are, and a temporary password is discarded.
func (s *Service) Create(ctx context.Context, c Caller, r Request, by audit.Actor) (Created, error) {
	p, err := s.policies.Effective(ctx, c.TenantID, c.ClientID)
	if err != nil {
		return Created{}, fmt.Errorf("onboarding: %w", err)
	}
	value, err := s.admit(c, &r, p)
	if err != nil {
		return Created{}, err
	}
	// Checked and hashed for an existing Account too: hashing is by far the
	// slowest step, and a refusal must not depend on the Account.
	var temp *identity.Temporary
	if r.Method == policy.OnboardTempPassword {
		t, err := s.passwords.PrepareTemporary(ctx, r.TempPassword, *p.Password.MinLength)
		if err != nil {
			return Created{}, err
		}
		temp = &t
	}

	via := tenancy.AddedViaAPI
	if c.ClientID == uuid.Nil {
		via = tenancy.AddedViaInvitation
	}
	var out Created
	err = s.pool.InTenantTx(ctx, c.TenantID, func(tx pgx.Tx) error {
		roles := make([]uuid.UUID, len(r.Roles))
		for i, ref := range r.Roles {
			id, err := clients.FindRole(ctx, tx, c.TenantID, ref.ID, ref.Name)
			if err != nil {
				return &RoleError{Index: i, Err: err}
			}
			roles[i] = id
		}
		account, err := s.account(ctx, tx, value, r, temp, by)
		if err != nil {
			return err
		}
		m, err := tenancy.AddMember(ctx, tx, tenancy.NewMembership{
			TenantID: c.TenantID, AccountID: account, Status: tenancy.MembershipPending,
			AddedVia: via, AddedBy: by.ID, Attributes: r.Attributes,
		}, by)
		if err != nil {
			return err
		}
		for _, id := range roles {
			if err := clients.AssignRole(ctx, tx, c.TenantID, m.ID, id, by); err != nil {
				return err
			}
		}
		inv, err := tenancy.Invite(ctx, tx, tenancy.NewInvitation{
			Membership: m, Channel: string(channel(r.Kind)), Method: r.Method, Identifier: value,
			Profile: r.Profile.given(), TTL: p.Onboarding.LinkTTL.D(),
		}, by)
		out = Created{InvitationID: inv, MembershipID: m.ID}
		return err
	})
	if err != nil {
		return Created{}, err
	}
	return out, nil
}

// admit checks what does not need the database, fills in the default method
// and returns the normalised Identifier.
func (s *Service) admit(c Caller, r *Request, p policy.Policy) (string, error) {
	var value string
	var err error
	if r.Kind == identity.KindPhone {
		value, err = identity.NormalizePhone(r.Identifier, "")
	} else {
		value, err = identity.NormalizeEmail(r.Identifier)
	}
	if err != nil {
		return "", err
	}
	if r.Method == "" {
		r.Method = *p.Onboarding.DefaultMethod
	}
	if !slices.Contains(p.Onboarding.AllowedMethods, r.Method) || (c.Methods != nil && !slices.Contains(c.Methods, r.Method)) {
		return "", ErrMethodNotAllowed
	}
	if (r.Method == policy.OnboardEmailLink && r.Kind != identity.KindEmail) || (r.Method == policy.OnboardSMSCode && r.Kind != identity.KindPhone) {
		return "", ErrMethodIdentifier
	}
	if (r.Method == policy.OnboardTempPassword) != (r.TempPassword != "") {
		return "", ErrTempPassword
	}
	if !s.sends(r.Kind) || (r.Kind == identity.KindPhone && (!p.SMS.On() || !p.SMS.Reaches(identity.PhoneCountry(value)))) {
		return "", ErrUnreachable
	}
	return value, nil
}

// errDecoy undoes the Account made only to take the time.
var errDecoy = errors.New("onboarding: decoy")

// account returns the Identifier's Account, creating a pending one if there
// is none. For an existing Account it does the same writes for a made-up
// one and undoes them, so both take as long.
func (s *Service) account(ctx context.Context, tx pgx.Tx, value string, r Request, temp *identity.Temporary, by audit.Actor) (uuid.UUID, error) {
	// Until this transaction ends, any other create waits here, so what it
	// then sees and how long it waited are the same for both. Without it, only
	// a new Account holds this lock (account.created) and its Identifier.
	if err := audit.LockPlatformChain(ctx, tx); err != nil {
		return uuid.Nil, err
	}
	ident, err := identity.Lookup(ctx, tx, r.Kind, value)
	found := err == nil
	if err != nil && !errors.Is(err, identity.ErrNotFound) {
		return uuid.Nil, err
	}
	in := identity.NewAccount{
		DisplayName: r.Profile.Name, GivenName: r.Profile.GivenName, FamilyName: r.Profile.FamilyName,
		PictureURL: r.Profile.Picture, Locale: r.Profile.Locale,
	}
	switch {
	case found:
		in.Email = uuid.NewString() + "@decoy.invalid"
	case r.Kind == identity.KindPhone:
		in.Phone = value
	default:
		in.Email = value
	}
	var created uuid.UUID
	err = db.WithinAccountScope(ctx, tx, func(tx pgx.Tx) error {
		acc, _, err := identity.CreateAccount(ctx, tx, in, by)
		if err != nil {
			return err
		}
		created = acc.ID
		if temp != nil {
			if err := s.passwords.SetTemporary(ctx, tx, acc.ID, *temp, by); err != nil {
				return err
			}
		}
		if found {
			return errDecoy
		}
		return nil
	})
	switch {
	case errors.Is(err, errDecoy):
		return ident.AccountID, nil
	case errors.Is(err, identity.ErrIdentifierTaken): // at the same time, by something other than a create
		if ident, err = identity.Lookup(ctx, tx, r.Kind, value); err != nil {
			return uuid.Nil, err
		}
		return ident.AccountID, nil
	case err != nil:
		return uuid.Nil, err
	}
	return created, nil
}

func channel(k identity.Kind) notify.Channel {
	if k == identity.KindPhone {
		return notify.ChannelSMS
	}
	return notify.ChannelEmail
}
