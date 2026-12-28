package oidcprovider

import (
	"context"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"golang.org/x/text/language"

	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/tenancy"
	"github.com/fireab/iam/internal/token"
)

const (
	// scopeRoles puts the Member's roles and permissions for the audience
	// in the access token (docs/03 §6).
	scopeRoles = "roles"
	// scopeTenantAttributes is the usual gate for mapped Tenant Attributes.
	scopeTenantAttributes = "tenant:attributes"
)

// supportedScopes are the IAM's own scopes for login Clients. Any other is
// a Client's custom scope (resolveAccess).
var supportedScopes = []string{
	oidc.ScopeOpenID, oidc.ScopeProfile, oidc.ScopeEmail, oidc.ScopePhone, oidc.ScopeOfflineAccess,
	scopeRoles, scopeTenantAttributes,
}

// grantFor names whose tokens are made: the Member, the Client they are
// issued to and the audience whose Roles count. The audience is the
// requesting Client until resource arrives (docs/03 §7).
type grantFor struct {
	tenantID, accountID, clientID, audience uuid.UUID
}

// access is what the Member and Client have at one moment: the scopes in
// effect, the Roles and Permissions, the Claim Mappings.
type access struct {
	scopes    []string
	authority token.Authority // resolved only if something needs it
	mappings  []clients.ClaimMapping
}

// roles returns the roles and permissions claims, nil without the scope.
func (a access) roles() *token.Authority {
	if !slices.Contains(a.scopes, scopeRoles) {
		return nil
	}
	return &a.authority
}

// resolveAccess reads what the Member holds now and drops the custom scopes
// they may not have. A scope that is a Permission of the audience needs the
// Member to hold it (docs/03 §6). Another custom scope means something only
// as the gate of a Claim Mapping; without one it is dropped too, so no
// resource server mistakes it for a Permission.
func resolveAccess(ctx context.Context, tx pgx.Tx, g grantFor, scopes []string) (access, error) {
	var a access
	var err error
	if a.mappings, err = clients.EffectiveClaimMappings(ctx, tx, g.clientID, g.tenantID); err != nil {
		return access{}, err
	}
	custom := slices.DeleteFunc(slices.Clone(scopes), func(sc string) bool { return slices.Contains(supportedScopes, sc) })
	if len(custom) > 0 || slices.Contains(scopes, scopeRoles) || slices.ContainsFunc(a.mappings, needsAuthority) {
		if a.authority, err = clients.ResolveAuthority(ctx, tx, g.tenantID, g.accountID, g.audience); err != nil {
			return access{}, err
		}
	}
	var declared []string
	if len(custom) > 0 {
		if declared, err = clients.DeclaredPermissions(ctx, tx, g.audience, custom); err != nil {
			return access{}, err
		}
	}
	a.scopes = slices.DeleteFunc(slices.Clone(scopes), func(sc string) bool {
		switch {
		case !slices.Contains(custom, sc):
			return false
		case slices.Contains(declared, sc):
			return !slices.Contains(a.authority.Permissions, sc)
		default:
			return !slices.ContainsFunc(a.mappings, func(m clients.ClaimMapping) bool { return m.RequiredScope == sc })
		}
	})
	return a, nil
}

func needsAuthority(m clients.ClaimMapping) bool {
	return m.Source == clients.SourceRoles || m.Source == clients.SourcePermissions
}

// mappedClaims are the claims of the Client's Claim Mapping, by where they
// go.
type mappedClaims struct {
	idToken, accessToken, userinfo map[string]any
}

// mapClaims reads the values of the mappings whose scope is in effect. A
// value the Member does not have gives no claim.
func mapClaims(ctx context.Context, tx pgx.Tx, g grantFor, a access) (mappedClaims, error) {
	out := mappedClaims{idToken: map[string]any{}, accessToken: map[string]any{}, userinfo: map[string]any{}}
	var profile map[string]any
	var attributes tenancy.Attributes
	for _, m := range a.mappings {
		if !slices.Contains(a.scopes, m.RequiredScope) {
			continue
		}
		var value any
		switch m.Source {
		case clients.SourceProfile:
			if profile == nil {
				_, p, err := readProfile(ctx, tx, g.accountID)
				if err != nil {
					return mappedClaims{}, err
				}
				profile = p
			}
			value = profile[m.SourceKey]
		case clients.SourceAttribute:
			if attributes == nil {
				member, err := tenancy.GetMembership(ctx, tx, g.tenantID, g.accountID)
				if err != nil {
					return mappedClaims{}, err
				}
				attributes = member.Attributes
			}
			value = attributes[m.SourceKey]
		case clients.SourceRoles:
			value = a.authority.Roles
		case clients.SourcePermissions:
			value = a.authority.Permissions
		case clients.SourceStatic:
			value = m.StaticValue
		}
		if value == nil {
			continue
		}
		for _, target := range []struct {
			on     bool
			claims map[string]any
		}{{m.InIDToken, out.idToken}, {m.InAccessToken, out.accessToken}, {m.InUserinfo, out.userinfo}} {
			if target.on {
				target.claims[m.Claim] = value
			}
		}
	}
	return out, nil
}

// readProfile returns the Account and its profile fields as claims
// (clients.ProfileScope names the scope of each); a field without a value
// is left out. Email and phone are the primary Identifiers.
func readProfile(ctx context.Context, tx pgx.Tx, accountID uuid.UUID) (identity.Account, map[string]any, error) {
	acc, err := identity.GetAccount(ctx, tx, accountID)
	if err != nil {
		return acc, nil, err
	}
	idents, err := identity.ListIdentifiers(ctx, tx, accountID)
	if err != nil {
		return acc, nil, err
	}
	claims := map[string]any{"updated_at": acc.UpdatedAt.Unix()}
	for name, v := range map[string]string{
		"name": acc.DisplayName, "given_name": acc.GivenName, "family_name": acc.FamilyName, "picture": acc.PictureURL,
	} {
		if v != "" {
			claims[name] = v
		}
	}
	if tag, err := language.Parse(acc.Locale); err == nil {
		claims["locale"] = tag.String()
	}
	for _, i := range idents {
		switch {
		case !i.Primary:
		case i.Kind == identity.KindEmail:
			claims["email"], claims["email_verified"] = i.Value, i.Verified()
		case i.Kind == identity.KindPhone:
			claims["phone_number"], claims["phone_number_verified"] = i.Value, i.Verified()
		}
	}
	return acc, claims, nil
}

// memberClaims is what a token request carries once its Grant is checked.
type memberClaims struct {
	tenantSlug string           // the ID token's tenant claim
	authority  *token.Authority // with the roles scope
	mapped     mappedClaims
}

// resolveMember checks that the Member may still enter the Tenant with the
// Client (errNotEligible otherwise) and reads what the tokens say about
// them, and the scopes in effect.
func resolveMember(ctx context.Context, tx pgx.Tx, c clients.Client, tenantID, accountID uuid.UUID, scopes []string) (memberClaims, []string, error) {
	t, err := findEligible(ctx, tx, accountID, c.ID, tenantID, c.OwnerTenantID)
	if err != nil {
		return memberClaims{}, nil, err
	}
	g := grantFor{tenantID: tenantID, accountID: accountID, clientID: c.ID, audience: c.ID}
	a, err := resolveAccess(ctx, tx, g, scopes)
	if err != nil {
		return memberClaims{}, nil, err
	}
	mapped, err := mapClaims(ctx, tx, g, a)
	if err != nil {
		return memberClaims{}, nil, err
	}
	return memberClaims{tenantSlug: t.Slug, authority: a.roles(), mapped: mapped}, a.scopes, nil
}
