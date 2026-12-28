package oidcprovider

import (
	"context"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"golang.org/x/text/language"

	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/tenancy"
	"github.com/fireab/iam/internal/token"
)

// effectiveAccess is what the Member may do at the audience at one moment.
type effectiveAccess struct {
	scopes    []string         // of those granted, the ones in effect
	authority *token.Authority // nil if no scope needed it
}

// roles returns the roles and permissions claims, nil without the scope.
func (a effectiveAccess) roles() *token.Authority {
	if !slices.Contains(a.scopes, clients.ScopeRoles) {
		return nil
	}
	return a.authority
}

// resolveAccess reads what the Member holds now and drops the custom scopes
// they may not have: a scope that is not one of the IAM's own is in effect
// only while the Member holds the Permission of that name at the audience
// (docs/03 §6).
func resolveAccess(ctx context.Context, tx pgx.Tx, tenantID, accountID, audience uuid.UUID, scopes []string) (effectiveAccess, error) {
	a := effectiveAccess{scopes: scopes}
	custom := func(sc string) bool { return !clients.IsStandardScope(sc) }
	if !slices.Contains(scopes, clients.ScopeRoles) && !slices.ContainsFunc(scopes, custom) {
		return a, nil
	}
	held, err := clients.ResolveAuthority(ctx, tx, tenantID, accountID, audience)
	if err != nil {
		return effectiveAccess{}, err
	}
	a.authority = &held
	a.scopes = slices.DeleteFunc(slices.Clone(scopes), func(sc string) bool {
		return custom(sc) && !slices.Contains(held.Permissions, sc)
	})
	return a, nil
}

// mappedClaims are the claims of the Client's Claim Mapping, by where they
// go.
type mappedClaims struct {
	idToken, accessToken, userinfo map[string]any
}

// mapClaims reads the values of the Client's mappings whose scope is in
// effect. A value the Member does not have gives no claim.
func mapClaims(ctx context.Context, tx pgx.Tx, tenantID, accountID, clientID uuid.UUID, a effectiveAccess) (mappedClaims, error) {
	mappings, err := clients.EffectiveClaimMappings(ctx, tx, clientID, tenantID)
	if err != nil {
		return mappedClaims{}, err
	}
	out := mappedClaims{idToken: map[string]any{}, accessToken: map[string]any{}, userinfo: map[string]any{}}
	// Each source is read once, when a mapping first needs it.
	authority := a.authority
	var profile map[string]any
	var attributes tenancy.Attributes
	for _, m := range mappings {
		if !slices.Contains(a.scopes, m.RequiredScope) {
			continue
		}
		var value any
		switch m.Source {
		case clients.SourceProfile:
			if profile == nil {
				if _, profile, err = readProfile(ctx, tx, accountID); err != nil {
					return mappedClaims{}, err
				}
			}
			value = profile[m.SourceKey]
		case clients.SourceAttribute:
			if attributes == nil {
				member, err := tenancy.GetMembership(ctx, tx, tenantID, accountID)
				if err != nil {
					return mappedClaims{}, err
				}
				attributes = member.Attributes
			}
			value = attributes[m.SourceKey]
		case clients.SourceRoles, clients.SourcePermissions:
			if authority == nil {
				held, err := clients.ResolveAuthority(ctx, tx, tenantID, accountID, clientID)
				if err != nil {
					return mappedClaims{}, err
				}
				authority = &held
			}
			value = authority.Roles
			if m.Source == clients.SourcePermissions {
				value = authority.Permissions
			}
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

// readProfile returns the Account and its Global Profile fields as claims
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
	// The audience is the requesting Client until resource arrives
	// (docs/03 §7).
	a, err := resolveAccess(ctx, tx, tenantID, accountID, c.ID, scopes)
	if err != nil {
		return memberClaims{}, nil, err
	}
	mapped, err := mapClaims(ctx, tx, tenantID, accountID, c.ID, a)
	if err != nil {
		return memberClaims{}, nil, err
	}
	return memberClaims{tenantSlug: t.Slug, authority: a.roles(), mapped: mapped}, a.scopes, nil
}
