package token

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
)

// SessionClaims are the facts of the login behind a token (docs/03 §7).
type SessionClaims struct {
	TenantID   uuid.UUID // the Grant's Tenant (tenant_id, docs/03 §7, ADR 0003)
	TenantSlug string    // its slug (the ID token's tenant claim)
	SessionID  uuid.UUID // the IAM Session (sid)
	AuthTime   time.Time
	AMR        []string
	ACR        string
}

// The acr values (docs/03 §7), weakest first: a single factor, any second
// factor, a phishing-resistant one (passkey).
const (
	ACRPassword          = "urn:iam:acr:pwd" // #nosec G101 -- an ACR identifier, not a credential
	ACRMFA               = "urn:iam:acr:mfa"
	ACRPhishingResistant = "urn:iam:acr:phr"
)

// The amr values (docs/03 §7; RFC 8176 plus rc).
const (
	AMRPassword     = "pwd"
	AMRTOTP         = "otp"
	AMRSMS          = "sms"
	AMRRecoveryCode = "rc"  // custom value
	AMRHardwareKey  = "hwk" // passkey bound to hardware
	AMRSoftwareKey  = "swk" // synced passkey
)

// amrACR is the acr each amr value reaches on its own.
var amrACR = map[string]string{
	AMRPassword: ACRPassword, AMRTOTP: ACRMFA, AMRSMS: ACRMFA, AMRRecoveryCode: ACRMFA,
	AMRHardwareKey: ACRPhishingResistant, AMRSoftwareKey: ACRPhishingResistant,
}

var acrRank = map[string]int{ACRPassword: 0, ACRMFA: 1, ACRPhishingResistant: 2}

// KnownAMR reports whether m is an amr value this IAM issues.
func KnownAMR(m string) bool { _, ok := amrACR[m]; return ok }

// ACRFor returns the acr an IAM Session's amr values reach: the strongest
// of its methods (a passkey is phishing-resistant; a TOTP, SMS or recovery
// code is a second factor; otherwise a single factor).
func ACRFor(amr []string) string {
	acr := ACRPassword
	for _, m := range amr {
		if a, ok := amrACR[m]; ok && acrRank[a] > acrRank[acr] {
			acr = a
		}
	}
	return acr
}

// ErrNoTenant is returned for claims without a Tenant: every access token
// carries tenant_id (docs/03 §7, ADR 0003), so none is signed without one.
var ErrNoTenant = errors.New("token: no tenant for the token")

// TenantClaim is the tenant_id of a Tenant: its ID with the ten_ prefix
// (docs/05 §1).
func TenantClaim(id uuid.UUID) string { return tenantClaimPrefix + id.String() }

const tenantClaimPrefix = "ten_"

// ParseTenantClaim reads a tenant_id claim back; ok is false for anything
// TenantClaim does not write.
func ParseTenantClaim(claim string) (id uuid.UUID, ok bool) {
	id, err := uuid.Parse(strings.TrimPrefix(claim, tenantClaimPrefix))
	return id, err == nil && TenantClaim(id) == claim
}

// reservedClaims are the names a Claim Mapping may not use: the claims this
// IAM sets itself, and the registered ones that change what a token means
// (docs/05 §2.3).
var reservedClaims = map[string]bool{
	"iss": true, "sub": true, "aud": true, "exp": true, "iat": true, "nbf": true, "jti": true,
	"tenant_id": true, "tenant": true, "acr": true, "amr": true, "auth_time": true, "sid": true,
	"scope": true, "client_id": true, "azp": true, "nonce": true, "at_hash": true, "c_hash": true, "s_hash": true,
	"act": true, "may_act": true, "cnf": true, "events": true, "active": true, "token_type": true, "typ": true,
	"_claim_names": true, "_claim_sources": true,
}

// ReservedClaim reports whether a Claim Mapping may not use the name. Case
// does not count: some JSON decoders ignore it.
func ReservedClaim(name string) bool { return reservedClaims[strings.ToLower(name)] }

// AddMapped copies mapped claims into claims, except reserved names and
// names that are set already.
func AddMapped(claims, mapped map[string]any) {
	for name, v := range mapped {
		if _, set := claims[name]; !set && !ReservedClaim(name) {
			claims[name] = v
		}
	}
}

// Authority is what a Member may do at one audience: the roles and
// permissions claims (docs/03 §6, §7).
type Authority struct {
	Roles       []string
	Permissions []string
}

// AccessTokenClaims are the access token claims beyond the registered ones
// the provider sets (iss, sub, aud, exp, iat, nbf, jti, client_id): scope
// (RFC 9068 §2.2.3), tenant_id, sid, the RFC 9068 §2.2.1 authentication
// claims and, when authority is set (the roles scope), roles and
// permissions, [] when the Member has none. mapped are the Client's Claim
// Mapping; they replace none of these. Without a Tenant it returns
// ErrNoTenant.
func AccessTokenClaims(sc SessionClaims, scopes []string, authority *Authority, mapped map[string]any) (map[string]any, error) {
	if sc.TenantID == uuid.Nil {
		return nil, ErrNoTenant
	}
	claims := map[string]any{"scope": strings.Join(scopes, " ")}
	if authority != nil {
		claims["roles"] = append([]string{}, authority.Roles...)
		claims["permissions"] = append([]string{}, authority.Permissions...)
	}
	addSession(claims, sc, true)
	AddMapped(claims, mapped)
	return claims, nil
}

// IDTokenClaims are the ID token claims the provider does not set itself:
// tenant_id and tenant (the slug), sid (OIDC Front/Back-Channel Logout)
// and, for a refreshed ID token, acr, auth_time and amr (the provider
// copies them only from an authorization request); then the mapped claims,
// as in AccessTokenClaims. Without the Tenant's ID and slug it returns
// ErrNoTenant.
func IDTokenClaims(sc SessionClaims, fromRefresh bool, mapped map[string]any) (map[string]any, error) {
	if sc.TenantID == uuid.Nil || sc.TenantSlug == "" {
		return nil, ErrNoTenant
	}
	claims := map[string]any{"tenant": sc.TenantSlug}
	addSession(claims, sc, fromRefresh)
	AddMapped(claims, mapped)
	return claims, nil
}

func addSession(claims map[string]any, sc SessionClaims, withAuth bool) {
	claims["tenant_id"] = TenantClaim(sc.TenantID)
	if sc.SessionID != uuid.Nil {
		claims["sid"] = sc.SessionID.String()
	}
	if !withAuth {
		return
	}
	if !sc.AuthTime.IsZero() {
		claims["auth_time"] = sc.AuthTime.Unix()
	}
	if len(sc.AMR) > 0 {
		claims["amr"] = sc.AMR
	}
	if sc.ACR != "" {
		claims["acr"] = sc.ACR
	}
}

// AccessTokenHash is the ID token at_hash of an access token signed with
// ES256 (OIDC Core §3.1.3.6): base64url of the left half of its SHA-256.
func AccessTokenHash(accessToken string) string {
	sum := sha256.Sum256([]byte(accessToken))
	return base64.RawURLEncoding.EncodeToString(sum[:len(sum)/2])
}
