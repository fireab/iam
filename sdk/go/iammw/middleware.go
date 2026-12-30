package iammw

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

type principalKey struct{}

// PrincipalFrom returns the authenticated caller [Verifier.Authenticate]
// stored in the context, or nil when the request did not pass through it.
func PrincipalFrom(ctx context.Context) *Principal {
	p, _ := ctx.Value(principalKey{}).(*Principal)
	return p
}

// WithPrincipal returns a context carrying p, for tests of handlers that
// read [PrincipalFrom].
func WithPrincipal(ctx context.Context, p *Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, p)
}

// Authenticate is the middleware: it takes the Bearer token, verifies it
// (docs/13 §3), compares the token's Tenant with the Tenant that owns the
// data of the request (§4) and puts the [Principal] in the request context.
// Any failure ends the request with the RFC 6750 response and the handler is
// not called.
func (v *Verifier) Authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, rerr := bearerToken(r)
		if rerr != nil {
			v.refuse(w, r, rerr)
			return
		}
		p, err := v.Verify(r.Context(), token)
		if err != nil {
			var e *Error
			if !errors.As(err, &e) {
				e = unavailable(ReasonKeysUnavailable)
			}
			v.refuse(w, r, e)
			return
		}
		if e := v.checkTenant(r, p); e != nil {
			e.TokenID = p.TokenID
			v.refuse(w, r, e)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, p)))
	})
}

// checkTenant is the Tenant rule (docs/13 §4): the token's Tenant must equal
// the Tenant that owns the data of the request.
func (v *Verifier) checkTenant(r *http.Request, p *Principal) *Error {
	if v.cfg.AcceptAnyTenant {
		return nil
	}
	owner, err := v.cfg.TenantOf(r)
	switch {
	case errors.Is(err, ErrNotFound):
		return &Error{Status: http.StatusNotFound, Reason: ReasonTenantNotFound}
	case err != nil:
		return &Error{Status: http.StatusInternalServerError, Reason: ReasonTenantUnresolved}
	case owner == "" || owner != p.TenantID:
		return &Error{Status: http.StatusForbidden, Code: errorCodeInsufficientScope, Reason: ReasonWrongTenant}
	}
	return nil
}

// bearerToken reads the token from the Authorization header, and only
// there (docs/13 §3 step 1). Its error is the refusal.
func bearerToken(r *http.Request) (string, *Error) {
	values := r.Header.Values("Authorization")
	if len(values) == 0 {
		return "", &Error{Status: http.StatusUnauthorized, Reason: ReasonNoCredentials}
	}
	if len(values) > 1 {
		return "", invalid(ReasonMalformed)
	}
	scheme, rest, _ := strings.Cut(values[0], " ")
	if !strings.EqualFold(scheme, "Bearer") {
		return "", &Error{Status: http.StatusUnauthorized, Reason: ReasonNoCredentials}
	}
	token := strings.TrimLeft(rest, " ")
	switch {
	case token == "":
		return "", &Error{Status: http.StatusUnauthorized, Reason: ReasonNoCredentials}
	case strings.ContainsAny(token, " \t\r\n"):
		return "", invalid(ReasonMalformed)
	}
	return token, nil
}

// Need is what an endpoint demands on top of a valid token. Everything that
// is set must hold.
type Need struct {
	// Permission is a Permission the token must grant (exact match).
	Permission string
	// Role is a Role the token must carry (exact match).
	Role string
	// ACR is the assurance the login must have reached:
	// urn:iam:acr:pwd < urn:iam:acr:mfa < urn:iam:acr:phr.
	ACR string
}

// The acr values and their strength (docs/13 §5).
const (
	ACRPassword          = "urn:iam:acr:pwd" // #nosec G101 -- an ACR identifier, not a credential
	ACRMFA               = "urn:iam:acr:mfa"
	ACRPhishingResistant = "urn:iam:acr:phr"
)

var acrRank = map[string]int{ACRPassword: 0, ACRMFA: 1, ACRPhishingResistant: 2}

// Require returns a middleware for [Need]. It must come after Authenticate.
// The stages answer in the contract's order: Permission and Role (403) are
// decided before assurance (401), because a Step-up would not help a user
// who lacks the Permission. It panics on an acr it does not know, at
// start-up, not per request.
func (v *Verifier) Require(need Need) func(http.Handler) http.Handler {
	if need.ACR != "" {
		if _, ok := acrRank[need.ACR]; !ok {
			panic(fmt.Sprintf("iammw: unknown acr %q", need.ACR))
		}
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := PrincipalFrom(r.Context())
			if p == nil { // Require without Authenticate: never let it through
				v.refuse(w, r, &Error{Status: http.StatusInternalServerError, Reason: ReasonNoPrincipal})
				return
			}
			if e := need.check(p); e != nil {
				e.TokenID = p.TokenID
				v.refuse(w, r, e)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func (n Need) check(p *Principal) *Error {
	if n.Permission != "" && !p.HasPermission(n.Permission) {
		return &Error{Status: http.StatusForbidden, Code: errorCodeInsufficientScope, Reason: ReasonMissingPermission}
	}
	if n.Role != "" && !p.HasRole(n.Role) {
		return &Error{Status: http.StatusForbidden, Code: errorCodeInsufficientScope, Reason: ReasonMissingRole}
	}
	if n.ACR != "" {
		have, known := acrRank[p.ACR]
		if !known || have < acrRank[n.ACR] {
			return &Error{Status: http.StatusUnauthorized, Code: errorCodeInsufficientUserAuthentication, ACRValues: n.ACR, Reason: ReasonAssurance}
		}
	}
	return nil
}

// RequirePermission is Require(Need{Permission: name}).
func (v *Verifier) RequirePermission(name string) func(http.Handler) http.Handler {
	return v.Require(Need{Permission: name})
}

// RequireRole is Require(Need{Role: name}).
func (v *Verifier) RequireRole(name string) func(http.Handler) http.Handler {
	return v.Require(Need{Role: name})
}

// RequireACR is Require(Need{ACR: acr}). Put it after RequirePermission and
// RequireRole, or use [Verifier.Require] with all of them, so that the
// answers come in the contract's order.
func (v *Verifier) RequireACR(acr string) func(http.Handler) http.Handler {
	return v.Require(Need{ACR: acr})
}

// refuse writes the RFC 6750 response for e.
func (v *Verifier) refuse(w http.ResponseWriter, r *http.Request, e *Error) {
	v.logRefusal(r, e)
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	switch e.Status {
	case http.StatusUnauthorized, http.StatusForbidden:
		h.Set("WWW-Authenticate", v.challenge(e))
	case http.StatusServiceUnavailable:
		h.Set("Retry-After", "5")
	}
	http.Error(w, http.StatusText(e.Status), e.Status)
}

func (v *Verifier) challenge(e *Error) string {
	var b strings.Builder
	fmt.Fprintf(&b, `Bearer realm="%s"`, v.cfg.Realm)
	if e.Code != "" {
		fmt.Fprintf(&b, `, error="%s"`, e.Code)
	}
	if e.ACRValues != "" {
		fmt.Fprintf(&b, `, acr_values="%s"`, e.ACRValues)
	}
	return b.String()
}
