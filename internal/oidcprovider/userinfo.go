package oidcprovider

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/fireab/iam/internal/clients"
	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/session"
	"github.com/fireab/iam/internal/token"
)

// accessClaims are the access token claims userinfo and introspection need.
type accessClaims struct {
	jwt.Claims
	ClientID string `json:"client_id"`
	Scope    string `json:"scope"`
	SID      string `json:"sid"`
	TenantID string `json:"tenant_id"`
}

type accessClaimsKey struct{}

// tokenLeeway absorbs clock differences between IAM instances.
const tokenLeeway = 30 * time.Second

// userinfoAuth verifies the bearer token before zitadel/oidc's userinfo
// handler runs (Storage.verifyAccessToken), and puts the verified claims,
// with the scopes, into the context for SetUserinfoFromToken: the library
// passes the storage no scopes. CORS preflight goes straight to the
// library, which answers it.
func (p *Provider) userinfoAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			next.ServeHTTP(w, r)
			return
		}
		raw := bearerToken(r)
		if raw == "" {
			// RFC 6750 §3.1: no error code when no credentials were sent.
			unauthorized(w, `Bearer realm="iam"`, "invalid_request")
			return
		}
		claims, err := p.storage.verifyAccessToken(r.Context(), raw, p.issuer)
		if err != nil && !errors.Is(err, errTokenRefused) {
			// Not 401: the Client would throw a good token away.
			_ = serverError(r.Context(), "userinfo token", err)
			w.Header().Set("Access-Control-Allow-Origin", "*") // as unauthorized
			oauthError(w, http.StatusInternalServerError, "server_error", "")
			return
		}
		if err != nil {
			slog.DebugContext(r.Context(), "userinfo token refused", "err", err)
			unauthorized(w, `Bearer realm="iam", error="invalid_token"`, "invalid_token")
			return
		}
		w.Header().Set("Cache-Control", "no-store") // personal data
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), accessClaimsKey{}, claims)))
	})
}

// unauthorized answers 401 with a JSON body. Bearer token calls carry no
// cookies, so any origin may read the error (the library's CORS handler is
// not reached on this path).
func unauthorized(w http.ResponseWriter, challenge, code string) {
	h := w.Header()
	h.Set("WWW-Authenticate", challenge)
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	h.Set("Access-Control-Allow-Origin", "*")
	h.Set("Access-Control-Expose-Headers", "WWW-Authenticate")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = fmt.Fprintf(w, `{"error":%q}`, code)
}

// bearerToken reads the token from the Authorization header (scheme
// case-insensitive, RFC 7235) or, for a form POST, the access_token
// parameter (RFC 6750 §2.1–2.2).
func bearerToken(r *http.Request) string {
	if scheme, value, ok := strings.Cut(r.Header.Get("Authorization"), " "); ok && strings.EqualFold(scheme, "Bearer") {
		return strings.TrimSpace(value)
	}
	if r.Method == http.MethodPost && strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		r.Body = http.MaxBytesReader(nil, r.Body, 16<<10)
		if err := r.ParseForm(); err == nil {
			return r.PostForm.Get("access_token")
		}
	}
	return ""
}

// errTokenRefused marks a token that is not one of our current access
// tokens, as opposed to a failure to check it.
var errTokenRefused = errors.New("not a current access token")

func refused(cause error) error { return fmt.Errorf("%w: %w", errTokenRefused, cause) }

// parseAccessToken accepts only our own, current access tokens: typ at+jwt
// (an ID token is refused), signed by a published key with our algorithm,
// issued by us, within its lifetime (30 s leeway), with every claim we
// put in. Anything else is errTokenRefused. The caller checks the audience,
// whose token it is (an Account's has a sid, see parseSessionToken) and
// whether what it stands for still does.
func (s *Storage) parseAccessToken(ctx context.Context, raw, issuer string) (*accessClaims, error) {
	tok, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{s.signer.Algorithm()})
	if err != nil {
		return nil, refused(err)
	}
	h := tok.Headers[0]
	if typ, _ := h.ExtraHeaders["typ"].(string); typ != token.TypeAccessToken {
		return nil, refused(fmt.Errorf("typ %q is not an access token", typ))
	}
	set, err := s.keys(ctx)
	if err != nil {
		return nil, err
	}
	keys := set.Key(h.KeyID)
	if len(keys) != 1 {
		return nil, refused(errors.New("unknown kid"))
	}
	var c accessClaims
	if err := tok.Claims(keys[0].Key, &c); err != nil {
		return nil, refused(err)
	}
	if err := c.ValidateWithLeeway(jwt.Expected{Issuer: issuer, Time: time.Now()}, tokenLeeway); err != nil {
		return nil, refused(err)
	}
	if c.Expiry == nil || c.Subject == "" || c.ClientID == "" || c.TenantID == "" {
		return nil, refused(errors.New("missing exp, sub, client_id or tenant_id"))
	}
	return &c, nil
}

// parseSessionToken is parseAccessToken for an Account's token: it returns
// the token's IAM Session too, and refuses a token without one, such as a
// Service Client's.
func (s *Storage) parseSessionToken(ctx context.Context, raw, issuer string) (*accessClaims, uuid.UUID, error) {
	c, err := s.parseAccessToken(ctx, raw, issuer)
	if err != nil {
		return nil, uuid.Nil, err
	}
	sid, err := uuid.Parse(c.SID)
	if err != nil {
		return nil, uuid.Nil, refused(errors.New("token has no session"))
	}
	return c, sid, nil
}

// verifyAccessToken is the userinfo check, with rules zitadel/oidc does
// not apply (docs/03 §6): one of our current access tokens
// (parseSessionToken), and
//   - aud contains the token's own client_id, or the issuer (tokens minted
//     for another API with resource are refused unless they name us);
//   - its Client is still enabled;
//   - what it was issued for still stands (accessStands), read from
//     PostgreSQL every time, as for introspection.
//
// Anything else is errTokenRefused; other errors are failures to check.
func (s *Storage) verifyAccessToken(ctx context.Context, raw, issuer string) (*accessClaims, error) {
	c, sid, err := s.parseSessionToken(ctx, raw, issuer)
	if err != nil {
		return nil, err
	}
	if aud := []string(c.Audience); !slices.Contains(aud, c.ClientID) && !slices.Contains(aud, issuer) {
		return nil, refused(errors.New("meant for another audience"))
	}
	accountID, err := identity.ParseSubject(c.Subject)
	if err != nil {
		return nil, refused(err)
	}
	tenantID, ok := token.ParseTenantClaim(c.TenantID)
	if !ok || c.IssuedAt == nil {
		return nil, refused(errors.New("malformed tenant_id or no iat"))
	}
	client, err := s.registry.Get(ctx, c.ClientID)
	if errors.Is(err, clients.ErrNotFound) || (err == nil && !client.Enabled) {
		return nil, refused(errors.New("client unknown or disabled"))
	}
	if err != nil {
		return nil, fmt.Errorf("token's client: %w", err)
	}
	stands := false
	err = s.pool.InAccountTx(ctx, func(tx pgx.Tx) (err error) {
		stands, err = accessStands(ctx, tx, client, session.AccessGrant{
			SessionID: sid, AccountID: accountID, ClientID: client.ID, TenantID: tenantID, IssuedAt: c.IssuedAt.Time(),
		})
		return err
	})
	if err != nil {
		return nil, err
	}
	if !stands {
		return nil, refused(errors.New("access revoked"))
	}
	return c, nil
}

// SetUserinfoFromToken answers /oidc/userinfo with the claims the token's
// scopes allow (OIDC Core §5.4): the profile fields of the profile, email
// and phone scopes, and the Client's Claim Mapping. Mapped claims come from
// the Membership as it is now. verifyAccessToken has refused a token whose
// access was revoked; access lost since then gets no answer either, nor does
// a Third-party Client without the Account's Consent.
func (s *Storage) SetUserinfoFromToken(ctx context.Context, userinfo *oidc.UserInfo, _, subject, _ string) error {
	c, ok := ctx.Value(accessClaimsKey{}).(*accessClaims)
	if !ok || c.Subject != subject {
		return oidc.ErrAccessDenied()
	}
	accountID, err := identity.ParseSubject(subject)
	if err != nil {
		return oidc.ErrAccessDenied()
	}
	tenantID, ok := token.ParseTenantClaim(c.TenantID)
	if !ok {
		return oidc.ErrAccessDenied()
	}
	client, err := s.registry.Get(ctx, c.ClientID)
	if err != nil {
		return serverError(ctx, "userinfo client", err)
	}
	scopes := strings.Fields(c.Scope)
	var acc identity.Account
	var profile map[string]any
	var member memberClaims
	consented := false
	err = s.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		var err error
		if consented, err = consentCovers(ctx, tx, client, accountID, tenantID, scopes); err != nil || !consented {
			return err
		}
		if acc, profile, err = readProfile(ctx, tx, accountID); err != nil {
			return err
		}
		member, _, err = resolveMember(ctx, tx, client, tenantID, accountID, scopes)
		return err
	})
	if errors.Is(err, identity.ErrNotFound) || errors.Is(err, errNotEligible) {
		return oidc.ErrAccessDenied()
	}
	if err != nil {
		return serverError(ctx, "userinfo", err)
	}
	if !consented || acc.Status != identity.StatusActive {
		return oidc.ErrAccessDenied()
	}
	userinfo.Subject = subject
	// The same tenant_id as the access token (docs/03 §7): userinfo answers
	// for the Grant the token was issued in.
	claims := map[string]any{"tenant_id": c.TenantID}
	for field, v := range profile {
		if slices.Contains(scopes, clients.ProfileScope(field)) {
			claims[field] = v
		}
	}
	token.AddMapped(claims, member.mapped.userinfo)
	userinfo.Claims = claims
	return nil
}
