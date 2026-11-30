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
	"golang.org/x/text/language"

	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/token"
)

// accessClaims are the access token claims userinfo needs.
type accessClaims struct {
	jwt.Claims
	ClientID string `json:"client_id"`
	Scope    string `json:"scope"`
	SID      string `json:"sid"`
}

type accessClaimsKey struct{}

// userinfoAuth verifies the bearer token before zitadel/oidc's userinfo
// handler runs, with rules the library does not apply: the token is one of
// our access tokens (typ at+jwt, so an ID token is refused), signed by a
// published key, issued by us, not expired, and meant for the Client that
// holds it (aud contains its client_id: a token for another API is
// refused), and its IAM Session is not revoked. The verified claims, with
// the scopes, go into the context for SetUserinfoFromToken; the library
// does not pass scopes to the storage.
func (p *Provider) userinfoAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := bearerToken(r)
		if raw == "" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="iam"`)
			http.Error(w, `{"error":"invalid_request"}`, http.StatusUnauthorized)
			return
		}
		claims, err := p.verifyAccessToken(r.Context(), raw)
		if err != nil {
			slog.DebugContext(r.Context(), "userinfo token refused", "err", err)
			w.Header().Set("WWW-Authenticate", `Bearer realm="iam", error="invalid_token"`)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid_token"}`))
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), accessClaimsKey{}, claims)))
	})
}

// bearerToken reads the token from the Authorization header or, for a form
// POST, the access_token parameter (RFC 6750 §2.1–2.2).
func bearerToken(r *http.Request) string {
	if h, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
		return strings.TrimSpace(h)
	}
	if r.Method == http.MethodPost && strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		r.Body = http.MaxBytesReader(nil, r.Body, 16<<10)
		if err := r.ParseForm(); err == nil {
			return r.PostForm.Get("access_token")
		}
	}
	return ""
}

// verifyAccessToken applies the rules above and returns the claims.
func (p *Provider) verifyAccessToken(ctx context.Context, raw string) (*accessClaims, error) {
	tok, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{p.storage.signer.Algorithm()})
	if err != nil {
		return nil, err
	}
	h := tok.Headers[0]
	if typ, _ := h.ExtraHeaders["typ"].(string); typ != token.TypeAccessToken {
		return nil, fmt.Errorf("typ %q is not an access token", typ)
	}
	set, err := p.storage.keys(ctx)
	if err != nil {
		return nil, err
	}
	keys := set.Key(h.KeyID)
	if len(keys) != 1 {
		return nil, errors.New("unknown kid")
	}
	var c accessClaims
	if err := tok.Claims(keys[0].Key, &c); err != nil {
		return nil, err
	}
	if err := c.ValidateWithLeeway(jwt.Expected{Issuer: p.issuer, Time: time.Now()}, 0); err != nil {
		return nil, err
	}
	switch {
	case c.Expiry == nil || c.Subject == "" || c.ClientID == "":
		return nil, errors.New("missing exp, sub or client_id")
	case !slices.Contains([]string(c.Audience), c.ClientID):
		return nil, errors.New("token is meant for another audience")
	}
	if sid, err := uuid.Parse(c.SID); err == nil {
		revoked, err := p.storage.sessions.Revoked(ctx, sid)
		if err != nil {
			return nil, err
		}
		if revoked {
			return nil, errors.New("session revoked")
		}
	}
	return &c, nil
}

// SetUserinfoFromToken answers /oidc/userinfo with the claims the token's
// scopes allow (OIDC Core §5.4): profile → name, given_name, family_name,
// locale, picture, updated_at; email → email, email_verified (the primary
// email Identifier). Phone claims arrive in M3, Tenant attributes in M4.
func (s *Storage) SetUserinfoFromToken(ctx context.Context, userinfo *oidc.UserInfo, _, subject, _ string) error {
	c, ok := ctx.Value(accessClaimsKey{}).(*accessClaims)
	if !ok || c.Subject != subject {
		return oidc.ErrAccessDenied()
	}
	accountID, err := identity.ParseSubject(subject)
	if err != nil {
		return oidc.ErrAccessDenied()
	}
	var acc identity.Account
	var idents []identity.Identifier
	err = s.pool.InAccountTx(ctx, func(tx pgx.Tx) error {
		var err error
		if acc, err = identity.GetAccount(ctx, tx, accountID); err != nil {
			return err
		}
		idents, err = identity.ListIdentifiers(ctx, tx, accountID)
		return err
	})
	if errors.Is(err, identity.ErrNotFound) {
		return oidc.ErrAccessDenied()
	}
	if err != nil {
		return serverError(ctx, "userinfo", err)
	}
	if acc.Status != identity.StatusActive {
		return oidc.ErrAccessDenied()
	}
	userinfo.Subject = subject
	scopes := strings.Fields(c.Scope)
	if slices.Contains(scopes, oidc.ScopeProfile) {
		userinfo.Name, userinfo.GivenName, userinfo.FamilyName = acc.DisplayName, acc.GivenName, acc.FamilyName
		userinfo.Picture, userinfo.UpdatedAt = acc.PictureURL, oidc.FromTime(acc.UpdatedAt)
		userinfo.Locale = oidc.NewLocale(languageTag(acc.Locale))
	}
	if slices.Contains(scopes, oidc.ScopeEmail) {
		for _, i := range idents {
			if i.Kind == identity.KindEmail && i.Primary {
				userinfo.Email, userinfo.EmailVerified = i.Value, oidc.Bool(i.Verified())
			}
		}
	}
	return nil
}

// languageTag parses an Account locale ("en", "am"), falling back to English.
func languageTag(s string) language.Tag {
	t, err := language.Parse(s)
	if err != nil {
		return language.English
	}
	return t
}
