package oidcprovider

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/session"
)

// LoggedOutPath is where logout lands without a post_logout_redirect_uri,
// and, with ?error=1, when a logout request is refused.
const LoggedOutPath = "/login/logged-out"

type logoutKey struct{}

// logoutState carries the browser's IAM Session into the storage call, and
// back whether its cookie should be cleared.
type logoutState struct {
	cookieSession *session.Session
	clearCookie   bool
}

// logout wraps RP-initiated logout (/oidc/logout). It hands the browser's
// IAM Session to TerminateSessionFromRequest, clears the session cookie
// when that session ended, and turns the library's JSON error answers into
// a redirect to the localized signed-out page with an error notice: a
// browser is on the other end, never an API client.
func (p *Provider) logout(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st := &logoutState{}
		if c, err := r.Cookie(session.CookieName); err == nil {
			if sess, err := p.storage.sessions.Lookup(r.Context(), c.Value); err == nil {
				st.cookieSession = &sess
			}
		}
		r = withRequestActor(r)
		rec := &recorder{header: http.Header{}, status: http.StatusOK}
		next.ServeHTTP(rec, r.WithContext(context.WithValue(r.Context(), logoutKey{}, st)))

		w.Header().Set("Cache-Control", "no-store")
		if st.clearCookie {
			http.SetCookie(w, session.ClearCookie())
		}
		if rec.status >= http.StatusBadRequest {
			slog.InfoContext(r.Context(), "logout refused", "status", rec.status, "body", rec.body.String())
			http.Redirect(w, r, LoggedOutPath+"?error=1", http.StatusSeeOther)
			return
		}
		for k, v := range rec.header {
			w.Header()[k] = v
		}
		w.WriteHeader(rec.status)
		_, _ = w.Write(rec.body.Bytes()) // #nosec G705 -- the library's own redirect response
	})
}

// TerminateSessionFromRequest ends IAM Sessions of the Account named by the
// verified id_token_hint, revoking all their Grants (docs/04 F9):
//   - the browser's own session, if it belongs to that Account;
//   - the hint's sid, if that is the browser's session or the hint has not
//     expired. A stale ID token alone does not end a session in another
//     browser: whoever holds one could otherwise sign the user out anywhere.
//
// A logout without id_token_hint is refused: anyone could otherwise log a
// user out with a link (a confirmation page may come later). Back-channel
// logout to the other Clients arrives in M3.
func (s *Storage) TerminateSessionFromRequest(ctx context.Context, req *op.EndSessionRequest) (string, error) {
	if req.IDTokenHintClaims == nil || req.UserID == "" {
		return "", oidc.ErrInvalidRequest().WithDescription("id_token_hint is required to sign out")
	}
	accountID, err := identity.ParseSubject(req.UserID)
	if err != nil {
		return "", oidc.ErrInvalidRequest().WithDescription("id_token_hint is not for an account")
	}
	st, _ := ctx.Value(logoutKey{}).(*logoutState)
	if st == nil {
		st = &logoutState{}
	}
	var own *session.Session
	if cs := st.cookieSession; cs != nil && cs.AccountID == accountID {
		own = cs
	}
	var ids []uuid.UUID
	if own != nil {
		ids = append(ids, own.ID)
	}
	if sid, err := uuid.Parse(stringClaim(req.IDTokenHintClaims.Claims, "sid")); err == nil {
		fresh := time.Now().Before(req.IDTokenHintClaims.GetExpiration())
		if (own != nil && sid == own.ID) || fresh {
			ids = append(ids, sid)
		}
	}
	if len(ids) > 0 {
		if _, err := s.sessions.End(ctx, ids, accountID, session.ReasonLogout, requestActor(ctx)); err != nil {
			return "", serverError(ctx, "end session", err)
		}
	}
	st.clearCookie = own != nil
	return req.RedirectURI, nil
}

func stringClaim(claims map[string]any, name string) string {
	s, _ := claims[name].(string)
	return s
}

// TerminateSession is the library's fallback without the request; the
// request-based method above always takes precedence.
func (s *Storage) TerminateSession(context.Context, string, string) error {
	return errors.New("oidcprovider: use TerminateSessionFromRequest")
}
