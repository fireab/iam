package oidcprovider

import (
	"context"
	"errors"
	"net/http"

	"github.com/google/uuid"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/fireab/iam/internal/identity"
	"github.com/fireab/iam/internal/session"
)

// LoggedOutPath is where logout lands without a post_logout_redirect_uri.
const LoggedOutPath = "/login/logged-out"

type logoutKey struct{}

// logoutState carries the browser's IAM Session into the storage call and
// whether it was ended, so the wrapper can clear the cookie.
type logoutState struct {
	cookieSession *session.Session
	ended         bool
}

// logout wraps RP-initiated logout (/oidc/logout): it hands the browser's
// IAM Session to TerminateSessionFromRequest and, when a session was ended,
// clears the __Host-iam_session cookie on the library's redirect.
func (p *Provider) logout(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st := &logoutState{}
		if c, err := r.Cookie(session.CookieName); err == nil {
			if sess, err := p.storage.sessions.Lookup(r.Context(), c.Value); err == nil {
				st.cookieSession = &sess
			}
		}
		r = withRequestActor(r)
		ctx := context.WithValue(r.Context(), logoutKey{}, st)
		next.ServeHTTP(&cookieClearer{ResponseWriter: w, st: st}, r.WithContext(ctx))
	})
}

// cookieClearer adds the cookie deletion before the response is written.
type cookieClearer struct {
	http.ResponseWriter
	st      *logoutState
	written bool
}

func (c *cookieClearer) WriteHeader(status int) {
	if !c.written {
		c.written = true
		if c.st.ended {
			http.SetCookie(c.ResponseWriter, &http.Cookie{
				Name: session.CookieName, Value: "", Path: "/", MaxAge: -1,
				Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
			})
		}
		c.ResponseWriter.Header().Set("Cache-Control", "no-store")
	}
	c.ResponseWriter.WriteHeader(status)
}

func (c *cookieClearer) Write(b []byte) (int, error) {
	if !c.written {
		c.WriteHeader(http.StatusOK)
	}
	return c.ResponseWriter.Write(b)
}

// TerminateSessionFromRequest ends the IAM Session named by the verified
// id_token_hint (its sid) and the browser's own session if it belongs to
// the same Account, revoking all their Grants (docs/04 F9). A logout
// without id_token_hint is refused: anyone could otherwise log a user out
// with a link (a confirmation page may come later). Back-channel logout to
// the other Clients arrives in M3.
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
	var ids []uuid.UUID
	if sid, ok := req.IDTokenHintClaims.Claims["sid"].(string); ok {
		if id, err := uuid.Parse(sid); err == nil {
			ids = append(ids, id)
		}
	}
	if cs := st.cookieSession; cs != nil && cs.AccountID == accountID {
		ids = append(ids, cs.ID)
	}
	for _, id := range ids {
		ended, err := s.sessions.End(ctx, id, accountID, session.ReasonLogout, requestActor(ctx))
		if err != nil {
			return "", serverError(ctx, "end session", err)
		}
		if st.cookieSession != nil && id == st.cookieSession.ID && ended {
			st.ended = true
		}
	}
	// The cookie of this Account's session goes even if it was already
	// ended elsewhere.
	if st.cookieSession != nil && st.cookieSession.AccountID == accountID {
		st.ended = true
	}
	return req.RedirectURI, nil
}

// TerminateSession is the library's fallback without the request; the
// request-based method above always takes precedence.
func (s *Storage) TerminateSession(context.Context, string, string) error {
	return errors.New("oidcprovider: use TerminateSessionFromRequest")
}
