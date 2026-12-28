package oidcprovider

import (
	"errors"
	"net/http"

	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/fireab/iam/internal/session"
)

// callbackPath is where the login UI sends the browser for its code.
const callbackPath = AuthorizePath + "/callback"

// ownCallback lets a browser collect only the code of a login its own IAM
// Session finished. Who started the request may be someone else: they know
// its ID and the PKCE verifier, and would otherwise only have to ask first
// (docs/08 §4). An unknown request and another browser's get the same
// answer, never a redirect, and the request stays for the right browser.
func (p *Provider) ownCallback(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The same reading of id as the library's.
		id, err := op.ParseAuthorizeCallbackRequest(r)
		if err == nil {
			if err = p.ownsRequest(r, id); err != nil {
				err = clientError(r.Context(), "callback", err)
			}
		}
		if err != nil {
			op.AuthRequestError(w, r, nil, err, p.op)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ownsRequest checks that the login on the request was finished with the
// browser's IAM Session, still active: errAuthRequestNotFound if not.
func (p *Provider) ownsRequest(r *http.Request, id string) error {
	sess, err := p.browserSession(r)
	if errors.Is(err, session.ErrNotFound) {
		return errAuthRequestNotFound
	}
	if err != nil {
		return err
	}
	_, _, err = p.waiting(r.Context(), id, sess.ID, (*authRequest).authenticated)
	if errors.Is(err, ErrLoginRequestNotFound) {
		return errAuthRequestNotFound
	}
	return err
}

// browserSession returns the browser's active IAM Session, or
// session.ErrNotFound.
func (p *Provider) browserSession(r *http.Request) (session.Session, error) {
	c, err := r.Cookie(session.CookieName)
	if err != nil {
		return session.Session{}, session.ErrNotFound
	}
	return p.storage.sessions.Lookup(r.Context(), c.Value)
}
