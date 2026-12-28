package oidcprovider

import (
	"context"
	"errors"
	"net/http"

	"github.com/fireab/iam/internal/clients"
)

type assertedClientKey struct{}

// assertedClient is the client_id whose assertion this request proved, ""
// if none.
func assertedClient(ctx context.Context) string {
	id, _ := ctx.Value(assertedClientKey{}).(string)
	return id
}

// clientAssertion authenticates a private_key_jwt Client before zitadel/oidc
// handles its request. The library would accept the same assertion again
// until it expires, one valid for longer than five minutes, one whose aud
// merely includes us, and refuse one for the token endpoint (docs/08 §1.7).
//
// The library then gets the request without the assertion, as that of a
// Client that sends a secret, which Storage.AuthorizeClientIDSecret accepts
// for the Client in the context only. The secret itself is a fixed text and
// proves nothing.
func (p *Provider) clientAssertion(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// By value: an empty parameter proves nothing, so its Client must
		// not be marked as asserted. With either value set, Authenticate
		// succeeds only for a verified assertion.
		if r.Method != http.MethodPost || r.PostForm.Get("client_assertion")+r.PostForm.Get("client_assertion_type") == "" {
			next.ServeHTTP(w, r)
			return
		}
		c, ok := p.authenticateClient(w, r)
		if !ok {
			return
		}
		form := r.PostForm // the query string is left out
		form.Del("client_assertion")
		form.Del("client_assertion_type")
		form.Set("client_id", c.ClientID)
		form.Set("client_secret", "asserted")
		r = r.WithContext(context.WithValue(r.Context(), assertedClientKey{}, c.ClientID))
		r.PostForm, r.Form = form, form
		next.ServeHTTP(w, r)
	})
}

// readForm reads the form of a back-channel POST once, before anything looks
// at it: a second ParseForm reports no error. An unreadable or too large body
// is refused.
func readForm(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
			if err := r.ParseForm(); err != nil {
				oauthError(w, http.StatusBadRequest, "invalid_request", "unreadable form body")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// authenticateClient checks the client authentication of a parsed form
// POST. When it fails the answer is written and ok is false.
func (p *Provider) authenticateClient(w http.ResponseWriter, r *http.Request) (c clients.Client, ok bool) {
	cr, err := clientCredentials(r)
	if err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return clients.Client{}, false
	}
	return p.authenticate(w, r, cr)
}

// authenticate is authenticateClient for credentials already read.
func (p *Provider) authenticate(w http.ResponseWriter, r *http.Request, cr clients.Credentials) (c clients.Client, ok bool) {
	c, err := p.storage.auth.Authenticate(r.Context(), cr)
	switch {
	case errors.Is(err, clients.ErrInvalidClient):
		refuseClient(w, r, err)
		return clients.Client{}, false
	case err != nil:
		_ = serverError(r.Context(), "authenticate client", err)
		oauthError(w, http.StatusInternalServerError, "server_error", "")
		return clients.Client{}, false
	}
	return c, true
}
