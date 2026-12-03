package oidcprovider

import (
	"context"
	"net"
	"net/http"
	"net/netip"

	"github.com/fireab/iam/internal/audit"
	"github.com/fireab/iam/internal/clients"
)

type (
	actorKey           struct{}
	secretTransportKey struct{}
)

// maxFormBytes bounds the form body of the back-channel endpoints.
const maxFormBytes = 64 << 10

// withRequestActor puts the request's IP and user agent in the context,
// so storage methods (which zitadel/oidc calls with the context only) can
// audit them.
//
// It also records where a client secret was presented (Basic header or
// form body), which zitadel/oidc does not pass on, so the authenticator can
// hold each Client to its registered method.
func withRequestActor(r *http.Request) *http.Request {
	a := audit.Actor{Type: audit.ActorAccount, UserAgent: r.UserAgent()}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		if ip, err := netip.ParseAddr(host); err == nil {
			a.IP = &ip
		}
	}
	ctx := context.WithValue(r.Context(), actorKey{}, a)
	if _, _, ok := r.BasicAuth(); ok {
		ctx = context.WithValue(ctx, secretTransportKey{}, clients.SecretInBasicHeader)
	} else if r.Method == http.MethodPost {
		// Only an urlencoded body, as the library parses it (ParseForm, not
		// multipart), and only a small one: these are back-channel forms.
		r.Body = http.MaxBytesReader(nil, r.Body, maxFormBytes)
		if r.ParseForm() == nil && r.PostForm.Get("client_secret") != "" { // the copy below keeps the parsed form
			ctx = context.WithValue(ctx, secretTransportKey{}, clients.SecretInFormBody)
		}
	}
	return r.WithContext(ctx)
}

// secretTransport is where the request's client secret was presented, or
// "" when withRequestActor did not see one.
func secretTransport(ctx context.Context) clients.SecretTransport {
	t, _ := ctx.Value(secretTransportKey{}).(clients.SecretTransport)
	return t
}

// requestActor returns the actor put in the context by withRequestActor.
func requestActor(ctx context.Context) audit.Actor {
	if a, ok := ctx.Value(actorKey{}).(audit.Actor); ok {
		return a
	}
	return audit.Actor{Type: audit.ActorAccount}
}

// withActor passes the request's IP and user agent to the storage calls.
func withActor(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, withRequestActor(r))
	})
}
