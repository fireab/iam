package oidcprovider

import (
	"context"
	"net"
	"net/http"
	"net/netip"

	"github.com/fireab/iam/internal/audit"
)

type actorKey struct{}

// withRequestActor puts the request's IP and user agent in the context,
// so storage methods (which zitadel/oidc calls with the context only) can
// audit them.
func withRequestActor(r *http.Request) *http.Request {
	a := audit.Actor{Type: audit.ActorAccount, UserAgent: r.UserAgent()}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		if ip, err := netip.ParseAddr(host); err == nil {
			a.IP = &ip
		}
	}
	return r.WithContext(context.WithValue(r.Context(), actorKey{}, a))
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
