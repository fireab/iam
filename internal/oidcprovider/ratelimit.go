package oidcprovider

import (
	"fmt"
	"math"
	"net"
	"net/http"
	"time"

	"github.com/fireab/iam/internal/platform/redis"
	"github.com/fireab/iam/internal/ratelimit"
)

// RateLimits are the protocol endpoint limits (docs/08 §5). A nil Limiter
// disables them.
type RateLimits struct {
	Limiter     *ratelimit.Limiter
	TokenIP     ratelimit.Rule
	TokenClient ratelimit.Rule
	AuthorizeIP ratelimit.Rule
	RevokeIP    ratelimit.Rule
}

// limited applies a per-IP limit and, when clientRule is set, a per-Client
// limit to an endpoint. Refusals answer 429 with Retry-After: JSON for the
// back-channel endpoints, plain text for the browser-facing authorize.
func (p *Provider) limited(name string, ipRule ratelimit.Rule, clientRule *ratelimit.Rule, browser bool, next http.Handler) http.Handler {
	l := p.limits.Limiter
	if l == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		if d := l.Allow(ctx, redis.RateLimitIP, name, remoteIP(r), ipRule); !d.Allowed {
			tooMany(w, d.RetryAfter, browser)
			return
		}
		if clientRule != nil {
			if id := clientID(r); id != "" {
				if d := l.Allow(ctx, redis.RateLimitClient, name, id, *clientRule); !d.Allowed {
					tooMany(w, d.RetryAfter, browser)
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

// tooMany answers 429 Too Many Requests with Retry-After in whole seconds.
func tooMany(w http.ResponseWriter, retryAfter time.Duration, browser bool) {
	h := w.Header()
	h.Set("Retry-After", fmt.Sprint(int(math.Ceil(retryAfter.Seconds()))))
	h.Set("Cache-Control", "no-store")
	if browser {
		http.Error(w, "Too many requests. Wait a moment and try again.", http.StatusTooManyRequests)
		return
	}
	h.Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusTooManyRequests)
	_, _ = w.Write([]byte(`{"error":"temporarily_unavailable","error_description":"too many requests"}`))
}

// clientID is the Client a back-channel request names: the Basic user name
// or the client_id form parameter (not yet authenticated: the limit only
// counts requests per claimed Client).
func clientID(r *http.Request) string {
	if id, _, ok := r.BasicAuth(); ok {
		return id
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(nil, r.Body, 64<<10)
		if err := r.ParseForm(); err == nil {
			return r.PostForm.Get("client_id")
		}
	}
	return ""
}

// remoteIP is the TCP peer. Behind the load balancer (M8) it must come
// from the trusted proxy header instead, or every user shares one limit.
func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
