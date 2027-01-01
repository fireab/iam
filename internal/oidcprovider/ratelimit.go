package oidcprovider

import (
	"fmt"
	"math"
	"net/http"
	"net/url"
	"time"

	"github.com/fireab/iam/internal/clients"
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
	// Introspection is called by APIs, often once per request they serve.
	IntrospectIP     ratelimit.Rule
	IntrospectClient ratelimit.Rule
}

// refusal answers a request over a limit.
type refusal func(w http.ResponseWriter, retryAfter time.Duration)

// perIP applies a per-IP limit to an endpoint.
func (p *Provider) perIP(name string, rule ratelimit.Rule, refuse refusal, next http.Handler) http.Handler {
	l := p.limits.Limiter
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if d := l.Allow(r.Context(), redis.RateLimitIP, name, ratelimit.PeerIP(r), rule); !d.Allowed {
			refuse(w, d.RetryAfter)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// perClient applies a per-Client limit that counts only requests whose
// Client authenticated: the check runs before the library, the count after
// it, and a 401 (invalid_client) is not counted. A caller merely naming a
// Client cannot use up that Client's allowance.
func (p *Provider) perClient(name string, rule ratelimit.Rule, refuse refusal, next http.Handler) http.Handler {
	l := p.limits.Limiter
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := claimedClientID(r)
		if id == "" {
			next.ServeHTTP(w, r)
			return
		}
		if d := l.Check(r.Context(), redis.RateLimitClient, name, id, rule); !d.Allowed {
			refuse(w, d.RetryAfter)
			return
		}
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sw, r)
		if sw.status != http.StatusUnauthorized {
			l.Record(r.Context(), redis.RateLimitClient, name, id, rule)
		}
	})
}

// statusWriter remembers the response status.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (s *statusWriter) WriteHeader(status int) {
	s.status = status
	s.ResponseWriter.WriteHeader(status)
}

func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// retryAfter sets the 429 headers: Retry-After in whole seconds.
func retryAfter(w http.ResponseWriter, d time.Duration) {
	w.Header().Set("Retry-After", fmt.Sprint(int(math.Ceil(d.Seconds()))))
	w.Header().Set("Cache-Control", "no-store")
}

// tooManyJSON answers a back-channel endpoint. RFC 6749 defines no error
// code for this at the token endpoint; temporarily_unavailable (its
// authorization endpoint code) is the closest.
func tooManyJSON(w http.ResponseWriter, d time.Duration) {
	retryAfter(w, d)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusTooManyRequests)
	_, _ = w.Write([]byte(`{"error":"temporarily_unavailable","error_description":"too many requests"}`))
}

// tooManyText answers the browser-facing authorize endpoint, in every language
// at once: nothing is known of the request yet.
func tooManyText(w http.ResponseWriter, d time.Duration) {
	retryAfter(w, d)
	http.Error(w, "Too many requests. Wait a moment and try again.\n\nበጣም ብዙ ጥያቄዎች ቀርበዋል። ትንሽ ቆይተው እንደገና ይሞክሩ።", http.StatusTooManyRequests)
}

// claimedClientID is the Client a back-channel request names: the Basic
// user name, form-urldecoded as RFC 6749 §2.3.1 requires (as the library
// does, so encodings cannot dodge the limit), or the assertion's subject
// (client_id is optional beside it), or the client_id parameter.
func claimedClientID(r *http.Request) string {
	if id, _, ok := r.BasicAuth(); ok {
		if dec, err := url.QueryUnescape(id); err == nil {
			return dec
		}
		return id
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(nil, r.Body, 64<<10)
		if err := r.ParseForm(); err == nil {
			if a := r.PostForm.Get("client_assertion"); a != "" {
				return clients.ClaimedAssertionClient(a)
			}
			return r.PostForm.Get("client_id")
		}
	}
	return ""
}
