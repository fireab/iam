package httpapi

import (
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/google/uuid"

	"github.com/fireab/iam/internal/platform/redis"
	"github.com/fireab/iam/internal/ratelimit"
)

// Limits are the request limits of the API (docs/08 §5). A nil Limiter
// disables them.
type Limits struct {
	Limiter    *ratelimit.Limiter
	PerClient  ratelimit.Rule // per Service Client
	PerAccount ratelimit.Rule // per Account, for the /me operations
}

// withinLimit counts a request of an authenticated caller and reports the
// limit in the RateLimit-* headers, whatever the answer will be. Over the
// limit it answers 429 and returns false. Without a count (Redis unavailable)
// the request goes on without the headers (ADR 0006).
func (h *handler) withinLimit(w http.ResponseWriter, r *http.Request, scope redis.RateLimitScope, caller uuid.UUID, rule ratelimit.Rule) bool {
	d := h.Limits.Limiter.Allow(r.Context(), scope, "api", caller.String(), rule)
	if d.Limit > 0 {
		w.Header().Set("RateLimit-Limit", strconv.Itoa(d.Limit))
		w.Header().Set("RateLimit-Remaining", strconv.Itoa(d.Remaining))
		w.Header().Set("RateLimit-Reset", wholeSeconds(d.Reset))
	}
	if !d.Allowed {
		h.writeError(w, r, &Error{Status: http.StatusTooManyRequests, Code: "rate_limited", Title: "Too many requests", RetryAfter: d.RetryAfter})
	}
	return d.Allowed
}

// wholeSeconds rounds up, so a caller that waits that long has waited enough.
func wholeSeconds(d time.Duration) string { return strconv.Itoa(int(math.Ceil(d.Seconds()))) }
