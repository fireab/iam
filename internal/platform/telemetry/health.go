package telemetry

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"sync"
	"time"
)

// CheckFunc reports whether a dependency is usable. It must respect ctx.
type CheckFunc func(ctx context.Context) error

// Readiness runs named dependency checks for /health/ready. Rolling restarts
// are gated on it (docs/11-operations.md §3), so it must only say "ready"
// when the process can actually serve traffic.
type Readiness struct {
	timeout time.Duration

	mu       sync.RWMutex
	checks   map[string]CheckFunc
	optional map[string]bool
	draining bool
}

// SetDraining makes readiness fail from now on, so load balancers stop
// sending traffic before the server shuts down.
func (r *Readiness) SetDraining() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.draining = true
}

// NewReadiness returns a Readiness whose checks share one timeout per call.
func NewReadiness(timeout time.Duration) *Readiness {
	return &Readiness{timeout: timeout, checks: map[string]CheckFunc{}, optional: map[string]bool{}}
}

// Add registers a required check under a short name such as "postgres": if
// it fails, the process is not ready.
func (r *Readiness) Add(name string, check CheckFunc) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.checks[name] = check
	delete(r.optional, name)
}

// AddOptional registers a check that is reported but does not make the
// process unready: a failure turns the status into "degraded" and keeps 200.
// Redis is optional because it holds only disposable state (ADR 0006).
func (r *Readiness) AddOptional(name string, check CheckFunc) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.checks[name] = check
	r.optional[name] = true
}

// readinessResponse is the /health/ready body. Failed checks say only "fail":
// error details (which can contain hostnames or DSNs) go to the log.
type readinessResponse struct {
	Status string            `json:"status"`
	Checks map[string]string `json:"checks"`
}

// Handler runs every check concurrently and answers 200 when all pass,
// 503 otherwise.
func (r *Readiness) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		ctx, cancel := context.WithTimeout(req.Context(), r.timeout)
		defer cancel()

		results, draining := r.run(ctx)
		r.mu.RLock()
		optional := make(map[string]bool, len(r.optional))
		for k, v := range r.optional {
			optional[k] = v
		}
		r.mu.RUnlock()
		resp := readinessResponse{Status: "ready", Checks: make(map[string]string, len(results))}
		code := http.StatusOK
		if draining {
			resp.Status = "draining"
			code = http.StatusServiceUnavailable
		}
		for name, err := range results {
			if err != nil {
				resp.Checks[name] = "fail"
				slog.WarnContext(ctx, "readiness check failed", "check", name, "optional", optional[name], "err", err)
				if optional[name] {
					if resp.Status == "ready" {
						resp.Status = "degraded"
					}
					continue
				}
				if !draining {
					resp.Status = "not_ready"
				}
				code = http.StatusServiceUnavailable
				continue
			}
			resp.Checks[name] = "ok"
		}

		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(resp)
	})
}

// run executes every check concurrently. Results come back by the context
// deadline even if a check ignores its context: a check that has not
// finished by then counts as failed.
func (r *Readiness) run(ctx context.Context) (map[string]error, bool) {
	r.mu.RLock()
	draining := r.draining
	names := make([]string, 0, len(r.checks))
	for name := range r.checks {
		names = append(names, name)
	}
	sort.Strings(names)
	checks := make([]CheckFunc, len(names))
	for i, name := range names {
		checks[i] = r.checks[name]
	}
	r.mu.RUnlock()

	type result struct {
		i   int
		err error
	}
	done := make(chan result, len(checks)) // buffered: late checks never block
	for i, check := range checks {
		go func() { done <- result{i, check(ctx)} }()
	}

	results := make(map[string]error, len(names))
	for range checks {
		select {
		case res := <-done:
			results[names[res.i]] = res.err
		case <-ctx.Done():
			for _, name := range names {
				if _, ok := results[name]; !ok {
					results[name] = fmt.Errorf("check did not finish: %w", ctx.Err())
				}
			}
			return results, draining
		}
	}
	return results, draining
}
