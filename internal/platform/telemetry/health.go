package telemetry

import (
	"context"
	"encoding/json"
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

	mu     sync.RWMutex
	checks map[string]CheckFunc
}

// NewReadiness returns a Readiness whose checks share one timeout per call.
func NewReadiness(timeout time.Duration) *Readiness {
	return &Readiness{timeout: timeout, checks: map[string]CheckFunc{}}
}

// Add registers a check under a short name such as "postgres" or "redis".
func (r *Readiness) Add(name string, check CheckFunc) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.checks[name] = check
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

		results := r.run(ctx)
		resp := readinessResponse{Status: "ready", Checks: make(map[string]string, len(results))}
		code := http.StatusOK
		for name, err := range results {
			if err != nil {
				resp.Checks[name] = "fail"
				resp.Status = "not_ready"
				code = http.StatusServiceUnavailable
				slog.WarnContext(ctx, "readiness check failed", "check", name, "err", err)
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

func (r *Readiness) run(ctx context.Context) map[string]error {
	r.mu.RLock()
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

	errs := make([]error, len(checks))
	var wg sync.WaitGroup
	for i, check := range checks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = check(ctx)
		}()
	}
	wg.Wait()

	results := make(map[string]error, len(names))
	for i, name := range names {
		results[name] = errs[i]
	}
	return results
}
