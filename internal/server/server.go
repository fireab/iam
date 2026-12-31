// Package server runs the HTTP side of the IAM (`iam serve`): OIDC endpoints,
// htmx UIs, the Management API and health endpoints on the public listener,
// and Prometheus metrics on a separate internal listener. Handlers from the
// domain modules are mounted here as they are built.
package server

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel/trace"

	"github.com/fireab/iam/internal/onboarding"
	"github.com/fireab/iam/internal/platform/config"
	"github.com/fireab/iam/internal/platform/telemetry"
	"github.com/fireab/iam/internal/platformadmin"
)

const (
	// DefaultPort is the port `iam health` calls by default. It matches the
	// IAM_HTTP_ADDR default (:8080), so the bare `/iam health` container
	// healthcheck works.
	DefaultPort = "8080"

	// LivenessPath answers 200 while the process can serve HTTP.
	LivenessPath = "/health/live"

	// ReadinessPath answers 200 only when every dependency check passes.
	ReadinessPath = "/health/ready"

	// MetricsPath serves Prometheus metrics on the internal listener.
	MetricsPath = "/metrics"

	// drainDelay is how long readiness reports "draining" before the
	// listeners close, so load balancers stop routing new requests first.
	drainDelay = 2 * time.Second

	// shutdownTimeout bounds the graceful shutdown after draining. Drain plus
	// shutdown stays under Docker's default 10s stop grace period.
	shutdownTimeout = 6 * time.Second
)

// Deps are the shared components the HTTP surfaces need.
type Deps struct {
	Metrics   *telemetry.Metrics
	Readiness *telemetry.Readiness
	// OIDC serves discovery and the protocol endpoints (/.well-known/,
	// /oauth/, /oidc/); nil leaves them unmounted.
	OIDC http.Handler
	// Login serves the login UI (/login, /login/*) and the links of
	// Invitations (/invite/*) and the account portal (/account, /account/*);
	// nil leaves it unmounted.
	Login http.Handler
	// API serves the Management API (/api/v1/); nil leaves it unmounted.
	API http.Handler
}

// Run starts the public and internal (metrics) listeners and blocks until
// ctx is cancelled, then shuts both down gracefully.
func Run(ctx context.Context, cfg config.Config, deps Deps, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	addr := fs.String("addr", cfg.HTTPAddr, "public listen address (overrides IAM_HTTP_ADDR)")
	metricsAddr := fs.String("metrics-addr", cfg.MetricsAddr, "internal metrics listen address (overrides IAM_METRICS_ADDR)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var lc net.ListenConfig
	publicLn, err := lc.Listen(ctx, "tcp", *addr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", *addr, err)
	}
	metricsLn, err := lc.Listen(ctx, "tcp", *metricsAddr)
	if err != nil {
		_ = publicLn.Close()
		return fmt.Errorf("listen on %s: %w", *metricsAddr, err)
	}

	return serveAll(ctx, deps.Readiness, drainDelay,
		endpoint{name: "public", ln: publicLn, handler: NewHandler(deps)},
		endpoint{name: "internal", ln: metricsLn, handler: NewInternalHandler(deps)},
	)
}

// RunInternal serves only the internal listener (/metrics and health). The
// worker uses it, so it is observable like the server (same binary).
func RunInternal(ctx context.Context, addr string, deps Deps) error {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", addr, err)
	}
	return serveAll(ctx, deps.Readiness, 0, endpoint{name: "internal", ln: ln, handler: NewInternalHandler(deps)})
}

// endpoint pairs a bound socket with the handler served on it.
type endpoint struct {
	name    string
	ln      net.Listener
	handler http.Handler
}

// serveAll serves every endpoint until ctx is done or one of them fails. On
// shutdown it first marks readiness as draining and waits drain, then shuts
// all servers down. Split from Run so tests can use random ports.
func serveAll(ctx context.Context, readiness *telemetry.Readiness, drain time.Duration, listeners ...endpoint) error {
	servers := make([]*http.Server, len(listeners))
	errCh := make(chan error, len(listeners))
	for i, l := range listeners {
		servers[i] = &http.Server{
			Handler:           l.handler,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       120 * time.Second,
		}
		go func() {
			slog.InfoContext(ctx, "http server listening", "listener", l.name, "addr", l.ln.Addr().String())
			if err := servers[i].Serve(l.ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("%s http server: %w", l.name, err)
				return
			}
			errCh <- nil
		}()
	}

	var runErr error
	select {
	case runErr = <-errCh: // a listener failed (a nil here means it stopped unexpectedly)
		if runErr == nil {
			runErr = errors.New("http server stopped unexpectedly")
		}
	case <-ctx.Done():
	}

	if runErr == nil && drain > 0 {
		readiness.SetDraining()
		slog.Info("draining before shutdown", "delay", drain.String())
		time.Sleep(drain)
	}
	slog.Info("http servers shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	var wg sync.WaitGroup
	shutdownErrs := make([]error, len(servers))
	for i, srv := range servers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := srv.Shutdown(shutdownCtx); err != nil {
				shutdownErrs[i] = fmt.Errorf("%s http server shutdown: %w", listeners[i].name, err)
			}
		}()
	}
	wg.Wait()
	return errors.Join(append([]error{runErr}, shutdownErrs...)...)
}

// NewHandler builds the public HTTP handler. Every request gets a trace span,
// request metrics and the baseline security headers.
func NewHandler(deps Deps) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+LivenessPath, liveness)
	mux.Handle("GET "+ReadinessPath, deps.Readiness.Handler())
	if deps.OIDC != nil {
		for _, prefix := range []string{"/.well-known/", "/oauth/", "/oidc/"} {
			mux.Handle(prefix, deps.OIDC)
		}
	}
	if deps.Login != nil {
		mux.Handle("/login", deps.Login)
		mux.Handle("/login/", deps.Login)
		mux.Handle(onboarding.InvitePath, deps.Login)
		mux.Handle("/account", deps.Login)
		mux.Handle("/account/", deps.Login)
		mux.Handle("/console", deps.Login)
		mux.Handle("/console/", deps.Login)
		mux.Handle("/platform", deps.Login)
		mux.Handle("/platform/", deps.Login)
	}
	if deps.API != nil {
		mux.Handle("/api/v1/", deps.API)
	}

	var h http.Handler = mux
	h = routeSpanName(h)
	h = deps.Metrics.Middleware(h)
	h = securityHeaders(h)
	return otelhttp.NewHandler(h, "http.request",
		// Incoming traceparent headers come from the internet: start a new
		// trace and only link to theirs, so callers cannot force sampling.
		otelhttp.WithPublicEndpointFn(func(*http.Request) bool { return true }),
		// Health probes every few seconds would drown real traces.
		// The paths of the links of an Invitation and of the first Platform
		// Admin are secrets, and traces record paths.
		otelhttp.WithFilter(func(r *http.Request) bool {
			return r.URL.Path != LivenessPath && r.URL.Path != ReadinessPath && !strings.HasPrefix(r.URL.Path, onboarding.InvitePath) && !strings.HasPrefix(r.URL.Path, platformadmin.SetupPath)
		}),
	)
}

// routeSpanName renames the request span to the matched route pattern once
// the mux has routed the request (the span is started before routing).
func routeSpanName(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() { // also for an answer that was broken off
			if r.Pattern != "" {
				trace.SpanFromContext(r.Context()).SetName(r.Pattern)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// NewInternalHandler builds the internal handler: /metrics plus the health
// endpoints. It must not be exposed publicly: metrics reveal Tenant and
// Client activity.
func NewInternalHandler(deps Deps) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET "+MetricsPath, deps.Metrics.Handler())
	mux.HandleFunc("GET "+LivenessPath, liveness)
	mux.Handle("GET "+ReadinessPath, deps.Readiness.Handler())
	return securityHeaders(mux)
}

func liveness(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("ok\n"))
}

// securityHeaders sets the response headers every endpoint carries
// (docs/08-security.md). Surface-specific headers such as CSP are added by
// the UI handlers.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		// docs/08 §4. URLs carry AuthRequest IDs and codes: never leak them
		// in a Referer. Browsers ignore HSTS over plain http (dev).
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		// A default for JSON, redirects and plain text; HTML pages (the
		// login UI) replace it with their own policy.
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}
