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
	"sync"
	"time"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel/trace"

	"github.com/fireab/iam/internal/platform/config"
	"github.com/fireab/iam/internal/platform/telemetry"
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

	// shutdownTimeout stays under Docker's default 10s stop grace period,
	// so in-flight requests finish before the container is killed.
	shutdownTimeout = 8 * time.Second
)

// Deps are the shared components the HTTP surfaces need.
type Deps struct {
	Metrics   *telemetry.Metrics
	Readiness *telemetry.Readiness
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

	return serveAll(ctx,
		listener{name: "public", ln: publicLn, handler: NewHandler(deps)},
		listener{name: "metrics", ln: metricsLn, handler: NewMetricsHandler(deps)},
	)
}

// listener pairs a bound socket with the handler served on it.
type listener struct {
	name    string
	ln      net.Listener
	handler http.Handler
}

// serveAll serves every listener until ctx is done or one of them fails,
// then shuts all of them down. Split from Run so tests can use random ports.
func serveAll(ctx context.Context, listeners ...listener) error {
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
	mux.HandleFunc("GET "+LivenessPath, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.Handle("GET "+ReadinessPath, deps.Readiness.Handler())

	var h http.Handler = mux
	h = routeSpanName(h)
	h = deps.Metrics.Middleware(h)
	h = securityHeaders(h)
	return otelhttp.NewHandler(h, "http.request",
		// Health probes every few seconds would drown real traces.
		otelhttp.WithFilter(func(r *http.Request) bool {
			return r.URL.Path != LivenessPath && r.URL.Path != ReadinessPath
		}),
	)
}

// routeSpanName renames the request span to the matched route pattern once
// the mux has routed the request (the span is started before routing).
func routeSpanName(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r)
		if r.Pattern != "" {
			trace.SpanFromContext(r.Context()).SetName(r.Pattern)
		}
	})
}

// NewMetricsHandler builds the internal handler. It must not be exposed
// publicly: metrics reveal Tenant and Client activity.
func NewMetricsHandler(deps Deps) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET "+MetricsPath, deps.Metrics.Handler())
	return mux
}

// securityHeaders sets the response headers every endpoint carries
// (docs/08-security.md). Surface-specific headers such as CSP are added by
// the UI handlers.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		next.ServeHTTP(w, r)
	})
}
