// Package server runs the HTTP side of the IAM (`iam serve`): OIDC endpoints,
// htmx UIs, the Management API and health endpoints. Handlers from the domain
// modules are mounted here as they are built.
package server

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/fireab/iam/internal/platform/config"
)

const (
	// DefaultPort is the port `iam health` calls by default. It matches the
	// IAM_HTTP_ADDR default (:8080), so the bare `/iam health` container
	// healthcheck works.
	DefaultPort = "8080"

	// LivenessPath answers 200 while the process can serve HTTP.
	LivenessPath = "/health/live"

	// shutdownTimeout stays under Docker's default 10s stop grace period,
	// so in-flight requests finish before the container is killed.
	shutdownTimeout = 8 * time.Second
)

// Run starts the HTTP server and blocks until ctx is cancelled, then shuts
// down gracefully, letting in-flight requests finish within shutdownTimeout.
func Run(ctx context.Context, cfg config.Config, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	addr := fs.String("addr", cfg.HTTPAddr, "listen address (overrides IAM_HTTP_ADDR)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", *addr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", *addr, err)
	}
	return serve(ctx, ln, NewHandler())
}

// serve runs srv on ln until ctx is done. Split from Run so tests can use a
// random port.
func serve(ctx context.Context, ln net.Listener, h http.Handler) error {
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		slog.InfoContext(ctx, "http server listening", "addr", ln.Addr().String())
		errCh <- srv.Serve(ln)
	}()

	select {
	case err := <-errCh:
		return fmt.Errorf("http server: %w", err)
	case <-ctx.Done():
	}

	slog.Info("http server shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("http server shutdown: %w", err)
	}
	if err := <-errCh; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("http server: %w", err)
	}
	return nil
}

// NewHandler builds the root HTTP handler.
func NewHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+LivenessPath, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	return securityHeaders(mux)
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
