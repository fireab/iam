// Command sample-rp runs the sample relying party (package samplerp)
// against a local IAM. Configuration comes from the environment:
//
//	SAMPLE_RP_ISSUER         IAM issuer (default http://localhost:8080)
//	SAMPLE_RP_CLIENT_ID      Client ID (default sample-web)
//	SAMPLE_RP_CLIENT_SECRET  secret of a client_secret_basic Client (empty: public Client)
//	SAMPLE_RP_ADDR           listen address (default 127.0.0.1:4000)
//	SAMPLE_RP_BASE_URL       URL the browser uses (default http://localhost:4000)
//	SAMPLE_RP_TENANT_ID      expected tenant_id (optional)
package main

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/fireab/iam/examples/samplerp"
)

func main() {
	if err := run(); err != nil {
		slog.Error("sample rp", "err", err)
		os.Exit(1)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	addr := cmp.Or(os.Getenv("SAMPLE_RP_ADDR"), "127.0.0.1:4000")
	app, err := samplerp.New(ctx, samplerp.Config{
		Issuer:       cmp.Or(os.Getenv("SAMPLE_RP_ISSUER"), "http://localhost:8080"),
		ClientID:     cmp.Or(os.Getenv("SAMPLE_RP_CLIENT_ID"), "sample-web"),
		ClientSecret: os.Getenv("SAMPLE_RP_CLIENT_SECRET"),
		BaseURL:      cmp.Or(os.Getenv("SAMPLE_RP_BASE_URL"), "http://localhost:4000"),
		TenantID:     os.Getenv("SAMPLE_RP_TENANT_ID"),
		HTTPClient:   &http.Client{Timeout: 10 * time.Second},
	})
	if err != nil {
		return err
	}
	srv := &http.Server{Addr: addr, Handler: app.Handler(), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	slog.Info("sample relying party listening", "addr", addr)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
