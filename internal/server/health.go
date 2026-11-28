package server

import (
	"context"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"time"
)

// HealthCheck implements `iam health`: it calls the liveness endpoint of a
// server and fails if it does not answer 200. Used as the container
// healthcheck, so it must not need a shell or curl in the image.
func HealthCheck(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("health", flag.ContinueOnError)
	url := fs.String("url", "http://127.0.0.1:"+healthPort()+LivenessPath, "health endpoint to call")
	timeout := fs.Duration("timeout", 3*time.Second, "request timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, *url, nil)
	if err != nil {
		return fmt.Errorf("build health request: %w", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("health check: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("health check: %s answered %d", *url, resp.StatusCode)
	}
	return nil
}

// healthPort is the port the local server listens on: the port of
// IAM_HTTP_ADDR when set (same variable `iam serve` reads), else DefaultPort.
func healthPort() string {
	if _, port, err := net.SplitHostPort(os.Getenv("IAM_HTTP_ADDR")); err == nil && port != "" {
		return port
	}
	return DefaultPort
}
