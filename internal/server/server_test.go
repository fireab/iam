package server

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/fireab/iam/internal/platform/telemetry"
)

func testDeps() Deps {
	return Deps{Metrics: telemetry.NewMetrics(), Readiness: telemetry.NewReadiness(time.Second)}
}

func TestLiveness(t *testing.T) {
	rec := httptest.NewRecorder()
	NewHandler(testDeps()).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, LivenessPath, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200", LivenessPath, rec.Code)
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q, want nosniff", got)
	}
}

func TestLivenessRejectsOtherMethods(t *testing.T) {
	rec := httptest.NewRecorder()
	NewHandler(testDeps()).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, LivenessPath, nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST %s = %d, want 405", LivenessPath, rec.Code)
	}
}

func TestReadinessReflectsChecks(t *testing.T) {
	deps := testDeps()
	h := NewHandler(deps)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, ReadinessPath, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("ready with no checks = %d, want 200", rec.Code)
	}

	deps.Readiness.Add("postgres", func(context.Context) error { return errors.New("dial postgres://iam:pw@db") })
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, ReadinessPath, nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("ready with failing check = %d, want 503", rec.Code)
	}
}

func TestMetricsOnlyOnInternalHandler(t *testing.T) {
	deps := testDeps()

	rec := httptest.NewRecorder()
	NewHandler(deps).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, MetricsPath, nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("public GET %s = %d, want 404", MetricsPath, rec.Code)
	}

	// One public request so the HTTP metrics have a sample.
	NewHandler(deps).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, LivenessPath, nil))
	rec = httptest.NewRecorder()
	NewInternalHandler(deps).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, MetricsPath, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("internal GET %s = %d, want 200", MetricsPath, rec.Code)
	}
	if body := rec.Body.String(); !strings.Contains(body, `iam_http_requests_total{code="200",method="GET",route="GET /health/live"} 1`) {
		t.Errorf("metrics missing request sample:\n%s", body)
	}
}

func TestServeAllShutsDownOnCancel(t *testing.T) {
	deps := testDeps()
	pub, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	met, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- serveAll(ctx, deps.Readiness, 0,
			endpoint{name: "public", ln: pub, handler: NewHandler(deps)},
			endpoint{name: "metrics", ln: met, handler: NewInternalHandler(deps)},
		)
	}()

	liveURL := "http://" + pub.Addr().String() + LivenessPath
	if err := HealthCheck(context.Background(), []string{"-url", liveURL}); err != nil {
		t.Fatalf("health check against running server: %v", err)
	}
	resp, err := http.Get("http://" + met.Addr().String() + MetricsPath)
	if err != nil {
		t.Fatalf("metrics listener: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serveAll returned %v after cancel, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serveAll did not stop within 5s of cancel")
	}
	if err := HealthCheck(context.Background(), []string{"-url", liveURL, "-timeout", "500ms"}); err == nil {
		t.Fatal("health check succeeded after shutdown, want error")
	}
}

func TestHealthCheckFailsOnNon200(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	if err := HealthCheck(context.Background(), []string{"-url", srv.URL}); err == nil {
		t.Fatal("HealthCheck succeeded on 503, want error")
	}
}

func TestSpansCarryNoQuerySecrets(t *testing.T) {
	rec := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec))
	prev := otel.GetTracerProvider()
	otel.SetTracerProvider(tp)
	t.Cleanup(func() { otel.SetTracerProvider(prev) })

	h := NewHandler(testDeps())
	req := httptest.NewRequest(http.MethodGet, "/cb?code=supersecret-code&state=supersecret-state&login_hint=alice@example.com", nil)
	req.Header.Set("Authorization", "Bearer supersecret-bearer")
	h.ServeHTTP(httptest.NewRecorder(), req)

	spans := rec.Ended()
	if len(spans) == 0 {
		t.Fatal("no span recorded")
	}
	for _, s := range spans {
		for _, kv := range s.Attributes() {
			v := kv.Value.String()
			if strings.Contains(v, "supersecret") || strings.Contains(v, "alice@example.com") {
				t.Errorf("span %q attribute %s leaks a secret: %q", s.Name(), kv.Key, v)
			}
		}
	}
}

// TestSecretLinksAreNotTraced: a span would record the path, which is the
// link's secret.
func TestSecretLinksAreNotTraced(t *testing.T) {
	rec := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec))
	prev := otel.GetTracerProvider()
	otel.SetTracerProvider(tp)
	t.Cleanup(func() { otel.SetTracerProvider(prev) })

	h := NewHandler(testDeps())
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/invite/secret", nil))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/platform/setup/secret/passkey", nil))
	if n := len(rec.Ended()); n != 0 {
		t.Errorf("got %d spans for the links of an Invitation and of the first Platform Admin, want 0", n)
	}
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/login", nil))
	if n := len(rec.Ended()); n != 1 {
		t.Errorf("got %d spans for another page, want 1", n)
	}
}

func TestHealthRequestsAreNotTraced(t *testing.T) {
	rec := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec))
	prev := otel.GetTracerProvider()
	otel.SetTracerProvider(tp)
	t.Cleanup(func() { otel.SetTracerProvider(prev) })

	NewHandler(testDeps()).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, LivenessPath, nil))
	if n := len(rec.Ended()); n != 0 {
		t.Errorf("got %d spans for a health probe, want 0", n)
	}
}

func TestDrainingFailsReadiness(t *testing.T) {
	deps := testDeps()
	deps.Readiness.SetDraining()
	rec := httptest.NewRecorder()
	NewInternalHandler(deps).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, ReadinessPath, nil))
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "draining") {
		t.Fatalf("draining readiness = %d %s, want 503 draining", rec.Code, rec.Body.String())
	}
}

func TestSecurityHeaders(t *testing.T) {
	h := securityHeaders(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/oauth/authorize", nil))
	for k, want := range map[string]string{
		"X-Content-Type-Options":  "nosniff",
		"Referrer-Policy":         "no-referrer",
		"Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
	} {
		if got := rec.Header().Get(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	if rec.Header().Get("Strict-Transport-Security") == "" {
		t.Error("no HSTS header")
	}
}
