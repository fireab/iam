package telemetry

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestReadinessAllPass(t *testing.T) {
	r := NewReadiness(time.Second)
	r.Add("postgres", func(context.Context) error { return nil })
	r.Add("redis", func(context.Context) error { return nil })

	rec := httptest.NewRecorder()
	r.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health/ready", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d, want 200", rec.Code)
	}
	var body readinessResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Status != "ready" || body.Checks["postgres"] != "ok" || body.Checks["redis"] != "ok" {
		t.Errorf("body = %+v", body)
	}
}

func TestReadinessFailureHidesDetails(t *testing.T) {
	r := NewReadiness(time.Second)
	r.Add("postgres", func(context.Context) error { return errors.New("dial postgres://iam:s3cret@db:5432") })
	r.Add("redis", func(context.Context) error { return nil })

	rec := httptest.NewRecorder()
	r.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health/ready", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("code = %d, want 503", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "s3cret") || strings.Contains(rec.Body.String(), "db:5432") {
		t.Errorf("response leaks error details: %s", rec.Body.String())
	}
	var body readinessResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Status != "not_ready" || body.Checks["postgres"] != "fail" || body.Checks["redis"] != "ok" {
		t.Errorf("body = %+v", body)
	}
}

func TestReadinessTimeout(t *testing.T) {
	r := NewReadiness(50 * time.Millisecond)
	r.Add("slow", func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	})
	start := time.Now()
	rec := httptest.NewRecorder()
	r.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health/ready", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("code = %d, want 503", rec.Code)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("readiness took %v, want it bounded by the timeout", elapsed)
	}
}

func TestMetricsMiddlewareUsesRoutePattern(t *testing.T) {
	m := NewMetrics()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /tenants/{id}", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
	h := m.Middleware(mux)

	for _, path := range []string{"/tenants/a", "/tenants/b", "/nope"} {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, path, nil))
	}

	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	for _, want := range []string{
		`iam_http_requests_total{code="418",method="GET",route="GET /tenants/{id}"} 2`,
		`iam_http_requests_total{code="404",method="GET",route="unmatched"} 1`,
		"go_goroutines",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics missing %q", want)
		}
	}
	if strings.Contains(body, "/tenants/a") {
		t.Error("raw path leaked into labels")
	}
}

func TestSetupTracingWithoutExporter(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "")
	shutdown, err := SetupTracing(context.Background(), "iam-test", "dev")
	if err != nil {
		t.Fatal(err)
	}
	if err := shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
}

func TestOptionalCheckDegradesButStaysReady(t *testing.T) {
	r := NewReadiness(time.Second)
	r.Add("postgres", func(context.Context) error { return nil })
	r.AddOptional("redis", func(context.Context) error { return errors.New("connection refused") })

	rec := httptest.NewRecorder()
	r.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health/ready", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d, want 200 when only an optional check fails", rec.Code)
	}
	var body readinessResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Status != "degraded" || body.Checks["redis"] != "fail" || body.Checks["postgres"] != "ok" {
		t.Errorf("body = %+v", body)
	}
}

// TestMetricsCountBrokenOffAnswers: a handler that breaks off its answer
// panics, and is counted all the same.
func TestMetricsCountBrokenOffAnswers(t *testing.T) {
	m := NewMetrics()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /file", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		panic(http.ErrAbortHandler)
	})
	func() {
		defer func() {
			if p := recover(); p != http.ErrAbortHandler { //nolint:errorlint // what net/http compares
				t.Errorf("panic %v did not go on", p)
			}
		}()
		m.Middleware(mux).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/file", nil))
	}()
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if want := `iam_http_requests_total{code="200",method="GET",route="GET /file"} 1`; !strings.Contains(rec.Body.String(), want) {
		t.Errorf("metrics missing %q", want)
	}
}
