// Command chiapi is a small Tenant-aware API behind the IAM, using
// sdk/go/iammw with chi. It shows the whole contract in one file: tokens are
// verified, the Tenant in the route is checked against the token's, and each
// endpoint names the Permission it needs.
//
//	IAM_ISSUER=http://localhost:8080 API_AUDIENCE=inventory-web go run ./examples/chiapi
//
// Get a token by signing in a user through a Client that has the roles scope
// (see docs/10-integration-guide.md), then:
//
//	curl -H "Authorization: Bearer $TOKEN" http://localhost:5000/t/ten_…/items
package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/fireab/iam/sdk/go/iammw"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// The verifier needs the issuer, this API's audience (the client_id it is
	// registered under) and how to find the Tenant that owns a request's data.
	v, err := iammw.New(ctx, iammw.Config{
		Issuer:   env("IAM_ISSUER", "http://localhost:8080"),
		Audience: env("API_AUDIENCE", "inventory-web"),
		TenantOf: tenantOf,
	})
	if err != nil {
		return err
	}
	srv := &http.Server{Addr: env("API_ADDR", "127.0.0.1:5000"), Handler: Router(v), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	log.Printf("listening on %s", srv.Addr)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// tenantOf is the Tenant that owns the data of the request: here the one in
// the route. A real service may look the object up and return the Tenant
// stored on it, or iammw.ErrNotFound when there is none.
func tenantOf(r *http.Request) (string, error) { return chi.URLParam(r, "tenant"), nil }

// Router is the API: authenticate everything under /t/{tenant}, then each
// route names the Permission it needs.
func Router(v *iammw.Verifier) http.Handler {
	r := chi.NewRouter()
	r.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		if !v.Ready() { // no keys from the IAM yet
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	r.Route("/t/{tenant}", func(r chi.Router) {
		r.Use(v.Authenticate) // verifies the token and that the Tenant of the route is the token's
		r.With(v.RequirePermission("inventory:read")).Get("/items", listItems)
		r.With(v.RequirePermission("inventory:write")).Post("/items", createItem)
	})
	return r
}

func listItems(w http.ResponseWriter, r *http.Request) {
	p := iammw.PrincipalFrom(r.Context())
	// Every query is for p.TenantID: here, a made-up answer.
	writeJSON(w, http.StatusOK, map[string]any{"tenant": p.TenantID, "items": []string{"seed", "hoe"}})
}

func createItem(w http.ResponseWriter, r *http.Request) {
	p := iammw.PrincipalFrom(r.Context())
	writeJSON(w, http.StatusCreated, map[string]any{"tenant": p.TenantID, "created_by": p.AccountID})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func env(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}
