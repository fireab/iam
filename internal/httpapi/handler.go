package httpapi

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/httpapi/apigen"
	"github.com/fireab/iam/internal/oidcprovider"
	"github.com/fireab/iam/internal/platform/db"
)

// Config builds the Management API.
type Config struct {
	// Issuer is IAM_ISSUER; problem types start with it.
	Issuer string
	// Verify checks a bearer token (oidcprovider.Provider.VerifyServiceToken):
	// oidcprovider.ErrTokenRefused is a 401, any other error a 500.
	Verify func(ctx context.Context, raw string) (oidcprovider.ServiceCaller, error)
	// Operations of the contract (ContractOperations).
	Operations Operations
	// Server implements the operations that are served.
	Server apigen.StrictServerInterface
}

type handler struct {
	Config
	issuer string
	router chi.Router
}

// NewHandler returns the handler for /api/v1/. Before an operation's
// parameters are read it checks, in this order, that the operation is
// served, the token, and the token's scopes (docs/07 §1).
func NewHandler(c Config) (http.Handler, error) {
	if c.Issuer == "" || c.Verify == nil || len(c.Operations) == 0 {
		return nil, errors.New("httpapi: issuer, token check and operations are required")
	}
	if c.Server == nil {
		for name, op := range c.Operations {
			if op.Served {
				return nil, errors.New("httpapi: nothing implements " + name)
			}
		}
	}
	h := &handler{Config: c, issuer: strings.TrimSuffix(c.Issuer, "/"), router: chi.NewRouter()}
	h.router.NotFound(h.notFound)
	h.router.MethodNotAllowed(h.notFound)
	badRequest := func(w http.ResponseWriter, r *http.Request, err error) {
		h.writeError(w, r, &Error{Status: http.StatusBadRequest, Code: "invalid_request", Title: "The request is not valid", Detail: err.Error()})
	}
	strict := apigen.NewStrictHandlerWithOptions(c.Server, nil, apigen.StrictHTTPServerOptions{
		RequestErrorHandlerFunc: badRequest, ResponseErrorHandlerFunc: h.writeError,
	})
	// With: the check runs once chi has matched the route, and before the
	// generated code reads its parameters.
	apigen.HandlerWithOptions(strict, apigen.ChiServerOptions{BaseRouter: h.router.With(h.authorize), ErrorHandlerFunc: badRequest})
	return h, nil
}

// ServeHTTP routes the request and leaves the matched pattern in r, which
// names the route in metrics and traces.
func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rctx := chi.NewRouteContext()
	h.router.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rctx)))
	if p := rctx.RoutePattern(); p != "" {
		r.Pattern = r.Method + " " + p
	}
}

func (h *handler) notFound(w http.ResponseWriter, r *http.Request) { h.writeError(w, r, ErrNotFound) }

type callerKey struct{}

// CallerFrom is the caller of an authorized request.
func CallerFrom(ctx context.Context) (oidcprovider.ServiceCaller, bool) {
	c, ok := ctx.Value(callerKey{}).(oidcprovider.ServiceCaller)
	return c, ok
}

// InTenant runs fn in a transaction of the caller's Tenant. It is how
// handlers reach Tenant data: the Tenant comes from the verified token and
// cannot be passed in (docs/07 §1), and row-level security hides every other
// Tenant's rows.
func InTenant(ctx context.Context, pool *db.Pool, fn func(pgx.Tx) error) error {
	c, ok := CallerFrom(ctx)
	if !ok {
		return errors.New("httpapi: no caller in the context")
	}
	return pool.InTenantTx(ctx, c.TenantID, fn)
}

// authorize guards one matched route. A route the contract does not know is
// not served.
func (h *handler) authorize(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		op := h.Operations[r.Method+" "+chi.RouteContext(r.Context()).RoutePattern()]
		if !op.Served {
			h.notFound(w, r)
			return
		}
		raw := bearerToken(r)
		if raw == "" || len(op.Scopes) == 0 {
			h.unauthenticated(w, r, `Bearer realm="iam"`)
			return
		}
		caller, err := h.Verify(r.Context(), raw)
		if errors.Is(err, oidcprovider.ErrTokenRefused) {
			slog.DebugContext(r.Context(), "management token refused", "err", err)
			h.unauthenticated(w, r, `Bearer realm="iam", error="invalid_token"`)
			return
		}
		if err != nil {
			h.writeError(w, r, err)
			return
		}
		if !op.allows(caller.Scopes) {
			h.writeError(w, r, &Error{Status: http.StatusForbidden, Code: "insufficient_scope",
				Title: "The token does not allow this", Detail: op.needs()})
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), callerKey{}, caller)))
	})
}

func (h *handler) unauthenticated(w http.ResponseWriter, r *http.Request, challenge string) {
	w.Header().Set("WWW-Authenticate", challenge)
	h.writeError(w, r, &Error{Status: http.StatusUnauthorized, Code: "unauthenticated", Title: "Authentication is required"})
}

// bearerToken reads the Authorization header, the only place the API takes
// a token from.
func bearerToken(r *http.Request) string {
	scheme, value, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return strings.TrimSpace(value)
}
