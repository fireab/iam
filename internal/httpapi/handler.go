package httpapi

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/fireab/iam/internal/account"
	"github.com/fireab/iam/internal/httpapi/apigen"
	"github.com/fireab/iam/internal/oidcprovider"
	"github.com/fireab/iam/internal/platform/db"
	"github.com/fireab/iam/internal/platform/redis"
	"github.com/fireab/iam/internal/session"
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
	// Session returns the browser's IAM Session for the /me operations
	// (session.ErrNotFound: 401), and CSRF checks a write's origin and token.
	// Without them no /me operation can be served.
	Session func(*http.Request) (session.Session, error)
	CSRF    func(r *http.Request, sessionID uuid.UUID) bool
	// Platform returns the session of the Platform console for the /platform
	// operations (platformadmin.ErrNotAdmin: 401), and PlatformCSRF checks a
	// write's origin and token. Without them none can be served.
	Platform     func(*http.Request) (session.Session, error)
	PlatformCSRF func(r *http.Request, sessionID uuid.UUID) bool
	// Idempotency keeps the answers of POSTs; required once one is served.
	Idempotency *Idempotency
	// Limits throttle authenticated callers.
	Limits Limits
}

type handler struct {
	Config
	issuer string
	router chi.Router
}

// NewHandler returns the handler for /api/v1/. Before an operation's
// parameters are read it checks, in this order, that the operation is
// served, the token, the caller's rate limit, and the token's scopes
// (docs/07 §1 and §2).
func NewHandler(c Config) (http.Handler, error) {
	if c.Issuer == "" || c.Verify == nil || len(c.Operations) == 0 {
		return nil, errors.New("httpapi: issuer, token check and operations are required")
	}
	for name, op := range c.Operations {
		if op.Served && c.Server == nil {
			return nil, errors.New("httpapi: nothing implements " + name)
		}
		if op.Served && op.forAccount() && (c.Session == nil || c.CSRF == nil) {
			return nil, errors.New("httpapi: no session check for " + name)
		}
		if op.Served && op.Platform && (c.Platform == nil || c.PlatformCSRF == nil) {
			return nil, errors.New("httpapi: no console session check for " + name)
		}
		if op.Served && c.Idempotency == nil && strings.HasPrefix(name, http.MethodPost) {
			return nil, errors.New("httpapi: no idempotency key store for " + name)
		}
	}
	h := &handler{Config: c, issuer: strings.TrimSuffix(c.Issuer, "/"), router: chi.NewRouter()}
	h.router.NotFound(h.notFound)
	h.router.MethodNotAllowed(h.notFound)
	badBody := func(w http.ResponseWriter, r *http.Request, err error) {
		h.writeError(w, r, badRequest(jsonDetail(err)))
	}
	badParameter := func(w http.ResponseWriter, r *http.Request, err error) {
		var missing *apigen.RequiredHeaderError
		if errors.As(err, &missing) && missing.ParamName == "If-Match" {
			h.writeError(w, r, &Error{Status: http.StatusBadRequest, Code: "if_match_missing", Title: "If-Match is required",
				Detail: "Send the ETag of the version the change is based on"})
			return
		}
		h.writeError(w, r, badRequest(err.Error()))
	}
	strict := apigen.NewStrictHandlerWithOptions(c.Server, []apigen.StrictMiddlewareFunc{strictBody}, apigen.StrictHTTPServerOptions{
		RequestErrorHandlerFunc: badBody, ResponseErrorHandlerFunc: h.writeError,
	})
	// With: these run once chi has matched the route, and before the
	// generated code reads its parameters.
	apigen.HandlerWithOptions(strict, apigen.ChiServerOptions{
		BaseRouter: h.router.With(h.authorize, h.readBody, h.idempotent), ErrorHandlerFunc: badParameter,
	})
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

var errNoCaller = errors.New("httpapi: no caller in the context")

// CallerFrom is the caller of an authorized request.
func CallerFrom(ctx context.Context) (Caller, bool) {
	c, ok := ctx.Value(callerKey{}).(Caller)
	return c, ok
}

// InTenant runs fn in a transaction of the caller's Tenant. It is how
// handlers reach Tenant data: the Tenant comes from the verified token, or for
// a Tenant Admin from the checked Membership, and
// cannot be passed in (docs/07 §1), and row-level security hides every other
// Tenant's rows.
func InTenant(ctx context.Context, pool *db.Pool, fn func(pgx.Tx) error) error {
	c, ok := CallerFrom(ctx)
	if !ok {
		return errNoCaller
	}
	return pool.InTenantTx(ctx, c.TenantID, fn)
}

// operation is the matched route's.
func (h *handler) operation(r *http.Request) Operation {
	return h.Operations[r.Method+" "+chi.RouteContext(r.Context()).RoutePattern()]
}

// authorize guards one matched route. A route the contract does not know is
// not served.
func (h *handler) authorize(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		op := h.operation(r)
		if !op.Served {
			h.notFound(w, r)
			return
		}
		if op.Platform {
			h.authorizePlatform(next, w, r)
			return
		}
		if op.forAccount() {
			h.authorizeAccount(next, w, r)
			return
		}
		raw := bearerToken(r)
		if raw == "" {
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
		if !h.withinLimit(w, r, redis.RateLimitClient, caller.ID, h.Limits.PerClient) {
			return
		}
		if !op.allows(caller.Scopes) {
			h.writeError(w, r, &Error{Status: http.StatusForbidden, Code: "insufficient_scope",
				Title: "The token does not allow this", Detail: op.needs()})
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), callerKey{}, serviceCaller(caller))))
	})
}

type accountKey struct{}

// AccountCaller is the signed-in Account that calls a /me operation.
type AccountCaller = account.Caller

// AccountFrom is the caller of an authorized /me request.
func AccountFrom(ctx context.Context) (AccountCaller, bool) {
	c, ok := ctx.Value(accountKey{}).(AccountCaller)
	return c, ok
}

// authorizeAccount guards a /me operation: the IAM Session cookie, and for a
// write the CSRF token. A bearer token counts for nothing here.
func (h *handler) authorizeAccount(next http.Handler, w http.ResponseWriter, r *http.Request) {
	sess, err := h.Session(r)
	if errors.Is(err, session.ErrNotFound) {
		h.unauthenticated(w, r, "") // a token would not help
		return
	}
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	if !h.withinLimit(w, r, redis.RateLimitAccount, sess.AccountID, h.Limits.PerAccount) {
		return
	}
	if r.Method != http.MethodGet && !h.CSRF(r, sess.ID) {
		h.writeError(w, r, errCSRF)
		return
	}
	next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), accountKey{}, account.CallerOf(r, sess))))
}

var errCSRF = &Error{Status: http.StatusForbidden, Code: "csrf_invalid", Title: "The CSRF token is missing or wrong",
	Detail: "Send the page's token in X-CSRF-Token, from a page of the IAM"}

func (h *handler) unauthenticated(w http.ResponseWriter, r *http.Request, challenge string) {
	if challenge != "" {
		w.Header().Set("WWW-Authenticate", challenge)
	}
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
