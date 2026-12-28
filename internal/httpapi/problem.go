package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"go.opentelemetry.io/otel/trace"

	"github.com/fireab/iam/internal/httpapi/apigen"
)

// Error is a refusal a handler returns; it is answered as an RFC 9457
// problem. Any other error is logged and answered as internal_error.
type Error struct {
	Status int
	// Code is one of the codes in the contract's Problem table.
	Code   string
	Title  string
	Detail string // for a developer; never internals or another Tenant's data
}

func (e *Error) Error() string { return "httpapi: " + e.Code }

// ErrNotFound answers for what does not exist and for what belongs to
// another Tenant alike (docs/07 §1).
var ErrNotFound = &Error{Status: http.StatusNotFound, Code: "not_found", Title: "Not found"}

// writeError answers with err as a problem. The type is
// <issuer>/errors/<code>.
func (h *handler) writeError(w http.ResponseWriter, r *http.Request, err error) {
	var e *Error
	if !errors.As(err, &e) {
		slog.ErrorContext(r.Context(), "management API failure", "path", r.URL.Path, "err", err)
		e = &Error{Status: http.StatusInternalServerError, Code: "internal_error", Title: "Something went wrong on our side"}
	}
	p := apigen.Problem{Type: h.issuer + "/errors/" + e.Code, Title: e.Title, Status: e.Status, Instance: instance(r.Context())}
	if e.Detail != "" {
		p.Detail = &e.Detail
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(e.Status)
	_ = json.NewEncoder(w).Encode(p)
}

// instance names the request's trace, for support.
func instance(ctx context.Context) *string {
	sc := trace.SpanContextFromContext(ctx)
	if !sc.HasTraceID() {
		return nil
	}
	s := "urn:trace:" + sc.TraceID().String()
	return &s
}
