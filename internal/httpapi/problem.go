package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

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
	// Errors are the invalid parts of the request. They never repeat a value.
	Errors []apigen.FieldError
	// RetryAfter is sent with a 429, if set.
	RetryAfter time.Duration
}

func (e *Error) Error() string { return "httpapi: " + e.Code }

// ErrNotFound answers for what does not exist and for what belongs to
// another Tenant alike (docs/07 §1).
var ErrNotFound = &Error{Status: http.StatusNotFound, Code: "not_found", Title: "Not found"}

// pointerEscape escapes a member name in a JSON Pointer (RFC 6901).
var pointerEscape = strings.NewReplacer("~", "~0", "/", "~1")

func fieldError(pointer, code, detail string) apigen.FieldError {
	return apigen.FieldError{Pointer: &pointer, Code: code, Detail: detail}
}

// invalid is validation_failed for these parts of the body.
func invalid(errs ...apigen.FieldError) *Error {
	return &Error{Status: http.StatusUnprocessableEntity, Code: "validation_failed", Title: "The request has values that are not acceptable", Errors: errs}
}

// fieldErrors collects the faults of a body.
type fieldErrors []apigen.FieldError

func (f *fieldErrors) add(pointer, code, detail string) {
	*f = append(*f, fieldError(pointer, code, detail))
}

func (f fieldErrors) err() error {
	if len(f) == 0 {
		return nil
	}
	return invalid(f...)
}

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
	if len(e.Errors) > 0 {
		p.Errors = &e.Errors
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("Cache-Control", "no-store")
	if e.RetryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(e.RetryAfter.Seconds()))))
	}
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
