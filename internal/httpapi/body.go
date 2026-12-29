package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"reflect"
	"slices"
	"strings"

	"github.com/fireab/iam/internal/httpapi/apigen"
)

// maxBody bounds a request body.
const maxBody = 1 << 20

type bodyKey struct{}

// readBody reads the whole body, bounded, before anything decodes it, and
// refuses a content type the operation does not take.
func (h *handler) readBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
		var tooLarge *http.MaxBytesError
		switch {
		case errors.As(err, &tooLarge):
			h.writeError(w, r, &Error{Status: http.StatusRequestEntityTooLarge, Code: "payload_too_large", Title: "The body is too large"})
			return
		case err != nil:
			h.writeError(w, r, badRequest("The body could not be read"))
			return
		}
		if accepts := h.operation(r).Accepts; len(accepts) > 0 {
			mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil || !slices.Contains(accepts, mt) {
				h.writeError(w, r, &Error{Status: http.StatusUnsupportedMediaType, Code: "unsupported_media_type",
					Title: "The content type is not supported", Detail: "Send " + strings.Join(accepts, " or ")})
				return
			}
		}
		r = r.WithContext(context.WithValue(r.Context(), bodyKey{}, raw))
		r.Body = io.NopCloser(bytes.NewReader(raw))
		next.ServeHTTP(w, r)
	})
}

// strictBody decodes a JSON body again, strictly: the generated code ignores
// members the contract does not have and what follows the document, and
// rounds long numbers. An unknown member is refused, never ignored, so
// tenant_id in a request cannot seem to work (docs/07 §2).
func strictBody(next apigen.StrictHandlerFunc, _ string) apigen.StrictHandlerFunc {
	return func(ctx context.Context, w http.ResponseWriter, r *http.Request, request any) (any, error) {
		raw, _ := ctx.Value(bodyKey{}).([]byte)
		v := reflect.New(reflect.TypeOf(request)).Elem()
		v.Set(reflect.ValueOf(request))
		if body := v.FieldByName("Body"); body.IsValid() && body.Kind() == reflect.Pointer && body.Type().Elem().Kind() == reflect.Struct {
			fresh := reflect.New(body.Type().Elem())
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.DisallowUnknownFields()
			dec.UseNumber()
			if err := dec.Decode(fresh.Interface()); err != nil {
				return nil, badRequest(jsonDetail(err))
			}
			if _, err := dec.Token(); !errors.Is(err, io.EOF) {
				return nil, badRequest("The body holds more than one JSON document")
			}
			body.Set(fresh)
			request = v.Interface()
		}
		return next(ctx, w, r, request)
	}
}

// hasMember reports whether the body gives a member a value. The generated
// types read a required one that was left out as its zero value.
func hasMember(ctx context.Context, name string) bool {
	raw, _ := ctx.Value(bodyKey{}).([]byte)
	var doc map[string]json.RawMessage
	return json.Unmarshal(raw, &doc) == nil && doc[name] != nil && string(doc[name]) != "null"
}

func badRequest(detail string) *Error {
	return &Error{Status: http.StatusBadRequest, Code: "invalid_request", Title: "The request is not valid", Detail: detail}
}

// jsonDetail words a decoding error without repeating any value of the
// body, which may hold a password.
func jsonDetail(err error) string {
	var wrongType *json.UnmarshalTypeError
	if errors.As(err, &wrongType) {
		return fmt.Sprintf("The member %q has the wrong type", wrongType.Field)
	}
	if _, name, ok := strings.Cut(err.Error(), "json: unknown field "); ok {
		return "The body has an unknown member " + name
	}
	return "The body is not valid JSON"
}
