package spectest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// problem reads an error. TestProblemMatchesSpec keeps it in step with the
// schemas Problem and FieldError in api/openapi.yaml.
type problem struct {
	Type     string  `json:"type"`
	Title    string  `json:"title"`
	Status   int     `json:"status"`
	Detail   *string `json:"detail"`
	Instance *string `json:"instance"`
	Errors   []struct {
		Pointer   *string `json:"pointer"`
		Parameter *string `json:"parameter"`
		Code      string  `json:"code"`
		Detail    string  `json:"detail"`
	} `json:"errors"`
}

var (
	problemType  = regexp.MustCompile(`^https://[^/]+/errors/([a-z][a-z0-9_]*)$`)
	problemCodes = regexp.MustCompile("(?m)^\\| ([0-9]{3}) \\| `([a-z_]+)` \\|")
)

// CheckAnswers passes requests on to the Management API h and reports every
// answer that breaks the contract in file: a status the operation does not
// document, rate limit headers that differ from what it documents, or an error that
// is not a Problem with a known code of that status. h must leave the
// matched route in the request's Pattern.
func CheckAnswers(t testing.TB, file string, h http.Handler) http.Handler {
	t.Helper()
	doc, list := Load(t, file)
	ops := map[string]Operation{}
	for _, op := range list {
		ops[op.Method+" "+op.Path] = op
	}
	components := doc["components"].(Object)
	codes := map[string]bool{}
	for _, m := range problemCodes.FindAllStringSubmatch(components["schemas"].(Object)["Problem"].(Object)["description"].(string), -1) {
		codes[m[1]+" "+m[2]] = true
	}
	if len(codes) < 20 {
		t.Fatalf("%s: read only %d error codes", file, len(codes))
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code >= 400 {
			if err := checkProblem(rec, codes); err != nil {
				t.Errorf("%s %s = %d %s: %v", r.Method, r.URL.Path, rec.Code, rec.Body, err)
			}
		}
		if op, ok := ops[r.Pattern]; ok {
			if err := checkDocumented(op, components, rec); err != nil {
				t.Errorf("%s = %d %s: %v", r.Pattern, rec.Code, rec.Body, err)
			}
		}
		for k, v := range rec.Header() {
			w.Header()[k] = v
		}
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
	})
}

func checkProblem(rec *httptest.ResponseRecorder, codes map[string]bool) error {
	if ct := rec.Header().Get("Content-Type"); ct != "application/problem+json" {
		return fmt.Errorf("content type %q", ct)
	}
	var p problem
	d := json.NewDecoder(bytes.NewReader(rec.Body.Bytes()))
	d.DisallowUnknownFields()
	if err := d.Decode(&p); err != nil {
		return err
	}
	m := problemType.FindStringSubmatch(p.Type)
	switch {
	case m == nil:
		return fmt.Errorf("type %q", p.Type)
	case p.Status != rec.Code || p.Title == "":
		return errors.New("status or title is wrong")
	case !codes[strconv.Itoa(rec.Code)+" "+m[1]]:
		return fmt.Errorf("%d %s is not in the table of Problem", rec.Code, m[1])
	case rec.Code == http.StatusTooManyRequests && rec.Header().Get("Retry-After") == "":
		return errors.New("no Retry-After")
	}
	for _, e := range p.Errors {
		if e.Code == "" || e.Detail == "" || (e.Pointer == nil) == (e.Parameter == nil) {
			return fmt.Errorf("errors entry %+v", e)
		}
	}
	return nil
}

func checkDocumented(op Operation, components Object, rec *httptest.ResponseRecorder) error {
	res, _ := op.Object["responses"].(Object)[strconv.Itoa(rec.Code)].(Object)
	if res == nil {
		return errors.New("the operation does not document this status")
	}
	if ref, ok := res["$ref"].(string); ok {
		res = components["responses"].(Object)[ref[strings.LastIndex(ref, "/")+1:]].(Object)
	}
	documented, _ := res["headers"].(Object)
	if rec.Code == http.StatusInternalServerError && rec.Header().Get("RateLimit-Limit") == "" {
		return nil // it can fail before the caller is known
	}
	names := []string{"RateLimit-Limit", "RateLimit-Remaining", "RateLimit-Reset"}
	if slices.ContainsFunc(names, func(n string) bool { return (documented[n] != nil) != (rec.Header().Get(n) != "") }) {
		return fmt.Errorf("rate limit headers differ from the contract: %v", rec.Header())
	}
	return nil
}
