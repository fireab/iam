// Package spectest reads the OpenAPI specs in api/ for the tests that keep
// them and the code in step.
package spectest

import (
	"os"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// Object is a YAML mapping.
type Object = map[string]any

// Operation is one documented operation.
type Operation struct {
	Method string // upper case
	Path   string
	Object // the operation as written
}

var methods = []string{"get", "post", "put", "patch", "delete"}

// Load reads an OpenAPI file and lists its operations, sorted by path.
func Load(t testing.TB, file string) (Object, []Operation) {
	t.Helper()
	b, err := os.ReadFile(file) // #nosec G304 -- the calling test names a spec of this repository
	if err != nil {
		t.Fatal(err)
	}
	var doc Object
	if err := yaml.Unmarshal(b, &doc); err != nil {
		t.Fatalf("%s: %v", file, err)
	}
	var ops []Operation
	for path, item := range doc["paths"].(Object) {
		for _, m := range methods {
			if op, ok := item.(Object)[m].(Object); ok {
				ops = append(ops, Operation{Method: strings.ToUpper(m), Path: path, Object: op})
			}
		}
	}
	if len(ops) == 0 {
		t.Fatalf("%s documents no operation", file)
	}
	slices.SortFunc(ops, func(a, b Operation) int {
		return strings.Compare(a.Path+" "+a.Method, b.Path+" "+b.Method)
	})
	return doc, ops
}
