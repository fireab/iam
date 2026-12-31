package httpapi

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/fireab/iam/api"
)

// Operation is what the server needs to know about one operation of the
// contract.
type Operation struct {
	// Served: x-status is implemented. A planned operation answers 404.
	Served bool
	// Scopes are the alternatives: a bearer token needs every scope of one
	// of them. None when the operation takes no token: the /me endpoints use
	// the IAM Session cookie, and no token opens those.
	Scopes [][]string
	// Platform: it takes a session of the Platform console, no token opens it,
	// and it needs a reason.
	Platform bool
	// Accepts are the content types of its body; none when it takes no body.
	Accepts []string
}

// Operations are the operations under /api/v1, by method and path pattern
// ("GET /api/v1/members/{mem}").
type Operations map[string]Operation

const (
	pathPrefix     = "/api/v1/"
	platformPrefix = pathPrefix + "platform/"
)

var httpMethods = []string{"get", "post", "put", "patch", "delete"}

// ContractOperations reads the operations from api/openapi.yaml.
func ContractOperations() (Operations, error) { return parseOperations(api.OpenAPI) }

// parseOperations refuses a contract whose security it cannot enforce, so
// an operation is never served with weaker checks than documented.
func parseOperations(spec []byte) (Operations, error) {
	var doc struct {
		Paths map[string]map[string]yaml.Node `yaml:"paths"`
	}
	if err := yaml.Unmarshal(spec, &doc); err != nil {
		return nil, fmt.Errorf("httpapi: read the contract: %w", err)
	}
	ops := Operations{}
	for path, item := range doc.Paths {
		if !strings.HasPrefix(path, pathPrefix) {
			continue
		}
		for _, m := range httpMethods {
			node, ok := item[m]
			if !ok {
				continue
			}
			key := strings.ToUpper(m) + " " + path
			var op struct {
				Status   string                `yaml:"x-status"`
				Security []map[string][]string `yaml:"security"`
				Body     struct {
					Content map[string]yaml.Node `yaml:"content"`
				} `yaml:"requestBody"`
			}
			if err := node.Decode(&op); err != nil {
				return nil, fmt.Errorf("httpapi: %s: %w", key, err)
			}
			scopes, err := tokenScopes(op.Security)
			platform := strings.HasPrefix(path, platformPrefix)
			if err == nil && platform != usesConsole(op.Security) {
				err = errors.New("platformSession is for " + platformPrefix + " and only that")
			}
			if err != nil {
				return nil, fmt.Errorf("httpapi: %s: %w", key, err)
			}
			ops[key] = Operation{Served: op.Status == "implemented", Scopes: scopes, Platform: platform, Accepts: slices.Sorted(maps.Keys(op.Body.Content))}
		}
	}
	if len(ops) == 0 {
		return nil, errors.New("httpapi: the contract has no operation under " + pathPrefix)
	}
	return ops, nil
}

// tokenScopes returns the scopes of an operation's managementToken
// requirements, one of which must hold, nil when it uses a session cookie.
func tokenScopes(security []map[string][]string) ([][]string, error) {
	if usesConsole(security) {
		return nil, nil
	}
	if len(security) == 1 {
		if _, cookie := security[0]["sessionCookie"]; cookie {
			if _, token := security[0]["managementToken"]; !token {
				return nil, nil
			}
		}
	}
	var out [][]string
	for _, req := range security {
		scopes := req["managementToken"]
		if len(req) != 1 || len(scopes) == 0 {
			return nil, errors.New("security is neither managementToken with scopes nor a sessionCookie")
		}
		out = append(out, scopes)
	}
	if len(out) == 0 {
		return nil, errors.New("no security requirement")
	}
	return out, nil
}

// usesConsole reports whether a session of the Platform console is all that
// opens an operation.
func usesConsole(security []map[string][]string) bool {
	if len(security) != 1 || security[0]["managementToken"] != nil || security[0]["sessionCookie"] != nil {
		return false
	}
	return len(security[0]["platformSession"]) > 0
}

// forAccount reports whether the operation is for the signed-in Account.
func (o Operation) forAccount() bool { return len(o.Scopes) == 0 && !o.Platform }

// allows reports whether a token with these scopes may call the operation.
func (o Operation) allows(granted []string) bool {
	return slices.ContainsFunc(o.Scopes, func(all []string) bool {
		return !slices.ContainsFunc(all, func(s string) bool { return !slices.Contains(granted, s) })
	})
}

// needs words the scopes for a developer.
func (o Operation) needs() string {
	var alternatives []string
	for _, all := range o.Scopes {
		alternatives = append(alternatives, strings.Join(all, " and "))
	}
	return "Required scope: " + strings.Join(alternatives, ", or ")
}
