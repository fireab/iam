// Package api holds the API contracts. The Management API reads its own at
// startup: which operations are served and which scopes each needs.
package api

import _ "embed"

// OpenAPI is openapi.yaml, the contract of the Management API.
//
//go:embed openapi.yaml
var OpenAPI []byte
