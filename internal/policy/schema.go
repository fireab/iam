package policy

import _ "embed"

// The published JSON Schemas of the policy documents (version 1). The
// Management API's OpenAPI spec (M5) refers to them; Decode and Validate*
// enforce the same rules, and TestSchemaMatchesCode keeps the two in step.
var (
	//go:embed schema/tenant-policy.v1.json
	TenantSchema []byte
	//go:embed schema/client-policy.v1.json
	ClientSchema []byte
)
