// Package isolation holds the cross-tenant isolation suite (docs/05 §3,
// docs/08, the M2 exit criterion) and the harness later layers use to add
// their cases. The database layer is in this package's tests; the token
// layer is in internal/web (TestIsolation*), where the HTTP test helpers
// live. See README.md for how to add a case for a new table or endpoint.
package isolation
