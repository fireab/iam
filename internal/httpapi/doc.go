// Package httpapi implements the Management API (docs/07-management-api.md).
//
// The contract is api/openapi.yaml. The routes, types and server interface in
// apigen are generated from it (`make generate`); never edit them by hand.
// Change the spec first, regenerate, then implement apigen.StrictServerInterface
// here. An operation that is served gets `x-status: implemented`.
//
// The handler reads the same contract at startup: x-status decides what is
// served, and each operation's security which scopes its token needs
// (Operations). A handler reaches Tenant data through InTenant only.
package httpapi
