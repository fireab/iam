// Package iammw is the Go implementation of the IAM resource-server contract
// (docs/13-resource-server-contract.md, version 1.0): one middleware that
// makes an API accept the IAM's access tokens correctly.
//
// A service adds [Verifier.Authenticate] and, per endpoint,
// [Verifier.RequirePermission] (or [Verifier.Require]). Authenticate checks
// the token as the contract demands (signature with the issuer's published
// keys, typ, iss, aud, exp and nbf with at most 60 s skew, a well formed
// tenant_id), then compares the token's Tenant with the Tenant that owns the
// data of the request, which the service supplies through [Config.TenantOf].
// That comparison is the one that keeps Tenants apart: a token of another
// Tenant never reaches the handler.
//
//	v, err := iammw.New(ctx, iammw.Config{
//	    Issuer:   "https://iam.example.com",
//	    Audience: "inventory-web", // the client_id the API is registered under
//	    TenantOf: func(r *http.Request) (string, error) {
//	        return r.PathValue("tenant"), nil // ten_<uuid>, from the route or the data
//	    },
//	})
//	mux.Handle("POST /t/{tenant}/items", v.Authenticate(
//	    v.RequirePermission("inventory:write")(http.HandlerFunc(createItem))))
//
//	func createItem(w http.ResponseWriter, r *http.Request) {
//	    p := iammw.PrincipalFrom(r.Context()) // never nil behind Authenticate
//	    ...
//	}
//
// Authenticate has the shape func(http.Handler) http.Handler, so it works as
// it is with net/http and with chi (r.Use(v.Authenticate)).
//
// # Failures
//
// Responses follow RFC 6750: 401 with WWW-Authenticate: Bearer error="invalid_token"
// for any token problem, 403 insufficient_scope for another Tenant or a
// missing Permission, 401 insufficient_user_authentication (RFC 9470) for too
// weak a login, 503 when the keys or the introspection answer cannot be
// obtained (a request is never accepted because a check could not be made).
// Tokens are never logged; the optional logger sees only the reason and the
// token ID.
//
// # Keys
//
// The verifier reads the issuer's discovery document and JWKS, keeps them in
// memory, honours the cache lifetime the IAM sends (within one minute and one
// hour), refetches at most once a minute when a token names an unknown kid,
// and keeps the keys it holds when a refetch fails.
//
// # Other pieces of the contract
//
// [Verifier.Introspect] mode (Config.Introspection) for immediate
// revocation, [Verifier.BackchannelLogout] for applications with their own
// sessions, and [VerifyWebhook] for webhook receivers.
//
// Everything here is tested with the shared vectors in sdk/testvectors/v1.
package iammw
