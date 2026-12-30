# iammw: Go middleware for the IAM resource-server contract

Makes an API accept the IAM's access tokens correctly, with one middleware. It implements the [Resource-Server Contract 1.0](../../docs/13-resource-server-contract.md) and passes all of its [shared test vectors](../testvectors/v1/README.md).

```
go get github.com/fireab/iam/sdk/go@v0.1.0
```

The module has one dependency, [go-jose v4](https://github.com/go-jose/go-jose). It needs Go 1.24 (the minimum go-jose v4.1.9 sets). (Until the repository is hosted, `replace github.com/fireab/iam/sdk/go => <path>/sdk/go` in your `go.mod` does the same.)

## Use

```go
v, err := iammw.New(ctx, iammw.Config{
    Issuer:   "https://iam.example.com",
    Audience: "inventory-web", // the client_id your API is registered under
    TenantOf: func(r *http.Request) (string, error) {
        return r.PathValue("tenant"), nil // ten_<uuid>: from your route or your data
    },
})
if err != nil { log.Fatal(err) }

mux := http.NewServeMux()
mux.Handle("GET /t/{tenant}/items",  v.Authenticate(v.RequirePermission("inventory:read")(list)))
mux.Handle("POST /t/{tenant}/items", v.Authenticate(v.RequirePermission("inventory:write")(create)))

func create(w http.ResponseWriter, r *http.Request) {
    p := iammw.PrincipalFrom(r.Context()) // AccountID, TenantID, Roles, Permissions, AMR, ACR, ClientID, SessionID ...
    // every query below is for p.TenantID
}
```

With chi: `r.Use(v.Authenticate)` and `r.With(v.RequirePermission("inventory:write")).Post(...)`. A runnable chi service is in [`examples/chiapi`](../../examples/chiapi).

## What `Authenticate` does

For every request, in the order the contract fixes:

1. Takes the token from `Authorization: Bearer` only.
2. Checks it: three parts, `typ: at+jwt`, `alg` ES256 or RS256 only, `kid`, no `jku`/`jwk`/`x5u`/`x5c`/`crit`, a key that fits the algorithm, the signature, `iss`, `aud`, `exp` and `nbf` with at most 60 s skew, `sub`, and a well formed `tenant_id`.
3. Compares the token's `tenant_id` with `TenantOf(r)`, the Tenant that owns the data of the request. **This is what keeps Tenants apart.** A mismatch is `403`; return `iammw.ErrNotFound` from `TenantOf` for an object of another Tenant and the answer is `404`, the same as for a missing one.
4. Puts the `Principal` in the request context.

`RequirePermission`, `RequireRole` and `RequireACR` (or all at once with `Require(iammw.Need{...})`) decide next: Permission and Role (`403`) before the strength of the login (`401 insufficient_user_authentication`, RFC 9470).

Responses follow RFC 6750. A token is never logged. If the keys or the introspection answer cannot be had, the answer is `503`: a request is never accepted because a check could not be made.

## Keys

The verifier reads `{issuer}/.well-known/openid-configuration` and the JWKS, keeps them in memory for the cache lifetime the IAM sends (between one minute and one hour), and refetches at most once a minute when a token names an unknown `kid`. If a refetch fails it keeps the keys it holds. If the IAM is down when your service starts, `New` still returns and requests get `503` until the keys arrive. `Ready()` is there for a readiness probe. For tests or a closed network, pass the keys in `Config.JWKS`.

## Optional parts

- **Introspection** (`Config.Introspection`): for an API that needs revocation to act at once. Every token is also put to the IAM; `active: false` is `401`, and any failure of the call is `503`. Never cached. The Client needs `introspection_enabled`.
- **Back-channel logout** (`v.BackchannelLogout`): the handler for an application's `backchannel_logout_uri`.
- **Webhooks** (`iammw.VerifyWebhook(secret, r)`): signature, 5-minute window; deduplicate on the event ID with `iammw.Deduper` or your own store.

## Testing your service: `iamtest`

`github.com/fireab/iam/sdk/go/iamtest` tests authorization logic without a running IAM, on localhost only:

```go
iss := iamtest.NewIssuer(t)                                  // a localhost "IAM": discovery, keys, introspection
v := iss.Verifier(t, iammw.Config{TenantOf: tenantFromPath}) // the middleware, pointed at it
h := v.Authenticate(v.RequirePermission("inventory:write")(handler))

req.Header.Set("Authorization", "Bearer "+iss.Token(iamtest.WithPermissions("inventory:write")))
```

- `iss.Token(opts...)`: a good token; options set the Tenant, Permissions, Roles, acr, lifetime or any claim.
- `iss.Bad(iamtest.AlgNone)` and 44 more (`iamtest.All()`): a token with exactly one defect, named like the negative cases of the shared vectors. `d.Expect()` is the answer the contract requires.
- `iss.Rotate()`, `iss.SetDown(true)`, `iss.Revoke(jti)`: key rotation, an IAM outage and revocation (with introspection mode).
- `iamtest.SignedWebhook` / `BadWebhook`, `iss.LogoutToken` / `BadLogoutToken`: deliveries for webhook and logout receivers.

`iamtest.NewMinter()` is the same without a server, for tokens only. To test a service you cannot change from outside, the `iam-conformance` CLI (ticket 123ru7v3cjc, in preparation) is built on this package. Test code only: never import it from production code.

## Cost

With the keys in memory, one token costs about 90 µs (an ES256 signature check dominates) and about 180 allocations; the whole middleware about 94 µs on a 2020s laptop core. Run `go test -bench . ./iammw` for your machine. Keys are never fetched on the request path unless a token names an unknown `kid`.

## Tests

`go test -race ./...` runs the unit tests and all 72 shared vectors against the middleware. The repository's integration test (`internal/web/iammw_test.go`) runs tokens issued by the real IAM through it, including revocation with introspection.

## Versioning

Semantic versioning, tagged as `sdk/go/vX.Y.Z` (a Go sub-module tag). `0.x` while the contract awaits its sign-off; the API follows the contract's version: a contract minor version adds, a major one may break.
