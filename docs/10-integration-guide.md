# 10: Integration Guide

How applications and APIs connect to the IAM.

## 1. Registering a Client

| You are building | Client type | Owner | Grant |
|---|---|---|---|
| Server-rendered web app | `confidential` | Tenant (or Platform for shared products) | Code + PKCE, `private_key_jwt` |
| SPA (React, etc.) | `public` | Tenant / Platform | Code + PKCE (prefer a backend-for-frontend that holds the tokens) |
| Mobile app | `public` | Tenant / Platform | Code + PKCE via system browser (AppAuth), claimed HTTPS or custom-scheme redirect |
| Backend job / integration | `service` | Tenant | `client_credentials` |
| An API | resource (has `audience`) | Tenant / Platform | none; it declares Permissions and Roles |

Required settings: exact redirect URIs, post-logout redirect URIs, `backchannel_logout_uri` (recommended), allowed scopes, Claim Mapping, and whether introspection is needed.

**Calling the Management API** (backend job): register a `service` Client with the `api_scopes` it needs, then ask for a token with the scopes of the job at hand. Reuse it until it expires. A new assertion is needed for every token request, because each `jti` works once.

```
POST /oauth/token
grant_type=client_credentials
scope=users:create
client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer
client_assertion=<JWT: iss = sub = client_id, aud = the token endpoint or the issuer, exp at most 5 minutes ahead, a new jti>
```

## 2. Resource-server contract (MUST)

The normative contract is **[13: Resource-Server Contract](13-resource-server-contract.md)** (version 1.0). In short, every API that accepts IAM tokens must:

1. **Discover and cache keys** from `/.well-known/openid-configuration` → `jwks_uri`; refetch on an unknown `kid` at most once per minute; keep the old keys if a refetch fails.
2. **Verify the signature** with `alg ∈ {ES256, RS256}` only, a key whose type fits the `alg`, and no key taken from the token (`jku`, `jwk`, `x5u`, `x5c`). Reject `none` and HS*.
3. **Verify the claims:** `iss` exactly, `aud` contains this API's audience (today the `client_id` it is registered under), `exp`/`nbf` with at most 60 s skew, `typ` = `at+jwt`, a non-empty `sub`.
4. **Verify the Tenant:** `tenant_id` (`ten_<uuid>`) must exist and equal the Tenant that owns the requested data, taken from the service's own data or routing. Never trust a Tenant ID from a header, path or body without comparing it to the token. A mismatch is `403`; a foreign object is `404`.
5. **Authorize** with `permissions` (exact match; the Client needs the `roles` scope) or `roles` for this audience; check `acr` for steps that need a stronger login.
6. **Optionally** introspect (`/oauth/introspect`) when a Client needs immediate revocation; an error is never a yes; no cache.
7. Never log tokens. Never forward a user's token to a different audience.

Applications that keep their own login session also verify the ID token (including `tenant_id`) and implement **back-channel logout**; services that receive webhooks verify the signature, the 5-minute window and dedupe on the event ID. Details, error responses (RFC 6750) and the versioning policy are in doc 13.

**Test vectors.** `sdk/testvectors/v1/vectors.json` is a fixed set of good and bad tokens with the expected result of each ([README](../sdk/testvectors/v1/README.md)). Every implementation (the Go middleware, each recipe, the conformance CLI) passes all of them in its own CI; passing them is what "follows the contract" means.

## 3. Go middleware (`sdk/go/iammw`)

A module of its own (`github.com/fireab/iam/sdk/go`, one dependency, Go 1.24), tagged `sdk/go/vX.Y.Z`. It implements the contract and passes all of its test vectors; see [sdk/go/README.md](../sdk/go/README.md) and the runnable chi service in `examples/chiapi`.

```go
v, err := iammw.New(ctx, iammw.Config{
    Issuer:   "https://iam.example.com",
    Audience: "inventory-web", // the client_id the API is registered under
    // The Tenant that owns the data of the request: from the route, or from the object.
    TenantOf: func(r *http.Request) (string, error) { return chi.URLParam(r, "tenant"), nil },
})

r := chi.NewRouter()
r.Route("/t/{tenant}", func(r chi.Router) {
    r.Use(v.Authenticate) // verifies the token and that its tenant_id is the route's; puts the Principal in the context
    r.With(v.RequirePermission("inventory:write")).Post("/items", createItem)
})

func createItem(w http.ResponseWriter, r *http.Request) {
    p := iammw.PrincipalFrom(r.Context()) // AccountID, TenantID, Roles, Permissions, AMR, ACR, ClientID, SessionID
    ...
}
```

It also provides `Require(iammw.Need{Permission, Role, ACR})` (answers in the contract's order), an optional introspection mode (`Config.Introspection`), `BackchannelLogout` (the handler of a `backchannel_logout_uri`), and `VerifyWebhook(secret, r)` with a `Deduper`. Test tokens for unit tests without an IAM come from `sdk/go/iamtest` (`iamtest.NewIssuer(t)`, `iss.Token(...)`, `iss.Bad(...)` for every negative case of the shared vectors; see the SDK README).

## 4. Other stacks (recipes)

| Stack | Library |
|---|---|
| Node / NestJS | `jose` (`createRemoteJWKSet`, `jwtVerify`) + a guard that checks `tenant_id` and permissions; `openid-client` for login |
| Python (FastAPI) | `PyJWT[crypto]` with `PyJWKClient`, or `authlib` |
| Java (Spring) | Spring Security `oauth2ResourceServer().jwt()` + a custom `tenant_id` validator |
| .NET | `Microsoft.AspNetCore.Authentication.JwtBearer` + a tenant check policy |
| Mobile | AppAuth (iOS/Android) |

Each recipe ships with the same test vectors as the Go middleware (`sdk/testvectors/v1`).

## 5. Conformance CLI (`iam-conformance`)

```
iam-conformance check --target https://inventory.dev.example.com/t/{tenant}/items \
  --issuer https://iam.dev.example.com --audience https://inventory.example.com \
  --tenant ten_A --foreign-tenant ten_B --client-id ci-tester --key ./ci.key
```

It sends good and bad tokens and fails if the service accepts any of: wrong `aud`, wrong `iss`, expired token, `alg: none`, HS256 signed with the public key, unknown `kid`, missing `tenant_id`, foreign `tenant_id`, or missing permission. Run it in every service's CI.

## 6. Webhooks (receiver)

1. Verify `X-IAM-Signature` = `v1=hex(HMAC_SHA256(secret, timestamp + "." + raw_body))` with a constant-time comparison. The secret is the whole text you were shown, `whsec_` included.
2. Reject a timestamp more than 5 minutes off.
3. Deduplicate on `X-IAM-Event-Id` (delivery is at least once).
4. Respond `2xx` within 10 seconds and process asynchronously. Events can arrive out of order.
