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

Every API that accepts IAM tokens must do all of the following:

1. **Discover and cache keys:** read `/.well-known/openid-configuration` → `jwks_uri`. Cache the JWKS. On an unknown `kid`, refetch at most once per minute.
2. **Verify the signature** with `alg ∈ {ES256, RS256}` only. Reject `none` and HS*.
3. **Verify claims:** `iss` = issuer exactly, `aud` contains this API's audience, `exp`/`nbf` with ≤ 60 s skew, `typ` = `at+jwt`.
4. **Verify the Tenant:** `tenant_id` must exist and must equal the Tenant that owns the requested data. Never trust a Tenant ID from a header, path or body without checking it against the token.
5. **Authorize** with `permissions` (preferred) or `roles` for this audience.
6. **Optionally** call `/oauth/introspect` if this Client is configured for immediate revocation (confidential Clients, opt-in). Refuse the request unless the answer is `200` with `active: true`: an error is not a yes. Do not cache the answer.
7. Never log tokens. Never forward a user's token to a different audience; get a token for that audience instead.

Applications that keep their own login session must also:
- verify the ID token (`iss`, `aud` = client_id, `nonce`, signature, `tenant_id`)
- implement **back-channel logout**: verify the `logout_token` and end local sessions with that `sid`

## 3. Go middleware (`sdk/go/iammw`)

```go
v, _ := iammw.New(ctx, iammw.Config{
    Issuer:   "https://iam.example.com",
    Audience: "https://inventory.example.com",
    // Resolves which Tenant the request's data belongs to (e.g. from path or DB lookup).
    TenantOf: func(r *http.Request) (string, error) { return chi.URLParam(r, "tenantID"), nil },
})

r := chi.NewRouter()
r.Use(v.Authenticate) // verifies the token + tenant_id; puts Principal in context
r.With(v.RequirePermission("inventory:write")).Post("/t/{tenantID}/items", createItem)

func createItem(w http.ResponseWriter, r *http.Request) {
    p := iammw.PrincipalFrom(r.Context()) // AccountID, TenantID, Roles, Permissions, AMR, ClientID
    ...
}
```

The middleware also provides: `RequireACR("urn:iam:acr:mfa")`, a webhook verifier `iammw.VerifyWebhook(secret, r)`, a back-channel logout handler, and `iamtest.Issue(...)` for minting test tokens in unit tests without a running IAM.

## 4. Other stacks (recipes)

| Stack | Library |
|---|---|
| Node / NestJS | `jose` (`createRemoteJWKSet`, `jwtVerify`) + a guard that checks `tenant_id` and permissions; `openid-client` for login |
| Python (FastAPI) | `PyJWT[crypto]` with `PyJWKClient`, or `authlib` |
| Java (Spring) | Spring Security `oauth2ResourceServer().jwt()` + a custom `tenant_id` validator |
| .NET | `Microsoft.AspNetCore.Authentication.JwtBearer` + a tenant check policy |
| Mobile | AppAuth (iOS/Android) |

Each recipe ships with the same test vectors as the Go middleware.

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
