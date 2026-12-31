# 13: Resource-Server Contract

**Version 1.0** (2026-12-30), awaiting sign-off (see Status). Normative once signed off. The words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

This is the one contract every API that accepts tokens from the IAM follows. The Go middleware (`sdk/go/iammw`), the recipes for other stacks and the `iam-conformance` CLI are all built to it, and all of them are tested with the same [test vectors](../sdk/testvectors/v1/README.md). [10: Integration Guide](10-integration-guide.md) says how to use it; this document says what it requires.

**Why it is strict.** One issuer serves every Tenant (ADR 0003), so the IAM cannot keep Tenants apart on its own: the `tenant_id` in the token only protects data if every service checks it. A service that skips that one check leaks across Tenants however secure the IAM is (docs/08 §7).

**Status.** Written from what the IAM issues after M1–M5: the token matrix (`internal/web/token_matrix_test.go`) asserts every claim below, and the Go middleware's integration test (123ru7v3cj9) runs a token issued by the real IAM through the rules. Still open before the first pilot: sign-off by the IAM team and one consuming team, and a check against a real token from staging once staging exists. Until then the contract is 1.0 in content but not yet final: a change found in review is made in place and listed in the changelog, without a new version number.

## 1. Who must follow it

Every service that accepts an access token issued by the IAM: an API, a backend-for-frontend, a Tenant's own service. Not covered: the IAM's own endpoints, and Service Client tokens, which are for the Management API only (§2.3).

An application that also keeps its own login session (it receives ID tokens) MUST additionally follow §8. A service that receives webhooks MUST follow §9.

## 2. The access token (frozen shape)

A JWT in compact form (three parts), signed with ES256, `typ: at+jwt` (RFC 9068). Lifetime 5–15 minutes, set by Policy.

### 2.1 Header

| Field | Rule |
|---|---|
| `alg` | `ES256` today. The contract allows `ES256` and `RS256`; nothing else. |
| `typ` | `at+jwt`, compared exactly and in lowercase. Any other value is rejected: `JWT` (an ID token), none, `AT+JWT`, and the longer `application/at+jwt` that RFC 9068 allows, which the IAM never issues. |
| `kid` | Required. Names the key in the JWKS. |

### 2.2 Claims

| Claim | Type | Present | Meaning and rules |
|---|---|---|---|
| `iss` | string | always | The issuer URL. Compared as a whole string, no normalisation (a trailing slash is a different issuer). |
| `sub` | string | always | The Account, `acc_<uuid>`. Opaque, stable, never an email address. |
| `aud` | string or array | always | The audience(s). See the note below. |
| `client_id` | string | always | The public `client_id` the token was issued to. |
| `exp` | number | always | Expiry, seconds since the epoch. Required. |
| `iat`, `nbf` | number | always | When issued. `nbf` is checked when present. |
| `jti` | string | always | Unique token ID. For logs and audit, never as a secret. |
| `scope` | string | always | Space-separated scopes in effect. Not the same as roles. |
| `tenant_id` | string | **always** | The Active Tenant: `ten_<uuid>`, lowercase. **Mandatory.** See §4. |
| `sid` | string | user tokens | The IAM Session, a bare UUID (no prefix). Used for back-channel logout (§8). |
| `acr` | string | user tokens | Assurance reached: `urn:iam:acr:pwd` < `urn:iam:acr:mfa` < `urn:iam:acr:phr`. |
| `amr` | array | user tokens | Methods used (RFC 8176): `pwd`, `otp`, `sms`, `hwk`, `swk`, `rc`. |
| `auth_time` | number | user tokens | When the user last authenticated. |
| `roles` | array | with the `roles` scope | Names of the Roles the Member holds in the Active Tenant **for this audience's Client**, sorted. `[]` when none. |
| `permissions` | array | with the `roles` scope | The Permissions those Roles bundle, sorted. `[]` when none. |
| other | any | per Client | Claims a Tenant maps from Membership data (Claim Mapping). Informational: a service MAY use them, MUST NOT treat them as proof of identity or authority beyond what its Client's mapping documents. They never replace the claims above. |

A verifier MUST ignore claims it does not know.

**The audience today.** Until the `resource` parameter (RFC 8707) is added, `aud` is the `client_id` of the Client the token was issued to, as a one-element array. A service therefore configures as its audience the `client_id` it is registered under (a Tenant's own API: its Client; a web app's backend: the web app's Client). When `resource` arrives, a request that names one gets that API's `audience` identifier as `aud`; a request that does not behaves exactly as today. This is additive: nothing a verifier accepts today stops being accepted (§11).

### 2.3 Tokens a resource server never accepts

- **ID tokens** (`typ: JWT`, `aud` = a `client_id`, no `scope`): rejected by the `typ` check. Never send an ID token to an API.
- **Service Client tokens** (`client_credentials`): `sub` and `client_id` are the Client's own `client_id` (never `acc_…`), `aud` is the issuer, for the Management API only. A resource server's audience is never the issuer, so the audience check rejects them.
- **Logout tokens** (`typ: logout+jwt`) and **refresh tokens** (opaque): not access tokens.

## 3. Verifying a token

A request is authenticated only if **every** step 1–9 succeeds; the order within them is free. Any failure is `401` with `WWW-Authenticate: Bearer error="invalid_token"` (§3.3), except where a step says otherwise. Across the stages the order is fixed, so two implementations give the same answer to a request that fails twice: **authentication (401) first, then the Tenant (403), then Permission and Role (403), then assurance (401)**.

1. **Find the token.** Only `Authorization: Bearer <token>`. The scheme name is case-insensitive (RFC 7235). Not in the query string, not in the body, not in a cookie. No header, or another scheme: `401` with `WWW-Authenticate: Bearer` and **no** `error` (RFC 6750 §3.1).
2. **Parse.** Exactly three dot-separated base64url parts (JWS compact serialization). A JWE (five parts), JSON serialization or anything else is rejected. SHOULD refuse tokens over 8 KiB.
3. **Header.** `typ` is `at+jwt`. `alg` is in the allow-list. `kid` is present. The header MUST NOT contain `jku`, `jwk`, `x5u` or `x5c` (never use a key the token carries or points at), and MUST NOT contain `crit` unless the verifier understands every entry.
4. **Key.** Look up `kid` in the JWKS (§3.1). Unknown: reject. The key's type must fit `alg` (`ES256`: EC P-256; `RS256`: RSA, at least 2048 bits). Never pick the algorithm from the token alone, and never use a key for an algorithm it was not published for: an HS256 token "signed" with the public key must fail here.
5. **Signature** verifies.
6. **Issuer.** `iss` equals the configured issuer exactly.
7. **Audience.** The configured audience is `aud` (string) or one of its elements (array). No `aud`: reject.
8. **Time.** `exp` is present and `now ≤ exp + 60 s`. `nbf`, if present, `now ≥ nbf − 60 s`. The skew is at most 60 seconds; hosts keep NTP.
9. **Subject.** `sub` is present and non-empty.
10. **Tenant** (§4). After authentication, `403`, not `401`.

Authorization (§5) comes after all of these.

### 3.1 Keys

- Read `{issuer}/.well-known/openid-configuration`; its `issuer` MUST equal the configured issuer; take `jwks_uri` from it. Over HTTPS (plain HTTP only for `localhost` in development).
- Cache the JWKS. The IAM sends `Cache-Control: public, max-age=300`; a verifier SHOULD honour it, within 1 minute to 1 hour.
- On an unknown `kid`, refetch, **at most once per minute** (concurrent requests share one fetch), then decide. Never refetch per request: a stream of garbage `kid`s must not become a stream of requests to the IAM.
- Discovery, JWKS and introspection requests do not follow redirects (a redirect could lead to another host, or from https to http with credentials). A key the verifier cannot read does not stop it from using the others.
- If a refetch fails, keep using the keys already held. Never accept a token for a key the verifier has never obtained. With no keys at all (the IAM was unreachable at start-up), do not accept any token and retry (every 5 s at most); answer `503` with `Retry-After`, not `401`, because the token is not at fault.
- Keys rotate on a schedule (90 days by policy, docs/08 §3) and are announced before use, so a verifier that follows the rules above needs no action. The IAM issues ES256 only today; RS256 stays in the allow-list for a future key type, with its vectors added then.

### 3.2 Principal

After step 9 a verifier exposes to the application the **Principal**, the authenticated caller: `account_id` (`sub`), `tenant_id`, `client_id`, `roles`, `permissions` (both `[]` when absent), `amr`, `acr`, `session_id` (`sid`), the scopes, the token ID (`jti`) and the expiry (names as in the test vectors; a language uses its own casing). It never exposes or stores the raw token for any other use.

### 3.3 Errors (RFC 6750)

| Situation | Status | `WWW-Authenticate` |
|---|---|---|
| No credentials, or not a Bearer one | 401 | `Bearer realm="…"` |
| Any token problem (steps 2–9) | 401 | `Bearer realm="…", error="invalid_token"` |
| Valid token, wrong Tenant (§4) | 403 | `Bearer realm="…", error="insufficient_scope"` |
| Valid token, missing Permission or Role (§5) | 403 | `Bearer realm="…", error="insufficient_scope"` |
| Valid token, assurance too low (§5.3) | 401 | `Bearer realm="…", error="insufficient_user_authentication", acr_values="…"` (RFC 9470) |
| The check could not be made: no keys yet, or introspection failed (§3.1, §6) | 503 | none; `Retry-After` |

`error_description` is optional and SHOULD be generic ("token expired" is fine; never echo the token or say which claim of which tenant). Responses MUST NOT reveal whether a Tenant or object exists.

## 4. The Tenant rule (the one that matters most)

1. `tenant_id` MUST be present and well formed (`ten_` followed by a lowercase UUID). Missing, empty or malformed: `401 invalid_token`.
2. It MUST equal the Tenant that **owns the data the request touches**. That owner comes from the service's own data or routing: a `{tenantID}` in the path, the Tenant stored on the object, the Tenant a single-Tenant deployment is configured for. A mismatch is `403`.
3. The Tenant of a request MUST NOT be taken from a header, query parameter or body and trusted without this comparison. A client-supplied Tenant is only ever a claim to compare against the token, never a source of authority.
4. All data access for the request is scoped to the token's Tenant (a `WHERE tenant_id = …`, or row-level security set from the token). A service with Tenant-less endpoints still scopes what it returns to the token's Tenant.
5. An object looked up by ID that belongs to another Tenant is answered exactly like one that does not exist (`404`), so IDs cannot be probed across Tenants. A mismatch between the token and a Tenant named in the path is `403`, which reveals nothing about the other Tenant.
6. Comparison is exact string equality of the whole `ten_…` value.

## 5. Authorizing

1. **Permissions first.** An endpoint requires a named Permission (`inventory:write`). It is granted only if `permissions` contains that exact string: case-sensitive, no wildcards, no prefixes. An absent `permissions` claim means none.
2. **Roles** (`roles`) MAY be used where a coarse check is enough (`admin`). Same exact-match rule. Roles belong to this audience's Client only.
3. **Assurance.** An endpoint that needs a stronger login checks `acr` against the order `pwd` < `mfa` < `phr`, **after** the Permission and Role checks (a user who lacks the Permission gains nothing from a Step-up), and answers `401 insufficient_user_authentication` with the needed `acr_values` so the Client can send the user through a Step-up.
4. A token has the `roles` scope only if its Client asked for it. A service that authorizes with `permissions` MUST register its Client with the `roles` scope; a token without the claims grants nothing.
5. `permissions` and `roles` are read when the token is issued or refreshed. A change reaches a service within one access-token lifetime (at most 15 minutes), or at once with introspection (§6).
6. Authorization is decided by the service on every request. The IAM does not call the service and the service does not cache decisions beyond the token's lifetime.

## 6. Revocation and introspection (optional, opt-in)

An access token stays valid until `exp` even after logout or revocation (only the IAM's own userinfo endpoint refuses it at once). A service that needs cut-off in seconds registers a confidential Client with `introspection_enabled` and, **in addition to** §3, asks the IAM about each token:

- `POST` to `introspection_endpoint` (in discovery), form-encoded `token=<access token>`, authenticated as that Client with the one method it is registered with, as at the token endpoint (docs/03 §4; `private_key_jwt` preferred).
- Accept the request only if the answer is `200` with `"active": true`. `"active": false` is `401 invalid_token`. **Anything else is a failure of the check, answered `503`, and the request is not served:** a network error, timeout, `429`, `5xx`, an unparseable answer, and also `400`, `401 invalid_client` or `403 unauthorized_client`, which mean the service's own registration is wrong (alert on them). **An error is never a yes.**
- Re-check `aud`, `iss` and `tenant_id` in the answer as in §3 and §4. With the `roles` scope the answer also carries the Member's **current** `roles` and `permissions`; use them instead of the token's.
- Do not cache the answer. The IAM does not cache it either.
- Use a short timeout (SHOULD be 2 s) and keep the call off the hot path of requests that do not need it.

## 7. Never

- Never log a token, a refresh token, a client secret or a `logout_token`. Log the `jti` instead.
- Never forward a user's access token to another service. Get a token for that audience (token exchange arrives later; until then the other service is called with a Service Client or its own credentials).
- Never accept a token because it is "internal" or came through a trusted proxy: the checks in §3 are the service's own.
- Never put a token in a URL.

## 8. Applications with their own login session

### 8.1 ID token

An application that receives an ID token (authorization code flow) verifies it as an OpenID Connect client (OIDC Core §3.1.3.7): signature as in §3.1 and §3 steps 2–5 with `typ` `JWT`; `iss`; `aud` contains its own `client_id` (and `azp`, if present, equals it); `exp` with at most 60 s skew; `nonce` equals the one it sent; `at_hash` if present matches the access token; **and `tenant_id`** is present, well formed and, if the application serves one Tenant, equals it. An application MUST NOT use an ID token as an access token. The ID token also carries `tenant`, the Tenant's slug: for display only, never for authorization (slugs can be renamed; `tenant_id` cannot).

### 8.2 Back-channel logout

An application that registered a `backchannel_logout_uri` receives `POST` with `Content-Type: application/x-www-form-urlencoded` and one field, `logout_token`, when a user's IAM Session ends (OIDC Back-Channel Logout 1.0). It MUST:

1. Verify the token: signature (as §3.1), `typ` = `logout+jwt`, `iss`, `aud` contains its `client_id`, `iat` not later than now + 60 s, `exp` not passed (+ 60 s), a `jti`.
2. Require `events` to contain the key `http://schemas.openid.net/event/backchannel-logout`, and require **no** `nonce`.
3. Require `sid` (the IAM sends both `sid` and `sub`). End every local session that holds that `sid`.
4. Remember the `jti` until its `exp`. A repeated `jti` changes nothing and is answered like the first time (`200`): the IAM only repeats a delivery when it did not see the answer. A duplicate that arrives while the first is still being processed is asked to retry (`503`), never told it is done: if the first fails, the IAM must still retry.
5. Answer `200` (or `204`) with `Cache-Control: no-store` once the sessions are ended (also when there was nothing to end); `400` for an invalid token. The IAM retries **every** non-2xx answer, `400` included, for 24 hours, so the handler MUST be idempotent, and a `400` only helps the sender's logs.

The endpoint takes no cookies and no CSRF token: its authority is the signature.

## 9. Receiving webhooks

1. Read the **raw** body bytes before any parsing. Verify `X-IAM-Signature`, which is `v1=` plus hex of `HMAC_SHA256(secret, X-IAM-Timestamp + "." + raw_body)`, with a constant-time comparison. The secret is the whole text shown at registration, `whsec_` included. A signature with another version prefix is not accepted. **The `X-IAM-Event-Id` and `X-IAM-Event-Type` headers are not covered by the signature**; the signed body carries the same `id` and `type`. A receiver MUST take the event ID from the signed body and refuse a request whose headers differ from it, or a captured delivery could be replayed with a fresh ID header and slip past the deduplication of rule 3.
2. Reject a `X-IAM-Timestamp` more than 5 minutes from the receiver's clock, in either direction.
3. Deduplicate on `X-IAM-Event-Id`. Delivery is at least once: retries run up to 24 hours and a failed delivery can be replayed for another 24 hours, so keep seen IDs for at least 72 hours.
4. Answer `2xx` within 10 seconds and process asynchronously. A redirect is a failure. Events can arrive out of order: order them by `occurred_at`, and read current state through the Management API when it matters, not from the order of arrival.
5. One secret belongs to one endpoint and so to one Tenant. A receiver that serves several Tenants gives each its own URL and picks the secret by URL, not by anything in the body. The body's `tenant_id` is then compared with that URL's Tenant.
6. Treat the body as data. It carries IDs and what changed, never personal data; fetch details through the Management API with a token of your own.

## 10. Test vectors

`sdk/testvectors/v1/vectors.json` holds a fixed set of good and bad tokens, the public JWKS they verify with, a fixed verifier clock and the expected result of each. Its format and use are in [its README](../sdk/testvectors/v1/README.md). It covers the token and authorization rules of §2–§5 for the key type the IAM issues (ES256): wrong `iss`, wrong or missing `aud`, expired, not yet valid, `alg: none`, HS256 signed with the public key, an RS256 header on an EC key, unknown or missing `kid`, bad signature, tampered payload, `jku`, `jwk`, `x5u`, `x5c` and `crit` headers, ID-token and wrong-case `typ`, Service Client token, missing, malformed and foreign `tenant_id`, missing Permission, Role and assurance, the order in which the stages answer, and a wrong or missing Authorization header.

The vectors test §2–§5: what a verifier does with one token and one request. They do not test what needs a network, a moving clock or a different key type: JWKS caching and the once-a-minute refetch (§3.1), introspection (§6), RS256 and RSA key sizes, the 8 KiB size advice, and the receivers of §8 and §9. The Go middleware and the conformance CLI test those with their own fixtures; a recipe does the same in its own tests.

**To claim conformance with this contract, an implementation passes every case.** The Go middleware, each recipe and the `iam-conformance` CLI run them in their own CI. The vectors are generated by `tools/contractvectors` (`make vectors`); the committed file is the reference.

## 11. Versioning

The contract has a version, `MAJOR.MINOR`, written at the top and in the vectors.

- **Minor** (1.1, 1.2): additive. New optional claims, new optional checks, new test vectors for new behaviour, clarifications. A verifier built to 1.0 keeps accepting everything it accepts today and keeps rejecting everything it rejects. The IAM may add a claim at any time within a major version, which is why unknown claims are ignored (§2.2). The `resource` parameter (§2.2) is a minor change because it is opt-in per request.
- **Major** (2.0): anything that makes a token valid under 1.x invalid, or the reverse (another `typ`, a renamed claim, a different Tenant rule). It is announced in this document at least **6 months** before the IAM issues tokens that need it, and for at least that long the IAM keeps issuing tokens that 1.x verifiers accept, where it can.
- The vectors are versioned with it: `v1/` is replaced only by a new minor version's superset; a major version gets `v2/`.
- A change to the contract is a change to this file, the vectors and the middleware together, with an entry below.

## Changelog

- **1.0** (2026-12-30): first version, written from the tokens M1–M5 issue; changed in place until sign-off: `503` when a check cannot be made (found while building `sdk/go/iammw`), a repeated logout `jti` answered `200` (and `503` while the first is running), webhook ID and type taken from the signed body, no redirects.
