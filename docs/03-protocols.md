# 03: Protocols & Standards

## 1. Standards used

| Standard | Used for | v1 |
|---|---|---|
| **OAuth 2.0** (RFC 6749) | Authorization framework | ✅ |
| **OAuth 2.1** (draft) rules | No implicit or password grant, PKCE everywhere, exact redirect URIs | ✅ |
| **OAuth 2.0 Security BCP** (RFC 9700) | Hard security baseline | ✅ |
| **PKCE** (RFC 7636), `S256` only | Code interception protection for every Client (a confidential Client may opt out, ADR 0007) | ✅ |
| **OpenID Connect Core 1.0** | Authentication, ID token, userinfo | ✅ |
| **OIDC Discovery 1.0** | `/.well-known/openid-configuration` | ✅ |
| **JWT** (RFC 7519), **JWS** (RFC 7515), **JWK/JWKS** (RFC 7517) | Token format and signing, published keys | ✅ |
| **JWT access token profile** (RFC 9068) | Access token claims (`typ: at+jwt`) | ✅ |
| **Token Introspection** (RFC 7662) | Opt-in immediate revocation checks | ✅ |
| **Token Revocation** (RFC 7009) | Clients revoke refresh and access tokens | ✅ |
| **Client authentication `private_key_jwt`** (RFC 7523) | Confidential and Service Clients | ✅ (`client_secret_basic` and `client_secret_post` allowed, stored hashed) |
| **OIDC RP-Initiated Logout 1.0** | `end_session_endpoint` | ✅ |
| **OIDC Back-Channel Logout 1.0** | Notify Clients when an IAM Session ends | ✅ |
| **Authorization Server Metadata** (RFC 8414) | Same metadata at the OAuth well-known path | ✅ |
| **Resource Indicators** (RFC 8707) | `resource` parameter selects the access token `aud` | ✅ |
| **WebAuthn Level 2 / FIDO2** | Passkeys | ✅ |
| **TOTP** (RFC 6238) | Authenticator apps | ✅ |
| **E.164** | Phone number format | ✅ |
| **HMAC-SHA256** with a timestamp | Webhook signatures | ✅ |
| **OpenAPI 3.1** | Management API contract | ✅ |
| **OpenTelemetry** | Traces and metrics | ✅ |
| **DPoP** (RFC 9449), **mTLS** (RFC 8705), **PAR** (RFC 9126) | Sender-constrained tokens, pushed requests | v2 |
| **SCIM 2.0** (RFC 7643/7644) | Enterprise provisioning | later |
| **SAML 2.0** | Inbound federation, outbound for SaaS | later |

## 2. Endpoints

One issuer: `https://iam.example.com` (ADR 0003).

| Endpoint | Path |
|---|---|
| Discovery | `GET /.well-known/openid-configuration` |
| AS metadata | `GET /.well-known/oauth-authorization-server` |
| JWKS | `GET /oauth/jwks` |
| Authorization | `GET /oauth/authorize` |
| Token | `POST /oauth/token` |
| Userinfo | `GET/POST /oidc/userinfo` |
| Introspection | `POST /oauth/introspect` (authenticated Client, opt-in) |
| Revocation | `POST /oauth/revoke` |
| End session | `GET /oidc/logout` |
| Login UI | `/login/*` (htmx; not part of the protocol) |
| Account portal | `/account`, `/account/*` (HTML pages and forms; the same actions as JSON are `/api/v1/me`, docs/07 §5) |
| Tenant branding | `GET /login/logo/{tenant}/{asset}` (the image), `GET /login/brand/{accent}-{button}.css` (two colours as a style sheet), for the login pages ([08](08-security.md) §4) |
| Tenant console | `/console`, `/console/t/{tenant}/*` (HTML pages and forms over the operations of `/api/v1`, docs/07 §1; `{tenant}` is the slug) |
| Platform console | `/platform`, `/platform/*` (HTML pages and forms; the same actions as JSON are `/api/v1/platform`, docs/07 §4) |
| Management API | `/api/v1/*` |

## 3. Grants allowed

| Grant | Client types | Notes |
|---|---|---|
| `authorization_code` + PKCE S256 | public, confidential | The only interactive grant |
| `refresh_token` | public, confidential | Rotated on every use; reuse revokes the whole token family |
| `client_credentials` | service | Always bound to the Service Client's Tenant; `scope` is required (§7) |
| ~~implicit~~, ~~password~~, ~~device_code~~ | none | Forbidden (device code may be considered later) |

## 4. Client types

| Type | Secret | Example | Auth method |
|---|---|---|---|
| `public` | none | SPA, mobile | PKCE only |
| `confidential` | yes | Server-rendered web app | `private_key_jwt` (preferred), `client_secret_basic` or `client_secret_post` |
| `service` | yes | Tenant backend, cron job | `private_key_jwt` or `client_secret_basic` |

By owner: **Platform Client** (any Tenant that enables it) or **Tenant Client** (one Tenant). By trust: **First-party** (no consent screen) or **Third-party** (Consent required). Only Platform Admins set `first_party`.

Details (decided in 123ru7v3k78):
- A Platform Client is usable in a Tenant only while enabled there (`tenant_client_enablements`); a Tenant Client only in its owner Tenant. Both rules are part of Eligible Tenants (§5), checked at authorize, code exchange and every refresh.
- Disabling a Platform Client for a Tenant revokes that Tenant's active Grants for it with their refresh tokens, and writes `client.disabled` (audit and outbox) and `grant.revoked` in the same transaction. Enabling is audited (`client.enabled`), not published. Setting the current state again changes nothing; each change is one statement, so concurrent calls change it once.
- Any enablement change bumps the Client's `version`, so its cache entry `cli:{client_id}:{ver}` is not used again.
- `clients` has no tenant RLS (docs/05 §3); a trigger (`clients_scope_guard`) enforces the write rules for every writer: outside platform scope `first_party` cannot be set or changed, a tenant-scoped transaction may write only its own Tenant Clients, and a write with no scope is refused unless it comes from the table's owner (migrations, manual SQL). Reads from a Tenant's point of view go through `clients.GetForTenant`, which treats another Tenant's Tenant Client as not found.
- The service functions (`clients.SetEnablement`, `clients.ListPlatformClients`) exist now; the endpoints `GET /platform-clients` and `PUT /platform-clients/{cli}/enablement` come with the Management API (M5).

## 5. Authorization request

```
GET /oauth/authorize?
  response_type=code
  &client_id=farm-web
  &redirect_uri=https://farm.example.com/callback     (exact match)
  &scope=openid profile email roles tenant:attributes offline_access
  &state=...                                           (required)
  &nonce=...                                           (required with openid)
  &code_challenge=...&code_challenge_method=S256       (required)
  &tenant=acme                                         (optional: Platform Clients)
  &resource=https://inventory.example.com              (optional: sets aud)
  &prompt=login|consent|select_account|none            (optional)
  &max_age=900                                         (optional)
  &acr_values=urn:iam:acr:mfa                          (optional)
```

**How the Active Tenant is resolved** (in order):
1. Tenant Client: the Tenant that owns it
2. `tenant` parameter (slug or ID), which must match an active Membership and a Tenant that has this Client enabled
3. The last-used Tenant for this Account and Client, if still valid
4. Otherwise the **tenant chooser** page (skipped if the Account has exactly one eligible Membership)

Details (decided in 123ru7v3k75):
- **Eligible** Tenant: active Membership, active Tenant, and the Client is the Tenant's own (Tenant Client) or enabled there (`tenant_client_enablements`, Platform Client).
- `tenant` accepts the slug, the Tenant ID or the `tenant_id` claim value (`ten_<uuid>`); slugs can never look like a UUID. At `/oauth/authorize` only its shape is checked (`invalid_request`). Whether it names an eligible Tenant is decided after the login, so a foreign, unknown or suspended Tenant all get the same `access_denied`. A Tenant Client with a `tenant` naming another Tenant is refused the same way; the parameter never falls through to later steps.
- The last-used Tenant is stored per (Account, Client) in `last_used_tenants` whenever a login resolves its Tenant. Refreshes never write it, so background token activity cannot outvote the user's last choice. `prompt=select_account` skips it.
- `prompt=none` with no eligible Tenant at all is `access_denied` (the Account cannot get in, interaction would not help); `interaction_required` is only for the case that needs the chooser.
- A failure while resolving (database or Redis) ends the request with `server_error` at the Client, rather than leaving it to expire.
- Tenant chooser (`/login/tenant`, 123ru7v3k76): lists the eligible Tenants at the time it is shown (by name, in slug order). If none is left, the refusal is audited and the request ends with `access_denied`. It answers only the browser whose IAM Session recorded the login (a request ID alone is not enough). The pick is checked again (a tampered or since-suspended Tenant is refused and audited), stored as the last-used Tenant, and audited with `via: chooser`. `prompt=select_account` shows it whenever there is a choice; with one eligible Tenant it is skipped.
- Tenant switch (F4): `tenant=<other>&prompt=select_account` reuses the IAM Session without credentials and yields a new Grant for (IAM Session, Client, new Tenant). Every way of resolving the Tenant passes one point before the code is issued; F2 Step-up for the Tenant's Policy (M3) goes there.
- No eligible Tenant: `access_denied` to the redirect URI; with `prompt=none`, a case that needs the chooser: `interaction_required`. Resolution needs no UI whenever the result is unambiguous, so silent SSO (F3) keeps working.
- Audit: `login.tenant_resolved` on the Tenant's chain (with the step that decided, `via`), or `login.tenant_denied` on the platform chain. The code exchange checks eligibility again before it creates the Grant.

## 6. Scopes

| Scope | Grants |
|---|---|
| `openid` | ID token, `sub` |
| `profile` | `name`, `given_name`, `family_name`, `locale` (once the Account chose one), `picture`, `updated_at` |
| `email` | `email`, `email_verified` (the primary email Identifier) |
| `phone` | `phone_number` (E.164), `phone_number_verified` (the primary phone Identifier) |
| `offline_access` | A refresh token |
| `roles` | `roles`, `permissions` for the requested audience, in the access token and the introspection answer |
| `tenant:attributes` | Tenant Attributes mapped by the Client's Claim Mapping (the usual gate; a mapping may name another scope) |
| custom (`inventory:read`, ...) | API Permissions; included only if the Member holds them |
| Management API: `users:read`, `users:create`, `users:update`, `memberships:manage`, `roles:assign`, `sessions:revoke`, `attributes:write`, `clients:manage`, `policy:manage`, `branding:manage`, `audit:read`, `webhooks:manage` | Service Clients and the tenant console (see [07](07-management-api.md)) |
| Platform API: `platform:tenants`, `platform:accounts`, `platform:clients`, `platform:admins`, `platform:keys`, `platform:audit` | What the session of the Platform console can do. No Client can be registered with them and no token carries them (see [07](07-management-api.md) §4) |

**Roles and Permissions** (decided in 123ru7v3cje): with the `roles` scope (the Client must be registered for it) the access token carries the names of the Roles the Member holds in the Active Tenant for the audience Client, and the Permissions they bundle. Both are sorted lists, `[]` when there are none; Roles of other Clients are never included. The audience is the requesting Client until `resource` arrives. They are read at the code exchange and again at every refresh, so a change shows at the next refresh; on a refresh the read is part of the rotation's transaction, so a failed read leaves the refresh token usable. Userinfo and the ID token do not carry them, unless Claim Mapping places them there.

**Consent** (123ru7v3cjh): a Third-party Client gets a code only once the Account has agreed to every requested scope, in that Tenant.

- **Every Client is Third-party unless a Platform Admin sets `first_party`**, Tenant Clients included. A First-party Client never shows the page, not even with `prompt=consent`.
- **The page** (`/login/consent`) comes last, after the Tenant and the Step-up. It names the Client and the Tenant and lists the requested scopes the Account has not agreed to yet, so a later request with one more scope asks for that one only. `prompt=consent` asks for all of them again.
- **What it says.** The IAM's own scopes are worded in the page's language (English, Amharic). A custom scope shows the Permission's description as its owner wrote it, in one language, or its name without one. It is listed whether or not the Member holds the Permission: the Consent also covers it if they get it later. The page describes scopes, not single claims, so a Claim Mapping should sit behind the scope whose wording fits it.
- **Refusals.** Declining ends the request with `access_denied` and changes no earlier Consent. `prompt=none` with something to agree to ends with `consent_required`.
- **Withdrawing** (123ru7v64jb): the owner sees their Consents at `/account/consents` and `GET /api/v1/me/consents` (Client, Tenant, scopes, when they last agreed) and withdraws one there or with `DELETE /api/v1/me/consents/{ten}/{cli}`. It needs no recent sign-in, because it only takes access away. A Consent for a Client that has become First-party is not listed: the Client no longer asks, so withdrawing would not keep it out. Neither are those in a deleted Tenant. Withdrawing (`session.Store.WithdrawConsent`) deletes the Consent and revokes the Account's Grants for that Client in that Tenant, on every device. The IAM Session stays, and the next login asks again. The code exchange checks the Consent once more in the transaction that creates the Grant, so a code issued before the withdrawal is `invalid_grant`. A refresh and userinfo check it too, which also stops Grants made before the Client became a Third-party one; at applications that check it themselves, an access token already issued stays valid until `exp` (§8).
- **Audit**: `consent.given`, `consent.declined`, `consent.withdrawn` on the Tenant's chain; the first and last are also webhook events.

**Claim Mapping** (123ru7v3cjg): each mapping of the Client names a claim, its source, the scope it needs and where it goes (ID token, access token, userinfo); the rules are in [05 §2.3](05-data-model.md). Values are read from the Membership of the Active Tenant with the Roles: at the code exchange, at every refresh, and at every userinfo call. Userinfo refuses the token once the Member may not enter the Tenant with the Client (§8). Introspection does not report mapped claims; they are in the access token.

**Custom scopes**: any scope that is not in the table above by name is in effect only while the Member holds the Permission of that name at the audience; otherwise it is dropped. A Permission cannot be named like one of the IAM's own scopes. A Claim Mapping can use a Permission of its Client as its scope, but never brings one into effect. The token response's `scope` and the access token say which are in effect. The Grant keeps the scopes that were asked for, so a Permission gained later counts at the next refresh; introspection leaves out one that was lost since. `openid` stays in effect on every refresh, even when `scope` leaves it out, because the ID token needs it.

Profile, email and phone claims are served by `/oidc/userinfo`, not put in the ID token unless a Claim Mapping does (the ID token has `sub`, `sid` and the login facts). Userinfo accepts only our access tokens (`typ: at+jwt`, 30 s clock leeway) whose `aud` contains their own `client_id` or the issuer, of an enabled Client, with a `sid`, while the access they were issued for stands (§8, as for introspection); any other token is `401 invalid_token`. Responses are `no-store`.

## 7. Tokens

### ID token (JWT, audience = `client_id`, lifetime 5 min)

```json
{
  "iss": "https://iam.example.com",
  "sub": "acc_01HZX...",
  "aud": "farm-web",
  "exp": 1763730000, "iat": 1763729700, "auth_time": 1763729690,
  "nonce": "...",
  "sid": "ses_01HZX...",
  "acr": "urn:iam:acr:mfa",
  "amr": ["pwd", "otp"],
  "tenant_id": "ten_01HZ...", "tenant": "acme",
  "name": "Alice Bekele", "email": "alice@acme.et", "email_verified": true
}
```

### Access token (JWT `typ: at+jwt`, RFC 9068, TTL 5–15 min set by policy)

```json
{
  "iss": "https://iam.example.com",
  "sub": "acc_01HZX...",
  "aud": "https://inventory.example.com",
  "client_id": "farm-web",
  "exp": ..., "iat": ..., "jti": "...",
  "scope": "openid roles inventory:read",
  "sid": "ses_01HZX...",
  "acr": "urn:iam:acr:mfa", "amr": ["pwd","otp"],
  "tenant_id": "ten_01HZ...",
  "roles": ["inventory-manager"],
  "permissions": ["inventory:read","inventory:write"],
  "employee_id": "E-1042"
}
```

For `client_credentials`: `sub` = the Service Client ID, `tenant_id` = its Tenant, and no `sid` or `amr`.

**Service Client tokens** (decided in 123ru7v3k7b):

- `sub` and `client_id` are the Client's `client_id`. No Client can register one that starts with `acc_`, so it is never mistaken for an Account.
- `aud` is the issuer: the token is for the Management API, which refuses any other `aud`. A resource server never accepts it, and userinfo and introspection do not either.
- `scope` must be asked for, and `service_client_settings.api_scopes` must list every scope in it. A missing one or one too many is `invalid_scope`, never a silent subset: a job that cannot do its work should fail when it asks.
- The claims are `iss`, `sub`, `aud`, `exp`, `iat`, `nbf`, `jti`, `client_id`, `tenant_id` and `scope`. There are no Roles, Claim Mapping, refresh token or ID token. The lifetime is the effective policy's `tokens.access_token_ttl`.
- Any other Client asking gets `unauthorized_client`, and so does a Service Client whose Tenant is not active. A Service Client has no other grant.
- Each issuance is audited (`token.issued`) on the Tenant's chain, with the scopes and the `jti`.

**`tenant_id` is mandatory in every access token.** Resource servers must verify it (see [10-integration-guide.md](10-integration-guide.md)).

Implementation notes (M1): `aud` is the `client_id` until `resource` arrives; the access token also carries `scope`, `tenant_id`, `sid`, `auth_time`, `amr` (and `acr` when set). `tenant_id` is the Grant's Tenant, written `ten_<uuid>`; the ID token carries it too, with the `tenant` slug, and userinfo reports the access token's `tenant_id`. No access or ID token is built without a Tenant (`token.ErrNoTenant`; the library's request-less fallback is refused). A refresh re-checks Membership, Tenant and Client enablement inside the rotation, after replay detection (a replayed token still revokes the Grant and IAM Session) and before the token is marked used, so a refusal (`invalid_grant`) leaves the refresh token as it was; a `tenant` parameter on a refresh is ignored (123ru7v3k77). `client_credentials` goes through the same claim builder. A password login sets `acr` to `urn:iam:acr:pwd`; a Step-up (docs/06 §4) adds factors to the IAM Session and raises it to `urn:iam:acr:mfa` (TOTP, recovery code) or `urn:iam:acr:phr` (passkey), and the tokens carry the session's `acr` and `amr` at the code exchange. Discovery advertises `pwd` and `mfa` (`phr` arrives with passkeys); `acr_values` are alternatives, the weakest known one honoured as a minimum. `prompt=none` is answered from the browser's IAM Session or with `login_required`; with an `id_token_hint`, only a session of that Account may answer. zitadel/oidc signs every JWT with `typ: JWT`, so the token endpoint re-signs the access token's payload with `typ: at+jwt` through the same `Signer`, and then the ID token too, with its `at_hash` recomputed over the returned access token. The ID token carries `sid`, `azp` (the `client_id`) and `at_hash`; the one from the code exchange also has the `nonce` and `c_hash` (the hash of the code), which a refreshed one leaves out. `auth_time`, `amr` and `acr` are in both. Every token response has `Cache-Control: no-store`. Token issuance is audited (`token.issued`).

**Token contents matrix** (123ru7v3cjj, `internal/web/token_matrix_test.go`, `make test-token-matrix`, its own CI step): one Account, a Member of two Tenants with different Roles and Tenant Attributes in each, signs in to a Platform, a Tenant and a Third-party Client with five scope sets, and the whole set of claims of the access token, the ID token and userinfo must match. A new claim or scope is added there with its expected value.

### Refresh token

- Opaque: `rt1.<tenant id>.<256 random bits>` (base64url). The Tenant part lets the token find its row under row-level security; it is not secret. Only the SHA-256 of the whole value is stored. Issued only when `offline_access` is granted.
- Bound to *(IAM Session, Client, Tenant)*, which is one **Grant**.
- Rotated on every use (row lock). Presenting an already-used refresh token revokes the whole Grant, all its tokens and the IAM Session, and emits `security.refresh_reuse_detected` (audit + outbox). Two concurrent uses of one token (within 2 s): exactly one succeeds, the other gets `invalid_grant` and nothing is revoked (F5).
- Lifetime and idle timeout come from policy (default 30 d / 7 d).

### Signing

- Algorithm **ES256**. RS256 for legacy Clients is not offered yet (M1 has only ES256 keys); it is added, and advertised in discovery, when a Client needs it. `none` and HS* are never allowed.
- `kid` in the header. JWKS publishes the announced (`next`) key, the active key and the previous keys until the last token they signed has expired, read through a one-minute cache (memory, Redis `jwks`, PostgreSQL; a Redis copy is validated, never trusted) and always including the key the serving instance signs with. Verifiers may cache JWKS for five minutes (`max-age=300`) and refetch on an unknown `kid`, so a key must stay `next` for longer than about seven minutes before it signs.
- Rotation every 90 days via the worker, and on demand from the platform console.

### ACR / AMR values

| `acr` | Meaning |
|---|---|
| `urn:iam:acr:pwd` | Single factor |
| `urn:iam:acr:mfa` | Any second factor |
| `urn:iam:acr:phr` | Phishing-resistant (passkey) |

`amr` (RFC 8176 values): `pwd`, `otp` (TOTP), `sms`, `hwk`/`swk` (passkey), `mfa`, `rc` (recovery code, custom value).

## 8. Logout and revocation

- **RP-initiated:** `GET /oidc/logout?id_token_hint=...&post_logout_redirect_uri=...` ends the browser's own session if it belongs to the hint's Account, and the hint's `sid` if that is the browser's session or the hint is unexpired: the session, all its Grants (every Tenant) and their refresh tokens are revoked, the `__Host-iam_session` cookie is cleared, and `session.revoked` plus `grant.revoked` are published. `id_token_hint` is required (an expired one is accepted): without it a link could sign anyone out; a confirmation page may come later. The redirect goes only to a registered `post_logout_redirect_uri` (with `state`), otherwise to the IAM's "signed out" page; refusals show a localized error page. A code issued before a logout cannot be exchanged after it; a Grant revoked by its own Client (RFC 7009) by a session limit or by a withdrawn Consent is renewed when the user signs in to that Client again; one revoked in its Tenant (an admin, the Membership, the Client disabled: F10) is renewed once the session has authenticated again; Grants revoked otherwise never are.
- **Revocation (RFC 7009):** `POST /oauth/revoke` with client authentication. A refresh token of the calling Client revokes its whole Grant (the family): audit `token.revoked`, webhook `grant.revoked`. Another Client's token, an unknown token and an access token are answered 200 and change nothing (access tokens expire within 15 min, the `tokens.access_token_ttl` hard limit).
- **Back-channel:** for every Grant in that session whose Client registered `backchannel_logout_uri`, the worker POSTs a signed `logout_token` (JWT containing `sid` and `events: {"http://schemas.openid.net/event/backchannel-logout": {}}`), with retries. Details (decided in 123ru7v3cj3):
  - Revoking a Grant writes a `logout.backchannel` outbox event in the same transaction (an internal event, never a webhook), except when the Client revoked it itself (RFC 7009): it already knows.
  - The token (`typ: logout+jwt`, signed with the active key) carries `iss`, `aud` (the `client_id`), `iat`, `exp` (2 min), `jti`, `sub` and `sid` as in the ID token, the event, and no `nonce`. It is POSTed form-encoded as `logout_token`.
  - Any 2xx is a delivery. Anything else is retried by the outbox (exponential backoff, 24 h, then dead-lettered). Every attempt is audited on the Grant's Tenant: `logout.backchannel_sent` or `logout.backchannel_failed` (with the status or error).
  - The URI is checked on registration and at each connection (docs/08 §5: https, no private, loopback or link-local address; http on loopback only for development Clients). Redirects are not followed; an attempt times out after 5 s.
  - Discovery advertises `backchannel_logout_supported` and `backchannel_logout_session_supported`.
- **Admin / system revocation:** same back-channel fan-out (every revoked Grant, session limits included) plus a `session.revoked` event (`grant.revoked` alone when only one Tenant's Grants are revoked). Webhooks get the `grant.revoked` events only (§9). Triggers, reasons and the transactions they share: docs/04 F10.
- Access tokens that were already issued stay valid until `exp` at the applications that check them on their own. Those that need immediate cut-off enable **introspection**. **Userinfo** cuts off at once: it makes the same check of the Grant, IAM Session, Account, Membership, Tenant and Client on every call, answers `401 invalid_token` after a revocation, and `500` when it cannot read the state.
- **Introspection (RFC 7662):** `POST /oauth/introspect`. Details (decided in 123ru7v3cj5):
  - Only an authenticated Client with `introspection_enabled` may ask: otherwise `401 invalid_client` (public Clients too) or `403 unauthorized_client`.
  - `active` is true while the token is one of our unexpired access tokens with the caller in its `aud`, its Grant and IAM Session are not revoked, and its Account is active and may still enter the Tenant with its Client (Membership and Tenant active, Client enabled there). The answer then carries `scope`, `client_id`, `token_type`, `exp`, `iat`, `sub`, `aud`, `iss`, `jti`, `tenant_id` and `sid`. Any other token, refresh tokens included, is `{"active": false}` and nothing else.
  - **No cache.** The state is read from PostgreSQL on every call. Several revocations run inside their caller's transaction, so a cached "active" could outlive one. Authenticating the caller reads PostgreSQL anyway, so a cache would save little (docs/02 §4 target: p99 < 20 ms, checked by `make perf`). A failure to read the state is a `500`, never an answer.
  - **Renewed Grants.** A new sign-in can renew a revoked Grant (above). `grants.renewed_at` records when: tokens issued before it stay inactive. `iat` has whole seconds, so a token issued, revoked and followed by a renewal within the same second is not told apart; app hosts must keep their clocks in sync (NTP), as the comparison is between their clocks.
  - The IAM Session's idle and absolute timeouts do not count: with `offline_access`, tokens outlive the browser session (docs/04 F5).
  - With the `roles` scope the answer also has `roles` and `permissions`: what the Member holds now for the calling Client, not what the token was issued with (123ru7v3cje).

## 9. Webhooks

```
POST {tenant webhook url}
Content-Type: application/json
X-IAM-Event-Id: evt_01HZ...
X-IAM-Event-Type: membership.created
X-IAM-Timestamp: 1763729700
X-IAM-Signature: v1=hex(HMAC_SHA256(secret, timestamp + "." + body))
```

- Receivers must reject a timestamp more than 5 minutes off, and deduplicate by `X-IAM-Event-Id`.
- **Body** (the same at every attempt and replay): `{"id": "evt_...", "type": "membership.created", "tenant_id": "ten_...", "occurred_at": "...", "data": {...}}`. `data` has IDs and what changed (a Role by its name), never personal data. IDs have the prefixes of the Management API; `client_id` is the public one.
- The key of the HMAC is the whole secret, `whsec_` included. It is shown once, at registration, and stored sealed with the master key (the AAD binds it to its endpoint). For a new secret, register another endpoint and delete the old one.
- Any 2xx within 10 s is a delivery; a redirect is not followed and is a failure. Delivery is at least once and in no fixed order, retried with exponential backoff (2 s, 4 s, ... at most 6 h) for up to 24 h, then marked failed (in the delivery log, can be replayed for another 24 h).
- **Events of the Tenant only** (decided in 123ru7v3k7h): `membership.invited`, `membership.created`, `membership.updated`, `membership.suspended`, `membership.removed`, `role.assigned`, `role.unassigned`, `role.deleted`, `grant.revoked`, `consent.given`, `consent.withdrawn`, `security.refresh_reuse_detected`, `client.created`, `client.updated`, `client.secret_reset`, `client.disabled`, `client.deleted`, `tenant.suspended` (`purge_after`: when the Tenant's data is deleted unless it is restored). Those of a Platform Client that name no Tenant go to no one.
- **Not webhooks:** `account.*`, `login.*`, `mfa.*`, `credential.changed` and `session.revoked` are about an Account, which can be a Member of several Tenants, and carry no Tenant. Sending them to each would show every Tenant what a person does elsewhere, and a failed sign-in would tell which addresses have an Account. Subscribing to one is refused (`422`). A Tenant sees a global sign-out as the `grant.revoked` of its own Grants. Its `reason` is `session_ended` when the cause is the Account's (password changed, MFA reset, Account disabled, a refresh token reused), and `client_id` is there only when one Client's Grant was revoked, not a whole session's.
- **How it is sent** (`internal/events/webhooks`). The outbox handler only writes one `webhook_deliveries` row per subscribed, enabled endpoint, in the dispatch transaction. A second loop in the worker claims due rows with a 1-minute lease, sends them with no transaction open and records the result; a worker that dies loses only the lease. A worker runs up to 200 attempts at once, at most 10 of one Tenant and 5 of one endpoint, and each that ends makes room for the next, so a slow receiver holds up only its own. A Tenant has at most 20 endpoints.
- A delivery that falls due while its endpoint is disabled fails. Deleting an endpoint deletes its log.
- What a Tenant reads about a failure is a fixed text or the status, not the error: that could tell what a name resolves to inside the IAM's network.
- `membership.updated` says what changed: `attributes_changed` (the keys, never the values), `status` (`active`, when a suspended Member is active again) or `tenant_admin` (`true` or `false`, docs/04 F14). Suspending is `membership.suspended`.
