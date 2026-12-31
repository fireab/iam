# 07: Management API

REST/JSON at `https://iam.example.com/api/v1`. The contract-first spec is `api/openapi.yaml` (OpenAPI 3.1). The server interface, routes and types in `internal/httpapi/apigen` are generated from it with `oapi-codegen` (`make generate`; CI refuses a difference); the handlers implement that interface.

The spec has the exact schemas, errors and examples; this page has the rules behind them. `x-status: planned` marks an endpoint that is not served yet, `x-ticket` the ticket that delivers it (decided in 123ru7v3k7a).

## 1. Authentication & scoping

- **Tenant callers:** a Service Client gets a token with `client_credentials` (`private_key_jwt` preferred). **`tenant_id` comes from the token only.** A path or body that names another Tenant gets `404` (not `403`, so the response doesn't reveal that the Tenant exists).
- **How a call is checked** (123ru7v3k7b, `internal/httpapi`): the scopes a tenant operation needs are read at startup from its `security` in the spec, so the spec and the check cannot differ. An operation with several `managementToken` entries needs one of them. The token must be a Service Client's (`aud` = the issuer, no `sid`, `sub` = `client_id`), its Client enabled and its Tenant active now, and its scopes still in the Client's `api_scopes`. Handlers take the Tenant from the verified token only: through `httpapi.InTenant`, which has no parameter for it, or by handing the caller's `TenantID` to a domain service that opens its own transaction (`onboarding.Create`).
- **Tenant Admins in the console** use the same operations, called in-process (123ru7v3chd). `httpapi.AsTenantAdmin` makes the signed-in Tenant Admin the caller, with every tenant scope and the Tenant of the page, so checks, refusals and audit events are the same; the events name the Account (`actor_type` `account`). Over HTTP the tenant endpoints take a Service Client's token only.
  - Two things differ from a Service Client: a Tenant Admin cannot suspend or remove their own Membership (`409 own_membership`), and only a Tenant Admin can change who else is one. The API shows that as `tenant_admin` on a Member.
  - Creating a user never says whether the person had an Account, as on the API.
  - The forms use the `ETag`, so two Tenant Admins do not overwrite each other. They take no `Idempotency-Key`: after a form the browser is sent on to a page, so a reload repeats nothing. The forms that show a secret answer themselves. There a reload, which the browser asks about first, is refused by the `ETag` where a secret or key would be replaced or added; for a new Client or webhook endpoint it makes a second one.
- **Platform Admins** call with the session of the Platform console (§4). Platform calls are under `/api/v1/platform/*`, need the `platform:*` scopes ([03](03-protocols.md) §6), and **require an `X-IAM-Reason` header**, on reads too (ADR 0005).
- Every write: requires an `Idempotency-Key` header on POST, writes an audit event and an outbox event in the same transaction, and requires `If-Match: <etag>` on PATCH and PUT, for optimistic concurrency. Without it the answer is `400`, with an older version `412`. The entity tag is the `ETag` header and the `etag` member of the resource, so a list gives it too.
- An `Idempotency-Key` belongs to the caller. The first request still running: `409 idempotency_in_progress`. Used before with another request: `422 idempotency_key_reused`. The answer is kept for 24 hours, encrypted, because some show a secret once (a Client secret, recovery codes) and a retry must get the same answer. An answer of `5xx` or `429` is not kept: the retry runs again. A POST may run for 30 seconds; one that never answered (a crash) frees its key after a minute. Known gap: the answer is stored just after the change is committed, not with it. If the IAM stops between the two, a retry after that minute runs again: it gets a refusal where the change is unique (such as `409 already_member`), but creates a second Client, webhook endpoint or asset, or a second new secret, where it is not.

## 2. Conventions

- IDs are a prefix and a UUID (`mem_0192f0c1-...`): `acc_`, `mem_`, `inv_`, `rol_`, `prm_`, `cli_`, `ses_`, `grt_`, `whk_`, `whd_` (webhook delivery), `evt_`, `ten_`, `atr_` (Tenant Attribute definition), `ast_`, `idf_` (Identifier), `crd_` (Credential).
- Pagination is cursor-based: `?limit=50&cursor=...` → `{ "data": [...], "next_cursor": "..." }`.
- Errors use RFC 9457 `application/problem+json` with a stable `type`, e.g. `https://iam.example.com/errors/onboarding_method_not_allowed`. The `Problem` schema in the spec lists every code.
- `422` answers list the invalid parts in `errors`, each with a JSON Pointer; no answer repeats a value of the request.
- An action on one resource is a verb after a colon: `POST /tenants/{ten}:suspend`. Three keep a path segment: `/invitations/{inv}/resend`, `/webhooks/{whk}/test` and `/webhooks/deliveries/{whd}/replay`.
- An unknown member of a body is refused (`400`), so `tenant_id` or `first_party` in a tenant request is never ignored silently. So is `null` where the spec does not allow it (`422`), and a NUL character anywhere (`400`). Bodies are at most 1 MB (`413`), of the content type in the spec (`415`).
- Rate limits (123ru7v3k7j, defaults in [08](08-security.md) §5) are per Service Client, and per Account under `/me`. Every authenticated request counts, including one that is then refused (a missing scope, a bad body) or answered from its `Idempotency-Key`. `RateLimit-Limit`, `RateLimit-Remaining` and `RateLimit-Reset` are on every answer to an authenticated caller, errors included; `RateLimit-Reset` is the seconds until one more request is allowed (the window slides). When exceeded the response is `429 rate_limited` with `Retry-After`; nothing was done, and the `Idempotency-Key` is still unused. Without Redis nothing is limited and the headers are absent (ADR 0006).

## 3. Tenant-scoped endpoints

| Method & path | Scope | Purpose |
|---|---|---|
| `GET /members` | `users:read` | List Members (filters: status, role, attribute, identifier) |
| `GET /members/{mem}` | `users:read` | Member detail: Global Profile subset + Membership + Roles + Attributes |
| `POST /users` | `users:create` | Create or invite (F7). Body: `identifier{kind,value}`, `profile`, `attributes`, `roles[]`, `onboarding_method?`, `temp_password?` → `202 {invitation_id, membership_id}` |
| `PATCH /members/{mem}` | `users:update` / `attributes:write` | Update Tenant Attributes, status (`suspended`/`active`) |
| `DELETE /members/{mem}` | `memberships:manage` | Remove the Membership (revokes that Tenant's Grants) |
| `POST /members/{mem}/roles` / `DELETE .../roles/{rol}` | `roles:assign` | Assign or unassign a Role |
| `GET /invitations`, `POST /invitations/{inv}/resend`, `DELETE /invitations/{inv}` | `memberships:manage` | List the open and expired Invitations, send one again (a new link and lifetime; `onboarding.resend_limit_per_day`), cancel one with its `pending` Membership (123ru7v3k7e) |
| `GET /members/{mem}/sessions` | `sessions:revoke` | Active Grants in this Tenant |
| `POST /members/{mem}/sessions:revoke` | `sessions:revoke` | Revoke this Tenant's Grants (F10) |
| `GET/PUT /policy` | `policy:manage` | Tenant Policy (validated; returns a diff) |
| `GET/POST/PATCH/DELETE /attribute-definitions` | `attributes:write` | Tenant Attribute schema |
| `GET/POST/PATCH/DELETE /clients` | `clients:manage` | Tenant Clients and Service Clients; redirect URIs, keys, secrets (secret shown once) |
| `GET/PUT /clients/{cli}/claim-mappings` | `clients:manage` | Claim Mapping |
| `GET/PUT /clients/{cli}/policy` | `clients:manage` | Client Policy (stricter only) |
| `GET/POST/PATCH/DELETE /clients/{cli}/roles`, `/permissions` | `clients:manage` | Roles and Permissions of Tenant Clients |
| `GET /platform-clients`, `PUT /platform-clients/{cli}/enablement` | `clients:manage` | Enable or disable a Platform Client for this Tenant |
| `GET/POST/PATCH/DELETE /webhooks`, `POST /webhooks/{whk}/test`, `POST /webhooks/deliveries/{id}/replay` | `webhooks:manage` | Webhooks |
| `GET /audit-events`, `GET /audit-events:export?format=csv|json` | `audit:read` | The Tenant's audit log (Q23) |
| `GET/PUT /branding`, `POST /assets` | `branding:manage` | Logo, two colours, name |
| `GET/PUT /templates/{kind}/{channel}/{locale}` | `branding:manage` | Email/SMS templates |
| `POST /templates/{kind}/{channel}/{locale}/preview`, `/test` | `branding:manage` | Fill a text in with made-up data; send the saved one to a Tenant Admin |

Members (built in 123ru7v3k7f):

- **ETag.** It is the version of the Membership (`memberships.version`), which grows by one with each change of its status, Tenant Attributes or Roles. The Global Profile and the Identifiers belong to the Account and do not change it. `*`, weak tags and lists of tags are refused with `400`, since each would let a change skip the check. A change to what is already so keeps the version and writes no event.
- **PATCH.** `status` needs `users:update` and `attributes` needs `attributes:write`; all of the body is applied or none of it. A `pending` Member cannot be changed (`409 invalid_state`). `suspended` revokes the Tenant's Grants, so the next refresh fails; `active` again does not bring them back.
- **A pending Member** has an empty list of Grants, and revoking them writes nothing. What else it shows is below.
- **Filters.** `attribute` is `key:value`, read by the type of the definition. `identifier` matches the primary email or phone, which are the ones shown. In a query string `+` is `%2B`.
- **Another Tenant's** Member answers `404` on every one of these endpoints, exactly like one that does not exist. A Role the Tenant cannot use is `422 role_not_assignable`, whether or not it exists elsewhere.

Tenant configuration (built in 123ru7v3k7g):

- **ETags.** The Tenant Policy and the branding share one, since the branding is a section of the Policy: changing either makes the other's tag old. A Claim Mapping's is a hash of the list, and the others are versions. What was never saved (a Client Policy, an enablement, a Tenant's own message template) has `"0"`. A change to what is already so keeps the tag and writes no event; a refused one changes nothing.
- **Policies.** `422 policy_invalid`, `policy_looser` (a Client Policy) or `policy_conflict` (a Tenant Policy that contradicts a Client Policy) lists every setting at fault. The answer to a PUT has the `diff`.
- **Clients.** `/clients/{cli}` itself is for the Tenant's own Clients; a Platform Client is `404` there. Its Claim Mapping, Client Policy, Roles and Permissions can be read, and the first two set, while the Tenant has it enabled. `type`, `auth_method`, `development` and `client_id` never change. `enabled: false` and DELETE revoke the Client's Grants. A deleted Client gets no back-channel logout, as nothing is left to say where to send it.
- **No gain of rights.** `clients:manage` would otherwise be every scope: its holder could make a Service Client with more, or take one over. So a token cannot create a Service Client with a scope it lacks, or an Onboarding Method its own Client may not use, nor change the `service` settings or keys, or reset the secret, of one that has such. It can disable or delete it. The refusal is `403 insufficient_scope`.
- **Deleting a Role or a Client** takes its Roles from every Member, whose versions grow. There is one event, `role.deleted` or `client.deleted`, not a `role.unassigned` for each Member. Deleting a Permission takes it from every Role, and removes the Claim Mappings that need it as a scope.
- **Assets** are PNG or JPEG, at most 256 KB as sent and as stored, and at most 2048 pixels on each side. The IAM decodes the image and encodes it again, so metadata and anything hidden behind the image are gone. WebP is left out for now: Go's standard library cannot read it. The login pages show the logo ([08](08-security.md) §4).
- **Message templates** are plain text with the placeholders of that message, and must have its code or link. A kind, channel or locale the IAM does not send is `404`.
- **Which texts are used** (123ru7v3chf). A Tenant's own text replaces the platform's, for its channel and locale only, in messages about that Tenant: sign-in codes, Invitations, and the notices about a Membership or a Tenant Admin. Notices about the Account itself, or sent to Tenant Admins on the platform's behalf, keep the platform's words. So does every message about the Account whose SMS a Tenant only pays for, such as a password reset code. Their kinds are `404` here. `{{.Tenant}}` is the branding's display name, if there is one.
- **Trying a text out.** A preview saves and sends nothing. A test goes only to an active Tenant Admin of the Tenant (`member_id`), so that it cannot be used to send messages to others. It starts with `[Test]`, holds made-up data, has a limit of its own, and an SMS counts in the Tenant's budget. It is audited as `template.tested` before it is sent.

What can be changed with PATCH also has `GET .../{id}`, with its `ETag`. Besides the table: `POST /clients/{cli}:reset-secret` (new secret, shown once; the earlier one stops at once) and `GET /webhooks/{whk}/deliveries` (the delivery log, which gives the ID to replay).

**Webhooks (built in 123ru7v3k7h).** The signing secret is only in the answer that registers the endpoint. `test` queues a `webhook.test` event whatever the endpoint subscribes to. `replay` takes a delivery that ended, delivered or failed; a pending one, or one of a disabled endpoint, is `409 invalid_state`. What is sent, and which events: [03 §9](03-protocols.md).

**A pending Member** shows only what the request that created it gave, and no `account_id`. Otherwise reading it would tell what `POST /users` keeps quiet: that the person already had an Account. The same goes for the Tenant's audit log (below), for webhook payloads (the Account ID is left out while the Membership is `pending`) and for the `identifier` filter, which matches only the Identifier of the request. One thing is accepted: `409 already_member` tells a Tenant that a second Identifier belongs to one of its own Members.

**The audit log (built in 123ru7v3k7k).**

- **Whom it names.** An event names an Account only if it happened during one of its Memberships in the Tenant that was accepted at some time, from the Invitation on. Else the actor, target and subject are `null`, with the IP and User-Agent if the Account was the actor, and the `subject` and `actor` filters find nothing. The rule goes by the time of the event, not by the status of today: otherwise inviting a former Member by another address would take the name off that person's old events, and so tell whose address it is. A Membership's ID holds its beginning (uuid v7), and `membership.removed` its end and the `status` it had. Something recorded after the end (a late back-channel logout) names nobody. A Platform Admin who acts on the Tenant is always named (`tenancy.KnownAccounts`).
- **SMS.** `sms.sent` is in the log of the Tenant that pays, though its cause may be a password reset with no Tenant; so it has no IP and User-Agent there.
- **A known hint:** Invitation emails are limited per Account across Tenants. An `invitation.send_failed` can therefore come from other Tenants' Invitations to the same person, which a new person would not have; a failing mail provider gives the same event, and neither says why.
- **Order and cursor** go by the event's place in the Tenant's chain, which has an index and no ties.
- **Export** covers at most 366 days. It is read and sent 500 events at a time, each page in its own transaction, so its size costs no memory and a slow reader holds no database connection; it has 30 s for each page. The search for a page, of the list too, ends after 15 s. A failure midway breaks off the connection. CSV cells that begin with `=`, `+`, `-`, `@`, a tab or a line break get a `'` before them, since callers choose their own User-Agent.
- **Scrubbed rows** show `null` where the data was (docs/05 §5).

**Platform Clients in a Tenant.** A Tenant reads their Roles and Permissions and sets its own Claim Mapping and Client Policy for them. It cannot change their Roles (`403 not_owner`).

**Role names** are unique per Client, not per Tenant. `roles[]` of `POST /users` takes a Role ID, or a name when only one Client in the Tenant defines it (`422 role_ambiguous` otherwise).

## 4. Platform endpoints (`/api/v1/platform`, reason header required)

| Method & path | Purpose |
|---|---|
| `GET/POST /tenants`, `PATCH /tenants/{ten}`, `POST /tenants/{ten}:suspend`, `:restore`, `:delete` | Tenant lifecycle |
| `POST /tenants/{ten}/members` | Direct Membership assignment (ADR 0005) |
| `GET /accounts/{acc}`, `POST /accounts/{acc}:disable`, `:enable`, `:reset-mfa`, `:revoke-sessions` | Account support (`:reset-mfa` calls `mfa.Service.Reset`, docs/04 F12) |
| `GET/POST/PATCH /clients` (owner = platform), `PATCH /clients/{cli}/first-party` | Platform Clients |
| `GET/POST /admins`, `DELETE /admins/{acc}` | Platform Admins |
| `POST /keys:rotate`, `GET /keys` | Signing keys |
| `GET /audit-events` | Global audit (reading it is itself audited) |

Built in 123ru7v3che. The Platform console's pages (`/platform/*`) call the same code (`internal/platformadmin`) and not these endpoints.

- **Authentication.** The session of the Platform console: the cookie `__Host-iam_platform`, set by a passkey sign-in of a Platform Admin (docs/08 §6). A bearer token opens nothing here, whatever its scopes, and neither does an ordinary IAM Session. A write also needs the `Origin` and `X-CSRF-Token` checks of §5, with the token of the console's pages. The `platform:*` scopes in the spec name what each operation is about; a Platform Admin has all of them.
- **The reason.** `X-IAM-Reason` is 1 to 500 characters on one line, percent-encoded as UTF-8, because a header carries ASCII only. Without it: `400 reason_missing`. It goes into the audit event of the call, reads included, and into the notices.
- **A recent sign-in.** Giving the Platform Admin role, a direct Membership and deleting a Tenant need a passkey sign-in of the last 10 minutes (`403 reauthentication_required`).
- **Platform Admins are protected from each other's haste.** The Account of a Platform Admin cannot be disabled or have its MFA reset before the role is removed, and the last one who can sign in cannot be removed (`409 last_platform_admin`).
- **First-party** is set for a Client of a Tenant too. Nothing else of a Tenant's Client can be changed here.
- Rate limits count per Account, as under `/me`.

## 5. Account (self-service) endpoints

Used by the account portal (session cookie + CSRF token): `/api/v1/me`, `/me/identifiers`, `/me/credentials/*`, `/me/sessions`, `/me/memberships`, `/me/consents`, `/me/invitations/{inv}:accept|decline`, `/me/activity`, `/me/username:change`, `/me:delete`. The portal's own pages (`/account/*`) call the same code (`internal/account`) and not these endpoints. `/me/sessions` returns `session.Store.Devices` (label, user agent, IP, last use per active IAM Session; built in 123ru7v3chv).

Below them: add, verify, make primary and remove an Identifier; change the password; add and remove authenticator apps, passkeys and the SMS factor; new recovery codes; set the username; end one IAM Session, or all of them with this one; change the Tenant Attributes the Tenant marked `user_editable`; withdraw the Consent for a Client in a Tenant (`/me/consents/{ten}/{cli}`: a Consent has no ID of its own; docs/03 §6). A new Identifier is stored only once its code is entered (docs/06), so adding one neither reserves it nor tells whether it is taken. Changing a way to sign in, and deleting the Account, needs a sign-in of the last 10 minutes and the second factor the Account has (`403 reauthentication_required`; docs/08 §4). A `pending` Membership carries the `invitation_id` to accept or decline.

**Authentication** (built in 123ru7v3k7e): the IAM Session cookie. A bearer token opens nothing here. A write also needs `Origin` equal to the issuer's origin (or `Sec-Fetch-Site: same-origin`) and `X-CSRF-Token`, an HMAC of the browser's `__Host-iam_csrf` cookie and the IAM Session, which the portal's pages carry; otherwise `403 csrf_invalid`. An `Idempotency-Key` belongs to the Account.

### Not covered yet

- Nothing here defines the Roles and Permissions of a Platform Client, or its Client Policy for every Tenant. Both exist in the code (`clients.DefineRole`, `policy.SetClient`) and need platform endpoints.
- An Account's deletion can be cancelled during the 14 days (docs/04 F15), but not through this API: the Account has no session left. Signing in on a page offers it.

## 6. Example

```http
POST /api/v1/users
Authorization: Bearer eyJ...            (client_credentials, scope users:create, tenant_id=acme)
Idempotency-Key: 6f1c...
Content-Type: application/json

{
  "identifier": { "kind": "phone", "value": "+251911234567" },
  "profile": { "given_name": "Abebe", "family_name": "Kebede", "locale": "am" },
  "attributes": { "farmer_group": "G-17", "region": "Oromia" },
  "roles": ["field-agent"],
  "onboarding_method": "sms_code"
}
```

```http
HTTP/1.1 202 Accepted
{ "invitation_id": "inv_0192f0c1-...", "membership_id": "mem_0192f0c1-...", "status": "pending" }
```
