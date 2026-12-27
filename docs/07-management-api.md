# 07: Management API

REST/JSON at `https://iam.example.com/api/v1`. The contract-first spec is `api/openapi.yaml` (OpenAPI 3.1). Request handlers are generated with `oapi-codegen`.

## 1. Authentication & scoping

- **Tenant callers:** a Service Client gets a token with `client_credentials` (`private_key_jwt` preferred). **`tenant_id` comes from the token only.** A path or body that names another Tenant gets `404` (not `403`, so the response doesn't reveal that the Tenant exists).
- **Tenant Admins in the console** and **Platform Admins** go through the same API layer, using session-bound internal tokens. Platform calls are under `/api/v1/platform/*`, need the `platform:*` scopes, and **require an `X-IAM-Reason` header** (ADR 0005).
- Every write: requires an `Idempotency-Key` header on POST, writes an audit event and an outbox event in the same transaction, and supports optimistic concurrency via `If-Match: <etag>` on PATCH.

## 2. Conventions

- IDs are prefixed (`acc_`, `mem_`, `inv_`, `rol_`, `cli_`, `ses_`, `grt_`, `whk_`, `evt_`).
- Pagination is cursor-based: `?limit=50&cursor=...` → `{ "data": [...], "next_cursor": "..." }`.
- Errors use RFC 9457 `application/problem+json` with a stable `type`, e.g. `https://iam.example.com/errors/onboarding_method_not_allowed`.
- Rate limits are per Service Client and are reported in `RateLimit-*` headers; when exceeded the response is `429` with `Retry-After`.

## 3. Tenant-scoped endpoints

| Method & path | Scope | Purpose |
|---|---|---|
| `GET /members` | `users:read` | List Members (filters: status, role, attribute, identifier) |
| `GET /members/{mem}` | `users:read` | Member detail: Global Profile subset + Membership + Roles + Attributes |
| `POST /users` | `users:create` | Create or invite (F7). Body: `identifier{kind,value}`, `profile`, `attributes`, `roles[]`, `onboarding_method?`, `temp_password?` → `202 {invitation_id, membership_id}` |
| `PATCH /members/{mem}` | `users:update` / `attributes:write` | Update Tenant Attributes, status (`suspended`/`active`) |
| `DELETE /members/{mem}` | `memberships:manage` | Remove the Membership (revokes that Tenant's Grants) |
| `POST /members/{mem}/roles` / `DELETE .../roles/{rol}` | `roles:assign` | Assign or unassign a Role |
| `GET /invitations`, `POST /invitations/{inv}/resend`, `DELETE /invitations/{inv}` | `memberships:manage` | Manage Invitations |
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
| `GET/PUT /branding`, `POST /assets` | `branding:manage` | Logo, colours, name |
| `GET/PUT /templates/{kind}/{channel}/{locale}` | `branding:manage` | Email/SMS templates |

## 4. Platform endpoints (`/api/v1/platform`, reason header required)

| Method & path | Purpose |
|---|---|
| `GET/POST /tenants`, `PATCH /tenants/{ten}`, `POST /tenants/{ten}:suspend`, `:restore`, `:delete` | Tenant lifecycle |
| `POST /tenants/{ten}/members` | Direct Membership assignment (ADR 0005) |
| `GET /accounts/{acc}`, `POST /accounts/{acc}:disable`, `:enable`, `:reset-mfa`, `:revoke-sessions` | Account support (`:reset-mfa` calls `mfa.Service.Reset`, docs/04 F12) |
| `GET/POST/PATCH /clients` (owner = platform), `PATCH /clients/{cli}/first-party` | Platform Clients |
| `GET/POST/DELETE /admins` | Platform Admins |
| `POST /keys:rotate`, `GET /keys` | Signing keys |
| `GET /audit-events` | Global audit (reading it is itself audited) |

## 5. Account (self-service) endpoints

Used by the account portal (session cookie + CSRF token): `/api/v1/me`, `/me/identifiers`, `/me/credentials/*`, `/me/sessions`, `/me/memberships`, `/me/invitations/{inv}:accept|decline`, `/me/activity`, `/me:delete`. `/me/sessions` returns `session.Store.Devices` (label, user agent, IP, last use per active IAM Session; built in 123ru7v3chv, the endpoint comes with M5).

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
{ "invitation_id": "inv_01J...", "membership_id": "mem_01J...", "status": "pending" }
```
