# 12: Delivery Plan

Milestones are ordered by dependency. Each one ends with something demoable and tested. Durations assume a small team (2–3 Go engineers). Adjust them once the team is known.

| # | Milestone | Scope | Exit criteria | Est. |
|---|---|---|---|---|
| **M0** | Foundations | Repo layout, CI (lint, test, scan), Compose dev env, config, slog, OTel, Postgres + goose + sqlc, Redis, envelope crypto + `Signer`, audit module (hash chain), outbox | `iam serve` boots; migrations run; audit chain verified in a test | 1–2 wk |
| **M1** | Core OIDC, single Tenant | Accounts, email Identifier, password (argon2id), Tenants (one seeded), Clients (public/confidential), `zitadel/oidc` storage adapter: authorize, token (code+PKCE, refresh rotation), discovery, JWKS, userinfo, revocation, RP logout; htmx login page | A sample web app logs in; OpenID conformance **Basic OP** passes | 3 wk |
| **M2** | Multi-tenancy | Memberships, Active Tenant resolution, tenant chooser and switch, `tenant_id` claim, Platform vs Tenant Clients and enablement, RLS on every tenant table, cross-tenant isolation test suite | A user in 2 Tenants switches; the isolation suite is green | 2–3 wk |
| **M3** | Policy, MFA, sessions | Tenant/Client Policy (schema, combining, validation), Step-up engine, TOTP, passkeys, recovery codes, phone Identifier + SMS OTP (`Notifier`), IAM Session + Grant model, limits, revocation triggers, back-channel logout, introspection, device list | Scenario tests F2, F5, F9–F11 pass | 3–4 wk |
| **M4** | Authorization & claims | Permissions/Roles per Client, Membership Roles, Tenant Attribute schema, Claim Mapping gated by scopes, Consent for third-party Clients | Tokens carry the correct roles, permissions and mapped attributes per Client/Tenant | 2 wk |
| **M5** | Management API & onboarding | OpenAPI spec, Service Clients + `client_credentials` + `private_key_jwt`, API scopes, users/members/roles/sessions/policy/clients endpoints, Onboarding Methods (F7) with indistinguishable responses, Invitations, webhooks (HMAC, retries, replay), idempotency | A tenant backend provisions users end to end; Postman/CI API tests green | 3 wk |
| **M6** | Consoles & portal | Account portal, tenant admin console, platform console (reason-required actions, ADR 0005), branding (logo/colours/name), templates, i18n en + am, audit views + export | Admin tasks are doable without the API; Playwright UI tests | 3 wk |
| **M7** | Integration kit | Go `iammw` middleware, `iamtest`, recipes (NestJS, Python, Java), `iam-conformance` CLI | A pilot service integrates and its CI runs conformance | 1–2 wk |
| **M8** | Hardening & launch | k6 load tests vs targets, full OpenID conformance, gosec/govulncheck clean, external penetration test, runbooks, backup/restore drill, production Compose, bootstrap | Targets met (doc 02 §6), pen-test criticals fixed, first pilot Tenant live | 2–3 wk |

**Total:** roughly 20–25 weeks for v1.

## Parallelism

- M7 (middleware) can start right after M2, once the token shape is stable.
- The htmx UI work for M6 can run alongside M4 and M5 once the API contracts are drafted.
- Writing the OpenAPI spec (M5) can start during M3.

## v2 backlog (in order)

1. Inbound federation: OIDC providers (Entra ID, Google Workspace), home realm discovery by email domain, policy "must use Tenant's provider"
2. Social login
3. DPoP and PAR for high-security Clients
4. Custom domain per Tenant
5. SAML inbound, then SCIM 2.0
6. Vault / cloud KMS `Signer`
7. Kubernetes manifests / Helm
8. Support impersonation (explicit, time-limited, audited)

## Open questions

| # | Question | Owner | Blocks |
|---|---|---|---|
| 1 | Where will production be hosted (cloud / local DC / on-prem)? | Product / Ops | M8, key custody, backups |
| 2 | Which data-protection laws apply (Ethiopia PDPP 1321/2024? GDPR?) | Legal | M8, retention defaults |
| 3 | Which languages and frameworks do the consuming services use? | Engineering | M7 recipe priority |
| 4 | Real expected numbers: tenants, users, peak logins (year 1) | Product | M8 sizing |
| 5 | SMS gateway provider and email provider | Ops | M3 |
| 6 | Production domain name for the issuer (it can never change without breaking every Client) | Product | M1 |
