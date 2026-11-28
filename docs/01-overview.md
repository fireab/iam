# 01: Overview & Scope

## Problem

Several applications, used by several customer organizations, each need login, users, roles and security policy. Building that into every application duplicates effort and multiplies the attack surface. We build **one** IAM that every application trusts.

## Goals

1. **Central authentication:** one login (single sign-on) across all applications, using standard OIDC.
2. **Central coarse-grained authorization:** Roles and Permissions defined per Client and assigned per Membership, issued in tokens.
3. **Multi-tenant:** many customer organizations (**Tenants**) on one Platform, strictly isolated.
4. **Configurable per Tenant and per Client:** identifiers, MFA, sessions, onboarding, custom attributes, token claims.
5. **Secure by default:** OAuth 2.0 Security Best Current Practice (RFC 9700) and OAuth 2.1 rules, not configurable away.
6. **Fast:** token validation is local to each service, so the IAM is never on the hot path of normal API calls.
7. **Integrable:** management REST API, webhooks, Go middleware and recipes for other stacks.

## Core model in one paragraph

A person has **one global Account** (their Credentials and Global Profile). They join **Tenants** through **Memberships**, which carry that Tenant's **Roles** and **Tenant Attributes**. Applications are **Clients**: either **Platform Clients**, usable by any Tenant that enables them, or **Tenant Clients**, owned by one Tenant. At login the **Active Tenant** is chosen. The token says who the Account is, which Tenant it is acting in, and what it may do there. A Tenant's security rules apply as **Step-up** requirements when the Account enters that Tenant; they never change the Account's Credentials.

## Actors

| Actor | Description |
|---|---|
| Account owner (end user) | Logs in, manages own Credentials, Sessions, Memberships |
| Tenant Admin | Manages Members, Roles, Attributes, Clients and Policy inside one Tenant |
| Platform Admin | Operates the Platform; can act on any Tenant under guardrails (ADR 0005) |
| Client (application) | Web, mobile or SPA app that logs users in through OIDC |
| Service Client | A backend acting for itself; calls APIs and the Management API |
| Resource server (API) | Validates tokens and enforces Permissions |

## Scope

### Version 1 (in)

- OIDC Provider: authorization code + PKCE, refresh rotation, client credentials, discovery, JWKS, userinfo, introspection, revocation, back-channel logout
- Global Accounts with email / phone / username Identifiers, each verified
- Password (argon2id), TOTP, passkeys (WebAuthn), recovery codes; SMS one-time codes as an MFA factor only where the Tenant enables it
- Multi-tenancy: Memberships, Invitations, tenant chooser and switch, one global issuer
- Tenant Attributes (typed schema), Claim Mapping per Client gated by scopes
- Roles and Permissions per Client, assigned per Membership
- Tenant Policy and Client Policy (Client can only be stricter), Step-up
- Session model: IAM Session + Grant, limits, revocation, triggers
- Onboarding Methods: email link, SMS code, temporary password (opt-in)
- Platform Clients / Tenant Clients, first-party vs third-party Consent
- Management REST API (OpenAPI) with client credentials and scopes; webhooks with an outbox
- Audit log: append-only, hash-chained, visible per actor, exportable
- htmx UIs: login flow, account portal, tenant admin console, platform console
- Branding: logo, colours, display name; English + Amharic
- Go resource-server middleware, recipes for other stacks, conformance CLI
- Docker Compose deployment, PostgreSQL + Redis

### Later (out of v1)

| Item | Planned |
|---|---|
| Inbound federation (tenant's own IdP: Entra ID, Google Workspace, Okta), social login | v2, OIDC providers first, then SAML |
| DPoP / mTLS sender-constrained tokens, Pushed Authorization Requests (PAR) | v2 |
| SCIM 2.0 provisioning | When enterprise tenants ask |
| Custom domain per Tenant | v2 |
| Fine-grained / relationship-based authorization (e.g. OpenFGA) | Separate service, if needed (ADR 0004) |
| Outbound SAML IdP for third-party SaaS | Only on concrete demand |
| Impersonation for support | Later, explicit and time-limited |
| Kubernetes | When operations need it; the service is already stateless |
| Scripted claim hooks, external enrichment during login | Not planned |

## Non-goals

- Being a general user database for application business data
- Per-record authorization decisions
- LDAP
- Hosting tenant-supplied HTML, CSS or JS on login pages

## Key decisions

See [adr/](adr/). Summary:

1. Build our own IAM in Go on the certified `zitadel/oidc` library (ADR 0001)
2. Global Accounts with Tenant Memberships (ADR 0002)
3. One issuer; `tenant_id` mandatory in tokens (ADR 0003)
4. Coarse-grained authorization only (ADR 0004)
5. Platform Admins can apply Memberships directly, under guardrails (ADR 0005)
6. Stateless Go modular monolith, PostgreSQL with row-level security, Redis (ADR 0006)
