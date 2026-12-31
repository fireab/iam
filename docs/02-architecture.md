# 02: Architecture

## 1. System context

```mermaid
flowchart LR
  subgraph Users
    U[Account owner<br/>browser / mobile]
    TA[Tenant Admin]
    PA[Platform Admin]
  end
  subgraph Tenant systems
    WEB[Web app / SPA<br/>OIDC Client]
    MOB[Mobile app<br/>public Client]
    API[Resource server APIs]
    BE[Tenant backend<br/>Service Client]
    SIEM[Tenant SIEM / sync<br/>webhook receiver]
  end
  IAM((Central IAM))
  MAIL[Email provider]
  SMS[SMS gateway]

  U -- login, account portal --> IAM
  TA -- tenant console --> IAM
  PA -- platform console --> IAM
  WEB -- OIDC code + PKCE --> IAM
  MOB -- OIDC code + PKCE --> IAM
  API -- JWKS fetch, optional introspection --> IAM
  BE -- client_credentials + Management API --> IAM
  IAM -- webhooks (HMAC signed) --> SIEM
  IAM -- back-channel logout --> WEB
  IAM --> MAIL
  IAM --> SMS
  WEB -- Bearer access token --> API
  MOB -- Bearer access token --> API
```

## 2. Container view

```mermaid
flowchart TB
  LB[Load balancer / TLS termination<br/>Caddy or nginx]
  subgraph App hosts x2+
    APP1[iam-server container<br/>Go, stateless]
    APP2[iam-server container<br/>Go, stateless]
    W[iam-worker container<br/>outbox, webhooks, notifications, purges]
  end
  PG[(PostgreSQL primary)]
  PGS[(PostgreSQL standby)]
  R[(Redis / Valkey)]
  BK[(Encrypted backups + WAL archive)]

  LB --> APP1
  LB --> APP2
  APP1 --> PG
  APP2 --> PG
  APP1 --> R
  APP2 --> R
  W --> PG
  W --> R
  PG -- streaming replication --> PGS
  PG -- base backup + WAL --> BK
```

- **iam-server** serves every HTTP surface: OIDC endpoints, htmx UIs, the Management API and health/metrics.
- **iam-worker** is the same binary run in worker mode (`iam worker`). It drains the outbox (webhooks, email/SMS), runs scheduled jobs (key rotation, purges, Orphaned Account cleanup, audit retention) and uses PostgreSQL advisory locks so only one instance runs each job.
- **PostgreSQL** is the only source of truth.
- **Redis** holds disposable hot state only (see [05-data-model.md](05-data-model.md#redis-keys)).

## 3. Module view (inside the Go monolith)

```mermaid
flowchart LR
  subgraph HTTP edge
    OIDCH[oidc handlers<br/>zitadel/oidc op]
    UIH[ui handlers<br/>htmx templates]
    APIH[management api<br/>REST/OpenAPI]
  end
  subgraph Domain modules
    ID[identity<br/>Accounts, Identifiers, Credentials]
    TEN[tenancy<br/>Tenants, Memberships, Invitations, Attributes]
    CL[clients<br/>Clients, Roles, Permissions, Claim Mapping]
    POL[policy<br/>Tenant/Client Policy, Step-up evaluation]
    SES[session<br/>IAM Sessions, Grants, revocation]
    TOK[token<br/>claims assembly, signing, keys]
    AUD[audit<br/>hash-chained log]
    BRA[branding<br/>logos, Tenants' message texts]
    NOT[notify<br/>platform email/SMS templates, Notifier]
    ONB[onboarding<br/>adding people: F7]
    ACC[account<br/>what owners do to their own Account]
    PLA[platformadmin<br/>what Platform Admins do: F14, console sessions]
    EVT[events<br/>outbox, webhooks]
  end
  subgraph Infra adapters
    PGA[postgres repos<br/>sqlc]
    RA[redis store]
    SIG[Signer<br/>envelope key / KMS later]
  end

  OIDCH --> SES & TOK & CL & POL & ID & TEN
  UIH --> ID & TEN & SES & POL & CL & ACC & PLA & BRA
  UIH -- Tenant console, in-process --> APIH
  APIH --> ID & TEN & CL & POL & SES & AUD
  APIH --> ONB & BRA & EVT & ACC & PLA
  ACC --> ID & TEN & SES & AUD & NOT
  PLA --> ID & TEN & CL & SES & TOK & AUD
  POL --> BRA
  BRA --> NOT & SES
  ONB --> ID & TEN & CL & POL & NOT
  TOK --> SIG
  ID & TEN & CL & POL & SES & AUD & EVT & BRA --> PGA
  SES --> RA
  NOT --> EVT
```

**Rules between modules**

- Modules talk to each other through Go interfaces in their package, never through each other's tables. Two exceptions join `accounts` and `memberships` in one query: a Tenant's list of its Members, and Orphaned Accounts (no Membership), which must be checked and purged in one statement.
- Every repository method that is scoped to a Tenant takes `tenantID` explicitly. Database row-level security (RLS) is the second line of defence.
- `zitadel/oidc`'s `op.Storage` interface is implemented by an adapter that delegates to `clients`, `session`, `token`, `identity`, `tenancy` and `policy`.
- Every state change writes its audit event and outbox event **in the same transaction**. Back-channel logout calls out from its outbox handler and is the exception: each delivery attempt is audited in its own transaction, so the record survives a failed handler and the dispatch transaction never holds an audit lock it could wait on. Webhook attempts are not audited: the delivery log records them ([03 §9](03-protocols.md)). Defining Permissions, Roles, Tenant Attributes and Claim Mappings, uploading an asset, changing or testing a message template and managing a webhook endpoint are audited only (testing one also queues its `webhook.test` event): they are configuration no other module or webhook reacts to. So are an Account's own change of its profile, Identifiers and recovery codes (123ru7v3chc); what its owner must hear of has its `account.security_notice`. `tenant.updated`, `tenant.restored`, `tenant.purged`, `signing_key.rotated`, `platform_admin.granted` and `.revoked`, `account.purged`, `account.orphan_warned` and `job.completed` are audited only too: nothing reacts to them yet. Deleting a Role is published too (`role.deleted`), since it stands for the `role.unassigned` of every Member who had it. Enabling a Client is audited only (`client.enabled`, [03 §4](03-protocols.md)) ([03 §9](03-protocols.md) lists the webhook events).

## 4. Request paths

| Path | Hot state | DB writes | Typical latency target (p99) |
|---|---|---|---|
| `GET /.well-known/openid-configuration`, `/jwks` | in-memory cache | none | < 5 ms |
| `POST /oauth/token` (refresh / client credentials) | Redis (Client and Policy cache) | grant / refresh rotation | < 50 ms |
| `GET /oidc/userinfo`, `POST /oauth/introspect` | Redis (Client cache); revocation state from PostgreSQL | none | < 20 ms |
| Interactive login | Redis (auth request, IAM Session) | session, audit | < 300 ms (excluding argon2id) |
| Resource server API call | none (JWKS cached in the service) | none | 0 ms added by IAM |

## 5. Deployment topology (version 1)

- Docker Compose on **2 or more app hosts** behind a TLS load balancer
- PostgreSQL primary + streaming-replica standby (or a managed service), point-in-time recovery through WAL archiving
- One Redis (it is disposable)
- Master key delivered as a **Docker secret** (`/run/secrets/iam_master_key`)
- Details: [11-operations.md](11-operations.md)

## 6. Scale targets (version 1)

| Dimension | Target |
|---|---|
| Tenants | ≈ 500 |
| Accounts | ≈ 1,000,000 |
| Peak interactive logins | ≈ 200 / s |
| Peak token requests | ≈ 2,000 / s |
| Availability | 99.9 % (running apps survive an IAM outage for up to the access-token TTL) |

Password hashing (argon2id, about 50–100 ms) runs on a **bounded worker pool**, so a burst of logins cannot starve the token endpoint.
