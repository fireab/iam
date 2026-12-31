# 09: Tech Stack & Tools

✅ = decided in the design session. ◻ = proposed default (change freely; easy to reverse).

## Backend (Go)

| Concern | Choice | |
|---|---|---|
| Language | **Go 1.26+** (minimum set by the OpenTelemetry and Prometheus libraries; images build with 1.27) | ✅ |
| OIDC/OAuth provider | **`github.com/zitadel/oidc/v3`** (`pkg/op`) | ✅ ADR 0001 |
| HTTP router | `github.com/go-chi/chi/v5` | ◻ |
| PostgreSQL driver | `github.com/jackc/pgx/v5` | ◻ |
| SQL | **`sqlc`**: type-safe Go from SQL, no ORM | ◻ |
| Migrations | `github.com/pressly/goose/v3` | ◻ |
| Redis | `github.com/redis/go-redis/v9` (works with Valkey) | ◻ |
| JWT / JOSE | `github.com/go-jose/go-jose/v4` (already used by zitadel/oidc) | ◻ |
| Passkeys | `github.com/go-webauthn/webauthn` | ✅ |
| TOTP | `github.com/pquerna/otp` | ◻ |
| Password hashing | `golang.org/x/crypto/argon2` | ◻ |
| Phone parsing | `github.com/nyaruka/phonenumbers` | ◻ |
| OpenAPI codegen | `github.com/oapi-codegen/oapi-codegen` (server stubs; a Go client can come from the same spec) | ✅ |
| Validation | `github.com/go-playground/validator/v10` + JSON Schema for policy | ◻ |
| Config | `IAM_*` environment variables, each also readable from a file via `<NAME>_FILE` (Docker secrets under `/run/secrets`); stdlib only, documented in `.env.example` | ✅ |
| Logging | `log/slog` (JSON; text allowed outside production) with key-based secret redaction and a `Secret` type that never prints | ✅ |
| Telemetry | OpenTelemetry SDK (traces, OTLP/HTTP export via standard `OTEL_*` vars), Prometheus client (metrics on the internal `IAM_METRICS_ADDR` listener), `/health/live` + `/health/ready` | ✅ |
| Rate limiting | Redis sliding-window (custom, small) | ◻ |
| i18n | `github.com/nicksnyder/go-i18n/v2` (en, am) | ✅ languages |
| Background jobs | Same binary in `worker` mode; Postgres outbox + advisory locks | ✅ |

## Frontend (server-rendered)

| Concern | Choice | |
|---|---|---|
| Interaction | **htmx 2.x** (served locally), added with the first page that needs partial updates. So far none does: the login pages, the account portal and both consoles are plain HTML forms and, passkeys apart, work without JavaScript; the CSRF check already accepts `X-CSRF-Token` for `hx-headers` | ✅ |
| Templates | `html/template` (stdlib, auto-escaping, embedded in the binary; no code generation step) | ✅ |
| CSS | Login: one hand-written stylesheet (`internal/web/static`). The consoles use it too (M6), so no Tailwind | ✅ |
| WebAuthn JS | Small vanilla JS module for `navigator.credentials` (`internal/web/static/passkey.js`) | ✅ |

## Data & infrastructure

| Concern | Choice | |
|---|---|---|
| Database | **PostgreSQL 16+** with RLS | ✅ ADR 0006 |
| Cache / hot state | **Redis 7 / Valkey** | ✅ |
| Containers | **Docker**, multi-stage build, distroless/static, non-root, read-only fs | ✅ |
| Orchestration | **Docker Compose** on 2+ hosts (Kubernetes deferred) | ✅ |
| Load balancer / TLS | Caddy (automatic TLS) or nginx/HAProxy | ◻ |
| Backups | `pgBackRest` or WAL-G (base backups + WAL to object storage, encrypted) | ◻ |
| Secrets | Docker secrets (master key, DB password, provider creds) | ✅ |
| Email | `Notifier`: SMTP adapter, or an HTTP adapter for a transactional email API (`IAM_EMAIL_PROVIDER`) | ✅ |
| SMS | `Notifier`: HTTP adapter for a gateway / aggregator (`IAM_SMS_PROVIDER`). URL, key header and JSON body are configuration, so a provider is changed without code | ✅ adapter, ◻ provider |
| Monitoring | Prometheus + Grafana, Loki for logs, Tempo/Jaeger for traces; Alertmanager | ◻ |

## Engineering tooling

| Concern | Choice |
|---|---|
| Repo layout | Single Go module, `cmd/iam` (server + worker), `internal/<module>`, `api/openapi.yaml`, `db/migrations`, `db/queries`, `web/` (templates, static), `deploy/compose`, `docs/` |
| Build | `Makefile` / `just`: `generate` (sqlc, oapi-codegen, templ, tailwind), `test`, `lint`, `image` |
| Lint & security | `golangci-lint`, `gosec`, `govulncheck`, Trivy |
| Tests | Go `testing` + `testify`, **testcontainers-go** (Postgres, Redis), Playwright for UI flows, OpenID conformance suite |
| API tooling | OpenAPI spec as the source of truth; Postman collection generated from it for manual and CI API tests (`tools/postman`, run by the Postman CLI; [11 §9](11-operations.md)) |
| Load tests | k6 (token endpoint, login, refresh) |
| CI | GitHub Actions (or GitLab CI): lint, tests (split over several machines), security scans, conformance, API tests and image with scan, all at the same time |
| Local dev | `docker compose -f deploy/compose/dev.yml up` (Postgres, Redis, Mailpit for email, an SMS sink) |

## Repository layout (proposed)

```
iam/
├── cmd/iam/                 # main: `iam serve`, `iam worker`, `iam migrate`, `iam admin bootstrap`
├── internal/
│   ├── identity/            # Accounts, Identifiers, Credentials
│   ├── tenancy/             # Tenants, Memberships, Invitations, Attributes
│   ├── clients/             # Clients, Roles, Permissions, Claim Mapping
│   ├── policy/              # Policy schema, combining, Step-up evaluation
│   ├── session/             # IAM Sessions, Grants, revocation
│   ├── token/               # claims assembly, Signer, keys
│   ├── oidcprovider/        # zitadel/oidc op.Storage adapter + wiring
│   ├── audit/               # hash-chained audit
│   ├── events/              # outbox, webhooks
│   ├── backchannel/         # OIDC back-channel logout tokens (worker)
│   ├── notify/              # Notifier, templates, email/SMS adapters
│   ├── notice/              # security notices to Accounts (worker)
│   ├── recovery/            # password reset (F12)
│   ├── httpapi/             # Management API handlers (generated + impl)
│   ├── web/                 # htmx handlers: login, account, console, platform
│   ├── server/              # `iam serve`: HTTP server lifecycle, route wiring, `iam health`
│   ├── worker/              # `iam worker`: background job runner
│   ├── buildinfo/           # version and commit stamped at build time
│   └── platform/            # config, logging, db, redis, telemetry, crypto (envelope), safehttp (SSRF-safe outbound HTTP)
├── api/openapi.yaml
├── db/migrations/  db/queries/
├── web/templates/  web/static/
├── sdk/go/iammw/            # resource-server middleware (10-integration-guide)
├── tools/postman/           # writes api/postman/collection.json from the contract
├── tools/iam-conformance/   # CLI that tests a resource server
├── deploy/compose/
└── docs/
```
