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

### Languages (123ru7v3chg)

- **Texts.** Every word of a page is in `internal/web/locales/active.{en,am}.json`, every message in `internal/notify/templates/{en,am}/`. Tests, and so CI, fail on a text that one language lacks (`TestMessageFilesMatch`, `TestEveryTextExists`, `TestEveryNoticeHasTexts`) and on a word written straight into a template (`TestNoHardCodedText`, which lists the names that stay as they are, such as `client_id`).
- **Language of a page**, the first we have texts in: what the Account chose in its profile, the Client's `ui_locales`, the browser's `Accept-Language`, the Tenant's `branding.default_locale`, English. Before the sign-in the Account's choice is not used: a page that changes language for a known address would show that the Account exists. The Tenant counts only where its branding may show (docs/08 §4) and in its own console.
- **Language of a message**: the Account's choice, then the language of the page it was asked for on, or for an Invitation or a notice about a Tenant that Tenant's default, then English. One-time codes of the sign-in pages are in the page's language.
- **No choice.** `accounts.locale` is empty until someone chooses; the API and the `locale` claim then leave it out. Accounts made before migration 00037 got `en` unasked and keep it: nothing tells them from those that chose English.
- **Dates** are in the Gregorian calendar and UTC in both languages, with the month in words (`internal/locale`), so that 1/2 is never read as 2/1. Numbers are written the same in both.
- **Refusals** of the Management API are in English. The Tenant console words them in the page's language by their code and, for a limit, their detail; a page that is not in English never shows the English sentence. Left in English, since they are for developers: why a webhook delivery failed, and what is wrong with an authorization request that names no usable Client.
- **Ethiopic script.** No font is served: Android, iOS, macOS, Windows and most Linux desktops have one, and the style sheet names them. Lines are higher on Amharic pages. The browser tests check that no letter is cut off.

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
| Repo layout | Single Go module, `cmd/iam` (server + worker), `internal/<module>`, `api/openapi.yaml`, `db/migrations`, `db/queries`, `web/` (templates, static), `deploy/compose`, `test/ui` (browser tests), `docs/` |
| Build | `Makefile` / `just`: `generate` (sqlc, oapi-codegen, templ, tailwind), `test`, `lint`, `image` |
| Lint & security | `golangci-lint`, `gosec`, `govulncheck`, Trivy |
| Tests | Go `testing` + `testify`, **testcontainers-go** (Postgres, Redis), Playwright for UI flows (`test/ui`, [11 §10](11-operations.md)), OpenID conformance suite |
| API tooling | OpenAPI spec as the source of truth; Postman collection generated from it for manual and CI API tests (`tools/postman`, run by the Postman CLI; [11 §9](11-operations.md)) |
| Load tests | k6 (token endpoint, login, refresh) |
| CI | GitHub Actions (or GitLab CI): lint, tests (split over several machines), security scans, conformance, API tests, browser tests and image with scan, all at the same time |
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
