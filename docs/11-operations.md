# 11: Deployment & Operations

## 1. Environments

| Env | Topology |
|---|---|
| local | `docker compose -f deploy/compose/dev.yml up`: iam (serve+worker), Postgres, Redis, Mailpit (which also receives every SMS, as an email to `<digits>@sms.invalid`) |
| staging | 1 app host, Postgres + Redis, conformance suite + k6 run against it |
| production | 2+ app hosts (each: `iam serve` ×N + one `iam worker`), LB with TLS, Postgres primary + standby, Redis |

## 2. Production Compose (per app host, sketch)

```yaml
services:
  iam:
    image: registry.example.com/iam:${VERSION}
    command: ["serve"]
    read_only: true
    user: "65532:65532"
    environment:
      IAM_ISSUER: https://iam.example.com
      IAM_DB_URL_FILE: /run/secrets/iam_db_url
      IAM_REDIS_URL: redis://redis.internal:6379/0
      IAM_EMAIL_PROVIDER: smtp                    # or http: IAM_EMAIL_API_URL, _KEY_FILE, _AUTH, _BODY
      IAM_EMAIL_FROM: Central IAM <no-reply@iam.example.com>
      IAM_SMTP_URL_FILE: /run/secrets/iam_smtp_creds
      IAM_SMS_PROVIDER: http                      # any JSON gateway: IAM_SMS_API_AUTH and _BODY adapt it
      IAM_SMS_API_URL: https://sms.example.com/send
      IAM_SMS_API_KEY_FILE: /run/secrets/iam_sms_creds
    secrets: [iam_master_key, iam_db_url, iam_sms_creds, iam_smtp_creds]
    deploy: { replicas: 2 }
    healthcheck: { test: ["CMD", "/iam", "health"], interval: 10s }
  worker:
    image: registry.example.com/iam:${VERSION}
    command: ["worker"]
    read_only: true
    secrets: [iam_master_key, iam_db_url, iam_sms_creds, iam_smtp_creds]
secrets:
  iam_master_key: { file: /etc/iam/secrets/master_key }
  iam_db_url:     { file: /etc/iam/secrets/db_url }
  iam_sms_creds:  { file: /etc/iam/secrets/sms }
  iam_smtp_creds: { file: /etc/iam/secrets/smtp }
```

Worker jobs take a PostgreSQL advisory lock, so running one worker per host is safe.

**Restricting the Platform console.** The IAM does not filter by address. Allow the paths `/platform`, `/platform/*` and `/api/v1/platform/*` at the load balancer only from the operators' network or VPN, and answer `403` to everybody else. They are used by nothing but the Platform console: the sign-in of the console is under `/platform` too, and its style sheet and scripts (`/login/static/*`) are public. With nginx:

```nginx
location ~ ^/(platform|api/v1/platform)(/|$) {
  allow 10.20.0.0/16;   # the VPN
  deny  all;
  proxy_pass http://iam;
}
```

Match the path after decoding and normalising it, as nginx does, so that `/%70latform` or `//platform` does not get around the rule.

## 3. Release process

1. CI builds an immutable image tagged with the git SHA and signs it (cosign).
2. `iam migrate up` runs as a one-off container. Migrations must be **expand/contract** (backward compatible with the previous version).
3. Rolling restart host by host behind the LB, gated on `/health/ready`.
4. Rollback means redeploying the previous image. A contract migration ships only one release after its expand step.

## 4. Bootstrap

`iam admin bootstrap --email ops@example.com` makes that Account the first Platform Admin and prints a link, `/platform/setup/{token}`, which registers its passkey. It creates the Account if there is none with this address.

- The link works for 24 hours, until a passkey is registered with it. Treat it as a password: who opens it first gets the console. Registering a passkey ends it.
- Running the command again starts over, for example after a typing mistake in the address: whoever had the role before loses it, and with it their link.
- An Account that already has a passkey with PIN, fingerprint or face gets the role at once, and the command prints the address of the sign-in page instead.
- It refuses to run once a Platform Admin can sign in to the console (active, with a passkey). The next ones are added in the console. Add a second Platform Admin soon, and a second passkey for each: if the only one loses their only passkey, an operator has to delete the row from `platform_admins` in the database first.
- `iam serve` creates the signing keys it needs when it starts, and the notification templates (en, am) are part of the program: neither has to be seeded.

## 5. Backups & disaster recovery

| Item | Target |
|---|---|
| Postgres base backup | daily, encrypted, off-host object storage |
| WAL archiving | continuous → point-in-time recovery |
| RPO / RTO | ≤ 5 min / ≤ 1 h |
| Restore drill | monthly, into a scratch environment |
| Redis | not backed up (disposable) |
| Master key | stored offline in 2 places (e.g. sealed envelope + password manager vault). **Without it the encrypted keys and TOTP seeds are unrecoverable.** |

## 6. Observability

**Metrics (Prometheus):** `iam_login_total{result,tenant}`, `iam_mfa_challenge_total{factor,result}`, `iam_token_issued_total{grant,client}`, `iam_token_latency_seconds`, `iam_refresh_reuse_detected_total`, `iam_rate_limited_total{scope}`, `iam_rate_limit_unavailable_total`, `iam_argon2_queue_depth`, `iam_argon2_busy_total`, `iam_argon2_duration_seconds`, `iam_breach_check_errors_total`, `iam_outbox_lag_seconds`, `iam_outbox_dispatched_total{result}`, `iam_outbox_dead_events`, `iam_outbox_dispatch_errors_total`, `iam_webhook_delivery_total{result}` (attempts: `delivered`, `retry`, `failed`), `iam_sms_total{result,country}` (per Tenant: the `sms_usage` table), `iam_job_runs_total{job,result}` (`success`, `failure`), `iam_job_affected_total{job}`, `iam_job_last_success_timestamp_seconds{job}` (scheduled jobs, docs/05 §5), DB/Redis pool stats.

**Alerts:**
- token p99 > 100 ms for 5 min
- login failure ratio spike
- refresh reuse detected
- outbox lag > 60 s, or any dead-lettered outbox events, or dispatch errors rising
- SMS spend over budget
- a scheduled job failed (`increase(iam_job_runs_total{result="failure"}[15m]) > 0`), or none of its runs succeeded for 2 days (`time() - max by (job) (iam_job_last_success_timestamp_seconds) > 172800`)
- signing key older than 100 days
- backup missing
- audit chain verification failure

**Tracing:** OpenTelemetry spans around authorize, token, DB, Redis and outbound calls. Tokens, codes, passwords and OTPs are **never** recorded in spans or logs.

## 7. Runbooks (to write during M6)

- Signing key compromise → revoke the key, publish a new one, force refresh for all Clients, notify Tenants
- Master key rotation
- Mass session revocation (all, per Tenant, per Client)
- SMS pumping attack → tighten limits, disable a country, pause Tenant SMS
- Postgres failover to the standby
- Redis loss (expect in-flight logins to retry; no data loss)
- Restore from backup / point-in-time recovery

## 8. Sample relying party and OpenID conformance (M1)

**Sample relying party** (`examples/samplerp`): a server-rendered app that signs in with the authorization code flow (PKCE S256, `state`, `nonce`), verifies the ID token itself (ES256 signature against the JWKS, `iss`, `aud`/`azp`, `exp`/`iat`, `nonce`, `at_hash`, `tenant_id`), calls userinfo and logs out with `id_token_hint`. It uses no OIDC client library, so it also checks the provider as a black box; `TestSampleRelyingParty` runs it end to end in the integration tests. Against the dev stack:

```
make up && make seed            # note sample-web's client_secret (or: iam seed --reset-secret); sample-spa is Third-party and shows Consent; sample-backend is a Service Client for the Management API
SAMPLE_RP_CLIENT_SECRET=... make sample-rp
# open http://localhost:4000, sign in as dev@example.com
```

**Conformance suite** (OpenID Foundation, **Basic OP** plan, `oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]`). `deploy/conformance/run.sh` (`make conformance`) runs it against a throwaway stack, Compose project `iam-conformance` with its own in-memory database (the dev stack is untouched):

- The IAM runs behind Caddy as `https://iam.conformance.test` (self-signed). The suite (pinned release, `SUITE_REF` in `run.sh` and the image tags in `compose.yml`) is `https://localhost.emobix.co.uk:8443`. Both names resolve inside the Compose network only; the host needs no `/etc/hosts` change.
- `iam seed --conformance <redirect URI>` creates the Clients `conformance-1`, `conformance-2` (`client_secret_basic`) and `conformance-post` (`client_secret_post`) and the Account `conformance@example.com` with a verified phone, with fresh secrets on every run. It prints them as JSON, and the runner puts them into the suite's configuration (`basic-op.json` is a template). They never touch the repository.
- The suite's headless browser signs in through the real login pages: the `browser` tasks in `basic-op.json` fill in the identifier and password forms.
- CI runs it on every pull request and push to `main` (job `conformance`). Any unexpected failure, warning or skip fails the build. Intended deviations are listed with a reason in `expected-failures.json` and `expected-skips.json`.

**Rerun and read the report:**

```
make conformance                # exit 0 = plan passed
KEEP=1 make conformance         # leave the stack up afterwards
```

- The runner prints one line per module with its result (PASSED, WARNING, REVIEW, SKIPPED, FAILED) and a summary.
- With `KEEP=1`, open https://localhost.emobix.co.uk:8443 (accept the self-signed certificate), then *View all logs*: every module's log, the failing condition and the HTTP exchanges. Stop the stack with `docker compose -p iam-conformance -f deploy/conformance/compose.yml down -v`.
- `deploy/conformance/results/` holds the exported plan (a zip of the JSON logs, also the CI artifact `conformance-basic-op`), `seed.log`, and on failure `stack.log` (IAM and TLS proxy logs). The logs contain the throwaway Clients' secrets: they are only valid for that run.
- A new failure: read the failing condition in the module log, fix the IAM, and rerun. A deliberate deviation goes into `expected-failures.json` with the module, the condition and a comment that cites the design doc.
- To move to a newer suite release, change `SUITE_REF`, both image tags and `scripts.sha256` together (the runner refuses scripts whose checksum differs).

**Known deviations** (all intended, each listed with its reason in `expected-failures.json` / `expected-skips.json`):

| Module | Result | Why |
|---|---|---|
| `oidcc-ensure-request-without-nonce-succeeds-for-code-flow` | failure | `nonce` is required with `openid` (docs/08 §1.3) |
| `oidcc-server` | warning | `tenant_id` in the ID token (ADR 0003) |
| `oidcc-scope-profile` | warning | Accounts hold only some profile claims |
| `oidcc-claims-essential` | warning | no `claims` request parameter |
| `oidcc-codereuse-30seconds` | warning | a replayed code is refused, but its access token is not revoked (10 min TTL) |
| `oidcc-scope-address`, `-all`, unsigned request object | skipped | not supported, not advertised |

The conformance Clients are the only ones registered with `pkce_optional` (ADR 0007), because the plan sends no PKCE; `oidcc-ensure-request-with-valid-pkce-succeeds` covers PKCE.

## 9. API tests with Postman (M5)

`api/postman/collection.json` is a Postman collection of the Management API, generated from the contract. `make api-test` (`deploy/apitest/run.sh`) runs its tests against a throwaway stack, Compose project `iam-apitest` on ports 18080 and 18025 (the dev stack is untouched):

- **Provision users:** what a Tenant's backend does. It gets a token with `private_key_jwt` (F6), creates a user with each Onboarding Method (F7), and each person opens the link from Mailpit and accepts (F8). Then it changes an attribute, assigns a Role, revokes the Grants of a Member who signed in to a Client (its refresh token works before and not after), and reads and exports the audit log.
- **Refused:** no token, a missing scope, another Tenant's Member, a missing or reused `Idempotency-Key`, a missing or old `If-Match`, a `tenant_id` in the body, a person who is already a Member, and the rate limit.
- **Contract:** every answer of the Management API and the token endpoint must have a status, content type, schema and headers that the contract documents for the operation. The pages a person sees (Invitation, sign-in) are not in a contract: there the steps check the status and what follows.

CI runs it on every pull request and push to `main` (job `api-tests`). One failing check fails the build.

| File | What it is |
|---|---|
| `api/postman/scenario.yaml` | The steps of the two test folders. Edit this one. |
| `api/postman/scripts/` | JavaScript that the steps share: signing, reading the link, the contract check |
| `api/postman/collection.json` | Generated by `make postman` after a change of the contract or the steps; a test refuses an old one. Its folder "Reference" has every operation that works today with an access token, to try by hand. |
| `api/postman/compose.environment.json` | The variables for the dev stack, without values for the keys |

**A test failed:** the output names the step and what it expected. `deploy/apitest/results/` has `junit.xml` and the logs of the stack (also the CI artifact `api-tests`). `KEEP=1 make api-test` leaves the stack up; stop it with `docker compose -p iam-apitest -f deploy/apitest/compose.yml down -v`.

**In the Postman app:** run `make up && make postman-env`, then import the collection and `deploy/apitest/dev.environment.json`. It holds private keys of the dev stack: git ignores it, so keep it out of a shared workspace. Every `make postman-env` makes two new Tenants and changes nothing that exists.

**Why the Postman CLI and not Newman:** Newman's scripts have no Web Crypto, so they cannot sign the client assertion. The CLI is pinned (`POSTMAN_CLI_VERSION`), needs no Postman account, and runs with an empty home folder, so it cannot publish a run to a developer's Postman workspace.

## 10. Browser tests with Playwright (M6)

`make ui-test` (`deploy/uitest/run.sh`) opens the pages in Chromium as people do, against a throwaway stack, Compose project `iam-uitest` on ports 18180 and 18125 (the dev stack is untouched). The sample relying party runs three times on ports 4101 to 4103, as a Platform Client, a Tenant Client of a stricter Tenant and a Third-party Client. CI runs it on every pull request and push to `main` (job `ui-tests`).

| File in `test/ui/tests` | What it proves |
|---|---|
| `login.spec.ts` | F1 with password and with passkey, the chooser, Step-up with TOTP and recovery code (F2), Consent, logout (F9) |
| `portal.spec.ts` | Change the password, add a second factor, sign out a device, leave a Tenant, accept an Invitation (F8), delete the Account (F15) |
| `console.spec.ts` | Add a person, who joins (F7, F8), Roles, Tenant Policy, register a Client, webhook test, audit export |
| `platform.spec.ts` | The first Platform Admin (§4), suspend and restore a Tenant, direct Membership with a reason (F14) |
| `security.spec.ts` | CSRF token, Origin and SameSite, CSP, and `404` for another Tenant and its IDs |
| `amharic.spec.ts` | Every page in Amharic (those of the Platform console in `platform.spec.ts`) at 360 and 1280 pixels: no letter is cut off and nothing hangs out of the page |

- **Needs** Node.js, Go, Docker with Compose, and a font for Ethiopic script (`fonts-noto-core`). The first run downloads Chromium.
- **Data.** `iam seed --ui-tests` makes new Tenants, Clients and people on each run. The tests run at the same time, so each one that changes an Account has its own person (`internal/seed/uitests.go`): add one for a new test.
- **A test failed:** `deploy/uitest/results/` has the report, the stack's logs and a trace for each failed test, which shows every step with the page as it was: `cd test/ui && npx playwright show-trace <trace.zip>`. In CI it is the artifact `ui-tests`. The passwords in it belong to that run's stack only.
- **Nothing is retried.** A test that passes only the second time is a fault to find, in the test or in the IAM.
- **While writing a test:** `make ui-test ARGS="login --headed"` runs one file where one can watch. `KEEP=1` leaves the stack up to look at, and the next run starts a new one; stop it with `docker compose -p iam-uitest -f deploy/uitest/compose.yml down -v`.
- **Amharic.** `results/amharic/` has a picture of every page, without the secrets, also in CI after each run. A person has to read them: the tests see that text is cut off, not that it is wrong.
- **Not covered here:** what a Client does with a logout token (the tests only see in the audit log that the IAM delivered it), and the per-IP limits, which are raised in this stack. Go tests cover both.
