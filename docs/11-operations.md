# 11: Deployment & Operations

## 1. Environments

| Env | Topology |
|---|---|
| local | `docker compose -f deploy/compose/dev.yml up`: iam (serve+worker), Postgres, Redis, Mailpit, SMS sink |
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

## 3. Release process

1. CI builds an immutable image tagged with the git SHA and signs it (cosign).
2. `iam migrate up` runs as a one-off container. Migrations must be **expand/contract** (backward compatible with the previous version).
3. Rolling restart host by host behind the LB, gated on `/health/ready`.
4. Rollback means redeploying the previous image. A contract migration ships only one release after its expand step.

## 4. Bootstrap

`iam admin bootstrap --email ops@example.com` creates the first Platform Admin with an invitation link that requires passkey enrollment, creates the first signing key, and seeds the default notification templates (en, am). It refuses to run if a Platform Admin already exists.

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

**Metrics (Prometheus):** `iam_login_total{result,tenant}`, `iam_mfa_challenge_total{factor,result}`, `iam_token_issued_total{grant,client}`, `iam_token_latency_seconds`, `iam_refresh_reuse_detected_total`, `iam_rate_limited_total{scope}`, `iam_rate_limit_unavailable_total`, `iam_argon2_queue_depth`, `iam_argon2_busy_total`, `iam_argon2_duration_seconds`, `iam_breach_check_errors_total`, `iam_outbox_lag_seconds`, `iam_outbox_dispatched_total{result}`, `iam_outbox_dead_events`, `iam_outbox_dispatch_errors_total`, `iam_webhook_delivery_total{result}`, `iam_sms_sent_total{tenant,country}`, DB/Redis pool stats.

**Alerts:**
- token p99 > 100 ms for 5 min
- login failure ratio spike
- refresh reuse detected
- outbox lag > 60 s, or any dead-lettered outbox events, or dispatch errors rising
- SMS spend over budget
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
