# 08: Security

## 1. Hard baseline (never configurable)

1. Authorization code flow + PKCE S256 for every user-facing Client. No implicit or password grant. The one exception, decided in [ADR 0007](adr/0007-pkce-optional-for-confidential-clients.md): a confidential Client registered with `pkce_optional` may omit PKCE and relies on its client authentication and the `nonce` instead (RFC 9700 §2.1.1); if it sends PKCE, it must be S256. Public Clients can never opt out (database constraint). Only the OpenID conformance Clients use it today.
2. Exact redirect URI matching, no wildcard host. HTTPS required (except `http://localhost` / `127.0.0.1` / `[::1]` for development Clients).
3. `state` is required, and `nonce` is required with `openid`. Auth codes are single use, live 60 s and are bound to the Client, the redirect URI and the PKCE challenge (a `pkce_optional` Client that sent none: the Client and redirect URI only).
4. Asymmetric signing (ES256 default), `kid` in the header, rotated every 90 days, `alg: none` and HS* rejected.
5. Short access tokens (5–15 min), always with an `aud`.
6. Refresh tokens rotate on every use; reuse revokes the token family.
7. Confidential and service Clients use `private_key_jwt` (preferred) or a hashed secret, sent as `client_secret_basic` or `client_secret_post` (RFC 6749 §2.3.1). Each Client is held to the method it registered: a secret in the other place is refused. The assertion's `aud` is a single value, the token endpoint or the issuer; `exp` is at most 5 min ahead; `jti` replay is blocked per Client. This holds at the token, revocation and introspection endpoints for every grant: assertions are checked by `clients.Authenticator`, never by zitadel/oidc, which would accept one again.
8. Rate limiting and lockout on login, OTP, reset and token endpoints. Breached-password check.
9. Append-only, hash-chained audit log of every authentication, token issuance, admin action and security event.
10. Tenant isolation: `tenant_id` comes from the token or the session, is never trusted from input, and is enforced by row-level security as a second guard.

## 2. Credentials

| Item | Protection |
|---|---|
| Password | argon2id (m=64 MiB, t=3, p=1; tuned to ~75 ms; ~105 ms on a 2024 laptop), stored as a PHC string and rehashed on login when the parameters change; hashing runs on a bounded pool (4 workers, 256 queued, 2 s wait, then "busy"); min length ≥ 8 Unicode characters (Tenant may require more), max 256; no composition rules, no forced periodic rotation. Breached-password check: an embedded list of the most common passwords (always, offline) plus the HIBP range API (only the first 5 hex characters of the SHA-1 leave the IAM, padded responses). **If HIBP is unreachable the check fails open** (the password is accepted on the offline list, `iam_breach_check_errors_total` counts it): a third-party outage must not block password changes. Passwords are NFC-normalised before counting and hashing. A stored hash may ask for at most 4× the current cost (a tampered row cannot exhaust memory). A password change writes `credential.changed` and ends the Account's other IAM Sessions in the same transaction. Settings: `IAM_ARGON2_MEMORY_KIB`, `IAM_ARGON2_TIME`, `IAM_ARGON2_WORKERS`, `IAM_ARGON2_QUEUE`, `IAM_BREACH_CHECK` (`hibp`, or `local` for the embedded list only; default `local` in dev) |
| TOTP seed | Envelope-encrypted; ±1 step window; last-used step stored to block reuse |
| Passkey | Public key only; sign-count regression is flagged in the audit log, not refused; `rp.id` = IAM host and only the issuer's origin; challenges are single use, 5 min, bound to the sign-in request; user verification required to sign in with it alone |
| Recovery codes | 10 × 10 characters (32-symbol alphabet, 50 bits each), stored as HMAC-SHA256 under a key derived (HKDF) from the master key version recorded on the row, single use; wrong codes share the TOTP attempt limit |
| Email/SMS OTP | 6 digits (8 for a password reset), stored in Redis only as HMAC-SHA256 under a key derived (HKDF) from the master key and bound to purpose + Identifier (a sign-in code also to the Account that asked), 5 attempts then locked until expiry, 10 min TTL (15 for a password reset), resend throttled (1 per minute, 5 per entry); sent directly, never through the outbox, so the plain code is never written to PostgreSQL |
| Client secrets | 256-bit random, shown once, SHA-256 stored, optional expiry |
| Refresh tokens / codes / invitation tokens | 256-bit random, SHA-256 stored. The path of an Invitation's link is a secret: it is not traced or logged |

## 3. Key management (no KMS in v1)

```
Master key (32 bytes, Docker secret /run/secrets/iam_master_key, versioned)
   └── encrypts (AES-256-GCM) → data keys / stored secrets in PostgreSQL:
         signing private keys, TOTP seeds, webhook secrets, SMS/email provider credentials
```

- All signing goes through a `Signer` interface. In v1 it is backed by envelope-decrypted keys held in memory; later it can be backed by Vault Transit or a cloud KMS without changing callers.
- **Master key rotation:** add the new version → the worker re-encrypts every row (signing keys, `totp_credentials.secret_enc`, webhook secrets, …) → the old version is removed. Both versions are readable while this runs. Recovery codes are HMACs, which cannot be re-keyed: each row records its key version, and removing a version voids the codes made under it (the Account gets a new set when it next enrolls a factor; its owner can replace them in the account portal). A seed or code under a removed version is skipped, so it never blocks the Account's other factors.
- **Signing key rotation:** a `next` key is published in JWKS ahead of time → it becomes `active` → the previous key is `retired`, and stays in JWKS for the longest token TTL plus a buffer → then it is removed.
  - Built in 123ru7v3che: a Platform Admin rotates on the page *Signing keys* or with `POST /api/v1/platform/keys:rotate`. A rotation makes the `next` key active and publishes a new `next` one. It is refused within 10 minutes of the last one, so that every verifier has seen the key before it signs. Every instance looks for a new active key once a minute and signs with the old one until then, which is safe because it stays published.
  - Rotating on a schedule and removing retired keys is 123ru7v3kbd.
- The master key never appears in environment variables, images, logs or the database.

## 4. Web security (htmx UIs)

- Session cookie `__Host-iam_session`: `Secure; HttpOnly; SameSite=Lax; Path=/`. Its value is a random ID; the server stores a hash of it.
- CSRF tokens on every state-changing form or htmx request (`hx-headers`), plus Origin checks. Login: a random `__Host-iam_csrf` cookie, and a form token = HMAC(key derived from the master key, cookie ‖ AuthRequest ID); a POST also needs `Origin` equal to the issuer's origin (or `Sec-Fetch-Site: same-origin` when no Origin is sent). This also blocks login CSRF.
- The authorization code goes only to the browser that signed in: `/oauth/authorize/callback` answers only the IAM Session that finished the login, like the tenant chooser, Step-up and Consent pages. Otherwise someone could start a login, send another person the sign-in link and fetch the code themselves; PKCE does not help there, because they made the verifier (123ru7v5zqu).
- Strict CSP: `default-src 'self'; script-src 'self'; frame-ancestors 'none'`. htmx is served locally, with no inline script.
- Templates use Go `html/template` (or `templ`) auto-escaping. Tenant branding is limited to sanitized fields: no tenant HTML, CSS or JS; logos are re-encoded raster images (PNG or JPEG, no SVG), with their size read from the header before anything is decoded.
- **What a page takes from a Tenant** (123ru7v3chf): its display name, as escaped text; its logo, at `/login/logo/{tenant}/{asset}`, sent as the image type it was encoded as, with `nosniff`; and its colours, through a style sheet whose address holds nothing but two hex colours and which the IAM writes. So the CSP needs no inline style and no other origin.
- **When it is shown.** On the sign-in and password reset pages only if the Client is a Tenant Client: its Tenant is then the only one possible. A `tenant` parameter for a Platform Client changes nothing on them, or anyone could find out which Tenants exist. After sign-in, on Step-up, recovery codes and Consent; and on Invitations. The chooser shows the logo of each Tenant beside its real name, and Consent and Invitations name the Tenant by its real name in their text, so a display name cannot pass for another Tenant. Error pages, the signed-out page, the account portal and the consoles always look like the IAM. Branding that cannot be read never stops a sign-in: the page goes without.
- Headers: HSTS (preload), `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, COOP. Exception: the login pages use `Referrer-Policy: same-origin`, because under `no-referrer` browsers send `Origin: null` on form posts and the Origin check could never pass; nothing is sent to other origins either way.
- **Sensitive changes in the account portal** (123ru7v3chc; the same on `/me`). Adding, removing or changing an Identifier, a password, a factor or the recovery codes, leaving a Tenant (only the Tenant can undo it), and deleting the Account, need:
  - a sign-in (password or passkey) at most 10 minutes old. Changing the password asks for the current one, which counts as that;
  - the second factor, passed in this IAM Session, if the Account has one. A stolen password is then not enough to remove it, or to read the Account's phone numbers: they are masked until then.

  The portal shows a confirm page for what is missing, and hides the forms until then. Wrong answers there count in the same limits as at sign-in. Ending sessions, answering an Invitation, withdrawing a Consent and editing the name need only the session and the CSRF token.
- **The Tenant console** (123ru7v3chd) uses the ordinary IAM Session, under the Tenant's Policy and always with the second factor if the Account has one ([06](06-policy.md) §4). On every request it checks that the Account has an active Membership in an active Tenant with `tenant_admin`; to anyone else the Tenant answers `404`, and so does an ID of another Tenant.
  - A sign-in at most 10 minutes old is needed for what gives lasting access or changes how everybody signs in: who is a Tenant Admin (also suspending, reactivating or removing one), Clients with their Credentials, Roles, Permissions, Claim Mapping and Client Policy, the Tenant Policy, and webhook endpoints. The other forms need the session and the CSRF token. Every form counts in the per-IP limit of the sign-in form posts (§5).
  - A Client secret, a webhook secret and a private key made for a Client are in the answer to the form only (`Cache-Control: no-store`). The IAM keeps no private key of a Client. A key set with a private key in it is refused.
- The form token of the account portal and the Tenant console is the HMAC of the `__Host-iam_csrf` cookie ‖ IAM Session (the same as `X-CSRF-Token` on `/me`); before sign-in, of the cookie ‖ a fixed value.
- Login pages cannot be embedded in frames (clickjacking).

## 5. Abuse & enumeration protection

- Login, reset, invitation and API-create responses are the same whether or not the Account exists, and take the same time.
- Rate limits (sliding window): per IP, per Identifier, per Client, per Tenant. Logins back off progressively; after N failures a temporary lock applies, with an email/SMS notice to the Account.
  - Defaults (all configurable, `IAM_RL_<NAME>=N/duration`): sign-in form posts 60/5m per IP; `/oauth/token` 300/1m per IP and 600/1m per authenticated Client (requests that fail client authentication do not count, so naming a Client cannot use up its allowance); `/oauth/authorize` 120/1m per IP; `/oauth/revoke` 60/1m per IP; `/oauth/introspect` 6000/1m per IP and per authenticated Client (APIs may call it once per request they serve); the Management API 600/1m per Service Client (`IAM_RL_API_CLIENT`) and 120/1m per Account under `/me` (`IAM_RL_API_ACCOUNT`), counted once the caller is authenticated. A Tenant with several Service Clients has the limit once for each. Failed passwords per Identifier: from the 5th within 15 min each attempt waits 1 s·2^(n−5) (max 5 min) after the last failure; the 10th locks the Identifier for 15 min (`IAM_LOGIN_FAILURE_WINDOW`, `IAM_LOGIN_BACKOFF_AFTER`, `IAM_LOGIN_BACKOFF_MAX`, `IAM_LOGIN_LOCK_AFTER`, `IAM_LOGIN_LOCK_FOR`). Each attempt is checked and counted in one atomic step before the password is verified, so parallel guesses cannot pass at the same count; a success clears the count. The Identifier is counted under an HMAC pseudonym of the normalised address whether or not an Account has it, so known and unknown addresses are throttled alike. A refused attempt is audited (`login.failed`, reason `rate_limited`) at most once per Identifier and lock period. Accepted risk: anyone who knows an address can keep its Identifier locked (victim lockout); the per-IP limit slows this from one source, and the lock is temporary. Passkeys and a lock-bypass for known devices (M4) remove the impact. Rate limits fail open when Redis is unavailable (ADR 0006): each Redis call is bounded at 200 ms and counted in `iam_rate_limit_unavailable_total`. The lock notice to the Account and per-Tenant limits are not built yet.
  - OAuth endpoints answer `429` with `Retry-After`; the sign-in page shows a generic "too many attempts" message (429). Identifier refusals are audited as `login.failed` reason `rate_limited`; IP refusals only counted (`iam_rate_limited_total{scope}`), so a flood does not become a flood of writes.
  - Redis unavailable: limits fail open (each call bounded to 200 ms), counted by `iam_rate_limit_unavailable_total`, logged (ADR 0006). Sign-in requests live in Redis too, so a full Redis outage still interrupts logins in progress.
  - The client IP is the TCP peer. Behind the load balancer (M8) it must come from the trusted proxy header, or every user shares one limit.
- **Password reset** (docs/04 F12): 5/1h codes per Identifier (`IAM_RL_RESET_IDENTIFIER`), known or not, and 30/1h per IP (`IAM_RL_RESET_IP`), besides the code's own throttle and the sign-in posts limit. With 5 tries per code that is at most 25 guesses an hour at 10^8 codes. Accepted risk: anyone who knows an address can use up its codes for the hour.
- **Logout:** RP-initiated logout needs an `id_token_hint`. It ends the browser's own session and the hint's `sid` only when that is the browser's session or the hint is unexpired, so a leaked old ID token cannot sign a user out in other browsers. Refusals show a localized error page, never redirect to the requested URI.
- **SMS toll-fraud controls:** per-number, per-IP and per-country rate limits, a daily budget per Tenant, a country allow-list per Tenant, and a challenge before sending when traffic is anomalous.
  - Decided in 123ru7v3cht (`internal/contact`). In order: the Tenant's `sms.allowed_countries` (default ET), the code's own throttle (1 per minute, 5 per entry), then across all Tenants 5/1h per number and per Account (`IAM_RL_SMS_NUMBER`), 20/1h per IP (`IAM_RL_SMS_IP`) and 1000/1h per country (`IAM_RL_SMS_COUNTRY`), and last the Tenant's `sms.daily_budget` (default 500 per UTC day), counted atomically in PostgreSQL (`sms_usage`). Email codes are limited per Account too. A refused SMS never uses up the budget; one the gateway fails to take does, since it may have been charged. The budget counts messages, so a Tenant's own SMS text over 320 characters is not used. A code that was not sent is withdrawn.
  - Unlike the sign-in limits, these **fail closed**: without Redis no SMS is sent.
  - Each SMS handed to the gateway is audited, before the call, as `sms.sent` on the Tenant's chain with its country, never the number, and counted in `iam_sms_total{result,country}`.
  - Password reset sends to someone who has not signed in. Each kind of message counts per number, Account and IP on its own, and reset SMS stop at half the country limit and half the Tenant's daily budget, so flooding resets leaves the other half to sign-ins.
  - The challenge is not built yet: it needs a CAPTCHA provider to be chosen.
- Webhook URLs and `backchannel_logout_uri` are checked against SSRF on registration and at each connection, after DNS resolution (`internal/platform/safehttp`): no private, loopback, link-local, CGNAT or multicast addresses, no proxy, and redirects are not followed. Development Clients, and webhooks when `IAM_ENV=dev`, may use http on loopback.

## 6. Platform Admin safeguards (ADR 0005)

- Passkey-only, with 15 min idle / 1 h absolute sessions; the console can be restricted by IP or VPN at the load balancer ([11](11-operations.md) §2).
- A reason is required on every action, the action is audited, and the affected Tenant Admins and Accounts are notified.
- No impersonation. Granting the Platform Admin role requires an existing Platform Admin plus a reason.

How it is built (123ru7v3che, `internal/platformadmin`):

- **A session of its own.** The console has its own sign-in page, cookie (`__Host-iam_platform`, `SameSite=Strict`) and IAM Sessions. An ordinary IAM Session never opens the console, not even a Platform Admin's, and a console session opens nothing else. So a stolen everyday session gives no power over the Platform.
- **Passkeys of Platform Admins** are added and removed in the console only, after a recent sign-in there. The account portal, `/api/v1/me` and the sign-in pages refuse it: a stolen password could otherwise add a passkey and open the console with it. The last one that can sign in cannot be removed. Only a passkey that asked for a PIN, fingerprint or face counts, since the console's sign-in requires it.
- **Checked on every request.** The session, that the Account is active and that it still has the role. Removing the role also ends its sessions.
- **The reason of the visit** is asked at the sign-in and is recorded with everything the Platform Admin looks at. Each change asks for its own. The service refuses to work without one, whatever the page or the API lets through.
- **One hour, whatever happens.** Using the passkey again makes the sign-in recent but does not move the end of the session.
- **A recent passkey sign-in** (10 min) is needed to give the role, add a Member directly or delete a Tenant.
- **Not from a Tenant.** `platform:*` is not among the scopes a Client can have, and the role is a row that only a Platform transaction can write (RLS).
- **Nobody is locked out.** The last Platform Admin who can sign in cannot lose the role or delete their Account. A Platform Admin who loses every passkey gets back in through another one, who removes the role, resets the MFA and gives the role again. If there is no other one, the role has to be removed in the database before `iam admin bootstrap` works again ([11](11-operations.md) §4): the IAM cannot know that a device is lost.

## 7. Threat model (STRIDE summary)

| Threat | Example | Mitigation |
|---|---|---|
| **S**poofing | Credential stuffing, phishing | Breached-password check, rate limits, MFA, passkeys (phishing-resistant), Tenant can require `phishing_resistant` |
| **S**poofing | Stolen auth code | PKCE S256, 60 s single-use codes, exact redirect URIs |
| **T**ampering | Forged token | ES256 signatures, `alg` allow-list, `kid` from our JWKS only |
| **T**ampering | Audit log edited | Append-only database role, hash chain, verification job |
| **R**epudiation | Admin denies an action | Audit with actor, reason, IP; Platform Admin reason required |
| **I**nformation disclosure | Cross-tenant data leak | `tenant_id` from the token only, RLS, `404` on foreign IDs, audit visibility scoped per actor |
| **I**nformation disclosure | Account enumeration | Identical responses and timing (F1, F7, F12) |
| **D**enial of service | Login flood | Bounded argon2 pool, rate limits, LB limits; services validate tokens locally |
| **D**enial of service | SMS pumping | SMS fraud controls above |
| **E**levation of privilege | Tenant Admin grants themselves Platform access | Platform scopes never grantable by Tenants; `first_party` and Platform Roles set by Platform only |
| **E**levation of privilege | Refresh token theft | Rotation + reuse detection, Grant revocation, short access tokens; DPoP in v2 |
| **E**levation of privilege | Service misses the `tenant_id` check | Go middleware enforces it, plus the conformance CLI in each service's CI (10-integration-guide) |

## 8. Verification

- **OpenID Foundation conformance suite** (Basic OP, Config OP, Dynamic-less), run in CI against a test deployment.
- `gosec`, `govulncheck`, `staticcheck` in CI; container image scan (Trivy); dependency updates (Renovate/Dependabot).
- Unit tests plus integration tests on real PostgreSQL/Redis (testcontainers); a cross-tenant isolation test suite that tries every endpoint with a foreign `tenant_id`.
- Browser tests (Playwright) of CSRF, CSP and foreign Tenant IDs on the real pages ([11 §10](11-operations.md)).
- An external penetration test before the first production Tenant.

## 9. Compliance (open)

Hosting location and applicable data-protection law are **not decided yet** (likely Ethiopia's Personal Data Protection Proclamation No. 1321/2024; GDPR if EU users). The design already supports data minimization, deletion with a grace period, audit scrubbing, export, and single-region data residency.
