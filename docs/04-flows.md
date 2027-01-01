# 04: Flows

Every interaction, as a sequence diagram. Participants: **UA** = browser or mobile app, **RP** = Client application, **IAM** = this system, **API** = resource server, **R** = Redis, **DB** = PostgreSQL.

---

## F1. Interactive login (authorization code + PKCE) with tenant selection

```mermaid
sequenceDiagram
  autonumber
  participant UA
  participant RP as Client app
  participant IAM
  participant R as Redis
  participant DB
  UA->>RP: open app
  RP->>RP: create state, nonce, code_verifier
  RP-->>UA: 302 /oauth/authorize?...&code_challenge=S256(..)
  UA->>IAM: GET /oauth/authorize
  IAM->>DB: load Client (cached in R), validate redirect_uri exactly, PKCE present
  IAM->>R: store AuthRequest (10 min TTL)
  alt IAM Session cookie valid
    IAM->>IAM: skip credential entry
  else no session
    IAM-->>UA: 302 /login?authRequest=...
    UA->>IAM: submit Identifier (email / phone / username)
    IAM->>DB: lookup Identifier (no error if missing: show the same next step)
    UA->>IAM: password or passkey
    IAM->>IAM: argon2id verify (bounded pool) / WebAuthn assertion
    IAM->>R: rate-limit counters
  end
  IAM->>IAM: resolve Active Tenant (Tenant Client → tenant param → last used → chooser)
  opt several eligible Memberships
    IAM-->>UA: tenant chooser
    UA->>IAM: pick Tenant
  end
  IAM->>IAM: evaluate effective Policy (Tenant ∩ Client) → Step-up needed?
  opt Step-up (see F2)
    IAM-->>UA: MFA / enroll / verify phone / change password
  end
  opt Third-party Client and scopes not yet consented
    IAM-->>UA: Consent screen (only the new scopes)
    UA->>IAM: allow (stored per Account, Client, Tenant) or decline (access_denied to the Client)
  end
  IAM->>DB: create/refresh IAM Session, create Grant, audit login.succeeded
  IAM->>R: store auth code (60 s, single use)
  Note over UA,IAM: the callback answers only the browser whose IAM Session finished the login
  IAM-->>UA: 302 redirect_uri?code=...&state=...
  UA->>RP: callback
  RP->>IAM: POST /oauth/token (code, code_verifier, client auth)
  IAM->>R: consume code (atomic), check PKCE
  IAM->>IAM: assemble claims (Claim Mapping), sign ES256
  IAM-->>RP: id_token, access_token, refresh_token
  RP->>RP: verify id_token (iss, aud, nonce, signature, tenant_id)
```

**Account enumeration protection:** an unknown Identifier still goes through the same next step and the same timing (a dummy hash), and gets a generic error.

---

## F2. Step-up when entering a stricter Tenant

Alice is a Member of Tenant A (`mfa: required, password_min: 12`) and Tenant B (no rules). She is logged in with a password only and opens an app in Tenant A.

```mermaid
sequenceDiagram
  autonumber
  participant UA
  participant IAM
  participant DB
  UA->>IAM: /oauth/authorize (Active Tenant = A)
  IAM->>IAM: session amr=[pwd], policy A requires mfa
  alt Alice has TOTP or passkey enrolled
    IAM-->>UA: prompt second factor
    UA->>IAM: TOTP code / passkey
    IAM->>DB: session.amr += [otp], acr = mfa
  else no MFA enrolled
    IAM-->>UA: forced MFA enrollment (passkey or TOTP)
    UA->>IAM: enroll + verify
  end
  opt password shorter than A's minimum (known from the length recorded at set time)
    IAM-->>UA: must change password to satisfy Tenant A
  end
  opt A requires a verified phone
    IAM-->>UA: add + verify phone by SMS code
  end
  IAM-->>UA: continue F1 at "Consent / issue code"
```

The Step-up result lives on the **IAM Session**, so it also counts for Tenant B. Tenant B never forces anything on Alice.

Pages (123ru7v3chj): the provider sends the browser to `/login/stepup` instead of to the callback. That page shows the first step still needed and posts to `/login/stepup/{password,totp,recovery,enroll,new-password,code/send,code/verify}`. Each success comes back to `/login/stepup` until nothing is left, and then the browser continues at the callback. The rules and what is not supported yet are in docs/06 §4 "Details (decided in 123ru7v3chj)".

---

## F3. Silent SSO into a second app

```mermaid
sequenceDiagram
  participant UA
  participant RP2 as App 2
  participant IAM
  UA->>RP2: open App 2
  RP2-->>UA: 302 /oauth/authorize (prompt omitted)
  UA->>IAM: IAM Session cookie present and valid
  IAM->>IAM: resolve Tenant, Policy satisfied? (max_age, acr)
  IAM-->>UA: 302 callback with code (no UI)
  RP2->>IAM: token exchange → tokens
```

If the policy is not satisfied (for example App 2 has `reauth.max_age = 15m`), it falls back to the F1 credential prompt or F2. If App 2 is a Third-party Client asking for a scope the Account has not agreed to there, the Consent page comes first (F1).

---

## F4. Tenant switch

1. The Client sends `/oauth/authorize?tenant=other&prompt=select_account` (or the user picks from the chooser).
2. The IAM Session is reused. The Membership in the target Tenant is checked, then F2 Step-up for that Tenant's policy.
3. A new Grant is created for *(session, Client, new Tenant)*, and new tokens are issued with the new `tenant_id`.
4. The Client should drop the old Tenant's tokens.

---

## F5. Refresh with rotation and reuse detection

```mermaid
sequenceDiagram
  autonumber
  participant RP
  participant IAM
  participant DB
  RP->>IAM: POST /oauth/token grant_type=refresh_token
  IAM->>DB: SELECT refresh by sha256(token) FOR UPDATE
  alt token active, Membership active, Client enabled for Tenant
    IAM->>DB: mark used, insert new token (same family), touch Grant
    IAM-->>RP: new access_token + new refresh_token
  else token active, but Membership / Tenant / Client enablement no longer holds
    IAM-->>RP: 400 invalid_grant (nothing written; token unchanged)
  else token used within the last 2 s (concurrent use, e.g. two tabs)
    IAM-->>RP: 400 invalid_grant (nothing revoked)
  else token already used (replay)
    IAM->>DB: revoke whole family + Grant + IAM Session
    IAM->>DB: audit + outbox security.refresh_reuse_detected
    IAM-->>RP: 400 invalid_grant
  else expired / revoked
    IAM-->>RP: 400 invalid_grant
  end
```

Role changes take effect at the next refresh (at most one access-token TTL later), or immediately for Clients that use introspection.

The token must belong to the authenticated Client before any of this runs: another Client presenting it gets `invalid_grant` and nothing is revoked. A revoked Grant is never revived; the owner signs in again (new IAM Session, new Grant). With `offline_access`, refresh outlives the browser session's idle and absolute timeouts; revoking the IAM Session ends it. M1 re-checks the Client and the Grant; M2 adds the Membership, the Tenant and the Client's enablement for it (checked in the rotation's transaction after replay detection and before the token is marked used: a replay still revokes everything, a refusal changes nothing); Policy lifetimes join in M3.

---

## F6. Service Client calling the Management API (client credentials)

```mermaid
sequenceDiagram
  participant BE as Tenant backend
  participant IAM
  BE->>IAM: POST /oauth/token grant_type=client_credentials<br/>client_assertion (private_key_jwt), scope=users:create
  IAM->>IAM: verify assertion (iss=sub=client_id, aud = exactly the token endpoint or the issuer, jti unused, exp ≤ 5 min ahead)
  IAM-->>BE: access_token (sub=client, tenant_id=its tenant, scope)
  BE->>IAM: POST /api/v1/users (Bearer, Idempotency-Key)
  IAM->>IAM: tenant_id taken from the token only, then scope check
  IAM-->>BE: 202 {invitation_id, membership_id, status}
```

Decided in 123ru7v3k7b: the Management API reads the Service Client and its Tenant on every call. Disabling the Client, suspending the Tenant or taking a scope away therefore counts at once, also for tokens already issued. The checks run before the request's parameters are read: operation served (`404`), token (`401`), scope (`403`).

---

## F7. Creating a user through the API (onboarding)

```mermaid
flowchart TD
  A[POST /api/v1/users<br/>identifier, attributes, roles, onboarding_method?] --> B{method allowed?<br/>request ⊆ client ⊆ tenant}
  B -- no --> E[422 onboarding_method_not_allowed]
  B -- yes --> C{Identifier already<br/>belongs to an Account?}
  C -- yes --> D[Create pending Membership + Invitation<br/>notify Account; never touch credentials]
  C -- no --> F[Create Account status=pending<br/>+ pending Membership]
  F --> G{method}
  G -- email_link --> H[Email single-use link, 24–72 h]
  G -- sms_code --> I[SMS short link / code]
  G -- temp_password --> J[Set caller-supplied temp password<br/>must_change=true; never echoed back]
  D --> K[202 Accepted<br/>same response shape in every case]
  H --> K
  I --> K
  J --> K
```

The `temp_password` method is only possible for **new** Accounts. For an existing Account it silently falls back to an Invitation. The response does not say whether the Account already existed (only `202` plus an `invitation_id`). For the same reason, the **caller supplies** the temporary password in the request and it is never returned. If the IAM generated one and returned it only for new Accounts, the presence of that field would reveal whether the Account already existed. For an existing Account the supplied password is discarded and the Account receives an Invitation instead.

Decided in 123ru7v3k7d (`internal/onboarding`):

- **Every method sends an Invitation** to the Identifier in the request, with the same text for a new and an existing Account. `email_link` needs an email address and `sms_code` a phone number (it sends a link by SMS); `temp_password` works with both. The person activates or accepts through the link (F8). The temporary password is checked and stored with `must_change`; the person enters it once, on the link's page, and replaces it (F8).
- **Same work in both cases.** The temporary password is checked and hashed before the lookup. For an existing Account the writes that create one are made for a random address and rolled back. Both take the platform audit chain's lock before the lookup and hold it to the end, so creates run one after another and a second request sent meanwhile waits, and is answered, the same way in both cases. Every check that can refuse the request ignores whether the Account exists, or gives the same answer either way.
- **What the Tenant can see.** `membership.invited` and the `role.assigned` of a pending Member have no `account_id` in the outbox payload: the same one twice would reveal an earlier Account. The Tenant's audit rows do hold it, so the audit API leaves it out unless the Membership is accepted (docs/07 §3). The Invitation keeps the Identifier and profile as given, to show those instead of the Account's.
- **Already in the Tenant**, in any state: `409 already_member`. This is about the caller's own Tenant only.
- **The link's token** is made by the worker when it sends (`invitation.send`, an internal event), so it is never stored: only its SHA-256 is. Every send, also a retry, makes a new token and ends the earlier link. A retry held back by a limit or the SMS budget leaves the earlier link working; asking to send it again (F8) ends it at once. A closed or expired Invitation is not sent. Each try is audited in the Tenant (`invitation.sent`, `invitation.send_failed`).

---

## F8. Invitation acceptance

1. The Account receives a link `/invite/{token}` (works until it is answered or expires).
2. If not logged in, they log in, or activate if the Account is new (set password; MFA, if the Tenant Policy requires it, is enrolled at the first sign-in).
3. The page shows the Tenant name, the inviter and the Roles. The user accepts or declines.
4. Accept: Membership `pending → active`, audit, `membership.created` webhook. Decline: Membership deleted, `membership.removed` (reason `declined`).
5. Platform Admin direct assignments (ADR 0005) skip this step: the Membership is `active` immediately, with notifications sent to the Tenant's admins and to the Account.

Decided in 123ru7v3k7e (`internal/web/invite.go`, `internal/onboarding`, `internal/tenancy/answers.go`):

- **Opening the link changes nothing**, since mail scanners open links too. Activating, signing in and answering are form posts. The link works until the Invitation is answered, so a person can come back to it.
- **A new Account** sets its password on the link's page. The link proves the Identifier, which becomes verified, and the Account becomes `active` (`account.activated`). With `temp_password` the temporary password is asked for too, and must be replaced by another one. It is asked for only by the Invitation it came with: another Tenant's Invitation cannot know it. It never signs in by itself, because the Account is `pending` until then; Step-up also asks for a new password (rule 6) should `must_change` ever be set on an active Account.
- **MFA** is enrolled by Step-up (F2) when the person first signs in to the Tenant, before any token is issued, not on the link's page. Accepting gives no session in a Tenant and no token, so nothing is reachable without the second factor. The page says that it will be asked for.
- **An existing Account** signs in on the link's page with its password. Someone who uses only a passkey signs in to an application first and opens the link again. A browser signed in to another Account is told so, and can switch.
- **Who can answer:** only the invited Account, signed in, with the invited Identifier verified. The one exception is that a new person may decline with the link alone, so nobody has to make an Account to say no.
- **Declining or cancelling deletes the Membership, and the Invitation with it.** The audit log keeps what happened. `membership.removed` has a `reason` (`declined`, `invitation_cancelled`; for a Member `removed`, `left`, or `account_deleted` for F15), and no `account_id` if the Membership was `pending`. `membership.created` is the first event that names the Account.
- **One answer for every link that does not work** (used, replaced, cancelled, expired, a suspended Tenant, a disabled Account, or made up): `410` and the same page. Opening an expired one is audited in the Tenant (`invitation.refused`), at most once an hour per Invitation.
- **Sending again** gives a new lifetime and a new link; the earlier link stops at once. The Tenant Policy's `resend_limit_per_day` counts per Invitation and UTC day. An expired Invitation can be sent again or cancelled; its Membership stays `pending` until then.
- **Expiry** is by time. A worker job marks expired Invitations every 15 minutes and audits each (`invitation.expired`).
- Links are not traced: a span would record the path. A proxy in front of the IAM must not log the path of `/invite/` either.

---

## F9. Logout (RP-initiated + back-channel)

```mermaid
sequenceDiagram
  participant UA
  participant RP1 as App 1
  participant IAM
  participant W as Worker
  participant RP2 as App 2
  UA->>RP1: Logout
  RP1-->>UA: 302 /oidc/logout?id_token_hint&post_logout_redirect_uri
  UA->>IAM: end session
  IAM->>IAM: verify id_token_hint (required), revoke IAM Session (sid) + all its Grants (refresh tokens), clear cookie
  IAM->>W: outbox: backchannel logout for each Grant
  W->>RP1: POST logout_token (sid)
  W->>RP2: POST logout_token (sid)
  IAM-->>UA: 302 post_logout_redirect_uri
```

---

## F10. Admin revocation (Tenant scope)

A Tenant Admin (or a Service Client with `sessions:revoke`) revokes Alice in Tenant A:
- Revokes all Grants with `tenant_id = A` for Alice, triggers back-channel logout for those Clients, and sends a `grant.revoked` webhook.
- Alice's IAM Session and Tenant B Grants are **untouched**.

A Platform Admin can revoke the IAM Session globally (with a reason, audited and notified).

**Automatic triggers:** password change or MFA reset → revoke all other sessions; Membership suspended or removed → revoke that Tenant's Grants; Account disabled → revoke everything; Client disabled for a Tenant → revoke those Grants.

Details (decided in 123ru7v3cj1):

- **One path.** Every revocation goes through `internal/session`:
  - `RevokeAccountGrantsInTenant` (inside the caller's Tenant transaction) revokes an Account's Grants in one Tenant.
  - `RevokeInTenant` (also inside the caller's Tenant transaction) is the admin action F10 describes (audited `grants.revoked` on the Tenant's chain).
  - `Store.EndAccountSessions` (inside the caller's transaction) ends all of an Account's sessions but one.
  - `Store.RevokeSession` ends one session of an Account for a Platform Admin.

  `POST /members/{mem}/sessions:revoke` calls `RevokeInTenant` through `tenancy.RevokeMemberGrants` (123ru7v3k7f). The Platform console and its API (`:revoke-sessions`, `:disable`, `:reset-mfa`, docs/07 §4) call these too (123ru7v3che).
- **The Tenant console** has no Grant to revoke, and a session may have opened nothing else. So signing a Member out, or suspending them, also sets `memberships.sessions_revoked_at`: a session that authenticated before it must do so again to enter that Tenant's console (123ru7v3chd).
- **Same transaction.** Revoking a Grant always revokes its refresh token family. The `grant.revoked`, `logout.backchannel` (docs/03 §8) and `session.revoked` outbox events and the audit records are written in the transaction that revokes. Back-channel logout (F9) and the webhooks consume the outbox. `grant.revoked` carries its Tenant. `session.revoked` carries none, since an IAM Session spans Tenants, so each Tenant learns of a global revocation through the `grant.revoked` events of its own Grants. Each event carries a `reason`, and the rows a `revoked_reason`. `grant.revoked` says `session_ended` instead of the last three, which are about the Account (docs/03 §9):
  - `revoked_by_admin`
  - `membership_suspended`
  - `membership_removed`
  - `client_disabled`
  - `tenant_suspended`
  - `password_changed`
  - `mfa_reset`
  - `account_disabled`
- **Code exchanges in flight** (123ru7v3k7f). An exchange holds the enabled Client (123ru7v3k7g) and the active Membership in the active Tenant while it creates the Grant, and refuses if a Grant of the session was revoked in the Tenant since it last authenticated. Suspending, removing and `sessions:revoke` lock the Membership, so they either find the new Grant and revoke it, or the exchange fails with `invalid_grant`.
- **Lock order.** The Client (its row, or for a Platform Client its enablement in the Tenant or, for the Claim Mapping, an advisory lock), the policies (the Tenant Policy's row, which stands for every policy of the Tenant), Membership, Roles, attribute definitions, Grant, refresh tokens, audit chain. A refresh therefore locks its Grant before the token. Any other order can deadlock with a revocation. A webhook endpoint, then its deliveries, are locked before the audit chain and with none of the others.
- **Triggers:**
  - `Passwords.Set`, `Reset` (F12) and `Change` end the other sessions (`Change` keeps the session making it). The sessions end in the transaction that stores the hash.
  - `mfa.Service.Reset` removes every factor and the recovery codes, and ends the other sessions. The admin-assisted reset of F12 keeps none.
  - `tenancy.SuspendMember` and `RemoveMember` revoke the Tenant's Grants. Suspending a suspended Membership writes nothing.
  - `identity.DisableAccount` ends every session.
  - `clients.SetEnablement` (disabling) revokes the Client's Grants in the Tenant.
  - `tenancy.SuspendTenant` revokes every Grant in the Tenant (F15).
- **Platform Admin.** Every one of these actions by a Platform Admin needs a reason (`session.RequireReason` refuses it before any work, and the audit log refuses it too). The Account is told through the outbox (`account.security_notice`, with the admin's reason), which the worker sends by email or SMS (F12). `RevokeSession` is for Platform Admins only.
- **Coming back.** A session cut off in one Tenant (by an admin, its Membership or the Client being disabled) keeps its IAM Session. To enter that Tenant again, with any Client, it must authenticate again since the latest such revocation there (Step-up rule 1). The Grant is then renewed, so a stolen session cookie alone does not get back in. A suspended Membership or a disabled Client still blocks it until it is reactivated.
- **Cache.** Ended sessions leave the lookup cache when they end. A trigger running in its caller's transaction drops them before that transaction commits, so a lookup in between can cache the old state for at most the cache's one minute.

---

## F11. Session limit enforcement

At Grant creation, count the distinct active IAM Sessions holding Grants for *(Account, Tenant)*, or *(Account, Client)* when the Client sets its own limit. If the count is above `session.max_active`:
- `evict_oldest`: revoke the oldest session's Grants for that scope, then continue
- `deny_new`: show "too many active sessions" with a list of devices the user may revoke

Details (scope, locking, what counts as new, signing in again after an eviction): docs/06 §4 "Session limits (decided in 123ru7v3chx)". The page is `/login/stepup` (rule 7), and a device is signed out with `POST /login/stepup/sign-out`.

---

## F12. Password reset and account recovery

1. "Forgot password": enter an Identifier. The response is always "if it belongs to an account, we sent it a code".
2. A code is sent to the verified email or phone (single use, 15 min).
3. The user sets a new password (breached-password check, Policy length) → revoke all IAM Sessions → audit + notification.
4. If MFA is enrolled, it must still be passed after the reset (a recovery code is accepted).
5. Lost MFA and no recovery codes: an **admin-assisted reset** by a Platform Admin, with a reason, audit and notification to the Account. The user then re-enrolls at next login.

Details (decided in 123ru7v3cj6, `internal/recovery`):

- **Pages.** `/login/reset` asks for the Identifier, `/login/reset/send` sends the code, `/login/reset/code` checks it and `/login/reset/password` sets the password. They return to the sign-in request they were opened from, but also work without one: it lasts 10 minutes, less than a slow email may take. The reset does not sign the user in.
- **Code, not link.** A code cannot be used up by a mail scanner that opens links, and stays in the browser that asked. It has 8 digits, because anyone can ask for one and it alone replaces the password.
- **Same answer for everyone.** A code is made, throttled and checked for every well-formed Identifier. Finding the Account and sending happen after the answer, so neither the page nor its time tells whether an Account exists. A code that cannot be sent is only logged. The audit record of a wrong code (`password.reset_failed`) names no Account.
- **Who gets a code.** A verified Identifier of an active Account, except the phone of its SMS factor: that phone would be both the reset and the second factor. An SMS is paid by the first Tenant (by slug) where the Account is an active Member and whose Policy sends to that country; without one, no SMS is sent.
- **New password.** A right code is exchanged for a one-time ticket (15 min), so a refused password does not cost a new code. The minimum length is the longest any of the Account's Tenants asks. Setting it uses up the ticket, ends every IAM Session, stops every other ticket and code of the Account (a ticket holds when the password it replaces was set), and writes `credential.changed` and the notice, in one transaction. It also lifts the failed-password lock of the Identifier used. A sign-in or password change that checked the old password, but has not finished, is refused.
- **MFA after a reset.** `password_credentials.mfa_pending` makes the Step-up ask for a factor the Account has, whatever the Tenant's Policy asks, until one is passed. A Tenant that cannot send the code of an Account's only factor (SMS) refuses the login meanwhile.
- **Admin-assisted reset.** `mfa.Service.Reset` does it, called from the Account's page in the Platform console or `POST /api/v1/platform/accounts/{acc}:reset-mfa` (123ru7v3che). The factors of a Platform Admin cannot be reset: the role is removed first, because an MFA reset would otherwise be a way to take over the console.
- **Notices.** The worker sends `account.security_notice` (`internal/notice`) to the Account's verified email in its language (docs/09), or by SMS when it has only a phone. The notice of a password reset goes to every verified Identifier, because one of them may be how a thief got in. An SMS is paid by the Tenant that caused the notice, or else as above; one that no Tenant pays for is only logged.

---

## F13. MFA enrollment

- **TOTP:** generate a secret → show the QR code (`otpauth://`) → confirm with a code → store the secret envelope-encrypted → issue 10 recovery codes (shown once, stored hashed).
- **Passkey:** WebAuthn `navigator.credentials.create` with `rp.id = iam.example.com` and `userVerification = preferred` → store the credential ID, public key and sign count. Details: "Passkeys" below.
- **SMS (only if the Tenant enabled it):** verify the phone → mark it usable as a factor (`amr: sms`, never `phr`). Details: docs/06 §4 "Phone and SMS (decided in 123ru7v3cht)".

Details (decided in 123ru7v3chm, `internal/mfa`):

- TOTP is RFC 6238 with HMAC-SHA1, 6 digits and 30 s steps (what authenticator apps read from the `otpauth://` URI), and a 160-bit seed. The seed is sealed with the master key; the AAD binds it to its credential and Account, so a copied ciphertext does not open.
- An enrollment stays unconfirmed (never used to verify) until a code from the app confirms it, within 15 minutes. Starting a new one drops the old unconfirmed one.
- A code is accepted from the current step or one step either side. Its step becomes `last_used_step`, and only a newer step is accepted after it, so a code works once even when two requests race.
- Recovery codes are issued on a confirmed enrollment when the Account has no unused ones (its first factor, or all spent), shown once as `XXXXX-XXXXX`. Each works once, and the number left is returned. Case, dashes and spaces are ignored. Removing the Account's last factor deletes them: they back up a factor and are not one on their own.
- Wrong TOTP and recovery codes share one per-Account limit (the failed-password policy in docs/08 §5: back-off from the 5th failure in 15 minutes, a 15-minute lock from the 10th). A success clears it.
- Audit events, success and failure (on the Account's own chain when the Account acts, per `audit.Event.ChainKey`): `mfa.enrolled`, `mfa.removed`, `mfa.verified` and `mfa.recovery_code.used`. `mfa.enrolled` and `mfa.removed` are also outbox events (never webhooks: docs/03 §9).
- A verified factor is recorded on the IAM Session (`session.Store.AddFactor`, which also checks the session belongs to the Account that proved it). The amr gains `otp` or `rc`, and acr becomes the strongest level the amr values reach (`urn:iam:acr:mfa`, or `phr` with a passkey). The session row is locked, so concurrent Step-ups never lower acr. `auth_time` stays the time of the primary login.
- Confirming an enrollment proves possession of the new factor only. Whether a session may enrol one, and whether enrolling satisfies a Step-up, is decided by the Step-up engine.
- The login screens that prompt for a code or force enrollment come with the Step-up engine (123ru7v3chj). Managing factors is the account portal's: see "In the account portal" below.

Passkeys (decided in 123ru7v3chq, `internal/mfa/passkey.go`):

- **Three uses.** A passkey signs in alone from the first page (no Identifier and no password), is a second factor in a Step-up, and re-authenticates in place of the password. Signing in and re-authenticating require user verification (PIN, fingerprint, face); as a second factor, and when registering, it is only preferred, so a security key without a PIN still works beside a password.
- **Signing in names nobody.** The options of the first page are the same for everyone, and the browser offers what it has. The passkey tells the Account (its user handle is the Account ID, which is no personal data). A refused passkey gets one generic message and is audited as `login.failed` with the reason `bad_passkey`, on the Account if the passkey is known.
- **Ceremonies.** The challenge is kept in Redis for 5 minutes (`wa:{id}`), is used up by the first answer, and counts only for the sign-in request, Account and step it was begun for. The only origin accepted is the issuer's, and `rp.id` is its host. So `IAM_ISSUER` needs a host name, not an IP address, and changing that host makes every registered passkey useless.
- **Level.** acr becomes `urn:iam:acr:phr`. amr is `hwk` for a passkey bound to its device and `swk` for one that can be synced (backup eligible).
- **Enrollment** is offered at the forced enrollment, where the Policy allows `passkey`. The Account is told by a security notice, because a passkey signs in without the password and outlives a password reset. An authenticator that already holds one of the Account's passkeys is not registered twice. The IAM Session must still be active when the passkey is stored, so an MFA reset or a disabled Account stops an enrollment under way. No attestation is asked for, because nothing decides on the authenticator's make. Like SMS, a passkey issues no recovery codes: an Account that loses its only factor needs an MFA reset (F12), which deletes its passkeys.
- **Sign count.** An assertion whose counter did not grow may come from a copied passkey. It is flagged (`mfa.passkey_sign_count_regression` in the audit log, and a warning in the server log) and the login goes on, because some authenticators count badly. The highest count seen is kept. Synced passkeys usually always send 0, which is not a regression.
- **JavaScript.** Passkeys need it (`static/passkey.js`, plain JavaScript). Their buttons stay hidden without it, and every other way to sign in works as before.
- **In the account portal** (123ru7v3chc, `internal/account`). `/account/security` and `/me/credentials/*` add and remove authenticator apps, passkeys and the SMS factor, and issue new recovery codes (shown once; the old ones stop working).
  - Each needs a recent sign-in, and the second factor if the Account has one (docs/08 §4). Removing a factor ends the Account's other IAM Sessions (`mfa_reset`), and removing the last one deletes the recovery codes.
  - An enrollment begun before the Account got a second factor cannot be completed by an IAM Session that has not passed it.
  - The phone that receives the codes cannot be removed as an Identifier before the SMS factor is turned off.
  - SMS codes are sent on the account of a Tenant of the Account that allows them. If none does any more, an Account whose only factor is SMS cannot pass it and needs an MFA reset (F12).
- **Platform Admins** sign in with a passkey only (docs/08 §6). The Platform console has its own sign-in, which takes nothing else, and its own IAM Sessions. Their passkeys are added and removed in the console only.

---

## F14. Platform Admin direct membership assignment

1. The Platform console requires a **reason** (for example a ticket ID). The Platform Admin session must be passkey-authenticated and recent (10 minutes).
2. The Membership is created `active` with Roles, and Tenant Attributes where the Tenant requires some.
3. Audit `platform.membership.assigned` (actor, reason, target).
4. Notifications are sent to the Tenant Admins and to the Account. A webhook is sent to the Tenant.

Decided in 123ru7v3che (`internal/platformadmin`):

- **The first Tenant Admin.** A new Tenant has nobody who could invite anybody. So the direct assignment can also mark the Member as a **Tenant Admin** (`memberships.tenant_admin`). Neither an Invitation nor a Service Client can. From then on a Tenant Admin makes other Members Tenant Admins, or takes that away, in the Tenant console (123ru7v3chd, `tenancy.SetTenantAdmin`): never for themselves, and with a recent sign-in. Nor can they suspend or remove themselves, and two cannot do it to each other at once, so the console never leaves a Tenant without one. A Tenant can still lose its last one: they may leave it (F15), and a Service Client or a Platform Admin may remove them. A Platform Admin then assigns a new one. It is audited as `membership.updated` with `tenant_admin`, and the Account gets a security notice.
- **Who is told.** The Account, and every active Tenant Admin of the Tenant except the Account itself, each by `account.security_notice` with the reason. A Tenant without Tenant Admins has nobody to tell; its webhooks still hear of the Membership.
- **Who is not.** What changes an Account as a whole (disabled, enabled, MFA reset, sessions ended) is told to the Account alone. Its Tenants learn what concerns them from the `grant.revoked` events of their own Grants (F10); more would tell each Tenant about the person's life outside it (ADR 0002).
- **Only active ones.** The Tenant and the Account must be active. The Account is named by its ID, which the console finds from a full email address, phone number or username; there is no search by a part of one.

---

## F15. Tenant offboarding and Account deletion

- **Tenant:** `active → suspended` (Grants revoked, logins blocked, Service Clients dead; can be restored for 30 days) `→ deleted` (purge Memberships, Attributes, Roles, Tenant Clients, Policy; the audit log is kept until retention ends). Accounts are kept.
  - **Suspending and restoring** (`tenancy.SuspendTenant`, `RestoreTenant`, from the Platform console). Suspending revokes every Grant in the Tenant (`tenant_suspended`) and publishes `tenant.suspended`. Sign-ins, refreshes, Service Clients and Invitation links all need an active Tenant, so they stop at once; nothing else changes. Restoring only makes the Tenant active again: all it had is there, and its Members sign in again.
  - **Deleting early.** A Platform Admin can delete a suspended Tenant before the 30 days are over, with a recent sign-in; the page also asks for its slug. It does what the purge does. A Platform Admin's action in the Tenant's life (changed, suspended, restored, deleted) is told to its Tenant Admins.
  - **The purge** (job `tenant_purge`, hourly) deletes the Tenant's row and so everything that refers to it, then puts back a row with the ID, slug and name and status `deleted`: the audit log needs the name, and nobody else may take the slug. A test fails for a table with a `tenant_id` that would keep its rows. No `membership.removed` is published: the endpoints that would hear it are purged too.
- **Account self-delete:** revoke everything → end Memberships (webhooks with `account_deleted`) → 14-day grace period (can be cancelled) → purge Credentials and Global Profile; audit rows keep the Account ID but have personal data scrubbed.
  - **Asking for it** (123ru7v3chc): `/account/delete` or `POST /me:delete`, with a recent sign-in and the second factor (docs/08 §4). One transaction sets the Account `pending_deletion`, ends its Memberships (with their Roles, Grants and Invitations) and its IAM Sessions, and queues a notice to the Account (`account.deletion_requested` in the audit log). Every way in is closed from then on. The last Platform Admin who could open the console is refused.
  - **Cancelling it:** signing in with the right password, on the portal or for a Client, creates no session and offers to keep the Account instead. The offer is a ticket in Redis, good once for 10 minutes. Accepting it makes the Account `active` again (`account.deletion_cancelled`), and the person then signs in as usual, with their second factor. A wrong password gets the usual answer. A passkey does not cancel: a refused passkey tells nothing about the Account. After 14 days it is refused, also before the purge has run. Who has forgotten the password cannot cancel: a reset (F12) serves active Accounts only, so that it tells nothing about the others.
  - The notice of an Account with only a phone is paid by a Tenant chosen before its Memberships end.
  - Memberships do not come back: each Tenant must invite the person again.
  - **The purge** (123ru7v3chk, job `account_purge`, hourly). When the 14 days are over, one transaction per Account ends the Memberships it was given since (an Invitation sent meanwhile), deletes the Account with all that refers to it, scrubs the audit log (docs/05 §5) and writes `account.purged`. Cancelling and purging share the boundary: at any moment exactly one of them is possible. An Account that a Platform Admin disables meanwhile is purged all the same: its owner asked first.
- **Orphaned Account:** no Memberships and no login for 12 months → warning 30 days before → purge.
  - Job `orphaned_accounts`, hourly. An Account that never signed in counts from its creation. The purge needs both: 12 months without a login, and 30 days since the warning. So a worker that was down for long warns first and purges 30 days later. Signing in or a new Membership clears the warning.
  - The warning (`account.orphan_warned`, notice `orphan_warning`) goes to the Account's email. With only a phone it is an SMS, which the active Tenant it signed in to last pays for; if that one sends no SMS there, or there is none, the warning cannot be delivered. The same goes for an Account without any verified address (never activated) and for a message its provider refuses. The Account is still purged on time.
  - A disabled Account is never purged as an orphan: disabling is a Platform Admin's decision, and the purge would let the person register again.
