# 06: Policy Model

## 1. Layers

```
Platform baseline (hard, not configurable: RFC 9700 etc.)
   └── Tenant Policy (set by Tenant Admin)
         └── Client Policy (optional overrides; may only be STRICTER)
               └── Request (e.g. API onboarding_method, prompt, max_age; must fit the above)
```

**Combining rule:** for each setting, the effective value is the *strictest* across the layers. Numbers take the minimum (lifetimes, limits) or the maximum (password length). Sets take the intersection (allowed methods). Booleans that require something use OR (`required = true` wins). A Client Policy that tries to loosen a setting is rejected at save time with a validation error, not silently ignored.

## 2. Tenant Policy schema (JSON, versioned)

```json
{
  "version": 1,
  "identifiers": {
    "required": ["email"],
    "allowed_for_login": ["email", "phone"]
  },
  "password": {
    "min_length": 10,
    "check_breached": true
  },
  "mfa": {
    "required": "none | any | phishing_resistant",
    "allowed_factors": ["totp", "passkey"],
    "remember_device_days": 0
  },
  "session": {
    "idle_timeout": "30m",
    "absolute_lifetime": "12h",
    "max_active": null,
    "on_limit": "evict_oldest"
  },
  "tokens": {
    "access_token_ttl": "10m",
    "refresh_token_lifetime": "720h",
    "refresh_token_idle": "168h"
  },
  "reauth": { "max_age": null },
  "onboarding": {
    "allowed_methods": ["email_link", "sms_code"],
    "default_method": "email_link",
    "link_ttl": "72h",
    "resend_limit_per_day": 3
  },
  "sms": {
    "allowed_countries": ["ET"],
    "daily_budget": 500
  },
  "branding": {
    "display_name": "Acme Farms",
    "logo_asset_id": "ast_...",
    "primary_color": "#1F7A4D",
    "accent_color": "#8A1538",
    "default_locale": "am"
  }
}
```

**Client Policy** has the same shape with every field optional, minus `branding`, `sms` and `identifiers.required`. `mfa.allowed_factors` may also list `sms`: it is off until a Tenant adds it. It is used for things like `session.max_active = 1` on a field app, or `reauth.max_age = 15m` and `mfa.required = phishing_resistant` on a finance app.

## 3. Platform hard limits (cannot be overridden)

| Setting | Bound |
|---|---|
| `access_token_ttl` | 5 – 15 min |
| `password.min_length` | ≥ 8 |
| `password.check_breached` | always true |
| PKCE | required, S256; a confidential Client registered with `pkce_optional` may omit it (ADR 0007); public Clients never |
| redirect URI | exact match, HTTPS (except localhost) |
| auth code TTL | 60 s, single use |
| refresh rotation | always on, reuse detection always on |
| Platform Admin sessions | passkey required, 1 h absolute, 15 min idle (`internal/platformadmin`) |

## 4. Evaluation: Step-up decision

At each `/oauth/authorize` (and at a tenant switch), with *S* = the IAM Session and *P* = effective(Tenant, Client):

1. `S.auth_time` older than `P.reauth.max_age` or the request's `max_age` → re-authenticate
2. `P.mfa.required = any` and `S.amr` has no second factor → MFA prompt or enrollment
3. `P.mfa.required = phishing_resistant` and no passkey in `S.amr` → passkey prompt or enrollment
4. `P.identifiers.required` not all verified on the Account → verify flow
5. Login Identifier not in `P.identifiers.allowed_for_login` → verify one of the allowed Identifiers in this session
6. Password set before `P.password.min_length` grew (we store the length at set time) → change password
7. Session-limit check (F11)

All the results are recorded on the IAM Session (`amr`, `acr`, `auth_time`, `verified_identifiers`), so one Step-up satisfies every Tenant with the same or weaker rules.

### Details (decided in 123ru7v3chj)

- **Where.** `stepup.Evaluate` is a pure function of the effective policy, the session (`auth_time`, `amr`), the request (`max_age`, `acr_values`) and the Account's factors. The provider runs it each time an Active Tenant is set (login, tenant chooser, session reuse, tenant switch), before a code can be issued: an AuthRequest is `Done` only once its session meets the policy. A reused session is read from PostgreSQL, because its factors may have changed in another tab.
- **The Tenant console** (123ru7v3chd). `Provider.EnterConsole` runs the same evaluation with the Tenant Policy (no Client, so no Client Policy and no rule 7) on every request. A second factor the Account has is always asked for, whatever the policy says: a stolen password must not run a Tenant. Re-authentication and factor prompts use the account portal's confirm page; what has to be set up first (a factor, an Identifier, a longer password) is refused with a link to the portal, which stays open.
- **After a password reset** (between rules 1 and 2): an Account that has a second factor passes one of them once, whatever the policy asks or allows (docs/04 F12).
- **Second factor.** A factor counts only if `mfa.allowed_factors` allows it (`otp` is TOTP, `sms` is SMS, `hwk`/`swk` are passkeys). A recovery code (`rc`) backs up the TOTP factor, so it counts for `any` where TOTP is allowed, and never for `phishing_resistant`. With TOTP allowed, an Account that has TOTP is prompted for it; one without an allowed factor must enroll (QR code, then a code from the app, or a new passkey; the enrollment also counts as this session's factor). An Account that has a passkey is prompted for it where `passkey` is allowed. Under `phishing_resistant` only a passkey is prompted for or enrolled, whatever else is allowed. Forced enrollment is what the ticket asks for: an Account with only a password and no factor enrolls its first one at that point.
- **`acr_values`.** These are alternatives in order of preference (OIDC Core §3.1.2.1), so the weakest known value is the minimum: `urn:iam:acr:mfa` asks for `any` where the policy asks less, and `urn:iam:acr:phr` alone asks for `phishing_resistant`. Unknown values are ignored. Discovery advertises `pwd`, `mfa` and `phr`.
- **Re-authentication (rule 1).** The tighter of `reauth.max_age` and the request's `max_age` applies. An authentication done since the authorization request began always counts as fresh, so `max_age=0` (`prompt=login`) is met by the login it forces, and a slow second step never loops back. A session with a Grant revoked in this Tenant (an admin, its Membership, the Client disabled: docs/04 F10) must also authenticate again since that revocation before it enters the Tenant with any Client. Re-entering the password, or using a passkey instead, moves `auth_time` to now and keeps the session's factors. Resetting them would lower the `acr` of the session's Grants in other Tenants at their next refresh.
- **Password change (rule 6).** Also for a temporary password (`must_change`). The form also asks for the current password. The session may be days old, and a cookie alone must not be enough to change it. Wrong current passwords count toward the sign-in back-off.
- **Signed in with a username** (123ru7v3chc). `allowed_for_login` lists only `email` and `phone`: a username proves no address. A session that signed in with one is asked, by rule 5, to prove an Identifier of an allowed kind the first time it enters a Tenant.
- **Signed in with a passkey** (docs/04 F13). No Identifier was used, so rule 5 is met if the Account has a verified Identifier of an allowed kind. Rule 6 waits until the session uses the password, for example to re-authenticate.
- **Steps the IAM cannot run are refused, not skipped.** These are a passkey asked for by `acr_values` where the policy does not allow `passkey`, and any step that needs a code that cannot be sent: no provider is configured, the Tenant's `sms.daily_budget` is 0, or the Account's phone is in a country outside `sms.allowed_countries`. The request ends with `access_denied`, audited as `login.step_up_denied`.
- **Rule 7.** See "Session limits (decided in 123ru7v3chx)" below.
- **`prompt=none`.** Any needed step ends the request with `interaction_required`.
- **Tokens.** When the Step-up is done, the session's `auth_time`, `amr` and `acr` are copied to the AuthRequest. The code exchange then issues them, and a refresh reads them from the session.
- **Audit.** These events go on the Tenant's chain, both best effort: `login.step_up_required`, written once per request when the first decision is made (the Step-up page re-evaluates on every view without writing), and `login.step_up_denied`. A re-authentication is audited as `login.reauthenticated` on the Account's chain, in the same transaction as the session update. Factor events come from `internal/mfa`, and a password change is `credential.changed`.
- **Not in this ticket.** The pages are plain HTML forms like the rest of the login UI, which uses no htmx yet. After the Step-up the flow continues at the Consent page if a Third-party Client needs it (docs/03 §6), else at the code callback.

### Phone and SMS (decided in 123ru7v3cht)

- **Sign-in.** The first page takes an email address or a phone number. A phone is normalised to E.164 (numbers without a country code are read in `IAM_PHONE_REGION`, default ET) and must be a mobile number; premium-rate, toll-free and fixed-line numbers are refused. Like an email, it signs in only once verified. The session records which kind signed in (`login_kind`).
- **Rules 4 and 5.** The page asks for the missing Identifier, sends a code to it and checks it. A new Identifier is stored only after the right code: nobody can reserve someone else's number, and only the person who received the code learns that another Account has it. The proof is recorded in the session's `verified_identifiers`, so a session that signed in with a kind the Tenant does not allow meets rule 5 once it has proved one of an allowed kind.
- **SMS as a factor (rule 2).** Only where the Tenant's `mfa.allowed_factors` lists `sms`; it is not in the platform default. Confirming a phone at the forced enrollment makes it the Account's SMS factor (`sms_factor`, `amr: sms`, `acr: urn:iam:acr:mfa`). It never satisfies `phishing_resistant`. With both `totp` and `sms` allowed the page offers both. SMS issues no recovery codes; an Account that loses its phone needs an MFA reset (F12), which also makes its phones unverified, so a new one can be confirmed (not if a phone is its only way to sign in: then the phone itself must be changed, M5).
- **A password alone never redirects codes.** If the Account has a verified phone, its code goes there and the page shows it masked; the form cannot name another. An Account whose factors are all of a kind this Tenant does not allow must prove one of them before it can enroll another.
- **Nothing is sent by viewing a page**, only by the "send" button, and only after the password.

### Session lifetimes (decided in 123ru7v3chv)

An IAM Session is one browser's sign-in, shared by every Tenant the Account enters there, but `session.idle_timeout` and `session.absolute_lifetime` are set per Tenant (and Client). So:

- **Each Tenant's own limits** are checked by the Step-up engine when the session enters that Tenant, next to rule 1: a session whose `auth_time` is older than the Tenant's `absolute_lifetime`, or that has not been used for longer than its `idle_timeout`, must sign in again there (re-enter the password, which starts both over). A sign-in during the same request always counts. A "use" is entering a Tenant, adding a factor or re-authenticating, in any Tenant: idle time belongs to the browser, not to one Tenant, so a stricter Tenant's idle limit is reset by activity in a looser one.
- **The session row** is valid as long as the loosest Policy it has served allows. A new sign-in creates it with the effective Policy's lifetimes (also when a Step-up follows), or the defaults (30 min idle, 12 h absolute) when the Tenant is chosen afterwards in the chooser; the defaults then stay the floor, since they never shrink. The row keeps its idle window (`idle_timeout_s`) and absolute lifetime (`absolute_s`, counted from `auth_time`). Every use moves `last_seen_at` to now and starts the idle window over (`idle_expires_at`); entering a Tenant also grows both to that Tenant's Policy if it is looser, and a re-authentication moves `expires_at` to `auth_time + absolute_s`. Nothing shrinks, and the idle window never runs past `expires_at`. An idle or expired row is gone for every Tenant: the next sign-in creates a new session.
- **The cookie** expires with the row's `expires_at`; when entering a Tenant grows it, the login UI sets the cookie again with the new expiry.
- **Cache.** Lookup reads through Redis: a session read from PostgreSQL is cached again for at most a minute, because a revocation racing that read could otherwise stay cached longer. Every change to the row drops the cache entry.
- **Refresh tokens** keep their own lifetimes (`tokens.*`, §5 Details); with `offline_access` they outlive the browser session (docs/04 F5). Refreshing does not touch the IAM Session.
- **Device list.** `session.Store.Devices` lists an Account's active sessions with their device label (browser and system, guessed from the User-Agent), user agent, IP, and last use, most recent first, read from PostgreSQL. It is what `GET /api/v1/me/sessions` (docs/07) returns once the Management API exists (M5): the endpoint itself is not in this ticket.

### Session limits (decided in 123ru7v3chx)

- **Scope.** Each layer's `session.max_active` counts in its own scope, so one sign-in can be under two limits. The Tenant Policy's value counts the Account's active IAM Sessions holding an active Grant anywhere in the Tenant. The Client Policy's value (the stricter of its two layers: for every Tenant and for this Tenant) counts only the sessions with Grants for that Client in that Tenant. A Client limit never lifts the Tenant's limit. `on_limit` is the effective one (`deny_new` wins over `evict_oldest`) and applies to both. Sessions in other Tenants are never counted or touched.
- **What is new.** A session that already holds a Grant in the scope is not a new one: entering again, or with another Client in the same Tenant scope, never hits the limit.
- **Where.** The limits are enforced when the Grant is created at the code exchange, in the same transaction, behind an advisory lock per (Account, Tenant). Every Grant creation for the Account in the Tenant takes that lock, limited or not, so two devices signing in at once cannot both get through. Under `deny_new`, the Step-up engine also checks it at the login (rule 7), so the user sees the "too many active sessions" page before any code is issued. The exchange refuses with `invalid_grant` only when another device took the last place in between.
- **`evict_oldest`.** No page. The oldest sessions (by creation) lose their Grants in the scope, with their refresh tokens, until the new one fits. `grant.revoked` is published for each, which back-channel logout (F9) will consume. The evicted sessions keep their Grants elsewhere. Audited as `session.limit_evicted`.
- **`deny_new`.** The page lists the other sessions in the scope of the limit the login exceeds (device label, IP, last use), with a button that signs that session out of the scope, revoking its Grants there (audited `session.limit_signed_out`). Showing the page is audited once per request as `login.step_up_required` with `step: session_limit`. A refused exchange (the race) is audited as `session.limit_denied`.
- **Signing in again.** A Grant revoked by a session limit is renewed when that device signs in again, like one its own Client revoked. The limit then applies to that sign-in. Without this, the device would be stuck on "sign in again" while reusing the same IAM Session.
- **Lowering the limit** changes nothing until the next Grant creation (§5).

## 5. Caching and changes

- The effective policy for each *(tenant, client)* is cached in Redis with key `pol:{tenant}:{client}:{defaults}:{policy_version}`, and the cached entry is dropped whenever the policy version is bumped.
- Changes apply at the next authorize or refresh. Tightening `session.max_active` does not kill existing sessions; the limit is enforced at the next Grant creation. A tenant can also use "revoke all" if it needs to.
- Every policy change is audited along with the before/after difference.

### Details (decided in 123ru7v3chh)

- **Code and schema.** The `policy` package holds the rules. `internal/policy/schema/{tenant,client}-policy.v1.json` are the published JSON Schemas (version 1). `TestSchemaMatchesCode` fails if the settings, bounds or allowed values in the schema and the Go validation drift apart. Durations are Go duration strings in whole seconds (`"30m"`, `"720h"`). Unknown settings and wrong types are refused, and every error names its field path (`tokens.access_token_ttl`).
- **Defaults.** A stored Tenant Policy holds only the settings it changes. `policy.Defaults()` fills the rest, and its values match the lifetimes used before policies existed. A Tenant may move a default either way within the hard limits. Only Client Policies are stricter-only.
- **Bounds beyond §3** keep values sane: idle timeout 1 min–24 h, absolute lifetime 5 min–30 d, refresh lifetimes 1 h–365 d, `reauth.max_age` 1 min–30 d, `max_active` 1–100, password length up to 128, `remember_device_days` up to 90, link TTL 15 min–7 d, up to 10 resends a day, `sms.daily_budget` 0–100000 (0 stops all SMS).
- **Lists.** Every list setting must be non-empty. An empty list would read as "not set" when stored, so it is refused rather than dropped. A Client's `onboarding.default_method` must be one of the methods left after narrowing.
- **Onboarding Methods.** `allowed_methods` takes `email_link`, `sms_code` and `temp_password`. The last is not in the defaults: a Tenant that wants it must allow it.
- **Consistency.** A policy is refused when its settings contradict each other: idle longer than absolute, refresh idle longer than refresh lifetime, MFA required without an allowed factor (`phishing_resistant` needs `passkey`), an empty `allowed_for_login` or `allowed_methods`, or a default onboarding method that isn't allowed. The same check runs on the combination of layers. A Tenant Policy that would conflict with an existing Client Policy in that Tenant is refused, naming the Client. The same applies to a Platform Client's policy for every Tenant that would conflict with any Tenant.
- **Default language.** `branding.default_locale` is for people who chose no language (docs/09, "Languages"). One the IAM has no texts in counts as none.
- **Logo.** `branding.logo_asset_id` must be an image the Tenant uploaded (`POST /assets`); it is checked when a Tenant Policy is saved (123ru7v3k7g).
- **Colours** (123ru7v3chf). `primary_color` is the background of buttons, with white text; `accent_color` is for links and outlines on a white card. If only one is set it is both. Each needs a contrast of at least 4.5:1 with white (WCAG 2.2 AA), or the Policy is refused. In dark mode the IAM lightens the accent until it has the same contrast with the dark card. Policies saved before this rule keep their colour until they are next saved.
- **Rows and scopes.** `client_policies` has one row per Client and Tenant. A Platform Client may also have one row with no Tenant, which applies in every Tenant. That row is checked against the defaults and against every Tenant that enabled the Client: it must be no looser than, and consistent with, each of them. Only platform scope can write that row, while any Tenant's scope can read it (an extra SELECT-only RLS policy). A Tenant Client's rows always name its own Tenant (trigger `client_policies_guard`). A per-Tenant row of a Platform Client may only be stricter than that Client's row for every Tenant. Rows are cleared to `{}` and never deleted, so versions only grow.
- **Strictness of `on_limit`.** `deny_new` counts as stricter than `evict_oldest`, because it never ends a session the user still has.
- **Cache.** The key's version is the sum of the three layers' versions. Versions only grow, so any change produces a new key. "Dropped" therefore means never read again: the old entry expires after 10 minutes, nothing is deleted. Reading the versions is one indexed query. On a cache miss, the layers are read together with their own versions, and the entry is stored under exactly those. Without Redis, the policy is computed on every request. The key also carries a hash of `policy.Defaults()`, so after a deploy that changes a default, no entry of the old build is read.
- **First uses.** At code exchange and at refresh, the access token lifetime, a new refresh token family's lifetime and each refresh token's idle window come from the effective policy. A refresh keeps its family's original absolute end, so tightening the policy never ends a session early. The Step-up engine, session limits and onboarding read the same effective policy in their own tickets.
