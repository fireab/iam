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
    "allowed_factors": ["totp", "passkey", "sms"],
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
  "branding": {
    "display_name": "Acme Farms",
    "logo_asset_id": "ast_...",
    "primary_color": "#1F7A4D",
    "default_locale": "am"
  }
}
```

**Client Policy** has the same shape with every field optional, minus `branding` and `identifiers.required`. It is used for things like `session.max_active = 1` on a field app, or `reauth.max_age = 15m` and `mfa.required = phishing_resistant` on a finance app.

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
| Platform Admin sessions | passkey required, 1 h absolute, 15 min idle |

## 4. Evaluation: Step-up decision

At each `/oauth/authorize` (and at a tenant switch), with *S* = the IAM Session and *P* = effective(Tenant, Client):

1. `S.auth_time` older than `P.reauth.max_age` or the request's `max_age` → re-authenticate
2. `P.mfa.required = any` and `S.amr` has no second factor → MFA prompt or enrollment
3. `P.mfa.required = phishing_resistant` and no passkey in `S.amr` → passkey prompt or enrollment
4. `P.identifiers.required` not all verified on the Account → verify flow
5. Login Identifier not in `P.identifiers.allowed_for_login` → verify one of the allowed Identifiers in this session
6. Password set before `P.password.min_length` grew (we store the length at set time) → change password
7. Session-limit check (F11)

All the results are recorded on the IAM Session (`amr`, `acr`, `auth_time`, `verified_in_session`), so one Step-up satisfies every Tenant with the same or weaker rules.

## 5. Caching and changes

- The effective policy for each *(tenant, client)* is cached in Redis with key `pol:{tenant}:{client}:{policy_version}`, and the cached entry is dropped whenever the policy version is bumped.
- Changes apply at the next authorize or refresh. Tightening `session.max_active` does not kill existing sessions; the limit is enforced at the next Grant creation. A tenant can also use "revoke all" if it needs to.
- Every policy change is audited along with the before/after difference.

### Details (decided in 123ru7v3chh)

- **Code and schema.** The `policy` package holds the rules. `internal/policy/schema/{tenant,client}-policy.v1.json` are the published JSON Schemas (version 1). `TestSchemaMatchesCode` fails if the settings, bounds or allowed values in the schema and the Go validation drift apart. Durations are Go duration strings in whole seconds (`"30m"`, `"720h"`). Unknown settings and wrong types are refused, and every error names its field path (`tokens.access_token_ttl`).
- **Defaults.** A stored Tenant Policy holds only the settings it changes. `policy.Defaults()` fills the rest, and its values match the lifetimes used before policies existed. A Tenant may move a default either way within the hard limits. Only Client Policies are stricter-only.
- **Bounds beyond §3** keep values sane: idle timeout 1 min–24 h, absolute lifetime 5 min–30 d, refresh lifetimes 1 h–365 d, `reauth.max_age` 1 min–30 d, `max_active` 1–100, password length up to 128, `remember_device_days` up to 90, link TTL 15 min–7 d, up to 10 resends a day.
- **Lists.** Every list setting must be non-empty. An empty list would read as "not set" when stored, so it is refused rather than dropped. A Client's `onboarding.default_method` must be one of the methods left after narrowing.
- **Consistency.** A policy is refused when its settings contradict each other: idle longer than absolute, refresh idle longer than refresh lifetime, MFA required without an allowed factor (`phishing_resistant` needs `passkey`), an empty `allowed_for_login` or `allowed_methods`, or a default onboarding method that isn't allowed. The same check runs on the combination of layers. A Tenant Policy that would conflict with an existing Client Policy in that Tenant is refused, naming the Client. The same applies to a Platform Client's policy for every Tenant that would conflict with any Tenant.
- **Rows and scopes.** `client_policies` has one row per Client and Tenant. A Platform Client may also have one row with no Tenant, which applies in every Tenant. That row is checked against the defaults and against every Tenant that enabled the Client: it must be no looser than, and consistent with, each of them. Only platform scope can write that row, while any Tenant's scope can read it (an extra SELECT-only RLS policy). A Tenant Client's rows always name its own Tenant (trigger `client_policies_guard`). A per-Tenant row of a Platform Client may only be stricter than that Client's row for every Tenant. Rows are cleared to `{}` and never deleted, so versions only grow.
- **Strictness of `on_limit`.** `deny_new` counts as stricter than `evict_oldest`, because it never ends a session the user still has.
- **Cache.** The key's version is the sum of the three layers' versions. Versions only grow, so any change produces a new key. "Dropped" therefore means never read again: the old entry expires after 10 minutes, nothing is deleted. Reading the versions is one indexed query. On a cache miss, the layers are read together with their own versions, and the entry is stored under exactly those. Without Redis, the policy is computed on every request. The key doesn't cover `policy.Defaults()`, so after a deploy that changes a default, cached entries keep the old value for up to 10 minutes.
- **First uses.** At code exchange and at refresh, the access token lifetime, a new refresh token family's lifetime and each refresh token's idle window come from the effective policy. A refresh keeps its family's original absolute end, so tightening the policy never ends a session early. The Step-up engine, session limits and onboarding read the same effective policy in their own tickets.
