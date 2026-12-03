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
| PKCE | required, S256; a confidential Client registered with `pkce_optional` may omit it (docs/08 §1.1); public Clients never |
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
