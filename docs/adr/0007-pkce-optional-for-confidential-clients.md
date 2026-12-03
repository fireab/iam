# PKCE may be optional for confidential Clients, by registration

The hard baseline (docs/08 §1) requires PKCE S256 on every authorization request. The OpenID Foundation's Basic OP conformance plan, our M1 exit criterion, sends no PKCE in almost all of its modules, so with that rule the plan cannot pass. We keep PKCE required by default, and let a **confidential** Client be registered with `pkce_optional`. Such a Client may omit PKCE and relies on its client authentication at the token endpoint and on the `nonce` (RFC 9700 §2.1.1 allows exactly this for confidential clients). If it does send PKCE, it must be S256. Public Clients can never opt out: they have no other proof, and a database CHECK enforces it.

## Considered options

- **Per-Client opt-out, confidential only (chosen).** The rule stays strict for every Client that does not ask, and the exception is visible on the Client record and enforced twice (validation and database constraint).
- **A server-wide switch for test stacks.** No data-model change, but we would certify a configuration production never runs, and a switch like that is one environment variable away from production.
- **Keep PKCE mandatory and drop the Basic OP criterion.** Leaves M1 without independent proof of protocol conformance.

## Consequences

- Only the conformance Clients (`iam seed --conformance`) use `pkce_optional` today. Like `first_party`, only Platform Admins may set it once the Management API exposes Client registration (M5).
- An authorization code of such a Client is bound to the Client and its redirect URI, but not to a PKCE challenge when none was sent (docs/08 §1 item 3).
- `nonce` stays required with `openid` for every Client; the Basic OP module that omits it is a recorded expected failure (docs/11 §8).
