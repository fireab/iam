# Build our own identity provider on zitadel/oidc

We build our own IAM in Go instead of adopting Keycloak, Zitadel or Ory, so the team fully owns tenancy, policy and admin behaviour. To keep protocol risk low, the OIDC/OAuth endpoints are not hand-written: they come from the OpenID-certified `github.com/zitadel/oidc` library, and our code implements its storage and login interfaces. The UI is server-rendered with htmx.

## Considered Options

- **Adopt Keycloak or Zitadel:** least protocol risk, but rejected because we want full control over the tenant model and product.
- **Hand-write the OIDC provider:** rejected, because most auth vulnerabilities live in exactly that code.
- **`ory/fosite`:** more flexible, but not certified on its own and needs more glue.
