# Single global issuer; Active Tenant carried in the token

The Platform exposes one OIDC issuer and one JWKS. The Active Tenant is chosen during login (from the Client's Tenant, a request parameter, or a tenant chooser) and carried as a mandatory `tenant_id` claim. Every resource server must check that claim. We rejected issuer-per-Tenant because it breaks single sign-on and Tenant switching for global Accounts, and makes shared Clients accept many issuers.
