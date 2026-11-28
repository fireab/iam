# Global Accounts with Tenant Memberships

A person has one global Account (one set of Credentials) and joins Tenants through Memberships, instead of having a separate isolated account per Tenant. This lets people who work with several Tenants use one login. The cost is that Tenant isolation must be enforced on Memberships and tokens rather than on whole accounts.

## Consequences

- Credentials belong to the Account. A Tenant Policy never changes them; it is enforced as a Step-up when the Account enters that Tenant.
- Tenant Admins manage only Memberships in their own Tenant. Only the Account owner or a Platform Admin can disable an Account or change its Credentials.
- Tenant-specific data (Tenant Attributes, Roles) lives on the Membership, never on the Account.
- Creating a user whose Identifier already exists produces an Invitation, and the API response looks the same either way, so Tenants cannot find out whether someone has an account elsewhere.
- Tenants can never set a permanent password. A temporary one is allowed only for brand-new Accounts.
- Deleting a Tenant never deletes Accounts. Its Members keep their Accounts, possibly with zero Memberships. An Orphaned Account is purged only after 12 months without login, following a warning.
- Account deletion keeps audit records under the Account ID but removes the personal data.
