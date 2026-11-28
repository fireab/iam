# Platform Admins may apply Memberships directly, under guardrails

Platform Admins can add any Account to any Tenant, with Roles, without waiting for the Account to accept. To keep this from becoming silent access to customer data:

- every action needs a recorded reason in the append-only audit log
- the Tenant's admins and the affected Account are notified
- Platform Admins cannot impersonate Accounts
- Platform Admins must use passkeys and short sessions
