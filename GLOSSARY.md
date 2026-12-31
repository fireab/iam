# Central IAM

A central identity and access management platform that authenticates people and machines once and tells many tenant-owned applications who they are and what they may do, using OpenID Connect.

## Identity

**Account**:
One person's global identity on the Platform, owned by that person and shared across every Tenant they belong to.
_Avoid_: User (when the global identity is meant), profile, login

**Identifier**:
A verified, globally unique handle an Account logs in with: an email address, a phone number, or a username.
_Avoid_: Login name, principal

**Credential**:
Something an Account proves possession of to authenticate: a password, a TOTP authenticator, a passkey, or a recovery code. Credentials belong to the Account, never to a Tenant.
_Avoid_: Factor (when the stored thing is meant)

**Global Profile**:
The Account's own data that is the same in every Tenant, such as name, locale and Identifiers.
_Avoid_: User attributes

## Tenancy

**Platform**:
The IAM system as a whole, above all Tenants.

**Tenant**:
A customer organization that uses the Platform and whose Members, Clients and Policies are isolated from every other Tenant.
_Avoid_: Client, organization, customer, realm

**Membership**:
The link between one Account and one Tenant, which carries that Tenant's Roles and Tenant Attributes for the Account.
_Avoid_: Tenant user, sub-account

**Member**:
An Account in its role within one Tenant, through a Membership.
_Avoid_: User (when tenant-scoped access is meant)

**Active Tenant**:
The single Tenant a given login or token is acting in.
_Avoid_: Current org, context

**Tenant Attribute**:
A custom data field a Tenant defines for its Members, whose values live on the Membership.
_Avoid_: Custom claim, extra field

**Orphaned Account**:
An Account with no Memberships in any Tenant.

**Invitation**:
A pending offer of a Membership that the Account must accept before it becomes active.

## Administration

**Platform Admin**:
A Platform operator who may manage any Tenant and any Membership, under mandatory reason, audit and notification. They sign in to the Platform console with a passkey, and never act as another Account.
_Avoid_: Super-admin, root, system admin

**Tenant Admin**:
A Member allowed to manage Memberships, Roles, Tenant Attributes, Clients and Policies inside their own Tenant only.
_Avoid_: Client admin, org owner

**Onboarding Method**:
The way a newly created Account receives its first Credential: an email activation link, an SMS activation code, or a temporary password that must be changed.

## Applications and access

**Client**:
An application registered with the Platform that requests tokens. It is never a customer organization.
_Avoid_: App (in specs), relying party, Tenant

**Platform Client**:
A Client registered by the Platform that any Tenant may enable for its Members. Its Roles are defined by the Platform.
_Avoid_: Global app, shared app

**Tenant Client**:
A Client registered by and bound to exactly one Tenant, whose logins always run in that Tenant.
_Avoid_: Private app, custom app

**First-party Client**:
A Client operated by the Platform or by its own Tenant, trusted to receive requested scopes without asking the Account for Consent.

**Third-party Client**:
A Client operated by an outside party, which must obtain Consent before receiving scopes and claims.

**Consent**:
An Account's recorded agreement that a Third-party Client may receive specific scopes, and the claims they give, in one Tenant.
_Avoid_: Approval, authorization (when the user's agreement is meant)

**Service Client**:
A Client that acts on its own behalf (machine to machine), belongs to exactly one Tenant, and is used to call the management API.
_Avoid_: API key, integration, bot

**Permission**:
A named action on a Client's resources, such as `inventory:write`.
_Avoid_: Privilege, right

**Role**:
A named bundle of Permissions defined by a Client and assigned to Members per Membership.
_Avoid_: Group, profile

**Claim Mapping**:
A Client's declaration of which Global Profile fields, Tenant Attributes, Roles, Permissions and fixed values appear in its tokens, under which names and behind which scopes.
_Avoid_: Token customization, claim script

## Policy and sessions

**Tenant Policy**:
A Tenant's baseline security and lifecycle rules, such as MFA requirements, allowed Identifiers, Onboarding Methods and session limits.
_Avoid_: Realm settings, config

**Client Policy**:
A Client's overrides of the Tenant Policy, which may only be stricter.

**Step-up**:
An extra authentication or enrollment requirement imposed when an Account enters a Tenant or Client whose Policy its current login does not yet satisfy.
_Avoid_: Re-login, MFA prompt

**IAM Session**:
An Account's login in one browser or device, shared by all Clients for single sign-on.
_Avoid_: SSO session, cookie session

**Grant**:
An ongoing authorization of one Client to act for an Account in one Active Tenant within one IAM Session, renewed through refresh tokens.
_Avoid_: Session (when per-app access is meant), consent

**Revocation**:
Ending an IAM Session or Grant before it expires.
_Avoid_: Logout (when done by an admin or the system)
