# IAM issues coarse-grained Roles; services enforce

The IAM defines Roles and Permissions per Client, assigns them per Membership, and puts them in tokens for the Active Tenant. Each service enforces them locally. Per-resource authorization ("may edit farm #42") and a central check-on-every-request API are out of scope. If they are needed later, they belong in a separate authorization service (for example OpenFGA), so the IAM stays off every request's critical path.
