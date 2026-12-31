# Cross-tenant isolation suite

This suite proves that no Tenant can read, write or get tokens for another Tenant's data. Its green run is the M2 exit criterion. It enforces docs/05 §3 (row-level security), docs/07 §1 (404 for another Tenant) and docs/08.

Run it alone with the dev stack up:

```bash
make test-isolation
```

It also runs in every `make test-integration`, and in CI as its own step in the `test (exit criteria)` job.

## The layers

| Layer | Where | What it proves |
|---|---|---|
| Database | `db_test.go` | The application role runs in Tenant A's scope. For every tenant table, A sees none of B's rows, can't update or delete them, can't insert rows for B, and can't move its own rows to B. With no `app.scope`, every table returns zero rows. |
| Coverage guard | `db_test.go`, `TestEveryTenantTableHasACase` | Lists tenant tables from the catalog: any table with a `tenant_id` column, plus `tenants`. Partitions count through their parent. Fails if a table has no case, or a case names a table that doesn't exist. |
| Tokens | `internal/web/isolation_test.go` (`TestIsolation*`) | A `tenant` parameter that names a foreign Tenant is refused. So are a Tenant Client used in another Tenant, a code redeemed by another Client or reused, and a refresh token relabelled to another Tenant. |
| Management API (M5) | `isolationtest/http.go`, `ExpectNotFound` | Requests made with A's credentials that name B's resources must get `404`, never `403`, and the response must not mention B's data. |

## Notes and limits

- **Fixture:** each Tenant has an Account that is a Member of that Tenant only. One more Account is a Member of both, with a Grant in each through the Platform Client.
- **"No scope":** the suite checks four settings: nothing set, `app.scope=tenant` with no Tenant, a Tenant with no scope, and an unknown scope.
- **How tables are found:** the coverage guard reads the PostgreSQL catalog (`pg_class`/`pg_attribute`) rather than `information_schema`, so it handles partitions and row-level security flags. A table that points at a Tenant under another column name (for example `owner_tenant_id`) also needs a case or a recorded exemption.
- **UPDATE and DELETE:** these checks accept "0 rows affected" as well as a refusal. Row-level security hides another Tenant's rows rather than raising an error. Each check also runs on A's own rows as a control, so "0 rows" for B means something. Inserts and moving rows to B must be refused. Each insert case has a positive control that must write exactly one row.
- **CI:** CI runs the suite against GitHub Actions service containers (PostgreSQL 16, Redis 7), the same images as the dev stack, not testcontainers. `IAM_TEST_REQUIRE_SERVICES=1` makes a missing database fail the step instead of skipping it.
- **Required for merge:** this has to be set in the repository's branch protection, by requiring the CI `test` job. The code can't set it.
- **Roles:** the suite runs as the application role. The worker role (`iam_worker`, docs/05 §3) gets its own case when the worker gets a database role in tests.
- **Route coverage guard:** `TestIsolationEveryRouteHasACase` (`internal/web/api_isolation_test.go`) fails when a served Management API operation is not in `isolationCases`. `TestEveryOperationIsGuarded` (`internal/httpapi`) proves that no operation answers without a token and its scope.

The `clients` table is the one recorded exception to row-level security (docs/05 §3, ticket 123ru7v3k74). Its rules are tested in `internal/clients` (`TestTenantClientsStayInTheirTenant`).

## Adding a case for a new tenant table

The guard fails as soon as a migration adds a table with a `tenant_id` column, a `…_tenant_id` column or a foreign key to `tenants`. To fix it:

1. Make sure the table has row-level security. `internal/platform/db/rls_guard_test.go` checks this.
2. Add an entry to `cases` in `db_test.go`:
   - `column`: the Tenant column, usually `tenant_id`.
   - `insert(t)`: returns an `INSERT` that adds a new row belonging to Tenant `t`. It may only refer to rows of `t` in the fixture: `t.id`, `t.account`, `t.session`, `t.client`, `t.grant`, `t.membership`, `t.role` and `t.permission`.
   The suite runs `insert(B)` and `insert(A)` as the owner to fill the fixture. In A's scope it expects `insert(B)` to be refused and `insert(A)` to succeed. That second check is the positive control: it proves a refusal isn't just a broken statement.
3. If the row needs a parent the fixture doesn't have yet, add it to `tenantRows` and `newWorld`.
4. If the table has platform-wide rows that every Tenant may read (like `client_policies` without a Tenant), set `shared` to the SQL condition of those rows and `insertShared` to a statement adding one. The suite checks that A can read them but can't update, delete or add them, and that they stay invisible without a scope.

## Adding a case for a new endpoint (M5 and later)

For each route that takes a resource ID, a list filter or a body that refers to Tenant data:

1. Create something in Tenant B. Then build requests with Tenant A's credentials that name it: in the path, in the query, and in the body (for writes).
2. Call `isolationtest.ExpectNotFound(t, handler, leak, requests...)`. Pass B's identifiers, names and emails in `leak`.
3. Lists must not return B's items at all. Assert on the list response directly.

Keep the case next to the endpoint's other tests, name it `TestIsolation…` so `make test-isolation` picks it up, and add it to `isolationCases`. A body that names another Tenant's Role gets `422 role_not_assignable`, the same as a Role that does not exist.
