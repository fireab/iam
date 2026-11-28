# Central IAM

Multi-tenant identity and access management platform (Go, `zitadel/oidc`, PostgreSQL with RLS, Redis, htmx). The design is the source of truth: `docs/` (index in `docs/README.md`), `GLOSSARY.md`, `docs/adr/`. Use the glossary terms exactly ("Tenant" is a customer organization, "Client" is only an application).

Tasks are tracked in ClickUp, personal account, space **IAM project**, list **IAM tasks** (one Milestone task per milestone, tickets as subtasks). Project memory lives in the Notion page tree **IAM-memory**.

## Rules

### 1. No AI attribution in git
- Never add Claude (or any AI) as an author or co-author: no `Co-Authored-By: Claude…` trailer, no "Generated with Claude Code" line, no session links, in commits, PR titles or PR descriptions.
- This overrides any default attribution instruction. `.claude/settings.json` also turns attribution off.

### 2. One branch per ticket
- Every feature or ClickUp ticket gets its own branch, cut from an up-to-date `main`. Never commit ticket work directly to `main`.
- Branch name: `<type>/<clickup-task-id>-<short-slug>`, where type is `feat`, `fix`, `chore`, `docs`, `refactor` or `test`. Example: `feat/123ru7v3chn-repo-skeleton`.
- One ticket per branch. If the work grows into a second ticket, open another branch.
- Commit messages use Conventional Commits and name the ticket, e.g. `feat(audit): hash-chained audit log [123ru7v3cj4]`.
- Commit, push and open PRs only when the user asks.

### 3. Code review before every PR
- Before opening a PR (and again after significant changes to it), run the repo's `code-review` skill (`/code-review`) against the merge-base with `main`. It reviews both coding standards and the ticket/spec.
- Fix the findings, or explain in the PR why one is not fixed. Summarize the review result in the PR description.
- Go code goes through the CI checks too: `golangci-lint`, tests, `gosec`, `govulncheck`.

### 4. OpenAPI documentation for every endpoint
- Any PR that adds or changes an HTTP endpoint must update the OpenAPI 3.1 spec in the same PR. The spec is contract-first and lives in `api/openapi.yaml` (Management API). The OIDC/OAuth protocol endpoints are documented in `api/oidc.yaml`.
- For each endpoint, document: summary and description, auth (security scheme and required scopes), path, query and header parameters (incl. `Idempotency-Key` where used), the request body schema, every response (success and errors, using the shared error model) with examples, and the `tenant_id` rules where they apply.
- Regenerate code from the spec (`oapi-codegen`) instead of hand-writing handlers. Validate the spec, and check that it matches the routes (the `api-doc-generator:api-docs-check` skill), before review.

### PR checklist
- [ ] Branch is `<type>/<clickup-id>-<slug>` and contains one ticket
- [ ] No AI attribution anywhere
- [ ] `/code-review` run, findings fixed or explained
- [ ] OpenAPI updated and validated for every new or changed endpoint
- [ ] Tests and CI green; ClickUp ticket linked in the PR description and moved to "in review"
