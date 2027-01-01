VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
LDFLAGS := -s -w \
	-X github.com/fireab/iam/internal/buildinfo.Version=$(VERSION) \
	-X github.com/fireab/iam/internal/buildinfo.Commit=$(COMMIT)

# Tool versions: keep in sync with .github/workflows/ci.yml.
GOLANGCI_LINT_VERSION ?= v2.15.0
GOSEC_VERSION         ?= v2.30.0
GOVULNCHECK_VERSION   ?= v1.10.0
SQLC_VERSION          ?= v1.31.1
OAPI_CODEGEN_VERSION  ?= v2.9.0
REDOCLY_VERSION       ?= 1.34.3
POSTMAN_CLI_VERSION   ?= 1.75.0

# The dev stack's Postgres (deploy/compose/dev.yml): the app role for run,
# the owner role for migrate and the integration tests (they create databases).
DEV_DB_URL       ?= postgres://iam_app:iam_app@localhost:5432/iam?sslmode=disable
DEV_ADMIN_DB_URL ?= postgres://iam:iam@localhost:5432/iam?sslmode=disable
DEV_REDIS_URL    ?= redis://localhost:6379/0
DEV_SMTP_URL     ?= smtp://localhost:1025
DEV_MAILPIT_URL  ?= http://localhost:8025

.PHONY: build test race test-integration test-isolation test-token-matrix perf vet lint fmt tidy generate postman postman-env api-test ui-test migrate seed run sample-rp conformance vectors image up down logs clean

build: ## Build bin/iam
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/iam ./cmd/iam

test: ## Run unit tests (the main module and the SDK, which is a module of its own)
	go test ./...
	cd sdk/go && go test ./...

race: ## Run unit tests with the race detector
	go test -race ./...
	cd sdk/go && go test -race ./...

test-integration: ## Run all tests including PostgreSQL integration tests (needs `make up`)
	IAM_TEST_DB_URL="$(DEV_ADMIN_DB_URL)" IAM_TEST_REDIS_URL="$(DEV_REDIS_URL)" \
	IAM_TEST_SMTP_URL="$(DEV_SMTP_URL)" IAM_TEST_MAILPIT_URL="$(DEV_MAILPIT_URL)" go test -race -count=1 ./...

# The cross-tenant isolation suite (internal/isolation/README.md): database
# layer, coverage guards, token layer. IAM_TEST_REQUIRE_SERVICES makes a
# missing database or Redis fail instead of skip. CI runs this target too.
ISOLATION_RUN := Isolation|TenantClientsStayInTheirTenant|EveryTenantTableHasRowLevelSecurity|RowLevelSecurityIsolatesTenants
test-isolation: ## Run the cross-tenant isolation suite, the M2 exit criterion (needs `make up`)
	IAM_TEST_DB_URL="$(DEV_ADMIN_DB_URL)" IAM_TEST_REDIS_URL="$(DEV_REDIS_URL)" IAM_TEST_REQUIRE_SERVICES=1 \
	go test -count=1 ./internal/isolation/...
	IAM_TEST_DB_URL="$(DEV_ADMIN_DB_URL)" IAM_TEST_REDIS_URL="$(DEV_REDIS_URL)" IAM_TEST_REQUIRE_SERVICES=1 \
	go test -count=1 -run '$(ISOLATION_RUN)' ./internal/web/ ./internal/clients/ ./internal/platform/db/

# The M4 exit criterion: a Platform, a Tenant and a Third-party Client x two
# Tenants x five scope sets give exactly the expected claims (internal/web/token_matrix_test.go). CI runs it too.
test-token-matrix: ## Run the token contents test matrix, the M4 exit criterion (needs `make up`)
	IAM_TEST_DB_URL="$(DEV_ADMIN_DB_URL)" IAM_TEST_REDIS_URL="$(DEV_REDIS_URL)" IAM_TEST_REQUIRE_SERVICES=1 \
	go test -count=1 -run TokenMatrix ./internal/web/

perf: ## Check the latency targets (docs/02 §4) without the race detector (needs `make up`)
	IAM_TEST_DB_URL="$(DEV_ADMIN_DB_URL)" IAM_TEST_REDIS_URL="$(DEV_REDIS_URL)" go test -count=1 -run 'Fast|Latency|Flood' -v ./internal/web/ ./internal/identity/

vet: ## Run go vet
	go vet ./...
	cd sdk/go && go vet ./...

lint: ## Run golangci-lint, gosec and govulncheck (CI additionally runs tidy, race tests and Trivy)
	go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION) run ./...
	go run github.com/securego/gosec/v2/cmd/gosec@$(GOSEC_VERSION) -quiet -exclude-generated ./...
	go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...
	cd sdk/go && go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION) run ./...
	cd sdk/go && go run github.com/securego/gosec/v2/cmd/gosec@$(GOSEC_VERSION) -quiet ./...
	cd sdk/go && go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...

fmt: ## Format all Go files
	gofmt -s -w .

tidy: ## Tidy go.mod and go.sum (main module and SDK)
	go mod tidy
	cd sdk/go && go mod tidy

generate: ## Regenerate sqlc code (db/) and the Management API server interface (api/openapi.yaml)
	go run github.com/sqlc-dev/sqlc/cmd/sqlc@$(SQLC_VERSION) generate
	go run github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen@$(OAPI_CODEGEN_VERSION) -config api/oapi-codegen.yaml api/openapi.yaml

postman: ## Regenerate the Postman collection from api/openapi.yaml and api/postman/scenario.yaml
	go run ./tools/postman

postman-env: build ## Create Tenants and Clients for the API tests in the dev database, and a Postman environment with their keys
	IAM_ENV=dev IAM_LOG_FORMAT=text IAM_DB_URL="$(DEV_DB_URL)" ./bin/iam seed --api-tests | \
		(umask 077; deploy/apitest/environment.sh http://localhost:8080 http://localhost:8025 > deploy/apitest/dev.environment.json)

api-test: ## Run the Postman API tests against a throwaway stack (needs Node.js; KEEP=1 leaves it up)
	POSTMAN_CLI_VERSION=$(POSTMAN_CLI_VERSION) deploy/apitest/run.sh

ui-test: ## Run the browser tests (test/ui) against a throwaway stack (needs Node.js; KEEP=1 leaves it up, ARGS="login --headed" goes to Playwright)
	deploy/uitest/run.sh $(ARGS)

lint-api: ## Validate the OpenAPI specs (needs Node.js)
	npx --yes @redocly/cli@$(REDOCLY_VERSION) lint api/openapi.yaml api/oidc.yaml

migrate: build ## Apply migrations to the dev database (CMD=status|down|version to change)
	IAM_ENV=dev IAM_LOG_FORMAT=text IAM_MIGRATE_DB_URL="$(DEV_ADMIN_DB_URL)" ./bin/iam migrate $(or $(CMD),up)

run: build ## Run the server locally
	IAM_ENV=dev IAM_LOG_FORMAT=text IAM_DB_URL="$(DEV_DB_URL)" IAM_REDIS_URL="$(DEV_REDIS_URL)" IAM_MASTER_KEY_FILE=deploy/compose/dev-master-key ./bin/iam serve

image: ## Build the iam container image (iam:dev)
	docker build --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) -t iam:dev .

seed: build ## Create the dev Tenant and sample Clients (prints the sample-web and sample-backend secrets once)
	IAM_ENV=dev IAM_LOG_FORMAT=text IAM_DB_URL="$(DEV_DB_URL)" ./bin/iam seed

sample-rp: ## Run the sample relying party on http://localhost:4000 (SAMPLE_RP_CLIENT_SECRET = sample-web's secret)
	go run ./examples/samplerp/cmd/sample-rp

conformance: ## Run the OpenID conformance suite (Basic OP plan) against a throwaway stack (KEEP=1 leaves it up)
	deploy/conformance/run.sh

vectors: ## Regenerate the resource-server contract test vectors (sdk/testvectors/v1)
	go run ./tools/contractvectors

up: ## Start the local stack (iam, worker, Postgres, Redis, Mailpit)
	docker compose -f deploy/compose/dev.yml up --build -d

down: ## Stop the local stack (add V=1 to also delete the database volume)
	docker compose -f deploy/compose/dev.yml down $(if $(V),-v,)

logs: ## Follow the local stack logs
	docker compose -f deploy/compose/dev.yml logs -f

clean: ## Remove build output
	rm -rf bin
