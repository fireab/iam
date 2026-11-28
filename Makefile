VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
LDFLAGS := -s -w \
	-X github.com/fireab/iam/internal/buildinfo.Version=$(VERSION) \
	-X github.com/fireab/iam/internal/buildinfo.Commit=$(COMMIT)

# Tool versions: keep in sync with .github/workflows/ci.yml.
GOLANGCI_LINT_VERSION ?= v2.15.0
GOSEC_VERSION         ?= v2.30.0
GOVULNCHECK_VERSION   ?= v1.10.0

.PHONY: build test race vet lint fmt tidy run image up down logs clean

build: ## Build bin/iam
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/iam ./cmd/iam

test: ## Run unit tests
	go test ./...

race: ## Run unit tests with the race detector
	go test -race ./...

vet: ## Run go vet
	go vet ./...

lint: ## Run golangci-lint, gosec and govulncheck (CI additionally runs tidy, race tests and Trivy)
	go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION) run ./...
	go run github.com/securego/gosec/v2/cmd/gosec@$(GOSEC_VERSION) -quiet ./...
	go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...

fmt: ## Format all Go files
	gofmt -s -w .

tidy: ## Tidy go.mod and go.sum
	go mod tidy

run: build ## Run the server locally
	IAM_ENV=dev IAM_LOG_FORMAT=text ./bin/iam serve

image: ## Build the iam container image (iam:dev)
	docker build --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) -t iam:dev .

up: ## Start the local stack (iam, worker, Postgres, Redis, Mailpit)
	docker compose -f deploy/compose/dev.yml up --build -d

down: ## Stop the local stack (add V=1 to also delete the database volume)
	docker compose -f deploy/compose/dev.yml down $(if $(V),-v,)

logs: ## Follow the local stack logs
	docker compose -f deploy/compose/dev.yml logs -f

clean: ## Remove build output
	rm -rf bin
