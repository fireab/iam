VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
LDFLAGS := -s -w \
	-X github.com/fireab/iam/internal/buildinfo.Version=$(VERSION) \
	-X github.com/fireab/iam/internal/buildinfo.Commit=$(COMMIT)

.PHONY: build test race vet lint fmt tidy run clean

build: ## Build bin/iam
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/iam ./cmd/iam

test: ## Run unit tests
	go test ./...

race: ## Run unit tests with the race detector
	go test -race ./...

vet: ## Run go vet
	go vet ./...

lint: ## Run golangci-lint, gosec and govulncheck (same checks as CI)
	go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest run ./...
	go run github.com/securego/gosec/v2/cmd/gosec@latest -quiet ./...
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

fmt: ## Format all Go files
	gofmt -s -w .

tidy: ## Tidy go.mod and go.sum
	go mod tidy

run: build ## Run the server locally
	IAM_ENV=dev IAM_LOG_FORMAT=text ./bin/iam serve

clean: ## Remove build output
	rm -rf bin
