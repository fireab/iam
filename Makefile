VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
LDFLAGS := -s -w \
	-X github.com/fireab/iam/internal/buildinfo.Version=$(VERSION) \
	-X github.com/fireab/iam/internal/buildinfo.Commit=$(COMMIT)

.PHONY: build test race vet fmt tidy run clean

build: ## Build bin/iam
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/iam ./cmd/iam

test: ## Run unit tests
	go test ./...

race: ## Run unit tests with the race detector
	go test -race ./...

vet:
	go vet ./...

fmt:
	gofmt -s -w .

tidy:
	go mod tidy

run: build ## Run the server locally
	./bin/iam serve

clean:
	rm -rf bin
