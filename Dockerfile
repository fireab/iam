# syntax=docker/dockerfile:1

# ---- build ----------------------------------------------------------------
FROM golang:1.27-alpine AS build
WORKDIR /src

# Module downloads are cached separately from the source.
COPY go.mod go.sum* ./
# The SDK is a module of its own that go.mod replaces with this directory: its
# go.mod must be there for `go mod download`.
COPY sdk/go/go.mod sdk/go/go.sum* sdk/go/
RUN --mount=type=cache,target=/go/pkg/mod go mod download

COPY . .
ARG VERSION=dev
ARG COMMIT=unknown
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -trimpath \
      -ldflags "-s -w -X github.com/fireab/iam/internal/buildinfo.Version=${VERSION} -X github.com/fireab/iam/internal/buildinfo.Commit=${COMMIT}" \
      -o /out/iam ./cmd/iam

# ---- runtime --------------------------------------------------------------
# Distroless static: no shell, no package manager, runs as non-root (65532).
# The healthcheck therefore uses the binary itself (`/iam health`).
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/iam /iam
USER 65532:65532
EXPOSE 8080 9090
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 CMD ["/iam", "health"]
ENTRYPOINT ["/iam"]
CMD ["serve"]
