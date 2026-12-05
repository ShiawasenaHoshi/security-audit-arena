# Go tooling on top of the base. Go version matches the target's go.mod (pgedge-rag: go 1.26.5).
FROM golang:1.26.5-bookworm AS go
FROM arena-base:latest
COPY --from=go /usr/local/go /usr/local/go
ENV PATH=/usr/local/go/bin:$PATH \
    GOTOOLCHAIN=local GOFLAGS=-mod=vendor GOCACHE=/tmp/go-cache GOPATH=/tmp/go GOMODCACHE=/tmp/go/pkg/mod
