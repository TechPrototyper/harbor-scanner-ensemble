# syntax=docker/dockerfile:1

# Engine versions. They are build arguments so an engine upgrade is
#   docker build --build-arg GRYPE_VERSION=v0.123.0 --build-arg TRIVY_VERSION=0.78.0 .
# and nothing else. They are declared before the first FROM because they are
# used in FROM lines, and COPY --from=<image> cannot expand arguments at all,
# which is why each engine image is a named stage below.
#   GRYPE_VERSION: tag of anchore/grype, with the leading "v"
#   TRIVY_VERSION: tag of aquasec/trivy, without it
ARG GRYPE_VERSION=v0.122.1
ARG TRIVY_VERSION=0.77.0

# Stage 1: build the ensemble binary. CGO_ENABLED=0 produces a static
# binary; the only dependency is our own toolkit module. The stage runs on
# the build host's own platform and cross-compiles (TARGETOS/TARGETARCH come
# from the platform being built), so a multi-platform build needs no
# emulation to compile.
# golang:1.27: the adapter binary is itself scanned, and the previous
# builder carried 66 findings, one of them critical (CVE-2026-27143,
# fixed in 1.25.9).
FROM --platform=$BUILDPLATFORM golang:1.27 AS builder
# TARGETOS/TARGETARCH are supplied by BuildKit; default to the classic
# builder's linux/amd64 when they are not.
ARG TARGETOS=linux
ARG TARGETARCH=amd64
WORKDIR /src
# The shared implementation lives in harbor-scanner-toolkit, so the module
# cache is the first layer: it only changes when go.mod/go.sum do.
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ cmd/
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/ensemble ./cmd/ensemble

# Stages 2 and 3: the engine binaries, taken verbatim from the official
# images (for the platform being built), so engine upgrades are version
# bumps only.
FROM anchore/grype:${GRYPE_VERSION} AS grype
FROM aquasec/trivy:${TRIVY_VERSION} AS trivy

# Stage 4: minimal runtime. The init containers that pre-warm the
# vulnerability databases run from this same image, so it carries both
# binaries.
FROM gcr.io/distroless/static
# the official grype image keeps the binary at /grype (ENTRYPOINT ["/grype"])
COPY --from=grype /grype /usr/bin/grype
# the official trivy image keeps the binary at /usr/local/bin/trivy
COPY --from=trivy /usr/local/bin/trivy /usr/bin/trivy
COPY --from=builder /out/ensemble /ensemble
ENV SCANNER_GRYPE_PATH=/usr/bin/grype
ENV SCANNER_TRIVY_PATH=/usr/bin/trivy
USER 65532
ENTRYPOINT ["/ensemble"]
