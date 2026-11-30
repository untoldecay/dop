# syntax=docker/dockerfile:1
# DOP approver host image (dop-jhc): `dop approver-host run` on an
# always-on box. Generic: no registry, domain or relay baked in.
#
# Build from the REPO ROOT (the context needs go.mod, cmd/, internal/):
#   docker build --platform linux/amd64 -f deploy/approver-host/Dockerfile \
#     --build-arg VERSION=$(git describe --tags --always) -t <registry>/<image>:<tag> .
#
# /app/data is the only writable, persistent path (a volume; Cloudron's
# localstorage addon). Everything dop keeps lives under it.
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS build
ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG VERSION=dev
ARG COMMIT=none
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
# Linux builds stay cgo-free, as in .goreleaser.yaml (no Secure Enclave
# off macOS; vault crypto and git run in-process).
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
      -ldflags "-s -w -X github.com/fray/dop/internal/version.Version=${VERSION} -X github.com/fray/dop/internal/version.Commit=${COMMIT}" \
      -o /out/dop ./cmd/dop

FROM alpine:3.22
RUN apk add --no-cache ca-certificates su-exec tini \
 && adduser -D -H -u 1000 -h /app/data/home dop
COPY --from=build /out/dop /app/code/bin/dop
COPY deploy/approver-host/start.sh /app/code/start.sh
COPY deploy/approver-host/dop-wrapper.sh /app/code/dop
RUN chmod 755 /app/code/start.sh /app/code/dop /app/code/bin/dop
# The same env for start.sh and for `docker exec … dop …` during setup.
ENV PATH=/app/code:$PATH \
    HOME=/app/data/home \
    DOP_HOME=/app/data/dop \
    DOP_APPROVER_PASSPHRASE_FILE=/app/data/dop/approver-host.passphrase \
    DOP_APPROVER_HEALTH_ADDR=:8000 \
    DOP_NO_TUI=1 DOP_NO_KEYCHAIN=1 DOP_ALLOW_FILE_KEYS=1 DOP_NO_NOTIFY=1
EXPOSE 8000
ENTRYPOINT ["/sbin/tini", "--"]
CMD ["/app/code/start.sh"]
