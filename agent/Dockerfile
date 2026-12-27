# syntax=docker/dockerfile:1

ARG GO_VERSION=1.24
FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-alpine AS builder

WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal

ARG TARGETOS=linux
ARG TARGETARCH=amd64
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/kaze-agent ./cmd/kaze-agent

FROM scratch
LABEL org.opencontainers.image.title="kaze-agent" \
      org.opencontainers.image.description="Loopback-only GOST v3 plugin sidecar for kaze on-demand HTTPS egress proxy" \
      org.opencontainers.image.source="https://github.com/red4711/kaze" \
      org.opencontainers.image.licenses="LicenseRef-MIT-NC"

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /out/kaze-agent /kaze-agent

USER 65532:65532
EXPOSE 8081
ENTRYPOINT ["/kaze-agent"]
