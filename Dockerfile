# Dockerfile — the unified relay: ONE service, BOTH accounts.
#
# Build context is deploy/context, staged by deploy/assemble.sh (it needs both
# checkouts; Render builds one service from one repo).
#
#   sh deploy/assemble.sh
#   cd deploy/context && DOCKER_BUILDKIT=0 docker build -t unified-relay .
#   docker run -p 8090:8090 -e CGPT_SESSION_COOKIE=... -e DEEPSEEK_TOKEN=... unified-relay
#
# The legacy builder is needed on some hosts where buildx's activity directory is
# not writable; the Dockerfile itself is plain multi-stage and works with either.

# ---- stage 1: build the Go uTLS sidecar ------------------------------------
# CGO_ENABLED=0 makes this a STATIC binary, which is what lets stage 2 use an
# alpine base. The checkout's sidecar/ds-sidecar is glibc-linked and will not
# start on musl, so the image deliberately builds its own and assemble.sh
# excludes the dev binary from the context.
FROM golang:1.27-alpine AS gobuild
WORKDIR /src
COPY bridge/sidecar/go.mod bridge/sidecar/go.sum ./
RUN go mod download
COPY bridge/sidecar/ ./
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/ds-sidecar .

# ---- stage 2: runtime ------------------------------------------------------
FROM node:24-alpine
# ca-certificates is NOT optional. The Go sidecar verifies upstream TLS against
# the system trust store; without this bundle every DeepSeek request fails x509.
RUN apk add --no-cache ca-certificates

WORKDIR /app
COPY bridge/ /app/bridge/
COPY re_lab/ /app/re_lab/
COPY --from=gobuild /out/ds-sidecar /app/bridge/sidecar/ds-sidecar
RUN chmod +x /app/bridge/sidecar/ds-sidecar /app/re_lab/unified/start.sh

ENV NODE_ENV=production \
    PORT=8090 \
    DS_PORT=8080 \
    SIDECAR_PORT=8787 \
    SIDECAR_BIN=/app/bridge/sidecar/ds-sidecar \
    SIDECAR_LISTEN=127.0.0.1:8787 \
    SIDECAR=127.0.0.1:8787 \
    SIDECAR_PROFILE=chrome_android

# SIDECAR_LISTEN (where start.js binds) and SIDECAR (where the bridge dials) are
# two different variables. Setting both is required; setting only one boots a
# bridge whose DeepSeek lane dials a port nobody serves, while /healthz still
# reports an account and looks healthy.

EXPOSE 8090

# Only 8090 is published. The bridge and sidecar stay on loopback.
CMD ["sh", "/app/re_lab/unified/start.sh"]
