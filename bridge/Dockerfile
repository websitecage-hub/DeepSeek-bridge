# ---- stage 1: build the Go uTLS sidecar ----
FROM golang:1.27-alpine AS gobuild
WORKDIR /src
COPY sidecar/go.mod sidecar/go.sum ./
RUN go mod download
COPY sidecar/ ./
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/ds-sidecar .

# ---- stage 2: Node runtime ----
FROM node:22-slim
# The Go sidecar verifies upstream TLS with the system trust store; slim images
# ship without it, which makes every DeepSeek request fail x509.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY . .
COPY --from=gobuild /out/ds-sidecar /app/sidecar/ds-sidecar
RUN chmod +x /app/sidecar/ds-sidecar
ENV NODE_ENV=production \
    SIDECAR_LISTEN=127.0.0.1:8787 \
    SIDECAR_PROFILE=chrome_android \
    PORT=8080
EXPOSE 8080
CMD ["node", "start.js"]
