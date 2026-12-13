# Go 1.26 to match go.mod: crypto/hpke (X-Wing) needs it, and the cgo-free test
# driver (modernc.org/libc) needs go.mod's version. CI tests on the latest 1.26
# patch. Both images are pinned by digest, so a rebuild of a tag is the same
# build; bump them on purpose when a Go patch or an Alpine release ships.
FROM golang:1.26.12-alpine@sha256:d8fb4fff81351d1107e8cf6e1e542e556dcb78bb55e70631c65813e4a4e685dd AS builder

RUN apk add --no-cache gcc musl-dev

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=1 go build -o /idp ./cmd/idp/

# Alpine 3.24 is supported until 2028-06 (3.21 ended 2026-11-01).
FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
RUN apk add --no-cache ca-certificates sqlite curl
COPY --from=builder /idp /usr/local/bin/idp

# /data is the encrypted volume mount point.
# On enclave-os-virtual this is a per-container LUKS2+AEAD volume.
# On plain Docker, bind-mount a host directory here.
RUN mkdir -p /data
VOLUME /data

EXPOSE 8091

HEALTHCHECK --interval=10s --timeout=3s --retries=3 \
  CMD curl -f http://127.0.0.1:8091/healthz || exit 1

ENTRYPOINT ["idp"]
