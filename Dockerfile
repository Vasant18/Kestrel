# Kestrel with a pinned, checksum-verified Trivy.
FROM --platform=$BUILDPLATFORM golang:1.27.4 AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
ARG COMMIT=none
ARG DATE=unknown
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY web ./web
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
	-ldflags "-s -w -X main.version=$VERSION -X main.commit=$COMMIT -X main.date=$DATE" \
	-o /kestrel ./cmd/kestrel

FROM alpine:3.25 AS trivy
ARG TARGETARCH
ARG TRIVY_VERSION=0.77.0
RUN set -eu; \
	case "$TARGETARCH" in \
	  amd64) asset=64bit; sum=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6 ;; \
	  arm64) asset=ARM64; sum=fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595 ;; \
	  *) echo "unsupported architecture: $TARGETARCH" >&2; exit 1 ;; \
	esac; \
	wget -qO /tmp/trivy.tar.gz "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-${asset}.tar.gz"; \
	echo "$sum  /tmp/trivy.tar.gz" | sha256sum -c -; \
	tar -xzf /tmp/trivy.tar.gz -C /usr/local/bin trivy

FROM alpine:3.25
RUN apk add --no-cache ca-certificates
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=build /kestrel /usr/local/bin/kestrel
# The database lives here; mount a volume to keep it.
WORKDIR /data
ENTRYPOINT ["kestrel"]
CMD ["--help"]
