# The lab host: a Docker daemon of its own, plus a pinned and checksum-verified
# Trivy.
FROM docker:29-dind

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
    tar -xzf /tmp/trivy.tar.gz -C /usr/local/bin trivy; \
    rm /tmp/trivy.tar.gz

WORKDIR /work
