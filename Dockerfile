# OpenTofu job image Dockerfile
# This builds the OpenTofu job image: the image OpenTofu runs execute in, which also starts an
# in-process launcher for OpenTofu by default (one-launcher spec, A5, OD4).
# NOTE: This Dockerfile must be built from the repository root (context = repo root)
#
# Stackweaver runs OpenTofu (MPL-2.0) and never Terraform. Terraform >= 1.6 is BUSL-1.1 licensed,
# under which "Embedded" explicitly covers packaging a competitive offering such that the Licensed
# Work must be downloaded for it to operate - so neither this image nor any runtime code path may
# fetch it. See docs/internal/plans/features/terraform/opentofu-migration-plan.md.
#
# Example: docker build -f runner-images/opentofu/Dockerfile -t stackweaver/runner-opentofu:latest .
#
# Two flavours come from this file. JOB_IMAGE_FLAVOR=opentofu (the default) is the job image; the
# Checkov variant, JOB_IMAGE_FLAVOR=checkov, adds Checkov for plan security scans of workspaces that
# select it, and only their plan jobs run in it. `--target checkov` builds the same stage.
#   docker build -f runner-images/opentofu/Dockerfile --build-arg JOB_IMAGE_FLAVOR=checkov \
#     -t stackweaver/runner-opentofu-checkov:latest .
ARG JOB_IMAGE_FLAVOR=opentofu

# Build stage
FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS builder
ENV GOPRIVATE=github.com/michielvha/stackweaver

WORKDIR /app

# Install build dependencies
RUN apk add --no-cache git

# Copy go modules first for caching
COPY backend/go.mod backend/go.sum ./
RUN --mount=type=secret,id=netrc,target=/root/.netrc go mod download

# Copy source code
COPY backend/ .

# Build the launcher binary, which carries every engine's executor; VERSION is the release it
# reports.
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=linux go build -a -installsuffix cgo -ldflags "-X main.version=${VERSION}" -o stackweaver-launcher ./cmd/launcher

# Checkov's Python environment, built from the hashed lock on the same Wolfi base and Python the
# Checkov variant runs, so the virtual environment's interpreter path matches at run time.
FROM cgr.dev/chainguard/wolfi-base@sha256:0832f44406b8c9adac5783a829e2cae1daa7a7f32f56e61135f13151995385fc AS checkov-deps
COPY --from=ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f /uv /usr/local/bin/
RUN apk add --no-cache python-3.12
WORKDIR /opt/checkov
COPY runner-images/opentofu/checkov/pyproject.toml runner-images/opentofu/checkov/uv.lock ./
RUN UV_PYTHON=/usr/bin/python3.12 UV_PYTHON_DOWNLOADS=never UV_LINK_MODE=copy \
    uv sync --frozen --no-dev --no-install-project && \
    /opt/checkov/.venv/bin/checkov --version

# Runtime stage - Chainguard wolfi-base: zero-CVE target, has shell + apk, glibc-based
FROM cgr.dev/chainguard/wolfi-base@sha256:0832f44406b8c9adac5783a829e2cae1daa7a7f32f56e61135f13151995385fc AS opentofu

# Build arguments for the baked-in OpenTofu version and architecture.
# Other catalogued versions are downloaded (and checksum-verified) on first use at run time
# by core/tofu; this one ships in the image so the common path needs no network.
ARG TARGETARCH
ARG TOFU_VERSION=1.13.14
# Trivy scans each plan's JSON for workspaces with plan security scanning (Trivy is the default
# scanner). The launcher copies it beside the executor for custom run images.
ARG TRIVY_VERSION=0.77.0
# Infracost prices a plan's resources for cost estimates (cost-estimates.md, D2). The 0.10 line is a single
# program that takes the price server's address from the environment; version 2 loads plugins at run time and is
# not used. scripts/cost-accuracy/weekly.sh reads this pin to check the amounts before each update.
ARG INFRACOST_VERSION=0.10.54

# Install runtime dependencies, then remove build-only tools
# Install OpenTofu, verifying the archive against the release's published SHA256SUMS before
# trusting an executable we then run (AUD-058: TLS alone is not integrity).
# cosign verifies each OpenTofu release a launcher's populator promotes into an organization's
# cache (#933, D7).
# openssh-client fetches git::ssh module sources during tofu init through the launcher's git-ssh
# wrapper, which pins host keys and serves the organization's Git credentials (#1384).
RUN apk add --no-cache git openssh-client ca-certificates wget unzip iptables ip6tables nftables cosign && \
    ARCH=$(case ${TARGETARCH:-amd64} in amd64) echo "amd64" ;; arm64) echo "arm64" ;; *) echo "amd64" ;; esac) && \
    BASE="https://github.com/opentofu/opentofu/releases/download/v${TOFU_VERSION}" && \
    ZIP="tofu_${TOFU_VERSION}_linux_${ARCH}.zip" && \
    wget -q "${BASE}/${ZIP}" -O /tmp/tofu.zip && \
    wget -q "${BASE}/tofu_${TOFU_VERSION}_SHA256SUMS" -O /tmp/tofu.sums && \
    echo "$(grep "  ${ZIP}\$" /tmp/tofu.sums | cut -d' ' -f1)  /tmp/tofu.zip" | sha256sum -c - && \
    unzip -o /tmp/tofu.zip tofu -d /usr/local/bin && \
    mv /usr/local/bin/tofu /usr/local/bin/tofu-${TOFU_VERSION} && \
    mkdir -p /usr/local/libexec/stackweaver-recovery && \
    ln /usr/local/bin/tofu-${TOFU_VERSION} /usr/local/libexec/stackweaver-recovery/tofu && \
    for number in $(seq -w 0 23); do \
      slot="/usr/local/libexec/stackweaver-recovery/pool/slot-${number}"; \
      mkdir -m 0755 -p "$slot" && ln /usr/local/libexec/stackweaver-recovery/tofu "$slot/tofu" || exit 1; \
    done && \
    ln -sf /usr/local/bin/tofu-${TOFU_VERSION} /usr/local/bin/tofu && \
    rm -f /tmp/tofu.zip /tmp/tofu.sums && \
    TRIVY_ARCH=$(case ${TARGETARCH:-amd64} in arm64) echo "ARM64" ;; *) echo "64bit" ;; esac) && \
    TRIVY_BASE="https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}" && \
    TRIVY_TGZ="trivy_${TRIVY_VERSION}_Linux-${TRIVY_ARCH}.tar.gz" && \
    wget -q "${TRIVY_BASE}/${TRIVY_TGZ}" -O /tmp/trivy.tgz && \
    wget -q "${TRIVY_BASE}/trivy_${TRIVY_VERSION}_checksums.txt" -O /tmp/trivy.sums && \
    echo "$(grep "  ${TRIVY_TGZ}\$" /tmp/trivy.sums | cut -d' ' -f1)  /tmp/trivy.tgz" | sha256sum -c - && \
    mkdir -p /usr/local/libexec/stackweaver && \
    tar -xzf /tmp/trivy.tgz -C /usr/local/libexec/stackweaver trivy && \
    chown root:root /usr/local/libexec/stackweaver/trivy && \
    chmod 0555 /usr/local/libexec/stackweaver/trivy && \
    ln -s /usr/local/libexec/stackweaver/trivy /usr/local/bin/trivy && \
    rm -f /tmp/trivy.tgz /tmp/trivy.sums && \
    INFRACOST_ARCH=$(case ${TARGETARCH:-amd64} in arm64) echo "arm64" ;; *) echo "amd64" ;; esac) && \
    INFRACOST_BASE="https://github.com/infracost/infracost/releases/download/v${INFRACOST_VERSION}" && \
    INFRACOST_TGZ="infracost-linux-${INFRACOST_ARCH}.tar.gz" && \
    wget -q "${INFRACOST_BASE}/${INFRACOST_TGZ}" -O /tmp/infracost.tgz && \
    wget -q "${INFRACOST_BASE}/${INFRACOST_TGZ}.sha256" -O /tmp/infracost.sum && \
    echo "$(cut -d' ' -f1 /tmp/infracost.sum)  /tmp/infracost.tgz" | sha256sum -c - && \
    tar -xzf /tmp/infracost.tgz -C /usr/local/libexec/stackweaver "infracost-linux-${INFRACOST_ARCH}" && \
    mv "/usr/local/libexec/stackweaver/infracost-linux-${INFRACOST_ARCH}" /usr/local/libexec/stackweaver/infracost && \
    chown root:root /usr/local/libexec/stackweaver/infracost && \
    chmod 0555 /usr/local/libexec/stackweaver/infracost && \
    ln -s /usr/local/libexec/stackweaver/infracost /usr/local/bin/infracost && \
    rm -f /tmp/infracost.tgz /tmp/infracost.sum && \
    apk del wget unzip && \
    tofu version && \
    trivy --version && \
    INFRACOST_SKIP_UPDATE_CHECK=true infracost --version

# Create non-root user with UID 1001 to match ansible runner. The UID, not the name, is what
# matters for the shared workspaces volume - it stayed 1001 across the iac -> stackweaver rename.
RUN addgroup -g 1001 stackweaver && \
    adduser -D -u 1001 -G stackweaver -h /home/stackweaver stackweaver

# A launcher's node-local, read-only cache copy (RUNNER_CACHE_DIR): owned by the image's user, so a
# named volume mounted here starts out writable by an in-process launcher too.
# A platform may run the image as a uid of its own choosing, always with the root group (OpenShift's
# restricted-v2), so what the image makes for writing belongs to that group with the owner's
# permissions. scripts/image-identity-check.sh holds every image to it.
RUN mkdir -p /home/stackweaver/workspaces /var/cache/stackweaver-launcher && \
    chown stackweaver /home/stackweaver/workspaces /var/cache/stackweaver-launcher && \
    chgrp -R 0 /home/stackweaver /var/cache/stackweaver-launcher && \
    chmod -R g=u /home/stackweaver /var/cache/stackweaver-launcher

# The launcher binary at the constant executor path, and a link at the old path, so an older
# launcher that runs `/usr/local/bin/runner executor` in this image still starts its executor.
COPY --from=builder /app/stackweaver-launcher /usr/local/bin/stackweaver-launcher
COPY runner-images/opentofu/recovery/ /usr/share/stackweaver/recovery/
RUN ln -s stackweaver-launcher /usr/local/bin/runner && \
    ln /usr/local/bin/stackweaver-launcher /usr/local/libexec/stackweaver-recovery/aux

# By number, so that a pod can tell the user is not root (runAsNonRoot).
USER 1001

# Set working directory
WORKDIR /home/stackweaver

# Environment variables
ENV WORKSPACES_DIR=/home/stackweaver/workspaces

# Start an in-process launcher for OpenTofu
CMD ["/usr/local/bin/stackweaver-launcher"]

# The Checkov variant: the job image plus Python and Checkov from checkov-deps.
FROM opentofu AS checkov
USER root
RUN apk add --no-cache python-3.12
COPY --from=checkov-deps /opt/checkov/.venv /opt/checkov/.venv
RUN ln -s /opt/checkov/.venv/bin/checkov /usr/local/bin/checkov && checkov --version
USER 1001

# The flavour this build publishes; the default keeps `docker build` producing the job image.
FROM ${JOB_IMAGE_FLAVOR}
