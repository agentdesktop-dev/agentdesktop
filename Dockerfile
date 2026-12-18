# syntax=docker/dockerfile:1.26@sha256:ecfaec9ed6d810b56388c508f4121597bfbba70d41a6dfeee4d8cad5f295fc32

FROM docker.io/library/node:26.15.0-bookworm@sha256:b355f0cc26c413eda7a4e04be3d14a992b5aa37ee2a5d772f626f01f77c47255 AS ui
WORKDIR /app/frontend
ENV CI=true
COPY frontend/package.json frontend/pnpm-lock.yaml frontend/pnpm-workspace.yaml ./
COPY frontend/controller/package.json controller/package.json
COPY frontend/desktop/package.json desktop/package.json
COPY frontend/ui/package.json ui/package.json
RUN npm install --global pnpm@11.25.0 && pnpm config set store-dir /pnpm/store
RUN --mount=type=cache,id=agentdesktop-pnpm,target=/pnpm/store \
    pnpm install --frozen-lockfile
COPY frontend/ ./
COPY images/ /app/images/
RUN --mount=type=cache,id=agentdesktop-pnpm,target=/pnpm/store \
    pnpm --filter @agentdesktop/controller-web build

FROM docker.io/library/rust:1.100.1-trixie@sha256:df62ac7989cb1de3fe91497ed50fdb5148534baafcb75bdabef0a5f7b965f7a2 AS builder
ARG TARGETARCH
ARG BUILD_PROFILE=release
ARG AGENTDESKTOP_VERSION
ARG AGENTDESKTOP_DESCRIBE
ARG AGENTDESKTOP_SOURCE_COMMIT
ARG AGENTDESKTOP_SOURCE_DATE
WORKDIR /app
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates
COPY --from=ui /app/frontend/controller/dist frontend/controller/dist
RUN --mount=type=cache,id=agentdesktop-target-${TARGETARCH},target=/app/target \
    --mount=type=cache,id=agentdesktop-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=agentdesktop-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    if [ -n "${AGENTDESKTOP_VERSION}" ]; then export AGENTDESKTOP_VERSION; else unset AGENTDESKTOP_VERSION; fi && \
    if [ -n "${AGENTDESKTOP_DESCRIBE}" ]; then export AGENTDESKTOP_DESCRIBE; else unset AGENTDESKTOP_DESCRIBE; fi && \
    if [ -n "${AGENTDESKTOP_SOURCE_COMMIT}" ]; then export AGENTDESKTOP_SOURCE_COMMIT; else unset AGENTDESKTOP_SOURCE_COMMIT; fi && \
    if [ -n "${AGENTDESKTOP_SOURCE_DATE}" ]; then export AGENTDESKTOP_SOURCE_DATE; else unset AGENTDESKTOP_SOURCE_DATE; fi && \
    case "${BUILD_PROFILE}" in \
      release) cargo build --locked --release --package agentdesktop-controller ;; \
      debug) cargo build --locked --package agentdesktop-controller ;; \
      *) echo "unsupported BUILD_PROFILE: ${BUILD_PROFILE}" >&2; exit 1 ;; \
    esac && \
    cp "target/${BUILD_PROFILE}/agentdesktop-controller" /agentdesktop-controller

FROM cgr.dev/chainguard/glibc-dynamic:latest@sha256:a6de5304f0918018c49bb04bc21f39e6ca8495b5dca2db3a4afe2ae85b466763
COPY --from=builder /agentdesktop-controller /agentdesktop-controller
ENTRYPOINT ["/agentdesktop-controller"]
