# syntax=docker/dockerfile:1
FROM rust:1.98.1-alpine3.24 AS builder
RUN apk add --no-cache build-base

# BuildKit sets these automatically for multi-platform builds: TARGETARCH is
# amd64/arm64, TARGETVARIANT is empty for baseline amd64 or "v2"/"v3" for the
# microarchitecture-specific platforms. Pin the matching target-cpu so the
# published images actually contain the instructions their platform allows.
ARG TARGETARCH
ARG TARGETVARIANT
ARG MERINO_BUILD_COMMIT=unknown

WORKDIR /app/
COPY Cargo.toml Cargo.lock build.rs ./
COPY src/ src/
COPY benches/ benches/

# Cache the registry download and the compiled target dir across builds so
# dependency crates are not recompiled on every source change. The binary is
# copied out of the cache mount because BuildKit cache mounts are not persisted
# into the resulting image layer.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/app/target \
    case "${TARGETARCH}" in \
        amd64) \
            case "${TARGETVARIANT}" in \
                v2|v3) cpu="x86-64-${TARGETVARIANT}" ;; \
                *) cpu="x86-64" ;; \
            esac && \
            export RUSTFLAGS="-C target-cpu=${cpu}" \
            ;; \
        *) ;; \
    esac && \
    cargo build --release --locked && \
    cp target/release/merino /merino

FROM alpine:3.24
RUN addgroup -S merino && \
    adduser -S -G merino merino && \
    apk add --no-cache tini
USER merino
COPY --from=builder /merino /usr/local/bin/merino
EXPOSE 1080
ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/merino"]
