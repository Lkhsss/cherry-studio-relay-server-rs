# syntax=docker/dockerfile:1

FROM rust:alpine AS builder

# rust:alpine targets musl by default; build-base provides the linker/C toolchain.
RUN apk add --no-cache build-base
WORKDIR /src

# Build dependencies against placeholder sources first, so source-only changes can reuse
# the expensive dependency layer from the GitHub Actions build cache.
COPY Cargo.toml Cargo.lock ./
RUN mkdir src \
    && echo 'pub fn placeholder() {}' > src/lib.rs \
    && echo 'fn main() {}' > src/main.rs \
    && cargo build --release --locked --bin cherry-relay \
    && rm -rf src

COPY src ./src
# COPY preserves the source files' original mtimes, which can be older than the
# placeholder build output left by the dependency layer above. Cargo compares mtimes
# and would then skip compiling the real crate, shipping the empty placeholder `main`.
# Drop only this crate's artifacts (dependencies stay cached) so it must be rebuilt.
RUN cargo clean --release -p cherry-studio-relay-server-rs \
    && cargo build --release --locked --bin cherry-relay \
    && mkdir -p /out \
    && cp target/release/cherry-relay /out/cherry-relay

# Minimal musl runtime: Alpine base + CA certificates + the static relay binary.
FROM alpine:3.22 AS runtime
LABEL org.opencontainers.image.title="Cherry Relay (Rust)" \
      org.opencontainers.image.description="Self-hosted Cherry Relay server (Rust rewrite)" \
      org.opencontainers.image.source="https://github.com/Lkhsss/cherry-studio-relay-server-rust" \
      org.opencontainers.image.licenses="MIT"

RUN apk add --no-cache ca-certificates \
    && addgroup -S relay \
    && adduser -S -D -H -G relay -s /sbin/nologin relay
COPY --from=builder /out/cherry-relay /usr/local/bin/cherry-relay

ENV RELAY_HOST=0.0.0.0 \
    RELAY_PORT=8787
USER relay
EXPOSE 8787
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -q -T 2 -O /dev/null "http://127.0.0.1:${RELAY_PORT}/healthz" || exit 1
ENTRYPOINT ["/usr/local/bin/cherry-relay"]
