# cherry-studio-relay-server-rs

A from-scratch **Rust rewrite** of the Cherry Relay server (`cherry-studio-relay-server`,
originally TypeScript/Bun). It connects the Cherry Studio mobile app to a desktop across
networks: the relay performs WSS rendezvous and forwards end-to-end-encrypted bytes without
parsing them, enforcing resource limits and cleaning up dead connections.

This crate re-implements the **self-hosted runtime** (`src/bun/` + `src/core/` +
`src/config.ts`) and the shared **wire protocol** (`packages/relay-protocol/`). The two npm
packages consumed by the Cherry Studio clients (`relay-protocol`, `relay-client`) stay in
TypeScript; the Rust server is wire-compatible with them.

> This project didn't really need to be rewritten in Rust, but I thought the official server would be really fun to write for fun, so I did it.

## Status

Implemented and tested:

- **Protocol** — binary frame codec (DATA/ACK/CLOSE, 24-byte big-endian header), `ready` /
  rendezvous control messages, transport probes, strict unpadded base64url, Ed25519 access
  grants, `Sec-WebSocket-Protocol` negotiation, canonical relay-origin rules. Verified
  byte-for-byte against the fixed vectors in `packages/relay-protocol/vectors/`.
- **Core** — session state machine (waiting/ready/closed), forwarding-window accounting
  (sequence + credit + ACK boundaries), token-bucket rate budgets, buffer budgets.
- **Runtime** — tokio WebSocket server with a single event-loop task owning sessions,
  targets and connections; per-connection reader/writer tasks communicate through channels,
  preserving the single-threaded ordering of the TypeScript original. Includes health/readiness
  endpoints, upgrade rate limiting, capacity guards, access-grant admission, listener probes,
  ticketed attach, byte-bounded send/receive buffers, WebSocket ping/idle liveness, bounded
  frame sizes, zero-copy `bytes::Bytes` DATA/ACK forwarding, HTTP header timeouts, graceful
  drain-delayed shutdown, and structured JSON logging.

Not yet implemented (see the TypeScript source for the reference behaviour):

- **Cluster mode** (`RELAY_PEER_HOST`): DNS peer discovery and cross-replica routing. Only a
  single replica is supported; the runtime refuses to start when `RELAY_PEER_HOST` is set.
- **TLS termination** (`RELAY_TLS_CERT`/`RELAY_TLS_KEY`): terminate TLS in a reverse proxy
  (Caddy) instead; the runtime refuses to start when these variables are set (it never
  silently serves plaintext in place of configured TLS).
- **Cloudflare Workers/Durable Objects** adapter: intentionally out of scope for this rewrite.

## Layout

Mirrors the TypeScript repository:

| Rust module       | TypeScript counterpart         |
| ----------------- | ------------------------------ |
| `src/protocol/`   | `packages/relay-protocol/src/` |
| `src/relay_core/` | `src/core/`                    |
| `src/config.rs`   | `src/config.ts`                |
| `src/runtime/`    | `src/bun/`                     |
| `src/main.rs`     | `src/bun/main.ts`              |

## Build, test, run

Requires Rust 1.88+ (edition 2024).

```sh
cargo build --release
cargo test          # unit + protocol-vector + end-to-end integration tests
cargo clippy --all-targets
```

Run a self-hosted relay (plain HTTP/WebSocket; put Caddy or another proxy in front for TLS):

```sh
RELAY_HOST=0.0.0.0 RELAY_PORT=8787 ./target/release/cherry-relay
```

Environment variables match the TypeScript runtime (`RELAY_HOST`, `RELAY_PORT`,
`RELAY_MAX_CONNECTIONS`, `RELAY_STALL_MS`, …, see `src/config.rs`). The official-endpoint
access grant is enabled by setting both `RELAY_GRANT_AUDIENCE` and `RELAY_GRANT_PUBLIC_KEYS`.

## Docker image

The [`Rust Relay Container`](.github/workflows/rust-container.yml) workflow builds a
multi-architecture (`linux/amd64`, `linux/arm64`) image from this directory and publishes it
to GHCR on pushes to `main` and `v*` tags. Pull requests build the image without pushing.
The builder is `rust:alpine`; the runner is `alpine:3.22` with only `ca-certificates`, the
statically linked binary and a non-root `relay` user.

The workflow files in this directory assume the rewrite folder is its own repository root
(GitHub only discovers workflows in the repository-level `.github/workflows` directory).

```sh
docker run --rm -p 8787:8787 -e RELAY_HOST=0.0.0.0 -e RELAY_PORT=8787 \
  ghcr.io/lkhsss/cherry-studio-relay-server-rs:latest
```

Terminate TLS in a reverse proxy: the Rust runtime rejects `RELAY_TLS_CERT`/`RELAY_TLS_KEY`.

## Compatibility notes

The relay never inspects payload contents, so compatibility with the existing clients rests on
the frame/control encoding and the rendezvous flow. The integration test in
`tests/integration_relay.rs` drives a full listen → connect → offer → attach → start → ready →
DATA/ACK exchange over real WebSocket connections. The fixed protocol vectors in
`tests/frame_vectors.rs` and `tests/protocol.rs` pin the wire format.
