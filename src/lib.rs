//! Cherry Relay server, Rust rewrite.
//!
//! Layout mirrors the TypeScript source:
//! - `protocol`: wire format shared with the client packages (frames, control, rendezvous, grants).
//! - `relay_core`: platform-free session/forwarding rules.
//! - `config`: environment parsing.
//! - `runtime`: tokio WebSocket runtime (self-hosted deployment).

pub mod config;
pub mod protocol;
pub mod relay_core;
pub mod runtime;
