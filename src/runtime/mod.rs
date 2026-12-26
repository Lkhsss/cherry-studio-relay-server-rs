//! tokio WebSocket runtime for the self-hosted deployment.
//!
//! Mirrors `src/bun/` + `src/core/`: a single event-loop task owns every session,
//! target and connection; per-connection tasks own the sockets and talk to the loop
//! through channels, preserving the TypeScript single-threaded ordering guarantees.

pub mod http;
pub mod server;

pub use server::{RelayServer, RuntimeOptions, start_relay};
