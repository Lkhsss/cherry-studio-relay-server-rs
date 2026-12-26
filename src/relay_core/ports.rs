//! Narrow host contracts the core needs, mirroring `src/core/ports.ts`.
//!
//! The runtime implements [`RelayPeer`] with a bounded outbound queue per connection;
//! the session core never touches a socket directly.

use crate::protocol::CloseReason;
use bytes::Bytes;

/// Payload handed to a peer: control JSON as text, DATA frames as binary.
#[derive(Debug, Clone)]
pub enum PeerData {
    Text(String),
    Binary(Bytes),
}

impl PeerData {
    /// Wire cost including at most 10 bytes of WebSocket framing per message,
    /// mirroring the TypeScript `BufferedSender` accounting.
    pub fn cost(&self) -> u64 {
        match self {
            PeerData::Text(text) => text.len() as u64 + 10,
            PeerData::Binary(bytes) => bytes.len() as u64 + 10,
        }
    }
}

/// A connected peer the session may write to and close.
///
/// `send` is accepted into a bounded queue and returns `false` when that queue or a
/// resource budget is full. Unlike the TypeScript original there is no `onSent`
/// callback: the runtime accounts `forwarded` sequence numbers at enqueue time,
/// because the writer task owns the native socket and reports progress separately.
pub trait RelayPeer: Send + Sync {
    fn send(&self, data: PeerData) -> bool;
    fn close(&self, reason: CloseReason);
}
