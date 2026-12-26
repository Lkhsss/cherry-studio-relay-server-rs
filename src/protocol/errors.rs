//! Protocol error type and close reasons, mirroring `relay-protocol/src/errors.ts`.

use std::fmt;

/// Mirrors `RelayProtocolError`: any protocol violation on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayProtocolError {
    pub message: String,
}

impl RelayProtocolError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for RelayProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for RelayProtocolError {}

/// Close reasons shared by DATA/CLOSE frames and `session_closed` control messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseReason {
    Normal,
    Cancelled,
    ProtocolError,
    ResourceExhausted,
    Stalled,
    RelayUnavailable,
}

impl CloseReason {
    pub const ALL: [CloseReason; 6] = [
        CloseReason::Normal,
        CloseReason::Cancelled,
        CloseReason::ProtocolError,
        CloseReason::ResourceExhausted,
        CloseReason::Stalled,
        CloseReason::RelayUnavailable,
    ];

    /// Wire spelling, e.g. `RESOURCE_EXHAUSTED`.
    pub fn as_str(self) -> &'static str {
        match self {
            CloseReason::Normal => "NORMAL",
            CloseReason::Cancelled => "CANCELLED",
            CloseReason::ProtocolError => "PROTOCOL_ERROR",
            CloseReason::ResourceExhausted => "RESOURCE_EXHAUSTED",
            CloseReason::Stalled => "STALLED",
            CloseReason::RelayUnavailable => "RELAY_UNAVAILABLE",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|reason| reason.as_str() == value)
    }

    /// WebSocket close code used by the runtime, mirroring the Bun/Worker adapters.
    pub fn websocket_code(self) -> u16 {
        match self {
            CloseReason::Normal => 1000,
            CloseReason::ProtocolError => 1002,
            _ => 1008,
        }
    }

    /// Inverse of [`CloseReason::websocket_code`] for peer links, mirroring `PeerLink`.
    pub fn from_websocket_code(code: u16) -> Self {
        match code {
            1000 => CloseReason::Normal,
            1002 => CloseReason::ProtocolError,
            _ => CloseReason::RelayUnavailable,
        }
    }
}

impl fmt::Display for CloseReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl serde::Serialize for CloseReason {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> serde::Deserialize<'de> for CloseReason {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <std::borrow::Cow<'de, str>>::deserialize(deserializer)?;
        CloseReason::parse(&text).ok_or_else(|| serde::de::Error::custom("invalid close reason"))
    }
}
