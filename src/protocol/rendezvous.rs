//! Rendezvous control messages, mirroring `relay-protocol/src/rendezvous.ts`.

use serde_json::{Value, json};

use super::control::{RelayReady, is_identifier, parse_relay_ready};
use super::errors::{CloseReason, RelayProtocolError};
use super::limits::{RELAY_VERSION, RelayLimits, validate_relay_limits};

pub const RENDEZVOUS_PATH: &str = "/v1/relay";
pub const MAX_RENDEZVOUS_BYTES: usize = 4096;
/// Hash UTF-8(targetKeyDomain + hostKey) with SHA-256 to obtain the public targetId.
pub const TARGET_KEY_DOMAIN: &str = "cherry-relay-target-v1\0";

/// Which side of a session a connection plays.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RelayRole {
    Desktop,
    App,
}

impl RelayRole {
    pub fn other(self) -> RelayRole {
        match self {
            RelayRole::Desktop => RelayRole::App,
            RelayRole::App => RelayRole::Desktop,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            RelayRole::Desktop => "desktop",
            RelayRole::App => "app",
        }
    }
}

/// The session selection both peers confirm before data flows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelaySelection {
    pub session_id: String,
    pub owner_epoch: String,
    pub limits: RelayLimits,
}

impl RelaySelection {
    pub fn to_json_fields(&self) -> Value {
        json!({
            "sessionId": self.session_id,
            "ownerEpoch": self.owner_epoch,
            "limits": self.limits,
        })
    }
}

/// First message a client sends after the WebSocket upgrade.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientControl {
    Listen {
        host_key: String,
    },
    Connect {
        target_id: String,
    },
    Attach {
        session_id: String,
        owner_epoch: String,
        ticket: String,
    },
    Start {
        session_id: String,
        owner_epoch: String,
    },
    Cancel {
        session_id: String,
    },
}

/// Messages the relay sends to clients.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerControl {
    Listening {
        target_id: String,
        owner_epoch: String,
    },
    Pending {
        selection: RelaySelection,
        expires_in_ms: u64,
    },
    Offer {
        selection: RelaySelection,
        ticket: String,
        expires_in_ms: u64,
    },
    Ready(RelayReady),
    SessionClosed {
        session_id: String,
        reason: CloseReason,
    },
}

impl ServerControl {
    /// Wire JSON. Key order is irrelevant to peers; both sides parse JSON.
    pub fn to_json(&self) -> String {
        match self {
            ServerControl::Listening {
                target_id,
                owner_epoch,
            } => json!({
                "v": RELAY_VERSION,
                "type": "listening",
                "targetId": target_id,
                "ownerEpoch": owner_epoch,
            })
            .to_string(),
            ServerControl::Pending {
                selection,
                expires_in_ms,
            } => {
                let mut object = selection.to_json_fields();
                object["v"] = json!(RELAY_VERSION);
                object["type"] = json!("pending");
                object["expiresInMs"] = json!(expires_in_ms);
                object.to_string()
            }
            ServerControl::Offer {
                selection,
                ticket,
                expires_in_ms,
            } => {
                let mut object = selection.to_json_fields();
                object["v"] = json!(RELAY_VERSION);
                object["type"] = json!("offer");
                object["ticket"] = json!(ticket);
                object["expiresInMs"] = json!(expires_in_ms);
                object.to_string()
            }
            ServerControl::Ready(ready) => json!({
                "v": RELAY_VERSION,
                "type": "ready",
                "sessionId": ready.session_id,
                "ownerEpoch": ready.owner_epoch,
                "limits": ready.limits,
            })
            .to_string(),
            ServerControl::SessionClosed { session_id, reason } => json!({
                "v": RELAY_VERSION,
                "type": "session_closed",
                "sessionId": session_id,
                "reason": reason.as_str(),
            })
            .to_string(),
        }
    }
}

/// `/^[a-f0-9]{64}$/`
pub fn is_hex32(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn hex(value: &Value) -> Result<String, RelayProtocolError> {
    value
        .as_str()
        .filter(|text| is_hex32(text))
        .map(str::to_string)
        .ok_or_else(|| RelayProtocolError::new("Expected 32 bytes of lowercase hex"))
}

fn id(value: &Value) -> Result<String, RelayProtocolError> {
    value
        .as_str()
        .filter(|text| is_identifier(text))
        .map(str::to_string)
        .ok_or_else(|| RelayProtocolError::new("Invalid rendezvous identifier"))
}

fn record(json: &str) -> Result<serde_json::Map<String, Value>, RelayProtocolError> {
    if json.len() > MAX_RENDEZVOUS_BYTES {
        return Err(RelayProtocolError::new("Rendezvous message is too large"));
    }
    let value: Value = serde_json::from_str(json)
        .map_err(|_| RelayProtocolError::new("Invalid rendezvous JSON"))?;
    let object = value
        .as_object()
        .ok_or_else(|| RelayProtocolError::new("Unsupported rendezvous message"))?;
    if object.get("v") != Some(&json!(RELAY_VERSION)) {
        return Err(RelayProtocolError::new("Unsupported rendezvous message"));
    }
    Ok(object.clone())
}

/// `keys(value, names)`: exactly `names.len() + 2` keys (v + type + names), all present.
fn keys(value: &serde_json::Map<String, Value>, names: &[&str]) -> Result<(), RelayProtocolError> {
    if value.len() != names.len() + 2 || !names.iter().all(|name| value.contains_key(*name)) {
        return Err(RelayProtocolError::new("Invalid rendezvous shape"));
    }
    Ok(())
}

pub fn parse_client_control(json: &str) -> Result<ClientControl, RelayProtocolError> {
    let value = record(json)?;
    let kind = value["type"].as_str().unwrap_or_default();
    match kind {
        "listen" => {
            keys(&value, &["hostKey"])?;
            Ok(ClientControl::Listen {
                host_key: hex(&value["hostKey"])?,
            })
        }
        "connect" => {
            keys(&value, &["targetId"])?;
            Ok(ClientControl::Connect {
                target_id: hex(&value["targetId"])?,
            })
        }
        "attach" => {
            keys(&value, &["sessionId", "ownerEpoch", "ticket"])?;
            Ok(ClientControl::Attach {
                session_id: id(&value["sessionId"])?,
                owner_epoch: id(&value["ownerEpoch"])?,
                ticket: hex(&value["ticket"])?,
            })
        }
        "start" => {
            keys(&value, &["sessionId", "ownerEpoch"])?;
            Ok(ClientControl::Start {
                session_id: id(&value["sessionId"])?,
                owner_epoch: id(&value["ownerEpoch"])?,
            })
        }
        "cancel" => {
            keys(&value, &["sessionId"])?;
            Ok(ClientControl::Cancel {
                session_id: id(&value["sessionId"])?,
            })
        }
        _ => Err(RelayProtocolError::new("Unknown rendezvous message")),
    }
}

fn selection_from(
    value: &serde_json::Map<String, Value>,
) -> Result<RelaySelection, RelayProtocolError> {
    // Reuse the ready parser so session identifiers and limits get identical validation.
    let ready = parse_relay_ready(
        &json!({
            "v": RELAY_VERSION,
            "type": "ready",
            "sessionId": value["sessionId"],
            "ownerEpoch": value["ownerEpoch"],
            "limits": value["limits"],
        })
        .to_string(),
    )?;
    Ok(RelaySelection {
        session_id: ready.session_id,
        owner_epoch: ready.owner_epoch,
        limits: ready.limits,
    })
}

pub fn parse_server_control(json: &str) -> Result<ServerControl, RelayProtocolError> {
    let value = record(json)?;
    let kind = value["type"].as_str().unwrap_or_default();
    match kind {
        "ready" => parse_relay_ready(json).map(ServerControl::Ready),
        "listening" => {
            keys(&value, &["targetId", "ownerEpoch"])?;
            Ok(ServerControl::Listening {
                target_id: hex(&value["targetId"])?,
                owner_epoch: id(&value["ownerEpoch"])?,
            })
        }
        "pending" | "offer" => {
            let mut names = vec!["sessionId", "ownerEpoch", "limits", "expiresInMs"];
            if kind == "offer" {
                names.push("ticket");
            }
            keys(&value, &names)?;
            if !value["expiresInMs"].as_u64().is_some_and(|n| n >= 1) {
                return Err(RelayProtocolError::new("Invalid rendezvous expiry"));
            }
            let selection = selection_from(&value)?;
            let expires_in_ms = value["expiresInMs"].as_u64().unwrap_or(0);
            if kind == "offer" {
                Ok(ServerControl::Offer {
                    selection,
                    ticket: hex(&value["ticket"])?,
                    expires_in_ms,
                })
            } else {
                Ok(ServerControl::Pending {
                    selection,
                    expires_in_ms,
                })
            }
        }
        "session_closed" => {
            keys(&value, &["sessionId", "reason"])?;
            let reason = value["reason"]
                .as_str()
                .and_then(CloseReason::parse)
                .ok_or_else(|| RelayProtocolError::new("Invalid close reason"))?;
            Ok(ServerControl::SessionClosed {
                session_id: id(&value["sessionId"])?,
                reason,
            })
        }
        _ => Err(RelayProtocolError::new("Unknown rendezvous message")),
    }
}

/// Validate a limits object found inside a pending/offer message without the ready wrapper.
#[allow(dead_code)]
pub fn validate_limits_value(value: &Value) -> Result<RelayLimits, RelayProtocolError> {
    let object = value
        .as_object()
        .ok_or_else(|| RelayProtocolError::new("Invalid ready limits"))?;
    if object.len() != 3 {
        return Err(RelayProtocolError::new("Invalid ready limits"));
    }
    let number = |name: &str| -> Result<u32, RelayProtocolError> {
        object[name]
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| RelayProtocolError::new("Invalid ready limits"))
    };
    validate_relay_limits(RelayLimits {
        max_frame_bytes: number("maxFrameBytes")?,
        window_bytes: number("windowBytes")?,
        max_in_flight_frames: number("maxInFlightFrames")?,
    })
}
