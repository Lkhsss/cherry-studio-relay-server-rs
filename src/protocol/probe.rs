//! Optional transport receipts, mirroring `relay-protocol/src/probe.ts`.
//!
//! These grant no DATA credit and carry no business payload.

use serde_json::Value;

use super::errors::RelayProtocolError;

const MAX_PROBE_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeType {
    Probe,
    ProbeAck,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayProbe {
    pub probe_type: ProbeType,
    /// 16 random bytes as 32 lowercase hex characters.
    pub nonce: String,
}

/// `/^[a-f0-9]{32}$/`
fn is_nonce(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Returns `Ok(None)` when the text is simply not a probe message, mirroring the
/// TypeScript `undefined` return. Structural violations of an actual probe raise errors.
pub fn parse_relay_probe(json: &str) -> Result<Option<RelayProbe>, RelayProtocolError> {
    if json.len() > MAX_PROBE_BYTES {
        return Err(RelayProtocolError::new("Oversized transport control"));
    }
    let value: Value = match serde_json::from_str(json) {
        Ok(value) => value,
        Err(_) => return Ok(None),
    };
    let object = match value.as_object() {
        Some(object) => object,
        None => return Ok(None),
    };
    let kind = match object.get("type").and_then(Value::as_str) {
        Some("probe") => ProbeType::Probe,
        Some("probe_ack") => ProbeType::ProbeAck,
        _ => return Ok(None),
    };
    let nonce = object
        .get("nonce")
        .and_then(Value::as_str)
        .filter(|nonce| is_nonce(nonce));
    match (
        object.get("v") == Some(&serde_json::json!(1u8)),
        nonce,
        object.len() == 3,
    ) {
        (true, Some(nonce), true) => Ok(Some(RelayProbe {
            probe_type: kind,
            nonce: nonce.to_string(),
        })),
        _ => Err(RelayProtocolError::new("Invalid transport receipt")),
    }
}
