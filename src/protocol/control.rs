//! `ready` control message, mirroring `relay-protocol/src/control.ts`.

use serde_json::Value;

use super::errors::RelayProtocolError;
use super::limits::{MAX_CONTROL_BYTES, RELAY_VERSION, RelayLimits, validate_relay_limits};

/// Shape-validated `ready` payload. The connection owner must also match the
/// authenticated session selection; this parser only checks the wire shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayReady {
    pub session_id: String,
    pub owner_epoch: String,
    pub limits: RelayLimits,
}

/// `/^[a-zA-Z0-9_-]{1,128}$/`
pub fn is_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn identifier(value: &Value, name: &str) -> Result<String, RelayProtocolError> {
    let text = value
        .as_str()
        .filter(|text| is_identifier(text))
        .ok_or_else(|| RelayProtocolError::new(format!("Invalid {name}")))?;
    Ok(text.to_string())
}

fn exact_object<'a>(
    value: &'a Value,
    names: &[&str],
    message: &str,
) -> Result<&'a serde_json::Map<String, Value>, RelayProtocolError> {
    let object = value
        .as_object()
        .ok_or_else(|| RelayProtocolError::new(message))?;
    if object.len() != names.len() || !names.iter().all(|name| object.contains_key(*name)) {
        return Err(RelayProtocolError::new(message));
    }
    Ok(object)
}

fn limit_number(
    limits: &serde_json::Map<String, Value>,
    name: &str,
) -> Result<u32, RelayProtocolError> {
    limits[name]
        .as_u64()
        .and_then(|value| u32::try_from(value).ok())
        .ok_or_else(|| RelayProtocolError::new("Invalid ready limits"))
}

pub fn parse_relay_ready(json: &str) -> Result<RelayReady, RelayProtocolError> {
    // The TypeScript original bounds both UTF-16 length and UTF-8 byte length; the byte length
    // is binding because UTF-16 units never exceed UTF-8 bytes.
    if json.len() > MAX_CONTROL_BYTES {
        return Err(RelayProtocolError::new("Control message is too large"));
    }
    let parsed: Value =
        serde_json::from_str(json).map_err(|_| RelayProtocolError::new("Invalid control JSON"))?;
    let object = exact_object(
        &parsed,
        &["v", "type", "sessionId", "ownerEpoch", "limits"],
        "Invalid ready message shape",
    )?;
    if object["v"] != serde_json::json!(RELAY_VERSION) || object["type"].as_str() != Some("ready") {
        return Err(RelayProtocolError::new("Unsupported ready message"));
    }
    let session_id = identifier(&object["sessionId"], "sessionId")?;
    let owner_epoch = identifier(&object["ownerEpoch"], "ownerEpoch")?;
    let limits_object = exact_object(
        &object["limits"],
        &["maxFrameBytes", "windowBytes", "maxInFlightFrames"],
        "Invalid ready limits",
    )?;
    let limits = RelayLimits {
        max_frame_bytes: limit_number(limits_object, "maxFrameBytes")?,
        window_bytes: limit_number(limits_object, "windowBytes")?,
        max_in_flight_frames: limit_number(limits_object, "maxInFlightFrames")?,
    };
    Ok(RelayReady {
        session_id,
        owner_epoch,
        limits: validate_relay_limits(limits)?,
    })
}

/// Mirrors `assertReadyMatches`.
pub fn assert_ready_matches(
    ready: &RelayReady,
    expected_session_id: &str,
    expected_owner_epoch: &str,
    expected_limits: RelayLimits,
) -> Result<(), RelayProtocolError> {
    if ready.session_id != expected_session_id
        || ready.owner_epoch != expected_owner_epoch
        || ready.limits != expected_limits
    {
        return Err(RelayProtocolError::new(
            "Ready does not match the authenticated session",
        ));
    }
    Ok(())
}
