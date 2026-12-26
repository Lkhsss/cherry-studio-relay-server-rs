//! Version constants and the resource envelope, mirroring `relay-protocol/src/limits.ts`.

use serde::{Deserialize, Serialize};

use super::errors::RelayProtocolError;

pub const RELAY_VERSION: u8 = 1;
pub const FRAME_HEADER_BYTES: usize = 24;
pub const MAX_DATA_BYTES: u32 = 65_536;
pub const MAX_CLOSE_BYTES: u32 = 256;
pub const MAX_CONTROL_BYTES: usize = 65_536;
/// JS `Number.MAX_SAFE_INTEGER`; wire integers must stay inside it.
pub const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;

/// Peer-negotiable resource envelope. Peers may tighten these but never expand them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayLimits {
    pub max_frame_bytes: u32,
    pub window_bytes: u32,
    pub max_in_flight_frames: u32,
}

pub fn default_relay_limits() -> RelayLimits {
    RelayLimits {
        max_frame_bytes: MAX_DATA_BYTES,
        window_bytes: 256 * 1024,
        max_in_flight_frames: 1024,
    }
}

/// Mirrors `validateRelayLimits`: integers inside the version envelope, window fits one frame.
pub fn validate_relay_limits(limits: RelayLimits) -> Result<RelayLimits, RelayProtocolError> {
    let defaults = default_relay_limits();
    if limits.max_frame_bytes < 1 || limits.max_frame_bytes > defaults.max_frame_bytes {
        return Err(RelayProtocolError::new(
            "Invalid relay limit: maxFrameBytes",
        ));
    }
    if limits.window_bytes < 1 || limits.window_bytes > defaults.window_bytes {
        return Err(RelayProtocolError::new("Invalid relay limit: windowBytes"));
    }
    if limits.max_in_flight_frames < 1
        || limits.max_in_flight_frames > defaults.max_in_flight_frames
    {
        return Err(RelayProtocolError::new(
            "Invalid relay limit: maxInFlightFrames",
        ));
    }
    if limits.window_bytes < limits.max_frame_bytes {
        return Err(RelayProtocolError::new(
            "The receive window must fit one frame",
        ));
    }
    Ok(limits)
}
