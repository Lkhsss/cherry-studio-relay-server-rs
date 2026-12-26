//! Binary frame codec, mirroring `relay-protocol/src/frame.ts`.
//!
//! Header layout (24 bytes, big endian):
//! `version u8 | type u8 | flags u16 | seq u64 | cumulativeBytes u64 | payloadLength u32`.

use super::errors::{CloseReason, RelayProtocolError};
use super::limits::{FRAME_HEADER_BYTES, MAX_CLOSE_BYTES, MAX_DATA_BYTES, RELAY_VERSION};

const TYPE_DATA: u8 = 1;
const TYPE_ACK: u8 = 2;
const TYPE_CLOSE: u8 = 3;

/// Decoded frame. `Data` borrows the input buffer, exactly like the TypeScript original.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayFrame<'a> {
    Data {
        seq: u64,
        cumulative_bytes: u64,
        payload: &'a [u8],
    },
    Ack {
        seq: u64,
        cumulative_bytes: u64,
    },
    Close {
        reason: CloseReason,
    },
}

/// Counters must be at least 1 and fit uint64 (`checkCounter` in the TypeScript source).
fn check_counter(value: u64) -> Result<(), RelayProtocolError> {
    if value < 1 {
        return Err(RelayProtocolError::new("Counter is outside uint64 range"));
    }
    Ok(())
}

pub fn encode_frame(frame: &RelayFrame<'_>) -> Result<Vec<u8>, RelayProtocolError> {
    let owned_close_payload: Vec<u8>;
    let (type_byte, payload, seq, cumulative_bytes): (u8, &[u8], u64, u64) = match frame {
        RelayFrame::Data {
            seq,
            cumulative_bytes,
            payload,
        } => {
            if payload.is_empty() || payload.len() as u32 > MAX_DATA_BYTES {
                return Err(RelayProtocolError::new("Invalid DATA length"));
            }
            check_counter(*seq)?;
            check_counter(*cumulative_bytes)?;
            if *cumulative_bytes < payload.len() as u64 {
                return Err(RelayProtocolError::new("Invalid cumulative size"));
            }
            (TYPE_DATA, *payload, *seq, *cumulative_bytes)
        }
        RelayFrame::Ack {
            seq,
            cumulative_bytes,
        } => {
            check_counter(*seq)?;
            check_counter(*cumulative_bytes)?;
            (TYPE_ACK, &[], *seq, *cumulative_bytes)
        }
        RelayFrame::Close { reason } => {
            owned_close_payload =
                serde_json::to_vec(&serde_json::json!({ "reason": reason.as_str() }))
                    .expect("close reason serializes");
            if owned_close_payload.is_empty() || owned_close_payload.len() as u32 > MAX_CLOSE_BYTES
            {
                return Err(RelayProtocolError::new("Invalid CLOSE length"));
            }
            (TYPE_CLOSE, owned_close_payload.as_slice(), 0, 0)
        }
    };

    let mut result = Vec::with_capacity(FRAME_HEADER_BYTES + payload.len());
    result.push(RELAY_VERSION);
    result.push(type_byte);
    result.extend_from_slice(&0u16.to_be_bytes()); // flags
    result.extend_from_slice(&seq.to_be_bytes());
    result.extend_from_slice(&cumulative_bytes.to_be_bytes());
    result.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    result.extend_from_slice(payload);
    Ok(result)
}

pub fn decode_frame(bytes: &[u8]) -> Result<RelayFrame<'_>, RelayProtocolError> {
    if bytes.len() < FRAME_HEADER_BYTES
        || bytes.len() > FRAME_HEADER_BYTES + MAX_DATA_BYTES as usize
    {
        return Err(RelayProtocolError::new("Invalid frame length"));
    }
    if bytes[0] != RELAY_VERSION {
        return Err(RelayProtocolError::new("Unsupported version or flags"));
    }
    let flags = u16::from_be_bytes([bytes[2], bytes[3]]);
    if flags != 0 {
        return Err(RelayProtocolError::new("Unsupported version or flags"));
    }
    let type_byte = bytes[1];
    let seq = u64::from_be_bytes(bytes[4..12].try_into().unwrap());
    let cumulative_bytes = u64::from_be_bytes(bytes[12..20].try_into().unwrap());
    let size = u32::from_be_bytes(bytes[20..24].try_into().unwrap()) as usize;
    if size != bytes.len() - FRAME_HEADER_BYTES {
        return Err(RelayProtocolError::new("Payload length mismatch"));
    }
    let payload = &bytes[FRAME_HEADER_BYTES..];

    if type_byte == TYPE_CLOSE {
        if seq != 0 || cumulative_bytes != 0 || size < 1 || size as u32 > MAX_CLOSE_BYTES {
            return Err(RelayProtocolError::new("Invalid CLOSE frame"));
        }
        let text = std::str::from_utf8(payload)
            .map_err(|_| RelayProtocolError::new("Invalid CLOSE payload"))?;
        let parsed: serde_json::Value = serde_json::from_str(text)
            .map_err(|_| RelayProtocolError::new("Invalid CLOSE payload"))?;
        let object = parsed
            .as_object()
            .filter(|object| object.len() == 1 && object.contains_key("reason"))
            .ok_or_else(|| RelayProtocolError::new("Invalid CLOSE reason"))?;
        let reason = object["reason"]
            .as_str()
            .and_then(CloseReason::parse)
            .ok_or_else(|| RelayProtocolError::new("Invalid CLOSE reason"))?;
        return Ok(RelayFrame::Close { reason });
    }

    check_counter(seq)?;
    check_counter(cumulative_bytes)?;
    if type_byte == TYPE_DATA
        && size > 0
        && size as u32 <= MAX_DATA_BYTES
        && cumulative_bytes >= size as u64
    {
        return Ok(RelayFrame::Data {
            seq,
            cumulative_bytes,
            payload,
        });
    }
    if type_byte == TYPE_ACK && size == 0 {
        return Ok(RelayFrame::Ack {
            seq,
            cumulative_bytes,
        });
    }
    Err(RelayProtocolError::new("Invalid DATA/ACK frame"))
}
