//! Frame codec compatibility against the fixed vectors in
//! `packages/relay-protocol/vectors/frame-v1.json`.

use cherry_relay::protocol::{CloseReason, RelayFrame, decode_frame, encode_frame};

fn hex_decode(hex: &str) -> Vec<u8> {
    assert!(hex.len() % 2 == 0, "hex length must be even");
    (0..hex.len() / 2)
        .map(|index| u8::from_str_radix(&hex[2 * index..2 * index + 2], 16).unwrap())
        .collect()
}

#[test]
fn decodes_fixed_vectors() {
    // data-abc
    let bytes = hex_decode("010100000000000000000001000000000000000300000003616263");
    match decode_frame(&bytes).unwrap() {
        RelayFrame::Data {
            seq,
            cumulative_bytes,
            payload,
        } => {
            assert_eq!(seq, 1);
            assert_eq!(cumulative_bytes, 3);
            assert_eq!(payload, b"abc");
        }
        other => panic!("expected data, got {other:?}"),
    }

    // ack-abc
    let bytes = hex_decode("010200000000000000000001000000000000000300000000");
    match decode_frame(&bytes).unwrap() {
        RelayFrame::Ack {
            seq,
            cumulative_bytes,
        } => {
            assert_eq!(seq, 1);
            assert_eq!(cumulative_bytes, 3);
        }
        other => panic!("expected ack, got {other:?}"),
    }

    // uint64-max-ack
    let bytes = hex_decode("01020000ffffffffffffffffffffffffffffffff00000000");
    match decode_frame(&bytes).unwrap() {
        RelayFrame::Ack {
            seq,
            cumulative_bytes,
        } => {
            assert_eq!(seq, u64::MAX);
            assert_eq!(cumulative_bytes, u64::MAX);
        }
        other => panic!("expected ack, got {other:?}"),
    }
}

#[test]
fn re_encodes_vectors_byte_identically() {
    let data = RelayFrame::Data {
        seq: 1,
        cumulative_bytes: 3,
        payload: b"abc",
    };
    assert_eq!(
        hex::encode_stub(&encode_frame(&data).unwrap()),
        "010100000000000000000001000000000000000300000003616263"
    );

    let ack = RelayFrame::Ack {
        seq: u64::MAX,
        cumulative_bytes: u64::MAX,
    };
    assert_eq!(
        hex::encode_stub(&encode_frame(&ack).unwrap()),
        "01020000ffffffffffffffffffffffffffffffff00000000"
    );
}

// The `hex` crate is not a dev-dependency; inline a tiny encoder for the assertions above.
mod hex {
    pub fn encode_stub(bytes: &[u8]) -> String {
        let mut result = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            result.push_str(&format!("{byte:02x}"));
        }
        result
    }
}

#[test]
fn close_frame_round_trip() {
    for reason in CloseReason::ALL {
        let frame = RelayFrame::Close { reason };
        let bytes = encode_frame(&frame).unwrap();
        match decode_frame(&bytes).unwrap() {
            RelayFrame::Close { reason: decoded } => assert_eq!(decoded, reason),
            other => panic!("expected close, got {other:?}"),
        }
    }
    // Close payload is exactly {"reason":"..."} with zero counters.
    let bytes = encode_frame(&RelayFrame::Close {
        reason: CloseReason::Stalled,
    })
    .unwrap();
    assert_eq!(&bytes[4..12], &[0u8; 8]);
    assert_eq!(&bytes[12..20], &[0u8; 8]);
    assert_eq!(&bytes[24..], br#"{"reason":"STALLED"}"#);
}

#[test]
fn rejects_malformed_frames() {
    // Too short.
    assert!(decode_frame(&[0u8; 23]).is_err());
    // Unsupported version.
    let mut bytes = encode_frame(&RelayFrame::Ack {
        seq: 1,
        cumulative_bytes: 1,
    })
    .unwrap();
    bytes[0] = 2;
    assert!(decode_frame(&bytes).is_err());
    // Non-zero flags.
    let mut bytes = encode_frame(&RelayFrame::Ack {
        seq: 1,
        cumulative_bytes: 1,
    })
    .unwrap();
    bytes[2] = 0;
    bytes[3] = 1;
    assert!(decode_frame(&bytes).is_err());
    // Payload length mismatch.
    let mut bytes = encode_frame(&RelayFrame::Data {
        seq: 1,
        cumulative_bytes: 3,
        payload: b"abc",
    })
    .unwrap();
    bytes[23] = 4;
    assert!(decode_frame(&bytes).is_err());
    // Zero counter.
    assert!(
        decode_frame(
            &encode_frame(&RelayFrame::Ack {
                seq: 0,
                cumulative_bytes: 1
            })
            .unwrap_or_default()
        )
        .is_err()
    );
    // DATA with zero payload length is invalid.
    let mut bytes = encode_frame(&RelayFrame::Ack {
        seq: 1,
        cumulative_bytes: 1,
    })
    .unwrap();
    bytes[1] = 1; // retype as DATA but length stays 0
    assert!(decode_frame(&bytes).is_err());
}
