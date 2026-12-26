//! Wire protocol shared with the client packages (`@cherrystudio/relay-protocol`).
//!
//! Every module mirrors its TypeScript counterpart; the fixed test vectors in
//! `packages/relay-protocol/vectors/` are the compatibility contract.

pub mod control;
pub mod errors;
pub mod frame;
pub mod grant;
pub mod limits;
pub mod probe;
pub mod rendezvous;

pub use control::{RelayReady, assert_ready_matches, parse_relay_ready};
pub use errors::{CloseReason, RelayProtocolError};
pub use frame::{RelayFrame, decode_frame, encode_frame};
pub use grant::{
    ACCESS_GRANT_CLOCK_SKEW_SECONDS, ACCESS_GRANT_DOMAIN, ACCESS_GRANT_PROTOCOL_PREFIX,
    AccessGrantClaims, DecodedAccessGrant, MAX_ACCESS_GRANT_BYTES, OfferedSubprotocols,
    RELAY_SUBPROTOCOL, access_grant_protocols, access_grant_signing_input, base64url_decode,
    base64url_encode, bytes_to_hex, canonical_relay_origin, decode_access_grant,
    encode_access_grant, encode_access_grant_payload, parse_offered_subprotocols,
};
pub use limits::{
    FRAME_HEADER_BYTES, MAX_CLOSE_BYTES, MAX_CONTROL_BYTES, MAX_DATA_BYTES, RELAY_VERSION,
    RelayLimits, default_relay_limits, validate_relay_limits,
};
pub use probe::{ProbeType, RelayProbe, parse_relay_probe};
pub use rendezvous::{
    ClientControl, MAX_RENDEZVOUS_BYTES, RENDEZVOUS_PATH, RelayRole, RelaySelection, ServerControl,
    TARGET_KEY_DOMAIN, parse_client_control, parse_server_control,
};
