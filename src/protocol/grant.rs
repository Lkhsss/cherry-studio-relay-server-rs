//! Access grants and subprotocol negotiation, mirroring `relay-protocol/src/grant.ts`
//! plus `canonicalRelayOrigin`/`bytesToHex` from `proof.ts`.

use serde_json::{Value, json};

use super::errors::RelayProtocolError;
use super::limits::MAX_SAFE_INTEGER;

/// Selected by the relay whenever a client offers it; never select a grant entry.
pub const RELAY_SUBPROTOCOL: &str = "cherry-relay.v1";
/// A grant travels as one Sec-WebSocket-Protocol entry: prefix + `payload.signature`.
pub const ACCESS_GRANT_PROTOCOL_PREFIX: &str = "cherry-relay.grant.";
/// Ed25519 signs UTF-8(accessGrantDomain + payload segment).
pub const ACCESS_GRANT_DOMAIN: &str = "cherry-relay-grant-v1\0";
pub const MAX_ACCESS_GRANT_BYTES: usize = 1024;
pub const ACCESS_GRANT_CLOCK_SKEW_SECONDS: i64 = 60;

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn b64_value(byte: u8) -> Option<u32> {
    B64_ALPHABET
        .iter()
        .position(|candidate| *candidate == byte)
        .map(|position| position as u32)
}

/// Strict unpadded base64url encoder (identical output to the TypeScript helper).
pub fn base64url_encode(bytes: &[u8]) -> String {
    let mut result = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let mut offset = 0;
    while offset < bytes.len() {
        let chunk = ((bytes[offset] as u32) << 16)
            | ((bytes.get(offset + 1).copied().unwrap_or(0) as u32) << 8)
            | (bytes.get(offset + 2).copied().unwrap_or(0) as u32);
        let chars = std::cmp::min(4, ((bytes.len() - offset) * 8).div_ceil(6));
        for index in 0..chars {
            result.push(B64_ALPHABET[((chunk >> (18 - 6 * index)) & 63) as usize] as char);
        }
        offset += 3;
    }
    result
}

/// Strict unpadded base64url decoder: rejects padding, foreign characters, impossible
/// lengths and non-zero trailing bits, exactly like the TypeScript helper.
pub fn base64url_decode(text: &str) -> Result<Vec<u8>, RelayProtocolError> {
    if text.len() % 4 == 1
        || !text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(RelayProtocolError::new("Invalid base64url"));
    }
    let mut result = Vec::with_capacity(text.len() * 6 / 8);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for byte in text.bytes() {
        buffer = ((buffer << 6)
            | b64_value(byte).ok_or_else(|| RelayProtocolError::new("Invalid base64url"))?)
            & 0xff_ffff;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            result.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    if buffer & ((1u32 << bits) - 1) != 0 {
        return Err(RelayProtocolError::new("Invalid base64url"));
    }
    Ok(result)
}

pub fn bytes_to_hex(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

/// Signed by the official issuer. Times are Unix seconds. Unknown claims are rejected so
/// that a policy the relay cannot enforce never silently passes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessGrantClaims {
    pub aud: String,
    pub exp: i64,
    pub nbf: Option<i64>,
    pub iat: Option<i64>,
    /// Opaque issuer subject for the issuer's own audit; the relay does not interpret it.
    pub sub: Option<String>,
}

const CLAIM_NAMES: [&str; 6] = ["v", "aud", "exp", "nbf", "iat", "sub"];

fn seconds(
    object: &serde_json::Map<String, Value>,
    name: &str,
    required: bool,
) -> Result<Option<i64>, RelayProtocolError> {
    let value = match object.get(name) {
        None if required => {
            return Err(RelayProtocolError::new(format!(
                "Invalid access grant {name}"
            )));
        }
        None => return Ok(None),
        Some(value) => value,
    };
    value
        .as_i64()
        .filter(|value| (0..=MAX_SAFE_INTEGER).contains(value))
        .map(Some)
        .ok_or_else(|| RelayProtocolError::new(format!("Invalid access grant {name}")))
}

fn parse_claims(json: &str) -> Result<AccessGrantClaims, RelayProtocolError> {
    let value: Value = serde_json::from_str(json)
        .map_err(|_| RelayProtocolError::new("Invalid access grant JSON"))?;
    let object = value
        .as_object()
        .ok_or_else(|| RelayProtocolError::new("Invalid access grant claims"))?;
    if object
        .keys()
        .any(|key| !CLAIM_NAMES.contains(&key.as_str()))
        || object.get("v") != Some(&json!(1u8))
    {
        return Err(RelayProtocolError::new("Unsupported access grant claims"));
    }
    let aud = object
        .get("aud")
        .and_then(Value::as_str)
        .filter(|aud| !aud.is_empty() && aud.len() <= 256)
        .ok_or_else(|| RelayProtocolError::new("Invalid access grant audience"))?;
    let sub = match object.get("sub") {
        None => None,
        Some(value) => Some(
            value
                .as_str()
                .filter(|sub| {
                    !sub.is_empty()
                        && sub.len() <= 128
                        && sub.bytes().all(|b| (0x21..=0x7e).contains(&b))
                })
                .ok_or_else(|| RelayProtocolError::new("Invalid access grant subject"))?
                .to_string(),
        ),
    };
    let exp = seconds(object, "exp", true)?.expect("required");
    let nbf = seconds(object, "nbf", false)?;
    let iat = seconds(object, "iat", false)?;
    if nbf.is_some_and(|nbf| nbf >= exp) || iat.is_some_and(|iat| iat >= exp) {
        return Err(RelayProtocolError::new("Invalid access grant lifetime"));
    }
    Ok(AccessGrantClaims {
        aud: aud.to_string(),
        exp,
        nbf,
        iat,
        sub,
    })
}

/// Exact bytes the issuer signs and the relay verifies.
pub fn access_grant_signing_input(payload_segment: &str) -> Vec<u8> {
    let mut input = Vec::with_capacity(ACCESS_GRANT_DOMAIN.len() + payload_segment.len());
    input.extend_from_slice(ACCESS_GRANT_DOMAIN.as_bytes());
    input.extend_from_slice(payload_segment.as_bytes());
    input
}

/// Issuer/test helper: base64url(UTF-8 JSON) payload segment.
/// Sign [`access_grant_signing_input`] over the result.
pub fn encode_access_grant_payload(
    claims: &AccessGrantClaims,
) -> Result<String, RelayProtocolError> {
    let mut object = serde_json::Map::new();
    object.insert("v".into(), json!(1u8));
    object.insert("aud".into(), json!(claims.aud));
    object.insert("exp".into(), json!(claims.exp));
    if let Some(nbf) = claims.nbf {
        object.insert("nbf".into(), json!(nbf));
    }
    if let Some(iat) = claims.iat {
        object.insert("iat".into(), json!(iat));
    }
    if let Some(sub) = &claims.sub {
        object.insert("sub".into(), json!(sub));
    }
    let json = serde_json::Value::Object(object).to_string();
    parse_claims(&json)?;
    Ok(base64url_encode(json.as_bytes()))
}

/// Join a payload segment and its 64-byte Ed25519 signature into a bearer grant.
pub fn encode_access_grant(
    payload_segment: &str,
    signature: &[u8],
) -> Result<String, RelayProtocolError> {
    if signature.len() != 64 {
        return Err(RelayProtocolError::new("Expected an Ed25519 signature"));
    }
    let grant = format!("{}.{}", payload_segment, base64url_encode(signature));
    decode_access_grant(&grant)?;
    Ok(grant)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedAccessGrant {
    pub claims: AccessGrantClaims,
    pub signing_input: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Structural decode only. It does not check the signature, audience or validity window.
pub fn decode_access_grant(grant: &str) -> Result<DecodedAccessGrant, RelayProtocolError> {
    if grant.len() > MAX_ACCESS_GRANT_BYTES {
        return Err(RelayProtocolError::new("Malformed access grant"));
    }
    // `^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`: exactly one dot, both segments non-empty.
    let mut parts = grant.split('.');
    let (payload_segment, signature_segment) = match (parts.next(), parts.next(), parts.next()) {
        (Some(payload), Some(signature), None)
            if !payload.is_empty()
                && !signature.is_empty()
                && payload
                    .bytes()
                    .chain(signature.bytes())
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') =>
        {
            (payload, signature)
        }
        _ => return Err(RelayProtocolError::new("Malformed access grant")),
    };
    let payload_bytes = base64url_decode(payload_segment)
        .map_err(|_| RelayProtocolError::new("Malformed access grant payload"))?;
    let claims_json = std::str::from_utf8(&payload_bytes)
        .map_err(|_| RelayProtocolError::new("Malformed access grant payload"))?;
    let claims = parse_claims(claims_json)?;
    let signature = base64url_decode(signature_segment)?;
    if signature.len() != 64 {
        return Err(RelayProtocolError::new("Invalid access grant signature"));
    }
    Ok(DecodedAccessGrant {
        claims,
        signing_input: access_grant_signing_input(payload_segment),
        signature,
    })
}

/// Client helper: the WebSocket protocols argument for a grant-protected relay.
pub fn access_grant_protocols(grant: &str) -> Result<Vec<String>, RelayProtocolError> {
    decode_access_grant(grant)?;
    Ok(vec![
        RELAY_SUBPROTOCOL.to_string(),
        format!("{ACCESS_GRANT_PROTOCOL_PREFIX}{grant}"),
    ])
}

/// Parse a Sec-WebSocket-Protocol request header. A grant must be accompanied by
/// the relay subprotocol, so the relay always has a non-secret protocol to select
/// and never echoes the bearer grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfferedSubprotocols {
    /// Whether the client offered the relay subprotocol, which the relay must then select.
    pub relay: bool,
    pub grant: Option<String>,
}

pub fn parse_offered_subprotocols(
    header: Option<&str>,
) -> Result<OfferedSubprotocols, RelayProtocolError> {
    let header = match header {
        None => {
            return Ok(OfferedSubprotocols {
                relay: false,
                grant: None,
            });
        }
        Some(header) => header,
    };
    if header.len() > MAX_ACCESS_GRANT_BYTES + 512 {
        return Err(RelayProtocolError::new("Subprotocol header is too large"));
    }
    let mut relay = false;
    let mut grant: Option<String> = None;
    for entry in header.split(',') {
        let value = entry.trim();
        if value == RELAY_SUBPROTOCOL {
            relay = true;
        } else if let Some(rest) = value.strip_prefix(ACCESS_GRANT_PROTOCOL_PREFIX) {
            if grant.is_some() {
                return Err(RelayProtocolError::new("Multiple access grants"));
            }
            grant = Some(rest.to_string());
        }
    }
    if grant.is_some() && !relay {
        return Err(RelayProtocolError::new(
            "Access grant without relay subprotocol",
        ));
    }
    Ok(OfferedSubprotocols { relay, grant })
}

/// Mirrors `canonicalRelayOrigin`: an HTTP(S) origin without path, query, fragment,
/// userinfo or whitespace. Loopback HTTP is only accepted when explicitly allowed.
///
/// This is a hand-rolled approximation of the WHATWG URL origin algorithm: it covers
/// the shapes real deployments produce (including IPv6 literals and explicit ports)
/// without pulling in a full URL parser.
pub fn canonical_relay_origin(
    value: &str,
    allow_loopback_http: bool,
) -> Result<String, RelayProtocolError> {
    let invalid_shape =
        || RelayProtocolError::new("Expected an HTTP origin without a path, query or fragment");
    if value.is_empty() || value.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(invalid_shape());
    }
    let (scheme, rest) = value
        .split_once("://")
        .filter(|(scheme, _)| *scheme == "http" || *scheme == "https")
        .ok_or_else(invalid_shape)?;
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.is_empty()
        || authority.contains(['/', '?', '#', '@'])
        || !authority
            .bytes()
            .all(|b| !b.is_ascii_control() && b != b' ')
    {
        return Err(invalid_shape());
    }
    // Split host and port, honouring IPv6 literals in brackets.
    let (hostname, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| RelayProtocolError::new("Invalid relay origin"))?;
        let host = format!("[{host}]");
        let port = tail.strip_prefix(':');
        (host, port)
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => (host.to_string(), Some(port)),
            None => (authority.to_string(), None),
        }
    };
    if hostname.is_empty() || !hostname.bytes().all(|b| !b.is_ascii_whitespace()) {
        return Err(RelayProtocolError::new("Invalid relay origin"));
    }
    let hostname = hostname.to_ascii_lowercase();
    let loopback = matches!(hostname.as_str(), "127.0.0.1" | "[::1]" | "localhost");
    if scheme == "http" && !(allow_loopback_http && loopback) {
        return Err(RelayProtocolError::new("Invalid or insecure relay origin"));
    }
    let default_port: u16 = if scheme == "https" { 443 } else { 80 };
    let mut origin = format!("{scheme}://{hostname}");
    if let Some(port) = port {
        let port: u16 = port
            .parse()
            .map_err(|_| RelayProtocolError::new("Invalid relay origin"))?;
        if port != default_port {
            origin.push(':');
            origin.push_str(&port.to_string());
        }
    }
    Ok(origin)
}
