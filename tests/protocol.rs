//! Protocol-level tests: base64url, access grants, subprotocols, control parsing, origins.

use cherry_relay::protocol::{
    AccessGrantClaims, ClientControl, MAX_ACCESS_GRANT_BYTES, RELAY_SUBPROTOCOL, RelayReady,
    RelaySelection, ServerControl, access_grant_signing_input, base64url_decode, base64url_encode,
    canonical_relay_origin, decode_access_grant, encode_access_grant, encode_access_grant_payload,
    parse_client_control, parse_offered_subprotocols, parse_relay_probe, parse_server_control,
};
use cherry_relay::relay_core::grant::{AccessGrantVerifier, access_grant_policy};
use ed25519_dalek::{Signer, SigningKey};

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn test_key() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

fn make_grant(aud: &str, exp: i64) -> String {
    let signing = test_key();
    let claims = AccessGrantClaims {
        aud: aud.to_string(),
        exp,
        nbf: None,
        iat: None,
        sub: None,
    };
    let payload = encode_access_grant_payload(&claims).unwrap();
    let signature = signing.sign(&access_grant_signing_input(&payload));
    encode_access_grant(&payload, &signature.to_bytes()).unwrap()
}

#[test]
fn base64url_matches_known_values() {
    assert_eq!(base64url_encode(b"abc"), "YWJj");
    assert_eq!(base64url_encode(b"a"), "YQ");
    assert_eq!(base64url_encode(b"ab"), "YWI");
    assert_eq!(base64url_decode("YWJj").unwrap(), b"abc");
    assert_eq!(base64url_decode("YQ").unwrap(), b"a");
    assert_eq!(base64url_decode("YWI").unwrap(), b"ab");
    assert_eq!(base64url_encode(b""), "");
    assert_eq!(base64url_decode("").unwrap(), Vec::<u8>::new());
}

#[test]
fn base64url_is_strict() {
    // Padding is rejected.
    assert!(base64url_decode("YWJj=").is_err());
    // A single trailing character cannot form a byte.
    assert!(base64url_decode("Y").is_err());
    // Non-zero trailing bits are rejected ("YY" leaves 4 high bits set).
    assert!(base64url_decode("YY").is_err());
    // Foreign characters are rejected.
    assert!(base64url_decode("YWJ*").is_err());
}

#[test]
fn access_grant_structural_decode() {
    let grant = make_grant("https://relay.example.com", 2_000_000_000);
    let decoded = decode_access_grant(&grant).unwrap();
    assert_eq!(decoded.claims.aud, "https://relay.example.com");
    assert_eq!(decoded.claims.exp, 2_000_000_000);
    assert_eq!(decoded.signature.len(), 64);
    assert!(grant.len() <= MAX_ACCESS_GRANT_BYTES);
    // Signing input is domain + payload segment.
    let payload_segment = grant.split('.').next().unwrap();
    assert_eq!(
        decoded.signing_input,
        access_grant_signing_input(payload_segment)
    );
}

#[test]
fn access_grant_verifier_accepts_and_rejects() {
    let public_key = hex_encode(&test_key().verifying_key().to_bytes());
    let policy = access_grant_policy(
        "https://relay.example.com",
        std::slice::from_ref(&public_key),
    )
    .unwrap();
    let verifier = AccessGrantVerifier::create(&policy).unwrap();

    let grant = make_grant("https://relay.example.com", 2_000_000_000);
    // Well within the validity window.
    assert_eq!(verifier.verify(Some(&grant), 1_000_000_000_000), None);
    // Missing grant.
    assert!(verifier.verify(None, 1_000_000_000_000).is_some());
    // Malformed grant.
    assert!(
        verifier
            .verify(Some("not.a.grant"), 1_000_000_000_000)
            .is_some()
    );
    // Expired (now far past exp + skew).
    assert!(verifier.verify(Some(&grant), 3_000_000_000_000).is_some());

    // Wrong audience.
    let other_policy = access_grant_policy("https://other.example.com", &[public_key]).unwrap();
    let other_verifier = AccessGrantVerifier::create(&other_policy).unwrap();
    assert!(
        other_verifier
            .verify(Some(&grant), 1_000_000_000_000)
            .is_some()
    );

    // Tampered signature.
    let mut tampered = grant.clone();
    let last = tampered.len() - 1;
    tampered.replace_range(
        last..last + 1,
        if &tampered[last..last + 1] == "A" {
            "B"
        } else {
            "A"
        },
    );
    assert!(
        verifier
            .verify(Some(&tampered), 1_000_000_000_000)
            .is_some()
    );
}

#[test]
fn offered_subprotocols_parsing() {
    assert!(!parse_offered_subprotocols(None).unwrap().relay);
    let offered = parse_offered_subprotocols(Some(RELAY_SUBPROTOCOL)).unwrap();
    assert!(offered.relay && offered.grant.is_none());

    let offered =
        parse_offered_subprotocols(Some("cherry-relay.v1, cherry-relay.grant.abc.def")).unwrap();
    assert!(offered.relay);
    assert_eq!(offered.grant.as_deref(), Some("abc.def"));

    // A grant without the relay subprotocol is rejected.
    assert!(parse_offered_subprotocols(Some("cherry-relay.grant.abc.def")).is_err());
    // Multiple grants are rejected.
    assert!(
        parse_offered_subprotocols(Some(
            "cherry-relay.v1, cherry-relay.grant.a.b, cherry-relay.grant.c.d"
        ))
        .is_err()
    );
}

#[test]
fn canonical_relay_origin_rules() {
    assert_eq!(
        canonical_relay_origin("https://relay.example.com", false).unwrap(),
        "https://relay.example.com"
    );
    assert_eq!(
        canonical_relay_origin("https://relay.example.com/", false).unwrap(),
        "https://relay.example.com"
    );
    // Default https port is normalized away.
    assert_eq!(
        canonical_relay_origin("https://relay.example.com:443", false).unwrap(),
        "https://relay.example.com"
    );
    // Loopback http is only allowed when explicitly permitted.
    assert_eq!(
        canonical_relay_origin("http://localhost:8787", true).unwrap(),
        "http://localhost:8787"
    );
    assert!(canonical_relay_origin("http://relay.example.com", false).is_err());
    assert!(canonical_relay_origin("http://127.0.0.1:8787", true).is_ok());
    // Paths, queries and userinfo are rejected.
    assert!(canonical_relay_origin("https://relay.example.com/path", false).is_err());
    assert!(canonical_relay_origin("https://relay.example.com?q=1", false).is_err());
    assert!(canonical_relay_origin("https://user@relay.example.com", false).is_err());
    assert!(canonical_relay_origin("ftp://relay.example.com", false).is_err());
}

#[test]
fn client_control_parsing() {
    let host_key = "a".repeat(64);
    let listen = parse_client_control(&format!(
        r#"{{"v":1,"type":"listen","hostKey":"{host_key}"}}"#
    ))
    .unwrap();
    assert!(matches!(listen, ClientControl::Listen { host_key: key } if key == host_key));

    // Extra keys are rejected (exact shape).
    assert!(
        parse_client_control(&format!(
            r#"{{"v":1,"type":"listen","hostKey":"{host_key}","extra":1}}"#
        ))
        .is_err()
    );
    // Wrong version.
    assert!(parse_client_control(r#"{"v":2,"type":"listen","hostKey":"aaaa"}"#).is_err());
    // Unknown type.
    assert!(parse_client_control(r#"{"v":1,"type":"nope"}"#).is_err());

    let target_id = "b".repeat(64);
    assert!(matches!(
        parse_client_control(&format!(
            r#"{{"v":1,"type":"connect","targetId":"{target_id}"}}"#
        ))
        .unwrap(),
        ClientControl::Connect { target_id: id } if id == target_id
    ));

    let ticket = "c".repeat(64);
    assert!(matches!(
        parse_client_control(&format!(
            r#"{{"v":1,"type":"attach","sessionId":"sess","ownerEpoch":"epoch","ticket":"{ticket}"}}"#
        ))
        .unwrap(),
        ClientControl::Attach { session_id, owner_epoch, ticket: t }
            if session_id == "sess" && owner_epoch == "epoch" && t == ticket
    ));
}

#[test]
fn server_control_json_round_trip() {
    let selection = RelaySelection {
        session_id: "sess1".to_string(),
        owner_epoch: "epoch1".to_string(),
        limits: cherry_relay::protocol::default_relay_limits(),
    };
    let pending = ServerControl::Pending {
        selection: selection.clone(),
        expires_in_ms: 15_000,
    };
    match parse_server_control(&pending.to_json()).unwrap() {
        ServerControl::Pending {
            selection: parsed,
            expires_in_ms,
        } => {
            assert_eq!(parsed.session_id, "sess1");
            assert_eq!(parsed.owner_epoch, "epoch1");
            assert_eq!(expires_in_ms, 15_000);
        }
        other => panic!("expected pending, got {other:?}"),
    }

    let offer = ServerControl::Offer {
        selection: selection.clone(),
        ticket: "d".repeat(64),
        expires_in_ms: 15_000,
    };
    assert!(matches!(
        parse_server_control(&offer.to_json()).unwrap(),
        ServerControl::Offer { .. }
    ));

    let ready = ServerControl::Ready(RelayReady {
        session_id: "s".to_string(),
        owner_epoch: "e".to_string(),
        limits: cherry_relay::protocol::default_relay_limits(),
    });
    assert!(matches!(
        parse_server_control(&ready.to_json()).unwrap(),
        ServerControl::Ready(_)
    ));

    let listening = ServerControl::Listening {
        target_id: "e".repeat(64),
        owner_epoch: "e".to_string(),
    };
    assert!(matches!(
        parse_server_control(&listening.to_json()).unwrap(),
        ServerControl::Listening { .. }
    ));

    let closed = ServerControl::SessionClosed {
        session_id: "s".to_string(),
        reason: cherry_relay::protocol::CloseReason::Stalled,
    };
    assert!(matches!(
        parse_server_control(&closed.to_json()).unwrap(),
        ServerControl::SessionClosed { .. }
    ));
}

#[test]
fn probe_parsing() {
    // Not a probe at all.
    assert!(parse_relay_probe(r#"{"type":"other"}"#).unwrap().is_none());
    assert!(
        parse_relay_probe(r#"{"v":1,"type":"ready"}"#)
            .unwrap()
            .is_none()
    );
    // Valid probe.
    let nonce = "0123456789abcdef0123456789abcdef";
    let probe = parse_relay_probe(&format!(
        r#"{{"v":1,"type":"probe_ack","nonce":"{nonce}"}}"#
    ))
    .unwrap();
    assert!(probe.is_some());
    // Invalid nonce shape is a structural error.
    assert!(parse_relay_probe(r#"{"v":1,"type":"probe","nonce":"zz"}"#).is_err());
    // Oversized control.
    assert!(parse_relay_probe(&"x".repeat(5000)).is_err());
}
