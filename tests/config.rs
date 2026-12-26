//! Environment/config parsing tests, mirroring the TypeScript defaults and validation.

use std::collections::HashMap;

use cherry_relay::config::{default_runtime_config, read_environment, validate_supported_runtime};

fn env_with(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(key, value)| (key.to_string(), value.to_string()))
        .collect()
}

#[test]
fn defaults_match_the_typescript_runtime() {
    let config = default_runtime_config();
    assert_eq!(config.max_connections, 512);
    assert_eq!(config.max_targets, 128);
    assert_eq!(config.max_sessions, 128);
    assert_eq!(config.max_sessions_per_target, 8);
    assert_eq!(config.connections_per_second, 100);
    assert_eq!(config.frames_per_second, 4096);
    assert_eq!(config.rendezvous_ms, 15_000);
    assert_eq!(config.stall_ms, 15_000);
    assert_eq!(config.handshake_ms, 5000);
    assert_eq!(config.drain_delay_ms, 0);
    assert_eq!(config.peer_timeout_ms, 1000);
    assert_eq!(config.limits.max_frame_bytes, 65_536);
    assert_eq!(config.limits.window_bytes, 256 * 1024);
    assert_eq!(config.limits.max_in_flight_frames, 1024);
}

#[test]
fn environment_overrides_apply() {
    let env = env_with(&[
        ("RELAY_HOST", "0.0.0.0"),
        ("RELAY_PORT", "9000"),
        ("RELAY_MAX_CONNECTIONS", "64"),
        ("RELAY_STALL_MS", "3000"),
    ]);
    let environment = read_environment(&env).unwrap();
    assert_eq!(environment.hostname, "0.0.0.0");
    assert_eq!(environment.port, 9000);
    assert_eq!(environment.config.max_connections, 64);
    assert_eq!(environment.config.stall_ms, 3000);
    assert!(environment.access_grant.is_none());
    assert!(environment.peers.is_none());
}

#[test]
fn drain_delay_may_be_zero() {
    let env = env_with(&[("RELAY_DRAIN_DELAY_MS", "0")]);
    let environment = read_environment(&env).unwrap();
    assert_eq!(environment.config.drain_delay_ms, 0);
}

#[test]
fn invalid_numbers_are_rejected() {
    assert!(read_environment(&env_with(&[("RELAY_PORT", "abc")])).is_err());
    assert!(read_environment(&env_with(&[("RELAY_PORT", "99999")])).is_err());
    assert!(read_environment(&env_with(&[("RELAY_MAX_CONNECTIONS", "0")])).is_err());
    assert!(read_environment(&env_with(&[("RELAY_HOST", "has space")])).is_err());
}

#[test]
fn tls_and_grant_configuration_are_all_or_nothing() {
    // TLS requires both cert and key.
    assert!(read_environment(&env_with(&[("RELAY_TLS_CERT", "/cert.pem")])).is_err());
    assert!(read_environment(&env_with(&[("RELAY_TLS_KEY", "/key.pem")])).is_err());
    // Grant audience requires keys.
    assert!(
        read_environment(&env_with(&[(
            "RELAY_GRANT_AUDIENCE",
            "https://relay.example.com"
        )]))
        .is_err()
    );
    // A well-formed grant policy parses.
    let key = "a".repeat(64);
    let env = env_with(&[
        ("RELAY_GRANT_AUDIENCE", "https://relay.example.com"),
        ("RELAY_GRANT_PUBLIC_KEYS", &key),
    ]);
    let environment = read_environment(&env).unwrap();
    assert!(environment.access_grant.is_some());
}

#[test]
fn peer_settings_parse_when_host_set() {
    let env = env_with(&[
        ("RELAY_PEER_HOST", "relay-headless"),
        ("RELAY_PEER_PORT", "8788"),
    ]);
    let environment = read_environment(&env).unwrap();
    let peers = environment.peers.unwrap();
    assert_eq!(peers.host, "relay-headless");
    assert_eq!(peers.port, 8788);
}

#[test]
fn settings_the_rust_runtime_cannot_honour_are_rejected() {
    let tls = env_with(&[
        ("RELAY_TLS_CERT", "/cert.pem"),
        ("RELAY_TLS_KEY", "/key.pem"),
    ]);
    let environment = read_environment(&tls).unwrap();
    assert!(validate_supported_runtime(&environment).is_err());

    let cluster = env_with(&[("RELAY_PEER_HOST", "relay-headless")]);
    let environment = read_environment(&cluster).unwrap();
    assert!(validate_supported_runtime(&environment).is_err());

    let plain = env_with(&[("RELAY_PORT", "9000")]);
    let environment = read_environment(&plain).unwrap();
    assert!(validate_supported_runtime(&environment).is_ok());
}
