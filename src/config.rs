//! Runtime configuration and environment parsing, mirroring `src/config.ts`.
//!
//! Environment parsing stays outside the portable session code; no implicit platform globals.

use std::collections::HashMap;

use crate::protocol::{
    FRAME_HEADER_BYTES, RelayLimits, default_relay_limits, validate_relay_limits,
};
use crate::relay_core::grant::{AccessGrantPolicy, access_grant_policy};

pub const MAX_CONFIG_INTEGER: i64 = 2_i64.pow(31) - 1;

#[derive(Debug, Clone)]
pub struct RuntimeConfig {
    pub limits: RelayLimits,
    pub max_connections: u32,
    pub max_targets: u32,
    pub max_sessions: u32,
    pub max_sessions_per_target: u32,
    pub max_socket_buffer_bytes: u32,
    pub max_total_buffer_bytes: u32,
    pub max_queue_items: u32,
    pub connections_per_second: u32,
    pub frames_per_second: u32,
    pub total_frames_per_second: u32,
    pub bytes_per_second: u32,
    pub total_bytes_per_second: u32,
    pub handshake_ms: u32,
    pub rendezvous_ms: u32,
    pub stall_ms: u32,
    pub close_grace_ms: u32,
    pub drain_ms: u32,
    /// On shutdown, keep serving this long after readiness fails so the load balancer can move on.
    pub drain_delay_ms: u32,
    /// How long a peer replica may take to answer before it counts as absent.
    pub peer_timeout_ms: u32,
}

/// Settings for which zero means "off".
pub const MAY_BE_ZERO: &[&str] = &["drain_delay_ms"];

pub fn default_runtime_config() -> RuntimeConfig {
    RuntimeConfig {
        limits: default_relay_limits(),
        max_connections: 512,
        max_targets: 128,
        max_sessions: 128,
        max_sessions_per_target: 8,
        max_socket_buffer_bytes: 1024 * 1024,
        max_total_buffer_bytes: 16 * 1024 * 1024,
        max_queue_items: 1024,
        connections_per_second: 100,
        frames_per_second: 4096,
        total_frames_per_second: 32_768,
        bytes_per_second: 8 * 1024 * 1024,
        total_bytes_per_second: 32 * 1024 * 1024,
        handshake_ms: 5000,
        rendezvous_ms: 15_000,
        stall_ms: 15_000,
        close_grace_ms: 1000,
        drain_ms: 10_000,
        drain_delay_ms: 0,
        peer_timeout_ms: 1000,
    }
}

/// Partial overrides, mirroring `Partial<RuntimeConfig>` in the TypeScript source.
#[derive(Debug, Default, Clone)]
pub struct ConfigOverrides {
    pub limits: Option<RelayLimits>,
    pub max_connections: Option<u32>,
    pub max_targets: Option<u32>,
    pub max_sessions: Option<u32>,
    pub max_sessions_per_target: Option<u32>,
    pub max_socket_buffer_bytes: Option<u32>,
    pub max_total_buffer_bytes: Option<u32>,
    pub max_queue_items: Option<u32>,
    pub connections_per_second: Option<u32>,
    pub frames_per_second: Option<u32>,
    pub total_frames_per_second: Option<u32>,
    pub bytes_per_second: Option<u32>,
    pub total_bytes_per_second: Option<u32>,
    pub handshake_ms: Option<u32>,
    pub rendezvous_ms: Option<u32>,
    pub stall_ms: Option<u32>,
    pub close_grace_ms: Option<u32>,
    pub drain_ms: Option<u32>,
    pub drain_delay_ms: Option<u32>,
    pub peer_timeout_ms: Option<u32>,
}

/// Mirrors `runtimeConfig`: defaults, overrides, then the cross-field invariants.
pub fn runtime_config(overrides: &ConfigOverrides) -> Result<RuntimeConfig, String> {
    let mut config = default_runtime_config();
    if let Some(limits) = overrides.limits {
        config.limits = limits;
    }
    macro_rules! apply {
        ($field:ident) => {
            if let Some(value) = overrides.$field {
                config.$field = value;
            }
        };
    }
    apply!(max_connections);
    apply!(max_targets);
    apply!(max_sessions);
    apply!(max_sessions_per_target);
    apply!(max_socket_buffer_bytes);
    apply!(max_total_buffer_bytes);
    apply!(max_queue_items);
    apply!(connections_per_second);
    apply!(frames_per_second);
    apply!(total_frames_per_second);
    apply!(bytes_per_second);
    apply!(total_bytes_per_second);
    apply!(handshake_ms);
    apply!(rendezvous_ms);
    apply!(stall_ms);
    apply!(close_grace_ms);
    apply!(drain_ms);
    apply!(drain_delay_ms);
    apply!(peer_timeout_ms);
    config.limits = validate_relay_limits(config.limits).map_err(|error| error.message)?;
    validate_bounds(&config)?;
    Ok(config)
}

fn validate_bounds(config: &RuntimeConfig) -> Result<(), String> {
    let fields: [(&str, u32); 19] = [
        ("max_connections", config.max_connections),
        ("max_targets", config.max_targets),
        ("max_sessions", config.max_sessions),
        ("max_sessions_per_target", config.max_sessions_per_target),
        ("max_socket_buffer_bytes", config.max_socket_buffer_bytes),
        ("max_total_buffer_bytes", config.max_total_buffer_bytes),
        ("max_queue_items", config.max_queue_items),
        ("connections_per_second", config.connections_per_second),
        ("frames_per_second", config.frames_per_second),
        ("total_frames_per_second", config.total_frames_per_second),
        ("bytes_per_second", config.bytes_per_second),
        ("total_bytes_per_second", config.total_bytes_per_second),
        ("handshake_ms", config.handshake_ms),
        ("rendezvous_ms", config.rendezvous_ms),
        ("stall_ms", config.stall_ms),
        ("close_grace_ms", config.close_grace_ms),
        ("drain_ms", config.drain_ms),
        ("drain_delay_ms", config.drain_delay_ms),
        ("peer_timeout_ms", config.peer_timeout_ms),
    ];
    for (name, value) in fields {
        let min = if MAY_BE_ZERO.contains(&name) { 0 } else { 1 };
        if (value as i64) < min || (value as i64) > MAX_CONFIG_INTEGER {
            return Err(format!("Invalid runtime configuration: {name}"));
        }
    }
    let frame_floor = config.limits.max_frame_bytes + FRAME_HEADER_BYTES as u32 + 10;
    if config.max_socket_buffer_bytes < frame_floor.max(4096) {
        return Err("Buffer budgets must accommodate a frame and control messages".to_string());
    }
    if config.max_total_buffer_bytes < config.max_socket_buffer_bytes {
        return Err("Buffer budgets must accommodate a frame and control messages".to_string());
    }
    if config.bytes_per_second < config.limits.max_frame_bytes + FRAME_HEADER_BYTES as u32 {
        return Err("Byte rate must accommodate a frame".to_string());
    }
    if config.total_bytes_per_second < config.bytes_per_second {
        return Err("Byte rate must accommodate a frame".to_string());
    }
    Ok(())
}

/// Grants are required only when both variables are set; self-hosted relays leave both
/// unset. Blank values count as unset. Setting just one is a configuration error, never
/// a silent fallback to open admission.
pub fn read_access_grant_policy(
    env: &HashMap<String, String>,
) -> Result<Option<AccessGrantPolicy>, String> {
    let audience = env
        .get("RELAY_GRANT_AUDIENCE")
        .map(|value| value.trim())
        .filter(|value| !value.is_empty());
    let keys = env
        .get("RELAY_GRANT_PUBLIC_KEYS")
        .map(|value| value.trim())
        .filter(|value| !value.is_empty());
    let Some(audience) = audience else {
        return match keys {
            None => Ok(None),
            Some(_) => {
                Err("Configure both RELAY_GRANT_AUDIENCE and RELAY_GRANT_PUBLIC_KEYS".to_string())
            }
        };
    };
    let Some(keys) = keys else {
        return Err("Configure both RELAY_GRANT_AUDIENCE and RELAY_GRANT_PUBLIC_KEYS".to_string());
    };
    let public_keys: Vec<String> = keys.split(',').map(|key| key.trim().to_string()).collect();
    access_grant_policy(audience, &public_keys).map(Some)
}

/// Official deployments: both variables are mandatory. Missing or blank values are a
/// configuration error, so an official entry point can never fall back to accepting
/// unauthenticated connections.
pub fn require_access_grant_policy(
    env: &HashMap<String, String>,
) -> Result<AccessGrantPolicy, String> {
    read_access_grant_policy(env)?.ok_or_else(|| {
        "The official relay requires RELAY_GRANT_AUDIENCE and RELAY_GRANT_PUBLIC_KEYS".to_string()
    })
}

#[derive(Debug, Clone)]
pub struct PeerSettings {
    pub host: String,
    pub port: u16,
}

#[derive(Debug, Clone)]
pub struct Environment {
    pub hostname: String,
    pub port: u16,
    pub cert_file: Option<String>,
    pub key_file: Option<String>,
    pub config: RuntimeConfig,
    pub access_grant: Option<AccessGrantPolicy>,
    /// Set only when several replicas share one public address.
    pub peers: Option<PeerSettings>,
}

fn env_number(
    env: &HashMap<String, String>,
    name: &str,
    fallback: u32,
    min: u32,
    max: u32,
) -> Result<u32, String> {
    let value = match env.get(name) {
        None => return Ok(fallback),
        Some(value) => value,
    };
    // /^\d+$/ plus a safe-integer range check.
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("Invalid {name}"));
    }
    let parsed: i64 = value.parse().map_err(|_| format!("Invalid {name}"))?;
    if parsed < min as i64 || parsed > max as i64 || parsed > MAX_CONFIG_INTEGER {
        return Err(format!("Invalid {name}"));
    }
    Ok(parsed as u32)
}

/// `maxConnections` → `RELAY_MAX_CONNECTIONS`
fn snake_upper(key: &str) -> String {
    let mut result = String::with_capacity(key.len() + 4);
    for (index, ch) in key.chars().enumerate() {
        if ch.is_ascii_uppercase() && index > 0 {
            result.push('_');
        }
        result.push(ch.to_ascii_uppercase());
    }
    result
}

pub fn read_environment(env: &HashMap<String, String>) -> Result<Environment, String> {
    let mut overrides = ConfigOverrides::default();
    let defaults = default_runtime_config();
    macro_rules! number_override {
        ($field:ident) => {
            overrides.$field = Some(env_number(
                env,
                &format!("RELAY_{}", snake_upper(stringify!($field))),
                defaults.$field,
                if MAY_BE_ZERO.contains(&stringify!($field)) {
                    0
                } else {
                    1
                },
                MAX_CONFIG_INTEGER as u32,
            )?);
        };
    }
    number_override!(max_connections);
    number_override!(max_targets);
    number_override!(max_sessions);
    number_override!(max_sessions_per_target);
    number_override!(max_socket_buffer_bytes);
    number_override!(max_total_buffer_bytes);
    number_override!(max_queue_items);
    number_override!(connections_per_second);
    number_override!(frames_per_second);
    number_override!(total_frames_per_second);
    number_override!(bytes_per_second);
    number_override!(total_bytes_per_second);
    number_override!(handshake_ms);
    number_override!(rendezvous_ms);
    number_override!(stall_ms);
    number_override!(close_grace_ms);
    number_override!(drain_ms);
    number_override!(drain_delay_ms);
    number_override!(peer_timeout_ms);

    let config = runtime_config(&overrides)?;

    let hostname = env
        .get("RELAY_HOST")
        .cloned()
        .unwrap_or_else(|| "127.0.0.1".to_string());
    if hostname.is_empty() || hostname.chars().any(|ch| ch.is_whitespace() || ch == '/') {
        return Err("Invalid RELAY_HOST".to_string());
    }
    let port = env_number(env, "RELAY_PORT", 8787, 0, 65535)? as u16;

    let peer_host = env
        .get("RELAY_PEER_HOST")
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    if let Some(peer_host) = &peer_host
        && peer_host
            .chars()
            .any(|ch| ch.is_whitespace() || ch == '/' || ch == ':')
    {
        return Err("Invalid RELAY_PEER_HOST".to_string());
    }
    let peers = match peer_host {
        None => None,
        Some(host) => Some(PeerSettings {
            host,
            port: env_number(env, "RELAY_PEER_PORT", 8788, 1, 65535)? as u16,
        }),
    };

    let cert_file = env.get("RELAY_TLS_CERT").cloned().filter(|v| !v.is_empty());
    let key_file = env.get("RELAY_TLS_KEY").cloned().filter(|v| !v.is_empty());
    if cert_file.is_some() != key_file.is_some() {
        return Err("Configure both RELAY_TLS_CERT and RELAY_TLS_KEY".to_string());
    }

    let access_grant = read_access_grant_policy(env)?;

    Ok(Environment {
        hostname,
        port,
        cert_file,
        key_file,
        config,
        access_grant,
        peers,
    })
}

/// Reject deployment settings the Rust runtime cannot honour. Silently ignoring TLS
/// would serve plaintext on a port the operator believes is encrypted; silently
/// ignoring cluster settings would make multi-replica deployments intermittently lose
/// sessions. Fail before binding instead of logging a warning and carrying on.
pub fn validate_supported_runtime(environment: &Environment) -> Result<(), String> {
    if environment.cert_file.is_some() {
        return Err(
            "TLS termination is not implemented in the Rust runtime; terminate TLS in a \
             reverse proxy (for example Caddy) and unset RELAY_TLS_CERT/RELAY_TLS_KEY"
                .to_string(),
        );
    }
    if environment.peers.is_some() {
        return Err(
            "Cluster mode (RELAY_PEER_HOST) is not implemented in the Rust runtime; \
             run a single replica and unset RELAY_PEER_HOST"
                .to_string(),
        );
    }
    Ok(())
}
