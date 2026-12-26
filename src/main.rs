//! Cherry Relay server entry point (Rust rewrite).

use std::collections::HashMap;

use cherry_relay::config::{read_environment, validate_supported_runtime};
use cherry_relay::relay_core::grant::AccessGrantVerifier;
use cherry_relay::runtime::{RuntimeOptions, start_relay};

#[cfg(unix)]
async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let Ok(mut sigterm) = signal(SignalKind::terminate()) else {
        return;
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = sigterm.recv() => {}
    }
}

#[cfg(not(unix))]
async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}

#[tokio::main]
async fn main() {
    let env: HashMap<String, String> = std::env::vars().collect();
    let environment = match read_environment(&env) {
        Ok(environment) => environment,
        Err(error) => {
            eprintln!("configuration error: {error}");
            std::process::exit(1);
        }
    };
    if let Err(error) = validate_supported_runtime(&environment) {
        eprintln!("configuration error: {error}");
        std::process::exit(1);
    }
    let access_grant = match &environment.access_grant {
        Some(policy) => match AccessGrantVerifier::create(policy) {
            Ok(verifier) => Some(verifier),
            Err(error) => {
                eprintln!("access grant policy error: {error}");
                std::process::exit(1);
            }
        },
        None => None,
    };
    let listen_hostname = environment.hostname.clone();
    let listen_port = environment.port;
    let server = match start_relay(RuntimeOptions {
        hostname: environment.hostname,
        port: environment.port,
        config: environment.config,
        access_grant,
    })
    .await
    {
        Ok(server) => server,
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(1);
        }
    };
    println!(
        "Cherry Relay listening at {}:{}",
        listen_hostname, listen_port
    );
    shutdown_signal().await;
    server.stop().await;
    println!("Cherry Relay stopped");
}
