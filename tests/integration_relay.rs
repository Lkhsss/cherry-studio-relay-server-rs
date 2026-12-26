//! End-to-end integration: real WebSocket clients rendezvous through the Rust runtime
//! and exchange DATA/ACK frames, plus the health endpoints.

use std::time::Duration;

use cherry_relay::config::{ConfigOverrides, runtime_config};
use cherry_relay::protocol::{RelayFrame, encode_frame};
use cherry_relay::runtime::{RuntimeOptions, start_relay};
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::header::{HeaderValue, SEC_WEBSOCKET_PROTOCOL};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

async fn connect_relay(addr: std::net::SocketAddr) -> Ws {
    let mut request = format!("ws://{addr}/v1/relay")
        .into_client_request()
        .unwrap();
    request.headers_mut().insert(
        SEC_WEBSOCKET_PROTOCOL,
        HeaderValue::from_static("cherry-relay.v1"),
    );
    let (ws, response) = tokio::time::timeout(Duration::from_secs(5), connect_async(request))
        .await
        .expect("connect timeout")
        .unwrap();
    assert_eq!(response.status().as_u16(), 101);
    ws
}

async fn read_text(ws: &mut Ws) -> String {
    loop {
        let message = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("text timeout")
            .expect("connection closed")
            .expect("websocket error");
        match message {
            Message::Text(text) => return text.to_string(),
            Message::Close(_) => panic!("unexpected close while reading text"),
            _ => continue,
        }
    }
}

async fn read_binary(ws: &mut Ws) -> Vec<u8> {
    loop {
        let message = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("binary timeout")
            .expect("connection closed")
            .expect("websocket error");
        match message {
            Message::Binary(bytes) => return bytes.to_vec(),
            Message::Close(_) => panic!("unexpected close while reading binary"),
            _ => continue,
        }
    }
}

fn json_value(text: &str) -> serde_json::Value {
    serde_json::from_str(text).unwrap_or_else(|error| panic!("invalid JSON {text}: {error}"))
}

async fn start_test_server() -> cherry_relay::runtime::RelayServer {
    start_test_server_with(ConfigOverrides::default()).await
}

async fn start_test_server_with(
    mut overrides: ConfigOverrides,
) -> cherry_relay::runtime::RelayServer {
    if overrides.drain_ms.is_none() {
        // Keep graceful shutdown quick in tests; production uses the defaults.
        overrides.drain_ms = Some(200);
    }
    let config = runtime_config(&overrides).unwrap();
    start_relay(RuntimeOptions {
        hostname: "127.0.0.1".to_string(),
        port: 0,
        config,
        access_grant: None,
    })
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn health_and_ready_endpoints() {
    let server = start_test_server().await;
    let addr = server.local_addr();

    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"GET /healthz HTTP/1.1\r\nhost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut buffer = vec![0u8; 512];
    let read = stream.read(&mut buffer).await.unwrap();
    let response = String::from_utf8_lossy(&buffer[..read]);
    assert!(response.starts_with("HTTP/1.1 200"));
    assert!(response.contains(r#"{"status":"ok"}"#));

    // A non-WebSocket request to the rendezvous path is rejected with 426.
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"GET /v1/relay HTTP/1.1\r\nhost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut buffer = vec![0u8; 512];
    let read = stream.read(&mut buffer).await.unwrap();
    let response = String::from_utf8_lossy(&buffer[..read]);
    assert!(response.starts_with("HTTP/1.1 426"));

    server.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn stop_releases_the_listening_port() {
    let server = start_test_server().await;
    let addr = server.local_addr();
    server.stop().await;
    // The accept task owns the listener and must be aborted by stop(); otherwise the port
    // stays bound after stop() resolves.
    let rebound = tokio::time::timeout(Duration::from_secs(2), tokio::net::TcpListener::bind(addr))
        .await
        .expect("rebind timeout");
    assert!(rebound.is_ok(), "port was not released: {rebound:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn slow_http_headers_are_closed_after_the_handshake_timeout() {
    let server = start_test_server_with(ConfigOverrides {
        handshake_ms: Some(100),
        ..ConfigOverrides::default()
    })
    .await;
    let addr = server.local_addr();
    let mut stream = TcpStream::connect(addr).await.unwrap();
    // Send an incomplete header block and then stay silent (slowloris).
    stream
        .write_all(b"GET /v1/relay HTTP/1.1\r\nhost: localhost\r\n")
        .await
        .unwrap();
    let mut buffer = [0u8; 16];
    let read = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buffer))
        .await
        .expect("server never timed out the incomplete HTTP request");
    assert!(matches!(read, Ok(0) | Err(_)), "unexpected read: {read:?}");
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn oversized_websocket_messages_are_not_buffered_or_echoed() {
    let server = start_test_server().await;
    let addr = server.local_addr();
    let mut ws = connect_relay(addr).await;
    // Default limits allow at most max(4096, 65536 + 24) = 65560 bytes per message.
    let sent = ws.send(Message::Binary(vec![0u8; 70_000].into())).await;
    if sent.is_ok() {
        loop {
            match tokio::time::timeout(Duration::from_secs(5), ws.next()).await {
                Ok(Some(Ok(Message::Close(_)))) | Ok(None) | Ok(Some(Err(_))) => break,
                Ok(Some(Ok(Message::Ping(_) | Message::Pong(_)))) => continue,
                Ok(Some(Ok(other))) => {
                    panic!("relay accepted/echoed an oversized message: {other:?}")
                }
                Err(_) => panic!("server did not close the oversized message connection"),
            }
        }
    }
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn drain_delay_fails_readiness_before_closing_listeners() {
    let server = start_test_server_with(ConfigOverrides {
        drain_ms: Some(500),
        drain_delay_ms: Some(1_000),
        ..ConfigOverrides::default()
    })
    .await;
    let addr = server.local_addr();

    let mut listener = connect_relay(addr).await;
    listener
        .send(Message::Text(
            format!(
                r#"{{"v":1,"type":"listen","hostKey":"{}"}}"#,
                "b".repeat(64)
            )
            .into(),
        ))
        .await
        .unwrap();
    assert_eq!(
        json_value(&read_text(&mut listener).await)["type"],
        "listening"
    );

    let stopper = tokio::spawn(async move { server.stop().await });

    // /readyz must flip to 503 immediately, while new TCP connections are still accepted
    // during the drain delay window.
    let mut saw_draining = false;
    for _ in 0..50 {
        if let Ok(mut probe) = TcpStream::connect(addr).await {
            let _ = probe
                .write_all(b"GET /readyz HTTP/1.1\r\nhost: localhost\r\n\r\n")
                .await;
            let mut response = vec![0u8; 256];
            let read = tokio::time::timeout(Duration::from_millis(200), probe.read(&mut response))
                .await
                .ok()
                .and_then(|result| result.ok())
                .unwrap_or(0);
            if String::from_utf8_lossy(&response[..read]).starts_with("HTTP/1.1 503") {
                saw_draining = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(saw_draining, "/readyz never reported draining");
    assert!(
        TcpStream::connect(addr).await.is_ok(),
        "listener was closed before drain_delay_ms elapsed"
    );

    tokio::time::timeout(Duration::from_secs(3), stopper)
        .await
        .expect("stop() did not finish")
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn rendezvous_and_forward_data() {
    let server = start_test_server().await;
    let addr = server.local_addr();

    // Desktop listens for a target.
    let mut listener = connect_relay(addr).await;
    let host_key = "e".repeat(64);
    listener
        .send(Message::Text(
            format!(r#"{{"v":1,"type":"listen","hostKey":"{host_key}"}}"#).into(),
        ))
        .await
        .unwrap();
    let listening = json_value(&read_text(&mut listener).await);
    assert_eq!(listening["type"], "listening");
    let target_id = listening["targetId"].as_str().unwrap().to_string();
    let owner_epoch = listening["ownerEpoch"].as_str().unwrap().to_string();
    assert_eq!(target_id.len(), 64);

    // App connects to the target and receives a pending session.
    let mut app = connect_relay(addr).await;
    app.send(Message::Text(
        format!(r#"{{"v":1,"type":"connect","targetId":"{target_id}"}}"#).into(),
    ))
    .await
    .unwrap();
    let pending = json_value(&read_text(&mut app).await);
    assert_eq!(pending["type"], "pending");
    let session_id = pending["sessionId"].as_str().unwrap().to_string();

    // The listener receives the offer carrying the one-time ticket.
    let offer = json_value(&read_text(&mut listener).await);
    assert_eq!(offer["type"], "offer");
    assert_eq!(offer["sessionId"].as_str().unwrap(), session_id);
    let ticket = offer["ticket"].as_str().unwrap().to_string();
    assert_eq!(ticket.len(), 64);

    // Desktop data connection attaches with the ticket.
    let mut desktop = connect_relay(addr).await;
    desktop
        .send(Message::Text(format!(
            r#"{{"v":1,"type":"attach","sessionId":"{session_id}","ownerEpoch":"{owner_epoch}","ticket":"{ticket}"}}"#
        ).into()))
        .await
        .unwrap();
    let desktop_pending = json_value(&read_text(&mut desktop).await);
    assert_eq!(desktop_pending["type"], "pending");

    // Both sides start; the session becomes ready and both peers are told.
    let start = format!(
        r#"{{"v":1,"type":"start","sessionId":"{session_id}","ownerEpoch":"{owner_epoch}"}}"#
    );
    app.send(Message::Text(start.clone().into())).await.unwrap();
    desktop.send(Message::Text(start.into())).await.unwrap();
    assert_eq!(json_value(&read_text(&mut app).await)["type"], "ready");
    assert_eq!(json_value(&read_text(&mut desktop).await)["type"], "ready");

    // App sends DATA; the relay forwards the exact bytes to the desktop.
    let payload = b"cherry relay over rust".to_vec();
    let data_frame = encode_frame(&RelayFrame::Data {
        seq: 1,
        cumulative_bytes: payload.len() as u64,
        payload: &payload,
    })
    .unwrap();
    app.send(Message::Binary(data_frame.clone().into()))
        .await
        .unwrap();
    assert_eq!(read_binary(&mut desktop).await, data_frame);

    // Desktop ACKs; the relay forwards the ACK back to the app.
    let ack_frame = encode_frame(&RelayFrame::Ack {
        seq: 1,
        cumulative_bytes: payload.len() as u64,
    })
    .unwrap();
    desktop
        .send(Message::Binary(ack_frame.clone().into()))
        .await
        .unwrap();
    assert_eq!(read_binary(&mut app).await, ack_frame);

    // Desktop sends DATA the other way; the app receives it.
    let reverse = b"and back again".to_vec();
    let reverse_frame = encode_frame(&RelayFrame::Data {
        seq: 1,
        cumulative_bytes: reverse.len() as u64,
        payload: &reverse,
    })
    .unwrap();
    desktop
        .send(Message::Binary(reverse_frame.clone().into()))
        .await
        .unwrap();
    assert_eq!(read_binary(&mut app).await, reverse_frame);

    server.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn attach_with_wrong_ticket_is_rejected() {
    let server = start_test_server().await;
    let addr = server.local_addr();

    let mut listener = connect_relay(addr).await;
    let host_key = "f".repeat(64);
    listener
        .send(Message::Text(
            format!(r#"{{"v":1,"type":"listen","hostKey":"{host_key}"}}"#).into(),
        ))
        .await
        .unwrap();
    let listening = json_value(&read_text(&mut listener).await);
    let target_id = listening["targetId"].as_str().unwrap().to_string();
    let owner_epoch = listening["ownerEpoch"].as_str().unwrap().to_string();

    let mut app = connect_relay(addr).await;
    app.send(Message::Text(
        format!(r#"{{"v":1,"type":"connect","targetId":"{target_id}"}}"#).into(),
    ))
    .await
    .unwrap();
    let pending = json_value(&read_text(&mut app).await);
    let session_id = pending["sessionId"].as_str().unwrap().to_string();
    // Drain the offer so the listener stays clean.
    let _offer = json_value(&read_text(&mut listener).await);

    // A desktop connection with a bogus ticket is closed with a protocol error.
    let mut rogue = connect_relay(addr).await;
    let bad_ticket = "0".repeat(64);
    rogue
        .send(Message::Text(format!(
            r#"{{"v":1,"type":"attach","sessionId":"{session_id}","ownerEpoch":"{owner_epoch}","ticket":"{bad_ticket}"}}"#
        ).into()))
        .await
        .unwrap();
    let message = tokio::time::timeout(Duration::from_secs(5), rogue.next())
        .await
        .expect("timeout")
        .expect("closed");
    assert!(matches!(message, Ok(Message::Close(_))));

    server.stop().await;
}
