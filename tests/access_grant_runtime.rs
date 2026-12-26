//! Regression tests for access grants through the real WebSocket runtime.
//!
//! The grant verifier unit tests pass epoch milliseconds directly; these tests make sure
//! the runtime actually feeds it a wall clock rather than its monotonic uptime clock.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cherry_relay::config::{ConfigOverrides, runtime_config};
use cherry_relay::protocol::{
    AccessGrantClaims, access_grant_signing_input, encode_access_grant, encode_access_grant_payload,
};
use cherry_relay::relay_core::grant::{AccessGrantVerifier, access_grant_policy};
use cherry_relay::runtime::{RuntimeOptions, start_relay};
use ed25519_dalek::{Signer, SigningKey};
use futures_util::{SinkExt, StreamExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::header::HeaderValue;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

fn make_grant(signing: &SigningKey, nbf: Option<i64>, exp: i64) -> String {
    let claims = AccessGrantClaims {
        aud: "https://relay.example.com".to_string(),
        exp,
        nbf,
        iat: nbf,
        sub: None,
    };
    let payload = encode_access_grant_payload(&claims).unwrap();
    let signature = signing.sign(&access_grant_signing_input(&payload));
    encode_access_grant(&payload, &signature.to_bytes()).unwrap()
}

enum Outcome {
    Accepted(Box<Ws>),
    Rejected(u16),
}

async fn connect_with_grant(addr: std::net::SocketAddr, grant: &str) -> Outcome {
    let mut request = format!("ws://{addr}/v1/relay")
        .into_client_request()
        .unwrap();
    request.headers_mut().insert(
        "sec-websocket-protocol",
        HeaderValue::from_str(&format!("cherry-relay.v1, cherry-relay.grant.{grant}")).unwrap(),
    );
    match tokio::time::timeout(Duration::from_secs(5), connect_async(request))
        .await
        .expect("connect timeout")
    {
        Ok((ws, _)) => Outcome::Accepted(Box::new(ws)),
        Err(WsError::Http(response)) => Outcome::Rejected(response.status().as_u16()),
        Err(other) => panic!("unexpected WebSocket error: {other}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn access_grant_runtime_uses_wall_clock() {
    let signing = SigningKey::from_bytes(&[7u8; 32]);
    let public_key = hex::encode(signing.verifying_key().to_bytes());
    let policy = access_grant_policy("https://relay.example.com", &[public_key]).unwrap();
    let verifier = AccessGrantVerifier::create(&policy).unwrap();
    let config = runtime_config(&ConfigOverrides {
        drain_ms: Some(50),
        ..ConfigOverrides::default()
    })
    .unwrap();
    let server = start_relay(RuntimeOptions {
        hostname: "127.0.0.1".to_string(),
        port: 0,
        config,
        access_grant: Some(verifier),
    })
    .await
    .unwrap();
    let addr = server.local_addr();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;

    // The normal issuer shape: nbf/iat shortly before "now", exp in the future.
    let valid = make_grant(&signing, Some(now - 60), now + 3600);
    match connect_with_grant(addr, &valid).await {
        Outcome::Accepted(mut ws) => {
            ws.send(Message::Text(
                format!(
                    r#"{{"v":1,"type":"listen","hostKey":"{}"}}"#,
                    "a".repeat(64)
                )
                .into(),
            ))
            .await
            .unwrap();
            let response = tokio::time::timeout(Duration::from_secs(5), ws.next())
                .await
                .expect("listening timeout")
                .expect("connection closed")
                .expect("websocket error");
            match response {
                Message::Text(text) => assert!(text.contains("\"type\":\"listening\"")),
                other => panic!("unexpected response: {other:?}"),
            }
            let _ = ws.close(None).await;
        }
        Outcome::Rejected(status) => panic!("valid grant was rejected with HTTP {status}"),
    }

    // These must be rejected: an expired grant without nbf (previously accepted), and a
    // grant that only becomes valid in the future.
    let expired = make_grant(&signing, None, now - 3600);
    assert!(matches!(
        connect_with_grant(addr, &expired).await,
        Outcome::Rejected(401)
    ));
    let not_yet_valid = make_grant(&signing, Some(now + 3600), now + 7200);
    assert!(matches!(
        connect_with_grant(addr, &not_yet_valid).await,
        Outcome::Rejected(401)
    ));

    server.stop().await;
}
