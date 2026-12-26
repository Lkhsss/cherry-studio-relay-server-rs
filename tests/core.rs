//! Core logic tests: rate budgets, forwarding windows and the session state machine.

use std::sync::{Arc, Mutex};

use cherry_relay::protocol::{
    CloseReason, RelayFrame, RelayLimits, RelayRole, RelaySelection, default_relay_limits,
    encode_frame,
};
use cherry_relay::relay_core::forwarding::DataFrameView;
use cherry_relay::relay_core::{
    RateBudget, RelayPeer, RelaySession, SessionState,
    forwarding::{BufferBudget, ForwardingDirection},
    ports::PeerData,
};

fn limits() -> RelayLimits {
    default_relay_limits()
}

#[test]
fn rate_budget_refills_and_enforces() {
    let mut budget = RateBudget::new(10.0, 0);
    assert!(budget.take(10.0, 0)); // full bucket
    assert!(!budget.take(1.0, 0)); // empty
    assert!(budget.take(5.0, 500)); // half a second refilled 5 tokens
    assert!(!budget.take(6.0, 500));
}

#[test]
fn buffer_budget_tracks_usage() {
    let mut budget = BufferBudget::new(100);
    assert!(budget.reserve(60));
    assert!(!budget.reserve(60));
    assert!(budget.adjust(-60));
    assert!(budget.reserve(60));
}

#[test]
fn forwarding_direction_enforces_sequence_and_window() {
    let mut direction = ForwardingDirection::new(limits(), 1000);
    let payload = vec![0u8; 10];
    direction
        .data(
            &DataFrameView {
                seq: 1,
                cumulative_bytes: 10,
                payload: &payload,
            },
            0,
        )
        .unwrap();
    // Next seq must be 2.
    let payload2 = vec![0u8; 10];
    let result = direction.data(
        &DataFrameView {
            seq: 3, // wrong: expected 2
            cumulative_bytes: 20,
            payload: &payload2,
        },
        0,
    );
    assert!(result.is_err());

    // Correct next frame.
    direction
        .data(
            &DataFrameView {
                seq: 2,
                cumulative_bytes: 20,
                payload: &payload2,
            },
            0,
        )
        .unwrap();
    assert_eq!(direction.received_seq(), 2);
    assert_eq!(direction.in_flight(), 2);

    // ACK must match a forwarded boundary.
    direction.forwarded(2);
    assert!(direction.ack(2, 20, 0).unwrap());
    assert_eq!(direction.in_flight(), 0);
    assert!(direction.next_deadline().is_none());

    // Stale ACK is ignored, out-of-order ACK is an error.
    assert!(!direction.ack(2, 20, 0).unwrap());
    let payload3 = vec![0u8; 5];
    direction
        .data(
            &DataFrameView {
                seq: 3,
                cumulative_bytes: 25,
                payload: &payload3,
            },
            0,
        )
        .unwrap();
    direction.forwarded(3);
    // An ACK below the acknowledged counter is rejected.
    assert!(direction.ack(1, 10, 0).is_err());
    // An ACK whose cumulative does not match the acknowledged seq is rejected.
    assert!(direction.ack(2, 15, 0).is_err());
}

#[test]
fn session_full_rendezvous_and_forwarding() {
    let app = MockPeer::new();
    let desktop = MockPeer::new();
    let closed = Arc::new(Mutex::new(Vec::new()));
    let closed_clone = closed.clone();
    let selection = RelaySelection {
        session_id: "sess".to_string(),
        owner_epoch: "epoch".to_string(),
        limits: limits(),
    };
    let mut session = RelaySession::new(
        selection.clone(),
        10_000,
        Arc::new(app.clone()),
        1000,
        Arc::new(move |reason| closed_clone.lock().unwrap().push(reason)),
    );

    assert_eq!(session.state(), SessionState::Waiting);
    session.attach(Arc::new(desktop.clone()), 100).unwrap();
    assert!(session.has_desktop());

    // Only after both sides start does the session become ready.
    session.start(RelayRole::App, 200).unwrap();
    assert_eq!(session.state(), SessionState::Waiting);
    session.start(RelayRole::Desktop, 300).unwrap();
    assert_eq!(session.state(), SessionState::Ready);
    // Both peers received the ready control message.
    assert!(
        app.messages()
            .iter()
            .any(|m| matches!(m, PeerData::Text(t) if t.contains("\"ready\"")))
    );
    assert!(
        desktop
            .messages()
            .iter()
            .any(|m| matches!(m, PeerData::Text(t) if t.contains("\"ready\"")))
    );

    // App sends DATA; the relay forwards the exact bytes to the desktop.
    let payload = b"hello relay";
    let data_frame = encode_frame(&RelayFrame::Data {
        seq: 1,
        cumulative_bytes: payload.len() as u64,
        payload,
    })
    .unwrap();
    session.receive(RelayRole::App, &data_frame, 400).unwrap();
    let forwarded = desktop.messages();
    assert!(
        forwarded
            .iter()
            .any(|m| matches!(m, PeerData::Binary(b) if *b == data_frame))
    );

    // Desktop ACKs; the relay forwards the ACK to the app.
    let ack_frame = encode_frame(&RelayFrame::Ack {
        seq: 1,
        cumulative_bytes: payload.len() as u64,
    })
    .unwrap();
    session
        .receive(RelayRole::Desktop, &ack_frame, 500)
        .unwrap();
    assert!(
        app.messages()
            .iter()
            .any(|m| matches!(m, PeerData::Binary(b) if *b == ack_frame))
    );

    // A CLOSE frame from either side ends the session and notifies the host.
    let close_frame = encode_frame(&RelayFrame::Close {
        reason: CloseReason::Normal,
    })
    .unwrap();
    session.receive(RelayRole::App, &close_frame, 600).unwrap();
    assert_eq!(session.state(), SessionState::Closed);
    assert!(closed.lock().unwrap().contains(&CloseReason::Normal));
}

#[test]
fn session_rejects_data_before_ready() {
    let app = MockPeer::new();
    let selection = RelaySelection {
        session_id: "sess".to_string(),
        owner_epoch: "epoch".to_string(),
        limits: limits(),
    };
    let mut session = RelaySession::new(
        selection,
        10_000,
        Arc::new(app.clone()),
        1000,
        Arc::new(|_| {}),
    );
    let data_frame = encode_frame(&RelayFrame::Data {
        seq: 1,
        cumulative_bytes: 1,
        payload: b"x",
    })
    .unwrap();
    assert!(session.receive(RelayRole::App, &data_frame, 100).is_err());
}

#[test]
fn session_closes_when_waiting_expires() {
    let app = MockPeer::new();
    let selection = RelaySelection {
        session_id: "sess".to_string(),
        owner_epoch: "epoch".to_string(),
        limits: limits(),
    };
    let mut session = RelaySession::new(
        selection,
        1000,
        Arc::new(app.clone()),
        1000,
        Arc::new(|_| {}),
    );
    session.tick(1500);
    assert_eq!(session.state(), SessionState::Closed);
    assert!(app.closed_reason().is_some());
}

#[derive(Clone)]
struct MockPeer {
    messages: Arc<Mutex<Vec<PeerData>>>,
    closed: Arc<Mutex<Option<CloseReason>>>,
}

impl MockPeer {
    fn new() -> Self {
        Self {
            messages: Arc::new(Mutex::new(Vec::new())),
            closed: Arc::new(Mutex::new(None)),
        }
    }
    fn messages(&self) -> Vec<PeerData> {
        self.messages.lock().unwrap().clone()
    }
    fn closed_reason(&self) -> Option<CloseReason> {
        *self.closed.lock().unwrap()
    }
}

impl RelayPeer for MockPeer {
    fn send(&self, data: PeerData) -> bool {
        self.messages.lock().unwrap().push(data);
        true
    }
    fn close(&self, reason: CloseReason) {
        *self.closed.lock().unwrap() = Some(reason);
    }
}
