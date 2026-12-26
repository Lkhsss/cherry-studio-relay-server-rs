//! Session state machine, mirroring `src/core/session.ts`.
//!
//! One session belongs to exactly one runtime instance and is driven only by the
//! runtime's event loop, which keeps the TypeScript single-threaded ordering guarantees.
//! Host-specific cleanup runs through the `on_close` callback instead of a direct call,
//! so the session stays free of runtime bookkeeping.

use std::collections::HashMap;

use bytes::Bytes;

use crate::protocol::{
    CloseReason, RelayFrame, RelayProtocolError, RelayRole, RelaySelection, decode_frame,
    encode_frame,
};

use super::forwarding::{DataFrameView, ForwardingDirection};
use super::ports::{PeerData, RelayPeer};

pub type PeerBox = std::sync::Arc<dyn RelayPeer>;
pub type OnClose = std::sync::Arc<dyn Fn(CloseReason) + Send + Sync>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    Waiting,
    Ready,
    Closed,
}

pub struct RelaySession {
    state: SessionState,
    pub selection: RelaySelection,
    expires_at_ms: u64,
    peers: HashMap<RelayRole, PeerBox>,
    started: Vec<RelayRole>,
    directions: HashMap<RelayRole, ForwardingDirection>,
    on_close: OnClose,
}

impl RelaySession {
    pub fn new(
        selection: RelaySelection,
        expires_at_ms: u64,
        app: PeerBox,
        stall_ms: u64,
        on_close: OnClose,
    ) -> Self {
        let mut peers = HashMap::new();
        peers.insert(RelayRole::App, app);
        let mut directions = HashMap::new();
        directions.insert(
            RelayRole::App,
            ForwardingDirection::new(selection.limits, stall_ms),
        );
        directions.insert(
            RelayRole::Desktop,
            ForwardingDirection::new(selection.limits, stall_ms),
        );
        Self {
            state: SessionState::Waiting,
            selection,
            expires_at_ms,
            peers,
            started: Vec::new(),
            directions,
            on_close,
        }
    }

    pub fn state(&self) -> SessionState {
        self.state
    }

    pub fn selection(&self) -> &RelaySelection {
        &self.selection
    }

    pub fn expires_at_ms(&self) -> u64 {
        self.expires_at_ms
    }

    pub fn has_desktop(&self) -> bool {
        self.peers.contains_key(&RelayRole::Desktop)
    }

    pub fn started_roles(&self) -> &[RelayRole] {
        &self.started
    }

    pub fn direction(&self, role: RelayRole) -> &ForwardingDirection {
        &self.directions[&role]
    }

    pub fn attach(&mut self, desktop: PeerBox, now_ms: u64) -> Result<(), RelayProtocolError> {
        if self.state != SessionState::Waiting
            || self.peers.contains_key(&RelayRole::Desktop)
            || now_ms >= self.expires_at_ms
        {
            return Err(RelayProtocolError::new("Session cannot be attached"));
        }
        self.peers.insert(RelayRole::Desktop, desktop);
        Ok(())
    }

    pub fn start(&mut self, role: RelayRole, now_ms: u64) -> Result<(), RelayProtocolError> {
        if self.state != SessionState::Waiting
            || !self.peers.contains_key(&role)
            || self.started.contains(&role)
            || now_ms >= self.expires_at_ms
        {
            return Err(RelayProtocolError::new("Invalid start"));
        }
        self.started.push(role);
        if self.started.len() != 2 {
            return Ok(());
        }
        // Both receivers are installed. Each peer's ready is queued before any DATA for that peer.
        self.state = SessionState::Ready;
        let ready = serde_json::json!({
            "v": 1u8,
            "type": "ready",
            "sessionId": self.selection.session_id,
            "ownerEpoch": self.selection.owner_epoch,
            "limits": self.selection.limits,
        })
        .to_string();
        for peer in self.peer_order() {
            if self.state == SessionState::Closed {
                break;
            }
            if !peer.send(PeerData::Text(ready.clone())) {
                self.close(CloseReason::ResourceExhausted);
            }
        }
        Ok(())
    }

    pub fn receive(
        &mut self,
        role: RelayRole,
        bytes: &[u8],
        now_ms: u64,
    ) -> Result<(), RelayProtocolError> {
        self.receive_bytes(role, Bytes::copy_from_slice(bytes), now_ms)
    }

    /// Framed receive path used by the runtime: the inbound WebSocket message is a
    /// reference-counted `Bytes`, so forwarding only clones the handle instead of
    /// copying the whole DATA/ACK frame.
    pub fn receive_bytes(
        &mut self,
        role: RelayRole,
        bytes: Bytes,
        now_ms: u64,
    ) -> Result<(), RelayProtocolError> {
        if self.state == SessionState::Closed {
            return Ok(());
        }
        if self.state != SessionState::Ready {
            return Err(RelayProtocolError::new("DATA before ready"));
        }
        let other = role.other();
        let peer = self
            .peers
            .get(&other)
            .ok_or_else(|| RelayProtocolError::new("Missing peer"))?
            .clone();
        let frame = decode_frame(&bytes)?;
        match frame {
            RelayFrame::Close { reason } => {
                self.close(reason);
            }
            RelayFrame::Data {
                seq,
                cumulative_bytes,
                payload,
            } => {
                let view = DataFrameView {
                    seq,
                    cumulative_bytes,
                    payload,
                };
                self.directions
                    .get_mut(&role)
                    .expect("direction exists")
                    .data(&view, now_ms)?;
                let forward = PeerData::Binary(bytes.clone());
                if !peer.send(forward) {
                    self.close(CloseReason::ResourceExhausted);
                } else {
                    self.directions
                        .get_mut(&role)
                        .expect("direction exists")
                        .forwarded(seq);
                }
            }
            RelayFrame::Ack {
                seq,
                cumulative_bytes,
            } => {
                let advanced = self
                    .directions
                    .get_mut(&other)
                    .expect("direction exists")
                    .ack(seq, cumulative_bytes, now_ms)?;
                if advanced && !peer.send(PeerData::Binary(bytes.clone())) {
                    self.close(CloseReason::ResourceExhausted);
                }
            }
        }
        Ok(())
    }

    pub fn tick(&mut self, now_ms: u64) {
        if self.state == SessionState::Waiting && now_ms >= self.expires_at_ms {
            self.close(CloseReason::Cancelled);
        } else if self.state == SessionState::Ready
            && self
                .directions
                .values()
                .any(|direction| direction.stalled(now_ms))
        {
            self.close(CloseReason::Stalled);
        }
    }

    pub fn next_deadline(&self) -> Option<u64> {
        if self.state == SessionState::Waiting {
            return Some(self.expires_at_ms);
        }
        if self.state == SessionState::Closed {
            return None;
        }
        self.directions
            .values()
            .filter_map(|direction| direction.next_deadline())
            .min()
    }

    pub fn close(&mut self, reason: CloseReason) {
        if self.state == SessionState::Closed {
            return;
        }
        let was_ready = self.state == SessionState::Ready;
        self.state = SessionState::Closed;
        for direction in self.directions.values_mut() {
            direction.clear();
        }
        self.started.clear();
        if was_ready {
            let close_frame =
                encode_frame(&RelayFrame::Close { reason }).expect("close frame encodes");
            for peer in self.peer_order() {
                let _ = peer.send(PeerData::Binary(close_frame.clone().into()));
            }
        }
        (self.on_close)(reason);
        for peer in self.peer_order() {
            peer.close(reason);
        }
        self.peers.clear();
    }

    /// App first, then desktop: mirrors `Object.values(this.peers)` insertion order.
    fn peer_order(&self) -> Vec<PeerBox> {
        let mut order = Vec::with_capacity(2);
        if let Some(app) = self.peers.get(&RelayRole::App) {
            order.push(app.clone());
        }
        if let Some(desktop) = self.peers.get(&RelayRole::Desktop) {
            order.push(desktop.clone());
        }
        order
    }
}
