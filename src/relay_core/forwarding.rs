//! Rate limiting, forwarding-window accounting and buffer budgets.
//! Mirrors `src/core/forwarding.ts`.

use crate::protocol::{CloseReason, RelayLimits, RelayProtocolError};

/// One second of burst capacity; no per-account state or persistent usage ledger.
#[derive(Debug, Clone)]
pub struct RateBudget {
    per_second: f64,
    tokens: f64,
    updated_at_ms: u64,
}

impl RateBudget {
    pub fn new(per_second: f64, now_ms: u64) -> Self {
        Self {
            per_second,
            tokens: per_second,
            updated_at_ms: now_ms,
        }
    }

    pub fn take(&mut self, amount: f64, now_ms: u64) -> bool {
        let elapsed = now_ms.saturating_sub(self.updated_at_ms) as f64;
        self.tokens = self
            .per_second
            .min(self.tokens + elapsed * self.per_second / 1000.0);
        self.updated_at_ms = now_ms;
        if amount > self.tokens {
            return false;
        }
        self.tokens -= amount;
        true
    }
}

/// Metadata only for one forwarding direction: sequence, credit window and in-flight
/// boundaries. The host owns bounded byte queues; opaque DATA is never replayed.
#[derive(Debug)]
pub struct ForwardingDirection {
    received_seq: u64,
    received_bytes: u64,
    forwarded_seq: u64,
    acked_seq: u64,
    acked_bytes: u64,
    boundaries: std::collections::BTreeMap<u64, u64>,
    deadline_ms: Option<u64>,
    limits: RelayLimits,
    stall_ms: u64,
}

impl ForwardingDirection {
    pub fn new(limits: RelayLimits, stall_ms: u64) -> Self {
        Self {
            received_seq: 0,
            received_bytes: 0,
            forwarded_seq: 0,
            acked_seq: 0,
            acked_bytes: 0,
            boundaries: std::collections::BTreeMap::new(),
            deadline_ms: None,
            limits,
            stall_ms,
        }
    }

    pub fn received_seq(&self) -> u64 {
        self.received_seq
    }

    pub fn acked_seq(&self) -> u64 {
        self.acked_seq
    }

    pub fn in_flight(&self) -> usize {
        self.boundaries.len()
    }

    pub fn next_deadline(&self) -> Option<u64> {
        self.deadline_ms
    }

    /// Validate and record an incoming DATA frame.
    ///
    /// Stricter than the TypeScript original in one place: a cumulative counter below the
    /// acknowledged counter is rejected instead of tolerated. Legitimate clients keep the
    /// counters monotonic, so this only rejects malformed input.
    pub fn data(
        &mut self,
        frame: &DataFrameView<'_>,
        now_ms: u64,
    ) -> Result<(), RelayProtocolError> {
        let payload_len = frame.payload.len() as u64;
        let expected_seq = self
            .received_seq
            .checked_add(1)
            .ok_or_else(|| RelayProtocolError::new("DATA exceeds sequence or credit"))?;
        let expected_bytes = self
            .received_bytes
            .checked_add(payload_len)
            .ok_or_else(|| RelayProtocolError::new("DATA exceeds sequence or credit"))?;
        if frame.seq != expected_seq || frame.cumulative_bytes != expected_bytes {
            return Err(RelayProtocolError::new("DATA exceeds sequence or credit"));
        }
        if payload_len > self.limits.max_frame_bytes as u64 {
            return Err(RelayProtocolError::new("DATA exceeds sequence or credit"));
        }
        if frame.cumulative_bytes < self.acked_bytes {
            return Err(RelayProtocolError::new("DATA exceeds sequence or credit"));
        }
        if frame.cumulative_bytes - self.acked_bytes > self.limits.window_bytes as u64 {
            return Err(RelayProtocolError::new("DATA exceeds sequence or credit"));
        }
        if self.boundaries.len() >= self.limits.max_in_flight_frames as usize {
            return Err(RelayProtocolError::new("DATA exceeds sequence or credit"));
        }
        self.received_seq = frame.seq;
        self.received_bytes = frame.cumulative_bytes;
        self.boundaries.insert(frame.seq, frame.cumulative_bytes);
        if self.deadline_ms.is_none() {
            self.deadline_ms = Some(now_ms + self.stall_ms);
        }
        Ok(())
    }

    pub fn forwarded(&mut self, seq: u64) {
        self.forwarded_seq = seq;
    }

    /// Validate and record an ACK. Returns whether the ACK advanced the window.
    pub fn ack(
        &mut self,
        seq: u64,
        cumulative_bytes: u64,
        now_ms: u64,
    ) -> Result<bool, RelayProtocolError> {
        if seq == self.acked_seq && cumulative_bytes == self.acked_bytes {
            return Ok(false);
        }
        if seq <= self.acked_seq || seq > self.forwarded_seq {
            return Err(RelayProtocolError::new(
                "ACK does not match a forwarded DATA boundary",
            ));
        }
        if self.boundaries.get(&seq) != Some(&cumulative_bytes) {
            return Err(RelayProtocolError::new(
                "ACK does not match a forwarded DATA boundary",
            ));
        }
        self.acked_seq = seq;
        self.acked_bytes = cumulative_bytes;
        self.boundaries.retain(|boundary, _| *boundary > seq);
        self.deadline_ms = if self.boundaries.is_empty() {
            None
        } else {
            Some(now_ms + self.stall_ms)
        };
        Ok(true)
    }

    pub fn stalled(&self, now_ms: u64) -> bool {
        self.deadline_ms.is_some_and(|deadline| now_ms >= deadline)
    }

    pub fn clear(&mut self) {
        self.boundaries.clear();
        self.deadline_ms = None;
    }
}

/// Borrowed view of a decoded DATA frame, so `ForwardingDirection` does not depend on
/// frame lifetime details.
pub struct DataFrameView<'a> {
    pub seq: u64,
    pub cumulative_bytes: u64,
    pub payload: &'a [u8],
}

/// Instance-wide send-buffer accounting across every connection queue.
#[derive(Debug)]
pub struct BufferBudget {
    pub used: i64,
    limit: i64,
}

impl BufferBudget {
    pub fn new(limit: u32) -> Self {
        Self {
            used: 0,
            limit: limit as i64,
        }
    }

    pub fn reserve(&mut self, bytes: u64) -> bool {
        let bytes = bytes as i64;
        if self.used + bytes > self.limit {
            return false;
        }
        self.used += bytes;
        true
    }

    pub fn adjust(&mut self, delta: i64) -> bool {
        self.used += delta;
        self.used <= self.limit
    }
}

/// Mapping helper shared with the runtime: the WebSocket close code for a reason.
pub fn close_code(reason: CloseReason) -> u16 {
    reason.websocket_code()
}
