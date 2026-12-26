//! The relay runtime: one event-loop task plus per-connection socket tasks.
//!
//! Mirrors `src/bun/runtime.ts`. The loop owns sessions, targets, connections and
//! every budget; socket tasks only move bytes and report events, so session ordering
//! stays identical to the single-threaded TypeScript original.

use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use futures_util::stream::SplitSink;
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::task::AbortHandle;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, Role, WebSocketConfig};
use tokio_tungstenite::tungstenite::{Message, Utf8Bytes};

use crate::config::RuntimeConfig;
use crate::protocol::{
    ClientControl, CloseReason, FRAME_HEADER_BYTES, MAX_RENDEZVOUS_BYTES, OfferedSubprotocols,
    ProbeType, RELAY_SUBPROTOCOL, RENDEZVOUS_PATH, RelayProtocolError, RelayRole, RelaySelection,
    ServerControl, TARGET_KEY_DOMAIN, parse_client_control, parse_offered_subprotocols,
    parse_relay_probe,
};
use crate::relay_core::{
    AccessGrantVerifier, PeerData, RateBudget, RelayPeer, RelaySession, SessionState,
};

use super::http::{PushbackStream, read_request, write_json, write_response, write_ws_upgrade};

pub type ConnectionId = u64;

/// Ping an otherwise idle connection after this long, mirroring Bun's `sendPings`.
const HEARTBEAT_INTERVAL_MS: u64 = 30_000;
/// Close a connection that has sent nothing (not even a Pong) for this long.
const IDLE_TIMEOUT_MS: u64 = 120_000;
const WS_FRAMING_OVERHEAD_BYTES: u64 = 10;

/// Monotonic milliseconds since process start, mirroring `performance.now()`.
#[derive(Clone)]
pub struct Clock {
    start: std::time::Instant,
}

impl Clock {
    pub fn new() -> Self {
        Self {
            start: std::time::Instant::now(),
        }
    }
    pub fn now_ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }
}

impl Default for Clock {
    fn default() -> Self {
        Self::new()
    }
}

fn random_hex(bytes: usize) -> String {
    let mut buffer = vec![0u8; bytes];
    getrandom::fill(&mut buffer).expect("getrandom failed");
    hex::encode(buffer)
}

/// Wall-clock milliseconds since the Unix epoch, for bearer-grant validity checks.
fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
}

fn target_id_of(host_key: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(TARGET_KEY_DOMAIN.as_bytes());
    hasher.update(host_key.as_bytes());
    hex::encode(hasher.finalize())
}

/// Largest WebSocket message the runtime accepts, plus its inbound accounting overhead.
fn max_inbound_message_bytes(config: &RuntimeConfig) -> usize {
    std::cmp::max(
        MAX_RENDEZVOUS_BYTES,
        config.limits.max_frame_bytes as usize + FRAME_HEADER_BYTES,
    ) + WS_FRAMING_OVERHEAD_BYTES as usize
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (a, b) in left.iter().zip(right) {
        difference |= a ^ b;
    }
    difference == 0
}

fn log_json(event: &str, mut fields: serde_json::Map<String, Value>) {
    fields.insert("component".into(), json!("RelayRust"));
    fields.insert("event".into(), json!(event));
    // A closed/broken stdout must never panic the event loop or a socket task.
    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    let _ = writeln!(lock, "{}", Value::Object(fields));
}

/// Small token budget bounding rejection-log volume, mirroring `upgrade-diagnostics.ts`.
struct RejectionLogState {
    budget: Option<RateBudget>,
    suppressed: u64,
}

static REJECTION_LOG: std::sync::Mutex<RejectionLogState> =
    std::sync::Mutex::new(RejectionLogState {
        budget: None,
        suppressed: 0,
    });

fn log_clock_ms() -> u64 {
    static START: std::sync::LazyLock<std::time::Instant> =
        std::sync::LazyLock::new(std::time::Instant::now);
    START.elapsed().as_millis() as u64
}

fn log_rejection(http_status: u16, reason: &str) {
    log_rejection_cause(http_status, reason, None);
}

fn log_rejection_cause(http_status: u16, reason: &str, cause: Option<&str>) {
    let suppressed = {
        let mut state = REJECTION_LOG
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let now = log_clock_ms();
        let budget = state
            .budget
            .get_or_insert_with(|| RateBudget::new(10.0, now));
        if budget.take(1.0, now) {
            let suppressed = state.suppressed;
            state.suppressed = 0;
            suppressed
        } else {
            state.suppressed = state.suppressed.saturating_add(1);
            return;
        }
    };
    let mut fields = serde_json::Map::from_iter([
        ("httpStatus".into(), json!(http_status)),
        ("reason".into(), json!(reason)),
        ("suppressed".into(), json!(suppressed)),
    ]);
    if let Some(cause) = cause {
        fields.insert("cause".into(), json!(cause));
    }
    log_json("upgrade_rejected", fields);
}

// ---------------------------------------------------------------------------
// Events and commands
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub enum InboundMessage {
    Text(Utf8Bytes),
    Binary(Bytes),
    Pong,
}

#[derive(Debug, Clone, Copy)]
pub enum RemoteClose {
    Code(u16),
    Error,
}

/// Owns the inbound-buffer permits attached to one queued [`CoreEvent::Inbound`].
/// Dropping the event (after the core handles or discards it) releases the bytes.
pub struct InboundPermits {
    _connection: OwnedSemaphorePermit,
    _total: OwnedSemaphorePermit,
}

pub enum UpgradeDecision {
    Accept {
        conn_id: ConnectionId,
        select_relay: bool,
    },
    Reject {
        status: u16,
        body: &'static str,
    },
}

pub enum CoreEvent {
    UpgradeRequest {
        outbound: OutboundHandle,
        offered: OfferedSubprotocols,
        reply: oneshot::Sender<UpgradeDecision>,
    },
    ConnectionFailed {
        conn_id: ConnectionId,
    },
    SocketReady {
        conn_id: ConnectionId,
        reader_abort: AbortHandle,
        writer_abort: AbortHandle,
    },
    Inbound {
        conn_id: ConnectionId,
        message: InboundMessage,
        _permits: InboundPermits,
    },
    ConnClosed {
        conn_id: ConnectionId,
        remote: RemoteClose,
    },
    CloseConnection {
        conn_id: ConnectionId,
        reason: CloseReason,
    },
    SessionClosed {
        session_id: String,
        reason: CloseReason,
    },
    Tick,
    Shutdown,
}

pub enum OutboundCommand {
    Send(PeerData),
    Ping(Vec<u8>),
    Flush,
}

impl OutboundCommand {
    fn cost(&self) -> u64 {
        match self {
            OutboundCommand::Send(data) => data.cost(),
            OutboundCommand::Ping(payload) => payload.len() as u64 + WS_FRAMING_OVERHEAD_BYTES,
            OutboundCommand::Flush => 0,
        }
    }
}

/// Atomic byte accounting, equivalent to `BufferBudget` in `src/core/forwarding.ts`.
#[derive(Debug)]
struct ByteBudget {
    used: AtomicI64,
    limit: i64,
}

impl ByteBudget {
    fn new(limit: u32) -> Self {
        Self {
            used: AtomicI64::new(0),
            limit: limit as i64,
        }
    }

    #[cfg(test)]
    fn used(&self) -> i64 {
        self.used.load(Ordering::Relaxed)
    }

    fn try_reserve(&self, bytes: u64) -> bool {
        let bytes = bytes.min(i64::MAX as u64) as i64;
        let mut current = self.used.load(Ordering::Relaxed);
        loop {
            let Some(next) = current.checked_add(bytes) else {
                return false;
            };
            if next > self.limit {
                return false;
            }
            match self.used.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(actual) => current = actual,
            }
        }
    }

    fn release(&self, bytes: u64) {
        let bytes = bytes.min(i64::MAX as u64) as i64;
        self.used.fetch_sub(bytes, Ordering::AcqRel);
    }
}

/// Releases both the per-connection and the global reservation when the writer (or the
/// channel itself) drops the queued message.
struct OutboundBudgetGuard {
    bytes: u64,
    connection: Arc<ByteBudget>,
    total: Arc<ByteBudget>,
}

impl Drop for OutboundBudgetGuard {
    fn drop(&mut self) {
        self.connection.release(self.bytes);
        self.total.release(self.bytes);
    }
}

pub struct OutboundEnvelope {
    command: OutboundCommand,
    _budget: Option<OutboundBudgetGuard>,
}

/// Shared producer side of one connection's writer. Cloning is cheap and all budget
/// reservations are accounted for exactly once through [`OutboundBudgetGuard`].
#[derive(Clone)]
pub struct OutboundHandle {
    tx: mpsc::Sender<OutboundEnvelope>,
    close: watch::Sender<Option<(u16, String)>>,
    closing: Arc<AtomicBool>,
    budget: Arc<ByteBudget>,
    total_budget: Arc<ByteBudget>,
}

impl OutboundHandle {
    fn new(
        tx: mpsc::Sender<OutboundEnvelope>,
        close: watch::Sender<Option<(u16, String)>>,
        budget: Arc<ByteBudget>,
        total_budget: Arc<ByteBudget>,
    ) -> Self {
        Self {
            tx,
            close,
            closing: Arc::new(AtomicBool::new(false)),
            budget,
            total_budget,
        }
    }

    /// Queue a data/control message if the item queue and both byte budgets allow it.
    fn try_send(&self, command: OutboundCommand) -> bool {
        if self.closing.load(Ordering::Relaxed) {
            return false;
        }
        let cost = command.cost();
        if !self.budget.try_reserve(cost) {
            return false;
        }
        if !self.total_budget.try_reserve(cost) {
            self.budget.release(cost);
            return false;
        }
        let envelope = OutboundEnvelope {
            command,
            _budget: Some(OutboundBudgetGuard {
                bytes: cost,
                connection: self.budget.clone(),
                total: self.total_budget.clone(),
            }),
        };
        self.tx.try_send(envelope).is_ok()
    }

    /// Close frames, flushes and pings are tiny and must not be dropped just because the
    /// data queue is full; they are not charged to the data buffer budget.
    fn try_send_control(&self, command: OutboundCommand) -> bool {
        self.tx
            .try_send(OutboundEnvelope {
                command,
                _budget: None,
            })
            .is_ok()
    }

    fn request_close(&self, code: u16, reason: String) {
        self.closing.store(true, Ordering::Relaxed);
        let already_requested = self.close.borrow().is_some();
        if !already_requested {
            let _ = self.close.send(Some((code, reason)));
        }
    }
}

// ---------------------------------------------------------------------------
// Runtime state
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum ConnState {
    New,
    Listener {
        target_id: String,
    },
    Data {
        session_id: String,
        role: RelayRole,
    },
    #[allow(dead_code)] // Cluster routing arrives in a later phase.
    Routing,
    Closing,
}

#[derive(Debug, Clone)]
struct ProbeState {
    nonce: String,
    deadline_ms: u64,
}

struct ConnMeta {
    started_at_ms: u64,
    state: ConnState,
    deadline_ms: u64,
    frames: RateBudget,
    bytes: RateBudget,
    probe: Option<ProbeState>,
    last_activity_ms: u64,
    last_ping_ms: u64,
    reader_abort: Option<AbortHandle>,
    writer_abort: Option<AbortHandle>,
    outbound: OutboundHandle,
}

#[derive(Debug)]
struct TargetMeta {
    listener: Option<ConnectionId>,
    sessions: HashSet<String>,
}

struct SessionRecord {
    target_id: String,
    session: RelaySession,
    ticket: Option<String>,
}

struct ConnectionPeerImpl {
    conn_id: ConnectionId,
    outbound: OutboundHandle,
    event_tx: mpsc::UnboundedSender<CoreEvent>,
}

impl RelayPeer for ConnectionPeerImpl {
    fn send(&self, data: PeerData) -> bool {
        self.outbound.try_send(OutboundCommand::Send(data))
    }
    fn close(&self, reason: CloseReason) {
        let _ = self.event_tx.send(CoreEvent::CloseConnection {
            conn_id: self.conn_id,
            reason,
        });
    }
}

pub struct RuntimeOptions {
    pub hostname: String,
    pub port: u16,
    pub config: RuntimeConfig,
    pub access_grant: Option<AccessGrantVerifier>,
}

pub struct RelayServer {
    core_handle: tokio::task::JoinHandle<()>,
    accept_handle: tokio::task::JoinHandle<()>,
    ticker_handle: tokio::task::JoinHandle<()>,
    event_tx: mpsc::UnboundedSender<CoreEvent>,
    local_addr: std::net::SocketAddr,
}

impl RelayServer {
    /// Graceful shutdown: drain, then terminate every connection.
    pub async fn stop(self) {
        let _ = self.event_tx.send(CoreEvent::Shutdown);
        let _ = self.core_handle.await;
        // The accept loop owns the TcpListener; stop it so `stop().await` really releases
        // the port and the runtime can be embedded/restarted without leaking tasks.
        self.accept_handle.abort();
        self.ticker_handle.abort();
        let _ = self.accept_handle.await;
        let _ = self.ticker_handle.await;
    }

    /// The address the runtime is actually listening on (useful for port 0 in tests).
    pub fn local_addr(&self) -> std::net::SocketAddr {
        self.local_addr
    }
}

struct HttpCtx {
    event_tx: mpsc::UnboundedSender<CoreEvent>,
    config: Arc<RuntimeConfig>,
    leaving: Arc<AtomicBool>,
    outbound_budget: Arc<ByteBudget>,
    inbound_total: Arc<Semaphore>,
}

pub async fn start_relay(options: RuntimeOptions) -> Result<RelayServer, String> {
    let listener = TcpListener::bind((options.hostname.as_str(), options.port))
        .await
        .map_err(|error| format!("bind {}:{} failed: {error}", options.hostname, options.port))?;
    let local_addr = listener
        .local_addr()
        .map_err(|error| format!("local_addr failed: {error}"))?;
    let clock = Clock::new();
    let (event_tx, event_rx) = mpsc::unbounded_channel();
    let config = Arc::new(options.config);
    let leaving = Arc::new(AtomicBool::new(false));
    let outbound_budget = Arc::new(ByteBudget::new(config.max_total_buffer_bytes));
    // Small custom frame limits still allow a full 4096-byte rendezvous message; make
    // sure one legal message always fits its own budget so admission cannot wait forever.
    let max_message = max_inbound_message_bytes(&config);
    let inbound_total = Arc::new(Semaphore::new(
        (config.max_total_buffer_bytes as usize).max(max_message),
    ));

    let ctx = Arc::new(HttpCtx {
        event_tx: event_tx.clone(),
        config: config.clone(),
        leaving: leaving.clone(),
        outbound_budget: outbound_budget.clone(),
        inbound_total,
    });
    let accept_handle = tokio::spawn(accept_loop(listener, ctx));

    let ticker_interval_ms = (config.handshake_ms / 4)
        .min(config.rendezvous_ms / 4)
        .min(config.stall_ms / 4)
        .clamp(1, 50) as u64;
    let ticker_tx = event_tx.clone();
    let ticker_handle = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_millis(ticker_interval_ms));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            if ticker_tx.send(CoreEvent::Tick).is_err() {
                break;
            }
        }
    });

    let core = RuntimeCore {
        config: (*config).clone(),
        clock: clock.clone(),
        owner_epoch: random_hex(16),
        connections: HashMap::new(),
        targets: HashMap::new(),
        sessions: HashMap::new(),
        next_connection_id: 1,
        upgrades: RateBudget::new(config.connections_per_second as f64, clock.now_ms()),
        incoming_bytes: RateBudget::new(config.total_bytes_per_second as f64, clock.now_ms()),
        incoming_frames: RateBudget::new(config.total_frames_per_second as f64, clock.now_ms()),
        access_grant: options.access_grant.map(Arc::new),
        event_tx: event_tx.clone(),
        leaving: leaving.clone(),
        leaving_flag: false,
        draining: false,
        accepted_connections: 0,
        rejected_connections: 0,
        protocol_errors: 0,
        rate_rejections: 0,
        grant_rejections: 0,
        sessions_created: 0,
        sessions_closed: 0,
        received_bytes: 0,
        sent_binary_bytes: 0,
    };
    let core_handle = tokio::spawn(core.run(event_rx));
    log_json(
        "runtime_listening",
        serde_json::Map::from_iter([
            ("hostname".into(), json!(options.hostname)),
            ("port".into(), json!(options.port)),
        ]),
    );
    Ok(RelayServer {
        core_handle,
        accept_handle,
        ticker_handle,
        event_tx,
        local_addr,
    })
}

async fn accept_loop(listener: TcpListener, ctx: Arc<HttpCtx>) {
    let mut consecutive_failures: u32 = 0;
    loop {
        match listener.accept().await {
            Ok((stream, _address)) => {
                consecutive_failures = 0;
                let _ = stream.set_nodelay(true);
                let ctx = ctx.clone();
                tokio::spawn(async move { handle_connection(stream, ctx).await });
            }
            Err(error) => {
                log_json(
                    "accept_failed",
                    serde_json::Map::from_iter([("error".into(), json!(error.to_string()))]),
                );
                // Never spin hot on a persistent error such as EMFILE/FD exhaustion.
                let backoff_ms = 10u64.saturating_mul(1u64 << consecutive_failures.min(6));
                consecutive_failures = consecutive_failures.saturating_add(1);
                tokio::time::sleep(Duration::from_millis(backoff_ms.min(1_000))).await;
            }
        }
    }
}

fn header_has_token(header: Option<&str>, token: &str) -> bool {
    header
        .map(|value| {
            value
                .split(',')
                .any(|entry| entry.trim().eq_ignore_ascii_case(token))
        })
        .unwrap_or(false)
}

// ---------------------------------------------------------------------------
// Per-connection HTTP task
// ---------------------------------------------------------------------------

async fn handle_connection(mut stream: TcpStream, ctx: Arc<HttpCtx>) {
    let _ = stream.set_nodelay(true);
    let request = match tokio::time::timeout(
        Duration::from_millis(ctx.config.handshake_ms as u64),
        read_request(&mut stream),
    )
    .await
    {
        Ok(Ok(request)) => request,
        _ => return,
    };
    if request.method != "GET" {
        let _ = write_response(&mut stream, 405, "Method not allowed").await;
        return;
    }
    if request.query.is_some() {
        let _ = write_response(&mut stream, 400, "Query parameters are not accepted").await;
        return;
    }
    match request.path.as_str() {
        "/healthz" => {
            let _ = write_json(&mut stream, 200, r#"{"status":"ok"}"#).await;
            return;
        }
        "/readyz" => {
            if ctx.leaving.load(Ordering::Relaxed) {
                let _ = write_json(&mut stream, 503, r#"{"status":"draining"}"#).await;
            } else {
                let _ = write_json(&mut stream, 200, r#"{"status":"ready"}"#).await;
            }
            return;
        }
        RENDEZVOUS_PATH => {}
        _ => {
            let _ = write_response(&mut stream, 404, "Not found").await;
            return;
        }
    }
    if request
        .header("upgrade")
        .map(|value| value.eq_ignore_ascii_case("websocket"))
        != Some(true)
    {
        let _ = write_response(&mut stream, 426, "WebSocket required").await;
        return;
    }
    if !header_has_token(request.header("connection"), "upgrade") {
        let _ = write_response(&mut stream, 400, "Invalid WebSocket handshake").await;
        return;
    }
    let offered = match parse_offered_subprotocols(request.header("sec-websocket-protocol")) {
        Ok(offered) => offered,
        Err(_) => {
            log_rejection(400, "invalid_subprotocol");
            let _ = write_response(&mut stream, 400, "Invalid WebSocket subprotocol").await;
            return;
        }
    };
    let key = match request.header("sec-websocket-key") {
        Some(key) => key.to_string(),
        None => {
            let _ = write_response(&mut stream, 400, "Missing WebSocket key").await;
            return;
        }
    };
    if request.header("sec-websocket-version") != Some("13") {
        let _ = write_response(&mut stream, 400, "Unsupported WebSocket version").await;
        return;
    }
    if !super::http::is_valid_ws_key(&key) {
        let _ = write_response(&mut stream, 400, "Invalid WebSocket key").await;
        return;
    }

    let (outbound_tx, outbound_rx) =
        mpsc::channel::<OutboundEnvelope>(ctx.config.max_queue_items as usize);
    let (close_tx, close_rx) = watch::channel::<Option<(u16, String)>>(None);
    let outbound = OutboundHandle::new(
        outbound_tx,
        close_tx,
        Arc::new(ByteBudget::new(ctx.config.max_socket_buffer_bytes)),
        ctx.outbound_budget.clone(),
    );
    let flush_tx = outbound.tx.clone();
    let (reply_tx, reply_rx) = oneshot::channel();
    if ctx
        .event_tx
        .send(CoreEvent::UpgradeRequest {
            outbound: outbound.clone(),
            offered,
            reply: reply_tx,
        })
        .is_err()
    {
        return;
    }
    let decision = match reply_rx.await {
        Ok(decision) => decision,
        Err(_) => return,
    };
    let UpgradeDecision::Accept {
        conn_id,
        select_relay,
    } = decision
    else {
        if let UpgradeDecision::Reject { status, body } = decision {
            let _ = write_response(&mut stream, status, body).await;
        }
        return;
    };

    if write_ws_upgrade(
        &mut stream,
        &key,
        if select_relay {
            Some(RELAY_SUBPROTOCOL)
        } else {
            None
        },
    )
    .await
    .is_err()
    {
        let _ = ctx.event_tx.send(CoreEvent::ConnectionFailed { conn_id });
        return;
    }
    let pushback = PushbackStream::new(stream, request.trailing);
    // Match Bun's maxPayloadLength: either a whole rendezvous message or one DATA frame
    // with its header. tungstenite's 64 MiB default would let one client allocate far
    // more than the protocol allows before the core ever sees the bytes.
    let max_payload = std::cmp::max(
        MAX_RENDEZVOUS_BYTES,
        ctx.config.limits.max_frame_bytes as usize + FRAME_HEADER_BYTES,
    );
    let ws_config = WebSocketConfig::default()
        .max_message_size(Some(max_payload))
        .max_frame_size(Some(max_payload))
        .max_write_buffer_size(std::cmp::max(
            ctx.config.max_socket_buffer_bytes as usize,
            256 * 1024,
        ));
    let ws_stream = WebSocketStream::from_raw_socket(pushback, Role::Server, Some(ws_config)).await;
    let (writer, reader) = ws_stream.split();

    let writer_events = ctx.event_tx.clone();
    let close_grace = Duration::from_millis(ctx.config.close_grace_ms as u64);
    let write_timeout = Duration::from_millis(ctx.config.stall_ms as u64);
    let writer_task = tokio::spawn(writer_loop(
        writer,
        outbound_rx,
        close_rx,
        writer_events,
        conn_id,
        close_grace,
        write_timeout,
    ));
    let writer_abort = writer_task.abort_handle();
    drop(writer_task);

    let reader_events = ctx.event_tx.clone();
    let connection_inbound = Arc::new(Semaphore::new(
        (ctx.config.max_socket_buffer_bytes as usize).max(max_inbound_message_bytes(&ctx.config)),
    ));
    let total_inbound = ctx.inbound_total.clone();
    let reader_task = tokio::spawn(reader_loop(
        reader,
        reader_events,
        conn_id,
        connection_inbound,
        total_inbound,
        flush_tx,
    ));
    let reader_abort = reader_task.abort_handle();
    drop(reader_task);

    let _ = ctx.event_tx.send(CoreEvent::SocketReady {
        conn_id,
        reader_abort,
        writer_abort,
    });
}

async fn reader_loop(
    mut reader: futures_util::stream::SplitStream<WebSocketStream<PushbackStream>>,
    events: mpsc::UnboundedSender<CoreEvent>,
    conn_id: ConnectionId,
    connection_inbound: Arc<Semaphore>,
    total_inbound: Arc<Semaphore>,
    flush_tx: mpsc::Sender<OutboundEnvelope>,
) {
    while let Some(message) = reader.next().await {
        match message {
            Ok(Message::Text(text)) => {
                let Some(permits) =
                    acquire_inbound_permits(&connection_inbound, &total_inbound, text.len() + 10)
                        .await
                else {
                    break;
                };
                if events
                    .send(CoreEvent::Inbound {
                        conn_id,
                        message: InboundMessage::Text(text),
                        _permits: permits,
                    })
                    .is_err()
                {
                    break;
                }
            }
            Ok(Message::Binary(bytes)) => {
                let Some(permits) =
                    acquire_inbound_permits(&connection_inbound, &total_inbound, bytes.len() + 10)
                        .await
                else {
                    break;
                };
                if events
                    .send(CoreEvent::Inbound {
                        conn_id,
                        message: InboundMessage::Binary(bytes),
                        _permits: permits,
                    })
                    .is_err()
                {
                    break;
                }
            }
            Ok(Message::Ping(_payload)) => {
                // tungstenite queues the Pong internally; a Flush makes the writer emit it
                // without sending a second, duplicate Pong from this task.
                let _ = flush_tx.try_send(OutboundEnvelope {
                    command: OutboundCommand::Flush,
                    _budget: None,
                });
            }
            Ok(Message::Pong(_)) => {
                let Some(permits) =
                    acquire_inbound_permits(&connection_inbound, &total_inbound, 16).await
                else {
                    break;
                };
                if events
                    .send(CoreEvent::Inbound {
                        conn_id,
                        message: InboundMessage::Pong,
                        _permits: permits,
                    })
                    .is_err()
                {
                    break;
                }
            }
            Ok(Message::Close(frame)) => {
                let code = frame.map(|frame| u16::from(frame.code)).unwrap_or(1000);
                let _ = events.send(CoreEvent::ConnClosed {
                    conn_id,
                    remote: RemoteClose::Code(code),
                });
                break;
            }
            Ok(Message::Frame(_)) => {}
            Err(_) => {
                let _ = events.send(CoreEvent::ConnClosed {
                    conn_id,
                    remote: RemoteClose::Error,
                });
                break;
            }
        }
    }
}

async fn acquire_inbound_permits(
    connection: &Arc<Semaphore>,
    total: &Arc<Semaphore>,
    bytes: usize,
) -> Option<InboundPermits> {
    let permits = u32::try_from(bytes.max(1)).ok()?;
    let connection_permit = connection.clone().acquire_many_owned(permits).await.ok()?;
    let total_permit = total.clone().acquire_many_owned(permits).await.ok()?;
    Some(InboundPermits {
        _connection: connection_permit,
        _total: total_permit,
    })
}

async fn send_close_frame(
    writer: &mut SplitSink<WebSocketStream<PushbackStream>, Message>,
    code: u16,
    reason: String,
    close_grace: Duration,
) {
    let frame = CloseFrame {
        code: code.into(),
        reason: reason.into(),
    };
    let _ = tokio::time::timeout(close_grace, async {
        let _ = writer.send(Message::Close(Some(frame))).await;
        let _ = writer.flush().await;
    })
    .await;
}

async fn writer_loop(
    mut writer: SplitSink<WebSocketStream<PushbackStream>, Message>,
    mut outbound_rx: mpsc::Receiver<OutboundEnvelope>,
    mut close_rx: watch::Receiver<Option<(u16, String)>>,
    events: mpsc::UnboundedSender<CoreEvent>,
    conn_id: ConnectionId,
    close_grace: Duration,
    write_timeout: Duration,
) {
    loop {
        let pending_close = close_rx.borrow().clone();
        if let Some((code, reason)) = pending_close {
            send_close_frame(&mut writer, code, reason, close_grace).await;
            break;
        }
        tokio::select! {
            biased;
            changed = close_rx.changed() => {
                match changed {
                    Ok(()) => {
                        let pending_close = close_rx.borrow().clone();
                        if let Some((code, reason)) = pending_close {
                            send_close_frame(&mut writer, code, reason, close_grace).await;
                            break;
                        }
                    }
                    // Every producer is gone: nobody can ever use this socket again.
                    Err(_) => break,
                }
            }
            maybe = outbound_rx.recv() => {
                let Some(envelope) = maybe else { break };
                let OutboundEnvelope { command, _budget } = envelope;
                match command {
                    OutboundCommand::Send(data) => {
                        let message = match data {
                            PeerData::Text(text) => Message::Text(text.into()),
                            PeerData::Binary(bytes) => Message::Binary(bytes),
                        };
                        if !matches!(
                            tokio::time::timeout(write_timeout, writer.send(message)).await,
                            Ok(Ok(()))
                        ) {
                            let _ = events.send(CoreEvent::ConnClosed {
                                conn_id,
                                remote: RemoteClose::Error,
                            });
                            break;
                        }
                    }
                    OutboundCommand::Ping(payload) => {
                        if !matches!(
                            tokio::time::timeout(
                                write_timeout,
                                writer.send(Message::Ping(payload.into())),
                            )
                            .await,
                            Ok(Ok(()))
                        ) {
                            let _ = events.send(CoreEvent::ConnClosed {
                                conn_id,
                                remote: RemoteClose::Error,
                            });
                            break;
                        }
                    }
                    OutboundCommand::Flush => {
                        if !matches!(
                            tokio::time::timeout(write_timeout, writer.flush()).await,
                            Ok(Ok(()))
                        ) {
                            let _ = events.send(CoreEvent::ConnClosed {
                                conn_id,
                                remote: RemoteClose::Error,
                            });
                            break;
                        }
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Core event loop
// ---------------------------------------------------------------------------

struct RuntimeCore {
    config: RuntimeConfig,
    clock: Clock,
    owner_epoch: String,
    connections: HashMap<ConnectionId, ConnMeta>,
    targets: HashMap<String, TargetMeta>,
    sessions: HashMap<String, SessionRecord>,
    next_connection_id: ConnectionId,
    upgrades: RateBudget,
    incoming_bytes: RateBudget,
    incoming_frames: RateBudget,
    access_grant: Option<Arc<AccessGrantVerifier>>,
    event_tx: mpsc::UnboundedSender<CoreEvent>,
    leaving: Arc<AtomicBool>,
    leaving_flag: bool,
    draining: bool,
    accepted_connections: u64,
    rejected_connections: u64,
    protocol_errors: u64,
    rate_rejections: u64,
    grant_rejections: u64,
    sessions_created: u64,
    sessions_closed: u64,
    received_bytes: u64,
    sent_binary_bytes: u64,
}

impl RuntimeCore {
    async fn run(mut self, mut events: mpsc::UnboundedReceiver<CoreEvent>) {
        while let Some(event) = events.recv().await {
            match event {
                CoreEvent::Shutdown => {
                    self.shutdown(&mut events).await;
                    break;
                }
                event => self.handle(event),
            }
        }
    }

    async fn shutdown(&mut self, events: &mut mpsc::UnboundedReceiver<CoreEvent>) {
        // Readiness fails immediately so load balancers can move traffic, but the listener
        // stays reachable for drain_delay_ms, mirroring stop() in src/bun/runtime.ts.
        self.start_leaving();
        let grace_ms = self.config.drain_ms as u64;
        if grace_ms > 0 && self.config.drain_delay_ms > 0 {
            let deadline = self.clock.now_ms() + self.config.drain_delay_ms as u64;
            self.pump_until(events, deadline).await;
            self.release_listeners(events).await;
        }
        self.begin_drain();
        let deadline = self.clock.now_ms() + grace_ms;
        while self.busy() && self.clock.now_ms() < deadline {
            let now = self.clock.now_ms();
            let target = std::cmp::min(deadline, now + 100);
            self.pump_until(events, target).await;
        }
        let ids: Vec<ConnectionId> = self.connections.keys().copied().collect();
        for id in ids {
            self.close_connection(id, CloseReason::RelayUnavailable, None);
            self.forget(id);
        }
        log_json(
            "runtime_stopped",
            serde_json::Map::from_iter([
                (
                    "acceptedConnections".into(),
                    json!(self.accepted_connections),
                ),
                (
                    "rejectedConnections".into(),
                    json!(self.rejected_connections),
                ),
                ("protocolErrors".into(), json!(self.protocol_errors)),
                ("rateRejections".into(), json!(self.rate_rejections)),
                ("grantRejections".into(), json!(self.grant_rejections)),
                ("sessionsCreated".into(), json!(self.sessions_created)),
                ("sessionsClosed".into(), json!(self.sessions_closed)),
                ("receivedBytes".into(), json!(self.received_bytes)),
                ("sentBinaryBytes".into(), json!(self.sent_binary_bytes)),
            ]),
        );
    }

    /// Keep serving events (and therefore ticks, upgrades and data) until a monotonic deadline.
    async fn pump_until(&mut self, events: &mut mpsc::UnboundedReceiver<CoreEvent>, until_ms: u64) {
        loop {
            let now = self.clock.now_ms();
            if now >= until_ms {
                break;
            }
            let wait = std::cmp::min(100, until_ms - now);
            tokio::select! {
                maybe = events.recv() => match maybe {
                    None => break,
                    Some(CoreEvent::Shutdown) => {}
                    Some(event) => self.handle(event),
                },
                _ = tokio::time::sleep(Duration::from_millis(wait)) => {}
            }
        }
    }

    /// Close desktop listeners in batches at half the accepted upgrade rate, so clients
    /// reconnecting to the remaining replicas do not trip their connection limit.
    async fn release_listeners(&mut self, events: &mut mpsc::UnboundedReceiver<CoreEvent>) {
        let interval_ms = 100u64;
        let batch = std::cmp::max(
            1,
            ((self.config.connections_per_second as u64 * interval_ms) / 2000) as usize,
        );
        loop {
            let listeners: Vec<ConnectionId> = self
                .connections
                .iter()
                .filter_map(|(id, conn)| {
                    matches!(conn.state, ConnState::Listener { .. }).then_some(*id)
                })
                .collect();
            for id in listeners.iter().take(batch) {
                self.close_connection(*id, CloseReason::RelayUnavailable, None);
            }
            if listeners.len() <= batch {
                break;
            }
            let until = self.clock.now_ms() + interval_ms;
            self.pump_until(events, until).await;
        }
    }

    fn handle(&mut self, event: CoreEvent) {
        let now = self.clock.now_ms();
        match event {
            CoreEvent::UpgradeRequest {
                outbound,
                offered,
                reply,
            } => {
                self.handle_upgrade_request(now, outbound, offered, reply);
            }
            CoreEvent::ConnectionFailed { conn_id } => {
                self.forget(conn_id);
            }
            CoreEvent::SocketReady {
                conn_id,
                reader_abort,
                writer_abort,
            } => {
                if let Some(conn) = self.connections.get_mut(&conn_id) {
                    conn.reader_abort = Some(reader_abort);
                    conn.writer_abort = Some(writer_abort);
                } else {
                    // The connection was forgotten before its socket tasks registered
                    // (for example during shutdown); do not leak them.
                    reader_abort.abort();
                    writer_abort.abort();
                }
            }
            CoreEvent::Inbound {
                conn_id,
                message,
                _permits,
            } => self.handle_inbound(conn_id, message, now),
            CoreEvent::ConnClosed { conn_id, remote } => match remote {
                RemoteClose::Code(code) => {
                    self.log_connection(conn_id, "socket_closed", Some(json!({ "code": code })));
                    self.close_connection(conn_id, CloseReason::RelayUnavailable, None);
                    // Let the writer flush the close reply; the tick forgets the connection
                    // after close_grace_ms and aborts both socket tasks.
                }
                RemoteClose::Error => {
                    self.log_connection(conn_id, "socket_error", None);
                    self.close_connection(conn_id, CloseReason::RelayUnavailable, None);
                }
            },
            CoreEvent::CloseConnection { conn_id, reason } => {
                self.close_connection(conn_id, reason, None);
            }
            CoreEvent::SessionClosed { session_id, reason } => {
                self.session_closed(&session_id, reason);
            }
            CoreEvent::Tick => self.tick(now),
            CoreEvent::Shutdown => {}
        }
    }

    fn handle_upgrade_request(
        &mut self,
        now: u64,
        outbound: OutboundHandle,
        offered: OfferedSubprotocols,
        reply: oneshot::Sender<UpgradeDecision>,
    ) {
        if self.unavailable() {
            self.rejected_connections += 1;
            log_rejection(
                503,
                if self.draining {
                    "draining"
                } else {
                    "capacity"
                },
            );
            let _ = reply.send(UpgradeDecision::Reject {
                status: 503,
                body: "Relay unavailable",
            });
            return;
        }
        // Spend the upgrade budget before signature work so floods of bad grants stay bounded.
        if !self.upgrades.take(1.0, now) {
            self.rejected_connections += 1;
            log_rejection(429, "rate_limit");
            let _ = reply.send(UpgradeDecision::Reject {
                status: 429,
                body: "Connection rate exceeded",
            });
            return;
        }
        // Grants use Unix-epoch seconds; `now` above is monotonic milliseconds for
        // deadlines and rate budgets and must never be compared to `exp`/`nbf`.
        if let Some(verifier) = &self.access_grant
            && let Some(rejection) = verifier.verify(offered.grant.as_deref(), unix_ms())
        {
            self.grant_rejections += 1;
            log_rejection_cause(401, "grant_rejected", Some(rejection.as_str()));
            let _ = reply.send(UpgradeDecision::Reject {
                status: 401,
                body: "Access grant rejected",
            });
            return;
        }
        // Recheck after grant verification: draining or capacity may have changed meanwhile.
        if self.unavailable() {
            self.rejected_connections += 1;
            log_rejection(
                503,
                if self.draining {
                    "draining"
                } else {
                    "capacity"
                },
            );
            let _ = reply.send(UpgradeDecision::Reject {
                status: 503,
                body: "Relay unavailable",
            });
            return;
        }
        let conn_id = self.next_connection_id;
        self.next_connection_id += 1;
        self.connections.insert(
            conn_id,
            ConnMeta {
                started_at_ms: now,
                state: ConnState::New,
                deadline_ms: now + self.config.handshake_ms as u64,
                frames: RateBudget::new(self.config.frames_per_second as f64, now),
                bytes: RateBudget::new(self.config.bytes_per_second as f64, now),
                probe: None,
                last_activity_ms: now,
                last_ping_ms: now,
                reader_abort: None,
                writer_abort: None,
                outbound,
            },
        );
        self.accepted_connections += 1;
        let _ = reply.send(UpgradeDecision::Accept {
            conn_id,
            select_relay: offered.relay,
        });
    }

    fn unavailable(&self) -> bool {
        self.draining || self.connections.len() >= self.config.max_connections as usize
    }

    fn handle_inbound(&mut self, conn_id: ConnectionId, message: InboundMessage, now: u64) {
        let size = match &message {
            InboundMessage::Text(text) => text.len() as u64,
            InboundMessage::Binary(bytes) => bytes.len() as u64,
            InboundMessage::Pong => 0,
        };
        {
            let conn = match self.connections.get_mut(&conn_id) {
                None => return,
                Some(conn) => conn,
            };
            if matches!(conn.state, ConnState::Closing) {
                return;
            }
            conn.last_activity_ms = now;
            if !conn.frames.take(1.0, now)
                || !self.incoming_frames.take(1.0, now)
                || !conn.bytes.take(size as f64, now)
                || !self.incoming_bytes.take(size as f64, now)
            {
                self.rate_rejections += 1;
                self.close_connection(conn_id, CloseReason::ResourceExhausted, None);
                return;
            }
        }
        self.received_bytes += size;
        match message {
            InboundMessage::Pong => {}
            InboundMessage::Binary(bytes) => self.handle_binary(conn_id, bytes, now),
            InboundMessage::Text(text) => self.handle_text(conn_id, text.as_str(), now),
        }
    }

    fn handle_binary(&mut self, conn_id: ConnectionId, bytes: Bytes, now: u64) {
        let state = match self.connections.get(&conn_id) {
            None => return,
            Some(conn) => conn.state.clone(),
        };
        match state {
            ConnState::Data { session_id, role } => {
                let result = if let Some(record) = self.sessions.get_mut(&session_id) {
                    record.session.receive_bytes(role, bytes, now)
                } else {
                    Err(RelayProtocolError::new("Missing session"))
                };
                if result.is_err() {
                    self.protocol_error(conn_id);
                }
            }
            ConnState::Closing => {}
            _ => self.protocol_error(conn_id),
        }
    }

    fn handle_text(&mut self, conn_id: ConnectionId, text: &str, now: u64) {
        enum TextCtx {
            Missing,
            Closing,
            New,
            Routing,
            Listener {
                target_id: String,
                probe: Option<(String, u64)>,
            },
            Data {
                session_id: String,
                role: RelayRole,
            },
        }
        let ctx = match self.connections.get(&conn_id) {
            None => TextCtx::Missing,
            Some(conn) => match &conn.state {
                ConnState::Closing => TextCtx::Closing,
                ConnState::New => TextCtx::New,
                ConnState::Routing => TextCtx::Routing,
                ConnState::Listener { target_id } => TextCtx::Listener {
                    target_id: target_id.clone(),
                    probe: conn
                        .probe
                        .as_ref()
                        .map(|probe| (probe.nonce.clone(), probe.deadline_ms)),
                },
                ConnState::Data { session_id, role } => TextCtx::Data {
                    session_id: session_id.clone(),
                    role: *role,
                },
            },
        };
        match &ctx {
            TextCtx::Missing | TextCtx::Closing => return,
            TextCtx::Listener { probe, .. } => {
                if let Some((nonce, deadline)) = probe {
                    if now >= *deadline {
                        self.close_connection(conn_id, CloseReason::Stalled, None);
                        return;
                    }
                    if let Ok(Some(receipt)) = parse_relay_probe(text) {
                        if receipt.probe_type != ProbeType::ProbeAck || receipt.nonce != *nonce {
                            self.protocol_error(conn_id);
                            return;
                        }
                        if let Some(conn) = self.connections.get_mut(&conn_id) {
                            conn.probe = None;
                        }
                        return;
                    }
                }
            }
            TextCtx::New | TextCtx::Routing | TextCtx::Data { .. } => {}
        }
        let control = match parse_client_control(text) {
            Ok(control) => control,
            Err(_) => {
                self.protocol_error(conn_id);
                return;
            }
        };
        match ctx {
            TextCtx::New => {
                let expired = self
                    .connections
                    .get(&conn_id)
                    .is_some_and(|conn| now >= conn.deadline_ms);
                if expired || self.draining {
                    self.close_connection(conn_id, CloseReason::Cancelled, None);
                    return;
                }
                // Cluster routing is a later phase; a single replica always admits locally.
                self.admit(conn_id, control, now);
            }
            TextCtx::Listener { target_id, .. } => match control {
                ClientControl::Cancel { session_id } => {
                    let present = self.sessions.contains_key(&session_id);
                    if !present {
                        return;
                    }
                    let belongs = self
                        .sessions
                        .get(&session_id)
                        .is_some_and(|record| record.target_id == target_id);
                    if !belongs {
                        self.protocol_error(conn_id);
                        return;
                    }
                    if let Some(record) = self.sessions.get_mut(&session_id) {
                        record.session.close(CloseReason::Cancelled);
                    }
                }
                _ => self.protocol_error(conn_id),
            },
            TextCtx::Data {
                session_id, role, ..
            } => match control {
                ClientControl::Start {
                    session_id: control_session,
                    owner_epoch,
                } => {
                    let valid = self.sessions.get(&session_id).is_some_and(|record| {
                        record.session.selection().session_id == control_session
                            && owner_epoch == self.owner_epoch
                    });
                    if !valid {
                        self.protocol_error(conn_id);
                        return;
                    }
                    if let Some(record) = self.sessions.get_mut(&session_id)
                        && record.session.start(role, now).is_err()
                    {
                        self.protocol_error(conn_id);
                    }
                }
                _ => self.protocol_error(conn_id),
            },
            TextCtx::Routing => self.protocol_error(conn_id),
            // Unreachable: the probe pre-pass above already returned for these states.
            TextCtx::Missing | TextCtx::Closing => {}
        }
    }

    fn admit(&mut self, conn_id: ConnectionId, control: ClientControl, now: u64) {
        match control {
            ClientControl::Listen { host_key } => {
                let id = target_id_of(&host_key);
                let existing_listener = self.targets.get(&id).and_then(|target| target.listener);
                if let Some(listener_id) = existing_listener {
                    self.probe_listener(listener_id, now);
                    self.log_connection(
                        conn_id,
                        "listener_rejected",
                        Some(json!({ "reason": "TARGET_BUSY" })),
                    );
                    self.close_connection(
                        conn_id,
                        CloseReason::ResourceExhausted,
                        Some("TARGET_BUSY"),
                    );
                    return;
                }
                if !self.targets.contains_key(&id)
                    && self.targets.len() >= self.config.max_targets as usize
                {
                    self.close_connection(conn_id, CloseReason::ResourceExhausted, None);
                    return;
                }
                let target = self
                    .targets
                    .entry(id.clone())
                    .or_insert_with(|| TargetMeta {
                        listener: None,
                        sessions: HashSet::new(),
                    });
                target.listener = Some(conn_id);
                if let Some(conn) = self.connections.get_mut(&conn_id) {
                    conn.state = ConnState::Listener {
                        target_id: id.clone(),
                    };
                }
                self.log_connection(conn_id, "listener_admitted", None);
                let control = ServerControl::Listening {
                    target_id: id,
                    owner_epoch: self.owner_epoch.clone(),
                };
                let _ = self.send_text(conn_id, control.to_json());
            }
            ClientControl::Connect { target_id } => {
                let (has_listener, target_sessions) = match self.targets.get(&target_id) {
                    Some(target) => (target.listener.is_some(), target.sessions.len()),
                    None => (false, 0),
                };
                if !has_listener {
                    self.close_connection(
                        conn_id,
                        CloseReason::RelayUnavailable,
                        Some("TARGET_OFFLINE"),
                    );
                    return;
                }
                if self.sessions.len() >= self.config.max_sessions as usize
                    || target_sessions >= self.config.max_sessions_per_target as usize
                {
                    self.close_connection(conn_id, CloseReason::ResourceExhausted, None);
                    return;
                }
                let session_id = random_hex(16);
                let ticket = random_hex(32);
                let selection = RelaySelection {
                    session_id: session_id.clone(),
                    owner_epoch: self.owner_epoch.clone(),
                    limits: self.config.limits,
                };
                let outbound = match self.connections.get(&conn_id) {
                    Some(conn) => conn.outbound.clone(),
                    None => return,
                };
                let app_peer = Arc::new(ConnectionPeerImpl {
                    conn_id,
                    outbound,
                    event_tx: self.event_tx.clone(),
                });
                let event_tx = self.event_tx.clone();
                let close_session_id = session_id.clone();
                let session = RelaySession::new(
                    selection.clone(),
                    now + self.config.rendezvous_ms as u64,
                    app_peer,
                    self.config.stall_ms as u64,
                    Arc::new(move |reason| {
                        let _ = event_tx.send(CoreEvent::SessionClosed {
                            session_id: close_session_id.clone(),
                            reason,
                        });
                    }),
                );
                if let Some(target) = self.targets.get_mut(&target_id) {
                    target.sessions.insert(session_id.clone());
                }
                self.sessions.insert(
                    session_id.clone(),
                    SessionRecord {
                        target_id: target_id.clone(),
                        session,
                        ticket: Some(ticket.clone()),
                    },
                );
                self.sessions_created += 1;
                if let Some(conn) = self.connections.get_mut(&conn_id) {
                    conn.state = ConnState::Data {
                        session_id: session_id.clone(),
                        role: RelayRole::App,
                    };
                }
                self.log_connection(conn_id, "session_offered", None);
                let pending = ServerControl::Pending {
                    selection: selection.clone(),
                    expires_in_ms: self.config.rendezvous_ms as u64,
                };
                if !self.send_text(conn_id, pending.to_json()) {
                    return;
                }
                let listener_id = self
                    .targets
                    .get(&target_id)
                    .and_then(|target| target.listener);
                if let Some(listener_id) = listener_id {
                    let offer = ServerControl::Offer {
                        selection,
                        ticket,
                        expires_in_ms: self.config.rendezvous_ms as u64,
                    };
                    let _ = self.send_text(listener_id, offer.to_json());
                }
            }
            ClientControl::Attach {
                session_id,
                owner_epoch,
                ticket,
            } => {
                if owner_epoch != self.owner_epoch {
                    self.close_connection(
                        conn_id,
                        CloseReason::ProtocolError,
                        Some("INVALID_TICKET"),
                    );
                    return;
                }
                let ticket_valid = self.sessions.get(&session_id).is_some_and(|record| {
                    record.session.state() == SessionState::Waiting
                        && now < record.session.expires_at_ms()
                        && record.ticket.as_deref().is_some_and(|saved| {
                            constant_time_eq(saved.as_bytes(), ticket.as_bytes())
                        })
                });
                if !ticket_valid {
                    self.close_connection(
                        conn_id,
                        CloseReason::ProtocolError,
                        Some("INVALID_TICKET"),
                    );
                    return;
                }
                // Consume the ticket atomically before accepting this role.
                if let Some(record) = self.sessions.get_mut(&session_id) {
                    record.ticket = None;
                }
                let outbound = match self.connections.get(&conn_id) {
                    Some(conn) => conn.outbound.clone(),
                    None => return,
                };
                let desktop_peer = Arc::new(ConnectionPeerImpl {
                    conn_id,
                    outbound,
                    event_tx: self.event_tx.clone(),
                });
                let attached = if let Some(record) = self.sessions.get_mut(&session_id) {
                    record.session.attach(desktop_peer, now).is_ok()
                } else {
                    false
                };
                if !attached {
                    self.protocol_error(conn_id);
                    return;
                }
                let (selection, expires_at) = match self.sessions.get(&session_id) {
                    Some(record) => (
                        record.session.selection().clone(),
                        record.session.expires_at_ms(),
                    ),
                    None => return,
                };
                if let Some(conn) = self.connections.get_mut(&conn_id) {
                    conn.state = ConnState::Data {
                        session_id: session_id.clone(),
                        role: RelayRole::Desktop,
                    };
                }
                self.log_connection(conn_id, "session_attached", None);
                let expires_in_ms = std::cmp::max(1, expires_at.saturating_sub(now));
                let pending = ServerControl::Pending {
                    selection,
                    expires_in_ms,
                };
                let _ = self.send_text(conn_id, pending.to_json());
            }
            ClientControl::Start { .. } | ClientControl::Cancel { .. } => {
                self.protocol_error(conn_id);
            }
        }
    }

    fn probe_listener(&mut self, listener_id: ConnectionId, now: u64) {
        let needs_probe = match self.connections.get(&listener_id) {
            Some(conn) => matches!(conn.state, ConnState::Listener { .. }) && conn.probe.is_none(),
            None => false,
        };
        if !needs_probe {
            return;
        }
        let nonce = random_hex(16);
        let deadline = now + self.config.stall_ms as u64;
        if let Some(conn) = self.connections.get_mut(&listener_id) {
            conn.probe = Some(ProbeState {
                nonce: nonce.clone(),
                deadline_ms: deadline,
            });
        }
        let probe = json!({ "v": 1u8, "type": "probe", "nonce": nonce }).to_string();
        let _ = self.send_text(listener_id, probe);
    }

    fn session_closed(&mut self, session_id: &str, reason: CloseReason) {
        let target_id = match self.sessions.remove(session_id) {
            None => return,
            Some(record) => record.target_id,
        };
        self.sessions_closed += 1;
        if let Some(target) = self.targets.get_mut(&target_id) {
            target.sessions.remove(session_id);
        }
        let listener_id = self
            .targets
            .get(&target_id)
            .and_then(|target| target.listener);
        if let Some(listener_id) = listener_id {
            let control = ServerControl::SessionClosed {
                session_id: session_id.to_string(),
                reason,
            };
            let _ = self.send_text(listener_id, control.to_json());
        }
        self.drop_target(&target_id);
    }

    fn drop_target(&mut self, target_id: &str) {
        if self
            .targets
            .get(target_id)
            .is_some_and(|target| target.listener.is_none() && target.sessions.is_empty())
        {
            self.targets.remove(target_id);
        }
    }

    fn close_connection(
        &mut self,
        conn_id: ConnectionId,
        reason: CloseReason,
        detail: Option<&str>,
    ) {
        let now = self.clock.now_ms();
        enum Prev {
            Other,
            Listener { target_id: String },
            Data { session_id: String },
        }
        let prev = match self.connections.get(&conn_id) {
            None => return,
            Some(conn) => match &conn.state {
                ConnState::Closing => return,
                ConnState::Listener { target_id } => Prev::Listener {
                    target_id: target_id.clone(),
                },
                ConnState::Data { session_id, .. } => Prev::Data {
                    session_id: session_id.clone(),
                },
                _ => Prev::Other,
            },
        };
        let detail_text = detail.unwrap_or(reason.as_str()).to_string();
        self.log_connection(
            conn_id,
            "socket_closing",
            Some(json!({ "reason": reason.as_str(), "detail": detail_text.clone() })),
        );
        if let Some(conn) = self.connections.get_mut(&conn_id) {
            conn.state = ConnState::Closing;
            conn.deadline_ms = now + self.config.close_grace_ms as u64;
        }
        match prev {
            Prev::Data { session_id } => {
                if let Some(record) = self.sessions.get_mut(&session_id) {
                    record.session.close(reason);
                }
            }
            Prev::Listener { target_id } => {
                if let Some(target) = self.targets.get_mut(&target_id) {
                    if target.listener == Some(conn_id) {
                        target.listener = None;
                    }
                    // Already-ready streams survive loss of the rendezvous listener;
                    // only incomplete offers end.
                    let waiting: Vec<String> = target
                        .sessions
                        .iter()
                        .filter(|session_id| {
                            self.sessions.get(*session_id).is_some_and(|record| {
                                record.session.state() == SessionState::Waiting
                            })
                        })
                        .cloned()
                        .collect();
                    for session_id in waiting {
                        if let Some(record) = self.sessions.get_mut(&session_id)
                            && record.session.state() == SessionState::Waiting
                        {
                            record.session.close(CloseReason::RelayUnavailable);
                        }
                    }
                }
                self.drop_target(&target_id);
            }
            Prev::Other => {}
        }
        if let Some(conn) = self.connections.get(&conn_id) {
            // The watch channel also works if the writer task has not started yet, and
            // takes priority over any queued DATA so close frames cannot be stuck behind
            // a full data queue.
            conn.outbound
                .request_close(reason.websocket_code(), detail_text);
        }
    }

    fn forget(&mut self, conn_id: ConnectionId) {
        if let Some(conn) = self.connections.remove(&conn_id) {
            // Cancel both socket tasks so a blocked write cannot keep a forgotten
            // connection, its buffers or its file descriptor alive.
            if let Some(abort) = conn.reader_abort {
                abort.abort();
            }
            if let Some(abort) = conn.writer_abort {
                abort.abort();
            }
        }
    }

    fn protocol_error(&mut self, conn_id: ConnectionId) {
        self.protocol_errors += 1;
        self.close_connection(conn_id, CloseReason::ProtocolError, None);
    }

    fn send_text(&mut self, conn_id: ConnectionId, text: String) -> bool {
        let outbound = match self.connections.get(&conn_id) {
            Some(conn) => conn.outbound.clone(),
            None => return false,
        };
        if outbound.try_send(OutboundCommand::Send(PeerData::Text(text))) {
            true
        } else {
            self.close_connection(conn_id, CloseReason::ResourceExhausted, None);
            false
        }
    }

    fn tick(&mut self, now: u64) {
        let mut to_forget = Vec::new();
        let mut to_close: Vec<(ConnectionId, CloseReason)> = Vec::new();
        let mut to_ping: Vec<ConnectionId> = Vec::new();
        for (id, conn) in &self.connections {
            match &conn.state {
                ConnState::Closing => {
                    if now >= conn.deadline_ms {
                        to_forget.push(*id);
                    }
                    continue;
                }
                ConnState::New | ConnState::Routing => {
                    if now >= conn.deadline_ms {
                        to_close.push((*id, CloseReason::Cancelled));
                    }
                    continue;
                }
                ConnState::Listener { .. } => {
                    if let Some(probe) = &conn.probe
                        && now >= probe.deadline_ms
                    {
                        to_close.push((*id, CloseReason::Stalled));
                        continue;
                    }
                }
                ConnState::Data { .. } => {}
            }
            // Bun's idleTimeout(120s)/sendPings keep idle-but-alive sockets open through
            // Pong traffic; sockets that stop answering Pings are closed here.
            if now.saturating_sub(conn.last_activity_ms) >= IDLE_TIMEOUT_MS {
                to_close.push((*id, CloseReason::Stalled));
            } else if now.saturating_sub(conn.last_activity_ms) >= HEARTBEAT_INTERVAL_MS
                && now.saturating_sub(conn.last_ping_ms) >= HEARTBEAT_INTERVAL_MS
            {
                to_ping.push(*id);
            }
        }
        for id in to_forget {
            self.forget(id);
        }
        for (id, reason) in to_close {
            self.close_connection(id, reason, None);
        }
        for id in to_ping {
            if let Some(conn) = self.connections.get_mut(&id) {
                conn.last_ping_ms = now;
            }
            let outbound = self.connections.get(&id).map(|conn| conn.outbound.clone());
            if let Some(outbound) = outbound {
                let _ =
                    outbound.try_send_control(OutboundCommand::Ping(random_hex(8).into_bytes()));
            }
        }
        let session_ids: Vec<String> = self.sessions.keys().cloned().collect();
        for session_id in session_ids {
            if let Some(record) = self.sessions.get_mut(&session_id) {
                record.session.tick(now);
            }
        }
    }

    /// Readiness fails immediately; the listener keeps serving until `begin_drain`.
    fn start_leaving(&mut self) {
        if !self.leaving_flag {
            self.leaving_flag = true;
            self.leaving.store(true, Ordering::Relaxed);
        }
    }

    fn begin_drain(&mut self) {
        if self.draining {
            return;
        }
        self.start_leaving();
        self.draining = true;
        let to_close: Vec<ConnectionId> = self
            .connections
            .iter()
            .filter(|(_, conn)| match &conn.state {
                ConnState::Data { session_id, .. } => self
                    .sessions
                    .get(session_id)
                    .is_none_or(|record| record.session.state() != SessionState::Ready),
                ConnState::Closing => false,
                _ => true,
            })
            .map(|(id, _)| *id)
            .collect();
        for id in to_close {
            self.close_connection(id, CloseReason::RelayUnavailable, None);
        }
    }

    fn busy(&self) -> bool {
        !self.sessions.is_empty()
    }

    fn log_connection(&mut self, conn_id: ConnectionId, event: &str, extra: Option<Value>) {
        let (phase, session_id, role, elapsed_ms) = match self.connections.get(&conn_id) {
            None => ("gone", Value::Null, Value::Null, 0),
            Some(conn) => {
                let phase = match &conn.state {
                    ConnState::New => "new",
                    ConnState::Listener { .. } => "listener",
                    ConnState::Data { .. } => "data",
                    ConnState::Routing => "routing",
                    ConnState::Closing => "closing",
                };
                let session_id = match &conn.state {
                    ConnState::Data { session_id, .. } => json!(session_id),
                    _ => Value::Null,
                };
                let role = match &conn.state {
                    ConnState::Data { role, .. } => json!(role.as_str()),
                    _ => Value::Null,
                };
                (
                    phase,
                    session_id,
                    role,
                    self.clock.now_ms().saturating_sub(conn.started_at_ms),
                )
            }
        };
        let mut fields = serde_json::Map::from_iter([
            ("connectionId".into(), json!(conn_id)),
            ("phase".into(), json!(phase)),
            ("sessionId".into(), session_id),
            ("role".into(), role),
            ("elapsedMs".into(), json!(elapsed_ms)),
        ]);
        if let Some(Value::Object(object)) = extra {
            for (key, value) in object {
                fields.insert(key, value);
            }
        }
        log_json(event, fields);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_budget_enforces_limits_and_releases() {
        let budget = ByteBudget::new(100);
        assert!(budget.try_reserve(60));
        assert_eq!(budget.used(), 60);
        assert!(!budget.try_reserve(50));
        assert!(budget.try_reserve(40));
        assert_eq!(budget.used(), 100);
        budget.release(60);
        assert_eq!(budget.used(), 40);
        assert!(budget.try_reserve(60));
    }

    #[tokio::test]
    async fn outbound_handle_charges_both_budgets_and_releases_on_drop() {
        let total = Arc::new(ByteBudget::new(1_000));
        let per_connection = Arc::new(ByteBudget::new(100));
        let (tx, mut rx) = mpsc::channel::<OutboundEnvelope>(8);
        let (close, _close_rx) = watch::channel::<Option<(u16, String)>>(None);
        let handle = OutboundHandle::new(tx, close, per_connection.clone(), total.clone());

        let first = PeerData::Binary(vec![0u8; 50].into()); // 50 bytes + 10 framing overhead
        assert!(handle.try_send(OutboundCommand::Send(first)));
        assert_eq!(per_connection.used(), 60);
        assert_eq!(total.used(), 60);

        // 41 bytes + 10 overhead would exceed the 100-byte per-connection budget.
        let too_big = PeerData::Binary(vec![0u8; 41].into());
        assert!(!handle.try_send(OutboundCommand::Send(too_big)));
        assert_eq!(per_connection.used(), 60);
        assert_eq!(total.used(), 60);

        // Dropping the queued envelope (writer finished with it) releases both budgets.
        let envelope = rx.recv().await.unwrap();
        drop(envelope);
        assert_eq!(per_connection.used(), 0);
        assert_eq!(total.used(), 0);

        handle.request_close(1000, "NORMAL".to_string());
        assert!(!handle.try_send(OutboundCommand::Send(PeerData::Text("x".to_string()))));
    }

    #[tokio::test]
    async fn outbound_handle_enforces_the_global_budget_across_connections() {
        let total = Arc::new(ByteBudget::new(100));
        let (tx1, rx1) = mpsc::channel::<OutboundEnvelope>(4);
        let (close1, _close_rx1) = watch::channel::<Option<(u16, String)>>(None);
        let first = OutboundHandle::new(tx1, close1, Arc::new(ByteBudget::new(100)), total.clone());
        let (tx2, rx2) = mpsc::channel::<OutboundEnvelope>(4);
        let (close2, _close_rx2) = watch::channel::<Option<(u16, String)>>(None);
        let second =
            OutboundHandle::new(tx2, close2, Arc::new(ByteBudget::new(100)), total.clone());

        // 60 bytes + 10 overhead leaves only 30 of the 100-byte global budget.
        assert!(first.try_send(OutboundCommand::Send(PeerData::Binary(
            vec![0u8; 60].into()
        ))));
        assert_eq!(total.used(), 70);
        // 40 bytes + 10 overhead > 30 remaining, even though this connection is empty.
        assert!(!second.try_send(OutboundCommand::Send(PeerData::Binary(
            vec![0u8; 40].into()
        ))));
        assert_eq!(total.used(), 70);

        // Dropping the receivers drops the queued envelopes and releases the reservations.
        drop(rx1);
        drop(rx2);
        assert_eq!(total.used(), 0);
    }
}
