//! HTTP/2 *server* role: accept a connection and serve multiplexed request streams.
//!
//! The connection layer ([`crate::connection`]) owns framing, `SETTINGS`, `PING`, `GOAWAY` and
//! HPACK. This module owns the three things that are the server's alone:
//!
//! 1. **The stream table** — which peer-originated streams are open, cancelled or refused. A server
//!    that could not answer "is stream 7 still live" would either accept `DATA` for a closed stream
//!    (a protocol error, §5.1) or lose the state per-stream flow control needs.
//! 2. **The receive window** — credit is replenished as the *handler* consumes bytes, so a peer can
//!    never have more than the advertised window in flight. Memory is bounded by a number the peer
//!    was told, not by trust.
//! 3. **The response direction** — one `HEADERS`, then zero or more `DATA` frames; `END_STREAM` is
//!    the only terminator there is, and unlike HTTP/1.1 there is no chunked encoding to get wrong.
//!
//! # Concurrency model: one writer, many producers
//!
//! One task owns the connection and its write half. Handlers run as *separate* tasks, but they never
//! touch the socket: a handler returns a head and, for a streamed response, hands back a channel of
//! chunks. The session writes every frame.
//!
//! That is not a stylistic preference. HTTP/2 frames from different streams must interleave at
//! *frame* granularity; two tasks writing to one socket would interleave at *byte* granularity —
//! producing a frame whose header belongs to stream 3 and whose payload is the tail of stream 5's
//! header block. Single writer, always.
//!
//! # Why the loop wakes on two things, not one
//!
//! A session that only awaited the socket would sit in `read_frame` while a handler finished, which
//! is the difference between a server and a deadlock: the client is waiting for a response that is
//! already computed. The session polls task handles, consumption receipts,
//! response channels and the socket together. A blocked stream retains one
//! pending response chunk and stops pulling from its producer.
//!
//! # What the server will not do
//!
//! - **No push.** `PUSH_PROMISE` is never sent and `ENABLE_PUSH=0` is advertised: a pushed resource
//!   is a cache hint no handler here can opt into.
//! - **No `h2c` upgrade.** A plaintext connection is prior-knowledge HTTP/2 or HTTP/1.1, decided by
//!   the first bytes. An in-place upgrade is a smuggling surface and a second parser on one socket.
//! - **No priority scheduling.** `PRIORITY` frames are accepted and ignored (§5.3.1 permits it); a
//!   scheduler is policy and this is a transport.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use crate::connection::{CLIENT_PREFACE, H2Connection, LocalSettings, error_code};
use crate::error::H2Error;
use crate::frame::Frame;

const MAX_RECENTLY_RESET: usize = 1024;

fn protocol_error_code(error: &H2Error) -> u32 {
    match error {
        H2Error::Hpack(_) => error_code::COMPRESSION_ERROR,
        H2Error::FrameSize(_) => error_code::FRAME_SIZE_ERROR,
        _ => error_code::PROTOCOL_ERROR,
    }
}

/// The bounds and advertised values one HTTP/2 session uses.
///
/// Passed by value so the role holds no policy: an orchestrator that wants different limits builds
/// a different config, and the numbers it sets are the numbers the peer is *told*.
#[derive(Debug, Clone)]
pub struct ServerSessionConfig {
    /// The SETTINGS to advertise, in wire order.
    pub settings: Vec<(u16, u32)>,
    /// The local bounds those settings reflect (frame size, window, table size).
    pub local: LocalSettings,
    /// Connection-level receive window to advertise.
    pub connection_window: u32,
    /// Per-stream channel slots. Further chunks coalesce within the
    /// uncredited receive window until the application consumes a slot.
    pub body_channel_capacity: usize,
    /// Lifetime request admission limit, independent of concurrent streams.
    pub max_requests: u32,
    /// Bound on any single frame write.
    ///
    /// The slow-*read* defence: a peer that opens its receive window one byte at a time must not hold
    /// a stream slot for the length of a handler timeout. Each frame write gets this long, which bounds
    /// a stalled peer without punishing a slow link.
    pub write_timeout: std::time::Duration,
    /// Bound on the connection preface and the peer's initial `SETTINGS`.
    ///
    /// A peer that opens a connection and stops must not hold an admission permit for
    /// the life of the process. This is the HTTP/2 counterpart of the HTTP/1.1 head
    /// bound.
    pub handshake_timeout: std::time::Duration,
    /// Bound on a connection with no open streams waiting for the next `HEADERS`.
    ///
    /// Keep-alive is not a promise of indefinite occupancy. A stream that is running
    /// (including a long streaming response) is not idle and is not cut by this bound.
    pub idle_timeout: std::time::Duration,
}

impl Default for ServerSessionConfig {
    fn default() -> Self {
        Self::for_ingress()
    }
}

impl ServerSessionConfig {
    /// Production defaults matching [`LocalSettings::for_ingress`].
    pub fn for_ingress() -> Self {
        let local = LocalSettings::for_ingress();
        Self {
            settings: local.parameters(),
            local,
            connection_window: 4 * 1024 * 1024,
            max_requests: u32::MAX,
            body_channel_capacity: 4,
            write_timeout: std::time::Duration::from_secs(30),
            handshake_timeout: std::time::Duration::from_secs(10),
            idle_timeout: std::time::Duration::from_secs(30),
        }
    }

    /// A configuration whose windows are obviously small, for tests that exercise flow control
    /// without moving a megabyte.
    pub fn for_tests() -> Self {
        let local = LocalSettings {
            initial_window_size: 64 * 1024,
            max_concurrent_streams: 8,
            ..LocalSettings::for_ingress()
        };
        Self {
            settings: local.parameters(),
            local,
            connection_window: 65_535,
            max_requests: u32::MAX,
            body_channel_capacity: 2,
            write_timeout: std::time::Duration::from_secs(2),
            handshake_timeout: std::time::Duration::from_secs(2),
            idle_timeout: std::time::Duration::from_secs(2),
        }
    }

    /// Replace local HTTP/2 bounds and recompute wire SETTINGS parameters.
    #[must_use]
    pub fn with_local(mut self, local: LocalSettings) -> Self {
        self.settings = local.parameters();
        self.local = local;
        self
    }

    /// Override explicit wire `SETTINGS` pairs without changing enforcement bounds.
    #[must_use]
    pub fn with_settings(mut self, settings: Vec<(u16, u32)>) -> Self {
        self.settings = settings;
        self
    }

    /// Set the connection-level advertised receive window.
    #[must_use]
    pub const fn with_connection_window(mut self, window: u32) -> Self {
        self.connection_window = window;
        self
    }

    /// Set the per-stream buffered body chunk capacity.
    #[must_use]
    pub const fn with_body_channel_capacity(mut self, cap: usize) -> Self {
        self.body_channel_capacity = cap;
        self
    }

    /// Send GOAWAY after admitting this many requests. At least one is served.
    #[must_use]
    pub fn with_max_requests(mut self, max: u32) -> Self {
        self.max_requests = max.max(1);
        self
    }

    /// Set the single-frame write timeout.
    #[must_use]
    pub const fn with_write_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.write_timeout = timeout;
        self
    }

    /// Set the connection preface and initial `SETTINGS` timeout.
    #[must_use]
    pub const fn with_handshake_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    /// Set the idle connection timeout when no streams are open.
    #[must_use]
    pub const fn with_idle_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.idle_timeout = timeout;
        self
    }
}

/// One request, as the server role hands it to the orchestrator.
#[derive(Debug)]
pub struct H2Request {
    /// The stream this request arrived on. It is the exchange identity a trace records.
    pub stream_id: u32,
    /// HTTP request method.
    pub method: http::Method,
    /// `:path` as bytes; empty for `CONNECT`.
    pub path: Bytes,
    /// `:authority`, or empty when the peer sent none.
    pub authority: String,
    /// `:scheme`, or empty for `CONNECT`.
    pub scheme: String,
    /// The regular headers, with `host` synthesised from `:authority` when the peer sent no `host`
    /// of its own — so a handler reads one field to learn the authority regardless of protocol.
    pub headers: http::HeaderMap,
    /// The request body.
    pub body: H2Body,
}

impl H2Request {
    /// The target in the absolute form an HTTP/1.1 handler would have received behind a proxy.
    ///
    /// A translation, not an interpretation: the path bytes are untouched.
    pub fn absolute_target(&self) -> Bytes {
        if self.scheme.is_empty() || self.authority.is_empty() {
            return self.path.clone();
        }
        let mut out = bytes::BytesMut::with_capacity(
            self.scheme.len() + self.authority.len() + self.path.len() + 3,
        );
        out.extend_from_slice(self.scheme.as_bytes());
        out.extend_from_slice(b"://");
        out.extend_from_slice(self.authority.as_bytes());
        out.extend_from_slice(&self.path);
        out.freeze()
    }
}

/// The request body of one HTTP/2 stream.
///
/// Delivers `DATA` payloads in order and reports the end exactly once. A `DATA` frame that arrives
/// after the handler stopped reading is drained by the session, so the connection's flow-control
/// window never stalls behind an abandoned body.
#[derive(Debug)]
pub struct H2Body {
    rx: mpsc::Receiver<Bytes>,
    ack: Option<mpsc::Sender<u32>>,
    trailers: Option<oneshot::Receiver<http::HeaderMap>>,
    received_at: tokio::time::Instant,
    finished: bool,
    read: u64,
}

impl H2Body {
    fn new(
        rx: mpsc::Receiver<Bytes>,
        ack: mpsc::Sender<u32>,
        trailers: oneshot::Receiver<http::HeaderMap>,
    ) -> Self {
        Self {
            ack: Some(ack),
            trailers: Some(trailers),
            received_at: tokio::time::Instant::now(),
            rx,
            finished: false,
            read: 0,
        }
    }

    /// Take trailing fields once all DATA has been consumed.
    pub fn take_trailers(&mut self) -> Option<http::HeaderMap> {
        if !self.finished {
            return None;
        }
        self.trailers.take()?.try_recv().ok()
    }

    /// When the decoded request was handed to the session, before task scheduling.
    pub fn received_at(&self) -> tokio::time::Instant {
        self.received_at
    }

    /// A body that is already complete, which is the common case for a small request.
    pub fn complete(bytes: Bytes) -> Self {
        let (tx, rx) = mpsc::channel(1);
        if !bytes.is_empty() {
            let _ = tx.try_send(bytes);
        }
        drop(tx);
        Self {
            ack: None,
            trailers: None,
            received_at: tokio::time::Instant::now(),
            rx,
            finished: false,
            read: 0,
        }
    }

    /// A body that never has content.
    pub fn empty() -> Self {
        Self::complete(Bytes::new())
    }

    /// The next chunk, or `None` at the end of the body.
    pub async fn next_chunk(&mut self) -> Option<Bytes> {
        if self.finished {
            return None;
        }
        match self.rx.recv().await {
            Some(chunk) => {
                if let Some(ack) = &self.ack {
                    let _ = ack.try_send(chunk.len() as u32);
                }
                self.read += chunk.len() as u64;
                Some(chunk)
            }
            None => {
                self.finished = true;
                None
            }
        }
    }

    /// Drain the body into one buffer.
    pub async fn read_to_end(&mut self) -> Bytes {
        let mut out = bytes::BytesMut::new();
        while let Some(chunk) = self.next_chunk().await {
            out.extend_from_slice(&chunk);
        }
        out.freeze()
    }

    /// Whether the body has been read to its end.
    pub const fn is_finished(&self) -> bool {
        self.finished
    }

    /// Bytes handed to the handler so far.
    pub const fn bytes_read(&self) -> u64 {
        self.read
    }
}

/// The response a handler produces for one stream.
#[derive(Debug)]
pub struct H2Response {
    /// HTTP status code (`:status`).
    pub status: http::StatusCode,
    /// Response headers.
    pub headers: http::HeaderMap,
    /// The body: bytes for a one-shot answer, a channel for a streamed one.
    pub body: H2ResponseBody,
}

/// How a response body is delivered.
#[derive(Debug)]
pub enum H2ResponseBody {
    /// No body; the head carries `END_STREAM`.
    Empty,
    /// The whole body in memory.
    Bytes(Bytes),
    /// Chunks produced while the response is written. Dropping the sender ends the body.
    Stream(mpsc::Receiver<Bytes>),
    /// A producer must send an explicit None to finish successfully. Closing
    /// without that marker resets this stream, including on producer panic.
    CheckedStream(mpsc::Receiver<Option<Bytes>>),
}

impl H2Response {
    /// Construct a response from status, headers, and body.
    pub fn new(status: http::StatusCode, headers: http::HeaderMap, body: H2ResponseBody) -> Self {
        Self {
            status,
            headers,
            body,
        }
    }

    /// A `200` with the given bytes.
    pub fn ok(body: impl Into<Bytes>) -> Self {
        Self {
            status: http::StatusCode::OK,
            headers: http::HeaderMap::new(),
            body: H2ResponseBody::Bytes(body.into()),
        }
    }

    /// A response with an explicit status and no body.
    pub fn with_status(status: http::StatusCode) -> Self {
        Self {
            status,
            headers: http::HeaderMap::new(),
            body: H2ResponseBody::Empty,
        }
    }

    /// A streaming response: the head is written first, then each chunk as it arrives.
    pub fn stream(status: http::StatusCode, rx: mpsc::Receiver<Bytes>) -> Self {
        Self {
            status,
            headers: http::HeaderMap::new(),
            body: H2ResponseBody::Stream(rx),
        }
    }

    /// Add a header.
    #[must_use]
    pub fn with_header(mut self, name: impl AsRef<str>, value: impl AsRef<str>) -> Self {
        if let (Ok(name), Ok(value)) = (
            http::header::HeaderName::from_bytes(name.as_ref().as_bytes()),
            http::header::HeaderValue::from_str(value.as_ref()),
        ) {
            self.headers.insert(name, value);
        }
        self
    }
}

/// The future an [`H2Handler`] returns.
pub type ResponseFuture<'a> = std::pin::Pin<Box<dyn Future<Output = H2Response> + Send + 'a>>;

/// The application boundary for HTTP/2 ingress.
///
/// One method, object-safe, called once per stream — deliberately the same shape as the HTTP/1.1
/// handler in `netune-server`, so the orchestration above this crate implements both for one
/// application function. A protocol-specific handler trait would force every application to write
/// its routing twice.
pub trait H2Handler: Send + Sync + 'static {
    /// Reserve application capacity before spawning a stream task.
    /// Returning false refuses this stream without running the handler.
    fn try_admit(&self, _request: &H2Request) -> bool {
        true
    }

    /// Answer one request.
    fn handle(&self, request: H2Request) -> ResponseFuture<'_>;
}

/// Why a session ended.
#[derive(Debug)]
pub enum SessionEnd {
    /// The peer closed the connection.
    PeerClosed,
    /// The peer sent `GOAWAY` with this error code.
    PeerGoAway(u32),
    /// A protocol violation ended the connection; `GOAWAY(code)` was sent.
    Protocol(H2Error, u32),
    /// The handshake or an idle connection exceeded its configured bound.
    Timeout,
    /// Shutdown or the request limit ended admission and open streams finished.
    Drained,
}

/// A fact observed on one stream, as the session reports it.
///
/// The events are this crate's own vocabulary rather than `netune-trace`'s because a codec must not
/// depend on the trace model (it is a leaf, ADR-0003). The orchestrator adapts these to `EventKind`
/// and attaches the exchange identity the trace needs — which is exactly the translation that
/// belongs in the crate that owns the recorder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamEvent {
    /// A request head was decoded; `payload` bytes.
    RequestHeadComplete {
        /// Encoded/decoded head size in bytes.
        payload: u32,
    },
    /// `payload` bytes of request body were delivered to the handler.
    RequestBodyChunk {
        /// Chunk payload size in bytes.
        payload: u32,
    },
    /// The request body ended.
    RequestBodyEnd,
    /// The handler returned `status`.
    HandlerEnd {
        /// Numeric HTTP status code returned by the handler.
        status: u16,
    },
    /// The response head was written.
    ResponseHeadSent,
    /// `payload` bytes of response body were written.
    ResponseBodyChunk {
        /// Chunk payload size in bytes.
        payload: u32,
    },
    /// The response ended.
    ResponseEnd {
        /// Total response body bytes written, saturated at u32::MAX.
        payload: u32,
    },
    /// A stream-level failure, classified by `code`.
    Failed {
        /// Raw HTTP/2 error code.
        code: u32,
    },
    /// Session or listener capacity refused this request before dispatch.
    Refused,
}

/// Receives the facts a session observes, tagged with the stream they belong to.
///
/// Implemented by the orchestrator, never by this crate: a session that wrote into a
/// `TraceCollector` itself would need the trace model, and a codec that depends on a trace model
/// is no longer a codec.
pub trait SessionObserver: Send + Sync + std::fmt::Debug {
    /// One fact on `stream_id`.
    fn observed(&self, stream_id: u32, event: StreamEvent);
}

/// An observer that discards everything.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoObserver;

impl SessionObserver for NoObserver {
    fn observed(&self, _stream_id: u32, _event: StreamEvent) {}
}

/// Exactly one ready transition. No body bytes travel through a wake queue.
enum Ready {
    Head(u32, Result<H2Response, tokio::task::JoinError>),
    Data(u32, Bytes),
    Write(u32),
    End(u32),
    Failed(u32),
    Consumed(u32, Option<u32>),
}

/// Serves one HTTP/2 connection.
pub struct ServerSession<H> {
    handler: Arc<H>,
    config: ServerSessionConfig,
    observer: Arc<dyn SessionObserver>,
}

impl<H: H2Handler> ServerSession<H> {
    /// Prepare a session that reports every stream's facts to `observer`.
    pub fn new(
        handler: Arc<H>,
        config: ServerSessionConfig,
        observer: Arc<dyn SessionObserver>,
    ) -> Self {
        Self {
            handler,
            config,
            observer,
        }
    }

    /// Serve the connection until it closes or `shutdown` resolves.
    ///
    /// `preface_already_read` says whether the caller consumed the 24-octet client preface while
    /// deciding this connection was HTTP/2. A TLS connection with ALPN `h2` has not read it (the
    /// bytes are still in the stream); a plaintext prior-knowledge connection usually has, because
    /// that is how the listener recognised it.
    ///
    /// Never returns an error: a fatal protocol condition becomes [`SessionEnd::Protocol`] after a
    /// `GOAWAY` is attempted, so the caller can count it as a connection failure without
    /// distinguishing "we closed" from "they closed".
    pub async fn run<T>(
        self,
        stream: T,
        preface_already_read: bool,
        shutdown: impl Future<Output = ()>,
    ) -> SessionEnd
    where
        T: AsyncRead + AsyncWrite + Unpin,
    {
        let mut connection = match tokio::time::timeout(
            self.config.handshake_timeout,
            H2Connection::server_handshake(
                stream,
                self.config.local.clone(),
                self.config.settings.clone(),
                self.config.connection_window,
            ),
        )
        .await
        {
            Ok(Ok(connection)) => connection,
            Ok(Err(error)) => {
                return SessionEnd::Protocol(error, error_code::INTERNAL_ERROR);
            }
            Err(_) => return SessionEnd::Timeout,
        };

        if !preface_already_read {
            match tokio::time::timeout(
                self.config.handshake_timeout,
                read_client_preface(&mut connection),
            )
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    return SessionEnd::Protocol(error, error_code::PROTOCOL_ERROR);
                }
                Err(_) => return SessionEnd::Timeout,
            }
        }

        connection.set_write_deadline(Some(self.config.write_timeout));
        let mut state = SessionState::new(&self.config);
        tokio::pin!(shutdown);

        loop {
            if let Some(end) = state.step(&mut connection, &self, shutdown.as_mut()).await {
                if let SessionEnd::Protocol(_, code) = &end {
                    let _ = connection.send_goaway(state.highest, *code, b"").await;
                }
                return end;
            }
        }
    }

    /// Report one stream's fact.
    fn mark(&self, stream_id: u32, event: StreamEvent) {
        self.observer.observed(stream_id, event);
    }
}

/// Read the client preface after our own SETTINGS, for a connection recognised some other way than
/// by its first bytes (ALPN).
async fn read_client_preface<T>(connection: &mut H2Connection<T>) -> Result<(), H2Error>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let mut preface = vec![0u8; CLIENT_PREFACE.len()];
    connection.read_preface_bytes(&mut preface).await
}

/// One connection's stream bookkeeping.
struct SessionState {
    streams: BTreeMap<u32, StreamState>,
    /// The highest peer stream id admitted for processing (reported in `GOAWAY`).
    highest: u32,
    /// The highest peer stream id seen on the wire (for §5.1.1 monotonicity and idle checks).
    highest_seen: u32,
    /// Client `GOAWAY` error code when draining after a graceful peer `GOAWAY(NO_ERROR)`.
    peer_goaway: Option<u32>,
    /// Streams we recently reset (e.g. RFC 9113 §8.1 early response `RST_STREAM(NO_ERROR)`),
    /// so in-flight client `DATA` or trailers do not provoke spurious `STREAM_CLOSED` resets.
    recently_reset: HashSet<u32>,
    recently_reset_order: VecDeque<u32>,
    remaining: u32,
    /// First stream to poll on the next pass.
    cursor: u32,
    /// Body channel capacity, from the config.
    body_capacity: usize,
}

struct StreamState {
    upload: Upload,
    handler: Option<JoinHandle<H2Response>>,
    response: H2ResponseBody,
    sent: u32,
    /// Credit this stream has for sending, from the peer's `INITIAL_WINDOW_SIZE`.
    send_window: i64,
    body_ending: bool,
    pending: Bytes,
    stalled: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl StreamState {
    fn poll(
        &mut self,
        cx: &mut std::task::Context<'_>,
        id: u32,
        credit: bool,
        timeout: std::time::Duration,
    ) -> Poll<Ready> {
        if let Some(rx) = &mut self.upload.receipts
            && let Poll::Ready(receipt) = rx.poll_recv(cx)
        {
            return Poll::Ready(Ready::Consumed(id, receipt));
        }
        if let Some(task) = &mut self.handler {
            let result = std::task::ready!(Pin::new(task).poll(cx));
            self.handler = None;
            return Poll::Ready(Ready::Head(id, result));
        }
        if !self.pending.is_empty() {
            if credit && self.send_window > 0 {
                return Poll::Ready(Ready::Write(id));
            }
            let timer = self
                .stalled
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(timeout)));
            return timer.as_mut().poll(cx).map(|()| Ready::Failed(id));
        }
        let item = match &mut self.response {
            H2ResponseBody::Stream(rx) => rx.poll_recv(cx).map(Some),
            H2ResponseBody::CheckedStream(rx) => rx.poll_recv(cx),
            _ => return Poll::Pending,
        };
        item.map(|item| match item {
            Some(Some(chunk)) => Ready::Data(id, chunk),
            Some(None) => Ready::End(id),
            None => Ready::Failed(id),
        })
    }
}

impl Drop for StreamState {
    fn drop(&mut self) {
        if let Some(handler) = &self.handler {
            handler.abort();
        }
    }
}

/// The request channel and its receipt channel have equal capacity. A slot
/// is reused only after the session receives its receipt. Excess DATA is
/// coalesced within the uncredited receive window, never awaited inline.
struct Upload {
    tx: Option<mpsc::Sender<Bytes>>,
    receipts: Option<mpsc::Receiver<u32>>,
    slots: usize,
    pending: bytes::BytesMut,
    remote: Remote,
    outstanding: u32,
}

enum Remote {
    Open(oneshot::Sender<http::HeaderMap>),
    Closed,
}

impl Remote {
    fn closed(&self) -> bool {
        matches!(self, Self::Closed)
    }
}

impl Upload {
    fn end(&mut self, trailers: Option<http::HeaderMap>) {
        if let Remote::Open(sender) = std::mem::replace(&mut self.remote, Remote::Closed)
            && let Some(fields) = trailers
        {
            let _ = sender.send(fields);
        }
        if self.pending.is_empty() {
            self.tx = None;
        }
    }
}

impl Upload {
    fn deliver(&mut self, payload: Bytes, end: bool) {
        if let Some(tx) = &self.tx
            && !payload.is_empty()
        {
            if self.slots == 0 {
                self.pending.extend_from_slice(&payload);
            } else {
                self.slots -= 1;
                // A closed receiver drops its receipt sender too. That
                // transition releases all remaining credit in one place.
                let _ = tx.try_send(payload);
            }
        }
        if end || self.remote.closed() {
            self.end(None);
        }
    }

    fn consumed(&mut self, receipt: Option<u32>) -> u32 {
        let Some(len) = receipt else {
            self.receipts = None;
            self.tx = None;
            self.pending = bytes::BytesMut::new();
            return std::mem::take(&mut self.outstanding);
        };
        self.outstanding -= len;
        self.slots += 1;
        if !self.pending.is_empty() {
            let bytes = self.pending.split().freeze();
            self.deliver(bytes, false);
        }
        len
    }
}

impl SessionState {
    fn new(config: &ServerSessionConfig) -> Self {
        Self {
            streams: BTreeMap::new(),
            highest: 0,
            highest_seen: 0,
            peer_goaway: None,
            recently_reset: HashSet::new(),
            recently_reset_order: VecDeque::new(),
            remaining: config.max_requests.max(1),
            cursor: 0,
            body_capacity: config.body_channel_capacity.max(1),
        }
    }

    fn mark_recently_reset(&mut self, stream_id: u32) {
        if self.recently_reset.insert(stream_id) {
            self.recently_reset_order.push_back(stream_id);
            while self.recently_reset_order.len() > MAX_RECENTLY_RESET {
                if let Some(oldest) = self.recently_reset_order.pop_front() {
                    self.recently_reset.remove(&oldest);
                }
            }
        }
    }

    async fn ready(&mut self, credit: bool, timeout: std::time::Duration) -> Ready {
        std::future::poll_fn(|cx| {
            // Rotate after every transition, including partial DATA writes.
            // Each pass visits each live stream at most once.
            for range in [self.cursor..u32::MAX, 0..self.cursor] {
                for (&id, stream) in self.streams.range_mut(range) {
                    if let Poll::Ready(event) = stream.poll(cx, id, credit, timeout) {
                        self.cursor = id + 1;
                        return Poll::Ready(event);
                    }
                }
            }
            Poll::Pending
        })
        .await
    }

    /// Remove a stream from active tracking and return its uncredited connection
    /// window. Returns `true` if the stream was active.
    async fn retire<T: AsyncRead + AsyncWrite + Unpin>(
        &mut self,
        connection: &mut H2Connection<T>,
        id: u32,
        track_if_open: bool,
    ) -> bool {
        if let Some(state) = self.streams.remove(&id) {
            let outstanding = state.upload.outstanding;
            let remote_open = !state.upload.remote.closed();
            drop(state);
            if track_if_open && remote_open {
                self.mark_recently_reset(id);
            }
            let _ = connection.replenish_connection(outstanding).await;
            return true;
        }
        false
    }

    /// Finish a stream whose response has ended normally.
    ///
    /// Per RFC 9113 §8.1, if the client has not yet sent `END_STREAM` on the
    /// request, send `RST_STREAM(NO_ERROR)` so the client stops uploading and
    /// in-flight request `DATA` frames are drained without `STREAM_CLOSED`.
    async fn complete_stream<T: AsyncRead + AsyncWrite + Unpin>(
        &mut self,
        connection: &mut H2Connection<T>,
        id: u32,
    ) {
        if let Some(state) = self.streams.remove(&id) {
            let outstanding = state.upload.outstanding;
            let remote_open = !state.upload.remote.closed();
            drop(state);
            let _ = connection.replenish_connection(outstanding).await;
            if remote_open {
                let _ = connection.reset_stream(id, error_code::NO_ERROR).await;
                self.mark_recently_reset(id);
            }
        }
    }

    async fn reject_stream<T: AsyncRead + AsyncWrite + Unpin, H: H2Handler>(
        &mut self,
        connection: &mut H2Connection<T>,
        session: &ServerSession<H>,
        id: u32,
        code: u32,
    ) {
        let _ = connection.reset_stream(id, code).await;
        session.mark(id, StreamEvent::Failed { code });
        self.retire(connection, id, true).await;
    }

    /// One iteration: write what is owed, then wait for the socket or a handler.
    async fn step<T, H>(
        &mut self,
        connection: &mut H2Connection<T>,
        session: &ServerSession<H>,
        shutdown: Pin<&mut impl Future<Output = ()>>,
    ) -> Option<SessionEnd>
    where
        T: AsyncRead + AsyncWrite + Unpin,
        H: H2Handler,
    {
        if let Err(error) = connection.flush().await {
            return Some(SessionEnd::Protocol(error, error_code::INTERNAL_ERROR));
        }
        let credit = connection.connection_send_credit() > 0;
        let idle = self.streams.is_empty();
        if idle && self.remaining == 0 {
            return Some(match self.peer_goaway {
                Some(code) => SessionEnd::PeerGoAway(code),
                None => SessionEnd::Drained,
            });
        }
        // Select only at a frame boundary. Shutdown must never cancel a
        // partially written frame or interrupt a CONTINUATION sequence.
        let accepting = self.remaining > 0;
        let frame = tokio::select! {
            () = shutdown, if accepting => {
                self.remaining = 0;
                if let Err(error) = connection.send_goaway(self.highest, error_code::NO_ERROR, b"draining").await {
                    return Some(SessionEnd::Protocol(error, error_code::INTERNAL_ERROR));
                }
                return None;
            }
            () = tokio::time::sleep(session.config.idle_timeout), if idle => return Some(SessionEnd::Timeout),
            ready = self.ready(credit, session.config.write_timeout) => {
                return self.advance(connection, session, ready).await.err()
                    .map(|error| SessionEnd::Protocol(error, error_code::INTERNAL_ERROR));
            }
            frame = connection.read_frame() => match frame {
                Ok(frame) => frame,
                Err(H2Error::UnexpectedEof) => return Some(SessionEnd::PeerClosed),
                Err(error) => {
                    let code = protocol_error_code(&error);
                    return Some(SessionEnd::Protocol(error, code));
                }
            },
        };

        match frame {
            Frame::Headers {
                stream_id,
                end_stream,
                end_headers,
                header_block,
            } => {
                if let Some(end) = self
                    .open_stream(
                        connection,
                        session,
                        stream_id,
                        end_stream,
                        end_headers,
                        header_block,
                    )
                    .await
                {
                    return Some(end);
                }
            }
            Frame::Data {
                stream_id,
                end_stream,
                payload,
            } => {
                let len = payload.len() as u32;
                // The window we advertised is the memory we promised to hold. Refusing an overrun here
                // is what makes the promise real: a peer that ignores it is failed rather than believed.
                if let Err(error) = connection.consume_inbound(len) {
                    return Some(SessionEnd::Protocol(error, error_code::FLOW_CONTROL_ERROR));
                }
                match self.streams.get_mut(&stream_id) {
                    Some(state) => {
                        let upload = &mut state.upload;
                        if upload.remote.closed() {
                            let _ = connection.replenish_connection(len).await;
                            self.reject_stream(
                                connection,
                                session,
                                stream_id,
                                error_code::STREAM_CLOSED,
                            )
                            .await;
                            return None;
                        }
                        if len
                            > connection
                                .local
                                .initial_window_size
                                .saturating_sub(upload.outstanding)
                        {
                            return Some(SessionEnd::Protocol(
                                H2Error::Protocol(
                                    "the peer exceeded a stream receive window".into(),
                                ),
                                error_code::FLOW_CONTROL_ERROR,
                            ));
                        }
                        if upload.receipts.is_some() {
                            upload.outstanding += len;
                            upload.deliver(payload, end_stream);
                        } else {
                            let _ = connection.replenish_connection(len).await;
                            if end_stream {
                                upload.end(None);
                            } else {
                                let _ = connection.replenish(stream_id, len).await;
                            }
                        }
                        if len > 0 {
                            session.mark(stream_id, StreamEvent::RequestBodyChunk { payload: len });
                        }
                        if end_stream {
                            session.mark(stream_id, StreamEvent::RequestBodyEnd);
                        }
                    }
                    None => {
                        if stream_id == 0
                            || stream_id.is_multiple_of(2)
                            || stream_id > self.highest_seen
                        {
                            return Some(SessionEnd::Protocol(
                                H2Error::Protocol(format!(
                                    "DATA received on idle stream {stream_id}"
                                )),
                                error_code::PROTOCOL_ERROR,
                            ));
                        }
                        // §5.1: replenish the connection window so closed-stream DATA
                        // cannot stall sibling streams. If we recently reset this stream
                        // (e.g. RFC 9113 §8.1 early response), absorb in-flight DATA
                        // silently rather than sending STREAM_CLOSED.
                        let _ = connection.replenish_connection(len).await;
                        if self.recently_reset.contains(&stream_id) {
                            if end_stream {
                                self.recently_reset.remove(&stream_id);
                            }
                            let _ = connection.flush().await;
                        } else {
                            let _ = connection
                                .reset_stream(stream_id, error_code::STREAM_CLOSED)
                                .await;
                            let _ = connection.flush().await;
                        }
                    }
                }
            }
            Frame::RstStream {
                stream_id,
                error_code,
            } => {
                // RFC 9113 §6.4: RST_STREAM on stream 0 or an idle stream is a
                // connection error of type PROTOCOL_ERROR.
                if stream_id == 0 || stream_id.is_multiple_of(2) || stream_id > self.highest_seen {
                    return Some(SessionEnd::Protocol(
                        H2Error::Protocol(format!(
                            "RST_STREAM received on idle or invalid stream {stream_id}"
                        )),
                        error_code::PROTOCOL_ERROR,
                    ));
                }
                self.recently_reset.remove(&stream_id);
                if self.retire(connection, stream_id, false).await {
                    // A cancellation is the peer saying the work is unwanted. Recorded
                    // only for active streams, never for already-closed streams.
                    session.mark(stream_id, StreamEvent::Failed { code: error_code });
                }
            }
            Frame::WindowUpdate {
                stream_id,
                increment,
            } => {
                if stream_id == 0 {
                    if increment == 0 {
                        return Some(SessionEnd::Protocol(
                            H2Error::Protocol(
                                "a zero WINDOW_UPDATE increment is a connection error".into(),
                            ),
                            error_code::PROTOCOL_ERROR,
                        ));
                    }
                    if let Err(error) = connection.apply_connection_window_update(increment) {
                        return Some(SessionEnd::Protocol(error, error_code::FLOW_CONTROL_ERROR));
                    }
                } else if stream_id.is_multiple_of(2) || stream_id > self.highest_seen {
                    return Some(SessionEnd::Protocol(
                        H2Error::Protocol(format!(
                            "WINDOW_UPDATE received on idle stream {stream_id}"
                        )),
                        error_code::PROTOCOL_ERROR,
                    ));
                } else if increment == 0 {
                    if self.streams.contains_key(&stream_id) {
                        self.reject_stream(
                            connection,
                            session,
                            stream_id,
                            error_code::PROTOCOL_ERROR,
                        )
                        .await;
                    } else {
                        let _ = connection
                            .reset_stream(stream_id, error_code::PROTOCOL_ERROR)
                            .await;
                        let _ = connection.flush().await;
                    }
                } else if let Some(state) = self.streams.get_mut(&stream_id) {
                    state.send_window += i64::from(increment);
                    if state.send_window > 0x7FFF_FFFF {
                        self.reject_stream(
                            connection,
                            session,
                            stream_id,
                            error_code::FLOW_CONTROL_ERROR,
                        )
                        .await;
                    }
                }
            }
            Frame::Settings {
                ack: false,
                settings,
            } => {
                let previous_window = connection.peer.initial_window_size;
                if let Err(error) = connection.apply_peer_settings(&settings) {
                    return Some(SessionEnd::Protocol(error, error_code::PROTOCOL_ERROR));
                }
                let delta =
                    i64::from(connection.peer.initial_window_size) - i64::from(previous_window);
                if delta != 0 {
                    for state in self.streams.values_mut() {
                        state.send_window += delta;
                        if state.send_window > 0x7fff_ffff {
                            return Some(SessionEnd::Protocol(
                                H2Error::Protocol("stream window overflow after SETTINGS".into()),
                                error_code::FLOW_CONTROL_ERROR,
                            ));
                        }
                    }
                }
                if let Err(error) = connection
                    .write_frame(&Frame::Settings {
                        ack: true,
                        settings: Vec::new(),
                    })
                    .await
                {
                    return Some(SessionEnd::Protocol(error, error_code::INTERNAL_ERROR));
                }
                let _ = connection.flush().await;
            }
            Frame::GoAway {
                error_code: code, ..
            } => {
                if code == error_code::NO_ERROR {
                    // Graceful client GOAWAY: stop admitting new streams and report our
                    // highest admitted client stream id, while letting in-flight streams
                    // finish cleanly before closing.
                    if self.remaining > 0 {
                        self.remaining = 0;
                        let _ = connection
                            .send_goaway(self.highest, error_code::NO_ERROR, b"")
                            .await;
                    }
                    self.peer_goaway = Some(code);
                    if self.streams.is_empty() {
                        return Some(SessionEnd::PeerGoAway(code));
                    }
                } else {
                    let _ = connection.send_goaway(self.highest, code, b"").await;
                    return Some(SessionEnd::PeerGoAway(code));
                }
            }
            other => {
                if let Err(error) = connection.handle_housekeeping(other).await {
                    let code = protocol_error_code(&error);
                    return Some(SessionEnd::Protocol(error, code));
                }
            }
        }

        None
    }

    /// Open a peer stream from its decoded header block.
    async fn open_stream<T, H>(
        &mut self,
        connection: &mut H2Connection<T>,
        session: &ServerSession<H>,
        stream_id: u32,
        end_stream: bool,
        end_headers: bool,
        header_block: Bytes,
    ) -> Option<SessionEnd>
    where
        T: AsyncRead + AsyncWrite + Unpin,
        H: H2Handler,
    {
        if stream_id == 0 || stream_id.is_multiple_of(2) {
            return Some(SessionEnd::Protocol(
                H2Error::Protocol("a client opened an even or zero stream id".into()),
                error_code::PROTOCOL_ERROR,
            ));
        }
        let is_live = self.streams.contains_key(&stream_id);
        let is_recently_reset = self.recently_reset.contains(&stream_id);
        if stream_id <= self.highest_seen && !is_live && !is_recently_reset {
            return Some(SessionEnd::Protocol(
                H2Error::Protocol("a stream id was reused or went backwards".into()),
                error_code::PROTOCOL_ERROR,
            ));
        }
        // Even refused streams can update the shared HPACK table. Consume
        // the entire block before applying admission policy.
        let block = match tokio::time::timeout(
            session.config.idle_timeout,
            connection.read_header_block(stream_id, header_block, end_headers),
        )
        .await
        {
            Ok(Ok(block)) => block,
            Ok(Err(error)) => {
                let code = protocol_error_code(&error);
                return Some(SessionEnd::Protocol(error, code));
            }
            // A peer that starts a header block and stops is idle in every way that
            // matters; the size bound alone does not bound time.
            Err(_) => return Some(SessionEnd::Timeout),
        };

        if is_recently_reset && !is_live {
            // In-flight trailers after an early response reset: still decode HPACK so
            // the dynamic table stays synchronized, then discard.
            let limit = connection.local.max_header_list_size as usize;
            if let Err(error) = connection.decoder().decode_bytes_with_limit(&block, limit) {
                return Some(SessionEnd::Protocol(error, error_code::COMPRESSION_ERROR));
            }
            if end_stream {
                self.recently_reset.remove(&stream_id);
            }
            return None;
        }

        if let Some(state) = self.streams.get_mut(&stream_id) {
            // Subsequent HEADERS on a live stream are trailers. They cannot
            // start a second request or consume another admission.
            let limit = connection.local.max_header_list_size as usize;
            let fields = match connection.decoder().decode_bytes_with_limit(&block, limit) {
                Ok(fields) => fields,
                Err(error) => {
                    return Some(SessionEnd::Protocol(error, error_code::COMPRESSION_ERROR));
                }
            };
            if end_stream
                && !state.upload.remote.closed()
                && let Some(trailers) = trailer_fields(fields)
            {
                state.upload.end(Some(trailers));
                session.mark(stream_id, StreamEvent::RequestBodyEnd);
            } else {
                self.reject_stream(connection, session, stream_id, error_code::PROTOCOL_ERROR)
                    .await;
            }
            return None;
        }

        self.highest_seen = self.highest_seen.max(stream_id);
        let request = match decode_request(connection, stream_id, &block) {
            Ok(request) => request,
            Err(error @ H2Error::Hpack(_)) => {
                // RFC 9113 §4.3: an HPACK decompression failure leaves the shared
                // dynamic table in an undefined state and MUST fail the connection
                // with COMPRESSION_ERROR.
                return Some(SessionEnd::Protocol(error, error_code::COMPRESSION_ERROR));
            }
            Err(_) => {
                let _ = connection
                    .reset_stream(stream_id, error_code::PROTOCOL_ERROR)
                    .await;
                let _ = connection.flush().await;
                if !end_stream {
                    self.mark_recently_reset(stream_id);
                }
                session.mark(
                    stream_id,
                    StreamEvent::Failed {
                        code: error_code::PROTOCOL_ERROR,
                    },
                );
                return None;
            }
        };

        let max = connection.local.max_concurrent_streams;
        let full = self.remaining == 0 || self.streams.len() as u32 >= max;
        if full || !session.handler.try_admit(&request) {
            session.mark(stream_id, StreamEvent::Refused);
            let _ = connection
                .reset_stream(stream_id, error_code::REFUSED_STREAM)
                .await;
            let _ = connection.flush().await;
            if !end_stream {
                self.mark_recently_reset(stream_id);
            }
            return None;
        }

        self.highest = self.highest.max(stream_id);
        self.remaining -= 1;
        if self.remaining == 0 {
            // Keep driving DATA and WINDOW_UPDATE for every admitted stream.
            // An immediate session shutdown would strand a streaming upload.
            if let Err(error) = connection
                .send_goaway(self.highest, error_code::NO_ERROR, b"request limit")
                .await
            {
                return Some(SessionEnd::Protocol(error, error_code::INTERNAL_ERROR));
            }
        }
        session.mark(
            stream_id,
            StreamEvent::RequestHeadComplete {
                payload: block.len() as u32,
            },
        );

        let (body_tx, body_rx) = mpsc::channel(self.body_capacity);
        let (trailers, trailer_rx) = oneshot::channel();
        let (ack, receipts) = mpsc::channel(self.body_capacity);
        let request = H2Request {
            body: H2Body::new(body_rx, ack, trailer_rx),
            ..request
        };
        let handler = Arc::clone(&session.handler);
        let task = tokio::spawn(async move { handler.handle(request).await });
        self.streams.insert(
            stream_id,
            StreamState {
                upload: Upload {
                    tx: (!end_stream).then_some(body_tx),
                    receipts: Some(receipts),
                    slots: self.body_capacity,
                    pending: bytes::BytesMut::new(),
                    remote: if end_stream {
                        Remote::Closed
                    } else {
                        Remote::Open(trailers)
                    },
                    outstanding: 0,
                },
                handler: Some(task),
                response: H2ResponseBody::Empty,
                send_window: i64::from(connection.peer.initial_window_size),
                body_ending: false,
                pending: Bytes::new(),
                stalled: None,
                sent: 0,
            },
        );
        if end_stream {
            session.mark(stream_id, StreamEvent::RequestBodyEnd);
        }
        None
    }

    async fn advance<T, H>(
        &mut self,
        connection: &mut H2Connection<T>,
        session: &ServerSession<H>,
        ready: Ready,
    ) -> Result<(), H2Error>
    where
        T: AsyncRead + AsyncWrite + Unpin,
        H: H2Handler,
    {
        match ready {
            Ready::Consumed(id, receipt) => {
                if let Some(state) = self.streams.get_mut(&id) {
                    let len = state.upload.consumed(receipt);
                    connection.replenish_connection(len).await?;
                    if !state.upload.remote.closed() {
                        connection.replenish(id, len).await?;
                    }
                }
            }
            Ready::Head(id, result) => {
                let response = result.unwrap_or_else(|_| {
                    session.mark(
                        id,
                        StreamEvent::Failed {
                            code: error_code::INTERNAL_ERROR,
                        },
                    );
                    H2Response::with_status(http::StatusCode::INTERNAL_SERVER_ERROR)
                });
                session.mark(
                    id,
                    StreamEvent::HandlerEnd {
                        status: response.status.as_u16(),
                    },
                );
                let empty = match &response.body {
                    H2ResponseBody::Empty => true,
                    H2ResponseBody::Bytes(bytes) => bytes.is_empty(),
                    _ => false,
                };
                write_head(connection, id, response.status, &response.headers, empty).await?;
                session.mark(id, StreamEvent::ResponseHeadSent);
                if empty {
                    session.mark(id, StreamEvent::ResponseEnd { payload: 0 });
                    self.complete_stream(connection, id).await;
                } else if let Some(state) = self.streams.get_mut(&id) {
                    if let H2ResponseBody::Bytes(bytes) = response.body {
                        state.pending = bytes;
                        state.body_ending = true;
                    } else {
                        state.response = response.body;
                    }
                }
            }
            Ready::Data(id, chunk) => {
                if let Some(state) = self.streams.get_mut(&id) {
                    state.pending = chunk;
                }
            }
            Ready::Write(id) => {
                let Some(state) = self.streams.get_mut(&id) else {
                    return Ok(());
                };
                // write_data must never wait for credit inside the single
                // reader. Send at most one frame before polling peers again.
                let take = state
                    .pending
                    .len()
                    .min(connection.peer.max_frame_size as usize)
                    .min(connection.connection_send_credit() as usize)
                    .min(state.send_window as usize);
                let chunk = state.pending.split_to(take);
                let last = state.body_ending && state.pending.is_empty();
                state.send_window = connection
                    .write_data(id, &chunk, last, state.send_window)
                    .await?;
                state.stalled = None;
                state.sent = state.sent.saturating_add(take as u32);
                session.mark(
                    id,
                    StreamEvent::ResponseBodyChunk {
                        payload: take as u32,
                    },
                );
                if last {
                    session.mark(
                        id,
                        StreamEvent::ResponseEnd {
                            payload: state.sent,
                        },
                    );
                    self.complete_stream(connection, id).await;
                }
            }
            Ready::End(id) => {
                if let Some(state) = self.streams.get(&id) {
                    connection
                        .write_data(id, b"", true, state.send_window)
                        .await?;
                    session.mark(
                        id,
                        StreamEvent::ResponseEnd {
                            payload: state.sent,
                        },
                    );
                    self.complete_stream(connection, id).await;
                }
            }
            Ready::Failed(id) => {
                connection
                    .reset_stream(id, error_code::INTERNAL_ERROR)
                    .await?;
                session.mark(
                    id,
                    StreamEvent::Failed {
                        code: error_code::INTERNAL_ERROR,
                    },
                );
                self.retire(connection, id, true).await;
            }
        }
        Ok(())
    }
}

/// Write one response head, dropping the headers HTTP/2 forbids.
async fn write_head<T>(
    connection: &mut H2Connection<T>,
    stream_id: u32,
    status: http::StatusCode,
    headers: &http::HeaderMap,
    end_stream: bool,
) -> Result<(), H2Error>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let status_str = status.as_str();
    let mut fields: Vec<(&[u8], &[u8])> = Vec::with_capacity(headers.len() + 1);
    fields.push((b":status", status_str.as_bytes()));
    for (name, value) in headers {
        // A connection-specific header has no meaning in HTTP/2 (§8.2.2) and a peer must reject a
        // message that carries one, so they are dropped rather than forwarded.
        if is_connection_specific(name.as_str()) {
            continue;
        }
        fields.push((name.as_str().as_bytes(), value.as_bytes()));
    }
    let block = connection.encode_header_block_bytes(fields);
    connection
        .write_header_block(stream_id, &block, end_stream)
        .await
}

/// Whether a header is connection-specific and therefore illegal in HTTP/2 (§8.2.2).
fn is_connection_specific(name: &str) -> bool {
    matches!(
        name,
        "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade"
    )
}

fn trailer_fields(fields: Vec<(Bytes, Bytes)>) -> Option<http::HeaderMap> {
    let mut trailers = http::HeaderMap::new();
    for (name, value) in fields {
        let header_name = http::HeaderName::from_lowercase(&name).ok()?;
        if is_connection_specific(header_name.as_str())
            || matches!(
                header_name.as_str(),
                "content-length" | "host" | "te" | "trailer"
            )
        {
            return None;
        }
        trailers.append(header_name, http::HeaderValue::from_bytes(&value).ok()?);
    }
    Some(trailers)
}

/// Turn a decoded header list into a request, refusing the shapes RFC 9113 §8.3 forbids.
fn decode_request<T>(
    connection: &mut H2Connection<T>,
    stream_id: u32,
    block: &Bytes,
) -> Result<H2Request, H2Error>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let limit = connection.local.max_header_list_size as usize;
    let fields = connection.decoder().decode_bytes_with_limit(block, limit)?;
    let mut method: Option<String> = None;
    let mut scheme: Option<String> = None;
    let mut authority: Option<String> = None;
    let mut path: Option<Bytes> = None;
    let mut headers = http::HeaderMap::new();
    let mut saw_regular = false;

    for (name, value) in fields {
        if let Some(pseudo) = name.strip_prefix(b":") {
            // §8.3.1: pseudo-headers must precede regular fields, because a decoder that allowed
            // them after would accept a request whose meaning depends on field order.
            if saw_regular {
                return Err(H2Error::Protocol(
                    "a pseudo-header followed a regular header field".into(),
                ));
            }
            match pseudo {
                b"method" => {
                    let val = std::str::from_utf8(&value)
                        .map_err(|_| H2Error::Protocol("invalid :method encoding".into()))?;
                    if method.replace(val.to_owned()).is_some() {
                        return Err(H2Error::Protocol("duplicate :method pseudo-header".into()));
                    }
                }
                b"scheme" => {
                    let val = std::str::from_utf8(&value)
                        .map_err(|_| H2Error::Protocol("invalid :scheme encoding".into()))?;
                    if scheme.replace(val.to_owned()).is_some() {
                        return Err(H2Error::Protocol("duplicate :scheme pseudo-header".into()));
                    }
                }
                b"authority" => {
                    let val = std::str::from_utf8(&value)
                        .map_err(|_| H2Error::Protocol("invalid :authority encoding".into()))?;
                    if authority.replace(val.to_owned()).is_some() {
                        return Err(H2Error::Protocol(
                            "duplicate :authority pseudo-header".into(),
                        ));
                    }
                }
                b"path" => {
                    if path.replace(value).is_some() {
                        return Err(H2Error::Protocol("duplicate :path pseudo-header".into()));
                    }
                }
                other => {
                    return Err(H2Error::Protocol(format!(
                        "unknown pseudo-header `:{}` in a request",
                        String::from_utf8_lossy(other)
                    )));
                }
            }
            continue;
        }
        saw_regular = true;
        // RFC 9113 §8.2.1: reject uppercase and non-token header field names BEFORE
        // checking connection-specific headers, preventing uppercase smuggling bypasses.
        let Ok(header_name) = http::header::HeaderName::from_lowercase(&name) else {
            return Err(H2Error::Protocol(format!(
                "invalid or uppercase header field name `{}`",
                String::from_utf8_lossy(&name)
            )));
        };
        if is_connection_specific(header_name.as_str()) {
            return Err(H2Error::Protocol(format!(
                "HTTP/2 forbids the connection-specific header `{header_name}`"
            )));
        }
        // RFC 9113 §8.2.2: TE MUST NOT contain any value other than lowercase "trailers".
        if header_name == http::header::TE && value.as_ref() != b"trailers" {
            return Err(H2Error::Protocol(format!(
                "HTTP/2 forbids TE value `{}` (only `trailers` is permitted)",
                String::from_utf8_lossy(&value)
            )));
        }
        let Ok(header_value) = http::header::HeaderValue::from_bytes(&value) else {
            return Err(H2Error::Protocol("invalid header field value".into()));
        };
        headers.append(header_name, header_value);
    }

    let method = method.ok_or_else(|| H2Error::Protocol("a request has no :method".into()))?;
    let method = http::Method::from_bytes(method.as_bytes())
        .map_err(|_| H2Error::Protocol("invalid :method".into()))?;

    let (scheme, authority, path) = if method == http::Method::CONNECT {
        // RFC 9113 §8.5: plain CONNECT (without :protocol) MUST carry :authority and
        // MUST NOT carry :scheme or :path.
        if scheme.is_some() {
            return Err(H2Error::Protocol(
                "CONNECT request must not include :scheme".into(),
            ));
        }
        if path.is_some() {
            return Err(H2Error::Protocol(
                "CONNECT request must not include :path".into(),
            ));
        }
        let authority = authority
            .filter(|a| !a.is_empty())
            .ok_or_else(|| H2Error::Protocol("CONNECT request must include :authority".into()))?;
        (String::new(), authority, Bytes::new())
    } else {
        let path = path
            .filter(|p| !p.is_empty())
            .ok_or_else(|| H2Error::Protocol("a request must carry a non-empty :path".into()))?;
        let scheme = scheme
            .filter(|s| !s.is_empty())
            .ok_or_else(|| H2Error::Protocol("a request must carry :scheme".into()))?;
        let authority = authority
            .filter(|a| !a.is_empty())
            .ok_or_else(|| H2Error::Protocol("a request must carry :authority".into()))?;
        (scheme, authority, path)
    };

    // Validate :authority as a HeaderValue so an invalid :authority is never silently dropped.
    if authority.bytes().any(|b| b == b' ' || b == b'\t') {
        return Err(H2Error::Protocol(
            "invalid whitespace in :authority pseudo-header".into(),
        ));
    }
    let authority_value = http::header::HeaderValue::from_str(&authority)
        .map_err(|_| H2Error::Protocol("invalid :authority pseudo-header".into()))?;

    // Enforce :authority vs Host agreement: if Host is present, every Host value must
    // match :authority case-insensitively; otherwise synthesize Host from :authority.
    let mut host_values = headers.get_all(http::header::HOST).iter();
    if let Some(first_host) = host_values.next() {
        let first_str = first_host
            .to_str()
            .map_err(|_| H2Error::Protocol("invalid Host header value".into()))?;
        if !first_str.eq_ignore_ascii_case(&authority) {
            return Err(H2Error::Protocol(
                "Host header does not match :authority".into(),
            ));
        }
        for extra_host in host_values {
            let extra_str = extra_host
                .to_str()
                .map_err(|_| H2Error::Protocol("invalid Host header value".into()))?;
            if !extra_str.eq_ignore_ascii_case(&authority) {
                return Err(H2Error::Protocol(
                    "conflicting Host headers do not match :authority".into(),
                ));
            }
        }
    } else {
        headers.insert(http::header::HOST, authority_value);
    }

    Ok(H2Request {
        stream_id,
        method,
        path,
        authority,
        scheme,
        headers,
        body: H2Body::empty(),
    })
}

#[cfg(test)]
mod tests;
