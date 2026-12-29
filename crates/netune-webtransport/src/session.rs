// SPDX-License-Identifier: MIT

//! WebTransport session runtime over the owned H3/QUIC stack.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http::header::ORIGIN;
use http::uri::{Authority, Scheme};
use netune_http3::proto::code::setting_id;
use netune_http3::{
    Capsule, ExtendedConnectProtocol, H3Client, H3ExtensionStream, H3ResponseStream,
    H3ServerConnection, H3ServerStream, H3SettingsProfile,
};
use netune_quic::{Connection as QuicConnection, RecvStream, SendStream};

use crate::{
    ControlCapsule, SETTINGS_WT_ENABLED, SETTINGS_WT_ENABLED_DRAFT16, SETTINGS_WT_INITIAL_MAX_DATA,
    SETTINGS_WT_INITIAL_MAX_STREAMS_BIDI, SETTINGS_WT_INITIAL_MAX_STREAMS_UNI, SessionId,
    WT_BUFFERED_STREAM_REJECTED, WT_SESSION_GONE, WT_STREAM_SIGNAL, WT_UNI_STREAM_TYPE,
    WebTransportError, WebTransportSettings, WebTransportVersion, encode_bidi_header,
    encode_uni_header,
};

/// A reliable bidirectional WebTransport stream (header already consumed).
pub struct WebTransportBidi {
    /// Send half of the bidirectional stream.
    pub send: WebTransportSendStream,
    /// Receive half of the bidirectional stream.
    pub recv: WebTransportRecvStream,
}

#[derive(Debug)]
struct FlowState {
    send_max_data: u64,
    sent_data: u64,
    send_max_uni: u64,
    send_max_bidi: u64,
    opened_uni: u64,
    opened_bidi: u64,
    recv_max_data: u64,
    recv_data: u64,
    recv_max_uni: u64,
    recv_max_bidi: u64,
    accepted_uni: u64,
    accepted_bidi: u64,
    draining: bool,
    closed: bool,
}

/// A send half of a reliable WebTransport stream.
pub struct WebTransportSendStream {
    inner: SendStream,
    flow: Arc<Mutex<FlowState>>,
    /// Bytes of the WT stream header already written before the application
    /// payload. Reliable reset sizes include this prefix.
    header_len: u64,
    reset: bool,
}

impl WebTransportSendStream {
    /// Return the underlying QUIC stream ID.
    pub fn id(&self) -> u64 {
        self.inner.id()
    }
    /// Write all of `data` to the stream, enforcing session data flow control.
    pub async fn write_all(&mut self, data: &[u8]) -> Result<(), WebTransportError> {
        if self.reset {
            return Err(WebTransportError::SessionClosed(
                "stream was reset".to_string(),
            ));
        }
        let len = data.len() as u64;
        {
            let mut flow = self.flow.lock().unwrap_or_else(|e| e.into_inner());
            if flow.closed {
                return Err(WebTransportError::SessionClosed("session closed".into()));
            }
            let next = flow
                .sent_data
                .checked_add(len)
                .ok_or_else(|| WebTransportError::FlowControl("WT_MAX_DATA overflow".into()))?;
            if next > flow.send_max_data {
                return Err(WebTransportError::FlowControl(
                    "WT_MAX_DATA exceeded".into(),
                ));
            }
            flow.sent_data = next;
        }
        if let Err(error) = self.inner.write_all(data).await {
            let mut flow = self.flow.lock().unwrap_or_else(|e| e.into_inner());
            flow.sent_data = flow.sent_data.saturating_sub(len);
            return Err(quic_error(error));
        }
        Ok(())
    }
    /// Cleanly finish the send side of the stream.
    pub async fn finish(&mut self) -> Result<(), WebTransportError> {
        if self.reset {
            return Err(WebTransportError::SessionClosed(
                "stream was reset".to_string(),
            ));
        }
        self.inner.finish().await.map_err(quic_error)
    }
    /// Reset the stream immediately with `code`.
    pub fn reset(&mut self, code: u64) {
        self.reset = true;
        self.inner.reset(code);
    }

    /// Reset the WT stream after reliably delivering `payload_reliable_size`
    /// application bytes. The WT stream header is included automatically.
    pub fn reset_reliable(
        &mut self,
        code: u64,
        payload_reliable_size: u64,
    ) -> Result<(), WebTransportError> {
        let result = self
            .inner
            .reset_at(code, self.header_len.saturating_add(payload_reliable_size))
            .map_err(quic_error);
        if result.is_ok() {
            self.reset = true;
        }
        result
    }
}

/// A receive half of a reliable WebTransport stream.
pub struct WebTransportRecvStream {
    inner: RecvStream,
    flow: Arc<Mutex<FlowState>>,
}

impl WebTransportRecvStream {
    /// Return the underlying QUIC stream ID.
    pub fn id(&self) -> u64 {
        self.inner.id()
    }
    /// Read up to `max` bytes from the stream, enforcing session receive flow control.
    pub async fn read(&mut self, max: usize) -> Result<Option<Bytes>, WebTransportError> {
        let data = self.inner.read(max).await.map_err(quic_error)?;
        if let Some(data) = &data {
            let mut flow = self.flow.lock().unwrap_or_else(|e| e.into_inner());
            let next = flow.recv_data.checked_add(data.len() as u64);
            if next.is_none_or(|next| next > flow.recv_max_data) {
                flow.closed = true;
                return Err(WebTransportError::FlowControl(
                    "WT_MAX_DATA exceeded".into(),
                ));
            }
            flow.recv_data = next.unwrap_or(u64::MAX);
        }
        Ok(data)
    }
    /// Send `STOP_SENDING` on the stream with `code`.
    pub fn stop(&mut self, code: u64) {
        self.inner.stop(code);
    }
}

/// A normalized `https` origin used by [`OriginPolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebTransportOrigin {
    host: String,
    port: Option<u16>,
}

impl WebTransportOrigin {
    /// Parse a serialized origin such as `https://app.example:8443`.
    ///
    /// The value must be an `https` origin with no path, query or fragment.
    /// A userinfo component is rejected.
    pub fn parse(value: &str) -> Result<Self, WebTransportError> {
        if value.contains('#') {
            return Err(WebTransportError::InvalidRequest(
                "Origin must not contain a fragment".to_string(),
            ));
        }
        let uri: http::Uri = value
            .parse()
            .map_err(|_| WebTransportError::InvalidRequest("invalid Origin value".to_string()))?;
        if uri.scheme() != Some(&Scheme::HTTPS) {
            return Err(WebTransportError::InvalidRequest(
                "Origin must use https".to_string(),
            ));
        }
        if let Some(path) = uri.path_and_query()
            && (path.path() != "/" || path.query().is_some())
        {
            return Err(WebTransportError::InvalidRequest(
                "Origin must not contain a path, query or fragment".to_string(),
            ));
        }
        let authority = uri
            .authority()
            .ok_or_else(|| WebTransportError::InvalidRequest("Origin has no host".to_string()))?;
        Self::from_authority(authority)
    }

    fn from_authority(authority: &Authority) -> Result<Self, WebTransportError> {
        if authority.as_str().contains('@') {
            return Err(WebTransportError::InvalidRequest(
                "Origin authority must not contain userinfo".to_string(),
            ));
        }
        let host = authority.host().to_ascii_lowercase();
        if host.is_empty() {
            return Err(WebTransportError::InvalidRequest(
                "Origin has no host".to_string(),
            ));
        }
        Ok(Self {
            host,
            port: authority.port_u16().filter(|port| *port != 443),
        })
    }

    fn matches_authority(&self, authority: &Authority) -> bool {
        let Ok(origin) = Self::from_authority(authority) else {
            return false;
        };
        self == &origin
    }
}

impl std::fmt::Display for WebTransportOrigin {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.port {
            Some(port) => write!(formatter, "https://{}:{port}", self.host),
            None => write!(formatter, "https://{}", self.host),
        }
    }
}

/// Policy for the optional `Origin` request header.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum OriginPolicy {
    /// Accept only an absent Origin or the origin formed by `:scheme`/`:authority`.
    #[default]
    SameOrigin,
    /// Accept any syntactically valid `https` origin.
    Any,
    /// Accept only the listed origins; an absent Origin is still accepted.
    Allowlist(Vec<WebTransportOrigin>),
}

const MAX_SESSION_EVENT_QUEUE: usize = 128;

type Routes = Arc<Mutex<HashMap<u64, tokio::sync::mpsc::Sender<H3ExtensionStream>>>>;
type ClosedSessions = Arc<Mutex<HashSet<u64>>>;
type Pending = Arc<Mutex<HashMap<u64, VecDeque<H3ExtensionStream>>>>;

/// Shared drop-guard keeping the extension-stream router alive while either
/// the client/server endpoint OR any `WebTransportSession` still exists.
struct RouterGuard {
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for RouterGuard {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// A WebTransport client endpoint over one H3 connection.
pub struct WebTransportClient {
    h3: H3Client,
    settings: WebTransportSettings,
    peer: WebTransportSettings,
    version: WebTransportVersion,
    routes: Routes,
    closed_sessions: ClosedSessions,
    pending: Pending,
    router: Arc<RouterGuard>,
}

impl WebTransportClient {
    /// Connect to a WebTransport-capable HTTP/3 server and negotiate settings.
    pub async fn connect(
        connector: &netune_quic::QuicConnector,
        target: std::net::SocketAddr,
        server_name: &str,
        settings: WebTransportSettings,
    ) -> Result<Self, WebTransportError> {
        if !settings.enabled {
            return Err(WebTransportError::Settings(
                "WebTransport client must enable WT".to_string(),
            ));
        }
        let h3 = H3Client::connect_with_settings(
            connector,
            target,
            server_name,
            None,
            h3_profile(settings),
        )
        .await
        .map_err(|error| http3_error(error.into_parts().0))?;
        h3.wait_settings().await;
        if !h3
            .quic_connection()
            .is_some_and(netune_quic::Connection::peer_reset_stream_at)
        {
            return Err(WebTransportError::Settings(
                "peer did not advertise reset_stream_at".to_string(),
            ));
        }
        let version = WebTransportVersion::from_peer_settings(
            h3.peer_setting(SETTINGS_WT_ENABLED),
            h3.peer_setting(SETTINGS_WT_ENABLED_DRAFT16),
        )?;
        if h3.peer_setting(setting_id::H3_DATAGRAM).unwrap_or(0) != 1
            || h3
                .peer_setting(setting_id::ENABLE_CONNECT_PROTOCOL)
                .unwrap_or(0)
                != 1
        {
            return Err(WebTransportError::Settings(
                "peer lacks H3 datagram or extended CONNECT support".to_string(),
            ));
        }
        let peer = peer_settings(&h3, false)?;
        let events = h3.enable_stream_extension_with_validator(
            vec![WT_UNI_STREAM_TYPE],
            WT_STREAM_SIGNAL,
            |session_id| SessionId::new(session_id).is_ok(),
        );
        let routes: Routes = Arc::new(Mutex::new(HashMap::new()));
        let closed_sessions: ClosedSessions = Arc::new(Mutex::new(HashSet::new()));
        let pending: Pending = Arc::new(Mutex::new(HashMap::new()));
        let router = Arc::new(RouterGuard {
            handle: spawn_router(
                events,
                routes.clone(),
                closed_sessions.clone(),
                pending.clone(),
            ),
        });
        Ok(Self {
            h3,
            settings,
            peer,
            version,
            routes,
            closed_sessions,
            pending,
            router,
        })
    }

    /// The WebTransport draft negotiated with the server.
    pub const fn version(&self) -> WebTransportVersion {
        self.version
    }

    /// Open a new WebTransport session via Extended CONNECT to `uri`.
    pub async fn connect_session(
        &mut self,
        uri: &str,
    ) -> Result<WebTransportSession, WebTransportError> {
        validate_client_session_uri(uri)?;
        let response = self
            .h3
            .connect_extended("webtransport-h3", uri)
            .await
            .map_err(http3_error)?;
        if !response.head().status().is_success() {
            return Err(WebTransportError::Http(format!(
                "server rejected WebTransport session with {}",
                response.head().status()
            )));
        }
        let id = SessionId::new(response.id())?;
        let events = self.register_session(id);
        Ok(WebTransportSession {
            id,
            transport: SessionTransport::Client(Box::new(response)),
            events,
            pending_bidi: VecDeque::new(),
            pending_uni: VecDeque::new(),
            settings: self.settings,
            peer: self.peer,
            version: self.version,
            flow: initial_flow(self.settings, self.peer),
            routes: self.routes.clone(),
            closed_sessions: self.closed_sessions.clone(),
            _router: self.router.clone(),
        })
    }

    fn register_session(&self, id: SessionId) -> tokio::sync::mpsc::Receiver<H3ExtensionStream> {
        let (tx, rx) = tokio::sync::mpsc::channel(MAX_SESSION_EVENT_QUEUE);
        self.routes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id.get(), tx.clone());
        if let Some(mut pending) = self
            .pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&id.get())
        {
            while let Some(event) = pending.pop_front() {
                if let Err(tokio::sync::mpsc::error::TrySendError::Full(overflow)) =
                    tx.try_send(event)
                {
                    reset_extension_stream(overflow, WT_BUFFERED_STREAM_REJECTED);
                }
            }
        }
        rx
    }
}

/// A WebTransport server endpoint over one H3 connection.
pub struct WebTransportServer {
    h3: H3ServerConnection,
    settings: WebTransportSettings,
    peer: WebTransportSettings,
    version: WebTransportVersion,
    origin_policy: OriginPolicy,
    routes: Routes,
    closed_sessions: ClosedSessions,
    pending: Pending,
    router: Arc<RouterGuard>,
}

impl WebTransportServer {
    /// Wrap an accepted QUIC connection as a WebTransport HTTP/3 server endpoint.
    pub async fn new(
        connection: QuicConnection,
        settings: WebTransportSettings,
    ) -> Result<Self, WebTransportError> {
        if !settings.enabled {
            return Err(WebTransportError::Settings(
                "WebTransport server must enable WT".to_string(),
            ));
        }
        let peer_reset_stream_at = connection.peer_reset_stream_at();
        let h3 = H3ServerConnection::new(connection, &h3_profile(settings))
            .await
            .map_err(http3_error)?;
        h3.wait_settings().await;
        if !peer_reset_stream_at {
            return Err(WebTransportError::Settings(
                "peer did not advertise reset_stream_at".to_string(),
            ));
        }
        // draft-ietf-webtrans-http3-17 Section 3.1: SETTINGS_WT_ENABLED has no
        // meaning when sent by a client; a server MUST ignore it (`ignore_enabled = true`).
        let peer = peer_settings(&h3, true)?;
        let events = h3.enable_stream_extension_with_validator(
            vec![WT_UNI_STREAM_TYPE],
            WT_STREAM_SIGNAL,
            |session_id| SessionId::new(session_id).is_ok(),
        );
        let routes: Routes = Arc::new(Mutex::new(HashMap::new()));
        let closed_sessions: ClosedSessions = Arc::new(Mutex::new(HashSet::new()));
        let pending: Pending = Arc::new(Mutex::new(HashMap::new()));
        let router = Arc::new(RouterGuard {
            handle: spawn_router(
                events,
                routes.clone(),
                closed_sessions.clone(),
                pending.clone(),
            ),
        });
        Ok(Self {
            h3,
            settings,
            peer,
            // Draft-17 is the server's authoritative version. The client
            // selected it (or the draft-16 compatibility codepoint) from the
            // settings this server advertised.
            version: WebTransportVersion::Draft17,
            origin_policy: OriginPolicy::default(),
            routes,
            closed_sessions,
            pending,
            router,
        })
    }

    /// Set the policy used to validate the optional `Origin` header.
    #[must_use]
    pub fn with_origin_policy(mut self, policy: OriginPolicy) -> Self {
        self.origin_policy = policy;
        self
    }

    /// Send an H3 GOAWAY. Existing sessions may finish; new sessions are
    /// refused by the client's H3 stack.
    pub async fn shutdown(&mut self) -> Result<(), WebTransportError> {
        self.h3.shutdown().await.map_err(http3_error)
    }

    /// Accept the next valid incoming WebTransport session, or `None` on connection close.
    pub async fn accept(&mut self) -> Result<Option<WebTransportSession>, WebTransportError> {
        loop {
            let Some(request) = self.h3.accept().await.map_err(http3_error)? else {
                return Ok(None);
            };
            let (request, mut stream) = request.into_parts();
            let protocol = request
                .extensions()
                .get::<ExtendedConnectProtocol>()
                .map(|p| p.0.as_str());
            if protocol != Some("webtransport-h3") {
                let response = http::Response::builder()
                    .status(http::StatusCode::METHOD_NOT_ALLOWED)
                    .body(())
                    .map_err(|error| WebTransportError::Http(error.to_string()))?;
                let _ = stream.send_response(response).await;
                let _ = stream.finish().await;
                continue;
            }
            if let Err(error) = validate_session_request(&request, &self.origin_policy) {
                let status = match error {
                    WebTransportError::OriginRejected(_) => http::StatusCode::FORBIDDEN,
                    _ => http::StatusCode::BAD_REQUEST,
                };
                let response = http::Response::builder()
                    .status(status)
                    .body(())
                    .map_err(|error| WebTransportError::Http(error.to_string()))?;
                let _ = stream.send_response(response).await;
                let _ = stream.finish().await;
                continue;
            }
            let response = http::Response::builder()
                .status(200)
                .body(())
                .map_err(|error| WebTransportError::Http(error.to_string()))?;
            stream.send_response(response).await.map_err(http3_error)?;
            let id = SessionId::new(stream.id())?;
            let (tx, rx) = tokio::sync::mpsc::channel(MAX_SESSION_EVENT_QUEUE);
            self.routes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(id.get(), tx.clone());
            if let Some(mut pending) = self
                .pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&id.get())
            {
                while let Some(event) = pending.pop_front() {
                    if let Err(tokio::sync::mpsc::error::TrySendError::Full(overflow)) =
                        tx.try_send(event)
                    {
                        reset_extension_stream(overflow, WT_BUFFERED_STREAM_REJECTED);
                    }
                }
            }
            return Ok(Some(WebTransportSession {
                id,
                transport: SessionTransport::Server(Box::new(stream)),
                events: rx,
                pending_bidi: VecDeque::new(),
                pending_uni: VecDeque::new(),
                settings: self.settings,
                peer: self.peer,
                version: self.version,
                flow: initial_flow(self.settings, self.peer),
                routes: self.routes.clone(),
                closed_sessions: self.closed_sessions.clone(),
                _router: self.router.clone(),
            }));
        }
    }
}

const MAX_PENDING_EXTENSION_STREAMS: usize = 64;

fn reset_extension_stream(event: H3ExtensionStream, code: u64) {
    match event {
        H3ExtensionStream::Uni { mut recv, .. } => recv.stop(code),
        H3ExtensionStream::Bidi {
            mut send, mut recv, ..
        } => {
            send.reset(code);
            recv.stop(code);
        }
    }
}

fn spawn_router(
    mut events: tokio::sync::mpsc::UnboundedReceiver<H3ExtensionStream>,
    routes: Routes,
    closed_sessions: ClosedSessions,
    pending: Pending,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(event) = events.recv().await {
            let session_id = match &event {
                H3ExtensionStream::Uni { session_id, .. }
                | H3ExtensionStream::Bidi { session_id, .. } => *session_id,
            };
            let sender = routes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&session_id)
                .cloned();
            if let Some(sender) = sender {
                match sender.try_send(event) {
                    Ok(()) => {}
                    Err(tokio::sync::mpsc::error::TrySendError::Full(overflow)) => {
                        reset_extension_stream(overflow, WT_BUFFERED_STREAM_REJECTED);
                    }
                    Err(tokio::sync::mpsc::error::TrySendError::Closed(closed_ev)) => {
                        routes
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&session_id);
                        reset_extension_stream(closed_ev, WT_SESSION_GONE);
                    }
                }
            } else if closed_sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&session_id)
            {
                reset_extension_stream(event, WT_SESSION_GONE);
            } else {
                let mut pending = pending.lock().unwrap_or_else(|e| e.into_inner());
                let total = pending.values().map(VecDeque::len).sum::<usize>();
                if total < MAX_PENDING_EXTENSION_STREAMS {
                    let queue = pending.entry(session_id).or_default();
                    if queue.len() < 32 {
                        queue.push_back(event);
                    } else {
                        reset_extension_stream(event, WT_BUFFERED_STREAM_REJECTED);
                    }
                } else {
                    reset_extension_stream(event, WT_BUFFERED_STREAM_REJECTED);
                }
            }
        }
    })
}

enum SessionTransport {
    Client(Box<H3ResponseStream>),
    Server(Box<H3ServerStream>),
}

/// One established WebTransport session.
pub struct WebTransportSession {
    id: SessionId,
    transport: SessionTransport,
    events: tokio::sync::mpsc::Receiver<H3ExtensionStream>,
    pending_bidi: VecDeque<(SendStream, RecvStream)>,
    pending_uni: VecDeque<RecvStream>,
    settings: WebTransportSettings,
    peer: WebTransportSettings,
    version: WebTransportVersion,
    flow: Arc<Mutex<FlowState>>,
    routes: Routes,
    closed_sessions: ClosedSessions,
    _router: Arc<RouterGuard>,
}

impl Drop for WebTransportSession {
    fn drop(&mut self) {
        self.unregister_route();
    }
}

impl WebTransportSession {
    fn unregister_route(&self) {
        self.routes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.id.get());
        let mut closed = self
            .closed_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if closed.len() < 4096 {
            closed.insert(self.id.get());
        }
    }
    /// Return the session's [`SessionId`].
    pub fn id(&self) -> SessionId {
        self.id
    }

    /// Return the local endpoint's [`WebTransportSettings`].
    pub fn settings(&self) -> WebTransportSettings {
        self.settings
    }

    /// Return the peer's advertised [`WebTransportSettings`].
    pub fn peer_settings(&self) -> WebTransportSettings {
        self.peer
    }

    /// The WebTransport draft negotiated for this session.
    pub const fn version(&self) -> WebTransportVersion {
        self.version
    }

    /// Return a reference to the underlying QUIC connection.
    pub fn quic(&self) -> &QuicConnection {
        match &self.transport {
            SessionTransport::Client(stream) => stream.quic_connection(),
            SessionTransport::Server(stream) => stream.quic_connection(),
        }
    }

    /// Open a new bidirectional WebTransport stream and write its session header.
    pub async fn open_bidi(&self) -> Result<WebTransportBidi, WebTransportError> {
        {
            let mut flow = self.flow.lock().unwrap_or_else(|e| e.into_inner());
            if flow.closed {
                return Err(WebTransportError::SessionClosed("session closed".into()));
            }
            if flow.draining {
                return Err(WebTransportError::SessionClosed(
                    "session is draining".into(),
                ));
            }
            if flow.opened_bidi >= flow.send_max_bidi {
                return Err(WebTransportError::FlowControl(
                    "WT_MAX_STREAMS(bidi) exceeded".into(),
                ));
            }
            flow.opened_bidi += 1;
        }
        let (mut send, recv) = match self.quic().open_bi().await {
            Ok(pair) => pair,
            Err(error) => {
                let mut flow = self.flow.lock().unwrap_or_else(|e| e.into_inner());
                flow.opened_bidi = flow.opened_bidi.saturating_sub(1);
                return Err(quic_error(error));
            }
        };
        let mut header = bytes::BytesMut::new();
        encode_bidi_header(self.id, &mut header)?;
        if let Err(error) = send.write_all(&header).await {
            let mut flow = self.flow.lock().unwrap_or_else(|e| e.into_inner());
            flow.opened_bidi = flow.opened_bidi.saturating_sub(1);
            return Err(quic_error(error));
        }
        Ok(WebTransportBidi {
            send: WebTransportSendStream {
                inner: send,
                flow: self.flow.clone(),
                header_len: header.len() as u64,
                reset: false,
            },
            recv: WebTransportRecvStream {
                inner: recv,
                flow: self.flow.clone(),
            },
        })
    }

    /// Open a new unidirectional WebTransport stream and write its session header.
    pub async fn open_uni(&self) -> Result<WebTransportSendStream, WebTransportError> {
        {
            let mut flow = self.flow.lock().unwrap_or_else(|e| e.into_inner());
            if flow.closed {
                return Err(WebTransportError::SessionClosed("session closed".into()));
            }
            if flow.draining {
                return Err(WebTransportError::SessionClosed(
                    "session is draining".into(),
                ));
            }
            if flow.opened_uni >= flow.send_max_uni {
                return Err(WebTransportError::FlowControl(
                    "WT_MAX_STREAMS(uni) exceeded".into(),
                ));
            }
            flow.opened_uni += 1;
        }
        let mut send = match self.quic().open_uni().await {
            Ok(send) => send,
            Err(error) => {
                let mut flow = self.flow.lock().unwrap_or_else(|e| e.into_inner());
                flow.opened_uni = flow.opened_uni.saturating_sub(1);
                return Err(quic_error(error));
            }
        };
        let mut header = bytes::BytesMut::new();
        encode_uni_header(self.id, &mut header)?;
        if let Err(error) = send.write_all(&header).await {
            let mut flow = self.flow.lock().unwrap_or_else(|e| e.into_inner());
            flow.opened_uni = flow.opened_uni.saturating_sub(1);
            return Err(quic_error(error));
        }
        Ok(WebTransportSendStream {
            inner: send,
            flow: self.flow.clone(),
            header_len: header.len() as u64,
            reset: false,
        })
    }

    /// Accept the next incoming bidirectional WebTransport stream for this session.
    pub async fn accept_bidi(&mut self) -> Result<WebTransportBidi, WebTransportError> {
        if self.flow.lock().unwrap_or_else(|e| e.into_inner()).closed {
            return Err(WebTransportError::SessionClosed("session closed".into()));
        }
        let (send, recv) = loop {
            if let Some(pair) = self.pending_bidi.pop_front() {
                break pair;
            }
            match self.recv_event().await? {
                H3ExtensionStream::Bidi {
                    session_id,
                    send,
                    recv,
                } if session_id == self.id.get() => break (send, recv),
                H3ExtensionStream::Uni {
                    stream_type,
                    session_id,
                    recv,
                } if stream_type == WT_UNI_STREAM_TYPE && session_id == self.id.get() => {
                    self.pending_uni.push_back(recv);
                }
                other => reset_extension_stream(other, WT_SESSION_GONE),
            }
        };
        {
            let mut flow = self.flow.lock().unwrap_or_else(|e| e.into_inner());
            if flow.accepted_bidi >= flow.recv_max_bidi {
                flow.closed = true;
                return Err(WebTransportError::FlowControl(
                    "incoming WT_MAX_STREAMS(bidi) exceeded".into(),
                ));
            }
            flow.accepted_bidi += 1;
        }
        Ok(WebTransportBidi {
            send: WebTransportSendStream {
                inner: send,
                flow: self.flow.clone(),
                header_len: 0,
                reset: false,
            },
            recv: WebTransportRecvStream {
                inner: recv,
                flow: self.flow.clone(),
            },
        })
    }

    /// Accept the next incoming unidirectional WebTransport stream for this session.
    pub async fn accept_uni(&mut self) -> Result<WebTransportRecvStream, WebTransportError> {
        if self.flow.lock().unwrap_or_else(|e| e.into_inner()).closed {
            return Err(WebTransportError::SessionClosed("session closed".into()));
        }
        let recv = loop {
            if let Some(recv) = self.pending_uni.pop_front() {
                break recv;
            }
            match self.recv_event().await? {
                H3ExtensionStream::Uni {
                    stream_type,
                    session_id,
                    recv,
                } if stream_type == WT_UNI_STREAM_TYPE && session_id == self.id.get() => {
                    break recv;
                }
                H3ExtensionStream::Bidi {
                    session_id,
                    send,
                    recv,
                } if session_id == self.id.get() => {
                    self.pending_bidi.push_back((send, recv));
                }
                other => reset_extension_stream(other, WT_SESSION_GONE),
            }
        };
        {
            let mut flow = self.flow.lock().unwrap_or_else(|e| e.into_inner());
            if flow.accepted_uni >= flow.recv_max_uni {
                flow.closed = true;
                return Err(WebTransportError::FlowControl(
                    "incoming WT_MAX_STREAMS(uni) exceeded".into(),
                ));
            }
            flow.accepted_uni += 1;
        }
        Ok(WebTransportRecvStream {
            inner: recv,
            flow: self.flow.clone(),
        })
    }

    async fn recv_event(&mut self) -> Result<H3ExtensionStream, WebTransportError> {
        self.events
            .recv()
            .await
            .ok_or_else(|| WebTransportError::SessionClosed("stream router stopped".to_string()))
    }

    /// Send an HTTP/3 datagram associated with this session.
    pub async fn send_datagram(&mut self, data: &[u8]) -> Result<(), WebTransportError> {
        if self.flow.lock().unwrap_or_else(|e| e.into_inner()).closed {
            return Err(WebTransportError::SessionClosed("session closed".into()));
        }
        match &mut self.transport {
            SessionTransport::Client(stream) => {
                stream.send_datagram(data).await.map_err(http3_error)
            }
            SessionTransport::Server(stream) => {
                stream.send_datagram(data).await.map_err(http3_error)
            }
        }
    }

    /// Receive the next HTTP/3 datagram associated with this session.
    pub async fn next_datagram(&mut self) -> Result<Bytes, WebTransportError> {
        match &mut self.transport {
            SessionTransport::Client(stream) => stream.next_datagram().await.ok_or_else(|| {
                WebTransportError::SessionClosed("datagram router stopped".to_string())
            }),
            SessionTransport::Server(stream) => stream.next_datagram().await.ok_or_else(|| {
                WebTransportError::SessionClosed("datagram router stopped".to_string())
            }),
        }
    }

    /// Encode and send a [`ControlCapsule`] on the session's control stream.
    ///
    /// Sending `MaxData` or `MaxStreams` updates the corresponding local
    /// receive flow-control limits monotonically.
    pub async fn send_control(
        &mut self,
        control: &ControlCapsule,
    ) -> Result<(), WebTransportError> {
        let capsule = control.to_capsule()?;
        self.send_capsule(&capsule).await?;
        let mut flow = self.flow.lock().unwrap_or_else(|e| e.into_inner());
        match control {
            ControlCapsule::MaxData(maximum) => {
                flow.recv_max_data = flow.recv_max_data.max(*maximum);
            }
            ControlCapsule::MaxStreams {
                bidi: true,
                maximum,
            } => {
                flow.recv_max_bidi = flow.recv_max_bidi.max(*maximum);
            }
            ControlCapsule::MaxStreams {
                bidi: false,
                maximum,
            } => {
                flow.recv_max_uni = flow.recv_max_uni.max(*maximum);
            }
            _ => {}
        }
        Ok(())
    }

    /// Send a raw HTTP/3 [`Capsule`] on the session's control stream.
    pub async fn send_capsule(&mut self, capsule: &Capsule) -> Result<(), WebTransportError> {
        if self.flow.lock().unwrap_or_else(|e| e.into_inner()).closed {
            return Err(WebTransportError::SessionClosed("session closed".into()));
        }
        match &mut self.transport {
            SessionTransport::Client(stream) => {
                stream.send_capsule(capsule).await.map_err(http3_error)
            }
            SessionTransport::Server(stream) => {
                stream.send_capsule(capsule).await.map_err(http3_error)
            }
        }
    }

    /// Read and process the next known control capsule from the session stream,
    /// skipping unknown extension capsules per RFC 9297 §3.2 and returning `None`
    /// only on clean stream EOF.
    pub async fn next_control(&mut self) -> Result<Option<ControlCapsule>, WebTransportError> {
        if self.flow.lock().unwrap_or_else(|e| e.into_inner()).closed {
            return Err(WebTransportError::SessionClosed("session closed".into()));
        }
        loop {
            let capsule = match &mut self.transport {
                SessionTransport::Client(stream) => {
                    stream.next_capsule().await.map_err(http3_error)?
                }
                SessionTransport::Server(stream) => {
                    stream.next_capsule().await.map_err(http3_error)?
                }
            };
            let Some(capsule) = capsule else {
                return Ok(None);
            };
            let parsed = match ControlCapsule::from_capsule(&capsule) {
                Ok(parsed) => parsed,
                Err(error) => {
                    self.flow.lock().unwrap_or_else(|e| e.into_inner()).closed = true;
                    return Err(error);
                }
            };
            let Some(control) = parsed else {
                // RFC 9297 §3.2: endpoints MUST ignore unknown capsule types.
                continue;
            };
            let mut flow = self.flow.lock().unwrap_or_else(|e| e.into_inner());
            match &control {
                ControlCapsule::MaxData(maximum) => {
                    if *maximum <= flow.send_max_data {
                        flow.closed = true;
                        return Err(WebTransportError::FlowControl(
                            "WT_MAX_DATA did not increase".into(),
                        ));
                    }
                    flow.send_max_data = *maximum;
                }
                ControlCapsule::MaxStreams {
                    bidi: true,
                    maximum,
                } => {
                    if *maximum <= flow.send_max_bidi {
                        flow.closed = true;
                        return Err(WebTransportError::FlowControl(
                            "WT_MAX_STREAMS(bidi) did not increase".into(),
                        ));
                    }
                    flow.send_max_bidi = *maximum;
                }
                ControlCapsule::MaxStreams {
                    bidi: false,
                    maximum,
                } => {
                    if *maximum <= flow.send_max_uni {
                        flow.closed = true;
                        return Err(WebTransportError::FlowControl(
                            "WT_MAX_STREAMS(uni) did not increase".into(),
                        ));
                    }
                    flow.send_max_uni = *maximum;
                }
                ControlCapsule::Drain => flow.draining = true,
                ControlCapsule::Close { .. } => {
                    flow.closed = true;
                    flow.draining = false;
                }
                _ => {}
            }
            return Ok(Some(control));
        }
    }

    /// Send a `WT_CLOSE_SESSION` capsule, finish the session stream, and mark the session closed.
    pub async fn close(&mut self, code: u32, message: &str) -> Result<(), WebTransportError> {
        self.send_control(&ControlCapsule::Close {
            code,
            message: message.to_string(),
        })
        .await?;
        match &mut self.transport {
            SessionTransport::Client(stream) => stream.finish().await.map_err(http3_error)?,
            SessionTransport::Server(stream) => stream.finish().await.map_err(http3_error)?,
        }
        let mut flow = self.flow.lock().unwrap_or_else(|e| e.into_inner());
        flow.closed = true;
        flow.draining = false;
        drop(flow);
        self.unregister_route();
        Ok(())
    }

    /// Send a `WT_DRAIN_SESSION` capsule and mark the session as draining.
    pub async fn drain(&mut self) -> Result<(), WebTransportError> {
        self.send_control(&ControlCapsule::Drain).await?;
        self.flow.lock().unwrap_or_else(|e| e.into_inner()).draining = true;
        Ok(())
    }
}

fn validate_session_request(
    request: &http::Request<()>,
    policy: &OriginPolicy,
) -> Result<(), WebTransportError> {
    if request.method() != http::Method::CONNECT {
        return Err(WebTransportError::InvalidRequest(
            "WebTransport requires CONNECT".to_string(),
        ));
    }
    let uri = request.uri();
    if uri.scheme() != Some(&Scheme::HTTPS) {
        return Err(WebTransportError::InvalidRequest(
            "WebTransport requires :scheme = https".to_string(),
        ));
    }
    let authority = uri.authority().ok_or_else(|| {
        WebTransportError::InvalidRequest("WebTransport requires :authority".to_string())
    })?;
    let path = uri.path_and_query().map(|path| path.path()).unwrap_or("");
    if path.is_empty() || !path.starts_with('/') {
        return Err(WebTransportError::InvalidRequest(
            "WebTransport requires an absolute :path".to_string(),
        ));
    }

    let mut origins = request.headers().get_all(ORIGIN).iter();
    let Some(value) = origins.next() else {
        return Ok(());
    };
    if origins.next().is_some() {
        return Err(WebTransportError::InvalidRequest(
            "multiple Origin headers".to_string(),
        ));
    }
    let value = value
        .to_str()
        .map_err(|_| WebTransportError::InvalidRequest("Origin is not ASCII".to_string()))?;
    let origin = WebTransportOrigin::parse(value)?;
    let allowed = match policy {
        OriginPolicy::SameOrigin => origin.matches_authority(authority),
        OriginPolicy::Any => true,
        OriginPolicy::Allowlist(origins) => origins.contains(&origin),
    };
    if !allowed {
        return Err(WebTransportError::OriginRejected(origin.to_string()));
    }
    Ok(())
}

fn validate_client_session_uri(uri: &str) -> Result<(), WebTransportError> {
    let uri: http::Uri = uri
        .parse()
        .map_err(|_| WebTransportError::InvalidRequest("invalid WebTransport URI".to_string()))?;
    if uri.scheme() != Some(&Scheme::HTTPS) {
        return Err(WebTransportError::InvalidRequest(
            "WebTransport requires https".to_string(),
        ));
    }
    let authority = uri.authority().ok_or_else(|| {
        WebTransportError::InvalidRequest("WebTransport URI requires an authority".to_string())
    })?;
    WebTransportOrigin::from_authority(authority)?;
    let path = uri.path_and_query().map(|path| path.path()).unwrap_or("");
    if path.is_empty() || !path.starts_with('/') {
        return Err(WebTransportError::InvalidRequest(
            "WebTransport URI requires an absolute path".to_string(),
        ));
    }
    Ok(())
}

trait PeerSettingsSource {
    fn peer_setting(&self, id: u64) -> Option<u64>;
}

impl PeerSettingsSource for H3Client {
    fn peer_setting(&self, id: u64) -> Option<u64> {
        H3Client::peer_setting(self, id)
    }
}

impl PeerSettingsSource for H3ServerConnection {
    fn peer_setting(&self, id: u64) -> Option<u64> {
        H3ServerConnection::peer_setting(self, id)
    }
}

fn peer_settings<T: PeerSettingsSource>(
    h3: &T,
    ignore_enabled: bool,
) -> Result<WebTransportSettings, WebTransportError> {
    let mut extra = Vec::new();
    if !ignore_enabled {
        for id in [SETTINGS_WT_ENABLED, SETTINGS_WT_ENABLED_DRAFT16] {
            if let Some(value) = h3.peer_setting(id) {
                extra.push((id, value));
            }
        }
    }
    for id in [
        SETTINGS_WT_INITIAL_MAX_STREAMS_UNI,
        SETTINGS_WT_INITIAL_MAX_STREAMS_BIDI,
        SETTINGS_WT_INITIAL_MAX_DATA,
    ] {
        if let Some(value) = h3.peer_setting(id) {
            extra.push((id, value));
        }
    }
    WebTransportSettings::from_extra(&extra)
        .map_err(|error| WebTransportError::Settings(error.to_string()))
}

fn initial_flow(local: WebTransportSettings, peer: WebTransportSettings) -> Arc<Mutex<FlowState>> {
    Arc::new(Mutex::new(FlowState {
        send_max_data: peer.initial_max_data,
        sent_data: 0,
        send_max_uni: peer.initial_max_streams_uni,
        send_max_bidi: peer.initial_max_streams_bidi,
        opened_uni: 0,
        opened_bidi: 0,
        recv_max_data: local.initial_max_data,
        recv_data: 0,
        recv_max_uni: local.initial_max_streams_uni,
        recv_max_bidi: local.initial_max_streams_bidi,
        accepted_uni: 0,
        accepted_bidi: 0,
        draining: false,
        closed: false,
    }))
}

fn h3_profile(settings: WebTransportSettings) -> H3SettingsProfile {
    let mut profile = H3SettingsProfile::default()
        .with_extended_connect()
        .with_datagrams();
    profile.extra_settings = settings.extra_settings();
    profile
}

fn http3_error(error: netune_http3::H3Error) -> WebTransportError {
    WebTransportError::Http3(error.to_string())
}

fn quic_error(error: netune_quic::QuicError) -> WebTransportError {
    WebTransportError::Quic(error.to_string())
}

#[cfg(test)]
mod validation_tests {
    use super::*;

    #[test]
    fn request_validation_rejects_requests_without_https_authority() {
        let no_authority = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri("/session")
            .body(())
            .expect("request");
        assert!(
            validate_session_request(&no_authority, &OriginPolicy::SameOrigin).is_err(),
            "a WebTransport CONNECT without :authority must fail"
        );
    }

    #[test]
    fn origin_parsing_normalizes_default_https_port_and_rejects_paths() {
        let origin = WebTransportOrigin::parse("https://APP.example:443").expect("origin");
        assert_eq!(origin.to_string(), "https://app.example");
        assert!(WebTransportOrigin::parse("https://app.example/path").is_err());
        assert!(WebTransportOrigin::parse("https://app.example/#fragment").is_err());
        assert!(WebTransportOrigin::parse("http://app.example").is_err());
        assert!(WebTransportOrigin::parse("null").is_err());
    }
}
