// SPDX-License-Identifier: MIT

//! Async owned QUIC endpoint and connection handles (ADR-0028).
//!
//! UDP I/O is the only place in the owned engine that owns a socket. Each
//! connection runs a driver task over a sans-IO `Core`; public handles are
//! cheap clones that talk to the driver through the core mutex and a notify.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, Weak};

use bytes::Bytes;
use rustls::{ClientConfig as RustlsClientConfig, ServerConfig as RustlsServerConfig};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, Notify, broadcast, mpsc, watch};

use crate::congestion::CongestionControllerFactory;
use crate::core::{ClientOptions, Core, ReadResult, ServerCoreOptions, TIMER_INTERVAL};
use crate::crypto::TlsSession;
use crate::error::QuicError;
use crate::session::SessionCache;
use crate::socket::{QuicUdpSocket, recv_from as udp_recv_from, send_to as udp_send_to};
use crate::wire::transport_parameters::TransportParameters;

type IncomingDatagram = (Vec<u8>, SocketAddr);
const MAX_CONCURRENT_ROUTES: usize = 4096;
const MAX_RETRY_REPLAY_ENTRIES: usize = 4096;

/// A client configuration for the QUIC endpoint.
#[derive(Clone)]
pub struct ClientConfig {
    /// TLS 1.3 client configuration.
    pub tls: Arc<RustlsClientConfig>,
    /// Local QUIC transport parameters advertised to the server.
    pub transport: TransportParameters,
    /// Preferred QUIC version first; later entries are Version Negotiation fallbacks.
    pub versions: Vec<u32>,
    /// Congestion-control algorithm used when `congestion_factory` is `None`.
    pub congestion: crate::profile::CongestionAlgorithm,
    /// Overrides the profile's built-in controller when present.
    pub congestion_factory: Option<Arc<dyn CongestionControllerFactory>>,
    /// Enable 0-RTT when a resumed TLS session offers early keys.
    pub enable_early_data: bool,
    /// Send a PING after this much receive inactivity.
    pub keep_alive: Option<std::time::Duration>,
    /// QUIC transport parameters remembered from prior authenticated sessions.
    pub session_cache: Option<Arc<SessionCache>>,
}

/// A server configuration for the QUIC endpoint.
#[derive(Clone)]
pub struct ServerConfig {
    /// TLS 1.3 server configuration.
    pub tls: Arc<RustlsServerConfig>,
    /// Local QUIC transport parameters advertised to clients.
    pub transport: TransportParameters,
    /// Require a Retry token before allocating connection state.
    ///
    /// This is the endpoint's address-validation mechanism: the token proves the
    /// client owns the source address before any handshake state is allocated,
    /// which is also what bounds a server's response amplification. Setting it to
    /// `false` on an internet-facing listener removes that bound; such a caller
    /// must supply its own address validation or upstream amplification limit.
    pub retry: bool,
    /// Congestion-control algorithm used for accepted connections.
    pub congestion: crate::profile::CongestionAlgorithm,
    /// Accept 0-RTT tickets using a stateful, single-use resumption cache.
    pub enable_early_data: bool,
}

/// Server-side connection policy that is not part of the wire profile.
#[derive(Clone, Default)]
pub struct ServerOptions {
    /// Send a PING after this much receive inactivity on every accepted
    /// connection. `None` disables server-initiated keep-alive.
    pub keep_alive: Option<std::time::Duration>,
    /// Overrides the server profile's built-in congestion controller.
    pub congestion_factory: Option<Arc<dyn CongestionControllerFactory>>,
}

impl std::fmt::Debug for ServerOptions {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ServerOptions")
            .field("keep_alive", &self.keep_alive)
            .field("congestion_factory", &self.congestion_factory.is_some())
            .finish()
    }
}

fn prepare_server_config(mut config: ServerConfig) -> ServerConfig {
    if config.enable_early_data {
        let mut tls = (*config.tls).clone();
        tls.max_early_data_size = u32::MAX;
        tls.session_storage = rustls::server::ServerSessionMemoryCache::new(1024);
        config.tls = Arc::new(tls);
    }
    config
}

/// A bound owned QUIC endpoint.
///
/// The endpoint owns the UDP demultiplexer: accepted connections need it alive
/// to keep receiving datagrams. Dropping the endpoint keeps already-accepted
/// connections alive and stops the demultiplexer when the last one ends;
/// [`Endpoint::close`] closes them eagerly and wakes pending waiters.
pub struct Endpoint {
    inner: Arc<EndpointInner>,
    driver: StdMutex<Option<tokio::task::JoinHandle<()>>>,
}

enum AcceptEvent {
    Connection(Connection),
    Failure(QuicError),
}

/// A failed accept that is not an endpoint shutdown.
#[derive(Debug)]
pub enum AcceptError {
    /// The endpoint was closed.
    EndpointClosed,
    /// A peer reached the endpoint but its QUIC/TLS handshake failed.
    Handshake(QuicError),
}

impl std::fmt::Display for AcceptError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EndpointClosed => formatter.write_str("endpoint closed"),
            Self::Handshake(error) => write!(formatter, "incoming handshake failed: {error}"),
        }
    }
}

impl std::error::Error for AcceptError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::EndpointClosed => None,
            Self::Handshake(error) => Some(error),
        }
    }
}

struct EndpointInner {
    udp: Arc<dyn QuicUdpSocket>,
    local: SocketAddr,
    routes: StdMutex<HashMap<Vec<u8>, mpsc::Sender<IncomingDatagram>>>,
    used_retry_tokens: StdMutex<HashMap<[u8; 16], u64>>,
    accept_tx: mpsc::Sender<AcceptEvent>,
    accept_rx: Mutex<mpsc::Receiver<AcceptEvent>>,
    server: Option<ServerConfig>,
    server_options: ServerOptions,
    reset_key: [u8; 32],
    retry_key: [u8; 32],
    cid_len: usize,
    closed: Arc<AtomicBool>,
    dropped: Arc<AtomicBool>,
    connections: Arc<AtomicUsize>,
    driver_stop: Arc<Notify>,
    close_tx: broadcast::Sender<()>,
    _close_guard: broadcast::Receiver<()>,
}

impl Endpoint {
    /// Bind a client endpoint on an ephemeral local port.
    pub async fn client() -> Result<Self, QuicError> {
        Self::bind("0.0.0.0:0", None, ServerOptions::default()).await
    }

    /// Bind a server endpoint.
    pub async fn server(address: &str, config: ServerConfig) -> Result<Self, QuicError> {
        Self::server_with_options(address, config, ServerOptions::default()).await
    }

    /// Bind a server endpoint with explicit connection policy.
    pub async fn server_with_options(
        address: &str,
        config: ServerConfig,
        options: ServerOptions,
    ) -> Result<Self, QuicError> {
        Self::bind(address, Some(prepare_server_config(config)), options).await
    }

    /// Bind a server endpoint over an abstract socket stack.
    ///
    /// The caller owns binding, socket configuration and ingress admission for
    /// the supplied socket. The endpoint drives exactly one socket for its
    /// lifetime; a caller that needs a new socket per connection builds a new
    /// endpoint.
    pub async fn server_with_socket(
        udp: Arc<dyn QuicUdpSocket>,
        config: ServerConfig,
    ) -> Result<Self, QuicError> {
        Self::server_with_socket_and_options(udp, config, ServerOptions::default()).await
    }

    /// Bind a server endpoint over an abstract socket stack with explicit
    /// connection policy.
    pub async fn server_with_socket_and_options(
        udp: Arc<dyn QuicUdpSocket>,
        config: ServerConfig,
        options: ServerOptions,
    ) -> Result<Self, QuicError> {
        Self::from_socket(udp, Some(prepare_server_config(config)), options).await
    }

    /// Bind a client endpoint over an already-configured tokio UDP socket.
    pub async fn client_with_udp(udp: UdpSocket) -> Result<Self, QuicError> {
        Self::client_with_socket(Arc::new(udp)).await
    }

    /// Bind a client endpoint over an abstract socket stack.
    ///
    /// The caller owns socket configuration and egress confinement: this is the
    /// seam for obfuscation and port-hopping wrappers, and it must be used only
    /// after the same checks [`crate::QuicConnector`] performs before it
    /// creates a socket.
    pub async fn client_with_socket(udp: Arc<dyn QuicUdpSocket>) -> Result<Self, QuicError> {
        Self::from_socket(udp, None, ServerOptions::default()).await
    }

    async fn bind(
        address: &str,
        server: Option<ServerConfig>,
        options: ServerOptions,
    ) -> Result<Self, QuicError> {
        let udp = UdpSocket::bind(address).await.map_err(QuicError::Socket)?;
        Self::from_socket(Arc::new(udp), server, options).await
    }

    async fn from_socket(
        udp: Arc<dyn QuicUdpSocket>,
        server: Option<ServerConfig>,
        server_options: ServerOptions,
    ) -> Result<Self, QuicError> {
        let local = udp.local_addr().map_err(QuicError::Socket)?;
        let (accept_tx, accept_rx) = mpsc::channel(64);
        let reset_key = random_bytes::<32>()?;
        let retry_key = random_bytes::<32>()?;
        let (close_tx, close_guard) = broadcast::channel(1);
        let inner = Arc::new(EndpointInner {
            udp,
            local,
            routes: StdMutex::new(HashMap::new()),
            used_retry_tokens: StdMutex::new(HashMap::new()),
            accept_tx,
            accept_rx: Mutex::new(accept_rx),
            server,
            server_options,
            reset_key,
            retry_key,
            cid_len: 8,
            closed: Arc::new(AtomicBool::new(false)),
            dropped: Arc::new(AtomicBool::new(false)),
            connections: Arc::new(AtomicUsize::new(0)),
            driver_stop: Arc::new(Notify::new()),
            close_tx,
            _close_guard: close_guard,
        });
        let driver = tokio::spawn(endpoint_driver(inner.clone()));
        Ok(Self {
            inner,
            driver: StdMutex::new(Some(driver)),
        })
    }

    /// Local socket address the endpoint is bound to.
    pub fn local_addr(&self) -> SocketAddr {
        self.inner.local
    }

    /// Connect to a server. Resolves once the QUIC handshake is established.
    pub async fn connect(
        &self,
        target: SocketAddr,
        server_name: &str,
        config: ClientConfig,
    ) -> Result<Connection, QuicError> {
        let connection = self.connect_early(target, server_name, config).await?;
        connection.wait_established().await?;
        Ok(connection)
    }

    /// Start a connection without waiting for the handshake.
    ///
    /// When a resumed session and cached transport parameters are available,
    /// the returned connection can open streams and emit 0-RTT data immediately.
    pub async fn connect_early(
        &self,
        target: SocketAddr,
        server_name: &str,
        config: ClientConfig,
    ) -> Result<Connection, QuicError> {
        if self.inner.closed.load(Ordering::SeqCst) {
            return Err(QuicError::Closed("endpoint closed".to_string()));
        }
        let local_cid = random_cid(8)?;
        let original_dcid = random_cid(8)?;
        let mut local_tp = config.transport;
        local_tp.initial_source_connection_id = Some(local_cid.clone());
        let session_key = server_name.to_string();
        let server_name = rustls::pki_types::ServerName::try_from(server_name.to_string())
            .map_err(|error| QuicError::Config(error.to_string()))?;
        let versions = if config.versions.is_empty() {
            vec![crate::wire::packet::VERSION_1]
        } else {
            config.versions.clone()
        };
        let version = versions[0];
        let core = Core::client(
            config.tls,
            server_name,
            original_dcid,
            local_cid.clone(),
            local_tp,
            ClientOptions {
                version,
                supported_versions: versions,
                congestion: config.congestion,
                congestion_factory: config.congestion_factory,
                early_data: config.enable_early_data,
                keep_alive: config.keep_alive,
                session_cache: config.session_cache,
                session_key,
            },
        )?;
        let (connection, outgoing) = spawn_connection(
            self.inner.clone(),
            target,
            core,
            None,
            vec![local_cid.clone()],
        )
        .await?;
        if let Some(sender) = connection.inner.incoming.clone() {
            self.inner
                .routes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(local_cid, sender);
        }
        send_outgoing(&self.inner.udp, target, outgoing).await;
        Ok(connection)
    }

    /// Accept the next established server connection.
    ///
    /// A failed incoming handshake is reported as [`AcceptError::Handshake`] and
    /// does not stop the listener; the caller decides whether to observe and
    /// continue or shut down.
    pub async fn accept(&self) -> Result<Connection, AcceptError> {
        let mut rx = self.inner.accept_rx.lock().await;
        let mut close_rx = self.inner.close_tx.subscribe();
        if self.inner.closed.load(Ordering::SeqCst) {
            return Err(AcceptError::EndpointClosed);
        }
        tokio::select! {
            event = rx.recv() => match event {
                Some(AcceptEvent::Connection(connection)) => Ok(connection),
                Some(AcceptEvent::Failure(error)) => {
                    Err(AcceptError::Handshake(error))
                }
                None => Err(AcceptError::EndpointClosed),
            },
            _ = close_rx.recv() => Err(AcceptError::EndpointClosed),
        }
    }

    /// Mark the endpoint closed, wake waiters, and abort the endpoint UDP driver task.
    pub fn close(&self) {
        self.inner.closed.store(true, Ordering::SeqCst);
        let _ = self.inner.close_tx.send(());
        self.inner.driver_stop.notify_one();
        if let Some(driver) = self.driver.lock().unwrap_or_else(|e| e.into_inner()).take() {
            driver.abort();
        }
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        self.inner.dropped.store(true, Ordering::SeqCst);
        self.inner.driver_stop.notify_one();
        if self.inner.connections.load(Ordering::SeqCst) == 0
            && let Some(driver) = self.driver.lock().unwrap_or_else(|e| e.into_inner()).take()
        {
            driver.abort();
        }
    }
}

async fn endpoint_driver(inner: Arc<EndpointInner>) {
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        if (inner.closed.load(Ordering::SeqCst) || inner.dropped.load(Ordering::SeqCst))
            && inner.connections.load(Ordering::SeqCst) == 0
        {
            break;
        }
        let received = tokio::select! {
            received = udp_recv_from(&*inner.udp, &mut buffer) => match received {
                Ok(received) => received,
                Err(_) => {
                    inner.closed.store(true, Ordering::SeqCst);
                    let _ = inner.close_tx.send(());
                    break;
                }
            },
            _ = inner.driver_stop.notified() => continue,
        };
        let datagram = buffer[..received.0].to_vec();
        let Some(dcid) = parse_dcid(&datagram, &inner.routes, inner.cid_len) else {
            if inner.server.is_some()
                && datagram.len() >= 22
                && datagram[0] & 0x80 == 0
                && datagram.len() > 1 + inner.cid_len
            {
                send_stateless_reset(
                    &inner,
                    received.1,
                    &datagram[1..1 + inner.cid_len],
                    datagram.len(),
                )
                .await;
            }
            continue;
        };
        let route = inner
            .routes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&dcid)
            .cloned();
        if let Some(route) = route {
            // Non-blocking dispatch so one congested connection cannot stall UDP
            // reception for every other connection sharing this endpoint.
            let _ = route.try_send((datagram, received.1));
            continue;
        }
        if inner.server.is_some()
            && datagram.len() >= 1200
            && datagram[0] & 0x80 != 0
            && let Some((version, dcid, scid)) = parse_long_cids(&datagram)
            && !matches!(
                version,
                crate::wire::packet::VERSION_1 | crate::wire::packet::VERSION_2
            )
        {
            let negotiation = crate::wire::packet::VersionNegotiation {
                destination_connection_id: scid,
                source_connection_id: dcid,
                versions: vec![
                    crate::wire::packet::VERSION_1,
                    crate::wire::packet::VERSION_2,
                ],
            };
            if let Ok(packet) = negotiation.encode() {
                let _ = udp_send_to(&*inner.udp, &packet, received.1).await;
            }
            continue;
        }
        // RFC 9000 §14.1: discard Initial datagrams smaller than 1200 bytes.
        if !inner.dropped.load(Ordering::SeqCst)
            && !inner.closed.load(Ordering::SeqCst)
            && let Some(server) = &inner.server
            && datagram.len() >= 1200
            && let Some(initial) = parse_initial(&datagram)
        {
            if inner.routes.lock().unwrap_or_else(|e| e.into_inner()).len() >= MAX_CONCURRENT_ROUTES
            {
                continue;
            }
            let (version, client_dcid, client_scid, token) = initial;
            let (original_dcid, local_cid) = if server.retry {
                if let Some(validated) = validate_retry_token(
                    &inner.retry_key,
                    received.1,
                    &client_dcid,
                    &token,
                    &inner.used_retry_tokens,
                ) {
                    validated
                } else {
                    let Ok(retry_scid) = random_cid(8) else {
                        continue;
                    };
                    let token =
                        issue_retry_token(&inner.retry_key, received.1, &client_dcid, &retry_scid);
                    if let Ok(packet) = crate::crypto::encode_retry(
                        version,
                        client_scid.clone(),
                        retry_scid,
                        token,
                        &client_dcid,
                    ) {
                        let _ = udp_send_to(&*inner.udp, &packet, received.1).await;
                    }
                    continue;
                }
            } else {
                let Ok(local_cid) = random_cid(inner.cid_len) else {
                    continue;
                };
                (client_dcid.clone(), local_cid)
            };
            let mut local_tp = server.transport.clone();
            local_tp.initial_source_connection_id = Some(local_cid.clone());
            local_tp.original_destination_connection_id = Some(original_dcid.clone());
            if server.retry {
                local_tp.retry_source_connection_id = Some(local_cid.clone());
            }
            local_tp.stateless_reset_token = Some(reset_token(&inner.reset_key, &local_cid));
            let tls = match TlsSession::server_with_version(
                server.tls.clone(),
                local_tp
                    .encode()
                    .map(|parameters| parameters.to_vec())
                    .unwrap_or_default(),
                version,
            ) {
                Ok(tls) => tls,
                Err(_) => continue,
            };
            let core = match Core::server(
                tls,
                client_dcid.clone(),
                local_cid.clone(),
                client_scid.clone(),
                local_tp,
                ServerCoreOptions {
                    version,
                    congestion: server.congestion,
                    congestion_factory: inner.server_options.congestion_factory.clone(),
                    keep_alive: inner.server_options.keep_alive,
                    address_validated: server.retry,
                },
            ) {
                Ok(core) => core,
                Err(_) => continue,
            };
            let (connection, outgoing) = match spawn_connection(
                inner.clone(),
                received.1,
                core,
                Some(datagram),
                vec![client_dcid.clone(), local_cid.clone()],
            )
            .await
            {
                Ok(value) => value,
                Err(error) => {
                    let _ = inner.accept_tx.try_send(AcceptEvent::Failure(error));
                    continue;
                }
            };
            {
                let mut routes = inner.routes.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(sender) = connection.inner.incoming.clone() {
                    routes.insert(client_dcid, sender.clone());
                    routes.insert(local_cid, sender);
                }
            }
            send_outgoing(&inner.udp, received.1, outgoing).await;
            let accept = inner.accept_tx.clone();
            tokio::spawn(async move {
                let mut established = connection.inner.established.subscribe();
                let mut closed = connection.inner.closed.subscribe();
                if !*established.borrow() {
                    tokio::select! {
                        _ = established.changed() => {}
                        _ = closed.changed() => {}
                    }
                }
                let event = if *established.borrow() {
                    Some(AcceptEvent::Connection(connection))
                } else {
                    closed
                        .borrow()
                        .as_ref()
                        .map(|error| AcceptEvent::Failure(clone_error(error)))
                };
                if let Some(event) = event {
                    let _ = accept.try_send(event);
                }
            });
        }
    }
}

struct ConnectionInner {
    core: StdMutex<Core>,
    notify: Arc<Notify>,
    readable: Notify,
    driver_stop: Arc<Notify>,
    established: watch::Sender<bool>,
    closed: watch::Sender<Option<Arc<QuicError>>>,
    close_rx: broadcast::Receiver<()>,
    endpoint: Arc<EndpointInner>,
    route_keys: Vec<Vec<u8>>,
    incoming: Option<mpsc::Sender<IncomingDatagram>>,
    peer: StdMutex<SocketAddr>,
    candidate: StdMutex<Option<SocketAddr>>,
    local: SocketAddr,
}

fn remove_route_keys(endpoint: &EndpointInner, route_keys: &[Vec<u8>]) {
    let mut routes = endpoint.routes.lock().unwrap_or_else(|e| e.into_inner());
    for key in route_keys {
        routes.remove(key);
    }
}

fn remove_routes(inner: &ConnectionInner) {
    remove_route_keys(&inner.endpoint, &inner.route_keys);
}

impl Drop for ConnectionInner {
    fn drop(&mut self) {
        self.driver_stop.notify_one();
        remove_routes(self);
        let remaining = self
            .endpoint
            .connections
            .fetch_sub(1, Ordering::SeqCst)
            .saturating_sub(1);
        if (self.endpoint.closed.load(Ordering::SeqCst)
            || self.endpoint.dropped.load(Ordering::SeqCst))
            && remaining == 0
        {
            self.endpoint.driver_stop.notify_one();
        }
    }
}

/// An established or handshaking owned QUIC connection.
#[derive(Clone)]
pub struct Connection {
    inner: Arc<ConnectionInner>,
}

impl Connection {
    /// Current remote peer socket address for this connection.
    pub fn remote_address(&self) -> SocketAddr {
        *self.inner.peer.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Local socket address bound by the owning endpoint.
    pub fn local_address(&self) -> SocketAddr {
        self.inner.local
    }

    /// Current smoothed round-trip time estimate, once an RTT sample has been measured.
    pub fn rtt(&self) -> Option<std::time::Duration> {
        self.inner
            .core
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .rtt()
    }

    /// The path MTU validated by DPLPMTUD, in bytes.
    pub fn path_mtu(&self) -> usize {
        self.inner
            .core
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .path_mtu()
    }

    /// Whether the peer advertised reliable partial stream reset.
    pub fn peer_reset_stream_at(&self) -> bool {
        self.inner
            .core
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .peer_reset_stream_at()
    }

    /// The peer's certificate chain, when the handshake presented one.
    pub fn peer_certificates(&self) -> Option<Vec<rustls::pki_types::CertificateDer<'static>>> {
        self.inner
            .core
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .peer_certificates()
    }

    /// Maximum unreliable datagram payload size accepted by the peer, if enabled.
    pub fn max_datagram_size(&self) -> Option<usize> {
        self.inner
            .core
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .max_datagram_size()
    }

    /// Queue one RFC 9221 unreliable datagram for transmission and flush it to
    /// the socket so dropping the handle immediately after returning does not
    /// lose the packet.
    pub async fn send_datagram(&self, data: Bytes) -> Result<(), QuicError> {
        {
            let mut core = self.inner.core.lock().unwrap_or_else(|e| e.into_inner());
            core.send_datagram(data)?;
        }
        flush_outgoing(&self.inner).await;
        self.inner.notify.notify_one();
        Ok(())
    }

    fn closed_error(&self) -> Option<QuicError> {
        if self.inner.endpoint.closed.load(Ordering::SeqCst) {
            return Some(QuicError::Closed("endpoint closed".to_string()));
        }
        if let Some(error) = self.inner.closed.borrow().as_ref() {
            return Some(clone_error(error));
        }
        if self
            .inner
            .core
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_closed()
        {
            return Some(QuicError::Closed("connection closed".to_string()));
        }
        None
    }

    /// Wait for and return the next received RFC 9221 unreliable datagram.
    pub async fn recv_datagram(&self) -> Result<Bytes, QuicError> {
        let mut close_rx = self.inner.close_rx.resubscribe();
        loop {
            let notified = self.inner.readable.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let datagram = {
                let mut core = self.inner.core.lock().unwrap_or_else(|e| e.into_inner());
                core.recv_datagram()
            };
            if let Some(datagram) = datagram {
                return Ok(datagram);
            }
            if let Some(error) = self.closed_error() {
                return Err(error);
            }
            tokio::select! {
                _ = notified => {}
                _ = close_rx.recv() => {
                    return Err(QuicError::Closed("endpoint closed".to_string()));
                }
            }
        }
    }

    /// Whether 0-RTT early data keys are available on this connection.
    pub fn early_data_available(&self) -> bool {
        self.inner
            .core
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .early_data_available()
    }

    /// Whether the peer accepted 0-RTT early data during the handshake.
    pub fn early_data_accepted(&self) -> bool {
        self.inner
            .core
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .early_data_accepted()
    }

    /// Wait for the handshake, surfacing a failure instead of waiting forever.
    pub async fn wait_established(&self) -> Result<(), QuicError> {
        let mut established = self.inner.established.subscribe();
        let mut closed = self.inner.closed.subscribe();
        let mut close_rx = self.inner.close_rx.resubscribe();
        loop {
            if self.inner.endpoint.closed.load(Ordering::SeqCst) {
                return Err(QuicError::Closed("endpoint closed".to_string()));
            }
            if *established.borrow() {
                return Ok(());
            }
            if let Some(error) = closed.borrow().as_ref() {
                return Err(clone_error(error));
            }
            tokio::select! {
                changed = established.changed() => {
                    if changed.is_err() {
                        return Err(QuicError::Closed(
                            "connection task ended before the handshake completed".to_string(),
                        ));
                    }
                }
                changed = closed.changed() => {
                    if changed.is_err() {
                        return Err(QuicError::Closed(
                            "connection task ended before the handshake completed".to_string(),
                        ));
                    }
                }
                _ = close_rx.recv() => {
                    return Err(QuicError::Closed("endpoint closed".to_string()));
                }
            }
        }
    }

    /// Whether the QUIC handshake has completed and 1-RTT keys are established.
    pub fn is_established(&self) -> bool {
        self.inner
            .core
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_established()
    }

    /// Whether the connection has closed, locally or by peer.
    pub fn is_closed(&self) -> bool {
        self.inner.endpoint.closed.load(Ordering::SeqCst)
            || self.inner.closed.borrow().is_some()
            || self
                .inner
                .core
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_closed()
    }

    /// Wait until the connection or its owning endpoint has closed.
    pub async fn closed(&self) {
        let mut closed = self.inner.closed.subscribe();
        let mut close_rx = self.inner.close_rx.resubscribe();
        if self.inner.endpoint.closed.load(Ordering::SeqCst) || closed.borrow().is_some() {
            return;
        }
        tokio::select! {
            _ = closed.changed() => {}
            _ = close_rx.recv() => {}
        }
    }

    /// Initiate a 1-RTT key update (RFC 9001 Section 6).
    pub fn initiate_key_update(&self) -> Result<(), QuicError> {
        {
            let mut core = self.inner.core.lock().unwrap_or_else(|e| e.into_inner());
            core.initiate_key_update()?;
        }
        self.inner.notify.notify_one();
        Ok(())
    }

    /// Close the connection. The reason is a short diagnostic and is truncated
    /// to keep the CONNECTION_CLOSE frame inside one packet.
    pub fn close(&self, code: u64, reason: &str) {
        {
            let mut core = self.inner.core.lock().unwrap_or_else(|e| e.into_inner());
            core.close(code, reason);
        }
        self.inner.notify.notify_one();
    }

    /// Open a new locally-initiated bidirectional stream.
    pub async fn open_bi(&self) -> Result<(SendStream, RecvStream), QuicError> {
        let id = {
            let mut core = self.inner.core.lock().unwrap_or_else(|e| e.into_inner());
            core.open_bi()?
        };
        self.inner.notify.notify_one();
        Ok((
            SendStream {
                inner: self.inner.clone(),
                id,
            },
            RecvStream {
                inner: self.inner.clone(),
                id,
            },
        ))
    }

    /// Open a new locally-initiated unidirectional send stream.
    pub async fn open_uni(&self) -> Result<SendStream, QuicError> {
        let id = {
            let mut core = self.inner.core.lock().unwrap_or_else(|e| e.into_inner());
            core.open_uni()?
        };
        self.inner.notify.notify_one();
        Ok(SendStream {
            inner: self.inner.clone(),
            id,
        })
    }

    /// Accept the next peer-initiated bidirectional stream.
    pub async fn accept_bi(&self) -> Result<(SendStream, RecvStream), QuicError> {
        let mut close_rx = self.inner.close_rx.resubscribe();
        loop {
            let notified = self.inner.readable.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let id = {
                let mut core = self.inner.core.lock().unwrap_or_else(|e| e.into_inner());
                core.accept_bi()
            };
            if let Some(id) = id {
                return Ok((
                    SendStream {
                        inner: self.inner.clone(),
                        id,
                    },
                    RecvStream {
                        inner: self.inner.clone(),
                        id,
                    },
                ));
            }
            if let Some(error) = self.closed_error() {
                return Err(error);
            }
            tokio::select! {
                _ = notified => {}
                _ = close_rx.recv() => {
                    return Err(QuicError::Closed("endpoint closed".to_string()));
                }
            }
        }
    }

    /// Accept the next peer-initiated unidirectional receive stream.
    pub async fn accept_uni(&self) -> Result<RecvStream, QuicError> {
        let mut close_rx = self.inner.close_rx.resubscribe();
        loop {
            let notified = self.inner.readable.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let id = {
                let mut core = self.inner.core.lock().unwrap_or_else(|e| e.into_inner());
                core.accept_uni()
            };
            if let Some(id) = id {
                return Ok(RecvStream {
                    inner: self.inner.clone(),
                    id,
                });
            }
            if let Some(error) = self.closed_error() {
                return Err(error);
            }
            tokio::select! {
                _ = notified => {}
                _ = close_rx.recv() => {
                    return Err(QuicError::Closed("endpoint closed".to_string()));
                }
            }
        }
    }
}

/// A send half of an owned QUIC stream.
#[derive(Clone)]
pub struct SendStream {
    inner: Arc<ConnectionInner>,
    id: u64,
}

impl SendStream {
    /// Numeric QUIC stream ID.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Queue `data` for transmission on this stream.
    pub async fn write_all(&mut self, data: &[u8]) -> Result<(), QuicError> {
        {
            let mut core = self.inner.core.lock().unwrap_or_else(|e| e.into_inner());
            core.write(self.id, data)?;
        }
        self.inner.notify.notify_one();
        Ok(())
    }

    /// Signal the end of the send stream (`FIN`) and flush queued packets to
    /// the socket so dropping the stream or connection immediately after
    /// returning still transmits the final flight.
    pub async fn finish(&mut self) -> Result<(), QuicError> {
        {
            let mut core = self.inner.core.lock().unwrap_or_else(|e| e.into_inner());
            core.finish(self.id)?;
        }
        flush_outgoing(&self.inner).await;
        self.inner.notify.notify_one();
        Ok(())
    }

    /// Abruptly terminate the send stream with an application error `code` (`RESET_STREAM`).
    pub fn reset(&mut self, code: u64) {
        {
            let mut core = self.inner.core.lock().unwrap_or_else(|e| e.into_inner());
            core.reset(self.id, code);
        }
        self.inner.notify.notify_one();
    }

    /// Reset the stream after reliably delivering its prefix up to
    /// `reliable_size` bytes.
    pub fn reset_at(&mut self, code: u64, reliable_size: u64) -> Result<(), QuicError> {
        {
            let mut core = self.inner.core.lock().unwrap_or_else(|e| e.into_inner());
            core.reset_at(self.id, code, reliable_size)?;
        }
        self.inner.notify.notify_one();
        Ok(())
    }
}

/// A receive half of an owned QUIC stream.
#[derive(Clone)]
pub struct RecvStream {
    inner: Arc<ConnectionInner>,
    id: u64,
}

impl RecvStream {
    /// Numeric QUIC stream ID.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Read up to `max` bytes from the stream, returning `Ok(None)` on clean `FIN`.
    pub async fn read(&mut self, max: usize) -> Result<Option<Bytes>, QuicError> {
        let mut close_rx = self.inner.close_rx.resubscribe();
        loop {
            let notified = self.inner.readable.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let result = {
                let mut core = self.inner.core.lock().unwrap_or_else(|e| e.into_inner());
                core.read(self.id, max)?
            };
            match result {
                ReadResult::Data(data) => return Ok(Some(data)),
                ReadResult::Fin => return Ok(None),
                ReadResult::Reset(code) => {
                    return Err(QuicError::Stream(format!(
                        "stream reset by peer with application code {code}"
                    )));
                }
                ReadResult::Pending => {
                    if self.inner.endpoint.closed.load(Ordering::SeqCst) {
                        return Err(QuicError::Closed("endpoint closed".to_string()));
                    }
                    if let Some(error) = self.inner.closed.borrow().as_ref() {
                        return Err(clone_error(error));
                    }
                    if self
                        .inner
                        .core
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .is_closed()
                    {
                        return Err(QuicError::Closed("connection closed".to_string()));
                    }
                    tokio::select! {
                        _ = notified => {}
                        _ = close_rx.recv() => {
                            return Err(QuicError::Closed("endpoint closed".to_string()));
                        }
                    }
                }
            }
        }
    }

    /// Request that the peer stop transmitting on this stream (`STOP_SENDING`).
    pub fn stop(&mut self, code: u64) {
        {
            let mut core = self.inner.core.lock().unwrap_or_else(|e| e.into_inner());
            core.stop_sending(self.id, code);
        }
        self.inner.notify.notify_one();
    }
}

async fn flush_outgoing(inner: &ConnectionInner) {
    let outgoing = {
        let mut core = inner.core.lock().unwrap_or_else(|e| e.into_inner());
        let _ = core.poll_transmit();
        core.take_outgoing()
    };
    if !outgoing.is_empty() {
        let target = *inner.peer.lock().unwrap_or_else(|e| e.into_inner());
        send_outgoing(&inner.endpoint.udp, target, outgoing).await;
    }
}

fn clone_error(error: &QuicError) -> QuicError {
    match error {
        QuicError::Dns { host, detail } => QuicError::Dns {
            host: host.clone(),
            detail: detail.clone(),
        },
        QuicError::Socket(error) => {
            QuicError::Socket(std::io::Error::new(error.kind(), error.to_string()))
        }
        QuicError::Connect(message) => QuicError::Connect(message.clone()),
        QuicError::Confinement(refused) => QuicError::Confinement(*refused),
        QuicError::Timeout => QuicError::Timeout,
        QuicError::Stream(message) => QuicError::Stream(message.clone()),
        QuicError::DatagramTooLarge { max, size } => QuicError::DatagramTooLarge {
            max: *max,
            size: *size,
        },
        QuicError::DatagramsNotSupported => QuicError::DatagramsNotSupported,
        QuicError::Tls(message) => QuicError::Tls(message.clone()),
        QuicError::Config(message) => QuicError::Config(message.clone()),
        QuicError::Protocol(message) => QuicError::Protocol(message.clone()),
        QuicError::Closed(message) => QuicError::Closed(message.clone()),
    }
}

async fn spawn_connection(
    endpoint: Arc<EndpointInner>,
    peer: SocketAddr,
    core: Core,
    first: Option<Vec<u8>>,
    route_keys: Vec<Vec<u8>>,
) -> Result<(Connection, Vec<Vec<u8>>), QuicError> {
    let (incoming_tx, mut incoming_rx) = mpsc::channel::<IncomingDatagram>(64);
    let (established_tx, _) = watch::channel(false);
    let (closed_tx, _) = watch::channel(None);
    let notify = Arc::new(Notify::new());
    let driver_stop = Arc::new(Notify::new());
    endpoint.connections.fetch_add(1, Ordering::SeqCst);
    let inner = Arc::new(ConnectionInner {
        core: StdMutex::new(core),
        notify: notify.clone(),
        readable: Notify::new(),
        driver_stop: driver_stop.clone(),
        established: established_tx,
        closed: closed_tx,
        close_rx: endpoint.close_tx.subscribe(),
        endpoint: endpoint.clone(),
        route_keys: route_keys.clone(),
        incoming: Some(incoming_tx.clone()),
        peer: StdMutex::new(peer),
        candidate: StdMutex::new(None),
        local: endpoint.local,
    });
    let connection = Connection {
        inner: inner.clone(),
    };
    let outgoing = {
        let mut core = inner.core.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(first) = first {
            let authenticated = core.receive(&first)?;
            if !authenticated {
                return Err(QuicError::Protocol(
                    "initial packet could not be decrypted".to_string(),
                ));
            }
        }
        core.poll_transmit()?;
        core.take_outgoing()
    };
    let weak_inner: Weak<ConnectionInner> = Arc::downgrade(&inner);
    let udp = endpoint.udp.clone();
    let mut close_rx = endpoint.close_tx.subscribe();
    tokio::spawn(async move {
        let mut timer = tokio::time::interval(TIMER_INTERVAL);
        enum Event {
            Incoming(Option<IncomingDatagram>),
            Notified,
            Closed,
            Tick,
            Dropped,
        }
        loop {
            // Hold NO strong `Arc<ConnectionInner>` across `.await` points so
            // dropping the last public `Connection`/`SendStream`/`RecvStream`
            // triggers `ConnectionInner::drop` and stops this task cleanly.
            let event = tokio::select! {
                msg = incoming_rx.recv() => Event::Incoming(msg),
                _ = notify.notified() => Event::Notified,
                _ = driver_stop.notified() => Event::Dropped,
                _ = close_rx.recv() => Event::Closed,
                _ = timer.tick() => Event::Tick,
            };
            if matches!(event, Event::Dropped) {
                remove_route_keys(&endpoint, &route_keys);
                break;
            }
            let Some(driver_inner) = weak_inner.upgrade() else {
                remove_route_keys(&endpoint, &route_keys);
                break;
            };
            let mut outgoing: Vec<Vec<u8>> = Vec::new();
            let mut challenge_packet: Option<(Vec<u8>, SocketAddr)> = None;
            let mut close_error: Option<QuicError> = None;
            match event {
                Event::Dropped => unreachable!(),
                Event::Incoming(Some((datagram, source))) => {
                    let current = *driver_inner.peer.lock().unwrap_or_else(|e| e.into_inner());
                    let mut core = driver_inner.core.lock().unwrap_or_else(|e| e.into_inner());
                    match core.receive(&datagram) {
                        Err(error) => {
                            close_error = Some(error);
                        }
                        Ok(false) => {
                            // Undecryptable or replayed packet: silently ignore without
                            // touching peer/candidate addresses or tearing down the connection.
                        }
                        Ok(true) => {
                            // RFC 9000 §9: only initiate path validation AFTER a packet
                            // from `source` has been authenticated. Never send normal
                            // application traffic to an unvalidated candidate.
                            if source != current && !core.migration_disabled() {
                                if core.path_validated() {
                                    let candidate = *driver_inner
                                        .candidate
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner());
                                    if candidate == Some(source) {
                                        *driver_inner
                                            .peer
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner()) = source;
                                        *driver_inner
                                            .candidate
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner()) = None;
                                    }
                                } else {
                                    let known_candidate = *driver_inner
                                        .candidate
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner());
                                    if known_candidate != Some(source)
                                        && let Ok(challenge) = random_bytes::<8>()
                                        && let Ok(Some(pkt)) =
                                            core.build_path_challenge_packet(challenge)
                                    {
                                        *driver_inner
                                            .candidate
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner()) = Some(source);
                                        challenge_packet = Some((pkt, source));
                                    }
                                }
                            } else if core.path_validated() {
                                let candidate = *driver_inner
                                    .candidate
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner());
                                if let Some(candidate) = candidate {
                                    *driver_inner.peer.lock().unwrap_or_else(|e| e.into_inner()) =
                                        candidate;
                                    *driver_inner
                                        .candidate
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner()) = None;
                                }
                            }
                            let _ = core.poll_transmit();
                            outgoing = core.take_outgoing();
                            if core.is_closed() {
                                close_error =
                                    Some(QuicError::Closed("connection closed".to_string()));
                            }
                            driver_inner.readable.notify_waiters();
                        }
                    }
                }
                Event::Incoming(None) => {
                    close_error = Some(QuicError::Closed("endpoint closed".to_string()));
                }
                Event::Notified => {
                    let mut core = driver_inner.core.lock().unwrap_or_else(|e| e.into_inner());
                    let _ = core.poll_transmit();
                    outgoing = core.take_outgoing();
                    if core.is_closed() {
                        close_error = Some(QuicError::Closed("connection closed".to_string()));
                    }
                }
                Event::Closed => {
                    close_error = Some(QuicError::Closed("endpoint closed".to_string()));
                }
                Event::Tick => {
                    let mut core = driver_inner.core.lock().unwrap_or_else(|e| e.into_inner());
                    let _ = core.handle_timeout();
                    let _ = core.poll_transmit();
                    outgoing = core.take_outgoing();
                    if core.is_closed() {
                        close_error = Some(QuicError::Closed("connection closed".to_string()));
                    }
                }
            }
            let target = *driver_inner.peer.lock().unwrap_or_else(|e| e.into_inner());
            let established = driver_inner
                .core
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_established();
            if established && !*driver_inner.established.borrow() {
                let _ = driver_inner.established.send(true);
            }
            if close_error.is_none()
                && driver_inner
                    .core
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_closed()
            {
                close_error = Some(QuicError::Closed("connection closed".to_string()));
            }
            drop(driver_inner);
            if let Some((pkt, candidate_addr)) = challenge_packet {
                let _ = udp_send_to(&*udp, &pkt, candidate_addr).await;
            }
            for datagram in outgoing {
                if let Err(error) = udp_send_to(&*udp, &datagram, target).await {
                    close_error = Some(QuicError::Socket(error));
                    break;
                }
            }
            if let Some(error) = close_error {
                remove_route_keys(&endpoint, &route_keys);
                if let Some(driver_inner) = weak_inner.upgrade() {
                    let _ = driver_inner.closed.send(Some(Arc::new(error)));
                    driver_inner.readable.notify_waiters();
                }
                break;
            }
        }
    });
    Ok((connection, outgoing))
}

async fn send_outgoing(udp: &Arc<dyn QuicUdpSocket>, peer: SocketAddr, outgoing: Vec<Vec<u8>>) {
    for datagram in outgoing {
        let _ = udp_send_to(&**udp, &datagram, peer).await;
    }
}

fn parse_dcid(
    datagram: &[u8],
    routes: &StdMutex<HashMap<Vec<u8>, mpsc::Sender<IncomingDatagram>>>,
    cid_len: usize,
) -> Option<Vec<u8>> {
    if datagram.len() < 5 {
        return None;
    }
    if datagram[0] & 0x80 != 0 {
        let dcid_len = *datagram.get(5)? as usize;
        if datagram.len() < 6 + dcid_len {
            return None;
        }
        return Some(datagram[6..6 + dcid_len].to_vec());
    }
    if datagram.len() <= 1 + cid_len {
        return None;
    }
    let candidate = datagram[1..1 + cid_len].to_vec();
    let routes = routes.lock().unwrap_or_else(|e| e.into_inner());
    routes.contains_key(&candidate).then_some(candidate)
}

fn parse_long_cids(datagram: &[u8]) -> Option<(u32, Vec<u8>, Vec<u8>)> {
    if datagram.len() < 6 || datagram[0] & 0x80 == 0 {
        return None;
    }
    let version = u32::from_be_bytes([datagram[1], datagram[2], datagram[3], datagram[4]]);
    let mut cursor = &datagram[5..];
    let dcid_len = usize::from(*cursor.first()?);
    if dcid_len > 20 || cursor.len() < 1 + dcid_len + 1 {
        return None;
    }
    let dcid = cursor[1..1 + dcid_len].to_vec();
    cursor = &cursor[1 + dcid_len..];
    let scid_len = usize::from(*cursor.first()?);
    if scid_len > 20 || cursor.len() < 1 + scid_len {
        return None;
    }
    let scid = cursor[1..1 + scid_len].to_vec();
    Some((version, dcid, scid))
}

type InitialHeader = (u32, Vec<u8>, Vec<u8>, Vec<u8>);

fn parse_initial(datagram: &[u8]) -> Option<InitialHeader> {
    if datagram.len() < 6 || datagram[0] & 0x80 == 0 {
        return None;
    }
    let version = u32::from_be_bytes([datagram[1], datagram[2], datagram[3], datagram[4]]);
    let ty = (datagram[0] & 0x30) >> 4;
    let initial_type = match version {
        crate::wire::packet::VERSION_1 => 0,
        crate::wire::packet::VERSION_2 => 1,
        _ => return None,
    };
    if ty != initial_type {
        return None;
    }
    let mut cursor = &datagram[5..];
    let dcid_len = usize::from(*cursor.first()?);
    if dcid_len > 20 || cursor.len() < 1 + dcid_len + 1 {
        return None;
    }
    let dcid = cursor[1..1 + dcid_len].to_vec();
    cursor = &cursor[1 + dcid_len..];
    let scid_len = usize::from(*cursor.first()?);
    if scid_len > 20 || cursor.len() < 1 + scid_len + 1 {
        return None;
    }
    let scid = cursor[1..1 + scid_len].to_vec();
    cursor = &cursor[1 + scid_len..];
    let token_len = usize::try_from(crate::wire::varint::decode(&mut cursor).ok()?).ok()?;
    if cursor.len() < token_len {
        return None;
    }
    let token = cursor[..token_len].to_vec();
    Some((version, dcid, scid, token))
}

fn ip_octets(ip: std::net::IpAddr) -> [u8; 16] {
    match ip {
        std::net::IpAddr::V4(ip) => ip.to_ipv6_mapped().octets(),
        std::net::IpAddr::V6(ip) => ip.octets(),
    }
}

fn issue_retry_token(
    key: &[u8; 32],
    peer: SocketAddr,
    original_dcid: &[u8],
    retry_scid: &[u8],
) -> Vec<u8> {
    use aws_lc_rs::hmac;
    let mut payload = Vec::new();
    payload.push(1u8);
    payload.extend_from_slice(&ip_octets(peer.ip()));
    payload.extend_from_slice(&peer.port().to_be_bytes());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    payload.extend_from_slice(&now.to_be_bytes());
    payload.push(original_dcid.len() as u8);
    payload.extend_from_slice(original_dcid);
    payload.push(retry_scid.len() as u8);
    payload.extend_from_slice(retry_scid);
    let hmac_key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&hmac_key, &payload);
    payload.extend_from_slice(&tag.as_ref()[..16]);
    payload
}

fn validate_retry_token(
    key: &[u8; 32],
    peer: SocketAddr,
    client_dcid: &[u8],
    token: &[u8],
    used_tokens: &StdMutex<HashMap<[u8; 16], u64>>,
) -> Option<(Vec<u8>, Vec<u8>)> {
    use aws_lc_rs::hmac;
    if token.len() < 1 + 16 + 2 + 8 + 1 + 1 + 16 || token[0] != 1 {
        return None;
    }
    let payload_len = token.len() - 16;
    let (payload, tag) = token.split_at(payload_len);
    let hmac_key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let expected = hmac::sign(&hmac_key, payload);
    if aws_lc_rs::constant_time::verify_slices_are_equal(&expected.as_ref()[..16], tag).is_err() {
        return None;
    }
    let mut cursor = &payload[1..];
    let ip = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&cursor[..16]).ok()?);
    cursor = &cursor[16..];
    let port = u16::from_be_bytes([cursor[0], cursor[1]]);
    cursor = &cursor[2..];
    let timestamp = u64::from_be_bytes(<[u8; 8]>::try_from(&cursor[..8]).ok()?);
    cursor = &cursor[8..];
    let expected = std::net::Ipv6Addr::from(ip_octets(peer.ip()));
    if ip != expected || port != peer.port() {
        return None;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    if now.saturating_sub(timestamp) > 60 || timestamp > now.saturating_add(5) {
        return None;
    }
    let odcid_len = usize::from(*cursor.first()?);
    if cursor.len() < 1 + odcid_len + 1 {
        return None;
    }
    let odcid = cursor[1..1 + odcid_len].to_vec();
    cursor = &cursor[1 + odcid_len..];
    let scid_len = usize::from(*cursor.first()?);
    if cursor.len() < 1 + scid_len {
        return None;
    }
    let retry_scid = cursor[1..1 + scid_len].to_vec();
    // RFC 9000 §8.1.3: client's retried Initial DCID must equal the Retry SCID.
    if client_dcid != retry_scid.as_slice() {
        return None;
    }
    // Single-use replay defense within the 60s token lifetime.
    let tag_key: [u8; 16] = tag.try_into().ok()?;
    {
        let mut seen = used_tokens.lock().unwrap_or_else(|e| e.into_inner());
        seen.retain(|_, ts| now.saturating_sub(*ts) <= 65);
        if seen.contains_key(&tag_key) {
            return None;
        }
        if seen.len() >= MAX_RETRY_REPLAY_ENTRIES {
            return None;
        }
        seen.insert(tag_key, now);
    }
    Some((odcid, retry_scid))
}

async fn send_stateless_reset(
    inner: &EndpointInner,
    peer: SocketAddr,
    destination_connection_id: &[u8],
    trigger_len: usize,
) {
    // RFC 9000 §10.3.3: a Stateless Reset MUST be strictly shorter than the
    // triggering packet to prevent amplification and reset loops.
    if trigger_len < 22 {
        return;
    }
    let len = (trigger_len - 1).min(64);
    let mut reset = vec![0u8; len];
    if random_bytes_into(&mut reset).is_err() {
        return;
    }
    reset[0] = 0x40 | (reset[0] & 0x3f);
    let token = reset_token(&inner.reset_key, destination_connection_id);
    reset[len - 16..].copy_from_slice(&token);
    let _ = udp_send_to(&*inner.udp, &reset, peer).await;
}

fn reset_token(key: &[u8; 32], connection_id: &[u8]) -> [u8; 16] {
    use aws_lc_rs::hmac;
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&key, connection_id);
    let mut token = [0u8; 16];
    token.copy_from_slice(&tag.as_ref()[..16]);
    token
}

fn random_bytes<const N: usize>() -> Result<[u8; N], QuicError> {
    let mut bytes = [0u8; N];
    random_bytes_into(&mut bytes)?;
    Ok(bytes)
}

fn random_bytes_into(bytes: &mut [u8]) -> Result<(), QuicError> {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
        .secure_random
        .fill(bytes)
        .map_err(|_| QuicError::Config("secure random is unavailable".to_string()))
}

fn random_cid(len: usize) -> Result<Vec<u8>, QuicError> {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let mut cid = vec![0u8; len];
    provider
        .secure_random
        .fill(&mut cid)
        .map_err(|_| QuicError::Config("secure random is unavailable".to_string()))?;
    Ok(cid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{DigitallySignedStruct, SignatureScheme};

    #[derive(Debug)]
    struct AcceptAny;

    impl ServerCertVerifier for AcceptAny {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![SignatureScheme::ED25519]
        }
    }

    fn client_config() -> std::sync::Arc<rustls::ClientConfig> {
        let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .dangerous()
            .with_custom_certificate_verifier(std::sync::Arc::new(AcceptAny))
            .with_no_client_auth();
        config.alpn_protocols = vec![b"h3".to_vec()];
        std::sync::Arc::new(config)
    }

    #[tokio::test]
    async fn a_closed_connection_removes_its_endpoint_route() {
        let endpoint = Endpoint::client().await.expect("endpoint");
        let sink = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("sink");
        let connection = endpoint
            .connect_early(
                sink.local_addr().expect("sink address"),
                "localhost",
                ClientConfig {
                    tls: client_config(),
                    transport: TransportParameters {
                        max_idle_timeout: Some(1_000),
                        ..TransportParameters::default()
                    },
                    versions: vec![crate::wire::packet::VERSION_1],
                    congestion: crate::profile::CongestionAlgorithm::NewReno,
                    congestion_factory: None,
                    keep_alive: None,
                    enable_early_data: false,
                    session_cache: None,
                },
            )
            .await
            .expect("connect early");
        assert_eq!(
            endpoint
                .inner
                .routes
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .len(),
            1
        );
        connection.close(0, "done");
        connection.closed().await;
        for _ in 0..50 {
            if endpoint
                .inner
                .routes
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .is_empty()
            {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("the closed connection left its route behind");
    }
}
