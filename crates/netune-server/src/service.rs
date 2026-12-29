//! The listener: accept, admit, trace, dispatch, drain.
//!
//! This module owns the TCP listener; with the `http3` feature, `crate::h3` owns the peer
//! QUIC endpoint. Neither is ever reached from `netune` (`[INV-SERVER-01]`). Everything it does per connection is ordered, and the order is the design:
//!
//! ```text
//! accept ─► permit ─► trace origin ─► protocol? ─► serve ─► drain ─► release
//! ```
//!
//! 1. **Permit before work.** A connection that cannot be admitted is closed before a trace ring is
//!    allocated or a byte is read (`[INV-SERVER-05]`). Shedding is explicit and immediate; queueing
//!    without limit turns a burst into an OOM.
//! 2. **Trace origin at accept.** The earliest fact a server can know is the kernel handover, so that
//!    is offset 0 of an ingress trace (`[INV-SERVER-02]`). Every later span is a derivation from it.
//! 3. **Protocol decided once, from the first bytes.** HTTP/1.1 or prior-knowledge HTTP/2; ALPN
//!    decides for TLS. Never both on one socket, because an in-place upgrade is a request-smuggling
//!    surface and a second parser.
//! 4. **Drain, then close.** On shutdown the listener stops accepting, in-flight exchanges finish up
//!    to a deadline, and only then are sockets closed (`[INV-SERVER-06]`).
//!
//! # Concurrency model
//!
//! One spawned task per connection, taken from the caller's runtime; inside HTTP/1.1 that task serves
//! one exchange at a time, and inside HTTP/2 it multiplexes streams over one writer. There is no
//! thread pool and no per-request spawn at this layer: a task that lives for the connection is what
//! makes the trace ring, the codec buffer and the permit share one lifetime, and it is what makes a
//! drain possible at all.

use std::net::SocketAddr;
use std::sync::Arc;

use crate::listener::wait_for_drain;
use netune_trace::{
    DiagnosticCode, DiagnosticPhase, DiagnosticTable, EventLog, Fidelity, TraceMeta,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

use crate::config::{ListenerEvent, ProtocolVia, ServerConfig, TraceObserver, emit_listener};
use crate::handler::Handler;
use crate::lifecycle::Report;

/// One finished connection's ingress trace.
///
/// Use [`Self::totals`] for lifetime counts. Both the event ring and the
/// terminal records have bounded retention. Derive per-exchange timings
/// from retained events with [`netune_trace::derive_ingress_exchanges`].
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct IngressTrace {
    /// Identity, direction, start time and build provenance.
    pub meta: TraceMeta,
    /// The peer this connection belonged to.
    pub peer: SocketAddr,
    /// The local address it arrived on, which names the listener when several are bound.
    pub local: SocketAddr,
    /// How many exchanges the connection completed.
    pub exchanges: u32,
    /// Lifetime outcomes, independent of trace capacity.
    pub totals: crate::ExchangeCounters,
    /// Most recent terminal records, in completion order, bounded by trace_capacity.
    pub records: Vec<crate::ExchangeRecord>,
    /// The protocol that was served, for an operator that has to tell them apart.
    pub protocol: ServedProtocol,
    /// What the connection's trace can truthfully answer. HTTP/1.1 owns a byte
    /// tap (L1); HTTP/2 and HTTP/3 record protocol events (L0).
    pub fidelity: Fidelity,
    /// The recorded events.
    pub log: EventLog,
    /// Bounded failure narration for this connection.
    pub diagnostics: DiagnosticTable,
}

/// Which protocol a connection was served with.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServedProtocol {
    /// HTTP/1.1.
    Http1,
    /// HTTP/2.
    Http2,
    /// HTTP/3 over QUIC.
    Http3,
}

impl ServedProtocol {
    /// Short protocol identifier (`"http/1.1"`, `"h2"`, or `"h3"`).
    pub const fn label(self) -> &'static str {
        match self {
            Self::Http1 => "http/1.1",
            Self::Http2 => "h2",
            Self::Http3 => "h3",
        }
    }
}

/// Why a server could not be bound.
#[non_exhaustive]
#[derive(Debug)]
pub enum BindError {
    /// The address could not be bound.
    Bind(std::io::Error),
    /// The configuration is not usable.
    Invalid(&'static str),
    /// The QUIC transport could not be created.
    Transport(String),
}

impl std::fmt::Display for BindError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bind(error) => write!(f, "could not bind the listener: {error}"),
            Self::Invalid(what) => write!(f, "invalid server configuration: {what}"),
            Self::Transport(error) => write!(f, "could not create the QUIC listener: {error}"),
        }
    }
}

impl std::error::Error for BindError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Bind(error) => Some(error),
            Self::Invalid(_) | Self::Transport(_) => None,
        }
    }
}

/// A bound, not-yet-serving listener.
///
/// Binding is separated from serving so a caller can learn the actual port (`:0`) and build a shutdown
/// channel before the loop starts — the shape a test needs and a binary needs in the same way.
pub struct Server {
    listener: TcpListener,
    config: ServerConfig,
    handler: Arc<dyn Handler>,
}

impl std::fmt::Debug for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Server")
            .field("local_addr", &self.local_addr())
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl Server {
    /// Bind `address` and prepare to serve `handler`.
    ///
    /// # Errors
    ///
    /// [`BindError::Invalid`] when the configuration cannot be honoured (a zero connection cap, zero
    /// codec bounds, a timeout of zero), and [`BindError::Bind`] when the address is unavailable.
    /// Configuration is validated *before* binding so a bad config never leaves a port held.
    pub async fn bind(
        address: impl AsRef<str>,
        config: ServerConfig,
        handler: Arc<dyn Handler>,
    ) -> Result<Self, BindError> {
        config.validate()?;
        let listener = TcpListener::bind(address.as_ref())
            .await
            .map_err(BindError::Bind)?;
        Ok(Self {
            listener,
            config,
            handler,
        })
    }

    /// The address actually bound, with the kernel-assigned port when `:0` was requested.
    pub fn local_addr(&self) -> SocketAddr {
        self.listener
            .local_addr()
            .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)))
    }

    /// The configuration in force.
    pub fn config(&self) -> &ServerConfig {
        &self.config
    }

    /// Serve until `shutdown` resolves, then drain.
    ///
    /// # Drain semantics
    ///
    /// When `shutdown` resolves the listener is dropped, so no further connection is accepted and the
    /// port is released. In-flight connections are then awaited as a group with `drain_timeout` as
    /// the overall deadline; a connection still running at the deadline is aborted. The function
    /// returns only after every connection task has ended, so a caller that awaits it knows the
    /// socket is quiet.
    ///
    /// # Panics
    ///
    /// Does not panic: a failing `accept` is treated as a per-connection error and the loop
    /// continues, because taking the port down because one peer reset is worse than the alternative.
    pub async fn serve<S>(self, shutdown: S)
    where
        S: std::future::Future<Output = ()>,
    {
        let Self {
            listener,
            config,
            handler,
        } = self;
        let config = config.listening();

        emit_listener(
            &config.listener_sink,
            ListenerEvent::Bound {
                local: listener
                    .local_addr()
                    .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0))),
                protocols: config.protocols,
                max_connections: config.max_connections,
            },
        );

        let mut connections: JoinSet<()> = JoinSet::new();
        // The drain signal every connection watches. Flipped once, after the listener stops
        // accepting, so a connection that is idle in a read learns about the drain immediately.
        let (drain_tx, drain_rx) = tokio::sync::watch::channel(false);
        tokio::pin!(shutdown);

        loop {
            tokio::select! {
                // Biased so a shutdown is honoured before a new connection under load: a server that
                // keeps admitting while draining never finishes.
                biased;

                () = &mut shutdown => break,
                Some(joined) = connections.join_next(), if !connections.is_empty() => config.reaped(joined),
                accepted = listener.accept() => {
                    let (stream, peer) = match accepted {
                        Ok(accepted) => accepted,
                        Err(error) => {
                            // Per-connection accept failures (reset/aborted before handover) can be
                            // retried immediately; listener resource failures (such as `EMFILE` or
                            // `ENFILE`) must back off briefly so the accept loop never busy-spins.
                            let transient_connection = matches!(
                                error.kind(),
                                std::io::ErrorKind::ConnectionAborted
                                    | std::io::ErrorKind::ConnectionReset
                                    | std::io::ErrorKind::Interrupted
                            );
                            emit_listener(
                                &config.listener_sink,
                                ListenerEvent::AcceptFailed {
                                    error: error.to_string(),
                                },
                            );
                            if !transient_connection {
                                tokio::select! {
                                    biased;
                                    () = &mut shutdown => break,
                                    () = tokio::time::sleep(std::time::Duration::from_millis(50)) => {}
                                }
                            }
                            continue;
                        }
                    };
                    let Some(permit) = config.try_connection(peer) else {
                        drop(stream);
                        continue;
                    };
                    if config.nodelay {
                        let _ = stream.set_nodelay(true);
                    }
                    let handler = Arc::clone(&handler);
                    let config = Arc::clone(&config);
                    let drain = drain_rx.clone();
                    connections.spawn(async move {
                        let _permit = permit;
                        run_connection(stream, peer, config, handler, drain).await;
                    });
                }
            }
        }

        // The listener is dropped here, before draining: the port must stop accepting even while old
        // connections finish.
        drop(listener);
        config.drain(drain_tx, connections).await;
    }
}

/// Peek on the common path. If a segment ends inside the distinguishing
/// prefix, peeking again could return the same bytes forever. Consume just
/// that prefix and replay it through the normal codec and byte tap.
async fn detect(stream: &mut TcpStream) -> std::io::Result<(ServedProtocol, Option<[u8; 5]>)> {
    const H2: &[u8; 5] = b"PRI *";
    let mut prefix = [0; 5];
    let n = stream.peek(&mut prefix).await?;
    if n == 0 || !H2.starts_with(&prefix[..n]) {
        return Ok((ServedProtocol::Http1, None));
    }
    if n == prefix.len() {
        return Ok((ServedProtocol::Http2, None));
    }
    stream.read_exact(&mut prefix).await?;
    let protocol = if &prefix == H2 {
        ServedProtocol::Http2
    } else {
        ServedProtocol::Http1
    };
    Ok((protocol, Some(prefix)))
}

fn replay(
    stream: TcpStream,
    prefix: [u8; 5],
) -> impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin {
    let (reader, writer) = stream.into_split();
    tokio::io::join(std::io::Cursor::new(prefix).chain(reader), writer)
}

/// Serve one accepted connection until it closes or the listener is draining.
///
/// `drain` resolves when the listener stops accepting. Passing it down is what makes
/// `[INV-SERVER-06]` true for HTTP/2 as well as HTTP/1.1: a session that was never told to drain
/// would be aborted by the drain deadline instead of finishing its streams.
async fn run_connection(
    mut stream: TcpStream,
    peer: SocketAddr,
    config: Arc<crate::listener::Listener>,
    handler: Arc<dyn Handler>,
    drain: tokio::sync::watch::Receiver<bool>,
) {
    let local = stream
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));

    let mut report = Report::new(config.clone(), peer, local, ServedProtocol::Http1);
    let recorder = report.connection.clone();
    #[cfg(feature = "tls")]
    if config.tls.is_some() {
        run_tls_connection(stream, config, handler, &mut report, drain).await;
        return;
    }

    let (protocol, prefix) = match tokio::select! {
        biased;
        () = wait_for_drain(drain.clone()) => return,
        result = tokio::time::timeout(config.head_timeout, detect(&mut stream)) => result,
    } {
        Ok(Ok(selection)) => selection,
        Ok(Err(error)) => {
            crate::diagnostic::record_error(
                &recorder,
                DiagnosticCode::SERVER_IO,
                DiagnosticPhase::Listener,
                error.to_string(),
            );
            return;
        }
        Err(_) => {
            crate::diagnostic::record_error(
                &recorder,
                DiagnosticCode::SERVER_HEAD_TIMEOUT,
                DiagnosticPhase::Listener,
                "connection sent no protocol preface within the configured bound",
            );
            return;
        }
    };

    if let Some(prefix) = prefix {
        serve_selected(
            replay(stream, prefix),
            protocol,
            ProtocolVia::Preface,
            config,
            handler,
            &mut report,
            drain,
        )
        .await;
    } else {
        serve_selected(
            stream,
            protocol,
            ProtocolVia::Preface,
            config,
            handler,
            &mut report,
            drain,
        )
        .await;
    }
}

/// Serve a connection whose protocol a TLS handshake decided.
///
/// The handshake is part of the trace (`IngressTlsEnd`), because it is the one cost a TLS listener pays
/// that a plaintext one does not — and the reason a fronting terminator was rejected: whoever performs
/// the handshake owns its measurement.
#[cfg(feature = "tls")]
async fn run_tls_connection(
    stream: TcpStream,
    config: Arc<crate::listener::Listener>,
    handler: Arc<dyn Handler>,
    report: &mut Report,
    drain: tokio::sync::watch::Receiver<bool>,
) {
    let recorder = report.connection.clone();
    let Some(tls) = config.tls.as_ref() else {
        return;
    };
    let selected = tls.select.clone();
    let negotiated = match tokio::select! { biased;
        () = wait_for_drain(drain.clone()) => return,
        result = crate::tls::accept(stream, config.head_timeout, move |name| selected(name)) => result,
    } {
        Ok(negotiated) => negotiated,
        Err(error) => {
            crate::diagnostic::record_error(
                &recorder,
                DiagnosticCode::SERVER_TLS_HANDSHAKE,
                DiagnosticPhase::Tls,
                error.reason(),
            );
            return;
        }
    };

    let (stream, negotiated) = negotiated;
    // The handshake's end is a recorded fact, so a derivation can separate "the TLS identity cost
    // this" from "the client was slow to speak".
    recorder.mark(
        netune_trace::EventKind::IngressTlsEnd,
        u32::from(negotiated == crate::tls::Negotiated::Http2),
        0,
    );

    let protocol = match negotiated {
        crate::tls::Negotiated::Http2 => ServedProtocol::Http2,
        crate::tls::Negotiated::Http1 => ServedProtocol::Http1,
    };

    serve_selected(
        stream,
        protocol,
        ProtocolVia::Alpn,
        config,
        handler,
        report,
        drain,
    )
    .await;
}

/// Plaintext and TLS share protocol policy and refusal handling. Both
/// paths hand the complete preface to the selected codec.
async fn serve_selected<S>(
    stream: S,
    protocol: ServedProtocol,
    via: ProtocolVia,
    config: Arc<crate::listener::Listener>,
    handler: Arc<dyn Handler>,
    report: &mut Report,
    drain: tokio::sync::watch::Receiver<bool>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    let recorder = report.connection.clone();
    match protocol {
        ServedProtocol::Http1 if config.protocols.http1 => {
            report.selected(ServedProtocol::Http1, via);
            crate::h1::serve_http1(stream, config, handler, recorder, drain).await;
        }
        #[cfg(feature = "http2")]
        ServedProtocol::Http2 if config.protocols.http2 => {
            report.selected(ServedProtocol::Http2, via);
            let end = crate::h2::serve_http2(
                stream,
                Arc::clone(&config),
                handler,
                recorder.clone(),
                wait_for_drain(drain),
            )
            .await;
            if matches!(
                end,
                netune_http2::server::SessionEnd::Protocol(..)
                    | netune_http2::server::SessionEnd::Timeout
            ) {
                crate::diagnostic::record_error(
                    &recorder,
                    DiagnosticCode::SERVER_PROTOCOL,
                    DiagnosticPhase::Http2,
                    format!("HTTP/2 session ended: {end:?}"),
                );
            }
        }
        ServedProtocol::Http1 | ServedProtocol::Http2 => {
            let mut stream = stream;
            let refusal = async {
                stream.write_all(b"HTTP/1.1 505 HTTP Version Not Supported\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").await?;
                stream.shutdown().await
            };
            if !matches!(
                tokio::time::timeout(config.write_timeout, refusal).await,
                Ok(Ok(()))
            ) {
                crate::diagnostic::record_error(
                    &recorder,
                    DiagnosticCode::SERVER_IO,
                    DiagnosticPhase::Listener,
                    "protocol refusal write failed or timed out",
                );
            }
        }
        ServedProtocol::Http3 => {}
    }
}

/// A trace observer that keeps nothing, for a server that wants the connection lifecycle but not the
/// records. Present so a caller can name the choice rather than leaving the field `None` and
/// wondering whether tracing is off by accident.
#[derive(Debug, Default, Clone, Copy)]
pub struct DiscardingObserver;

impl TraceObserver for DiscardingObserver {
    fn connection_finished(&self, _trace: IngressTrace) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_fragmented_preface_is_decided_once_and_replayed_verbatim() {
        for (message, expected) in [
            (
                b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".as_slice(),
                ServedProtocol::Http2,
            ),
            (
                b"POST / HTTP/1.1\r\nHost: test\r\n\r\n".as_slice(),
                ServedProtocol::Http1,
            ),
        ] {
            let socket = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let mut client = TcpStream::connect(socket.local_addr().expect("address"))
                .await
                .expect("connect");
            let (mut server, _) = socket.accept().await.expect("accept");
            client.write_all(&message[..1]).await.expect("initial P");
            server.readable().await.expect("first byte ready");
            let (protocol, prefix) = {
                let selection = detect(&mut server);
                tokio::pin!(selection);
                tokio::select! {
                    biased;
                    _ = &mut selection => panic!("one P cannot identify the protocol"),
                    () = std::future::ready(()) => {}
                }
                client.write_all(&message[1..]).await.expect("remainder");
                selection.await.expect("selection")
            };
            assert_eq!(protocol, expected);
            let mut input = replay(server, prefix.expect("consumed prefix"));
            let mut received = vec![0; message.len()];
            input
                .read_exact(&mut received)
                .await
                .expect("complete message");
            assert_eq!(received, message);
        }
    }

    #[test]
    fn a_zero_cap_configuration_is_refused_before_binding() {
        let config = ServerConfig::for_tests().with_max_connections(0);
        assert!(config.validate().is_err());
    }

    #[test]
    fn a_discarding_observer_compiles_as_a_trace_sink() {
        let observer: Arc<dyn TraceObserver> = Arc::new(DiscardingObserver);
        observer.connection_finished(IngressTrace {
            meta: TraceMeta::ingress(),
            peer: SocketAddr::from(([127, 0, 0, 1], 1)),
            local: SocketAddr::from(([127, 0, 0, 1], 2)),
            exchanges: 0,
            totals: Default::default(),
            records: Vec::new(),
            protocol: ServedProtocol::Http1,
            fidelity: Fidelity::l1(),
            log: EventLog::with_capacity(1),
            diagnostics: DiagnosticTable::default(),
        });
    }
}
