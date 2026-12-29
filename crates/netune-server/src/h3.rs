//! HTTP/3 ingress.
//!
//! QUIC is a different transport, not a protocol mode on a TCP listener: one
//! QUIC connection multiplexes request streams, has its own handshake and
//! connection limits, and can be drained independently. This module therefore
//! implements a peer listener, [`H3Server`], rather than adding a branch to
//! [`crate::Server`].
//!
//! The HTTP/3 state machine itself lives in `netune-http3`; this adapter owns
//! only the parts an ingress orchestrator must own: admission, per-stream
//! handler dispatch, body bounds, response translation and trace hand-over.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use http::header;
use netune_http1::HttpError;
use netune_http3::{H3Error, H3ServerConnection, H3ServerStream, H3SettingsProfile};
use netune_quic::{AcceptError, ServerOptions};
use netune_trace::{DiagnosticCode, DiagnosticPhase, EventKind, TraceCollector};
use tokio::sync::{broadcast, watch};
use tokio::task::JoinSet;

use crate::body::BodySource;
use crate::config::{ListenerEvent, ProtocolVia, ServerConfig, emit_listener};
use crate::handler::{Handler, Response, ResponseBody, ResponseChunk};
use crate::multiplexed::{StreamRequest, response_headers};
use crate::panic::CatchPanic;
use crate::service::{BindError, ServedProtocol};

/// A bound HTTP/3 ingress listener.
pub struct H3Server {
    endpoint: netune_quic::Endpoint,
    config: ServerConfig,
    settings: H3SettingsProfile,
    handler: Arc<dyn Handler>,
    local: SocketAddr,
    handshake_errors: broadcast::Sender<Arc<netune_quic::QuicError>>,
}

impl std::fmt::Debug for H3Server {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("H3Server")
            .field("local_addr", &self.local)
            .field("config", &self.config)
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

impl H3Server {
    /// Bind a QUIC listener that speaks HTTP/3.
    ///
    /// `tls` is the same termination configuration the TCP listener accepts;
    /// ALPN is forced to `h3`, because a QUIC endpoint that does not negotiate
    /// HTTP/3 cannot serve this listener. The caller keeps certificate
    /// selection policy in `rustls`; this crate owns the listener.
    pub async fn bind(
        address: impl AsRef<str>,
        config: ServerConfig,
        tls: Arc<rustls::ServerConfig>,
        settings: H3SettingsProfile,
        handler: Arc<dyn Handler>,
    ) -> Result<Self, BindError> {
        config.validate()?;
        settings.validate().map_err(BindError::Invalid)?;
        let address = tokio::net::lookup_host(address.as_ref())
            .await
            .map_err(BindError::Bind)?
            .next()
            .ok_or(BindError::Invalid("HTTP/3 address did not resolve"))?;

        let server_config = Self::server_config(tls);
        let endpoint = netune_quic::Endpoint::server(address.to_string().as_str(), server_config)
            .await
            .map_err(|error| BindError::Transport(error.to_string()))?;
        Self::from_endpoint(endpoint, config, settings, handler)
    }

    /// Bind a QUIC listener over a caller-supplied socket stack.
    ///
    /// This is the ingress counterpart of the egress socket seam: the caller
    /// owns binding, socket configuration and any obfuscation/port-hop layer.
    /// The endpoint owns the socket for one listener lifetime and routes all
    /// accepted connections by connection ID.
    pub async fn bind_with_socket(
        socket: Arc<dyn netune_quic::QuicUdpSocket>,
        config: ServerConfig,
        tls: Arc<rustls::ServerConfig>,
        settings: H3SettingsProfile,
        handler: Arc<dyn Handler>,
    ) -> Result<Self, BindError> {
        Self::bind_with_socket_and_options(
            socket,
            config,
            tls,
            settings,
            handler,
            ServerOptions::default(),
        )
        .await
    }

    /// Bind over a caller-owned socket stack with explicit server-side policy.
    pub async fn bind_with_socket_and_options(
        socket: Arc<dyn netune_quic::QuicUdpSocket>,
        config: ServerConfig,
        tls: Arc<rustls::ServerConfig>,
        settings: H3SettingsProfile,
        handler: Arc<dyn Handler>,
        options: ServerOptions,
    ) -> Result<Self, BindError> {
        config.validate()?;
        settings.validate().map_err(BindError::Invalid)?;
        let server_config = Self::server_config(tls);
        let endpoint =
            netune_quic::Endpoint::server_with_socket_and_options(socket, server_config, options)
                .await
                .map_err(|error| BindError::Transport(error.to_string()))?;
        Self::from_endpoint(endpoint, config, settings, handler)
    }

    fn server_config(tls: Arc<rustls::ServerConfig>) -> netune_quic::ServerConfig {
        let mut tls = (*tls).clone();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let transport = netune_quic::wire::transport_parameters::TransportParameters {
            max_idle_timeout: Some(30_000),
            initial_max_data: Some(16 * 1024 * 1024),
            initial_max_stream_data_bidi_local: Some(1 << 20),
            initial_max_stream_data_bidi_remote: Some(1 << 20),
            initial_max_stream_data_uni: Some(1 << 20),
            initial_max_streams_bidi: Some(1024),
            initial_max_streams_uni: Some(1024),
            active_connection_id_limit: Some(4),
            max_datagram_frame_size: Some(65_535),
            reset_stream_at: true,
            ..Default::default()
        };
        netune_quic::ServerConfig {
            tls: Arc::new(tls),
            transport,
            retry: true,
            congestion: netune_quic::CongestionAlgorithm::NewReno,
            enable_early_data: true,
        }
    }

    fn from_endpoint(
        endpoint: netune_quic::Endpoint,
        config: ServerConfig,
        settings: H3SettingsProfile,
        handler: Arc<dyn Handler>,
    ) -> Result<Self, BindError> {
        let local = endpoint.local_addr();
        let (handshake_errors, _) = broadcast::channel(16);
        Ok(Self {
            endpoint,
            config,
            settings,
            handler,
            local,
            handshake_errors,
        })
    }

    /// The actual bound address, including a kernel-assigned port.
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// The configuration in force.
    pub fn config(&self) -> &ServerConfig {
        &self.config
    }

    /// The HTTP/3 SETTINGS profile in force.
    pub fn settings(&self) -> &H3SettingsProfile {
        &self.settings
    }

    /// Observe incoming QUIC/TLS handshake failures.
    ///
    /// A listener keeps serving after a failed handshake; this receiver is how
    /// an operator sees those failures instead of only seeing "no connection".
    pub fn subscribe_handshake_errors(&self) -> broadcast::Receiver<Arc<netune_quic::QuicError>> {
        self.handshake_errors.subscribe()
    }

    /// Accept until `shutdown` resolves, then stop accepting and drain.
    pub async fn serve(self, shutdown: impl Future<Output = ()>) {
        let Self {
            endpoint,
            config,
            settings,
            handler,
            local,
            handshake_errors,
        } = self;
        let config = config.listening();
        let settings = Arc::new(settings);
        emit_listener(
            &config.listener_sink,
            ListenerEvent::H3Bound {
                local,
                max_connections: config.max_connections,
            },
        );
        let (drain_tx, drain_rx) = watch::channel(false);
        let mut connections = JoinSet::new();
        let mut shutdown = Box::pin(shutdown);

        loop {
            tokio::select! {
                biased;
                () = &mut shutdown => break,
                Some(joined) = connections.join_next(), if !connections.is_empty() => config.reaped(joined),
                accepted = endpoint.accept() => {
                    let connection = match accepted {
                        Ok(connection) => connection,
                        Err(AcceptError::EndpointClosed) => break,
                        Err(AcceptError::Handshake(error)) => {
                            emit_listener(
                                &config.listener_sink,
                                ListenerEvent::H3HandshakeFailed {
                                    error: error.to_string(),
                                },
                            );
                            let _ = handshake_errors.send(Arc::new(error));
                            continue;
                        }
                    };
                    let Some(permit) = config.try_connection(connection.remote_address()) else {
                        connection.close(0x010b, "server busy");
                        continue;
                    };
                    let handler = Arc::clone(&handler);
                    let config = Arc::clone(&config);
                    let settings = Arc::clone(&settings);
                    let drain = drain_rx.clone();
                    connections.spawn(async move {
                        let _permit = permit;
                        serve_connection(connection, local, config, settings, handler, drain)
                            .await;
                    });
                }
            }
        }

        config.drain(drain_tx, connections).await;
        endpoint.close();
    }
}

async fn serve_connection(
    connection: netune_quic::Connection,
    local: SocketAddr,
    config: Arc<crate::listener::Listener>,
    settings: Arc<H3SettingsProfile>,
    handler: Arc<dyn Handler>,
    mut drain: watch::Receiver<bool>,
) {
    let peer = connection.remote_address();
    let mut report =
        crate::lifecycle::Report::new(config.clone(), peer, local, ServedProtocol::Http3);
    let recorder = report.connection.clone();
    let handshake = tokio::select! { biased;
        () = crate::listener::wait_for_drain(drain.clone()) => return,
        result = tokio::time::timeout(
            config.head_timeout,
            H3ServerConnection::new(connection, &settings),
        ) => result,
    };
    let mut h3 = match handshake {
        Ok(Ok(h3)) => h3,
        Ok(Err(error)) => {
            crate::diagnostic::record_error(
                &recorder,
                DiagnosticCode::SERVER_H3_HANDSHAKE,
                DiagnosticPhase::Http3,
                error.to_string(),
            );
            emit_listener(
                &config.listener_sink,
                ListenerEvent::H3HandshakeFailed {
                    error: error.to_string(),
                },
            );
            return;
        }
        Err(_) => {
            crate::diagnostic::record_error(
                &recorder,
                DiagnosticCode::SERVER_H3_HANDSHAKE,
                DiagnosticPhase::Http3,
                "H3 handshake exceeded the configured bound",
            );
            emit_listener(
                &config.listener_sink,
                ListenerEvent::H3HandshakeFailed {
                    error: "H3 handshake exceeded the configured bound".to_owned(),
                },
            );
            return;
        }
    };
    report.selected(ServedProtocol::Http3, ProtocolVia::Quic);

    let mut exchanges = 0u32;
    let mut event_seq = 0u32;
    let mut requests = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            changed = drain.changed() => {
                if changed.is_err() || *drain.borrow() {
                    break;
                }
            }

            Some(done) = requests.join_next(), if !requests.is_empty() => log_join(done, &recorder),
            accepted = h3.accept_bounded(config.head_timeout, config.max_pending_h3_heads) => {
                match accepted {
                    Ok(Some(request)) => {
                        event_seq = event_seq.saturating_add(1);
                        let event_stream = event_seq;
                        let (request, stream) = request.into_parts();
                        if !recorder.try_admit(event_stream, Some(stream.id()), request.headers()) {
                            recorder.reject(event_stream);
                            stream.reject();
                            continue;
                        }
                        exchanges = exchanges.saturating_add(1);
                        let received_at = tokio::time::Instant::now();
                        let last = exchanges >= config.max_requests_per_connection;
                        let handler = Arc::clone(&handler);
                        let config = Arc::clone(&config);
                        let recorder = recorder.clone();
                        requests.spawn(async move {
                            if serve_request((request, stream), event_stream, config, handler, recorder.clone(), received_at).catch_panic().await.is_err() {
                                recorder.finish(event_stream, crate::ExchangeOutcome::Failed);
                                crate::diagnostic::record_error_stream(&recorder, event_stream, DiagnosticCode::SERVER_IO, DiagnosticPhase::Http3, "request task panicked");
                            }
                        });
                        if last {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(netune_http3::H3Error::Timeout(_)) => {
                        // One stream failed to produce a complete head; reset
                        // that stream and keep the QUIC connection available to
                        // its other streams.
                        crate::diagnostic::record_error(
                            &recorder,
                            DiagnosticCode::SERVER_HEAD_TIMEOUT,
                            DiagnosticPhase::Http3,
                            "H3 request head exceeded the configured bound",
                        );
                    }
                    Err(error) => {
                        crate::diagnostic::record_error(
                            &recorder,
                            DiagnosticCode::SERVER_PROTOCOL,
                            DiagnosticPhase::Http3,
                            error.to_string(),
                        );
                        break;
                    }
                }
            }
        }
    }

    // GOAWAY before waiting: a request that was accepted is still allowed
    // to finish, but no new stream should be started.
    match tokio::time::timeout(config.write_timeout, h3.shutdown()).await {
        Ok(Ok(())) => (),
        Ok(Err(e)) => crate::diagnostic::record_error(
            &recorder,
            DiagnosticCode::SERVER_IO,
            DiagnosticPhase::Http3,
            e.to_string(),
        ),
        Err(_) => crate::diagnostic::record_error(
            &recorder,
            DiagnosticCode::SERVER_IO,
            DiagnosticPhase::Http3,
            "GOAWAY write timed out",
        ),
    }
    while let Some(done) = requests.join_next().await {
        log_join(done, &recorder);
    }
}

fn log_join(result: Result<(), tokio::task::JoinError>, recorder: &TraceCollector) {
    if let Err(e) = result {
        crate::diagnostic::record_error(
            recorder,
            DiagnosticCode::SERVER_IO,
            DiagnosticPhase::Http3,
            e.to_string(),
        );
    }
}

async fn serve_request(
    (request, mut stream): (http::Request<()>, H3ServerStream),
    stream_id: u32,
    config: Arc<crate::listener::Listener>,
    handler: Arc<dyn Handler>,
    recorder: crate::lifecycle::Connection,
    received_at: tokio::time::Instant,
) {
    let (mut parts, ()) = request.into_parts();
    let path = parts
        .uri
        .path_and_query()
        .map(|path| Bytes::copy_from_slice(path.as_str().as_bytes()))
        .unwrap_or_else(|| Bytes::from_static(b"/"));
    if !parts.headers.contains_key(header::HOST)
        && let Some(authority) = parts.uri.authority()
        && let Ok(value) = http::HeaderValue::from_str(authority.as_str())
    {
        parts.headers.insert(header::HOST, value);
    }
    recorder.mark_stream(
        stream_id,
        EventKind::H3StreamStart,
        stream.id().min(u32::MAX as u64) as u32,
        0,
    );
    recorder.mark_stream(
        stream_id,
        EventKind::RequestHeadComplete,
        u32::try_from(path.len()).unwrap_or(u32::MAX),
        0,
    );

    let head = StreamRequest {
        method: parts.method,
        path,
        headers: parts.headers,
        version: http::Version::HTTP_3,
        received_at,
    };
    let mut source = H3BodySource {
        stream: &mut stream,
    };
    let response = head
        .dispatch(&config, handler.as_ref(), &mut source, &recorder, stream_id)
        .await;

    // The handler may have ignored the body. Reset the receive side rather than
    // letting unread DATA pin the stream and its flow-control budget.
    stream.cancel_body();

    let outcome = match write_response(&mut stream, response, &config, &recorder, stream_id).await {
        Ok(()) => crate::ExchangeOutcome::Completed,
        Err(e) => {
            crate::diagnostic::record_error_stream(
                &recorder,
                stream_id,
                DiagnosticCode::SERVER_IO,
                DiagnosticPhase::Http3,
                e.to_string(),
            );
            crate::ExchangeOutcome::Failed
        }
    };
    recorder.finish(stream_id, outcome);
}

struct H3BodySource<'a> {
    stream: &'a mut H3ServerStream,
}

impl BodySource for H3BodySource<'_> {
    fn take_trailers(&mut self) -> Option<http::HeaderMap> {
        self.stream.take_trailers()
    }
    fn next_chunk(&mut self) -> crate::body::ChunkFuture<'_> {
        Box::pin(async move {
            self.stream.recv_data().await.map_err(|error| match error {
                H3Error::Timeout(_) => HttpError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    error.to_string(),
                )),
                H3Error::BodyTooLarge { .. } => HttpError::LimitExceeded("max_body_bytes"),
                H3Error::Frame(_)
                | H3Error::Header(_)
                | H3Error::Qpack(_)
                | H3Error::Capsule(_)
                | H3Error::Http(_)
                | H3Error::H3(_) => HttpError::Protocol("malformed HTTP/3 request body"),
                H3Error::Quic(_)
                | H3Error::Connection { .. }
                | H3Error::GoAway { .. }
                | H3Error::Profile(_) => HttpError::Incomplete("HTTP/3 request body failed"),
            })
        })
    }
}

async fn write_response(
    stream: &mut H3ServerStream,
    response: Response,
    config: &ServerConfig,
    recorder: &TraceCollector,
    stream_id: u32,
) -> Result<(), netune_http3::H3Error> {
    let Response { head, body } = response;
    let headers = response_headers(head.headers);
    let mut response_head = http::Response::builder()
        .status(head.status)
        .body(())
        .map_err(netune_http3::H3Error::Http)?;
    *response_head.headers_mut() = headers;
    tokio::time::timeout(config.write_timeout, stream.send_response(response_head))
        .await
        .map_err(|_| netune_http3::H3Error::Timeout("response head"))??;
    recorder.mark_stream(
        stream_id,
        EventKind::ResponseHeadSent,
        u32::from(head.status.as_u16()),
        0,
    );

    let mut written = 0u32;
    match body {
        ResponseBody::Empty => {}
        ResponseBody::Bytes(bytes) => {
            if !bytes.is_empty() {
                let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
                written = len;
                tokio::time::timeout(config.write_timeout, stream.send_data(bytes))
                    .await
                    .map_err(|_| netune_http3::H3Error::Timeout("response write"))??;
                recorder.mark_stream(stream_id, EventKind::ResponseChunkSent, len, 0);
            }
        }
        ResponseBody::Stream(mut stream_body) => loop {
            match crate::handler::next_response_chunk(&mut *stream_body, config.write_timeout).await
            {
                ResponseChunk::Data(chunk) => {
                    let len = u32::try_from(chunk.len()).unwrap_or(u32::MAX);
                    written = written.saturating_add(len);
                    tokio::time::timeout(config.write_timeout, stream.send_data(chunk))
                        .await
                        .map_err(|_| netune_http3::H3Error::Timeout("response write"))??;
                    recorder.mark_stream(stream_id, EventKind::ResponseChunkSent, len, 0);
                }
                ResponseChunk::End => break,
                ResponseChunk::Error(error) => {
                    return Err(netune_http3::H3Error::H3(format!(
                        "response body stream failed: {error}"
                    )));
                }
                ResponseChunk::Panic(message) => {
                    crate::diagnostic::record_error_stream(
                        recorder,
                        stream_id,
                        DiagnosticCode::SERVER_HANDLER_PANIC,
                        DiagnosticPhase::Server,
                        message,
                    );
                    return Err(netune_http3::H3Error::H3(
                        "response body stream panicked".to_owned(),
                    ));
                }
            }
        },
    }

    tokio::time::timeout(config.write_timeout, stream.finish())
        .await
        .map_err(|_| netune_http3::H3Error::Timeout("response finish"))??;
    recorder.mark_stream(stream_id, EventKind::ResponseEnd, written, 0);
    Ok(())
}
