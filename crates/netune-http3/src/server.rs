// SPDX-License-Identifier: MIT

//! HTTP/3 server-side handshake and per-request streams.
//!
//! The orchestrator owns the listener, admission control and handler boundary;
//! this module owns only the HTTP/3 state machine on an accepted QUIC
//! connection. Keeping the adapter here means `netune-server` never imports a
//! third-party H3 runtime, and `netune-http3` stays a leaf.

use bytes::Bytes;

use crate::connection::{Connection, H3Stream, Role};
use crate::error::H3Error;
use crate::profile::H3SettingsProfile;
use crate::proto::headers::{encode_response, encode_trailers};

/// One accepted HTTP/3 connection.
pub struct H3ServerConnection {
    connection: Connection,
    settings: H3SettingsProfile,
    /// GOAWAY names the first excluded client bidirectional stream.
    first_excluded: u64,
    pending: tokio::task::JoinSet<Result<Option<H3ServerRequest>, H3Error>>,
}

impl std::fmt::Debug for H3ServerConnection {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("H3ServerConnection")
            .field("settings", &self.settings.name)
            .finish_non_exhaustive()
    }
}

impl H3ServerConnection {
    /// Start HTTP/3 on an accepted QUIC connection.
    pub async fn new(
        connection: netune_quic::Connection,
        settings: &H3SettingsProfile,
    ) -> Result<Self, H3Error> {
        settings
            .validate()
            .map_err(|reason| H3Error::Profile(reason.to_string()))?;
        let connection = Connection::start(connection, settings, Role::Server).await?;
        Ok(Self {
            connection,
            settings: settings.clone(),
            first_excluded: 0,
            pending: Default::default(),
        })
    }

    /// Accept the next request, or `None` once the peer has closed the
    /// connection.
    pub async fn accept(&mut self) -> Result<Option<H3ServerRequest>, H3Error> {
        self.accept_with_timeout(std::time::Duration::from_secs(10))
            .await
    }

    /// Accept the next request and bound only the time from stream acceptance
    /// to a complete request head.
    ///
    /// An idle connection may wait indefinitely for its next stream; the head
    /// bound starts when the stream exists, not while the connection is idle.
    pub async fn accept_with_timeout(
        &mut self,
        head_timeout: std::time::Duration,
    ) -> Result<Option<H3ServerRequest>, H3Error> {
        self.accept_bounded(head_timeout, 1).await
    }

    /// Return heads in completion order. Pending reads and their original
    /// deadlines survive cancellation of this accept future.
    pub async fn accept_bounded(
        &mut self,
        head_timeout: std::time::Duration,
        limit: usize,
    ) -> Result<Option<H3ServerRequest>, H3Error> {
        loop {
            tokio::select! {
                biased;
                Some(done) = self.pending.join_next(), if !self.pending.is_empty() => {
                    let Some(request) = done.map_err(|e| H3Error::H3(e.to_string()))?? else { continue };
                    self.first_excluded = self.first_excluded.max(request.stream.id() + 4);
                    return Ok(Some(request));
                }
                incoming = self.connection.next_incoming(), if self.pending.len() < limit.max(1) => {
                    let Some(incoming) = incoming? else { return Ok(None) };
                    let stream = H3Stream::new_with_prefix(
                        self.connection.shared().clone(),
                        incoming.id,
                        incoming.send,
                        incoming.recv,
                        incoming.prefix,
                    );
                    let deadline = tokio::time::Instant::now() + head_timeout;
                    self.pending.spawn(Self::read_head(stream, deadline));
                }
            }
        }
    }

    async fn read_head(
        mut stream: H3Stream,
        deadline: tokio::time::Instant,
    ) -> Result<Option<H3ServerRequest>, H3Error> {
        let resolved = tokio::time::timeout_at(deadline, stream.read_request_head()).await;
        match resolved {
            Ok(Ok(request)) => {
                if request
                    .extensions()
                    .get::<crate::proto::ExtendedConnectProtocol>()
                    .is_some()
                    && !stream.shared().local_extended_connect_enabled()
                {
                    stream.shared().set_error(
                        crate::proto::code::error_code::H3_MESSAGE_ERROR,
                        "extended CONNECT was not negotiated",
                    );
                    stream.cancel_body();
                    return Err(H3Error::H3(
                        "extended CONNECT was not negotiated".to_string(),
                    ));
                }

                Ok(Some(H3ServerRequest {
                    request,
                    stream: H3ServerStream { stream },
                }))
            }
            // A reset while reading one request does not end the connection.
            Ok(Err(H3Error::Frame(crate::proto::frame::FrameError::Io(_)))) => Ok(None),
            Ok(Err(error))
                if matches!(
                    error,
                    H3Error::Connection { .. } | H3Error::Qpack(_) | H3Error::Frame(_)
                ) =>
            {
                Err(error)
            }
            // A malformed or over-large request head is a stream error: reset
            // the stream with H3_MESSAGE_ERROR (RFC 9114 §4.1.2) and keep the
            // QUIC connection available to its other streams.
            Ok(Err(_)) => {
                stream.reset_with(crate::proto::code::error_code::H3_MESSAGE_ERROR);
                Ok(None)
            }
            Err(_) => {
                stream.cancel_body();
                Err(H3Error::Timeout("request head"))
            }
        }
    }

    /// Install a protocol-neutral stream extension router.
    pub fn enable_stream_extension(
        &self,
        uni_types: Vec<u64>,
        bidi_signal: u64,
    ) -> tokio::sync::mpsc::UnboundedReceiver<crate::H3ExtensionStream> {
        self.connection
            .shared()
            .enable_extension(uni_types, bidi_signal)
    }

    /// Install an extension router with a protocol-supplied identifier
    /// validator. Invalid identifiers close the H3 connection with
    /// `H3_ID_ERROR` instead of being queued for an application session.
    pub fn enable_stream_extension_with_validator(
        &self,
        uni_types: Vec<u64>,
        bidi_signal: u64,
        validator: impl Fn(u64) -> bool + Send + Sync + 'static,
    ) -> tokio::sync::mpsc::UnboundedReceiver<crate::H3ExtensionStream> {
        self.connection
            .shared()
            .enable_extension_with_validator(uni_types, bidi_signal, validator)
    }

    /// Wait until the peer SETTINGS frame has been observed.
    pub async fn wait_settings(&self) {
        self.connection.shared().wait_settings().await;
    }

    /// Look up a peer SETTINGS identifier, including extension settings.
    pub fn peer_setting(&self, id: u64) -> Option<u64> {
        self.connection.shared().peer_extra_setting(id)
    }

    /// Send a GOAWAY. The caller waits for in-flight requests to finish.
    pub async fn shutdown(&mut self) -> Result<(), H3Error> {
        self.pending.shutdown().await;
        self.connection.send_goaway(self.first_excluded).await
    }
}

/// A request head plus its bidirectional stream.
pub struct H3ServerRequest {
    request: http::Request<()>,
    stream: H3ServerStream,
}

impl H3ServerRequest {
    /// Split the head from the stream so the orchestrator can hand the body to
    /// its handler boundary.
    pub fn into_parts(self) -> (http::Request<()>, H3ServerStream) {
        (self.request, self.stream)
    }
}

/// The server side of one HTTP/3 request stream.
pub struct H3ServerStream {
    stream: H3Stream,
}

impl std::fmt::Debug for H3ServerStream {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("H3ServerStream")
            .field("id", &self.stream.id())
            .finish_non_exhaustive()
    }
}

impl H3ServerStream {
    /// Refuse an unprocessed request before application dispatch.
    pub fn reject(mut self) {
        self.stream.reject();
    }

    /// The wire stream id, for trace correlation.
    pub fn id(&self) -> u64 {
        self.stream.id()
    }

    /// The underlying QUIC connection.
    pub fn quic_connection(&self) -> &netune_quic::Connection {
        &self.stream.shared().connection
    }

    /// Receive one already-queued HTTP/3 datagram associated with this request stream.
    pub fn recv_datagram(&mut self) -> Option<Bytes> {
        self.stream.recv_datagram()
    }

    /// Wait for the next HTTP/3 datagram associated with this request stream.
    pub async fn next_datagram(&mut self) -> Option<Bytes> {
        self.stream.next_datagram().await
    }

    /// Send one RFC 9297 capsule in the response body.
    pub async fn send_capsule(&mut self, capsule: &crate::Capsule) -> Result<(), H3Error> {
        self.stream.send_capsule(capsule).await
    }

    /// Read the next RFC 9297 capsule from the request body.
    pub async fn next_capsule(&mut self) -> Result<Option<crate::Capsule>, H3Error> {
        self.stream.next_capsule().await
    }

    /// Send one HTTP/3 datagram associated with this request stream.
    pub async fn send_datagram(&mut self, data: &[u8]) -> Result<(), H3Error> {
        self.stream.send_datagram(data).await
    }

    /// Read the next request-body chunk, or `None` at end of stream.
    pub async fn recv_data(&mut self) -> Result<Option<Bytes>, H3Error> {
        self.stream.next_chunk(64 * 1024).await
    }

    /// Take decoded trailing fields once the body ends.
    pub fn take_trailers(&mut self) -> Option<http::HeaderMap> {
        self.stream.take_trailers()
    }

    /// Read request trailers after the body.
    pub async fn recv_trailers(&mut self) -> Result<Option<http::HeaderMap>, H3Error> {
        self.stream.read_trailers().await
    }

    /// Stop accepting request-body bytes on this stream.
    ///
    /// Called when a handler returns without consuming the body; the response
    /// direction remains usable.
    pub fn cancel_body(&mut self) {
        self.stream.cancel_body();
    }

    /// Write the response head.
    pub async fn send_response(&mut self, response: http::Response<()>) -> Result<(), H3Error> {
        let fields = encode_response(&response)?;
        self.stream.send_head(&fields).await
    }

    /// Write response trailers and finish the stream.
    pub async fn send_trailers(&mut self, trailers: http::HeaderMap) -> Result<(), H3Error> {
        let fields = encode_trailers(&trailers)?;
        self.stream.send_trailers(&fields).await
    }

    /// Write one response-body chunk.
    pub async fn send_data(&mut self, bytes: Bytes) -> Result<(), H3Error> {
        if bytes.is_empty() {
            return Ok(());
        }
        self.stream.send_data(&bytes).await
    }

    /// Finish the response stream.
    pub async fn finish(&mut self) -> Result<(), H3Error> {
        self.stream.finish_send().await
    }
}
