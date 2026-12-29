//! HTTP/1.1 over one exclusively held connection.

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use super::upload::Upload;
use bytes::{Bytes, BytesMut};
use netune_http1::{BodyKind, Http1Reader, IncomingResponse, RequestWriter, write_request};
use netune_trace::{
    ConnectionInfo, Counters, EventKind, SocketTap, Tap, TapArtifact, TraceCollector,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::ClientConfig;
use crate::connect::{Transport, dial_tap};
use crate::error::NetError;
use crate::exchange::{
    Attempt, BodySource, BoxFuture, Exchange, ObservationLevel, Released, Request, RequestBody,
};
use crate::pool::{Pool, PoolInFlightPermit, PoolKey};
use crate::profile::ConnectionPlan;
use crate::tcp_info::{SAMPLE_INTERVAL, Sampler, start as start_sampler};

/// One underlying transport shared by an HTTP/1.1 read half and write half.
///
/// The socket tap stays inside the transport, so both directions record the
/// same byte path. The last reference to this value hands the transport back
/// to the pool or merges a partial tap if an early response abandoned the
/// upload.
struct SplitShared {
    transport: Mutex<Option<Box<dyn Transport>>>,
    recorder: TraceCollector,
}

impl SplitShared {
    fn with_transport(transport: Box<dyn Transport>, recorder: TraceCollector) -> Self {
        Self {
            transport: Mutex::new(Some(transport)),
            recorder,
        }
    }

    fn with<R>(&self, f: impl FnOnce(&mut Box<dyn Transport>) -> R) -> Option<R> {
        let mut transport = self.transport.lock().unwrap_or_else(|e| e.into_inner());
        transport.as_mut().map(f)
    }
}

impl Drop for SplitShared {
    fn drop(&mut self) {
        let Some(mut transport) = self
            .transport
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        else {
            return;
        };
        if let Some(artifact) = transport.swap_tap(SocketTap::Off).map(Tap::finish)
            && let TapArtifact::Log(log) = artifact
        {
            self.recorder.merge(log);
        }
    }
}

/// The read half of an HTTP/1.1 transport.
struct SplitRead {
    shared: Arc<SplitShared>,
}

impl AsyncRead for SplitRead {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self
            .shared
            .with(|transport| Pin::new(&mut **transport).poll_read(cx, buf))
        {
            Some(result) => result,
            None => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "HTTP/1.1 transport was already detached",
            ))),
        }
    }
}

/// The write half of an HTTP/1.1 transport.
struct SplitWrite {
    shared: Arc<SplitShared>,
}

impl AsyncWrite for SplitWrite {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self
            .shared
            .with(|transport| Pin::new(&mut **transport).poll_write(cx, buf))
        {
            Some(result) => result,
            None => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "HTTP/1.1 transport was already detached",
            ))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self
            .shared
            .with(|transport| Pin::new(&mut **transport).poll_flush(cx))
        {
            Some(result) => result,
            None => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "HTTP/1.1 transport was already detached",
            ))),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self
            .shared
            .with(|transport| Pin::new(&mut **transport).poll_shutdown(cx))
        {
            Some(result) => result,
            None => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "HTTP/1.1 transport was already detached",
            ))),
        }
    }
}

/// Owner handle for a split HTTP/1.1 transport.
struct SplitHandle {
    shared: Arc<SplitShared>,
}

impl SplitHandle {
    /// Release the split transport, synchronously extracting its tap artifact.
    ///
    /// When `try_keep` is `true` and every half (`SplitRead`/`SplitWrite`) has
    /// already been dropped, this returns `Some(transport)` so the caller can
    /// pool it. Otherwise it takes and drops the underlying transport
    /// immediately (closing any abandoned upload socket) while still returning
    /// the recorded `TapArtifact` synchronously.
    fn release(self, try_keep: bool) -> (Option<Box<dyn Transport>>, TapArtifact) {
        if try_keep {
            match Arc::try_unwrap(self.shared) {
                Ok(mut shared) => {
                    let Some(mut transport) = shared
                        .transport
                        .get_mut()
                        .unwrap_or_else(|e| e.into_inner())
                        .take()
                    else {
                        return (None, TapArtifact::None);
                    };
                    let artifact = transport
                        .swap_tap(SocketTap::Off)
                        .map_or(TapArtifact::None, Tap::finish);
                    return (Some(transport), artifact);
                }
                Err(shared) => {
                    return (None, take_transport_tap(&shared));
                }
            }
        }
        (None, take_transport_tap(&self.shared))
    }
}

fn take_transport_tap(shared: &SplitShared) -> TapArtifact {
    let Some(mut transport) = shared
        .transport
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
    else {
        return TapArtifact::None;
    };
    transport
        .swap_tap(SocketTap::Off)
        .map_or(TapArtifact::None, Tap::finish)
}

fn split_transport(
    transport: Box<dyn Transport>,
    recorder: TraceCollector,
) -> (SplitRead, SplitWrite, SplitHandle) {
    let shared = Arc::new(SplitShared::with_transport(transport, recorder));
    (
        SplitRead {
            shared: Arc::clone(&shared),
        },
        SplitWrite {
            shared: Arc::clone(&shared),
        },
        SplitHandle { shared },
    )
}

struct DirectCleanup {
    reader: Option<Http1Reader<Box<dyn Transport>>>,
    stream: Option<Box<dyn Transport>>,
    sampler: Option<Sampler>,
    recorder: TraceCollector,
}

impl Drop for DirectCleanup {
    fn drop(&mut self) {
        drop(self.sampler.take());
        let mut stream = self.stream.take().or_else(|| {
            self.reader.take().map(|reader| {
                let (stream, _) = reader.into_inner();
                stream
            })
        });
        if let Some(transport) = stream.as_mut()
            && let Some(artifact) = transport.swap_tap(SocketTap::Off).map(Tap::finish)
            && let TapArtifact::Log(log) = artifact
        {
            self.recorder.merge(log);
        }
    }
}

struct ExchangeCleanup {
    handle: Option<SplitHandle>,
    sampler: Option<Sampler>,
    recorder: TraceCollector,
}

impl Drop for ExchangeCleanup {
    fn drop(&mut self) {
        drop(self.sampler.take());
        if let Some(handle) = self.handle.take() {
            let (_, artifact) = handle.release(false);
            if let TapArtifact::Log(log) = artifact {
                self.recorder.merge(log);
            }
        }
    }
}
/// A connection ready to carry one HTTP/1.1 exchange.
pub(super) struct Connection {
    pub stream: Box<dyn Transport>,
    /// Bytes the peer sent after the previous response on this connection.
    pub buffered: BytesMut,
    pub local_port: Option<u16>,
    pub socket: Option<std::net::TcpStream>,
    pub info: ConnectionInfo,
}

/// Materialize the transport-stamped HTTP/1.1 headers into `head` — the ones
/// the exchange, not the caller, owns: `host`, the automatic
/// `content-length` (or `transfer-encoding: chunked` for an unknown-length
/// upload), and — when the client adopts the Go transport's identity —
/// `accept-encoding: gzip`.
///
/// Stamping happens **before** the wire profile so the profile controls the
/// casing and position of these headers like any other; `write_request`
/// only auto-adds a `content-length` when the head is not raw, and a caller
/// that supplied `raw_headers` keeps its exact bytes (the gzip offer steps
/// aside for them too).
pub(super) fn stamp_transport_headers(
    head: &mut netune_http1::RequestHead,
    plan: &ConnectionPlan,
    config: &ClientConfig,
    body: &RequestBody,
) {
    if !head.headers.contains_key(http::header::HOST)
        && let Ok(value) = http::HeaderValue::from_str(super::host_field_value(&plan.target))
    {
        head.headers.insert(http::header::HOST, value);
    }
    let is_stream = body.known_len().is_none();
    if is_stream {
        if !head.headers.contains_key(http::header::CONTENT_LENGTH)
            && !head.headers.contains_key(http::header::TRANSFER_ENCODING)
        {
            head.headers.insert(
                http::header::TRANSFER_ENCODING,
                http::HeaderValue::from_static("chunked"),
            );
        }
    } else if !head.headers.contains_key(http::header::CONTENT_LENGTH)
        && let Some(len) = body.known_len()
        && (len > 0
            || matches!(
                head.method,
                http::Method::POST | http::Method::PUT | http::Method::PATCH
            ))
        && let Ok(value) = http::HeaderValue::from_str(&len.to_string())
    {
        // Materialize Content-Length before the profile so the profile controls
        // its casing and position too; `write_request` only auto-adds one when
        // the head is not raw. Bodyless GET/HEAD/DELETE omit Content-Length: 0
        // (matching Go `net/http` and the HTTP/2/3 paths).
        head.headers.insert(http::header::CONTENT_LENGTH, value);
    }
    // The Go `net/http` transport offers gzip when the caller did not name an
    // encoding, and decodes what it offered. Offered before the profile so a
    // profile pins the header's position like every transport-stamped header.
    if head.raw_headers.is_none()
        && super::offers_gzip(
            config,
            &head.method,
            head.headers.contains_key(http::header::ACCEPT_ENCODING),
            head.headers.contains_key(http::header::RANGE),
        )
    {
        head.headers.insert(
            http::header::ACCEPT_ENCODING,
            http::HeaderValue::from_static("gzip"),
        );
    }
}

pub(super) async fn exchange(
    pool: &Pool,
    key: PoolKey,
    connection: Connection,
    attempt: Attempt<'_>,
    request: &Request,
    in_flight: &mut Option<PoolInFlightPermit>,
) -> Result<Exchange, NetError> {
    let plan = attempt.plan;
    let recorder = attempt.recorder;
    let Connection {
        mut stream,
        buffered,
        local_port,
        socket,
        info,
    } = connection;

    let mut head = request.head.clone();
    stamp_transport_headers(&mut head, plan, attempt.config, &request.body);
    plan.h1.apply(&mut head);

    // The socket tap for this exchange. A fresh, traced connection already
    // carries the ring its dial installed, so the handshake stays in the
    // timeline; a pooled one was left untapped when it was released.
    match (attempt.observation, info.reused) {
        (ObservationLevel::Traced, false) | (ObservationLevel::Off, _) => {}
        (ObservationLevel::Traced, true) => {
            let _ = stream.swap_tap(dial_tap(recorder));
        }
        (ObservationLevel::Counters, _) => {
            let _ = stream.swap_tap(SocketTap::Counters(Counters::default()));
        }
    }

    // Sample the socket only when tracing is enabled. The sampler gets its own
    // duplicate handle; `socket` travels with the body so the pool can be
    // handed a live handle when the connection is released.
    let sampler = if recorder.is_enabled() {
        socket.as_ref().and_then(|socket| {
            crate::tcp_info::duplicate(socket)
                .map(|clone| start_sampler(clone, recorder.clone(), SAMPLE_INTERVAL))
        })
    } else {
        None
    };

    recorder.mark(EventKind::RequestWriteStart, 0, 0);
    let stream_source = request.body.take_stream()?;

    if let Some(mut source) = stream_source {
        // Streaming uploads need concurrent read + write so an early server
        // rejection (401/413) surfaces while the request body is still sending.
        let (read, write, handle) = split_transport(stream, recorder.clone());
        let mut reader = Http1Reader::with_limits_and_buffer(read, attempt.config.limits, buffered);

        let head_for_write = head.clone();
        let recorder_for_write = recorder.clone();
        let mut upload = Upload::spawn(async move {
            let mut writer = RequestWriter::start(write, &head_for_write).await?;
            while let Some(chunk) = source.next_chunk().await? {
                writer.write(&chunk).await?;
            }
            let written = u32::try_from(writer.written()).unwrap_or(u32::MAX);
            let write = writer.finish().await?;
            recorder_for_write.mark(EventKind::RequestWriteEnd, written, 0);
            Ok(write)
        });
        let mut cleanup = ExchangeCleanup {
            handle: Some(handle),
            sampler,
            recorder: recorder.clone(),
        };

        let response_head = upload
            .head(
                attempt.config.response_head_timeout,
                reader.read_response_head(&head.method),
            )
            .await??;
        let body = Body {
            transport: Some(H1Transport::Split {
                reader,
                upload,
                handle: cleanup.handle.take(),
            }),
            recorder: recorder.clone(),
            pool: pool.clone(),
            key,
            local_port,
            socket,
            sampler: cleanup.sampler.take(),
            reusable: is_reusable(&response_head),
            _in_flight: in_flight.take(),
        };

        return Ok(Exchange {
            head: response_head,
            body: Box::new(body),
            connection: info,
        });
    }

    // Fast path for buffered / empty requests: write directly on the owned
    // transport with zero `Arc<Mutex<_>>` splitting, zero body copy, zero
    // spawned upload task, and deterministic keep-alive pooling on release.
    let body_bytes = request.body.as_bytes();
    let body_len = body_bytes.map_or(0, <[u8]>::len);
    let mut cleanup = DirectCleanup {
        reader: None,
        stream: Some(stream),
        sampler,
        recorder: recorder.clone(),
    };
    if let Some(transport) = cleanup.stream.as_mut() {
        write_request(transport, &head, body_bytes).await?;
    }
    recorder.mark(
        EventKind::RequestWriteEnd,
        u32::try_from(body_len).unwrap_or(u32::MAX),
        0,
    );
    let Some(stream) = cleanup.stream.take() else {
        return Err(NetError::Protocol(
            "HTTP/1.1 stream missing after write".into(),
        ));
    };
    cleanup.reader = Some(Http1Reader::with_limits_and_buffer(
        stream,
        attempt.config.limits,
        buffered,
    ));
    let response_head = {
        let Some(reader) = cleanup.reader.as_mut() else {
            return Err(NetError::Protocol("HTTP/1.1 reader missing".into()));
        };
        super::upload::bounded(
            attempt.config.response_head_timeout,
            reader.read_response_head(&head.method),
        )
        .await??
    };
    let body = Body {
        transport: cleanup.reader.take().map(H1Transport::Direct),
        recorder: recorder.clone(),
        pool: pool.clone(),
        key,
        local_port,
        socket,
        sampler: cleanup.sampler.take(),
        reusable: is_reusable(&response_head),
        _in_flight: in_flight.take(),
    };

    Ok(Exchange {
        head: response_head,
        body: Box::new(body),
        connection: info,
    })
}

enum H1Transport {
    Direct(Http1Reader<Box<dyn Transport>>),
    Split {
        reader: Http1Reader<SplitRead>,
        upload: Upload<SplitWrite>,
        handle: Option<SplitHandle>,
    },
}

/// The unread body of an HTTP/1.1 response, and the connection under it.
struct Body {
    transport: Option<H1Transport>,
    recorder: TraceCollector,
    pool: Pool,
    key: PoolKey,
    local_port: Option<u16>,
    /// Duplicate socket descriptor, handed back to the pool on release so the
    /// next exchange can sample the same socket.
    socket: Option<std::net::TcpStream>,
    sampler: Option<Sampler>,
    reusable: bool,
    _in_flight: Option<PoolInFlightPermit>,
}

impl Body {
    /// Detach the connection and synchronously extract what its tap recorded.
    fn detach(&mut self, try_keep: bool) -> (Option<Box<dyn Transport>>, BytesMut, TapArtifact) {
        // Stop sampling before the connection goes idle.
        drop(self.sampler.take());
        match self.transport.take() {
            Some(H1Transport::Direct(reader)) => {
                let (mut stream, buffered) = reader.into_inner();
                let artifact = stream
                    .swap_tap(SocketTap::Off)
                    .map_or(TapArtifact::None, Tap::finish);
                let kept = if try_keep { Some(stream) } else { None };
                (kept, buffered, artifact)
            }
            Some(H1Transport::Split {
                reader,
                mut upload,
                handle,
            }) => {
                let can_keep = try_keep && upload.check().is_ok() && upload.succeeded();
                let (read, buffered) = reader.into_inner();
                drop(read);
                upload.release();
                let Some(handle) = handle else {
                    return (None, buffered, TapArtifact::None);
                };
                let (stream, artifact) = handle.release(can_keep);
                (stream, buffered, artifact)
            }
            None => (None, BytesMut::new(), TapArtifact::None),
        }
    }
}

impl BodySource for Body {
    fn next_chunk(&mut self) -> BoxFuture<'_, Result<Option<Bytes>, NetError>> {
        Box::pin(async move {
            match self.transport.as_mut() {
                Some(H1Transport::Direct(reader)) => {
                    reader.read_body_chunk().await.map_err(NetError::from)
                }
                Some(H1Transport::Split { reader, upload, .. }) => {
                    upload.check()?;
                    let next = reader.read_body_chunk().await.map_err(NetError::from)?;
                    if next.is_none() {
                        upload.check()?;
                    }
                    Ok(next)
                }
                None => Err(NetError::Protocol(
                    "the HTTP/1.1 connection was released".into(),
                )),
            }
        })
    }

    fn release(mut self: Box<Self>, complete: bool) -> Released {
        let can_pool = complete && self.reusable;
        let (stream, buffered, artifact) = self.detach(can_pool);
        if can_pool && let Some(stream) = stream {
            self.pool.put(
                &self.key,
                stream,
                buffered,
                self.local_port,
                self.socket.take(),
            );
        }
        Released { artifact }
    }
}

impl Drop for Body {
    fn drop(&mut self) {
        // Reached when the exchange failed or was dropped without calling
        // `release`: any bytes that crossed the socket are merged synchronously
        // so `Body::trace()` / `AttemptError::trace()` always see them.
        let (_stream, _buffered, artifact) = self.detach(false);
        if let TapArtifact::Log(log) = artifact {
            self.recorder.merge(log);
        }
    }
}

/// Whether the peer's framing allows the connection to be pooled.
///
/// A close-delimited body cannot be reused (its end is the connection's end),
/// and an explicit `connection: close` or an HTTP/1.0 response without
/// `keep-alive` ends the connection by contract.
fn is_reusable(head: &IncomingResponse) -> bool {
    let mut close = false;
    let mut keep_alive = false;
    for value in head.headers.get_all(http::header::CONNECTION) {
        if let Ok(value) = value.to_str() {
            for token in value.split(',') {
                let token = token.trim();
                close |= token.eq_ignore_ascii_case("close");
                keep_alive |= token.eq_ignore_ascii_case("keep-alive");
            }
        }
    }
    if close {
        return false;
    }
    if head.version == http::Version::HTTP_10 && !keep_alive {
        return false;
    }
    !matches!(head.body, BodyKind::UntilClose)
}

#[cfg(test)]
mod stamp_tests {
    use super::*;
    use crate::connect::Target;
    use crate::profile::H1WireProfile;
    use bytes::Bytes;
    use http::Method;
    use netune_http1::RequestHead;

    fn antigravity_plan() -> ConnectionPlan {
        let client = crate::Client::builder().build();
        let target = Target::plain("daily-cloudcode-pa.googleapis.com:80")
            .with_h1_profile("antigravity-cli");
        client.plan(&target).expect("the pairing resolves")
    }

    /// The Go transport's gzip offer, as the shipped `agy` 1.5.12 puts it on
    /// the wire (live capture 2026-11-19): a request with no
    /// `accept-encoding` gains one, a request that names its own encoding
    /// keeps it, and an exact raw head is never rewritten.
    #[test]
    fn gzip_offer_matches_the_go_transport() {
        let plan = antigravity_plan();
        let config = ClientConfig::default().with_accept_encoding_gzip(true);
        let body = RequestBody::Full(Bytes::from_static(b"{}"));

        let mut plain_head = RequestHead::new(Method::POST, "/v1internal:loadCodeAssist")
            .with_header("authorization", "Bearer t");
        stamp_transport_headers(&mut plain_head, &plan, &config, &body);
        assert_eq!(
            plain_head
                .headers
                .get(http::header::ACCEPT_ENCODING)
                .and_then(|value| value.to_str().ok()),
            Some("gzip"),
            "the transport offers what it can decode"
        );

        let mut caller_set =
            RequestHead::new(Method::POST, "/x").with_header("accept-encoding", "identity");
        stamp_transport_headers(&mut caller_set, &plan, &config, &body);
        assert_eq!(
            caller_set
                .headers
                .get(http::header::ACCEPT_ENCODING)
                .and_then(|value| value.to_str().ok()),
            Some("identity"),
            "a caller-named encoding is the caller's final word"
        );

        let mut raw = RequestHead::new(Method::POST, "/x").with_raw_header("X-Exact", "yes");
        stamp_transport_headers(&mut raw, &plan, &config, &body);
        assert!(
            raw.headers.get(http::header::ACCEPT_ENCODING).is_none(),
            "an exact raw head is never rewritten"
        );
    }

    /// Stamping plus the `antigravity-cli` wire profile reproduces the
    /// captured `agy` 1.5.12 head exactly: `Host`, `User-Agent`,
    /// `Content-Length`, the caller's headers, `Accept-Encoding` last.
    #[test]
    fn stamped_antigravity_head_matches_the_captured_order() {
        let plan = antigravity_plan();
        let config = ClientConfig::default().with_accept_encoding_gzip(true);
        let body = RequestBody::Full(Bytes::from_static(
            b"{\"metadata\":{\"ideType\":\"ANTIGRAVITY\"}}",
        ));

        let mut head = RequestHead::new(Method::POST, "/v1internal:loadCodeAssist")
            .with_header("authorization", "Bearer t")
            .with_header("content-type", "application/json")
            .with_header(
                "user-agent",
                "antigravity/cli/1.5.12 (aidev_client; os_type=linux; \
                 arch=amd64; cl=1024904911; auth_method=consumer)",
            );
        stamp_transport_headers(&mut head, &plan, &config, &body);
        H1WireProfile::antigravity_cli().apply(&mut head);
        let raw = head.raw_headers.expect("raw head");
        let names: Vec<&str> = raw.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(
            names,
            [
                "Host",
                "User-Agent",
                "Content-Length",
                "Authorization",
                "Content-Type",
                "Accept-Encoding",
            ],
            "the 1.5.12 captured order, gzip offer last"
        );
    }
}
