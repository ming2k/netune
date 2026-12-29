//! The HTTP/1.1 connection: framing, keep-alive, and the ordering of an exchange.
//!
//! One connection at a time, one exchange at a time — that is what HTTP/1.1 *is*, and the code here
//! is arranged so the absence of multiplexing is a fact of the protocol rather than an omission of
//! the implementation. (HTTP/2 is served by [`crate::h2`], through the same handler.)
//!
//! # The order of operations, and why it is that order
//!
//! ```text
//! head (bounded) ─► validate ─► 100-continue? ─► handler ─► drain ─► response ─► reuse?
//!      │               │             │             │         │         │
//!      │               │             │             │         │         └── framing enforced by the writer
//!      │               │             │             │         └── a body the handler ignored
//!      │               │             │             └── bounded by handler_timeout, panic contained
//!      │               │             └── so a client does not stall waiting for permission
//!      │               └── Host, target form, framing — all before application code
//!      └── bounded by head_timeout, so slow loris costs the holder
//! ```
//!
//! # Why every response goes through a writer object
//!
//! A response that declares `Content-Length: 5` and writes 4 bytes hangs the peer; one that writes a
//! body under `204` shifts every later response on a keep-alive connection. Both are enforced by
//! [`netune_http1::ResponseWriter`] rather than by convention here, so a streaming handler and a
//! one-shot handler are equally unable to produce them.

use std::sync::Arc;
use std::time::Duration;

use netune_http1::{
    BodyKind, Http1ServerReader, HttpError, IncomingRequest, ResponseWriter, write_interim,
};
use netune_io::{RingIo, TimedIo};
use netune_trace::{DiagnosticCode, DiagnosticPhase, EventKind, NoTap, Ring, TraceCollector};
use tokio::io::AsyncWrite;

use crate::body::BodySource;
use crate::config::ServerConfig;
use crate::diagnostic::{code_for, record_error};
use crate::dispatch::{DispatchOutcome, Prepared};
use crate::handler::{Handler, Response, ResponseBody, ResponseChunk};

/// Serve requests on one accepted connection until it closes or becomes unusable.
pub(crate) async fn serve_http1<T>(
    stream: T,
    config: Arc<crate::listener::Listener>,
    handler: Arc<dyn Handler>,
    recorder: crate::lifecycle::Connection,
    drain: tokio::sync::watch::Receiver<bool>,
) where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    let (observed, origin, capacity) = (
        recorder.is_enabled(),
        recorder.origin(),
        recorder.capacity(),
    );
    let stream: Box<dyn crate::body::AsyncIo> = if observed {
        Box::new(RingIo::new(
            stream,
            Ring::new(origin, capacity, None),
            recorder.trace.clone(),
        ))
    } else {
        // No observer was installed: the byte path must not take a lock or
        // read a clock just to feed a disabled recorder.
        Box::new(TimedIo::new(stream, NoTap))
    };
    let mut reader: Reader = Http1ServerReader::with_limits(stream, config.limits);
    let mut exchanges = 0u32;

    loop {
        // -- head, bounded ---------------------------------------------------
        let head = match tokio::select! {
            biased;
            () = crate::listener::wait_for_drain(drain.clone()) => return,
            result = tokio::time::timeout(config.head_timeout, reader.read_request_head()) => result,
        } {
            Ok(Ok(head)) => head,
            Ok(Err(error)) => {
                record_read_failure(&recorder, &error);
                // A head that failed to parse is still a request the peer is waiting for an answer
                // to. A `400` costs one write and tells the client to stop; a bare close is
                // indistinguishable from the network dropping the connection, so the client cannot
                // tell its own framing bug from our failure.
                if let Some(response) = rejection_for(&error) {
                    write_failure(
                        &mut reader,
                        &http::Method::GET,
                        response,
                        config.write_timeout,
                        &recorder,
                    )
                    .await;
                }
                return;
            }
            Err(_) => {
                // The peer did not produce a head in time: slow loris. An attempt is made to tell it
                // why, but the connection is closed either way because its framing position is
                // unknown.
                record_error(
                    &recorder,
                    DiagnosticCode::SERVER_HEAD_TIMEOUT,
                    DiagnosticPhase::Http1,
                    "request head exceeded the configured bound",
                );
                write_failure(
                    &mut reader,
                    &http::Method::GET,
                    Response::timeout(),
                    config.write_timeout.min(Duration::from_secs(1)),
                    &recorder,
                )
                .await;
                return;
            }
        };

        let received_at = tokio::time::Instant::now();
        if !recorder.try_admit(0, None, &head.headers) {
            recorder.reject(0);
            write_failure(
                &mut reader,
                &head.method,
                Response::with_status(http::StatusCode::SERVICE_UNAVAILABLE, bytes::Bytes::new()),
                config.write_timeout,
                &recorder,
            )
            .await;
            return;
        }
        mark(
            &recorder,
            EventKind::RequestHeadComplete,
            u32::try_from(head.target.len()).unwrap_or(u32::MAX),
        );

        let method = head.method.clone();
        let mut close_after =
            wants_close(&head, &config) || exchanges + 1 >= config.max_requests_per_connection;
        let has_body = head.body != BodyKind::Empty;
        // An HTTP/1.0 peer that opted in must be *told* the connection is staying open, or it will
        // close after the response and the keep-alive it asked for costs a round trip for nothing.
        // HTTP/1.1 needs no announcement: persistence is its default.
        let keep_alive_1_0 =
            !close_after && head.version == http::Version::HTTP_10 && config.keep_alive;
        let expects_continue = config.expect_continue && expects_continue(&head);

        // Validate before sending an interim 100 or borrowing the decoder.
        let prepared = match Prepared::new(head, &config, &recorder, 0, received_at) {
            Ok(request) => request,
            Err(status) => {
                let rejection = Response::with_status(status, bytes::Bytes::new());
                let written = write_failure(
                    &mut reader,
                    &method,
                    rejection,
                    config.write_timeout,
                    &recorder,
                )
                .await;
                recorder.finish(
                    0,
                    if written {
                        crate::ExchangeOutcome::Completed
                    } else {
                        crate::ExchangeOutcome::Failed
                    },
                );
                return;
            }
        };

        if expects_continue {
            // The peer is waiting for permission before sending its body. Answering is what turns a
            // 1 s stall into no stall at all; a listener that stays silent makes every large upload
            // pay a timeout.
            if !matches!(
                tokio::time::timeout(
                    config.write_timeout,
                    write_interim(
                        reader.transport_mut(),
                        http::StatusCode::CONTINUE,
                        &http::HeaderMap::new()
                    )
                )
                .await,
                Ok(Ok(_))
            ) {
                record_error(
                    &recorder,
                    DiagnosticCode::SERVER_IO,
                    DiagnosticPhase::Http1,
                    "interim response write failed",
                );
                recorder.finish(0, crate::ExchangeOutcome::Failed);
                return;
            }
        }

        let mut source = Http1BodySource {
            reader: &mut reader,
        };
        let DispatchOutcome {
            mut response,
            mut budget,
            close_connection,
        } = prepared.run(handler.as_ref(), &mut source).await;
        close_after |= close_connection || *drain.borrow();
        // Only a reusable connection needs a discard. Consume one chunk at
        // a time and never grant a second upload deadline after the handler.
        if has_body && !close_after {
            tokio::select! {
                biased;
                () = crate::listener::wait_for_drain(drain.clone()) => close_after = true,
                result = budget.discard(&mut source, &recorder) => {
                    if let Err(status) = result {
                        close_after = true;
                        response = Response::with_status(status, bytes::Bytes::new());
                    }
                }
            }
        }

        // -- response --------------------------------------------------------
        let wrote = write_exchange(
            &mut reader,
            &recorder,
            &method,
            response,
            ConnectionDirective {
                close: close_after,
                announce_keep_alive: keep_alive_1_0,
            },
            config.write_timeout,
        )
        .await;
        recorder.finish(
            0,
            if wrote {
                crate::ExchangeOutcome::Completed
            } else {
                crate::ExchangeOutcome::Failed
            },
        );
        if !wrote {
            record_error(
                &recorder,
                DiagnosticCode::SERVER_IO,
                DiagnosticPhase::Http1,
                "response write failed",
            );
            return;
        }
        exchanges += 1;
        if close_after {
            return;
        }
    }
}

/// The concrete reader this orchestrator uses: the codec over the erasure boundary.
type Reader = Http1ServerReader<Box<dyn crate::body::AsyncIo>>;

/// Whether the peer asked for permission to send its body.
fn expects_continue(head: &IncomingRequest) -> bool {
    head.headers
        .get_all(http::header::EXPECT)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|token| token.trim().eq_ignore_ascii_case("100-continue"))
}

/// What the response must say about the connection's persistence.
#[derive(Debug, Clone, Copy)]
struct ConnectionDirective {
    /// Close after this response.
    close: bool,
    /// Announce `Connection: keep-alive`, which an HTTP/1.0 peer requires.
    announce_keep_alive: bool,
}

/// Write one response, with its framing enforced by the codec's writer.
///
/// Takes the response by value because a streaming body is consumed: pulling chunks out of it is the
/// only way to write them, and leaving a half-drained stream behind would be a body nobody can
/// finish.
async fn write_exchange(
    reader: &mut Reader,
    recorder: &TraceCollector,
    method: &http::Method,
    response: Response,
    directive: ConnectionDirective,
    write_timeout: Duration,
) -> bool {
    let Response { mut head, body } = response;
    if directive.close {
        head.headers.insert(
            http::header::CONNECTION,
            http::HeaderValue::from_static("close"),
        );
    } else if directive.announce_keep_alive {
        head.headers.insert(
            http::header::CONNECTION,
            http::HeaderValue::from_static("keep-alive"),
        );
    }
    crate::date::stamp(&mut head.headers);

    let mut deadline =
        crate::write_deadline::WriteDeadline::new(reader.transport_mut(), write_timeout);
    // The writer borrows the transport rather than owning it, so the reader keeps its receive buffer
    // across the exchange. That is what makes the next pipelined request's bytes survive.
    let Ok(mut writer) = ResponseWriter::start(&mut deadline, method, &head).await else {
        return false;
    };

    mark(
        recorder,
        EventKind::ResponseHeadSent,
        u32::from(head.status.as_u16()),
    );
    let written = match write_body(&mut writer, body, recorder, write_timeout).await {
        Ok(written) => written,
        Err(reason) => {
            if let Some(reason) = reason {
                record_error(
                    recorder,
                    DiagnosticCode::SERVER_IO,
                    DiagnosticPhase::Http1,
                    reason,
                );
            }
            return false;
        }
    };
    if writer.finish().await.is_err() {
        return false;
    }
    mark(recorder, EventKind::ResponseEnd, written);
    true
}

/// Count only accepted writes. Completion also requires a successful finish.
async fn write_body<W: AsyncWrite + Unpin>(
    writer: &mut ResponseWriter<W>,
    body: ResponseBody,
    recorder: &TraceCollector,
    write_timeout: Duration,
) -> Result<u32, Option<String>> {
    match body {
        ResponseBody::Empty => Ok(0),
        ResponseBody::Bytes(bytes) => {
            writer.write(&bytes).await.map_err(|_| None)?;
            Ok(u32::try_from(bytes.len()).unwrap_or(u32::MAX))
        }
        ResponseBody::Stream(mut stream) => {
            let mut written = 0u32;
            loop {
                match crate::handler::next_response_chunk(&mut *stream, write_timeout).await {
                    ResponseChunk::Data(chunk) => {
                        writer.write(&chunk).await.map_err(|_| None)?;
                        let len = u32::try_from(chunk.len()).unwrap_or(u32::MAX);
                        written = written.saturating_add(len);
                        mark(recorder, EventKind::ResponseChunkSent, len);
                    }
                    ResponseChunk::End => break,
                    ResponseChunk::Error(error) => {
                        return Err(Some(format!("response body stream failed: {error}")));
                    }
                    ResponseChunk::Panic(message) => {
                        record_error(
                            recorder,
                            DiagnosticCode::SERVER_HANDLER_PANIC,
                            DiagnosticPhase::Server,
                            message,
                        );
                        return Err(None);
                    }
                }
            }
            Ok(written)
        }
    }
}

/// Write a transport-authored rejection, ignoring any failure: the connection is about to close.
async fn write_failure(
    reader: &mut Reader,
    method: &http::Method,
    response: Response,
    write_timeout: Duration,
    recorder: &TraceCollector,
) -> bool {
    let Response { mut head, .. } = response;
    head.headers.insert(
        http::header::CONNECTION,
        http::HeaderValue::from_static("close"),
    );
    crate::date::stamp(&mut head.headers);
    let status = u32::from(head.status.as_u16());
    let result = tokio::time::timeout(write_timeout, async {
        ResponseWriter::start(reader.transport_mut(), method, &head)
            .await?
            .finish()
            .await
            .map(|_| ())
    })
    .await;
    if matches!(result, Ok(Ok(_))) {
        mark(recorder, EventKind::ResponseHeadSent, status);
        mark(recorder, EventKind::ResponseEnd, 0);
        return true;
    }
    record_error(
        recorder,
        DiagnosticCode::SERVER_IO,
        DiagnosticPhase::Http1,
        "rejection write failed or timed out",
    );
    false
}

/// The request body, adapted to the orchestrator's [`BodySource`] boundary.
struct Http1BodySource<'a> {
    reader: &'a mut Reader,
}

impl BodySource for Http1BodySource<'_> {
    fn take_trailers(&mut self) -> Option<http::HeaderMap> {
        self.reader.take_trailers()
    }
    fn next_chunk(&mut self) -> crate::body::ChunkFuture<'_> {
        Box::pin(self.reader.read_body_chunk())
    }
}

/// Whether the connection should close after this exchange.
///
/// HTTP/1.1 defaults to keep-alive; an explicit `Connection: close` (from either side), a configured
/// non-keep-alive server, or the connection's reuse quota turns it off.
pub(crate) fn wants_close(head: &IncomingRequest, config: &ServerConfig) -> bool {
    if !config.keep_alive {
        return true;
    }
    let has = |token: &str| {
        head.headers
            .get_all(http::header::CONNECTION)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(','))
            .any(|value| value.trim().eq_ignore_ascii_case(token))
    };
    if has("close") {
        return true;
    }
    // A 1.0 peer must opt in to keep-alive; a 1.1 peer must opt out.
    match head.version {
        http::Version::HTTP_10 => !has("keep-alive"),
        _ => false,
    }
}

pub(crate) fn mark(recorder: &TraceCollector, kind: EventKind, a: u32) {
    recorder.mark(kind, a, 0);
}

/// The response a codec rejection deserves, when one can be justified.
///
/// `None` for a clean close (`Incomplete`): the peer is gone, so there is nobody to answer. Every
/// other class is answered, because a peer that sent bytes and is waiting deserves to learn that the
/// bytes were wrong rather than that the socket vanished.
fn rejection_for(error: &HttpError) -> Option<Response> {
    if matches!(error, HttpError::LimitExceeded("max_body_bytes")) {
        return Some(Response::content_too_large());
    }
    match error.class() {
        "incomplete" => None,
        "limit" => Some(Response::headers_too_large()),
        "protocol" => Some(Response::bad_request()),
        _ => None,
    }
}

/// Record a read failure unless it is the normal end of a keep-alive connection.
fn record_read_failure(recorder: &TraceCollector, error: &HttpError) {
    // A clean close between requests is how a keep-alive connection ends; recording it as an error
    // would make every well-behaved client look like a failure.
    if matches!(error, HttpError::Incomplete(_)) {
        return;
    }
    record_error(
        recorder,
        code_for(error),
        DiagnosticPhase::Http1,
        error.to_string(),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use netune_http1::TargetForm;

    fn request(version: http::Version, connection: Option<&str>) -> IncomingRequest {
        let mut headers = http::HeaderMap::new();
        if let Some(value) = connection {
            headers.insert(
                http::header::CONNECTION,
                http::HeaderValue::from_str(value).expect("value"),
            );
        }
        IncomingRequest::new(
            http::Method::GET,
            Bytes::from_static(b"/"),
            TargetForm::Origin,
            version,
            headers,
            BodyKind::Empty,
        )
    }

    #[test]
    fn http_11_keeps_alive_by_default() {
        assert!(!wants_close(
            &request(http::Version::HTTP_11, None),
            &ServerConfig::for_tests()
        ));
    }

    #[test]
    fn an_explicit_close_closes() {
        assert!(wants_close(
            &request(http::Version::HTTP_11, Some("close")),
            &ServerConfig::for_tests()
        ));
    }

    #[test]
    fn http_10_closes_unless_it_opts_in_to_keep_alive() {
        let config = ServerConfig::for_tests();
        assert!(wants_close(&request(http::Version::HTTP_10, None), &config));
        assert!(!wants_close(
            &request(http::Version::HTTP_10, Some("keep-alive")),
            &config
        ));
    }

    #[test]
    fn a_server_configured_for_no_keep_alive_closes_always() {
        let config = ServerConfig {
            keep_alive: false,
            ..ServerConfig::for_tests()
        };
        assert!(wants_close(&request(http::Version::HTTP_11, None), &config));
    }
}
