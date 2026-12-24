//! The request body, as a handler sees it.
//!
//! A handler must be able to read a body in exactly the shapes HTTP/1.1 and HTTP/2 deliver:
//! all at once, chunk by chunk, or not at all. It must also not be able to read past the
//! body, because on a keep-alive connection the bytes after it belong to the next request —
//! a handler that could read them would be a smuggling vector dressed as a convenience.
//!
//! [`RequestBody`] enforces that by construction: it *borrows* the connection's decoder, so
//! the only bytes reachable through it are the body's, and the connection regains sole
//! ownership the moment the handler returns.
//!
//! # Why the body borrows instead of owning
//!
//! If the body owned the reader, a handler that dropped it without draining would leave the
//! connection unable to recover the stream — the transport would have to close
//! unconditionally. Borrowing keeps the connection in charge of the socket, so the transport
//! can drain what the handler ignored and keep the connection alive when it is safe to.
//!
//! # Why the transport is erased
//!
//! A handler is called through `Arc<dyn Handler>`, so its body type cannot be generic over
//! the connection. The stream is boxed once per connection rather than templated per
//! request: one dynamic dispatch per connection is unmeasurable against a body read, while a
//! generic handler would make an application-assembled server impossible to name in a type.
//!
//! # Version independence
//!
//! The body is a [`BodySource`], not an `Http1ServerReader`. That is what lets one handler
//! serve both protocols: HTTP/1.1 decodes chunks, HTTP/2 decodes `DATA` frames and emits
//! `WINDOW_UPDATE`, and the handler sees the same `next_chunk` either way.

use bytes::{Bytes, BytesMut};
use netune_http1::HttpError;
use netune_trace::{DiagnosticCode, DiagnosticPhase, EventKind, TraceCollector};
use tokio::time::Instant;

use crate::listener::Listener;

/// Survives the handler borrow so HTTP/1 can discard unread bytes under the
/// original deadline without resuming a failed decoder.
pub(crate) struct BodyBudget {
    buffered: std::sync::Arc<tokio::sync::Semaphore>,
    deadline: Option<Instant>,
    max: u64,
    declared: Option<u64>,
    read: u64,
    failure: Option<http::StatusCode>,
    finished: bool,
}

impl BodyBudget {
    #[cfg(test)]
    fn new(config: &Listener) -> Self {
        Self::from_head(config, Instant::now(), None)
    }

    pub(crate) fn from_head(config: &Listener, head: Instant, declared: Option<u64>) -> Self {
        Self {
            buffered: config.buffered.clone(),
            deadline: head.checked_add(config.body_timeout),
            read: 0,
            declared,
            max: config.limits.max_body_bytes,
            failure: None,
            finished: false,
        }
    }

    pub(crate) fn failure(&self) -> Option<http::StatusCode> {
        self.failure
    }

    /// Discard only through the original decoder budget. A latched failure
    /// must never resume reads, even when the handler ignored the error.
    pub(crate) async fn discard(
        &mut self,
        source: &mut dyn BodySource,
        recorder: &TraceCollector,
    ) -> Result<(), http::StatusCode> {
        while !self.finished {
            if let Some(status) = self.failure {
                return Err(status);
            }
            self.pull(source, recorder, 0)
                .await
                .map_err(|_| self.failure.unwrap_or(http::StatusCode::BAD_REQUEST))?;
        }
        Ok(())
    }

    async fn pull(
        &mut self,
        source: &mut dyn BodySource,
        recorder: &TraceCollector,
        stream: u32,
    ) -> Result<Option<Bytes>, HttpError> {
        if self.failure.is_some() {
            return Err(HttpError::Incomplete("request body already failed"));
        }
        if self.finished {
            return Ok(None);
        }
        let result = match self.deadline {
            Some(deadline) if Instant::now() >= deadline => None,
            Some(deadline) => tokio::time::timeout_at(deadline, source.next_chunk())
                .await
                .ok(),
            None => Some(source.next_chunk().await),
        };
        let (code, error) = match result {
            None => (
                DiagnosticCode::SERVER_BODY_TIMEOUT,
                HttpError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "request body exceeded body_timeout",
                )),
            ),
            Some(Err(error)) => (crate::diagnostic::code_for(&error), error),
            Some(Ok(Some(bytes))) if bytes.len() as u64 > self.max.saturating_sub(self.read) => (
                DiagnosticCode::SERVER_LIMIT,
                HttpError::LimitExceeded("max_body_bytes"),
            ),
            Some(Ok(Some(bytes)))
                if self
                    .declared
                    .is_some_and(|n| bytes.len() as u64 > n.saturating_sub(self.read)) =>
            {
                (
                    DiagnosticCode::SERVER_PROTOCOL,
                    HttpError::Protocol("body exceeds content-length"),
                )
            }
            Some(Ok(None)) if self.declared.is_some_and(|n| n != self.read) => (
                DiagnosticCode::SERVER_INCOMPLETE,
                HttpError::Incomplete("body shorter than content-length"),
            ),
            Some(Ok(chunk)) => {
                self.finished = chunk.is_none();
                if let Some(bytes) = &chunk {
                    self.read += bytes.len() as u64;
                }
                return Ok(chunk);
            }
        };
        self.failure = Some(match &error {
            HttpError::LimitExceeded(_) => http::StatusCode::PAYLOAD_TOO_LARGE,
            HttpError::Io(io) if io.kind() == std::io::ErrorKind::TimedOut => {
                http::StatusCode::REQUEST_TIMEOUT
            }
            _ => http::StatusCode::BAD_REQUEST,
        });
        crate::diagnostic::record_error_stream(
            recorder,
            stream,
            code,
            DiagnosticPhase::Server,
            error.to_string(),
        );
        Err(error)
    }
}

/// The transport a handler's body reader is generic over.
///
/// A blanket trait so [`crate::Handler`] can stay object-safe: the concrete stream is erased at the
/// trait boundary (a handler is called through `Arc<dyn Handler>`, so its body type cannot name the
/// connection), and an implementation never names it.
pub trait AsyncIo: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin {}

impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin> AsyncIo for T {}

/// What a body pulls its bytes from.
///
/// Implemented by the HTTP/1.1 connection decoder and by the HTTP/2 stream, so the handler
/// boundary does not name a protocol.
pub(crate) trait BodySource: Send {
    fn take_trailers(&mut self) -> Option<http::HeaderMap> {
        None
    }

    /// The next chunk, or `None` at the end of the body.
    ///
    /// Returns a boxed future because the trait is used behind `&mut dyn BodySource`: the connection
    /// type is erased at the handler boundary, so the returned future cannot name `Self`.
    fn next_chunk(&mut self) -> crate::body::ChunkFuture<'_>;
}

/// The future a [`BodySource`] returns from `next_chunk`.
pub(crate) type ChunkFuture<'a> = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<Option<Bytes>, HttpError>> + Send + 'a>,
>;

/// The body of one request.
///
/// Reads are bounded by the server's `max_body_bytes`, so a handler that streams a body never
/// has to enforce the limit itself — an over-long body is an error from
/// [`RequestBody::next_chunk`] rather than something a handler can forget to check.
///
/// Every read is also recorded in the connection's trace: `RequestBodyStart` on the first
/// chunk and `RequestBodyEnd` with the byte total when the body ends, so a served request's
/// body cost is a derivation rather than an estimate.
pub struct RequestBody<'a> {
    source: &'a mut dyn BodySource,
    recorder: TraceCollector,
    stream: u32,
    budget: &'a mut BodyBudget,
    /// Whether `RequestBodyStart` has been recorded (the first byte is the anchor).
    started: bool,
}

impl std::fmt::Debug for RequestBody<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequestBody")
            .field("read", &self.budget.read)
            .field("finished", &self.budget.finished)
            .finish_non_exhaustive()
    }
}

impl<'a> RequestBody<'a> {
    pub(crate) fn new(
        source: &'a mut dyn BodySource,
        recorder: TraceCollector,
        stream: u32,
        budget: &'a mut BodyBudget,
    ) -> Self {
        Self {
            source,
            recorder,
            stream,
            budget,
            started: false,
        }
    }

    /// Read the next chunk, or `None` at the end of the body.
    ///
    /// # Errors
    ///
    /// Any [`HttpError`] from the codec: a truncated body, a malformed chunk, or a configured
    /// limit exceeded. A caller should treat all of them as terminal for the connection — the
    /// stream's position is unknown after a framing error.
    pub async fn next_chunk(&mut self) -> Result<Option<Bytes>, HttpError> {
        if self.budget.finished {
            return Ok(None);
        }
        let chunk = self
            .budget
            .pull(self.source, &self.recorder, self.stream)
            .await?;
        match &chunk {
            Some(bytes) => {
                if !self.started {
                    self.started = true;
                    self.record(EventKind::RequestBodyStart, 0);
                }
                // A handler's body chunk is a decoded protocol boundary, not a
                // socket read; socket reads belong to the transport tap.
                self.record(EventKind::ChunkBoundary, bytes.len());
            }
            None => {
                self.record(EventKind::RequestBodyEnd, self.budget.read as usize);
            }
        }
        Ok(chunk)
    }

    /// Drain the body into one buffer.
    ///
    /// Bounded by `max_body_bytes` across all chunks, so this cannot be used to allocate
    /// without limit by sending a large declared body. A handler that needs a bounded
    /// read of a potentially large upload should use [`RequestBody::read_to_end_within`].
    pub async fn read_to_end(&mut self) -> Result<Bytes, HttpError> {
        self.read_to_end_within(usize::MAX).await
    }

    /// Drain the body, refusing to hold more than `max` bytes in memory.
    ///
    /// An application-level ceiling that is stricter than the transport's: a handler that
    /// parses JSON wants a much smaller bound than the upload limit the operator granted,
    /// and it should be able to say so without the transport guessing on its behalf.
    ///
    /// # Errors
    ///
    /// [`HttpError::LimitExceeded`] when the body exceeds `max`. The bytes already read stay
    /// consumed; the caller should answer `413` and close.
    pub async fn read_to_end_within(&mut self, max: usize) -> Result<Bytes, HttpError> {
        struct Buffered {
            data: BytesMut,
            permits: Option<tokio::sync::OwnedSemaphorePermit>,
        }
        impl AsRef<[u8]> for Buffered {
            fn as_ref(&self) -> &[u8] {
                &self.data
            }
        }
        let mut out = Buffered {
            data: BytesMut::new(),
            permits: None,
        };
        while let Some(chunk) = self.next_chunk().await? {
            if chunk.len() > max - out.data.len() {
                return Err(HttpError::LimitExceeded("handler body ceiling"));
            }
            let pool = &self.budget.buffered;
            let Some(permit) = u32::try_from(chunk.len())
                .ok()
                .and_then(|n| pool.clone().try_acquire_many_owned(n).ok())
            else {
                self.budget.failure = Some(http::StatusCode::SERVICE_UNAVAILABLE);
                crate::diagnostic::record_error_stream(
                    &self.recorder,
                    self.stream,
                    DiagnosticCode::SERVER_SHED,
                    DiagnosticPhase::Server,
                    "listener buffered body limit",
                );
                return Err(HttpError::LimitExceeded("listener buffered body limit"));
            };
            if let Some(existing) = &mut out.permits {
                existing.merge(permit)
            } else {
                out.permits = Some(permit)
            }
            out.data.extend_from_slice(&chunk);
        }
        Ok(Bytes::from_owner(out))
    }

    /// Take trailing fields once after a successful read to EOF.
    /// Calling this earlier returns None and leaves the fields available.
    pub fn take_trailers(&mut self) -> Option<http::HeaderMap> {
        if self.budget.finished {
            self.source.take_trailers()
        } else {
            None
        }
    }

    /// Whether the body was read to its end.
    ///
    /// A handler that returns with this `false` has not consumed everything; the transport
    /// drains the rest before reusing the connection and closes when draining is unsafe.
    pub const fn is_finished(&self) -> bool {
        self.budget.finished
    }

    /// How many body bytes have been handed to the handler.
    pub const fn bytes_read(&self) -> u64 {
        self.budget.read
    }

    fn record(&self, kind: EventKind, bytes: usize) {
        let bytes = u32::try_from(bytes).unwrap_or(u32::MAX);
        self.recorder.mark_stream(self.stream, kind, bytes, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ServerConfig;

    /// A body source over a fixed list of chunks, so the reader's accounting is testable
    /// without a socket or a codec.
    struct Chunks {
        chunks: std::collections::VecDeque<Bytes>,
    }

    impl BodySource for Chunks {
        fn next_chunk(&mut self) -> ChunkFuture<'_> {
            Box::pin(async move { Ok(self.chunks.pop_front()) })
        }
    }

    fn recorder() -> TraceCollector {
        TraceCollector::start_ingress(64)
    }

    #[tokio::test]
    async fn every_chunk_is_handed_over_and_the_end_is_recorded() {
        let mut source = Chunks {
            chunks: [Bytes::from_static(b"hello"), Bytes::from_static(b" world")]
                .into_iter()
                .collect(),
        };
        let recorder = recorder();
        let mut budget = BodyBudget::new(&ServerConfig::for_tests().listening());
        let mut body = RequestBody::new(&mut source, recorder.clone(), 0, &mut budget);
        assert_eq!(
            body.read_to_end().await.expect("body").as_ref(),
            b"hello world"
        );
        assert!(body.is_finished());
        assert_eq!(body.bytes_read(), 11);

        let log = recorder.log();
        assert!(log.first_of(EventKind::RequestBodyStart).is_some());
        assert_eq!(
            log.first_of(EventKind::RequestBodyEnd).map(|event| event.a),
            Some(11)
        );
    }

    #[tokio::test]
    async fn a_handler_ceiling_is_enforced_before_the_buffer_grows_past_it() {
        let mut source = Chunks {
            chunks: [Bytes::from_static(b"0123456789")].into_iter().collect(),
        };
        let mut budget = BodyBudget::new(&ServerConfig::for_tests().listening());
        let mut body = RequestBody::new(&mut source, recorder(), 0, &mut budget);
        let error = body
            .read_to_end_within(4)
            .await
            .expect_err("over the handler's own ceiling");
        assert_eq!(error.class(), "limit");
    }

    #[tokio::test]
    async fn reading_a_finished_body_is_not_an_error() {
        let mut source = Chunks {
            chunks: std::collections::VecDeque::new(),
        };
        let mut budget = BodyBudget::new(&ServerConfig::for_tests().listening());
        let mut body = RequestBody::new(&mut source, recorder(), 0, &mut budget);
        assert!(body.next_chunk().await.expect("end").is_none());
        assert!(body.next_chunk().await.expect("end again").is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn body_deadline_is_cumulative_even_when_more_data_is_ready() {
        let mut source = Chunks {
            chunks: [Bytes::from_static(b"a"), Bytes::from_static(b"b")].into(),
        };
        let config = ServerConfig::for_tests().listening();
        let mut budget = BodyBudget::new(&config);
        let recorder = recorder();
        let mut body = RequestBody::new(&mut source, recorder.clone(), 3, &mut budget);
        tokio::time::advance(config.body_timeout / 2).await;
        assert!(body.next_chunk().await.expect("first").is_some());
        tokio::time::advance(config.body_timeout / 2).await;
        assert!(
            matches!(body.next_chunk().await, Err(HttpError::Io(e)) if e.kind() == std::io::ErrorKind::TimedOut)
        );
        assert_eq!(budget.failure, Some(http::StatusCode::REQUEST_TIMEOUT));
        assert_eq!(source.chunks.len(), 1);
        assert_diagnostic(&recorder, 3, DiagnosticCode::SERVER_BODY_TIMEOUT);
    }

    #[tokio::test]
    async fn fragmented_body_limit_is_terminal_before_delivery() {
        let mut source = Chunks {
            chunks: [
                Bytes::from_static(b"ab"),
                Bytes::from_static(b"c"),
                Bytes::from_static(b"d"),
            ]
            .into(),
        };
        let config = ServerConfig::for_tests()
            .with_limits(netune_http1::Limits::for_ingress().with_max_body_bytes(2))
            .listening();
        let mut budget = BodyBudget::new(&config);
        let recorder = recorder();
        let mut body = RequestBody::new(&mut source, recorder.clone(), 5, &mut budget);
        assert_eq!(
            body.next_chunk()
                .await
                .expect("at limit")
                .expect("data")
                .len(),
            2
        );
        assert!(matches!(
            body.next_chunk().await,
            Err(HttpError::LimitExceeded(_))
        ));
        assert!(body.next_chunk().await.is_err());
        assert_eq!(body.bytes_read(), 2);
        assert!(!body.is_finished());
        assert_eq!(source.chunks.len(), 1);
        assert_diagnostic(&recorder, 5, DiagnosticCode::SERVER_LIMIT);
    }

    fn assert_diagnostic(recorder: &TraceCollector, stream: u32, code: DiagnosticCode) {
        let diagnostics = recorder.diagnostics();
        assert_eq!(diagnostics.len(), 1);
        let record = diagnostics.last_error().expect("recorded failure");
        assert_eq!(record.code, code);
        assert!(recorder.log().iter().any(|event| event.stream == stream
            && event.a == code.raw()
            && event.b == record.sequence));
    }

    #[tokio::test]
    async fn a_declared_length_must_match_the_consumed_stream() {
        for length in [1, 3] {
            let mut source = Chunks {
                chunks: [Bytes::from_static(b"ab")].into(),
            };
            let mut budget = BodyBudget::new(&ServerConfig::for_tests().listening());
            budget.declared = Some(length);
            let mut body = RequestBody::new(&mut source, recorder(), 1, &mut budget);
            assert!(body.read_to_end().await.is_err());
            assert!(!body.is_finished());
            assert_eq!(budget.failure, Some(http::StatusCode::BAD_REQUEST));
        }
    }

    #[tokio::test]
    async fn buffered_capacity_follows_the_last_bytes_clone() {
        let config = ServerConfig::for_tests()
            .with_exchange_limits(2, 4)
            .listening();
        let collect = || async {
            let mut source = Chunks {
                chunks: [Bytes::from_static(b"ab"), Bytes::from_static(b"cd")].into(),
            };
            let mut budget = BodyBudget::new(&config);
            RequestBody::new(&mut source, recorder(), 0, &mut budget)
                .read_to_end()
                .await
        };
        let bytes = collect().await.expect("first");
        let retained = bytes.clone();
        drop(bytes);
        assert!(collect().await.is_err());
        drop(retained);
        assert_eq!(collect().await.expect("released").as_ref(), b"abcd");
    }
}
