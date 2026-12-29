//! HTTP/2 session configuration, request adaptation, response flow control
//! and stream event translation. The listener selects the protocol.

use std::sync::Arc;

use bytes::Bytes;
use netune_http2::server::{
    H2Handler, H2Request, H2Response, H2ResponseBody, ResponseFuture as H2ResponseFuture,
    ServerSession, ServerSessionConfig, SessionEnd, SessionObserver, StreamEvent,
};
use netune_trace::{DiagnosticCode, DiagnosticPhase, DiagnosticRecord, EventKind, TraceCollector};
use tokio::sync::mpsc;

use crate::body::BodySource;
use crate::handler::{BodyStream, Handler, Response, ResponseBody, ResponseChunk};
use crate::multiplexed::{StreamRequest, response_headers};

/// Serve one HTTP/2 connection on behalf of `handler`.
pub(crate) async fn serve_http2<S>(
    stream: S,
    config: Arc<crate::listener::Listener>,
    handler: Arc<dyn Handler>,
    recorder: crate::lifecycle::Connection,
    shutdown: impl std::future::Future<Output = ()>,
) -> SessionEnd
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    let session_config = ServerSessionConfig::for_ingress()
        .with_local(config.http2.local_settings())
        .with_settings(config.http2.parameters())
        .with_connection_window(config.http2.connection_window_size)
        .with_body_channel_capacity(4)
        .with_max_requests(config.max_requests_per_connection)
        // The listener's slow-read bound, so the two protocols defend against a stalled reader the
        // same way. A constant here would have quietly made `write_timeout` mean "HTTP/1.1 only".
        .with_write_timeout(config.write_timeout)
        // HTTP/1.1 bounds the wait for every request head with `head_timeout`, including
        // the idle keep-alive gap. HTTP/2 has no request line, so the same number bounds
        // the connection preface and a connection with no open streams.
        .with_handshake_timeout(config.head_timeout)
        .with_idle_timeout(config.head_timeout);
    let observer = Arc::new(TraceObserver {
        recorder: recorder.clone(),
    });
    let adapter = Arc::new(HandlerAdapter {
        handler,
        config,
        recorder,
    });
    let session = ServerSession::new(adapter, session_config, observer);
    session.run(stream, false, shutdown).await
}

/// The bridge from this crate's [`Handler`] to the codec's [`H2Handler`].
struct HandlerAdapter {
    handler: Arc<dyn Handler>,
    config: Arc<crate::listener::Listener>,
    recorder: crate::lifecycle::Connection,
}

impl H2Handler for HandlerAdapter {
    fn try_admit(&self, request: &H2Request) -> bool {
        self.recorder.try_admit(
            request.stream_id,
            Some(request.stream_id.into()),
            &request.headers,
        )
    }

    fn handle(&self, request: H2Request) -> H2ResponseFuture<'_> {
        Box::pin(self.answer(request))
    }
}

impl HandlerAdapter {
    async fn answer(&self, request: H2Request) -> H2Response {
        let head = StreamRequest {
            method: request.method,
            path: request.path,
            headers: request.headers,
            version: http::Version::HTTP_2,
            received_at: request.body.received_at(),
        };
        let mut source = H2BodySource { body: request.body };
        let response = head
            .dispatch(
                &self.config,
                self.handler.as_ref(),
                &mut source,
                &self.recorder,
                request.stream_id,
            )
            .await;
        translate_response(
            response,
            self.config.write_timeout,
            self.recorder.trace.clone(),
            request.stream_id,
        )
    }
}

/// The [`BodySource`] adapter over an HTTP/2 stream body.
struct H2BodySource {
    body: netune_http2::server::H2Body,
}

impl BodySource for H2BodySource {
    fn take_trailers(&mut self) -> Option<http::HeaderMap> {
        self.body.take_trailers()
    }
    fn next_chunk(&mut self) -> crate::body::ChunkFuture<'_> {
        Box::pin(async move { Ok(self.body.next_chunk().await) })
    }
}

/// Turn an orchestrator [`Response`] into one the HTTP/2 session writes.
fn translate_response(
    response: Response,
    timeout: std::time::Duration,
    recorder: TraceCollector,
    stream_id: u32,
) -> H2Response {
    let Response { head, body } = response;
    let headers = response_headers(head.headers);
    let body = match body {
        ResponseBody::Empty => H2ResponseBody::Empty,
        ResponseBody::Bytes(bytes) if bytes.is_empty() => H2ResponseBody::Empty,
        ResponseBody::Bytes(bytes) => H2ResponseBody::Bytes(bytes),
        ResponseBody::Stream(stream) => {
            let (tx, rx) = mpsc::channel(4);
            tokio::spawn(pump(stream, tx, timeout, recorder, stream_id));
            H2ResponseBody::CheckedStream(rx)
        }
    };
    H2Response::new(head.status, headers, body)
}

/// Pull a handler's stream into the channel the session reads.
async fn pump(
    mut stream: Box<dyn BodyStream>,
    tx: mpsc::Sender<Option<Bytes>>,
    timeout: std::time::Duration,
    recorder: TraceCollector,
    stream_id: u32,
) {
    loop {
        let Ok(slot) = tx.reserve().await else { return };
        let next = tokio::select! {
            biased;
            () = tx.closed() => return,
            result = crate::handler::next_response_chunk(&mut *stream, timeout) => result,
        };
        match next {
            ResponseChunk::Data(chunk) => slot.send(Some(chunk)),
            ResponseChunk::End => {
                slot.send(None);
                return;
            }
            ResponseChunk::Error(_) => return,
            ResponseChunk::Panic(message) => {
                crate::diagnostic::record_error_stream(
                    &recorder,
                    stream_id,
                    DiagnosticCode::SERVER_HANDLER_PANIC,
                    DiagnosticPhase::Server,
                    message,
                );
                return;
            }
        }
    }
}

/// The adapter that turns the codec's stream events into trace events.
#[derive(Debug)]
struct TraceObserver {
    recorder: crate::lifecycle::Connection,
}

impl SessionObserver for TraceObserver {
    fn observed(&self, stream_id: u32, event: StreamEvent) {
        let (kind, a) = match event {
            StreamEvent::RequestHeadComplete { payload } => {
                (EventKind::RequestHeadComplete, payload)
            }
            // The shared dispatch boundary records consumption and handler
            // completion. Frame arrival and task reaping are different events.
            StreamEvent::RequestBodyChunk { .. }
            | StreamEvent::RequestBodyEnd
            | StreamEvent::HandlerEnd { .. } => return,
            StreamEvent::ResponseHeadSent => (EventKind::ResponseHeadSent, 0),
            StreamEvent::ResponseBodyChunk { payload } => (EventKind::ResponseChunkSent, payload),
            StreamEvent::ResponseEnd { payload } => {
                self.recorder
                    .finish(stream_id, crate::ExchangeOutcome::Completed);
                (EventKind::ResponseEnd, payload)
            }
            StreamEvent::Refused => return self.recorder.reject(stream_id),
            StreamEvent::Failed { code } => {
                match code {
                    netune_http2::error_code::CANCEL => self
                        .recorder
                        .finish(stream_id, crate::ExchangeOutcome::Cancelled),
                    _ => self
                        .recorder
                        .finish(stream_id, crate::ExchangeOutcome::Failed),
                }
                self.recorder.record_error_stream(
                    stream_id,
                    DiagnosticRecord::new(DiagnosticCode::SERVER_H2_STREAM)
                        .with_phase(DiagnosticPhase::Http2)
                        .with_message("HTTP/2 stream failed")
                        .with_field("h2_code", code.to_string()),
                );
                return;
            }
        };
        self.recorder.mark_stream(stream_id, kind, a, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test(start_paused = true)]
    async fn producer_timeout_closes_without_a_success_marker() {
        let (_input, stream) = mpsc::channel(1);
        let (tx, mut output) = mpsc::channel(1);
        pump(
            Box::new(stream),
            tx,
            Duration::from_secs(1),
            TraceCollector::disabled(),
            1,
        )
        .await;
        assert_eq!(output.recv().await, None);
    }

    #[tokio::test(start_paused = true)]
    async fn stream_reset_drops_a_blocked_producer_immediately() {
        let (input, stream) = mpsc::channel(1);
        let (tx, output) = mpsc::channel(1);
        let task = tokio::spawn(pump(
            Box::new(stream),
            tx,
            Duration::from_secs(60),
            TraceCollector::disabled(),
            1,
        ));
        tokio::task::yield_now().await;
        drop(output);
        tokio::time::timeout(Duration::from_secs(1), input.closed())
            .await
            .expect("cancelled");
        task.await.expect("pump");
    }

    #[tokio::test]
    async fn panicking_response_stream_is_contained_and_recorded() {
        struct Boom;
        impl BodyStream for Boom {
            fn next_chunk(&mut self) -> crate::handler::ChunkFuture<'_> {
                Box::pin(async { panic!("stream panic") })
            }
        }
        let recorder = TraceCollector::start_ingress(16);
        let (tx, mut output) = mpsc::channel(1);
        pump(
            Box::new(Boom),
            tx,
            Duration::from_secs(1),
            recorder.clone(),
            3,
        )
        .await;
        assert_eq!(output.recv().await, None);
        let diag = recorder.diagnostics();
        let last = diag.last_error().expect("panic diagnostic");
        assert_eq!(last.code, DiagnosticCode::SERVER_HANDLER_PANIC);
        assert!(last.message.contains("stream panic"));
    }
}
