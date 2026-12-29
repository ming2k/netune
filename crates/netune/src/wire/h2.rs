//! HTTP/2 over an established connection or shared session.

use super::upload::Upload;
use bytes::Bytes;
use http::{HeaderMap, StatusCode};
use netune_http1::{BodyKind, IncomingResponse};
use netune_http2::{
    H2ClientConnection, H2ClientSession, H2RequestHead, H2ResponseEvent, H2StreamPermit,
    H2StreamReader,
};
use netune_trace::{
    ConnectionInfo, DiagnosticCode, DiagnosticPhase, DiagnosticRecord, EventKind, RetryVerdict,
    TraceCollector,
};

use crate::connect::Transport;
use crate::error::NetError;
use crate::exchange::{
    Attempt, BodySource, BoxFuture, Exchange, Released, Request, RequestBody, RequestBodySource,
};
use crate::pool::PoolInFlightPermit;
use crate::tcp_info::{SAMPLE_INTERVAL, Sampler, start as start_sampler};

/// Complete the HTTP/2 preface and SETTINGS exchange under the configured
/// bound, then spawn the multiplexed session driver.
///
/// This is the phase between a verified TLS peer and a usable connection: the
/// peer has accepted the socket but has not yet shown it speaks HTTP/2. It is
/// bounded here, at the orchestrator, because the codec owns framing and must
/// not own clocks. The bound covers the whole exchange, including the peer's
/// SETTINGS and ACK, and a stalled peer is never pooled.
pub(super) async fn handshake(
    mut stream: Box<dyn Transport>,
    attempt: Attempt<'_>,
) -> Result<H2ClientSession, NetError> {
    let plan = attempt.plan;
    let recorder = attempt.recorder;
    let fingerprint = plan.h2_fingerprint().cloned().ok_or_else(|| {
        NetError::Protocol("HTTP/2 was selected but no H2 profile was resolved".into())
    })?;
    // A multiplexed connection is shared by every exchange it will carry, so
    // no single attempt may own its socket tap: the dial tap is retired here
    // and the handshake bytes it saw stay with the attempt that paid for them.
    if let Some(tap) = stream.swap_tap(netune_trace::SocketTap::Off)
        && let netune_trace::TapArtifact::Log(log) = netune_trace::Tap::finish(tap)
    {
        recorder.merge(log);
    }
    let connection = crate::handshake::bound(
        attempt.config.h2_handshake_timeout,
        DiagnosticPhase::Http2,
        "HTTP/2 handshake",
        &plan.target.authority,
        recorder,
        H2ClientConnection::handshake(stream, fingerprint),
    )
    .await?
    .map_err(|error| h2_error_traced("handshake", error, recorder))?;

    Ok(connection.into_session())
}

/// Open a stream on a live [`H2ClientSession`], drive its request body (buffered
/// or streamed), await the response head under `response_head_timeout`, and
/// hand back the unread response stream.
pub(super) async fn exchange_on_session(
    session: &H2ClientSession,
    permit: H2StreamPermit,
    socket: Option<std::net::TcpStream>,
    info: ConnectionInfo,
    attempt: Attempt<'_>,
    request: &Request,
    in_flight: &mut Option<PoolInFlightPermit>,
) -> Result<Exchange, NetError> {
    let plan = attempt.plan;
    let recorder = attempt.recorder;

    let scheme = if plan.target.tls_server_name().is_some() {
        "https"
    } else {
        "http"
    };
    let (authority, mut extra_headers) =
        super::request_parts(&request.head, super::host_field_value(&plan.target));
    let stamped = super::stamp_multiplexed_headers(&mut extra_headers, request, attempt.config);
    let request_profile = plan.h2_request().unwrap_or(*session.request_profile());

    recorder.mark(EventKind::RequestWriteStart, 0, 0);
    let stream_source = request.body.take_stream()?;
    let streaming_body = stream_source.is_some();
    let initial_body = if streaming_body {
        None
    } else {
        match &request.body {
            RequestBody::Full(bytes) => Some(bytes.clone()),
            _ => None,
        }
    };
    let initial_len = initial_body.as_ref().map_or(0, Bytes::len);

    let head = H2RequestHead::new(
        request.head.method.as_str(),
        &authority,
        scheme,
        &request.head.target,
        &request_profile,
    )
    .with_headers(&extra_headers)
    .with_transport_stamped(&stamped);
    let (sender, head_fut, mut reader) = session
        .open_request(Some(permit), head, initial_body, streaming_body)
        .await
        .map_err(|error| h2_error_traced("request", error, recorder))?;

    let mut upload = if let Some(source) = stream_source {
        let sender = sender.ok_or_else(|| {
            NetError::Protocol("HTTP/2 session did not yield a streaming request sender".into())
        })?;
        let trace = recorder.clone();
        Upload::spawn(async move { pump_request_body(source, sender, &trace).await })
    } else {
        recorder.mark(
            EventKind::RequestWriteEnd,
            u32::try_from(initial_len).unwrap_or(u32::MAX),
            0,
        );
        Upload::complete(())
    };
    let response = upload
        .head(attempt.config.response_head_timeout, head_fut.await_head())
        .await?
        .map_err(|error| h2_error_traced("request", error, recorder))?;

    if response.end_stream {
        reader.mark_empty();
    }

    let status = StatusCode::from_u16(response.status).map_err(|_| {
        NetError::Protocol(format!(
            "HTTP/2 response carried invalid :status {}",
            response.status
        ))
    })?;
    let mut headers = HeaderMap::new();
    for (name, value) in response.headers {
        let header_name = http::header::HeaderName::try_from(name.as_str()).map_err(|error| {
            NetError::Protocol(format!(
                "HTTP/2 response carried invalid header name {name:?}: {error}"
            ))
        })?;
        let header_value =
            http::header::HeaderValue::try_from(value.as_str()).map_err(|error| {
                NetError::Protocol(format!(
                    "HTTP/2 response carried invalid header value for {name:?}: {error}"
                ))
            })?;
        headers.append(header_name, header_value);
    }
    let body_kind = headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
        .map_or(BodyKind::StreamEnd, BodyKind::Length);

    let sampler = if recorder.is_enabled() {
        socket.as_ref().and_then(|socket| {
            crate::tcp_info::duplicate(socket)
                .map(|clone| start_sampler(clone, recorder.clone(), SAMPLE_INTERVAL))
        })
    } else {
        None
    };

    Ok(Exchange {
        head: IncomingResponse::new(http::Version::HTTP_2, status, headers, body_kind),
        body: Box::new(Body {
            reader: Some(reader),
            recorder: recorder.clone(),
            sampler,
            upload,
            _in_flight: in_flight.take(),
        }),
        connection: info,
    })
}

async fn pump_request_body(
    mut source: Box<dyn RequestBodySource>,
    mut sender: netune_http2::H2RequestSender,
    recorder: &TraceCollector,
) -> Result<(), NetError> {
    let mut written: u64 = 0;
    while let Some(chunk) = source.next_chunk().await? {
        written = written.saturating_add(chunk.len() as u64);
        sender
            .send_data(chunk)
            .await
            .map_err(|error| h2_error_traced("request", error, recorder))?;
    }
    sender
        .finish()
        .map_err(|error| h2_error_traced("request", error, recorder))?;
    recorder.mark(
        EventKind::RequestWriteEnd,
        u32::try_from(written).unwrap_or(u32::MAX),
        0,
    );
    Ok(())
}

/// The unread body of an HTTP/2 response stream on a multiplexed session.
struct Body {
    reader: Option<H2StreamReader>,
    recorder: TraceCollector,
    sampler: Option<Sampler>,
    upload: Upload<()>,
    _in_flight: Option<PoolInFlightPermit>,
}

impl BodySource for Body {
    fn next_chunk(&mut self) -> BoxFuture<'_, Result<Option<Bytes>, NetError>> {
        Box::pin(async move {
            self.upload.check()?;
            let Some(reader) = self.reader.as_mut() else {
                return Ok(None);
            };
            loop {
                match reader
                    .next_event()
                    .await
                    .map_err(|error| h2_error_traced("body", error, &self.recorder))?
                {
                    H2ResponseEvent::Data { payload, .. } => {
                        if payload.is_empty() {
                            continue;
                        }
                        return Ok(Some(payload));
                    }
                    // The trailer block ends the stream; the next call returns
                    // `End`.
                    H2ResponseEvent::Trailers(_) => continue,
                    H2ResponseEvent::End => {
                        self.upload.check()?;
                        return Ok(None);
                    }
                }
            }
        })
    }

    fn release(mut self: Box<Self>, complete: bool) -> Released {
        drop(self.sampler.take());
        if let Some(reader) = self.reader.take() {
            reader.release(complete);
        }
        drop(self);
        Released::untapped()
    }
}

/// Map an HTTP/2 codec failure onto the transport's error taxonomy.
///
/// `context` is `"handshake"`, `"request"` (before the response head) or
/// `"body"`. The distinction matters: a socket that died while no response
/// head existed yet is a *stale pooled connection*, and the transport decides
/// from the error whether the request may be sent again. A stream the peer
/// reset is a [`NetError::StreamReset`]: the connection is alive and the peer
/// judged only that stream (`[INV-TRANSPORT-16]`).
fn h2_error(context: &str, error: netune_http2::H2Error) -> NetError {
    use netune_http2::{H2Error, error_code};
    let before_head = context == "request";
    match error {
        H2Error::Io(error) => NetError::Io(error),
        H2Error::UnexpectedEof => {
            NetError::Io(std::io::Error::from(std::io::ErrorKind::UnexpectedEof))
        }
        // Before the response head, both of these say the peer did not process
        // this stream: a fresh connection may replay it safely.
        H2Error::GoAway { error_code, .. } if before_head => NetError::RetryableProtocol(format!(
            "HTTP/2 {context}: peer closed the connection with GOAWAY {}",
            error_code::describe(error_code)
        )),
        H2Error::StreamReset {
            stream_id,
            error_code,
        } if before_head && error_code == error_code::REFUSED_STREAM => {
            NetError::RetryableProtocol(format!("HTTP/2 {context}: stream {stream_id} was refused"))
        }
        H2Error::StreamReset {
            stream_id,
            error_code,
        } => NetError::StreamReset {
            stream_id,
            code: error_code,
            before_head,
        },
        other => NetError::Protocol(format!("HTTP/2 {context}: {other}")),
    }
}

/// Map an HTTP/2 failure and record it, with the content the narrow error
/// drops.
///
/// The record is derived from the mapped [`NetError`], so its code and retry
/// verdict always agree with what the caller receives. GOAWAY debug data and a
/// stream reset code are the first facts an operator needs; they are cold-path
/// fields, not event payload.
fn h2_error_traced(
    context: &str,
    error: netune_http2::H2Error,
    recorder: &TraceCollector,
) -> NetError {
    use netune_http2::H2Error;
    let fields: Vec<(&'static str, String)> = match &error {
        H2Error::GoAway {
            error_code: code,
            debug_data,
        } => vec![
            ("goaway_code", code.to_string()),
            (
                "debug_data",
                String::from_utf8_lossy(debug_data).into_owned(),
            ),
        ],
        H2Error::StreamReset {
            stream_id,
            error_code: code,
        } => vec![
            ("stream_id", stream_id.to_string()),
            ("reset_code", code.to_string()),
        ],
        _ => Vec::new(),
    };
    let mapped = h2_error(context, error);
    let code = match &mapped {
        NetError::StreamReset { .. } => DiagnosticCode::EGRESS_HTTP2_STREAM_RESET,
        NetError::RetryableProtocol(_) => DiagnosticCode::EGRESS_HTTP2_REFUSED,
        NetError::Protocol(_) => DiagnosticCode::EGRESS_HTTP2_PROTOCOL,
        other => other.diagnostic().code,
    };
    let mut record = DiagnosticRecord::new(code)
        .with_phase(DiagnosticPhase::Http2)
        .with_retry(if mapped.is_retryable() {
            RetryVerdict::Retryable
        } else {
            RetryVerdict::Terminal
        })
        .with_message(mapped.to_string())
        .with_field("class", mapped.class());
    for (key, value) in fields {
        record = record.with_field(key, value);
    }
    recorder.record_error(record);
    mapped
}

#[cfg(test)]
mod tests;
