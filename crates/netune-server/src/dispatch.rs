//! The application boundary shared by every ingress protocol.

use http::{Method, StatusCode, Version, header};
use netune_http1::{IncomingRequest, TargetForm};
use netune_trace::{DiagnosticCode, DiagnosticPhase, EventKind, TraceCollector};
use tokio::time::Instant;

use crate::ServerConfig;
use crate::body::{BodyBudget, BodySource, RequestBody};
use crate::handler::{Handler, Response};
use crate::listener::Listener;
use crate::panic::CatchPanic;

/// Own the validated request so dispatch cannot accidentally use a different
/// head, trace key or upload deadline after HTTP/1 sends 100 Continue.
pub(crate) struct Prepared<'a> {
    request: IncomingRequest,
    budget: BodyBudget,
    timeout: std::time::Duration,
    recorder: &'a TraceCollector,
    stream: u32,
}

/// Result of running a prepared request through the application handler.
pub(crate) struct DispatchOutcome {
    pub response: Response,
    pub budget: BodyBudget,
    /// `true` when the handler panicked, timed out, or the request body failed,
    /// so an HTTP/1 connection must close rather than attempt body discard/reuse.
    pub close_connection: bool,
}

fn validate(head: &IncomingRequest, config: &ServerConfig) -> Result<(), &'static str> {
    let mut hosts = head.headers.get_all(header::HOST).iter();
    let Some(host) = hosts.next() else {
        if !config.require_host
            || head.version == Version::HTTP_10
            || head.form == TargetForm::Absolute
        {
            return Ok(());
        }
        return Err("missing Host");
    };
    if hosts.next().is_some() {
        return Err("multiple Host fields");
    }
    netune_http1::validate_host_field(host.as_bytes()).map_err(|_| "invalid Host")?;
    if head.form == TargetForm::Absolute {
        let authority = head
            .target_str()
            .and_then(|s| s.split_once("://"))
            .and_then(|(_, rest)| rest.split(['/', '?']).next())
            .ok_or("missing authority")?;
        if !authority.as_bytes().eq_ignore_ascii_case(host.as_bytes()) {
            return Err("absolute target disagrees with Host");
        }
    }
    Ok(())
}

impl<'a> Prepared<'a> {
    pub(crate) fn new(
        request: IncomingRequest,
        config: &Listener,
        recorder: &'a TraceCollector,
        stream: u32,
        received_at: Instant,
    ) -> Result<Self, StatusCode> {
        let reject = |status, code, message: &str| {
            crate::diagnostic::record_error_stream(
                recorder,
                stream,
                code,
                DiagnosticPhase::Server,
                message,
            );
            status
        };
        if request.method == Method::CONNECT {
            return Err(reject(
                StatusCode::NOT_IMPLEMENTED,
                DiagnosticCode::SERVER_INVALID_REQUEST,
                "CONNECT tunnelling is unsupported",
            ));
        }
        validate(&request, config).map_err(|message| {
            reject(
                StatusCode::BAD_REQUEST,
                DiagnosticCode::SERVER_INVALID_REQUEST,
                message,
            )
        })?;
        let declared = request.declared_length().map_err(|error| {
            reject(
                StatusCode::BAD_REQUEST,
                DiagnosticCode::SERVER_INVALID_REQUEST,
                &error.to_string(),
            )
        })?;
        if declared.is_some_and(|length| length > config.limits.max_body_bytes) {
            return Err(reject(
                StatusCode::PAYLOAD_TOO_LARGE,
                DiagnosticCode::SERVER_LIMIT,
                "declared request body exceeds max_body_bytes",
            ));
        }
        let budget = BodyBudget::from_head(config, received_at, declared);
        Ok(Self {
            request,
            budget,
            timeout: config.handler_timeout,
            recorder,
            stream,
        })
    }

    pub(crate) async fn run(
        self,
        handler: &dyn Handler,
        source: &mut dyn BodySource,
    ) -> DispatchOutcome {
        let Self {
            request,
            mut budget,
            timeout,
            recorder,
            stream,
        } = self;
        let report = |code, message: String| {
            crate::diagnostic::record_error_stream(
                recorder,
                stream,
                code,
                DiagnosticPhase::Server,
                message,
            );
        };
        let is_head = request.method == http::Method::HEAD;
        recorder.mark_stream(stream, EventKind::HandlerStart, 0, 0);
        let body = RequestBody::new(source, recorder.clone(), stream, &mut budget);
        // Construct the future inside the unwind boundary. A synchronous handler
        // can panic before returning a future.
        let call = async { handler.handle(request, body).await };
        let outcome = tokio::time::timeout(timeout, call.catch_panic()).await;
        let (response, handler_failed) = match outcome {
            Ok(Ok(response)) => (response, false),
            Ok(Err(payload)) => {
                report(
                    DiagnosticCode::SERVER_HANDLER_PANIC,
                    crate::panic::describe(payload.as_ref()),
                );
                (Response::internal_error(), true)
            }
            Err(_) => {
                report(
                    DiagnosticCode::SERVER_HANDLER_TIMEOUT,
                    "handler exceeded handler_timeout".into(),
                );
                (Response::internal_error(), true)
            }
        };
        let body_failed = budget.failure().is_some();
        let response = match budget.failure() {
            Some(status) => Response::with_status(status, bytes::Bytes::new()),
            None => response,
        };
        let response = response.for_wire(is_head);
        recorder.mark_stream(
            stream,
            EventKind::HandlerEnd,
            response.head.status.as_u16().into(),
            0,
        );
        DispatchOutcome {
            response,
            budget,
            close_connection: handler_failed || body_failed,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    fn request(version: Version) -> IncomingRequest {
        IncomingRequest::new(
            Method::GET,
            Bytes::from_static(b"/"),
            TargetForm::Origin,
            version,
            http::HeaderMap::new(),
            netune_http1::BodyKind::Empty,
        )
    }
    #[test]
    fn host_policy_is_shared_across_versions() {
        let config = ServerConfig::for_tests();
        for version in [Version::HTTP_11, Version::HTTP_2, Version::HTTP_3] {
            let mut head = request(version);
            assert!(validate(&head, &config).is_err());
            head.headers
                .append(header::HOST, http::HeaderValue::from_static("test"));
            assert!(validate(&head, &config).is_ok());
            head.headers.append(
                header::HOST,
                http::HeaderValue::from_bytes(&[0xff]).expect("opaque field"),
            );
            assert!(validate(&head, &config).is_err());
        }
        assert!(validate(&request(Version::HTTP_10), &config).is_ok());

        let mut dup_10 = request(Version::HTTP_10);
        dup_10
            .headers
            .append(header::HOST, http::HeaderValue::from_static("a.test"));
        dup_10
            .headers
            .append(header::HOST, http::HeaderValue::from_static("b.test"));
        assert!(
            validate(&dup_10, &config).is_err(),
            "duplicate Host on HTTP/1.0 is still a smuggling risk"
        );

        let mut bad_10 = request(Version::HTTP_10);
        bad_10.headers.insert(
            header::HOST,
            http::HeaderValue::from_static("evil.test/path"),
        );
        assert!(
            validate(&bad_10, &config).is_err(),
            "malformed Host on HTTP/1.0 is rejected even though absence is allowed"
        );
    }

    #[test]
    fn an_absolute_target_must_agree_with_host() {
        let mut head = request(http::Version::HTTP_11);
        head.target = Bytes::from_static(b"http://a.test/x");
        head.form = TargetForm::Absolute;
        head.headers
            .insert(http::header::HOST, http::HeaderValue::from_static("a.test"));
        assert!(validate(&head, &ServerConfig::for_tests()).is_ok());

        head.headers
            .insert(http::header::HOST, http::HeaderValue::from_static("b.test"));
        assert!(
            validate(&head, &ServerConfig::for_tests()).is_err(),
            "a target that names a different origin than Host is a routing confusion"
        );
    }

    #[test]
    fn an_absolute_target_carries_its_own_authority_when_host_is_absent() {
        let mut head = request(http::Version::HTTP_11);
        head.target = Bytes::from_static(b"http://a.test/x");
        head.form = TargetForm::Absolute;
        assert!(validate(&head, &ServerConfig::for_tests()).is_ok());
    }
}
