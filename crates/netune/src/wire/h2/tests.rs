use super::super::{request_parts, stamp_multiplexed_headers};
use super::*;
use http::Method;
use netune_http1::RequestHead;

fn stamp(request: &Request, gzip: bool) -> (Vec<(String, String)>, Vec<String>) {
    let config = crate::ClientConfig::default().with_accept_encoding_gzip(gzip);
    let (_, mut fields) = request_parts(&request.head, "target.example");
    let stamped = stamp_multiplexed_headers(&mut fields, request, &config);
    (fields, stamped)
}

fn value<'a>(fields: &'a [(String, String)], wanted: &str) -> Option<&'a str> {
    fields
        .iter()
        .find(|(name, _)| name == wanted)
        .map(|(_, value)| value.as_str())
}

/// Go's `shouldSendReqContentLength`: a positive length is always sent
/// and replaces any caller value; a zero length only on POST/PUT/PATCH.
#[test]
fn content_length_follows_the_go_transport_rule() {
    let post = Request::new(
        RequestHead::new(Method::POST, "/p").with_header("content-length", "99"),
        Bytes::from_static(b"{}"),
    );
    let (fields, stamped) = stamp(&post, false);
    assert_eq!(value(&fields, "content-length"), Some("2"));
    assert_eq!(
        fields.iter().filter(|(n, _)| n == "content-length").count(),
        1
    );
    assert_eq!(stamped, ["content-length"]);

    let get = Request::new(RequestHead::new(Method::GET, "/"), RequestBody::Empty);
    let (fields, stamped) = stamp(&get, false);
    assert_eq!(
        value(&fields, "content-length"),
        None,
        "a bodyless GET has none"
    );
    assert!(stamped.is_empty());

    let empty_post = Request::new(RequestHead::new(Method::POST, "/"), RequestBody::Empty);
    let (fields, _) = stamp(&empty_post, false);
    assert_eq!(value(&fields, "content-length"), Some("0"));

    let empty_delete = Request::new(RequestHead::new(Method::DELETE, "/"), RequestBody::Empty);
    let (fields, _) = stamp(&empty_delete, false);
    assert_eq!(value(&fields, "content-length"), None);
}

/// The gzip offer shares HTTP/1.1's rule: opt-in, never over a caller's
/// encoding, never on HEAD or a Range request.
#[test]
fn gzip_offer_shares_the_http1_rule() {
    let get = Request::new(RequestHead::new(Method::GET, "/"), RequestBody::Empty);
    assert_eq!(
        value(&stamp(&get, false).0, "accept-encoding"),
        None,
        "off by default"
    );
    let (fields, stamped) = stamp(&get, true);
    assert_eq!(value(&fields, "accept-encoding"), Some("gzip"));
    assert_eq!(stamped, ["accept-encoding"]);

    let caller = Request::new(
        RequestHead::new(Method::GET, "/").with_header("accept-encoding", "identity"),
        RequestBody::Empty,
    );
    let (fields, stamped) = stamp(&caller, true);
    assert_eq!(value(&fields, "accept-encoding"), Some("identity"));
    assert!(
        stamped.is_empty(),
        "an application-set encoding is not stamped"
    );

    let head = Request::new(RequestHead::new(Method::HEAD, "/"), RequestBody::Empty);
    assert_eq!(value(&stamp(&head, true).0, "accept-encoding"), None);
    let range = Request::new(
        RequestHead::new(Method::GET, "/").with_header("range", "bytes=0-9"),
        RequestBody::Empty,
    );
    assert_eq!(value(&stamp(&range, true).0, "accept-encoding"), None);
}

/// An explicit raw head is the caller's final word on HTTP/2 too.
#[test]
fn a_raw_head_is_never_stamped() {
    let mut head = RequestHead::new(Method::POST, "/p");
    head.raw_headers = Some(vec![("Content-Type".into(), "text/plain".into())]);
    let raw = Request::new(head, Bytes::from_static(b"abc"));
    let (fields, stamped) = stamp(&raw, true);
    assert_eq!(
        fields,
        [("content-type".to_owned(), "text/plain".to_owned())]
    );
    assert!(stamped.is_empty());
}

#[test]
fn a_host_header_becomes_the_authority_instead_of_a_regular_field() {
    let head = RequestHead::new(Method::GET, "/v1").with_header("host", "override.example");
    let (authority, headers) = request_parts(&head, "target.example");
    assert_eq!(authority, "override.example");
    assert!(headers.iter().all(|(name, _)| name != "host"));
}

#[test]
fn without_a_host_header_the_target_authority_is_used() {
    let head = RequestHead::new(Method::GET, "/v1");
    let (authority, headers) = request_parts(&head, "target.example");
    assert_eq!(authority, "target.example");
    assert!(headers.iter().all(|(name, _)| name != "host"));
}

#[test]
fn goaway_debug_data_is_recorded_in_the_diagnostic() {
    let recorder = TraceCollector::start(8);
    let mapped = h2_error_traced(
        "request",
        netune_http2::H2Error::GoAway {
            error_code: 7,
            debug_data: b"busy".to_vec(),
        },
        &recorder,
    );
    assert!(mapped.is_stale_connection());
    let record = recorder
        .diagnostics()
        .last_error()
        .cloned()
        .expect("GOAWAY diagnostic");
    assert_eq!(record.code, DiagnosticCode::EGRESS_HTTP2_REFUSED);
    assert_eq!(record.retry, RetryVerdict::Retryable);
    assert!(
        record
            .fields
            .iter()
            .any(|field| { field.key == "goaway_code" && field.value == "7" })
    );
    assert!(
        record
            .fields
            .iter()
            .any(|field| { field.key == "debug_data" && field.value == "busy" })
    );
}

#[test]
fn inv_transport_17_connection_specific_fields_never_reach_a_multiplexed_request() {
    let head = RequestHead::new(Method::POST, "/v1")
        .with_raw_header("Connection", "keep-alive, X-Hop")
        .with_raw_header("Keep-Alive", "timeout=5")
        .with_raw_header("Proxy-Connection", "keep-alive")
        .with_raw_header("Transfer-Encoding", "chunked")
        .with_raw_header("Upgrade", "h2c")
        .with_raw_header("TE", "gzip")
        .with_raw_header("X-Hop", "nominated by Connection")
        .with_raw_header("Accept", "text/event-stream");
    let (_, headers) = request_parts(&head, "target.example");
    assert_eq!(
        headers,
        vec![("accept".to_string(), "text/event-stream".to_string())]
    );

    let head = RequestHead::new(Method::GET, "/v1")
        .with_header("te", "trailers")
        .with_header("connection", "close");
    let (_, headers) = request_parts(&head, "target.example");
    assert_eq!(headers, vec![("te".to_string(), "trailers".to_string())]);
}

#[test]
fn raw_header_casing_is_lowered_for_http2() {
    let head = RequestHead::new(Method::GET, "/v1").with_raw_header("X-Trace-Id", "abc");
    let (_, headers) = request_parts(&head, "target.example");
    assert_eq!(headers, vec![("x-trace-id".to_string(), "abc".to_string())]);
}

#[test]
fn a_refusal_before_the_head_is_replayable_on_a_fresh_connection() {
    let goaway = h2_error(
        "request",
        netune_http2::H2Error::GoAway {
            error_code: 0,
            debug_data: Vec::new(),
        },
    );
    assert!(goaway.is_stale_connection());
    assert!(goaway.is_retryable());

    let refused = h2_error(
        "request",
        netune_http2::H2Error::StreamReset {
            stream_id: 1,
            error_code: netune_http2::error_code::REFUSED_STREAM,
        },
    );
    assert!(refused.is_stale_connection());
    assert!(refused.is_retryable());

    // A reset after the response head belongs to a stream the peer may
    // already have processed: never replayed transparently, but the caller
    // may retry it.
    let after_head = h2_error(
        "body",
        netune_http2::H2Error::StreamReset {
            stream_id: 1,
            error_code: netune_http2::error_code::REFUSED_STREAM,
        },
    );
    assert!(!after_head.is_stale_connection());
    assert!(after_head.is_retryable());
}

#[test]
fn inv_transport_16_a_peer_reset_before_the_head_is_typed_and_caller_retryable() {
    let recorder = TraceCollector::start(8);
    let mapped = h2_error_traced(
        "request",
        netune_http2::H2Error::StreamReset {
            stream_id: 31,
            error_code: netune_http2::error_code::PROTOCOL_ERROR,
        },
        &recorder,
    );
    assert!(matches!(
        mapped,
        NetError::StreamReset {
            stream_id: 31,
            code: netune_http2::error_code::PROTOCOL_ERROR,
            before_head: true,
        }
    ));
    assert!(mapped.is_retryable());
    assert!(
        !mapped.is_stale_connection(),
        "the peer may have processed it"
    );
    assert_eq!(
        mapped.to_string(),
        "HTTP/2 peer reset stream 31 with PROTOCOL_ERROR (0x1) before the response head"
    );

    let record = recorder
        .diagnostics()
        .last_error()
        .cloned()
        .expect("reset diagnostic");
    assert_eq!(record.code, DiagnosticCode::EGRESS_HTTP2_STREAM_RESET);
    assert_eq!(record.retry, RetryVerdict::Retryable);
    assert_eq!(record.phase, DiagnosticPhase::Http2);
    assert!(
        record
            .fields
            .iter()
            .any(|field| field.key == "reset_code" && field.value == "1")
    );
}

#[test]
fn inv_transport_16_http_1_1_required_is_the_one_terminal_reset() {
    let mapped = h2_error(
        "request",
        netune_http2::H2Error::StreamReset {
            stream_id: 3,
            error_code: netune_http2::error_code::HTTP_1_1_REQUIRED,
        },
    );
    assert!(matches!(mapped, NetError::StreamReset { .. }));
    assert!(!mapped.is_retryable());
}

#[test]
fn a_locally_detected_violation_stays_terminal() {
    let recorder = TraceCollector::start(8);
    let mapped = h2_error_traced(
        "body",
        netune_http2::H2Error::Protocol("bad frame".into()),
        &recorder,
    );
    assert!(!mapped.is_retryable());
    let record = recorder
        .diagnostics()
        .last_error()
        .cloned()
        .expect("record");
    assert_eq!(record.code, DiagnosticCode::EGRESS_HTTP2_PROTOCOL);
    assert_eq!(record.retry, RetryVerdict::Terminal);
}
