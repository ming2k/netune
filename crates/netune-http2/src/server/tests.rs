use std::sync::Mutex;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;

use super::*;
use crate::connection::Role;
use crate::frame::{FRAME_HEADER_LEN, FrameHeader};
use crate::hpack::HpackEncoder;

#[test]
fn a_connection_specific_header_is_never_forwarded() {
    for name in [
        "connection",
        "keep-alive",
        "transfer-encoding",
        "upgrade",
        "proxy-connection",
    ] {
        assert!(is_connection_specific(name), "{name} must not be forwarded");
    }
    assert!(!is_connection_specific("content-type"));
}

#[test]
fn an_absolute_target_is_rebuilt_for_an_http11_shaped_handler() {
    let request = H2Request {
        stream_id: 1,
        method: http::Method::GET,
        path: Bytes::from_static(b"/v1/models?x=1"),
        authority: "example.com".to_owned(),
        scheme: "https".to_owned(),
        headers: http::HeaderMap::new(),
        body: H2Body::empty(),
    };
    assert_eq!(
        &request.absolute_target()[..],
        b"https://example.com/v1/models?x=1",
        "the path bytes are untouched"
    );
}

#[tokio::test]
async fn a_complete_body_is_delivered_then_end() {
    let mut body = H2Body::complete(Bytes::from_static(b"hello"));
    assert_eq!(body.next_chunk().await.expect("chunk").as_ref(), b"hello");
    assert!(body.next_chunk().await.is_none());
    assert!(body.is_finished());
    assert_eq!(body.bytes_read(), 5);
}

#[tokio::test]
async fn an_empty_body_ends_immediately() {
    let mut body = H2Body::empty();
    assert!(body.next_chunk().await.is_none());
    assert!(body.is_finished());
}

fn decode_fields(fields: &[(&[u8], &[u8])]) -> Result<H2Request, H2Error> {
    let (io, _) = tokio::io::duplex(1024);
    let mut conn = H2Connection::new(io, Role::Server, LocalSettings::for_ingress());
    let mut encoder = HpackEncoder::new();
    let block = encoder.encode_bytes(fields.iter().copied());
    decode_request(&mut conn, 1, &block)
}

#[test]
fn decode_request_rejects_uppercase_header_smuggling_and_forbids_te_except_trailers() {
    // Uppercase connection-specific header must not bypass `is_connection_specific`.
    let err = decode_fields(&[
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", b"example.com"),
        (b":path", b"/"),
        (b"Transfer-Encoding", b"chunked"),
    ])
    .expect_err("uppercase Transfer-Encoding must fail");
    assert!(matches!(err, H2Error::Protocol(_)), "{err:?}");

    let err = decode_fields(&[
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", b"example.com"),
        (b":path", b"/"),
        (b"X-Upper", b"1"),
    ])
    .expect_err("uppercase regular header name must fail");
    assert!(matches!(err, H2Error::Protocol(_)), "{err:?}");

    // TE: only strict lowercase "trailers" is legal (RFC 9113 §8.2.2).
    decode_fields(&[
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", b"example.com"),
        (b":path", b"/"),
        (b"te", b"trailers"),
    ])
    .expect("te: trailers is valid");

    for bad_te in [b"gzip".as_slice(), b"TRAILERS", b"trailers, deflate", b""] {
        assert!(
            decode_fields(&[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"example.com"),
                (b":path", b"/"),
                (b"te", bad_te),
            ])
            .is_err(),
            "TE={:?} must be rejected",
            String::from_utf8_lossy(bad_te)
        );
    }
}

#[test]
fn decode_request_rejects_duplicate_pseudo_headers() {
    for extra in [
        (b":method".as_slice(), b"POST".as_slice()),
        (b":scheme", b"http"),
        (b":authority", b"other.test"),
        (b":path", b"/second"),
    ] {
        let err = decode_fields(&[
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"example.com"),
            (b":path", b"/"),
            extra,
        ])
        .expect_err("duplicate pseudo-header must fail");
        assert!(
            err.to_string().contains("duplicate"),
            "expected duplicate error, got {err}"
        );
    }
}

#[test]
fn decode_request_enforces_authority_validity_and_host_agreement() {
    // Invalid :authority (CRLF / whitespace) must be rejected, never silently dropped.
    assert!(
        decode_fields(&[
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"example.com\r\nevil: 1"),
            (b":path", b"/"),
        ])
        .is_err()
    );
    assert!(
        decode_fields(&[
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"example.com evil"),
            (b":path", b"/"),
        ])
        .is_err()
    );

    // Matching Host (case-insensitive) succeeds.
    let req = decode_fields(&[
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", b"Example.COM"),
        (b":path", b"/"),
        (b"host", b"example.com"),
    ])
    .expect("case-insensitive host match");
    assert_eq!(req.headers[http::header::HOST], "example.com");

    // Mismatched Host fails.
    assert!(
        decode_fields(&[
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"example.com"),
            (b":path", b"/"),
            (b"host", b"evil.com"),
        ])
        .is_err()
    );

    // Multiple conflicting Host headers fail.
    assert!(
        decode_fields(&[
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"example.com"),
            (b":path", b"/"),
            (b"host", b"example.com"),
            (b"host", b"evil.com"),
        ])
        .is_err()
    );
}

#[test]
fn decode_request_validates_plain_connect_and_accepts_obs_text_values() {
    // Valid plain CONNECT: :method + :authority only.
    let req = decode_fields(&[(b":method", b"CONNECT"), (b":authority", b"proxy.test:443")])
        .expect("valid CONNECT");
    assert_eq!(req.method, http::Method::CONNECT);
    assert_eq!(req.authority, "proxy.test:443");
    assert!(req.scheme.is_empty());
    assert!(req.path.is_empty());

    // CONNECT missing :authority -> error.
    assert!(decode_fields(&[(b":method", b"CONNECT")]).is_err());
    // CONNECT with :scheme -> error.
    assert!(
        decode_fields(&[
            (b":method", b"CONNECT"),
            (b":authority", b"proxy.test:443"),
            (b":scheme", b"https"),
        ])
        .is_err()
    );
    // CONNECT with :path -> error.
    assert!(
        decode_fields(&[
            (b":method", b"CONNECT"),
            (b":authority", b"proxy.test:443"),
            (b":path", b"/"),
        ])
        .is_err()
    );

    // RFC 9110 obs-text (0x80..=0xFF) in header value survives intact.
    let req = decode_fields(&[
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", b"example.com"),
        (b":path", b"/"),
        (b"x-latin1", b"caf\xe9"),
    ])
    .expect("obs-text value must be accepted");
    assert_eq!(req.headers["x-latin1"].as_bytes(), b"caf\xe9");
}

async fn read_wire_frame<T: AsyncRead + Unpin>(stream: &mut T) -> Option<Frame> {
    let mut hdr = [0u8; FRAME_HEADER_LEN];
    if stream.read_exact(&mut hdr).await.is_err() {
        return None;
    }
    let header = FrameHeader::parse(&hdr)?;
    let mut payload = vec![0u8; header.length as usize];
    if stream.read_exact(&mut payload).await.is_err() {
        return None;
    }
    Frame::decode(&header, Bytes::from(payload)).ok()
}

async fn client_send_preface<T: AsyncRead + AsyncWrite + Unpin>(client: &mut T) {
    client
        .write_all(CLIENT_PREFACE)
        .await
        .expect("write preface");
    client
        .write_all(&Frame::settings(false, Vec::new()).encode())
        .await
        .expect("write settings");
    // Drain server initial SETTINGS + ACK of ours.
    let mut saw_server_settings = false;
    let mut saw_settings_ack = false;
    while !(saw_server_settings && saw_settings_ack) {
        match read_wire_frame(client).await.expect("handshake frame") {
            Frame::Settings { ack: false, .. } => {
                saw_server_settings = true;
                client
                    .write_all(&Frame::settings(true, Vec::new()).encode())
                    .await
                    .expect("ack server settings");
            }
            Frame::Settings { ack: true, .. } => saw_settings_ack = true,
            Frame::WindowUpdate { .. } => {}
            other => panic!("unexpected server handshake frame: {other:?}"),
        }
    }
}

struct OkHandler;
impl H2Handler for OkHandler {
    fn handle(&self, _request: H2Request) -> ResponseFuture<'_> {
        Box::pin(async { H2Response::ok("ok") })
    }
}

#[derive(Debug, Default)]
struct RecordingObserver {
    events: Mutex<Vec<(u32, StreamEvent)>>,
}

impl SessionObserver for RecordingObserver {
    fn observed(&self, stream_id: u32, event: StreamEvent) {
        self.events.lock().expect("lock").push((stream_id, event));
    }
}

#[tokio::test]
async fn server_propagates_hpack_error_as_connection_compression_error() {
    let (mut client, server_io) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(async move {
        let session = ServerSession::new(
            Arc::new(OkHandler),
            ServerSessionConfig::for_tests(),
            Arc::new(NoObserver),
        );
        session.run(server_io, false, std::future::pending()).await
    });

    client_send_preface(&mut client).await;
    // Send invalid HPACK (index 0 -> 0x80) on stream 1.
    client
        .write_all(&Frame::headers(1, true, true, Bytes::from_static(&[0x80])).encode())
        .await
        .expect("write bad hpack");

    // Server MUST send GOAWAY(COMPRESSION_ERROR) rather than swallowing as RST_STREAM.
    let mut saw_goaway_compression = false;
    while let Some(frame) = read_wire_frame(&mut client).await {
        match frame {
            Frame::GoAway { error_code, .. } => {
                assert_eq!(error_code, error_code::COMPRESSION_ERROR);
                saw_goaway_compression = true;
                break;
            }
            Frame::RstStream { .. } => {
                panic!("HPACK error must not be swallowed as RST_STREAM");
            }
            _ => {}
        }
    }
    assert!(saw_goaway_compression, "expected GOAWAY(COMPRESSION_ERROR)");

    let end = server.await.expect("join");
    assert!(
        matches!(end, SessionEnd::Protocol(_, code) if code == error_code::COMPRESSION_ERROR),
        "expected COMPRESSION_ERROR, got {end:?}"
    );
}

#[tokio::test]
async fn server_rejects_rst_stream_on_idle_stream_and_ignores_on_closed_stream() {
    // 1. RST_STREAM on idle stream 5 -> connection PROTOCOL_ERROR.
    let (mut client, server_io) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(async move {
        let session = ServerSession::new(
            Arc::new(OkHandler),
            ServerSessionConfig::for_tests(),
            Arc::new(NoObserver),
        );
        session.run(server_io, false, std::future::pending()).await
    });
    client_send_preface(&mut client).await;
    client
        .write_all(
            &Frame::RstStream {
                stream_id: 5,
                error_code: error_code::CANCEL,
            }
            .encode(),
        )
        .await
        .expect("write idle rst");

    let end = server.await.expect("join");
    assert!(
        matches!(end, SessionEnd::Protocol(_, code) if code == error_code::PROTOCOL_ERROR),
        "idle RST_STREAM must fail connection with PROTOCOL_ERROR, got {end:?}"
    );

    // 2. RST_STREAM on already-closed stream 1 is ignored and does NOT fire Failed.
    let observer = Arc::new(RecordingObserver::default());
    let observer_bg = Arc::clone(&observer);
    let (mut client, server_io) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(async move {
        let session = ServerSession::new(
            Arc::new(OkHandler),
            ServerSessionConfig::for_tests(),
            observer_bg,
        );
        session.run(server_io, false, std::future::pending()).await
    });
    client_send_preface(&mut client).await;

    let mut enc = HpackEncoder::new();
    let req = enc.encode([
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/"),
    ]);
    client
        .write_all(&Frame::headers(1, true, true, req).encode())
        .await
        .expect("req 1");
    // Drain response head + body for stream 1.
    loop {
        if let Some(Frame::Data {
            stream_id: 1,
            end_stream: true,
            ..
        }) = read_wire_frame(&mut client).await
        {
            break;
        }
    }
    // Now stream 1 is closed; send late RST_STREAM(1, CANCEL), then a valid stream 3.
    client
        .write_all(
            &Frame::RstStream {
                stream_id: 1,
                error_code: error_code::CANCEL,
            }
            .encode(),
        )
        .await
        .expect("late rst");
    let req3 = enc.encode([
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/two"),
    ]);
    client
        .write_all(&Frame::headers(3, true, true, req3).encode())
        .await
        .expect("req 3");
    loop {
        if let Some(Frame::Data {
            stream_id: 3,
            end_stream: true,
            ..
        }) = read_wire_frame(&mut client).await
        {
            break;
        }
    }
    drop(client);
    let end = server.await.expect("join");
    assert!(matches!(end, SessionEnd::PeerClosed), "{end:?}");
    let events = observer.events.lock().expect("lock");
    assert!(
        !events
            .iter()
            .any(|(id, ev)| *id == 1 && matches!(ev, StreamEvent::Failed { .. })),
        "RST_STREAM on already-closed stream 1 must not emit StreamEvent::Failed: {events:?}"
    );
}

#[tokio::test]
async fn server_rejects_window_update_on_idle_stream_and_zero_increment() {
    // 1. WINDOW_UPDATE on idle stream 9 -> connection PROTOCOL_ERROR.
    let (mut client, server_io) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(async move {
        let session = ServerSession::new(
            Arc::new(OkHandler),
            ServerSessionConfig::for_tests(),
            Arc::new(NoObserver),
        );
        session.run(server_io, false, std::future::pending()).await
    });
    client_send_preface(&mut client).await;
    client
        .write_all(
            &Frame::WindowUpdate {
                stream_id: 9,
                increment: 1024,
            }
            .encode(),
        )
        .await
        .expect("idle window update");
    let end = server.await.expect("join");
    assert!(
        matches!(end, SessionEnd::Protocol(_, code) if code == error_code::PROTOCOL_ERROR),
        "idle WINDOW_UPDATE must fail with PROTOCOL_ERROR, got {end:?}"
    );

    // 2. WINDOW_UPDATE(0, 0) -> connection PROTOCOL_ERROR (not FLOW_CONTROL_ERROR).
    let (mut client, server_io) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(async move {
        let session = ServerSession::new(
            Arc::new(OkHandler),
            ServerSessionConfig::for_tests(),
            Arc::new(NoObserver),
        );
        session.run(server_io, false, std::future::pending()).await
    });
    client_send_preface(&mut client).await;
    client
        .write_all(
            &Frame::WindowUpdate {
                stream_id: 0,
                increment: 0,
            }
            .encode(),
        )
        .await
        .expect("zero conn window update");
    let end = server.await.expect("join");
    assert!(
        matches!(end, SessionEnd::Protocol(_, code) if code == error_code::PROTOCOL_ERROR),
        "WINDOW_UPDATE(0, 0) must fail with PROTOCOL_ERROR, got {end:?}"
    );
}

#[tokio::test]
async fn server_does_not_bump_goaway_highest_for_refused_streams() {
    struct RejectStreamThree;
    impl H2Handler for RejectStreamThree {
        fn try_admit(&self, request: &H2Request) -> bool {
            request.stream_id != 3
        }
        fn handle(&self, _request: H2Request) -> ResponseFuture<'_> {
            Box::pin(async { H2Response::ok("ok") })
        }
    }

    let (mut client, server_io) = tokio::io::duplex(64 * 1024);
    let shutdown = Arc::new(Notify::new());
    let shutdown_bg = Arc::clone(&shutdown);
    let server = tokio::spawn(async move {
        let session = ServerSession::new(
            Arc::new(RejectStreamThree),
            ServerSessionConfig::for_tests(),
            Arc::new(NoObserver),
        );
        session
            .run(server_io, false, async move {
                shutdown_bg.notified().await;
            })
            .await
    });

    client_send_preface(&mut client).await;
    let mut enc = HpackEncoder::new();
    let req1 = enc.encode([
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/1"),
    ]);
    let req3 = enc.encode([
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/3"),
    ]);
    client
        .write_all(&Frame::headers(1, true, true, req1).encode())
        .await
        .expect("req1");
    loop {
        if let Some(Frame::Data {
            stream_id: 1,
            end_stream: true,
            ..
        }) = read_wire_frame(&mut client).await
        {
            break;
        }
    }

    client
        .write_all(&Frame::headers(3, true, true, req3).encode())
        .await
        .expect("req3");
    let frame = read_wire_frame(&mut client).await.expect("rst");
    assert_eq!(
        frame,
        Frame::RstStream {
            stream_id: 3,
            error_code: error_code::REFUSED_STREAM,
        }
    );

    // Trigger graceful GOAWAY: last_stream_id MUST be 1 (NOT 3!).
    shutdown.notify_one();
    let frame = read_wire_frame(&mut client).await.expect("goaway");
    match frame {
        Frame::GoAway {
            last_stream_id,
            error_code,
            ..
        } => {
            assert_eq!(error_code, error_code::NO_ERROR);
            assert_eq!(
                last_stream_id, 1,
                "refused stream 3 must not be claimed in GOAWAY"
            );
        }
        other => panic!("expected GOAWAY, got {other:?}"),
    }
    let end = server.await.expect("join");
    assert!(matches!(end, SessionEnd::Drained), "{end:?}");
}

#[tokio::test]
async fn server_drains_in_flight_stream_on_client_graceful_goaway() {
    struct GatedHandler(Arc<Notify>);
    impl H2Handler for GatedHandler {
        fn handle(&self, _request: H2Request) -> ResponseFuture<'_> {
            let gate = Arc::clone(&self.0);
            Box::pin(async move {
                gate.notified().await;
                H2Response::ok("finished-during-goaway")
            })
        }
    }

    let gate = Arc::new(Notify::new());
    let (mut client, server_io) = tokio::io::duplex(64 * 1024);
    let handler = Arc::new(GatedHandler(Arc::clone(&gate)));
    let server = tokio::spawn(async move {
        let session = ServerSession::new(
            handler,
            ServerSessionConfig::for_tests(),
            Arc::new(NoObserver),
        );
        session.run(server_io, false, std::future::pending()).await
    });

    client_send_preface(&mut client).await;
    let mut enc = HpackEncoder::new();
    let req1 = enc.encode([
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/slow"),
    ]);
    client
        .write_all(&Frame::headers(1, true, true, req1).encode())
        .await
        .expect("req1");
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Client sends graceful GOAWAY(last_stream_id = 0, NO_ERROR) while stream 1 is active.
    client
        .write_all(&Frame::goaway(0, error_code::NO_ERROR, Bytes::new()).encode())
        .await
        .expect("client goaway");

    // Server replies GOAWAY with last_stream_id = 1 (not 0!), then still finishes stream 1.
    let goaway = read_wire_frame(&mut client).await.expect("server goaway");
    assert!(
        matches!(
            goaway,
            Frame::GoAway {
                last_stream_id: 1,
                error_code: 0,
                ..
            }
        ),
        "server must advertise highest admitted stream 1, got {goaway:?}"
    );

    gate.notify_one();
    let mut body = Vec::new();
    loop {
        match read_wire_frame(&mut client).await.expect("response frame") {
            Frame::Headers { stream_id: 1, .. } => {}
            Frame::Data {
                stream_id: 1,
                end_stream,
                payload,
            } => {
                body.extend_from_slice(&payload);
                if end_stream {
                    break;
                }
            }
            other => panic!("unexpected frame during drain: {other:?}"),
        }
    }
    assert_eq!(body, b"finished-during-goaway");

    let end = tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .expect("drain timeout")
        .expect("join");
    assert!(
        matches!(end, SessionEnd::PeerGoAway(0)),
        "expected PeerGoAway(0), got {end:?}"
    );
}

#[tokio::test]
async fn server_early_response_sends_rst_no_error_and_absorbs_in_flight_data() {
    struct EarlyReject;
    impl H2Handler for EarlyReject {
        fn handle(&self, _request: H2Request) -> ResponseFuture<'_> {
            // Immediately respond 401 without reading request.body.
            Box::pin(async { H2Response::with_status(http::StatusCode::UNAUTHORIZED) })
        }
    }

    let (mut client, server_io) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(async move {
        let session = ServerSession::new(
            Arc::new(EarlyReject),
            ServerSessionConfig::for_tests(),
            Arc::new(NoObserver),
        );
        session.run(server_io, false, std::future::pending()).await
    });

    client_send_preface(&mut client).await;
    let mut enc = HpackEncoder::new();
    let req1 = enc.encode([
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/upload"),
    ]);
    // Open stream 1 with end_stream = false (client will keep uploading).
    client
        .write_all(&Frame::headers(1, false, true, req1).encode())
        .await
        .expect("req1");

    // Server sends 401 HEADERS(end_stream=true) followed by RST_STREAM(1, NO_ERROR).
    let head = read_wire_frame(&mut client).await.expect("401 head");
    assert!(matches!(
        head,
        Frame::Headers {
            stream_id: 1,
            end_stream: true,
            ..
        }
    ));
    let rst = read_wire_frame(&mut client).await.expect("rst no_error");
    assert_eq!(
        rst,
        Frame::RstStream {
            stream_id: 1,
            error_code: error_code::NO_ERROR,
        },
        "RFC 9113 §8.1 early response must send RST_STREAM(NO_ERROR)"
    );

    // Client's in-flight DATA frames arrive after the early response; server must absorb
    // them cleanly (returning connection credit, NEVER sending RST_STREAM(STREAM_CLOSED)).
    client
        .write_all(&Frame::data(1, true, Bytes::from_static(b"in-flight-upload")).encode())
        .await
        .expect("late data");

    // Subsequent stream 3 works cleanly on the same connection.
    let req3 = enc.encode([
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/after"),
    ]);
    client
        .write_all(&Frame::headers(3, true, true, req3).encode())
        .await
        .expect("req3");

    let mut saw_stream_3_head = false;
    while let Some(frame) = read_wire_frame(&mut client).await {
        match frame {
            Frame::WindowUpdate { stream_id: 0, .. } => {}
            Frame::Headers {
                stream_id: 3,
                end_stream: true,
                ..
            } => {
                saw_stream_3_head = true;
                break;
            }
            Frame::RstStream {
                stream_id: 1,
                error_code,
            } => panic!("must not send RST_STREAM({error_code}) for in-flight early-response DATA"),
            other => panic!("unexpected frame: {other:?}"),
        }
    }
    assert!(saw_stream_3_head);
    drop(client);
    let end = server.await.expect("join");
    assert!(matches!(end, SessionEnd::PeerClosed), "{end:?}");
}

#[tokio::test]
async fn server_ignores_unknown_extension_frame_outside_continuation() {
    let (mut client, server_io) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(async move {
        let session = ServerSession::new(
            Arc::new(OkHandler),
            ServerSessionConfig::for_tests(),
            Arc::new(NoObserver),
        );
        session.run(server_io, false, std::future::pending()).await
    });

    client_send_preface(&mut client).await;
    // Send unknown extension frame (0x0a ALTSVC) before request HEADERS.
    client
        .write_all(&FrameHeader::new(4, 0x0a, 0, 0).encode())
        .await
        .expect("unknown hdr");
    client.write_all(b"test").await.expect("unknown payload");

    let mut enc = HpackEncoder::new();
    let req1 = enc.encode([
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/"),
    ]);
    client
        .write_all(&Frame::headers(1, true, true, req1).encode())
        .await
        .expect("req1");
    loop {
        if let Some(Frame::Data {
            stream_id: 1,
            end_stream: true,
            ..
        }) = read_wire_frame(&mut client).await
        {
            break;
        }
    }
    drop(client);
    let end = server.await.expect("join");
    assert!(matches!(end, SessionEnd::PeerClosed), "{end:?}");
}
