//! Differential oracle against a **real Go runtime** (`NETUNE_GO_ORACLE=1`).
//!
//! The go-nethttp profile claims to reproduce Go `net/http`'s HTTP/2 wire
//! behaviour. Claims about a foreign runtime are only as good as their
//! measurement, so this test pins them against Go itself: a standard-library
//! Go client ([`tests/fixtures/go_oracle/main.go`]) sends requests through a
//! TLS ALPN-`h2` listener this test drives with netune's own HPACK decoder,
//! and the *observed field order* is compared against what
//! [`netune_http2::H2Fingerprint::go`] produces for the same logical request.
//!
//! What is asserted per scenario:
//!
//! 1. the pseudo-header order is Go's (`:authority, :method, :path, :scheme`);
//! 2. the transport-stamped tail is exact and in Go's order;
//! 3. the application's own headers form a rotation of the app's insertion
//!    order (Go's map iteration, ≤8 entries = one bucket);
//! 4. netune's profile output for the same request belongs to the same
//!    rotation family with the same tail.
//!
//! Run with `NETUNE_GO_ORACLE=1` and `go` on `PATH` (or `NETUNE_GO_BIN=<path>`).
//! Skipped otherwise: the oracle needs a real Go toolchain, which CI may not
//! carry.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::sync::Arc;

use bytes::Bytes;
use netune_http2::connection::H2Connection;
use netune_http2::hpack::{HpackDecoder, HpackEncoder};
use netune_http2::{Frame, LocalSettings};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::net::TcpListener;

/// Upper bound on one `go run` (including the fixture's first compile) and on
/// the matching capture.
const GO_RUN_BOUND: std::time::Duration = std::time::Duration::from_secs(180);

/// The full field order Go's client emits for the fixture's scenario,
/// read off the wire.
type Fields = Vec<(String, String)>;

/// What one Go connection put on the wire.
#[derive(Default)]
struct Capture {
    /// The client's first (non-ACK) SETTINGS parameters, in wire order.
    settings: Option<Vec<(u16, u32)>>,
    /// The client's first connection-level `WINDOW_UPDATE` increment.
    connection_window_update: Option<u32>,
    /// Every request's decoded field order.
    orders: Vec<Fields>,
}

/// Drive one TLS h2 connection to completion, capturing the client's
/// connection preamble and every request's decoded field order. Responds
/// `200` with an empty body so the Go client finishes cleanly.
async fn capture_connection(
    tls_stream: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
) -> Capture {
    let local = LocalSettings::for_ingress();
    let window = local.initial_window_size;
    let settings = local.parameters();
    let mut connection = H2Connection::server_handshake(tls_stream, local, settings, window)
        .await
        .expect("server handshake");

    // The raw capture drives the connection itself, so it owns the
    // client-preface read the session driver would otherwise do.
    let mut preface = [0u8; netune_http2::CLIENT_PREFACE.len()];
    connection
        .read_preface_bytes(&mut preface)
        .await
        .expect("client preface");

    let mut decoder = HpackDecoder::new();
    let mut encoder = HpackEncoder::new();
    let mut capture = Capture::default();

    loop {
        // Any transport end (EOF after the Go client hangs up, or a protocol
        // fault) terminates this one-connection capture.
        let frame = match connection.read_frame().await {
            Ok(frame) => frame,
            Err(_) => break,
        };
        match &frame {
            // The peer's SETTINGS must be acknowledged before it trusts the
            // connection for requests.
            Frame::Settings {
                ack: false,
                settings,
            } => {
                capture.settings.get_or_insert_with(|| settings.clone());
                connection
                    .write_frame(&Frame::Settings {
                        ack: true,
                        settings: Vec::new(),
                    })
                    .await
                    .expect("ack peer settings");
                continue;
            }
            Frame::WindowUpdate {
                stream_id: 0,
                increment,
            } => {
                capture.connection_window_update.get_or_insert(*increment);
                continue;
            }
            Frame::Headers { .. } => {}
            // DATA / WINDOW_UPDATE / PING do not carry header order.
            _ => continue,
        }
        let Frame::Headers {
            stream_id,
            header_block,
            end_headers,
            end_stream,
        } = frame
        else {
            unreachable!("matched above");
        };
        let fields = decoder
            .decode_with_limit(&header_block, usize::MAX)
            .expect("decode go headers");
        capture.orders.push(fields);
        if !end_stream {
            // A request body follows; keep reading until it ends.
            loop {
                match connection.read_frame().await {
                    Ok(Frame::Data {
                        end_stream: true, ..
                    }) => break,
                    Ok(_) => continue,
                    Err(_) => break,
                }
            }
        }
        let response = encoder
            .encode([(":status", "200"), ("content-length", "0")])
            .to_vec();
        connection
            .write_frame(&Frame::Headers {
                stream_id,
                end_stream: false,
                end_headers,
                header_block: Bytes::from(response),
            })
            .await
            .expect("write response head");
        connection
            .write_frame(&Frame::Data {
                stream_id,
                end_stream: true,
                payload: Bytes::new(),
            })
            .await
            .expect("write response body");
        connection.flush().await.expect("flush response");
    }
    capture
}

/// The `n` rotations of `base`, for rotation-set membership checks.
fn rotations(base: &[String]) -> Vec<Vec<String>> {
    (0..base.len())
        .map(|shift| {
            base[shift..]
                .iter()
                .chain(base[..shift].iter())
                .cloned()
                .collect::<Vec<_>>()
        })
        .collect()
}

fn names_of(fields: &Fields) -> Vec<String> {
    fields.iter().map(|(name, _)| name.clone()).collect()
}

/// The pseudo-header order of one capture. The map-part rotation and the
/// tail are asserted per scenario in the main loop.
fn assert_pseudo(fields: &Fields) {
    let pseudo: Vec<&str> = fields
        .iter()
        .filter_map(|(name, _)| name.strip_prefix(':'))
        .collect();
    assert_eq!(
        pseudo,
        ["authority", "method", "path", "scheme"],
        "Go's pseudo-header order"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn go_runtime_matches_the_go_nethttp_profile() {
    if std::env::var("NETUNE_GO_ORACLE").is_err() {
        eprintln!("skipped: set NETUNE_GO_ORACLE=1 with a Go toolchain on PATH");
        return;
    }
    let go_bin = std::env::var("NETUNE_GO_BIN").unwrap_or_else(|_| "go".to_string());

    // TLS identity for the listener the Go client trusts.
    let key = rcgen::KeyPair::generate().expect("key");
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).expect("params");
    params.distinguished_name = rcgen::DistinguishedName::new();
    let cert = params.self_signed(&key).expect("self sign");
    let cert_der = CertificateDer::from(cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));

    let mut server_tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .expect("server config");
    server_tls.alpn_protocols = vec![b"h2".to_vec()];
    let server_tls = Arc::new(server_tls);

    // Fixture path and CA file for the Go process.
    let manifest = env!("CARGO_MANIFEST_DIR");
    let fixture = format!("{manifest}/tests/fixtures/go_oracle/main.go");
    let temp = std::env::temp_dir().join(format!("netune-go-oracle-{}", std::process::id()));
    std::fs::create_dir_all(&temp).expect("temp dir");
    std::fs::write(temp.join("ca.der"), cert.der()).expect("write ca der");
    let ca_arg = temp.join("ca.der");

    let scenarios: &[(&str, Scenario)] = &[
        (
            // GET, no application headers: the transport's own tail only.
            // Pins: no content-length on a bodyless GET; accept-encoding and
            // the default user-agent are transport-stamped.
            "get-default",
            Scenario {
                method: "GET",
                body_len: None,
                app_base: Vec::new(),
                tail: vec![
                    ("accept-encoding", "gzip"),
                    ("user-agent", "Go-http-client/2.0"),
                ],
            },
        ),
        (
            // POST with a known-length body: content-length joins the tail
            // ahead of the transport's other stamps.
            "post-body",
            Scenario {
                method: "POST",
                body_len: Some(13),
                app_base: Vec::new(),
                tail: vec![
                    ("content-length", "13"),
                    ("accept-encoding", "gzip"),
                    ("user-agent", "Go-http-client/2.0"),
                ],
            },
        ),
        (
            // POST with no body at all: whether Go stamps `content-length:
            // 0` on the wire is exactly what this scenario settles.
            "post-empty",
            Scenario {
                method: "POST",
                body_len: Some(0),
                app_base: Vec::new(),
                tail: vec![
                    ("content-length", "0"),
                    ("accept-encoding", "gzip"),
                    ("user-agent", "Go-http-client/2.0"),
                ],
            },
        ),
        (
            // Application-set user-agent and accept-encoding: they stay in
            // the map (a rotation of the app's insertion order) and only the
            // computed content-length remains in the tail. Also settles that
            // a Go transport adds no second accept-encoding.
            "post-app-headers",
            Scenario {
                method: "POST",
                body_len: Some(13),
                app_base: vec!["user-agent", "accept-encoding", "x-trace-a", "x-trace-b"],
                tail: vec![("content-length", "13")],
            },
        ),
    ];

    for (mode, scenario) in scenarios {
        let tls = Arc::clone(&server_tls);
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let capture = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("accept");
            let acceptor = tokio_rustls::TlsAcceptor::from(tls);
            let tls_stream = match acceptor.accept(socket).await {
                Ok(stream) => stream,
                Err(error) => {
                    eprintln!("tls accept failed: {error}");
                    return Capture::default();
                }
            };
            capture_connection(tls_stream).await
        });

        // Bounded: the first `go run` compiles the fixture, and a wedged Go
        // client must fail the test rather than hang it.
        let url = format!("https://localhost:{}/echo", addr.port());
        let output = tokio::time::timeout(
            GO_RUN_BOUND,
            tokio::process::Command::new(&go_bin)
                .arg("run")
                .arg(&fixture)
                .arg(&ca_arg)
                .arg(&url)
                .arg(mode)
                .kill_on_drop(true)
                .output(),
        )
        .await
        .unwrap_or_else(|_| panic!("go run exceeded {GO_RUN_BOUND:?} for {mode}"))
        .expect("spawn go");
        assert!(
            output.status.success(),
            "go run failed for {mode}: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        let capture = tokio::time::timeout(GO_RUN_BOUND, capture)
            .await
            .unwrap_or_else(|_| panic!("capture did not finish for {mode}"))
            .expect("capture");

        // The connection half of `H2Fingerprint::go()`: Go's SETTINGS in
        // `writeSettings` order and the 1 GiB connection WINDOW_UPDATE.
        let connection = netune_http2::H2Fingerprint::go().connection;
        assert_eq!(
            capture.settings.as_deref(),
            Some(connection.settings.as_slice()),
            "{mode}: Go's SETTINGS parameters and order"
        );
        assert_eq!(
            capture.connection_window_update, connection.initial_connection_window_update,
            "{mode}: Go's connection-level WINDOW_UPDATE"
        );

        let mut orders = capture.orders;
        if orders.is_empty() {
            panic!("no request captured for {mode} (tls accept failed; see stderr)");
        }
        assert_eq!(orders.len(), 1, "one request per scenario");
        let fields = orders.remove(0);
        let names = names_of(&fields);

        assert_pseudo(&fields);

        // The transport-stamped tail: the trailing names must equal the
        // scenario's tail exactly, in order.
        let tail_len = scenario.tail.len();
        let wire_tail = &names[names.len() - tail_len..];
        let expected_tail: Vec<&str> = scenario.tail.iter().map(|(name, _)| *name).collect();
        assert_eq!(
            wire_tail, expected_tail,
            "{mode}: the transport-stamped tail is exact"
        );
        for (name, value) in &scenario.tail {
            assert!(
                fields.iter().any(|(n, v)| n == name && v == value),
                "{mode}: tail header {name}:{value} value"
            );
        }

        // The map part (everything regular before the tail) is a rotation of
        // the app's insertion order — for the no-app scenarios that is
        // trivially the empty list.
        let map_part: Vec<String> = names[..names.len() - tail_len]
            .iter()
            .filter(|name| !name.starts_with(':'))
            .cloned()
            .collect();
        assert!(
            scenario.app_base.is_empty() || rotations(&scenario.app_base_vec()).contains(&map_part),
            "{mode}: map headers are a rotation of the insertion order"
        );

        // netune's profile output for the same logical request must land in
        // the same family: same tail, same rotation set. The inputs mirror
        // `wire::h2`'s stamping rules — the transport stamps content-length
        // (Go's `shouldSendReqContentLength`), an accept-encoding the
        // application did not set, and the default user-agent.
        let profile = netune_http2::H2Fingerprint::go().request;
        let mut extra: Vec<(String, String)> = scenario
            .app_base
            .iter()
            .map(|name| ((*name).to_string(), netune_value_for(name).to_string()))
            .collect();
        let mut stamped: Vec<&str> = Vec::new();
        if let Some(len) = scenario.body_len
            && (len > 0 || matches!(scenario.method, "POST" | "PUT" | "PATCH"))
        {
            extra.push(("content-length".to_string(), len.to_string()));
            stamped.push("content-length");
        }
        let app_sets = |name: &str| {
            scenario
                .app_base
                .iter()
                .any(|base| base.eq_ignore_ascii_case(name))
        };
        if !app_sets("accept-encoding") {
            extra.push(("accept-encoding".to_string(), "gzip".to_string()));
            stamped.push("accept-encoding");
        }
        if !app_sets("user-agent") {
            extra.push(("user-agent".to_string(), "Go-http-client/2.0".to_string()));
            stamped.push("user-agent");
        }
        let planned_regular: Vec<String> = profile
            .order_regular_headers(&extra, &stamped, 0)
            .iter()
            .map(|(name, _)| (*name).to_string())
            .collect();
        let planned_map = planned_regular
            .split_at(planned_regular.len() - tail_len)
            .0
            .to_vec();
        assert!(
            scenario.app_base.is_empty()
                || rotations(&scenario.app_base_vec()).contains(&planned_map),
            "{mode}: netune's plan is a rotation of the same base"
        );
        let planned_tail: Vec<String> = planned_regular
            .split_at(planned_regular.len() - tail_len)
            .1
            .to_vec();
        assert_eq!(
            planned_tail,
            expected_tail
                .iter()
                .map(|s| (*s).to_string())
                .collect::<Vec<_>>(),
            "{mode}: netune's plan ends with the same tail"
        );
    }
}

/// The wire value netune's plan carries for a fixture header name.
fn netune_value_for(name: &str) -> &'static str {
    match name {
        "user-agent" => "app-agent/9",
        "accept-encoding" => "identity",
        "x-trace-a" => "a",
        "x-trace-b" => "b",
        _ => "x",
    }
}

/// One oracle scenario: the logical request and the tail Go must emit.
struct Scenario {
    method: &'static str,
    body_len: Option<usize>,
    /// The application's header insertion order (wire-spelled names).
    app_base: Vec<&'static str>,
    /// The exact transport-stamped tail (names and values), in order.
    tail: Vec<(&'static str, &'static str)>,
}

impl Scenario {
    fn app_base_vec(&self) -> Vec<String> {
        self.app_base.iter().map(|s| (*s).to_string()).collect()
    }
}
