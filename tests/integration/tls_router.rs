//! Per-request TLS identity selection: presets chosen at request time.
//!
//! The router connector resolves each named profile before the handshake;
//! the pool keys the connection on the identity (profile + engine), so every
//! identity's connections stay in their own slice. Together these tests pin
//! the behaviours that make identities a *request-level* choice:
//!
//! 1. the target's profile name reaches the wire (observed via negotiated ALPN),
//! 2. an unknown name fails loudly instead of downgrading to the default,
//! 3. a custom-composed profile is selectable exactly like a preset,
//! 4. a pooled connection from one identity is never handed to a request that
//!    asked for another,
//! 5. an unknown engine name fails loudly ([`INV-TLS-09`]).

use std::sync::Arc;

use bytes::Bytes;
use http::Method;
use netune::{
    Client, ClientConfig, HttpProtocol, Pool, Preset, RequestHead, Target, TcpConnector,
    TlsRouterConnector,
};
use netune_http2::server::{
    H2Handler, H2Request, H2Response, ResponseFuture, ServerSession, ServerSessionConfig,
};
use netune_trace::TraceCollector;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

struct AlpnH2Handler;

impl H2Handler for AlpnH2Handler {
    fn handle(&self, _request: H2Request) -> ResponseFuture<'_> {
        Box::pin(async { H2Response::ok(Bytes::from_static(b"alpn=h2")) })
    }
}

/// A TLS server that echoes the ALPN the client *negotiated*, speaking real
/// HTTP/2 when ALPN selects `h2` and HTTP/1.1 otherwise.
async fn serve(listener: TcpListener, acceptor: TlsAcceptor) {
    loop {
        let Ok((socket, _)) = listener.accept().await else {
            return;
        };
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            let Ok(mut stream) = acceptor.accept(socket).await else {
                return;
            };
            let alpn = stream
                .get_ref()
                .1
                .alpn_protocol()
                .map(|p| String::from_utf8_lossy(p).into_owned())
                .unwrap_or_default();
            if alpn == "h2" {
                let session = ServerSession::new(
                    Arc::new(AlpnH2Handler),
                    ServerSessionConfig::for_tests(),
                    Arc::new(netune_http2::NoObserver),
                );
                let _ = session
                    .run(stream, false, std::future::pending::<()>())
                    .await;
                return;
            }
            let mut request = Vec::new();
            let mut buffer = [0u8; 1024];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let Ok(read) = stream.read(&mut buffer).await else {
                    return;
                };
                if read == 0 {
                    return;
                }
                request.extend_from_slice(&buffer[..read]);
            }
            let body = format!("alpn={alpn}");
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: {}\r\n\
                 connection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(body.as_bytes()).await;
            let _ = stream.shutdown().await;
        });
    }
}

/// A TLS server offering both protocols (the client's offer decides what is
/// negotiated) plus the target and the identity's certificate.
struct Fixture {
    target: Target,
    certificate: Vec<u8>,
    _server: tokio::task::JoinHandle<()>,
}

async fn fixture() -> Fixture {
    let identity = test_support::tls::identity(&["localhost"], &[b"h2", b"http/1.1", b"probe-alt"]);
    let acceptor = TlsAcceptor::from(identity.server);
    let cert_der = identity.certificate;

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("addr");
    let _server = tokio::spawn(serve(listener, acceptor));

    Fixture {
        target: Target::tls(address.to_string(), "localhost"),
        certificate: cert_der.as_ref().to_vec(),
        _server,
    }
}

/// A body read to completion, as the response body bytes.
async fn body_of(response: &mut netune::Response) -> String {
    let bytes = response.body.read_to_end().await.expect("body");
    String::from_utf8(bytes.to_vec()).expect("utf8")
}

/// One router client trusting the test identity: the built-in presets'
/// *fingerprint surfaces* (ALPN offers) are kept but the trust policy is
/// pinned to the test CA. This is exactly the composition a real embedder
/// would do ([`INV-TLS-08`]: trust is a policy on the connector).
fn pinned_client(fixture: &Fixture) -> Client {
    pinned_client_on(fixture, Pool::default())
}

fn pinned_client_on(fixture: &Fixture, pool: Pool) -> Client {
    let default_profile = Preset::NetuneDefault.profile();
    let stream_profile = Preset::AntigravityCliStream.profile();
    let alt_profile = Preset::NetuneDefault
        .profile()
        .with_alpn(&[b"probe-alt".as_slice()]);
    let connector = TlsRouterConnector::new(TcpConnector::new())
        .with_verifier(netune_tls::Verifier::Pinned(fixture.certificate.clone()))
        .with_profile_named(Preset::NetuneDefault.name(), default_profile)
        .with_profile_named(Preset::AntigravityCliStream.name(), stream_profile)
        .with_profile_named("probe-alt", alt_profile);
    let mut config = ClientConfig::default();
    config.enable_http2 = cfg!(feature = "http2");
    Client::new(connector, pool, config)
}

async fn get(client: &Client, target: &Target) -> String {
    let head = RequestHead::new(Method::GET, "/");
    let recorder = TraceCollector::start(1024);
    let mut response = client
        .send_traced(target, recorder, head, None::<Bytes>)
        .await
        .expect("send");
    body_of(&mut response).await
}

/// The default identity (h1-only offer) negotiates `http/1.1`; the stream
/// preset (h2-first offer) negotiates `h2` (or `probe-alt` when built without
/// `http2`) — same server, same client, two requests, two identities.
#[tokio::test]
async fn the_profile_selection_reaches_the_wire_per_request() {
    let fixture = fixture().await;
    let client = pinned_client(&fixture);

    let default_body = get(&client, &fixture.target).await;
    assert_eq!(default_body, "alpn=http/1.1");

    #[cfg(feature = "http2")]
    {
        let stream_target = fixture
            .target
            .clone()
            .with_tls_profile(Preset::AntigravityCliStream.name());
        let stream_body = get(&client, &stream_target).await;
        assert_eq!(stream_body, "alpn=h2", "the stream preset presents h2");
    }

    #[cfg(not(feature = "http2"))]
    {
        let alt_target = fixture.target.clone().with_tls_profile("probe-alt");
        let alt_body = get(&client, &alt_target).await;
        assert_eq!(alt_body, "alpn=probe-alt");
    }
}

/// Negotiating `h2` via ALPN while HTTP/2 is explicitly disabled on the target
/// must fail closed rather than write HTTP/1.1 bytes onto an HTTP/2 wire.
#[tokio::test]
async fn alpn_h2_under_http1_only_target_fails_closed() {
    let fixture = fixture().await;
    let client = pinned_client(&fixture);
    let h1_only_with_h2_alpn = fixture
        .target
        .clone()
        .with_protocol(HttpProtocol::Http1)
        .with_tls_profile(Preset::AntigravityCliStream.name());

    let err = client
        .request(
            &h1_only_with_h2_alpn,
            RequestHead::new(Method::GET, "/"),
            None,
        )
        .await
        .expect_err("ALPN h2 with HttpProtocol::Http1 must fail closed");
    assert!(
        err.error().to_string().contains("ALPN negotiated `h2`"),
        "unexpected error: {}",
        err.error()
    );
}

/// A name nobody registered is a loud connect error listing the known
/// presets, never a silent downgrade to the default identity.
#[tokio::test]
async fn an_unknown_profile_name_fails_loudly() {
    let fixture = fixture().await;
    let client = pinned_client(&fixture);
    let target = fixture
        .target
        .clone()
        .with_tls_profile("no-such-fingerprint");

    let head = RequestHead::new(Method::GET, "/");
    let recorder = TraceCollector::start(1024);
    let error = match client
        .send_traced(&target, recorder, head, None::<Bytes>)
        .await
    {
        Err(error) => error,
        Ok(_) => panic!("unknown profile must fail, not downgrade"),
    };
    let message = error.to_string();
    assert!(message.contains("no-such-fingerprint"), "{message}");
    assert!(
        message.contains("antigravity-cli-stream"),
        "the error names the built-in presets: {message}"
    );
}

/// An unknown engine name is a loud connect error ([`INV-TLS-09`]), never a
/// silent fallback.
#[tokio::test]
async fn an_unknown_engine_name_fails_loudly() {
    let fixture = fixture().await;
    let client = pinned_client(&fixture);
    let target = fixture.target.clone().with_tls_engine("no-such-engine");

    let head = RequestHead::new(Method::GET, "/");
    let recorder = TraceCollector::start(1024);
    let error = match client
        .send_traced(&target, recorder, head, None::<Bytes>)
        .await
    {
        Err(error) => error,
        Ok(_) => panic!("unknown engine must fail, not fallback"),
    };
    let message = error.to_string();
    assert!(message.contains("no-such-engine"), "{message}");
    assert!(
        message.contains("netune-tls"),
        "the error names the engine: {message}"
    );
}

/// A custom-composed profile (an ALPN knob on a preset base) is selectable by
/// its own name, like any preset.
#[tokio::test]
async fn a_custom_composed_profile_is_selectable_by_name() {
    let fixture = fixture().await;
    let custom = Preset::AntigravityCliStream
        .profile()
        .with_alpn(&[b"http/1.1".as_slice()]);
    let connector = TlsRouterConnector::new(TcpConnector::new())
        .with_verifier(netune_tls::Verifier::Pinned(fixture.certificate.clone()))
        .with_profile_named("my-composed-identity", custom);
    let client = Client::new(connector, Pool::default(), ClientConfig::default());

    let target = fixture
        .target
        .clone()
        .with_tls_profile("my-composed-identity");
    let body = get(&client, &target).await;
    assert_eq!(
        body, "alpn=http/1.1",
        "the custom ALPN knob reached the wire"
    );
}

/// Pool isolation: a pooled connection from one identity is never handed to a
/// request that asked for another. The server closes after each response, so
/// prewarmed connections go idle before the close arrives and the pool does
/// hold one per identity.
#[tokio::test]
async fn the_pool_never_reuses_across_identities() {
    let fixture = fixture().await;
    let pool = Pool::default();
    let client = pinned_client_on(&fixture, pool.clone());

    client
        .prewarm(&fixture.target)
        .await
        .expect("prewarm default identity");
    let (second_target, expected_second_body) = if cfg!(feature = "http2") {
        (
            fixture
                .target
                .clone()
                .with_tls_profile(Preset::AntigravityCliStream.name()),
            "alpn=h2",
        )
    } else {
        (
            fixture.target.clone().with_tls_profile("probe-alt"),
            "alpn=probe-alt",
        )
    };
    client
        .prewarm(&second_target)
        .await
        .expect("prewarm second identity");

    // Each identity's slice holds exactly its own connection: the second
    // identity cannot consume the default slice and vice versa.
    assert_eq!(
        pool.idle_count(&client.pool_key(&fixture.target).expect("plan")),
        1,
        "default identity slice"
    );
    assert_eq!(
        pool.idle_count(&client.pool_key(&second_target).expect("plan")),
        1,
        "second identity slice"
    );

    // Both identities still answer their own requests.
    let default_body = get(&client, &fixture.target).await;
    assert_eq!(default_body, "alpn=http/1.1");
    let second_body = get(&client, &second_target).await;
    assert_eq!(second_body, expected_second_body);
}

/// `[INV-TRACE-10]`: the tap sits on the socket, beneath TLS.
///
/// A traced HTTPS attempt must show socket writes and reads *during* the
/// handshake (the ClientHello leaving, the server's flight arriving), and its
/// read total must be the ciphertext that crossed the socket: strictly more
/// than the plaintext response the codec was handed.
#[tokio::test]
async fn inv_trace_10_a_traced_tls_attempt_records_socket_events_under_the_handshake() {
    use netune::TraceConfig;
    use netune_trace::{EventKind, Fidelity};

    let fixture = fixture().await;
    let client = pinned_client(&fixture);
    let mut response = client
        .request_traced(
            &fixture.target,
            RequestHead::new(Method::GET, "/"),
            None,
            TraceConfig::default(),
        )
        .await
        .expect("traced request");
    let plaintext = response.body.read_to_end().await.expect("body").len() as u64;
    let trace = response.body.trace().expect("trace");
    assert_eq!(trace.fidelity, Fidelity::l1());
    assert!(!trace.connection.reused);
    assert!(trace.connection.local_port.is_some());

    let tls_start = trace
        .log
        .first_of(EventKind::TlsStart)
        .expect("TlsStart")
        .at_ns;
    let tls_end = trace.log.first_of(EventKind::TlsEnd).expect("TlsEnd").at_ns;
    let during_handshake = |kind: EventKind| {
        trace
            .log
            .iter()
            .any(|event| event.kind == kind && event.at_ns >= tls_start && event.at_ns <= tls_end)
    };
    assert!(
        during_handshake(EventKind::Write),
        "the ClientHello is a socket write inside the TLS phase"
    );
    assert!(
        during_handshake(EventKind::Read),
        "the server's flight is a socket read inside the TLS phase"
    );
    assert!(
        trace.log.bytes_read() > plaintext,
        "socket reads count ciphertext and handshake bytes ({} read, {plaintext} plaintext)",
        trace.log.bytes_read()
    );
}

#[tokio::test]
async fn client_builder_http2_syncs_default_rustls_alpn_on_the_wire() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        let mut buf = vec![0u8; 4096];
        let mut filled = 0usize;
        while filled < 5 {
            let n = socket
                .read(&mut buf[filled..])
                .await
                .expect("read record header");
            if n == 0 {
                break;
            }
            filled += n;
        }
        let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
        while filled < 5 + rec_len {
            let n = socket
                .read(&mut buf[filled..])
                .await
                .expect("read record body");
            if n == 0 {
                break;
            }
            filled += n;
        }
        let parsed =
            netune_trace::ClientHello::parse(&buf[5..5 + rec_len]).expect("parse client hello");
        parsed.alpn_protocols
    });

    let client = Client::builder().http2(true).build();
    assert!(client.config().enable_http2);
    let target = Target::tls(address.to_string(), "example.com");
    // The peer closes after reading ClientHello, so the request returns an error;
    // what we assert is the exact ALPN list offered on the wire by default rustls.
    let _ = client
        .request(&target, RequestHead::new(Method::GET, "/"), None)
        .await;

    let alpns = server.await.expect("server join");
    assert_eq!(alpns, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
}

#[tokio::test]
async fn client_builder_uses_custom_static_dns_resolver() {
    use tokio::io::AsyncWriteExt;

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let srv = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.expect("accept");
        let mut buf = [0u8; 1024];
        let _ = sock.read(&mut buf).await;
        sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .expect("write");
    });

    let resolver = netune::StaticResolver::new();
    resolver.insert("custom.internal", addr.ip());
    let client = Client::builder().no_tls().dns_resolver(resolver).build();
    let target = Target::plain(format!("custom.internal:{}", addr.port()));
    let mut resp = client
        .request(&target, RequestHead::new(Method::GET, "/"), None)
        .await
        .expect("resolved via StaticResolver");
    assert_eq!(resp.head.status, http::StatusCode::OK);
    assert_eq!(resp.body.read_to_end().await.expect("body").as_ref(), b"ok");
    srv.await.expect("server");
}
