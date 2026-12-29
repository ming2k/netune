use super::*;
use crate::hello::{ClientHello, GoIdentity, KeyShareEntry};
use crate::key_exchange::ClientKeyShare;
use std::io::{Read, Write};
use std::sync::Arc;
use test_support::tls::identity;

struct AcceptAny;

impl ServerCertVerifier for AcceptAny {
    fn verify_chain(
        &mut self,
        _server_name: &str,
        _end_entity: &[u8],
        _intermediates: &[Vec<u8>],
    ) -> Result<(), String> {
        Ok(())
    }
}

/// The full driver path: owned handshake + owned AsyncRead/AsyncWrite
/// against a rustls TLS 1.3 or TLS 1.2 server, HTTP request/response in
/// both directions.
#[tokio::test]
async fn the_driver_completes_handshake_and_application_data_against_rustls() {
    for (suite, versions) in [
        (
            rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
            &[&rustls::version::TLS13][..],
        ),
        (
            rustls::crypto::aws_lc_rs::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            &[&rustls::version::TLS12][..],
        ),
    ] {
        let identity = identity(&["localhost"], &[b"http/1.1"]);
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.cipher_suites = vec![suite];
        let mut server_config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(versions)
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![identity.certificate.clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(
                    rustls::pki_types::PrivatePkcs8KeyDer::from(identity.key.clone()),
                ),
            )
            .expect("server certificate");
        server_config.alpn_protocols = vec![b"http/1.1".to_vec()];

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut connection =
                rustls::ServerConnection::new(Arc::new(server_config)).expect("server");
            let mut buffer = [0u8; 16_384];
            let mut responded = false;
            loop {
                while connection.wants_write() {
                    let written = connection
                        .write_tls(&mut &mut buffer[..])
                        .expect("write_tls");
                    if written == 0 {
                        break;
                    }
                    socket.write_all(&buffer[..written]).await.expect("write");
                }
                if responded {
                    break;
                }
                let read = socket.read(&mut buffer).await.expect("read");
                if read == 0 {
                    break;
                }
                connection.read_tls(&mut &buffer[..read]).expect("read_tls");
                connection.process_new_packets().expect("process");
                let mut plaintext = [0u8; 1024];
                if let Ok(size) = connection.reader().read(&mut plaintext)
                    && size > 0
                {
                    connection
                        .writer()
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
                        .expect("respond");
                    responded = true;
                }
            }
        });

        let shares = ClientKeyShare::generate(&[0x11ec, 0x001d]).expect("shares");
        let entries = shares
            .iter()
            .map(|share| KeyShareEntry {
                group: share.group,
                share: share.share.clone(),
            })
            .collect();
        let mut random = [0u8; 32];
        aws_lc_rs::rand::fill(&mut random).expect("random");
        let hello = ClientHello::go_identity(GoIdentity {
            server_name: "localhost",
            alpn: &[b"http/1.1"],
            random,
            session_id: &[0x42; 32],
            key_shares: entries,
            cipher_suites: None,
            kx_groups: None,
        });
        let socket = tokio::net::TcpStream::connect(address)
            .await
            .expect("connect");
        let mut stream = OwnedTlsConnector
            .connect(socket, OwnedConnectParams { hello, shares }, AcceptAny)
            .await
            .expect("owned handshake");
        assert_eq!(stream.alpn(), Some(b"http/1.1".as_slice()));

        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .expect("write request");
        let mut response = Vec::new();
        stream
            .read_to_end(&mut response)
            .await
            .expect("read response");
        assert!(
            response.starts_with(b"HTTP/1.1 200 OK"),
            "the server answered over the owned stream: {:?}",
            String::from_utf8_lossy(&response)
        );
        drop(stream);
        server.await.expect("server task");
    }
}

#[tokio::test]
async fn the_driver_caches_new_session_ticket_and_resumes_over_psk() {
    use crate::hello::{BlueprintBuildParams, ClientHelloBlueprint, PskIdentity};
    use crate::session::{SessionCache, SessionKey};
    use std::io::Read as _;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let identity = test_support::tls::identity(&["localhost"], &[b"http/1.1"]);
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let mut server_config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![identity.certificate.clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
                identity.key.clone(),
            )),
        )
        .expect("server certificate");
    server_config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let server_config = Arc::new(server_config);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let address = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut connection =
                rustls::ServerConnection::new(Arc::clone(&server_config)).expect("server");
            let mut buffer = [0u8; 16_384];
            let mut responded = false;
            loop {
                while connection.wants_write() {
                    let written = connection
                        .write_tls(&mut &mut buffer[..])
                        .expect("write_tls");
                    if written == 0 {
                        break;
                    }
                    socket.write_all(&buffer[..written]).await.expect("write");
                }
                if responded {
                    break;
                }
                let read = socket.read(&mut buffer).await.expect("read");
                if read == 0 {
                    break;
                }
                connection.read_tls(&mut &buffer[..read]).expect("read_tls");
                connection.process_new_packets().expect("process");
                let mut plaintext = [0u8; 1024];
                if let Ok(size) = connection.reader().read(&mut plaintext)
                    && size > 0
                {
                    connection
                        .writer()
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .expect("respond");
                    responded = true;
                }
            }
        }
    });

    let cache = SessionCache::new();
    let key = SessionKey {
        server_name: "localhost".into(),
        profile_name: "go-standard".into(),
        alpn: vec![b"http/1.1".to_vec()],
    };
    let mut bp = ClientHelloBlueprint::go_standard();
    bp.alpn = vec![b"http/1.1".to_vec()];

    // 1. Initial full handshake receives NewSessionTicket and caches it.
    {
        let shares = ClientKeyShare::generate(&bp.key_share_groups).expect("shares");
        let entries = shares
            .iter()
            .map(|s| KeyShareEntry {
                group: s.group,
                share: s.share.clone(),
            })
            .collect();
        let mut random = [0u8; 32];
        aws_lc_rs::rand::fill(&mut random).expect("random");
        let hello = bp
            .build(BlueprintBuildParams {
                server_name: "localhost",
                random,
                session_id: &[0x11; 32],
                key_shares: entries,
                grease_seed: [0; 8],
                permutation_seed: [0; 32],
            })
            .expect("build");
        let socket = tokio::net::TcpStream::connect(address)
            .await
            .expect("connect 1");
        let mut stream = OwnedTlsConnector
            .connect_with_session(
                socket,
                OwnedConnectParams { hello, shares },
                AcceptAny,
                None,
                Some((cache.clone(), key.clone())),
            )
            .await
            .expect("handshake 1");
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .expect("write 1");
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.expect("read 1");
        assert!(resp.starts_with(b"HTTP/1.1 200 OK"));
    }

    // 2. Second connection pops the ticket and performs PSK resumption.
    let ticket = cache
        .take(&key)
        .expect("ticket was cached from connection 1");
    {
        let shares = ClientKeyShare::generate(&bp.key_share_groups).expect("shares");
        let entries = shares
            .iter()
            .map(|s| KeyShareEntry {
                group: s.group,
                share: s.share.clone(),
            })
            .collect();
        let mut random = [0u8; 32];
        aws_lc_rs::rand::fill(&mut random).expect("random");
        let mut hello = bp
            .build(BlueprintBuildParams {
                server_name: "localhost",
                random,
                session_id: &[0x22; 32],
                key_shares: entries,
                grease_seed: [0; 8],
                permutation_seed: [0; 32],
            })
            .expect("build 2");
        let age_ms = ticket.obfuscated_age_ms(std::time::Instant::now());
        hello
            .attach_psk_and_sign(
                PskIdentity {
                    identity: ticket.ticket.clone(),
                    obfuscated_ticket_age: age_ms,
                },
                &ticket.psk,
                ticket.hash,
            )
            .expect("attach psk");
        let socket = tokio::net::TcpStream::connect(address)
            .await
            .expect("connect 2");
        let mut stream = OwnedTlsConnector
            .connect_with_session(
                socket,
                OwnedConnectParams { hello, shares },
                AcceptAny,
                Some(ticket.psk.clone()),
                Some((cache.clone(), key.clone())),
            )
            .await
            .expect("resumed PSK handshake 2");
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .expect("write 2");
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.expect("read 2");
        assert!(resp.starts_with(b"HTTP/1.1 200 OK"));
    }

    server.await.expect("server task");
}

/// A socket wrapper that forces small partial writes and periodic
/// `Poll::Pending` responses on `AsyncWrite` to exercise record buffering.
struct TrickleSocket<S> {
    inner: S,
    max_write: usize,
    polls: usize,
}

impl<S: AsyncRead + Unpin> AsyncRead for TrickleSocket<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TrickleSocket<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<Result<usize, std::io::Error>> {
        self.polls += 1;
        if self.polls.is_multiple_of(3) {
            cx.waker().wake_by_ref();
            return std::task::Poll::Pending;
        }
        let cap = buf.len().min(self.max_write);
        std::pin::Pin::new(&mut self.inner).poll_write(cx, &buf[..cap])
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[tokio::test]
async fn the_driver_fragments_large_writes_and_handles_partial_socket_writes() {
    use crate::hello::{BlueprintBuildParams, ClientHelloBlueprint, KeyShareEntry};

    let identity = test_support::tls::identity(&["localhost"], &[b"http/1.1"]);
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let mut server_config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![identity.certificate.clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
                identity.key.clone(),
            )),
        )
        .expect("server certificate");
    server_config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let server_config = Arc::new(server_config);

    let payload_len = MAX_PLAINTEXT_LEN * 3 + 777;
    let expected_payload: Vec<u8> = (0..payload_len).map(|i| (i % 251) as u8).collect();
    let expected_on_server = expected_payload.clone();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let address = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        let mut connection =
            rustls::ServerConnection::new(Arc::clone(&server_config)).expect("server");
        let mut received = Vec::new();
        let mut buffer = [0u8; 16_384];
        loop {
            while connection.wants_write() {
                let written = connection
                    .write_tls(&mut &mut buffer[..])
                    .expect("write_tls");
                if written == 0 {
                    break;
                }
                socket.write_all(&buffer[..written]).await.expect("write");
            }
            if received.len() >= expected_on_server.len() {
                connection.writer().write_all(b"OK").expect("respond");
                while connection.wants_write() {
                    let written = connection
                        .write_tls(&mut &mut buffer[..])
                        .expect("write_tls");
                    if written == 0 {
                        break;
                    }
                    socket.write_all(&buffer[..written]).await.expect("write");
                }
                break;
            }
            let read = socket.read(&mut buffer).await.expect("read");
            if read == 0 {
                break;
            }
            let mut slice = &buffer[..read];
            while !slice.is_empty() {
                let consumed = connection.read_tls(&mut slice).expect("read_tls");
                if consumed == 0 {
                    break;
                }
                connection.process_new_packets().expect("process");
                let mut chunk = [0u8; 16_384];
                while let Ok(size) = connection.reader().read(&mut chunk) {
                    if size == 0 {
                        break;
                    }
                    received.extend_from_slice(&chunk[..size]);
                }
            }
        }
        assert_eq!(received, expected_on_server);
    });

    let mut bp = ClientHelloBlueprint::go_standard();
    bp.alpn = vec![b"http/1.1".to_vec()];
    let shares = ClientKeyShare::generate(&bp.key_share_groups).expect("shares");
    let entries = shares
        .iter()
        .map(|s| KeyShareEntry {
            group: s.group,
            share: s.share.clone(),
        })
        .collect();
    let mut random = [0u8; 32];
    aws_lc_rs::rand::fill(&mut random).expect("random");
    let hello = bp
        .build(BlueprintBuildParams {
            server_name: "localhost",
            random,
            session_id: &[0x33; 32],
            key_shares: entries,
            grease_seed: [0; 8],
            permutation_seed: [0; 32],
        })
        .expect("build");

    let tcp = tokio::net::TcpStream::connect(address)
        .await
        .expect("connect");
    let trickle = TrickleSocket {
        inner: tcp,
        max_write: 137,
        polls: 0,
    };
    let mut stream = OwnedTlsConnector
        .connect(trickle, OwnedConnectParams { hello, shares }, AcceptAny)
        .await
        .expect("handshake");

    stream
        .write_all(&expected_payload)
        .await
        .expect("large write_all across records");
    stream.flush().await.expect("flush");

    let mut ack = [0u8; 2];
    stream.read_exact(&mut ack).await.expect("read ack");
    assert_eq!(&ack, b"OK");
    server.await.expect("server task");
}

struct ScriptedReadSocket {
    steps: std::collections::VecDeque<Option<Vec<u8>>>,
    written: Vec<u8>,
    write_pending_once: bool,
    write_always_pending: bool,
    max_write: usize,
    shutdown_called: bool,
}

impl ScriptedReadSocket {
    fn new(steps: Vec<Option<Vec<u8>>>) -> Self {
        Self {
            steps: steps.into(),
            written: Vec::new(),
            write_pending_once: false,
            write_always_pending: false,
            max_write: usize::MAX,
            shutdown_called: false,
        }
    }
}

impl AsyncRead for ScriptedReadSocket {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        while let Some(front) = self.steps.pop_front() {
            match front {
                None => {
                    cx.waker().wake_by_ref();
                    return std::task::Poll::Pending;
                }
                Some(mut chunk) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    let take = chunk.len().min(buf.remaining());
                    buf.put_slice(&chunk[..take]);
                    if take < chunk.len() {
                        self.steps.push_front(Some(chunk.split_off(take)));
                    }
                    return std::task::Poll::Ready(Ok(()));
                }
            }
        }
        std::task::Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for ScriptedReadSocket {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<Result<usize, std::io::Error>> {
        if self.write_always_pending {
            return std::task::Poll::Pending;
        }
        if self.write_pending_once {
            self.write_pending_once = false;
            cx.waker().wake_by_ref();
            return std::task::Poll::Pending;
        }
        let take = buf.len().min(self.max_write);
        self.written.extend_from_slice(&buf[..take]);
        std::task::Poll::Ready(Ok(take))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        self.shutdown_called = true;
        std::task::Poll::Ready(Ok(()))
    }
}

fn synthetic_tls13_pair() -> (
    Established,
    RecordProtector13,
    RecordUnprotector13,
    Secret,
    Secret,
) {
    let client_ap = Secret::extract(&[0u8; 32], &[0x33; 32], Hash::Sha256);
    let server_ap = Secret::extract(&[0u8; 32], &[0x44; 32], Hash::Sha256);
    let client_keys = client_ap.traffic_keys(16).expect("client keys");
    let server_keys = server_ap.traffic_keys(16).expect("server keys");
    let client_write = RecordProtector13::new(
        &aws_lc_rs::aead::AES_128_GCM,
        &client_keys.key,
        client_keys.iv,
    )
    .expect("client write");
    let server_read = RecordUnprotector13::new(
        &aws_lc_rs::aead::AES_128_GCM,
        &client_keys.key,
        client_keys.iv,
    )
    .expect("server read");
    let server_write = RecordProtector13::new(
        &aws_lc_rs::aead::AES_128_GCM,
        &server_keys.key,
        server_keys.iv,
    )
    .expect("server write");
    let client_read = RecordUnprotector13::new(
        &aws_lc_rs::aead::AES_128_GCM,
        &server_keys.key,
        server_keys.iv,
    )
    .expect("client read");

    let established = Established {
        alpn: Some(b"http/1.1".to_vec()),
        resumed: false,
        protectors: Protectors::Tls13 {
            write: client_write,
            read: client_read,
            write_seq: 0,
            read_seq: 0,
        },
        resumption_master: Some(Secret::extract(&[0u8; 32], &[0x55; 32], Hash::Sha256)),
        client_ap_secret: Some(client_ap.clone()),
        server_ap_secret: Some(server_ap.clone()),
        hash: Hash::Sha256,
        cipher_suite: Some(0x1301),
        max_write_plaintext: MAX_PLAINTEXT_LEN,
    };
    (established, server_write, server_read, client_ap, server_ap)
}

#[tokio::test]
async fn the_driver_survives_single_byte_headers_pending_polls_and_partial_payloads() {
    let (established, server_write, _, _, _) = synthetic_tls13_pair();
    let empty_rec = server_write
        .seal(0, CONTENT_APPLICATION_DATA, &[])
        .expect("empty");
    let app_rec = server_write
        .seal(1, CONTENT_APPLICATION_DATA, b"hello after pending")
        .expect("app");
    let user_canceled = server_write
        .seal(2, CONTENT_ALERT, &[1, 90])
        .expect("user_canceled");
    let close_notify = server_write
        .seal(3, CONTENT_ALERT, &[1, 0])
        .expect("close_notify");

    // Feed byte-by-byte with a `Poll::Pending` between EVERY byte so
    // `NeedHeader { filled: 1..=4 }` (including the exact `filled: 4` panic
    // trigger) and `NeedPayload { filled: .. }` all yield across polls.
    let mut wire = Vec::new();
    wire.extend_from_slice(&empty_rec);
    wire.extend_from_slice(&app_rec);
    wire.extend_from_slice(&user_canceled);
    wire.extend_from_slice(&close_notify);
    let mut steps = Vec::with_capacity(wire.len() * 2);
    for byte in wire {
        steps.push(Some(vec![byte]));
        steps.push(None);
    }

    let mut stream = OwnedTlsStream::new(ScriptedReadSocket::new(steps), established, None);

    // Zero-length destination reads must be no-ops.
    let n0 = stream.read(&mut []).await.expect("zero-len read");
    assert_eq!(n0, 0);

    // Drain 3 bytes at a time until clean close_notify EOF.
    let mut got = Vec::new();
    let mut small = [0u8; 3];
    loop {
        let n = stream.read(&mut small).await.expect("chunked read");
        if n == 0 {
            break;
        }
        got.extend_from_slice(&small[..n]);
    }
    assert_eq!(&got, b"hello after pending");
}

#[tokio::test]
async fn the_driver_rejects_mid_record_eof_with_unexpected_eof() {
    // 1) Truncated inside NeedHeader (filled = 4).
    let (established, _, _, _, _) = synthetic_tls13_pair();
    let mut header_eof = OwnedTlsStream::new(
        ScriptedReadSocket::new(vec![Some(vec![0x17, 0x03, 0x03, 0x00])]),
        established,
        None,
    );
    let err = header_eof
        .read(&mut [0u8; 16])
        .await
        .expect_err("truncated header must error");
    assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);

    // 2) Truncated inside NeedPayload.
    let (established, _, _, _, _) = synthetic_tls13_pair();
    let mut payload_eof = OwnedTlsStream::new(
        ScriptedReadSocket::new(vec![
            Some(vec![0x17, 0x03, 0x03, 0x00, 0x20]),
            None,
            Some(vec![0xaa; 7]),
        ]),
        established,
        None,
    );
    let err = payload_eof
        .read(&mut [0u8; 16])
        .await
        .expect_err("truncated payload must error");
    assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
}

#[tokio::test]
async fn the_driver_drains_preroll_coalesced_ticket_and_application_data() {
    let (established, server_write, _, _, _) = synthetic_tls13_pair();

    // Build a synthetic NewSessionTicket: lifetime(4)=600, age_add(4)=1,
    // nonce_len(1)=2, nonce=[0xaa, 0xbb], ticket_len(2)=4, ticket="TKT1", ext_len(2)=0.
    let mut nst_body = Vec::new();
    nst_body.extend_from_slice(&600u32.to_be_bytes());
    nst_body.extend_from_slice(&1u32.to_be_bytes());
    nst_body.push(2);
    nst_body.extend_from_slice(&[0xaa, 0xbb]);
    nst_body.extend_from_slice(&4u16.to_be_bytes());
    nst_body.extend_from_slice(b"TKT1");
    nst_body.extend_from_slice(&0u16.to_be_bytes());
    let mut nst_msg = Vec::with_capacity(4 + nst_body.len());
    nst_msg.push(NEW_SESSION_TICKET);
    nst_msg.extend_from_slice(&(nst_body.len() as u32).to_be_bytes()[1..4]);
    nst_msg.extend_from_slice(&nst_body);

    let mut preroll = Vec::new();
    preroll.extend_from_slice(
        &server_write
            .seal(0, CONTENT_HANDSHAKE, &nst_msg)
            .expect("nst"),
    );
    preroll.extend_from_slice(
        &server_write
            .seal(1, CONTENT_APPLICATION_DATA, b"coalesced body")
            .expect("app"),
    );
    preroll.extend_from_slice(&server_write.seal(2, CONTENT_ALERT, &[1, 0]).expect("eof"));

    let cache = SessionCache::new();
    let key = SessionKey {
        server_name: "example.test".into(),
        profile_name: "go".into(),
        alpn: vec![b"http/1.1".to_vec()],
    };
    let mut stream = OwnedTlsStream::new_with_preroll(
        ScriptedReadSocket::new(Vec::new()),
        established,
        Some((cache.clone(), key.clone())),
        preroll,
    );

    let mut body = Vec::new();
    stream.read_to_end(&mut body).await.expect("read preroll");
    assert_eq!(&body, b"coalesced body");
    let cached = cache.take(&key).expect("ticket from preroll cached");
    assert_eq!(&cached.ticket, b"TKT1");
}

#[tokio::test]
async fn the_driver_handles_tls13_key_update_from_rustls_and_acknowledges_request_update_one() {
    // Part A: live rustls server triggering KeyUpdate mid-stream.
    let identity = identity(&["localhost"], &[b"http/1.1"]);
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.cipher_suites =
        vec![rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256];
    let mut server_config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_no_client_auth()
        .with_single_cert(
            vec![identity.certificate.clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
                identity.key.clone(),
            )),
        )
        .expect("cert");
    server_config.alpn_protocols = vec![b"http/1.1".to_vec()];

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.expect("accept");
        let mut conn = rustls::ServerConnection::new(Arc::new(server_config)).expect("server");
        let mut buf = [0u8; 4096];
        let mut received = Vec::new();
        let mut updated = false;
        loop {
            while conn.wants_write() {
                let n = conn.write_tls(&mut &mut buf[..]).expect("write_tls");
                if n == 0 {
                    break;
                }
                sock.write_all(&buf[..n]).await.expect("sock write");
            }
            if received.starts_with(b"before update") && !updated {
                conn.refresh_traffic_keys().expect("refresh server keys");
                conn.writer()
                    .write_all(b"after server key update")
                    .expect("write post-update");
                updated = true;
                continue;
            }
            if updated && received.ends_with(b"client still alive") {
                break;
            }
            let n = sock.read(&mut buf).await.expect("sock read");
            if n == 0 {
                break;
            }
            conn.read_tls(&mut &buf[..n]).expect("read_tls");
            conn.process_new_packets().expect("process");
            let mut plain = [0u8; 256];
            while let Ok(r) = conn.reader().read(&mut plain) {
                if r == 0 {
                    break;
                }
                received.extend_from_slice(&plain[..r]);
            }
        }
    });

    let hello = ClientHello::go_identity(GoIdentity {
        server_name: "localhost",
        alpn: &[b"http/1.1"],
        random: [0x21; 32],
        session_id: &[0x22; 32],
        key_shares: Vec::new(),
        cipher_suites: None,
        kx_groups: None,
    });
    let shares = ClientKeyShare::generate(&[0x001d, 0x0017]).expect("shares");
    let entries = shares
        .iter()
        .map(|s| KeyShareEntry {
            group: s.group,
            share: s.share.clone(),
        })
        .collect();
    let mut hello = hello;
    for ext in &mut hello.extensions {
        if let crate::hello::ExtensionBody::KeyShare { shares } = &mut ext.body {
            *shares = entries;
            break;
        }
    }
    let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let mut stream = OwnedTlsConnector
        .connect(tcp, OwnedConnectParams { hello, shares }, AcceptAny)
        .await
        .expect("connect tls");
    stream.write_all(b"before update").await.expect("write 1");
    stream.flush().await.expect("flush 1");
    let mut reply = [0u8; 23];
    stream
        .read_exact(&mut reply)
        .await
        .expect("read post-update");
    assert_eq!(&reply, b"after server key update");
    stream
        .write_all(b"client still alive")
        .await
        .expect("write 2");
    stream.flush().await.expect("flush 2");
    server.await.expect("server done");

    // Part B: split read-only reader receives KeyUpdate(request_update=1)
    // and must automatically flush KeyUpdate(0) without waiting for poll_write.
    let (established, server_write0, server_read0, client_ap, server_ap) = synthetic_tls13_pair();
    let (client_io, mut server_io) = tokio::io::duplex(8192);
    let tls_stream = OwnedTlsStream::new(client_io, established, None);
    let (mut reader, mut writer) = tokio::io::split(tls_stream);

    let ku_req = [KEY_UPDATE, 0x00, 0x00, 0x01, 0x01];
    server_io
        .write_all(
            &server_write0
                .seal(0, CONTENT_HANDSHAKE, &ku_req)
                .expect("seal ku"),
        )
        .await
        .expect("send ku");
    let next_server_ap = server_ap.next_traffic_secret().expect("next server ap");
    let next_server_keys = next_server_ap.traffic_keys(16).expect("server keys 1");
    let server_write1 = RecordProtector13::new(
        &aws_lc_rs::aead::AES_128_GCM,
        &next_server_keys.key,
        next_server_keys.iv,
    )
    .expect("server write1");
    server_io
        .write_all(
            &server_write1
                .seal(0, CONTENT_APPLICATION_DATA, b"post-update from server")
                .expect("seal app"),
        )
        .await
        .expect("send app");

    // Poll ONLY `reader` — `writer` is never touched yet!
    let mut got = [0u8; 23];
    reader
        .read_exact(&mut got)
        .await
        .expect("read after key update");
    assert_eq!(&got, b"post-update from server");

    // Server must already see the client's KeyUpdate(0) sealed with old key seq 0.
    let mut hdr = [0u8; RECORD_HEADER_LEN];
    server_io.read_exact(&mut hdr).await.expect("ku hdr");
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    let mut rec = Vec::with_capacity(RECORD_HEADER_LEN + len);
    rec.extend_from_slice(&hdr);
    rec.resize(RECORD_HEADER_LEN + len, 0);
    server_io
        .read_exact(&mut rec[RECORD_HEADER_LEN..])
        .await
        .expect("ku body");
    let (ct, body) = server_read0.open(0, &rec).expect("open client ku(0)");
    assert_eq!(ct, CONTENT_HANDSHAKE);
    assert_eq!(body, vec![KEY_UPDATE, 0x00, 0x00, 0x01, 0x00]);

    // Subsequent writes must use the rotated client key (`client_ap.next_traffic_secret()`).
    writer
        .write_all(b"post-update from client")
        .await
        .expect("write rotated");
    let mut hdr = [0u8; RECORD_HEADER_LEN];
    server_io.read_exact(&mut hdr).await.expect("app hdr");
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    let mut rec = Vec::with_capacity(RECORD_HEADER_LEN + len);
    rec.extend_from_slice(&hdr);
    rec.resize(RECORD_HEADER_LEN + len, 0);
    server_io
        .read_exact(&mut rec[RECORD_HEADER_LEN..])
        .await
        .expect("app body");
    let next_client_ap = client_ap.next_traffic_secret().expect("next client ap");
    let next_client_keys = next_client_ap.traffic_keys(16).expect("client keys 1");
    let server_read1 = RecordUnprotector13::new(
        &aws_lc_rs::aead::AES_128_GCM,
        &next_client_keys.key,
        next_client_keys.iv,
    )
    .expect("server read1");
    let (ct, body) = server_read1.open(0, &rec).expect("open rotated write");
    assert_eq!(ct, CONTENT_APPLICATION_DATA);
    assert_eq!(&body, b"post-update from client");
}

#[tokio::test]
async fn the_driver_flushes_write_all_without_explicit_flush_and_guards_short_retry() {
    // Part A: `write_all` over TrickleSocket WITHOUT calling `.flush()`.
    let identity = identity(&["localhost"], &[b"http/1.1"]);
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.cipher_suites =
        vec![rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256];
    let mut server_config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_no_client_auth()
        .with_single_cert(
            vec![identity.certificate.clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
                identity.key.clone(),
            )),
        )
        .expect("cert");
    server_config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let server_config = Arc::new(server_config);

    let expected: Vec<u8> = (0..(MAX_PLAINTEXT_LEN + 321))
        .map(|i| (i % 199) as u8)
        .collect();
    let expected_srv = expected.clone();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.expect("accept");
        let mut conn = rustls::ServerConnection::new(server_config).expect("server");
        let mut got = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            while conn.wants_write() {
                let n = conn.write_tls(&mut &mut buf[..]).expect("write_tls");
                if n == 0 {
                    break;
                }
                sock.write_all(&buf[..n]).await.expect("sock write");
            }
            if got.len() >= expected_srv.len() {
                conn.writer().write_all(b"OK").expect("ack");
                while conn.wants_write() {
                    let n = conn.write_tls(&mut &mut buf[..]).expect("write_tls");
                    if n == 0 {
                        break;
                    }
                    sock.write_all(&buf[..n]).await.expect("sock write");
                }
                break;
            }
            let n = sock.read(&mut buf).await.expect("sock read");
            if n == 0 {
                break;
            }
            let mut slice = &buf[..n];
            while !slice.is_empty() {
                let consumed = conn.read_tls(&mut slice).expect("read_tls");
                if consumed == 0 {
                    break;
                }
                conn.process_new_packets().expect("process");
                let mut p = [0u8; 8192];
                while let Ok(r) = conn.reader().read(&mut p) {
                    if r == 0 {
                        break;
                    }
                    got.extend_from_slice(&p[..r]);
                }
            }
        }
        assert_eq!(got, expected_srv);
    });

    let bp = crate::hello::ClientHelloBlueprint::go_standard();
    let shares = ClientKeyShare::generate(&bp.key_share_groups).expect("shares");
    let entries = shares
        .iter()
        .map(|s| KeyShareEntry {
            group: s.group,
            share: s.share.clone(),
        })
        .collect();
    let hello = bp
        .build(crate::hello::BlueprintBuildParams {
            server_name: "localhost",
            random: [0x44; 32],
            session_id: &[0x55; 32],
            key_shares: entries,
            grease_seed: [0; 8],
            permutation_seed: [0; 32],
        })
        .expect("build");
    let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let trickle = TrickleSocket {
        inner: tcp,
        max_write: 7,
        polls: 0,
    };
    let mut stream = OwnedTlsConnector
        .connect(trickle, OwnedConnectParams { hello, shares }, AcceptAny)
        .await
        .expect("handshake");

    // Deliberately do NOT call `stream.flush().await`.
    stream.write_all(&expected).await.expect("write_all");
    let mut ack = [0u8; 2];
    stream.read_exact(&mut ack).await.expect("read ack");
    assert_eq!(&ack, b"OK");
    server.await.expect("server");

    // Part B: cancelled poll_write retried with smaller buffer errors cleanly.
    let (established, _, _, _, _) = synthetic_tls13_pair();
    struct SplitPendingWrite {
        step: usize,
        written: Vec<u8>,
    }
    impl AsyncRead for SplitPendingWrite {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }
    impl AsyncWrite for SplitPendingWrite {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<Result<usize, std::io::Error>> {
            self.step += 1;
            if self.step == 1 {
                let take = buf.len().min(4);
                self.written.extend_from_slice(&buf[..take]);
                std::task::Poll::Ready(Ok(take))
            } else if self.step == 2 {
                cx.waker().wake_by_ref();
                std::task::Poll::Pending
            } else {
                self.written.extend_from_slice(buf);
                std::task::Poll::Ready(Ok(buf.len()))
            }
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), std::io::Error>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), std::io::Error>> {
            std::task::Poll::Ready(Ok(()))
        }
    }
    let mut stream = OwnedTlsStream::new(
        SplitPendingWrite {
            step: 0,
            written: Vec::new(),
        },
        established,
        None,
    );
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    assert!(matches!(
        std::pin::Pin::new(&mut stream).poll_write(&mut cx, &[0xaa; 20]),
        std::task::Poll::Pending
    ));
    let err = match std::pin::Pin::new(&mut stream).poll_write(&mut cx, &[0xbb; 4]) {
        std::task::Poll::Ready(Err(e)) => e,
        other => panic!("expected InvalidInput error on short retry, got {other:?}"),
    };
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
}

#[tokio::test]
async fn the_driver_verifies_ip_literal_san_without_sending_sni() {
    let identity = identity(&["127.0.0.1"], &[b"http/1.1"]);
    let anchor_der = identity.certificate.as_ref().to_vec();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");

    let server_cfg = identity.server.clone();
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.expect("accept");
        let mut conn = rustls::ServerConnection::new(server_cfg).expect("server");
        let mut buf = [0u8; 4096];
        let mut seen_ping = Vec::new();
        let mut replied = false;
        loop {
            while conn.wants_write() {
                let n = conn.write_tls(&mut &mut buf[..]).expect("write_tls");
                if n == 0 {
                    break;
                }
                sock.write_all(&buf[..n]).await.expect("sock write");
            }
            if !replied && seen_ping == b"ip-ping" {
                assert!(
                    conn.server_name().is_none(),
                    "wire ClientHello must omit SNI when targeting an IP literal"
                );
                conn.writer().write_all(b"ip-pong").expect("write pong");
                replied = true;
                continue;
            }
            if replied {
                break;
            }
            let n = sock.read(&mut buf).await.expect("sock read");
            if n == 0 {
                break;
            }
            conn.read_tls(&mut &buf[..n]).expect("read_tls");
            conn.process_new_packets().expect("process");
            let mut plain = [0u8; 256];
            while let Ok(r) = conn.reader().read(&mut plain) {
                if r == 0 {
                    break;
                }
                seen_ping.extend_from_slice(&plain[..r]);
            }
        }
    });

    let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let bp = crate::hello::ClientHelloBlueprint::chrome_current();
    let shares = ClientKeyShare::generate(&bp.key_share_groups).expect("shares");
    let entries = shares
        .iter()
        .map(|s| KeyShareEntry {
            group: s.group,
            share: s.share.clone(),
        })
        .collect();
    let mut random = [0u8; 32];
    let mut session_id = [0u8; 32];
    let mut grease_seed = [0u8; 8];
    let mut permutation_seed = [0u8; 32];
    crate::hello::fill_random(&mut random).expect("rng");
    crate::hello::fill_random(&mut session_id).expect("rng");
    crate::hello::fill_random(&mut grease_seed).expect("rng");
    crate::hello::fill_random(&mut permutation_seed).expect("rng");
    let hello = bp
        .build(crate::hello::BlueprintBuildParams {
            server_name: "127.0.0.1",
            random,
            session_id: &session_id,
            key_shares: entries,
            grease_seed,
            permutation_seed,
        })
        .expect("build");

    let mut tls = OwnedTlsConnector
        .connect_for_server(
            tcp,
            OwnedConnectParams { hello, shares },
            crate::verifier::Verifier::Pinned(anchor_der),
            Some("127.0.0.1"),
            None,
            None,
        )
        .await
        .expect("ip-san TLS handshake must succeed");
    tls.write_all(b"ip-ping").await.expect("write");
    tls.flush().await.expect("flush");
    let mut reply = [0u8; 7];
    tls.read_exact(&mut reply).await.expect("read");
    assert_eq!(&reply, b"ip-pong");
    server.await.expect("server");
}

#[tokio::test]
async fn the_driver_bounds_key_update_floods() {
    let (established, mut server_write, _, _, mut server_ap) = synthetic_tls13_pair();
    let ku_req = [KEY_UPDATE, 0x00, 0x00, 0x01, 0x01];
    let mut wire = Vec::new();
    for _ in 0..=MAX_CONSECUTIVE_KEY_UPDATES {
        wire.extend_from_slice(
            &server_write
                .seal(0, CONTENT_HANDSHAKE, &ku_req)
                .expect("seal ku"),
        );
        server_ap = server_ap.next_traffic_secret().expect("rotate server ap");
        let keys = server_ap.traffic_keys(16).expect("keys");
        server_write = RecordProtector13::new(&aws_lc_rs::aead::AES_128_GCM, &keys.key, keys.iv)
            .expect("protector");
    }

    let mut sock = ScriptedReadSocket::new(vec![Some(wire)]);
    sock.write_always_pending = true;
    let mut stream = OwnedTlsStream::new(sock, established, None);
    let err = stream
        .read(&mut [0u8; 16])
        .await
        .expect_err("KeyUpdate(1) flood must be rejected");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    assert!(
        err.to_string().contains("KeyUpdate"),
        "unexpected error: {err}"
    );
}

#[tokio::test]
async fn the_driver_bounds_consecutive_empty_records_and_user_canceled_alerts() {
    // 1. Consecutive empty application_data records.
    let (established, server_write, _, _, _) = synthetic_tls13_pair();
    let mut wire = Vec::new();
    for seq in 0..=(MAX_CONSECUTIVE_EMPTY_RECORDS as u64) {
        wire.extend_from_slice(
            &server_write
                .seal(seq, CONTENT_APPLICATION_DATA, &[])
                .expect("seal empty"),
        );
    }
    let mut stream =
        OwnedTlsStream::new(ScriptedReadSocket::new(vec![Some(wire)]), established, None);
    let err = stream
        .read(&mut [0u8; 16])
        .await
        .expect_err("empty record flood must error");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

    // 2. Consecutive user_canceled warning alerts.
    let (established, server_write, _, _, _) = synthetic_tls13_pair();
    let mut wire = Vec::new();
    for seq in 0..=(MAX_CONSECUTIVE_EMPTY_RECORDS as u64) {
        wire.extend_from_slice(
            &server_write
                .seal(seq, CONTENT_ALERT, &[1, 90])
                .expect("seal user_canceled"),
        );
    }
    let mut stream =
        OwnedTlsStream::new(ScriptedReadSocket::new(vec![Some(wire)]), established, None);
    let err = stream
        .read(&mut [0u8; 16])
        .await
        .expect_err("user_canceled alert flood must error");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

    // 3. Single record packing too many NewSessionTicket messages.
    let (established, server_write, _, _, _) = synthetic_tls13_pair();
    let mut nst_body = Vec::new();
    nst_body.extend_from_slice(&600u32.to_be_bytes());
    nst_body.extend_from_slice(&1u32.to_be_bytes());
    nst_body.push(0);
    nst_body.extend_from_slice(&2u16.to_be_bytes());
    nst_body.extend_from_slice(b"ok");
    nst_body.extend_from_slice(&0u16.to_be_bytes());
    let mut nst_msg = Vec::with_capacity(4 + nst_body.len());
    nst_msg.push(NEW_SESSION_TICKET);
    nst_msg.extend_from_slice(&(nst_body.len() as u32).to_be_bytes()[1..4]);
    nst_msg.extend_from_slice(&nst_body);
    let mut packed = Vec::new();
    for _ in 0..=(MAX_CONSECUTIVE_EMPTY_RECORDS as usize) {
        packed.extend_from_slice(&nst_msg);
    }
    let wire = server_write
        .seal(0, CONTENT_HANDSHAKE, &packed)
        .expect("seal packed nsts");
    let mut stream =
        OwnedTlsStream::new(ScriptedReadSocket::new(vec![Some(wire)]), established, None);
    let err = stream
        .read(&mut [0u8; 16])
        .await
        .expect_err("packed NewSessionTicket flood must error");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
}

#[tokio::test]
async fn the_driver_rejects_malformed_new_session_ticket() {
    let (established, server_write, _, _, _) = synthetic_tls13_pair();
    // Truncated NewSessionTicket (body = [0x00, 0x01], far shorter than RFC 8446 §4.6.1).
    let bad_nst = [NEW_SESSION_TICKET, 0x00, 0x00, 0x02, 0x00, 0x01];
    let rec = server_write
        .seal(0, CONTENT_HANDSHAKE, &bad_nst)
        .expect("seal bad nst");
    let mut stream =
        OwnedTlsStream::new(ScriptedReadSocket::new(vec![Some(rec)]), established, None);
    let err = stream
        .read(&mut [0u8; 16])
        .await
        .expect_err("malformed NewSessionTicket must be rejected");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
}

#[tokio::test]
async fn the_driver_poll_shutdown_sends_close_notify_once() {
    let (established, _, server_read, _, _) = synthetic_tls13_pair();
    let sock = ScriptedReadSocket::new(Vec::new());
    let mut stream = OwnedTlsStream::new(sock, established, None);

    stream.shutdown().await.expect("first shutdown");
    assert!(stream.transport_mut().shutdown_called);
    let written = stream.transport_mut().written.clone();
    let (ct, body) = server_read.open(0, &written).expect("open close_notify");
    assert_eq!(ct, CONTENT_ALERT);
    assert_eq!(body, vec![1, 0]);

    // Second shutdown must not send a duplicate close_notify.
    stream.shutdown().await.expect("second shutdown");
    assert_eq!(stream.transport_mut().written.len(), written.len());

    // Writing after close_notify is refused with BrokenPipe.
    let err = stream
        .write_all(b"after close")
        .await
        .expect_err("write after shutdown must fail");
    assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
}
