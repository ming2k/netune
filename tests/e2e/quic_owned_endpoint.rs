// SPDX-License-Identifier: MIT

//! End-to-end: owned async endpoint against a quinn server.

use std::sync::Arc;
use std::time::Duration;

use netune_quic::wire::transport_parameters::TransportParameters;
use netune_quic::{ClientConfig, Endpoint};

fn server_endpoint() -> (quinn::Endpoint, std::net::SocketAddr) {
    let identity = test_support::tls::identity(&["localhost"], &[b"h3"]);
    let config = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from((*identity.server).clone())
            .expect("server crypto"),
    ));
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    let addr = socket.local_addr().expect("addr");
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(config),
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .expect("endpoint");
    (endpoint, addr)
}

fn client_config() -> Arc<rustls::ClientConfig> {
    test_support::tls::dangerous_client_config(&[b"h3"], false)
}

fn transport() -> TransportParameters {
    TransportParameters {
        initial_max_data: Some(1 << 20),
        initial_max_stream_data_bidi_local: Some(1 << 18),
        initial_max_stream_data_bidi_remote: Some(1 << 18),
        initial_max_stream_data_uni: Some(1 << 18),
        initial_max_streams_bidi: Some(100),
        initial_max_streams_uni: Some(100),
        active_connection_id_limit: Some(2),
        ..TransportParameters::default()
    }
}

#[tokio::test]
async fn owned_endpoint_exchanges_a_bidi_stream_with_quinn() {
    let (server, addr) = server_endpoint();
    let server_task = tokio::spawn(async move {
        if let Some(connecting) = server.accept().await
            && let Ok(connection) = connecting.await
        {
            if let Ok((mut send, mut recv)) = connection.accept_bi().await
                && let Ok(data) = recv.read_to_end(1024).await
            {
                assert_eq!(data, b"hello");
                let _ = send.write_all(b"world").await;
                let _ = send.finish();
            }
            let _ = connection.closed().await;
        }
    });

    let endpoint = Endpoint::client().await.expect("client endpoint");
    let connection = endpoint
        .connect(
            addr,
            "localhost",
            ClientConfig {
                tls: client_config(),
                transport: transport(),
                versions: vec![netune_quic::wire::packet::VERSION_1],
                congestion: netune_quic::CongestionAlgorithm::NewReno,
                congestion_factory: None,
                keep_alive: None,
                enable_early_data: false,
                session_cache: None,
            },
        )
        .await
        .expect("connect");
    let (mut send, mut recv) = connection.open_bi().await.expect("open bi");
    send.write_all(b"hello").await.expect("write");
    send.finish().await.expect("finish");
    let response = tokio::time::timeout(Duration::from_secs(2), recv.read(1024))
        .await
        .expect("read timeout")
        .expect("read");
    assert_eq!(response.as_deref(), Some(b"world".as_slice()));
    server_task.abort();
}
