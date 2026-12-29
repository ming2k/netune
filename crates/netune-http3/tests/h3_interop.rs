// SPDX-License-Identifier: MIT

#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Differential interop against the crates.io `h3` crate.
//!
//! `h3` is a dev-dependency only. These tests prove that the owned H3/QPACK
//! implementation speaks the wire protocol to an independent implementation,
//! not merely to itself.

use std::sync::Arc;

use bytes::{Buf, Bytes};
use netune_http3::{H3Client, H3ServerConnection, H3SettingsProfile};
use netune_quic::profile::QuicProfile;
use netune_quic::wire::transport_parameters::TransportParameters;
use netune_quic::{Endpoint, QuicConnector, ServerConfig};

fn server_endpoint() -> (quinn::Endpoint, std::net::SocketAddr) {
    let id = test_support::tls::identity(&["localhost"], &[b"h3"]);
    let config = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from((*id.server).clone())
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

fn client_crypto() -> rustls::ClientConfig {
    (*test_support::tls::dangerous_client_config(&[b"h3"], false)).clone()
}

async fn owned_server_endpoint() -> (Endpoint, std::net::SocketAddr) {
    let id = test_support::tls::identity(&["localhost"], &[b"h3"]);
    let tls = id.server;
    let transport = TransportParameters {
        initial_max_data: Some(16 * 1024 * 1024),
        initial_max_stream_data_bidi_local: Some(1 << 20),
        initial_max_stream_data_bidi_remote: Some(1 << 20),
        initial_max_stream_data_uni: Some(1 << 20),
        initial_max_streams_bidi: Some(1024),
        initial_max_streams_uni: Some(1024),
        active_connection_id_limit: Some(4),
        ..TransportParameters::default()
    };
    let endpoint = Endpoint::server(
        "127.0.0.1:0",
        ServerConfig {
            tls,
            transport,
            retry: true,
            congestion: netune_quic::CongestionAlgorithm::NewReno,
            enable_early_data: false,
        },
    )
    .await
    .expect("owned endpoint");
    let addr = endpoint.local_addr();
    (endpoint, addr)
}

fn quinn_client_config() -> quinn::ClientConfig {
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(client_crypto())
        .expect("quic client crypto");
    quinn::ClientConfig::new(Arc::new(crypto))
}

fn request() -> http::Request<Bytes> {
    http::Request::builder()
        .method("GET")
        .uri("https://localhost/interop")
        .body(Bytes::new())
        .expect("request")
}

#[tokio::test]
async fn owned_client_interoperates_with_h3_server() {
    let (server, addr) = server_endpoint();
    tokio::spawn(async move {
        if let Some(connecting) = server.accept().await {
            let conn = connecting.await.expect("handshake");
            let mut h3 = h3::server::builder()
                .build(h3_quinn::Connection::new(conn))
                .await
                .expect("h3 server");
            while let Some(resolver) = h3.accept().await.expect("accept") {
                let (_request, mut stream) = resolver.resolve_request().await.expect("resolve");
                let response = http::Response::builder()
                    .status(200)
                    .body(())
                    .expect("response");
                stream.send_response(response).await.expect("head");
                stream
                    .send_data(Bytes::from_static(b"h3-server"))
                    .await
                    .expect("body");
                stream.finish().await.expect("finish");
            }
        }
    });

    let connector = QuicConnector::new(QuicProfile::chrome_quic()).with_tls_config(client_crypto());
    let mut client = H3Client::connect(&connector, addr, "localhost", None)
        .await
        .expect("client");
    let response = client.execute(request()).await.expect("execute");
    assert_eq!(response.status(), 200);
    assert_eq!(response.body(), &Bytes::from_static(b"h3-server"));
}

#[tokio::test]
async fn h3_client_interoperates_with_owned_server() {
    let (server, addr) = owned_server_endpoint().await;
    tokio::spawn(async move {
        let conn = server.accept().await.expect("handshake");
        let mut h3 = H3ServerConnection::new(conn, &H3SettingsProfile::default())
            .await
            .expect("owned server");
        while let Some(request) = h3.accept().await.expect("accept") {
            let (_request, mut stream) = request.into_parts();
            let response = http::Response::builder()
                .status(200)
                .body(())
                .expect("response");
            stream.send_response(response).await.expect("head");
            stream
                .send_data(Bytes::from_static(b"owned-server"))
                .await
                .expect("body");
            stream.finish().await.expect("finish");
        }
    });

    let mut endpoint =
        quinn::Endpoint::client("127.0.0.1:0".parse().expect("bind")).expect("client endpoint");
    endpoint.set_default_client_config(quinn_client_config());
    let connection = endpoint
        .connect(addr, "localhost")
        .expect("connect")
        .await
        .expect("handshake");
    let (mut driver, mut send_request) = h3::client::new(h3_quinn::Connection::new(connection))
        .await
        .expect("h3 client");
    let driver = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    let mut stream = send_request
        .send_request(request().map(|_| ()))
        .await
        .expect("send request");
    stream.finish().await.expect("finish request");
    let response = stream.recv_response().await.expect("response");
    assert_eq!(response.status(), 200);
    let mut body = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await.expect("body") {
        body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    assert_eq!(body, b"owned-server");

    drop(stream);
    drop(send_request);
    driver.abort();
    drop(endpoint);
}
