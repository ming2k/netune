use super::*;
use rustls::pki_types::ServerName;

fn configs() -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let identity = test_support::tls::identity(&["localhost"], &[b"h3"]);
    let client = test_support::tls::dangerous_client_config(&[b"h3"], false);
    (client, identity.server)
}

fn flights(session: &mut TlsSession) -> Vec<(Vec<u8>, Option<KeyChange>)> {
    let mut flights = Vec::new();
    loop {
        let mut chunk = Vec::new();
        let change = session.write_handshake(&mut chunk);
        let advanced = !chunk.is_empty() || change.is_some();
        flights.push((chunk, change));
        if !advanced {
            break;
        }
    }
    flights
}

fn feed(peer: &mut TlsSession, flights: Vec<(Vec<u8>, Option<KeyChange>)>) -> Vec<KeyChange> {
    let mut keys = Vec::new();
    for (data, change) in flights {
        if !data.is_empty() {
            peer.read_handshake(&data).expect("handshake segment");
        }
        if let Some(change) = change {
            keys.push(change);
        }
    }
    keys
}

fn has_handshake(keys: &[KeyChange]) -> bool {
    keys.iter()
        .any(|key| matches!(key, KeyChange::Handshake { .. }))
}

fn has_one_rtt(keys: &[KeyChange]) -> bool {
    keys.iter()
        .any(|key| matches!(key, KeyChange::OneRtt { .. }))
}

#[test]
fn handshake_produces_handshake_and_one_rtt_keys() {
    let (client_config, server_config) = configs();
    let mut client = TlsSession::client(
        client_config,
        ServerName::try_from("localhost").expect("name"),
        b"client-params".to_vec(),
    )
    .expect("client");
    let mut server = TlsSession::server(server_config, b"server-params".to_vec()).expect("server");

    let client_hello = flights(&mut client);
    assert!(client_hello.iter().any(|(data, _)| !data.is_empty()));
    let client_keys = feed(&mut server, client_hello);
    assert!(client_keys.is_empty());
    assert_eq!(
        server.peer_transport_parameters().as_deref(),
        Some(b"client-params".as_slice())
    );

    let server_flight = flights(&mut server);
    let server_keys = feed(&mut client, server_flight);
    assert!(has_handshake(&server_keys));
    assert!(has_one_rtt(&server_keys));
    assert_eq!(
        client.peer_transport_parameters().as_deref(),
        Some(b"server-params".as_slice())
    );

    let client_flight = flights(&mut client);
    let client_keys = feed(&mut server, client_flight);
    assert!(has_handshake(&client_keys));
    assert!(has_one_rtt(&client_keys));

    let server_tail = flights(&mut server);
    let _ = feed(&mut client, server_tail);
    assert!(!client.is_handshaking());
}
