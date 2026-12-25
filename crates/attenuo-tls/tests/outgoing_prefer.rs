//! The connections of a process that sets nothing: an older peer is served, and each connection
//! is counted by what it went to and the group it used. One test, since the counts are the
//! process's.

mod common;
use common::{counts, get, http, serve, Identity};

use std::sync::Arc;

use attenuo_tls::{
    connecting_to, outgoing_provider, set_outgoing, KeyExchange, OutgoingError, Peer,
};
use rustls::crypto::aws_lc_rs::kx_group::{SECP256R1, SECP384R1, X25519, X25519MLKEM768};
use rustls::pki_types::ServerName;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_connection_is_counted_by_its_peer_and_group() {
    let id = Identity::new();
    let hybrid = serve(&id, &[X25519MLKEM768], false).await;
    let x25519 = serve(&id, &[X25519], false).await;
    let p256 = serve(&id, &[SECP256R1], false).await;
    let p384 = serve(&id, &[SECP384R1], false).await;
    let tls12 = serve(&id, &[SECP256R1], true).await;
    assert_eq!(counts(), []);

    // The first hello has shares for the hybrid group and P-384. The servers with X25519 and
    // P-256 ask for a second one, which is one connection all the same.
    for (peer, addr) in [
        (Peer::Upstream, hybrid),
        (Peer::KeyUrl, x25519),
        (Peer::Webhook, p256),
        (Peer::AuditSink, p384),
        (Peer::KeyService, tls12),
        (Peer::Telemetry, hybrid),
        (Peer::Telemetry, x25519),
    ] {
        let status = get(&http(peer, Some(&id), addr), addr).await.unwrap();
        assert_eq!(status, 204, "{peer:?}");
    }
    let mut seen = vec![
        ("upstream", "x25519mlkem768", 1),
        ("key_url", "x25519", 1),
        ("webhook", "secp256r1", 1),
        ("audit_sink", "secp384r1", 1),
        ("key_service", "secp256r1", 1),
        ("telemetry", "x25519mlkem768", 1),
        ("telemetry", "x25519", 1),
    ];
    assert_eq!(counts(), seen);

    // Many connections at once, whose handshakes take turns on the same threads.
    let mut tasks = Vec::new();
    for _ in 0..20 {
        for (peer, addr) in [(Peer::TokenBroker, hybrid), (Peer::Kubernetes, x25519)] {
            let client = http(peer, Some(&id), addr);
            tasks.push(tokio::spawn(
                async move { get(&client, addr).await.unwrap() },
            ));
        }
    }
    for task in tasks {
        assert_eq!(task.await.unwrap(), 204);
    }
    seen.insert(2, ("token_broker", "x25519mlkem768", 20));
    seen.insert(6, ("kubernetes", "x25519", 20));
    assert_eq!(counts(), seen);

    // A certificate that is refused: both sides had agreed on the group before it came.
    let distrustful = http(Peer::Webhook, None, hybrid);
    assert!(get(&distrustful, hybrid).await.is_err());
    seen.insert(3, ("webhook", "x25519mlkem768", 1));
    assert_eq!(counts(), seen);

    // A connection that is not an HTTP client's.
    let connector = tokio_rustls::TlsConnector::from(id.client(outgoing_provider()));
    let name = ServerName::try_from("localhost").unwrap();
    let tcp = tokio::net::TcpStream::connect(p384).await.unwrap();
    let tls = connecting_to(Peer::Database, connector.connect(name.clone(), tcp));
    tls.await.unwrap();
    seen.push(("database", "secp384r1", 1));
    // One that says nothing of its peer.
    let connector = tokio_rustls::TlsConnector::from(id.client(outgoing_provider()));
    let tcp = tokio::net::TcpStream::connect(p384).await.unwrap();
    connector.connect(name, tcp).await.unwrap();
    seen.push(("other", "secp384r1", 1));
    assert_eq!(counts(), seen);

    // The provider of the listeners counts nothing.
    let server = serve(&id, KeyExchange::PreferPostQuantum.groups(), false).await;
    let connector = tokio_rustls::TlsConnector::from(
        id.client(attenuo_tls::provider(KeyExchange::PreferPostQuantum)),
    );
    let tcp = tokio::net::TcpStream::connect(server).await.unwrap();
    let name = ServerName::try_from("localhost").unwrap();
    connector.connect(name, tcp).await.unwrap();
    assert_eq!(counts(), seen);

    // A server may take the X25519 half of the hybrid share by itself, when it is offered so.
    let started = outgoing_provider().kx_groups[0].start().unwrap();
    let (half, share) = started.hybrid_component().unwrap();
    assert_eq!(half, rustls::NamedGroup::X25519);
    let answer = X25519.start_and_complete(share).unwrap();
    let secret = started.complete_hybrid_component(&answer.pub_key).unwrap();
    assert_eq!(secret.secret_bytes(), answer.secret.secret_bytes());
    seen.insert(seen.len() - 1, ("other", "x25519", 1));
    assert_eq!(counts(), seen);

    // It is too late to choose: connections were made already.
    assert_eq!(attenuo_tls::outgoing(), KeyExchange::PreferPostQuantum);
    let late = set_outgoing(KeyExchange::RequirePostQuantum);
    let in_force = KeyExchange::PreferPostQuantum;
    assert_eq!(late, Err(OutgoingError::AlreadySet(in_force)));
    assert!(late
        .unwrap_err()
        .to_string()
        .contains("\"prefer_post_quantum\""));
    assert_eq!(set_outgoing(in_force), Ok(()));
    assert!(Arc::ptr_eq(&outgoing_provider(), &outgoing_provider()));
}
