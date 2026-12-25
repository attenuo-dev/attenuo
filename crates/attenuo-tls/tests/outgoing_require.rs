//! The connections of a process that requires a post-quantum key exchange. One test, since it is
//! set once per process.

mod common;
use common::{counts, get, http, serve, Identity};

use attenuo_tls::{outgoing, outgoing_provider, set_outgoing, KeyExchange, OutgoingError, Peer};
use rustls::crypto::aws_lc_rs::kx_group::{SECP256R1, SECP384R1, X25519, X25519MLKEM768};
use rustls::NamedGroup;

#[tokio::test]
async fn an_older_peer_is_refused_and_a_newer_one_is_not() {
    set_outgoing(KeyExchange::RequirePostQuantum).unwrap();
    assert_eq!(outgoing(), KeyExchange::RequirePostQuantum);
    let id = Identity::new();
    let older = &[X25519, SECP256R1, SECP384R1];
    for tls12 in [false, true] {
        let addr = serve(&id, older, tls12).await;
        let refused = get(&http(Peer::Upstream, Some(&id), addr), addr).await;
        assert!(refused.unwrap_err().is_connect(), "TLS 1.2: {tls12}");
    }
    assert_eq!(counts(), []);
    let addr = serve(&id, &[X25519, X25519MLKEM768], false).await;
    let status = get(&http(Peer::Upstream, Some(&id), addr), addr).await;
    assert_eq!(status.unwrap(), 204);
    assert_eq!(counts(), [("upstream", "x25519mlkem768", 1)]);

    // The same for what is not an HTTP client.
    let groups: Vec<_> = outgoing_provider()
        .kx_groups
        .iter()
        .map(|g| g.name())
        .collect();
    assert_eq!(groups, [NamedGroup::X25519MLKEM768]);

    // It stays.
    set_outgoing(KeyExchange::RequirePostQuantum).unwrap();
    let in_force = KeyExchange::RequirePostQuantum;
    let change = set_outgoing(KeyExchange::PreferPostQuantum);
    assert_eq!(change, Err(OutgoingError::AlreadySet(in_force)));
    assert!(change
        .unwrap_err()
        .to_string()
        .contains("\"require_post_quantum\""));
}
