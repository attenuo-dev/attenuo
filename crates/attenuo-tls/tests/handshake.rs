//! Real TLS 1.3 handshakes between `provider` and itself, and between it and peers that know
//! only the older groups.

use std::sync::Arc;

use attenuo_tls::{http_client_builder, provider, KeyExchange};
use rustls::crypto::aws_lc_rs::kx_group;
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{PrivateKeyDer, ServerName};
use rustls::NamedGroup;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// A self-signed certificate for `localhost`, and its key.
struct Identity {
    cert: rcgen::Certificate,
    key: rcgen::KeyPair,
}

impl Identity {
    fn new() -> Self {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        Self { cert, key }
    }

    fn server(&self, provider: Arc<CryptoProvider>) -> Arc<rustls::ServerConfig> {
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![self.cert.der().clone()],
                PrivateKeyDer::Pkcs8(self.key.serialize_der().into()),
            )
            .unwrap();
        Arc::new(config)
    }

    fn client(&self, provider: Arc<CryptoProvider>) -> Arc<rustls::ClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.cert.der().clone()).unwrap();
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Arc::new(config)
    }
}

/// A peer that knows only `groups`.
fn peer(groups: &[&'static dyn SupportedKxGroup]) -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: groups.to_vec(),
        ..rustls::crypto::aws_lc_rs::default_provider()
    })
}

/// One handshake in memory: the group both sides agreed on, or the server's error (none when
/// only the client failed).
async fn handshake(
    server: Arc<CryptoProvider>,
    client: Arc<CryptoProvider>,
) -> Result<NamedGroup, Option<Box<rustls::Error>>> {
    let id = Identity::new();
    let (a, b) = tokio::io::duplex(64 * 1024);
    let acceptor = tokio_rustls::TlsAcceptor::from(id.server(server));
    let connector = tokio_rustls::TlsConnector::from(id.client(client));
    let name = ServerName::try_from("localhost").unwrap();
    let (s, c) = tokio::join!(acceptor.accept(a), connector.connect(name, b));
    match (s, c) {
        (Ok(s), Ok(c)) => {
            let s = s
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .unwrap()
                .name();
            let c = c
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .unwrap()
                .name();
            assert_eq!(s, c);
            Ok(s)
        }
        (s, _) => Err(s
            .err()
            .and_then(|e| e.downcast::<rustls::Error>().ok())
            .map(Box::new)),
    }
}

use KeyExchange::{PreferPostQuantum, RequirePostQuantum};

#[tokio::test]
async fn attenuo_with_itself_is_post_quantum() {
    for server in [PreferPostQuantum, RequirePostQuantum] {
        for client in [PreferPostQuantum, RequirePostQuantum] {
            let group = handshake(provider(server), provider(client)).await;
            assert_eq!(group.unwrap(), NamedGroup::X25519MLKEM768);
        }
    }
}

/// A peer without the hybrid group connects as before when it is preferred, on either side,
/// and with either side refusing when it is required.
#[tokio::test]
async fn an_older_peer_connects_unless_post_quantum_is_required() {
    for (group, name) in [
        (kx_group::X25519, NamedGroup::X25519),
        (kx_group::SECP256R1, NamedGroup::secp256r1),
        (kx_group::SECP384R1, NamedGroup::secp384r1),
    ] {
        let prefer = || provider(PreferPostQuantum);
        let require = || provider(RequirePostQuantum);
        let old = || peer(&[group]);
        assert_eq!(handshake(prefer(), old()).await.unwrap(), name);
        assert_eq!(handshake(old(), prefer()).await.unwrap(), name);

        for (server, client) in [(require(), old()), (old(), require())] {
            let refused = handshake(server, client).await.unwrap_err().unwrap();
            let why = rustls::PeerIncompatible::NoKxGroupsInCommon;
            assert_eq!(*refused, rustls::Error::PeerIncompatible(why));
        }
    }
}

/// A client that knows the hybrid group and lists it last still gets it from a listener.
#[tokio::test]
async fn the_listener_prefers_the_hybrid_group_over_the_clients_order() {
    let last = peer(&[
        kx_group::SECP256R1,
        kx_group::X25519,
        kx_group::X25519MLKEM768,
    ]);
    let group = handshake(provider(PreferPostQuantum), last).await.unwrap();
    assert_eq!(group, NamedGroup::X25519MLKEM768);
}

/// The groups and their order are those of `rustls`. A newer `rustls` that orders or adds one
/// fails here, so that it is looked at.
#[test]
fn the_groups_are_those_of_rustls_in_its_order() {
    let names = |groups: &[&dyn SupportedKxGroup]| -> Vec<NamedGroup> {
        groups.iter().map(|g| g.name()).collect()
    };
    let ours = names(PreferPostQuantum.groups());
    assert_eq!(ours, names(rustls::crypto::aws_lc_rs::DEFAULT_KX_GROUPS));
}

/// With a peer that knows the older groups only, both sides choose P-384.
#[tokio::test]
async fn p384_comes_before_the_other_older_groups() {
    let old = || peer(&[kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1]);
    for (server, client) in [
        (provider(PreferPostQuantum), old()),
        (old(), provider(PreferPostQuantum)),
    ] {
        let group = handshake(server, client).await.unwrap();
        assert_eq!(group, NamedGroup::secp384r1);
    }
}

/// The HTTP client offers the hybrid group: it reaches a server that accepts nothing else.
#[tokio::test]
async fn the_http_client_is_post_quantum() {
    let id = Identity::new();
    let acceptor = tokio_rustls::TlsAcceptor::from(id.server(peer(&[kx_group::X25519MLKEM768])));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        let mut buf = [0u8; 4096];
        assert!(tls.read(&mut buf).await.unwrap() > 0);
        tls.write_all(b"HTTP/1.1 204 No Content\r\nconnection: close\r\n\r\n")
            .await
            .unwrap();
        tls.shutdown().await.unwrap();
    });
    let client = http_client_builder()
        .no_proxy()
        .tls_built_in_root_certs(false)
        .add_root_certificate(reqwest::Certificate::from_der(id.cert.der()).unwrap())
        .resolve("localhost", addr)
        .build()
        .unwrap();
    let url = format!("https://localhost:{}/", addr.port());
    let answer = client.get(url).send().await.unwrap();
    assert_eq!(answer.status(), 204);
    server.await.unwrap();
}

/// The first flight of the HTTP client carries a P-384 share beside the hybrid one, so an
/// older server answers it without asking for another. The hybrid one comes first: a server that
/// follows the client's order takes it.
#[tokio::test]
async fn the_first_flight_serves_an_older_server_too() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hello = tokio::spawn(async move {
        let (mut tcp, _): (TcpStream, _) = listener.accept().await.unwrap();
        let mut head = [0u8; 5];
        tcp.read_exact(&mut head).await.unwrap();
        let mut body = vec![0u8; usize::from(u16::from_be_bytes([head[3], head[4]]))];
        tcp.read_exact(&mut body).await.unwrap();
        body
    });
    let client = http_client_builder().no_proxy().build().unwrap();
    let _ = client.get(format!("https://{addr}/")).send().await;
    let hello = hello.await.unwrap();
    // A key share is the group, the length and the value: 0x11ec with 1,216 bytes, and 0x0018
    // with 97.
    let at = |entry: [u8; 4]| hello.windows(4).position(|w| w == entry);
    let hybrid = at([0x11, 0xec, 0x04, 0xc0]).expect("no X25519MLKEM768 share");
    let p384 = at([0x00, 0x18, 0x00, 0x61]).expect("no P-384 share");
    assert!(hybrid < p384);
}
