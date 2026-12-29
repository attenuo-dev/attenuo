//! A process that requires a post-quantum key exchange opens no TLS connection to a Postgres
//! that does not know it. One test in this file: the choice is the process's, set once.
#![cfg(feature = "postgres")]

#[path = "common/without_bounds.rs"]
mod without_bounds;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::time::Duration;

use attenuo_audit::{Fence, PostgresConfig, PostgresLeaseStore, TlsSetting};
use attenuo_tls::{provider, set_outgoing, KeyExchange};
use rustls::crypto::aws_lc_rs::kx_group::{SECP256R1, SECP384R1, X25519};
use rustls::crypto::CryptoProvider;

/// Opens a store on a server that asks for TLS with `provider` and hangs up after the handshake:
/// what the handshake came to on the server's side.
fn handshake(provider: Arc<CryptoProvider>) -> Result<(), rustls::Error> {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let ca_file = dir.path().join("ca.pem");
    std::fs::write(&ca_file, cert.pem()).unwrap();
    let server = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut tcp, _) = listener.accept().unwrap();
        let mut request = [0u8; 8];
        tcp.read_exact(&mut request).unwrap();
        tcp.write_all(b"S").unwrap();
        let mut tls = rustls::ServerConnection::new(Arc::new(server)).unwrap();
        while tls.is_handshaking() {
            if let Err(e) = tls.complete_io(&mut tcp) {
                return Err(e.downcast::<rustls::Error>().unwrap());
            }
        }
        Ok(())
    });
    let mut config = PostgresConfig::new(format!(
        "host=localhost hostaddr=127.0.0.1 port={port} user=u dbname=d"
    ));
    config.tls = TlsSetting::VerifyFull {
        ca_file,
        client: None,
    };
    config.io_timeout = Duration::from_secs(10);
    let opened = PostgresLeaseStore::open(&config, &Fence::new());
    assert!(opened.is_err(), "the server hangs up");
    server.join().unwrap()
}

#[test]
fn an_older_postgres_is_refused_when_post_quantum_is_required() {
    set_outgoing(KeyExchange::RequirePostQuantum).unwrap();
    let older = CryptoProvider {
        kx_groups: vec![X25519, SECP256R1, SECP384R1],
        ..rustls::crypto::aws_lc_rs::default_provider()
    };
    assert_eq!(
        handshake(Arc::new(older)),
        Err(rustls::PeerIncompatible::NoKxGroupsInCommon.into())
    );
    assert_eq!(handshake(provider(KeyExchange::RequirePostQuantum)), Ok(()));
}
