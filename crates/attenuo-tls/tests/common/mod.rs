//! What the handshake tests share. A test file uses only some of it, hence the `dead_code`.
#![allow(dead_code)]

use std::net::SocketAddr;
use std::sync::Arc;

use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::PrivateKeyDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// A self-signed certificate for `localhost`, and its key.
pub struct Identity {
    pub cert: rcgen::Certificate,
    key: rcgen::KeyPair,
}

impl Identity {
    pub fn new() -> Self {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        Self { cert, key }
    }

    pub fn server(&self, provider: Arc<CryptoProvider>) -> Arc<rustls::ServerConfig> {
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

    pub fn client(&self, provider: Arc<CryptoProvider>) -> Arc<rustls::ClientConfig> {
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
pub fn peer(groups: &[&'static dyn SupportedKxGroup]) -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: groups.to_vec(),
        ..rustls::crypto::aws_lc_rs::default_provider()
    })
}

/// A TLS server for `id` that knows only `groups` and answers every request with 204, in TLS
/// 1.2 when `tls12`.
pub async fn serve(
    id: &Identity,
    groups: &[&'static dyn SupportedKxGroup],
    tls12: bool,
) -> SocketAddr {
    let mut config = (*id.server(peer(groups))).clone();
    if tls12 {
        config = rustls::ServerConfig::builder_with_provider(peer(groups))
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![id.cert.der().clone()],
                PrivateKeyDer::Pkcs8(id.key.serialize_der().into()),
            )
            .unwrap();
    }
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let Ok(mut tls) = acceptor.accept(tcp).await else {
                continue;
            };
            let mut buf = [0u8; 4096];
            let _ = tls.read(&mut buf).await;
            let _ = tls
                .write_all(b"HTTP/1.1 204 No Content\r\nconnection: close\r\n\r\n")
                .await;
            let _ = tls.shutdown().await;
        }
    });
    addr
}

/// An HTTP client for `peer` that trusts `id`, and `None` for no certificate at all.
pub fn http(peer: attenuo_tls::Peer, id: Option<&Identity>, addr: SocketAddr) -> reqwest::Client {
    let mut builder = attenuo_tls::http_client_builder(peer)
        .no_proxy()
        .tls_built_in_root_certs(false)
        .resolve("localhost", addr);
    if let Some(id) = id {
        let root = reqwest::Certificate::from_der(id.cert.der()).unwrap();
        builder = builder.add_root_certificate(root);
    }
    builder.build().unwrap()
}

/// `GET /` of the server at `addr`.
pub async fn get(client: &reqwest::Client, addr: SocketAddr) -> reqwest::Result<u16> {
    let url = format!("https://localhost:{}/", addr.port());
    Ok(client.get(url).send().await?.status().as_u16())
}

/// The counts of this process's connections that are not 0.
pub fn counts() -> Vec<(&'static str, &'static str, u64)> {
    attenuo_tls::outgoing_key_exchanges()
        .filter(|(_, _, n)| *n > 0)
        .collect()
}
