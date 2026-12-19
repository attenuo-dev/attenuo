//! TLS to Postgres over the workspace's `rustls` (ADR-0037 section 8): the server's chain is
//! verified against the configured CA and its name against the host the URL names, always;
//! there is no mode that skips either. A client certificate is sent when one is configured.
//!
//! `tokio-postgres` asks for TLS with `SSLRequest` and refuses a server that will not speak it
//! (`sslmode=require` on its side); this module only builds the `rustls` connection it then
//! runs. No channel binding is offered: SCRAM runs without it, over the verified channel.

use std::future::Future;
use std::io;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_postgres::tls::{ChannelBinding, MakeTlsConnect, TlsConnect};

use crate::error::AuditError;

/// Read `path` as PEM certificates, at least one.
fn certificates(path: &Path, what: &str) -> Result<Vec<CertificateDer<'static>>, AuditError> {
    let certs = CertificateDer::pem_file_iter(path)
        .and_then(|it| it.collect::<Result<Vec<_>, _>>())
        .map_err(|e| {
            AuditError::Storage(format!(
                "Postgres TLS: cannot read the {what} at {}: {e}",
                path.display()
            ))
        })?;
    if certs.is_empty() {
        return Err(AuditError::Storage(format!(
            "Postgres TLS: the {what} at {} holds no certificate",
            path.display()
        )));
    }
    Ok(certs)
}

/// The *ring* crypto provider the Postgres TLS client is built with.
///
/// rustls marks its constructor deprecated since 0.23.48 because *ring* has no post-quantum
/// key exchange. attenuo still builds rustls with the `ring` feature only, so this is the one
/// place in this crate that calls it.
#[allow(deprecated)]
pub(crate) fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// A `rustls` client configuration that trusts only the CA certificates in `ca_file` and,
/// with `client`, presents that certificate chain and key.
///
/// # Errors
///
/// [`AuditError::Storage`] when a file cannot be read or holds no usable certificate or key.
/// The error names the file, never its contents.
pub(crate) fn client_config(
    ca_file: &Path,
    client: Option<(&Path, &Path)>,
) -> Result<Arc<rustls::ClientConfig>, AuditError> {
    // The key first: read once, from a handle whose permissions were checked.
    let key_pem = client
        .map(|(_, key)| super::read_private(key, "client key"))
        .transpose()?;
    let mut roots = rustls::RootCertStore::empty();
    for cert in certificates(ca_file, "CA file")? {
        roots.add(cert).map_err(|e| {
            AuditError::Storage(format!(
                "Postgres TLS: a certificate in {} is not a usable CA: {e}",
                ca_file.display()
            ))
        })?;
    }
    let provider = Arc::new(ring_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| AuditError::Storage(format!("Postgres TLS: {e}")))?
        .with_root_certificates(roots);
    let config = match (client, key_pem) {
        (Some((cert, key)), Some(pem)) => {
            let chain = certificates(cert, "client certificate")?;
            let key = PrivateKeyDer::from_pem_slice(&pem).map_err(|_| {
                AuditError::Storage(format!(
                    "Postgres TLS: cannot read a private key from {}",
                    key.display()
                ))
            })?;
            builder
                .with_client_auth_cert(chain, key)
                .map_err(|e| AuditError::Storage(format!("Postgres TLS: client key: {e}")))?
        }
        _ => builder.with_no_client_auth(),
    };
    Ok(Arc::new(config))
}

/// Makes the TLS connection of each new Postgres connection.
#[derive(Clone)]
pub(crate) struct MakeRustls {
    config: Arc<rustls::ClientConfig>,
}

impl MakeRustls {
    pub(crate) fn new(config: Arc<rustls::ClientConfig>) -> Self {
        Self { config }
    }
}

impl<S> MakeTlsConnect<S> for MakeRustls
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Stream = RustlsStream<S>;
    type TlsConnect = RustlsConnect;
    type Error = io::Error;

    /// `tokio-postgres` calls this for every connection, TLS or not, with an empty `domain`
    /// when the URL gives no host name (a `hostaddr` alone). A name that does not parse is
    /// kept as the error and returned by [`TlsConnect::connect`], which runs only when TLS is
    /// negotiated: there is then no name to check the server's certificate against.
    fn make_tls_connect(&mut self, domain: &str) -> io::Result<RustlsConnect> {
        Ok(RustlsConnect {
            config: self.config.clone(),
            name: ServerName::try_from(domain.to_owned()).map_err(|_| {
                format!("`{domain}` is not a host name a server certificate can be checked against")
            }),
        })
    }
}

/// The TLS connection to one host.
pub(crate) struct RustlsConnect {
    config: Arc<rustls::ClientConfig>,
    /// The name the certificate must carry, or why there is none.
    name: Result<ServerName<'static>, String>,
}

impl<S> TlsConnect<S> for RustlsConnect
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Stream = RustlsStream<S>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<RustlsStream<S>>> + Send>>;

    fn connect(self, stream: S) -> Self::Future {
        let connector = tokio_rustls::TlsConnector::from(self.config);
        Box::pin(async move {
            let name = self
                .name
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            let tls = connector.connect(name, stream).await?;
            Ok(RustlsStream(Box::new(tls)))
        })
    }
}

/// A verified TLS stream to Postgres.
pub(crate) struct RustlsStream<S>(Box<tokio_rustls::client::TlsStream<S>>);

impl<S> tokio_postgres::tls::TlsStream for RustlsStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn channel_binding(&self) -> ChannelBinding {
        ChannelBinding::none()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for RustlsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for RustlsStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::AsyncReadExt;

    /// A host name a certificate cannot be checked against fails the TLS connection before
    /// anything is sent: no handshake with some other name.
    #[test]
    fn a_name_that_does_not_parse_fails_the_connection() {
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(ring_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        for name in ["", "not a host name", "bad_name!"] {
            let mut make = MakeRustls::new(Arc::new(config.clone()));
            let connect =
                MakeTlsConnect::<tokio::io::DuplexStream>::make_tls_connect(&mut make, name)
                    .expect("making the connector never fails");
            let (ours, mut theirs) = tokio::io::duplex(4096);
            rt.block_on(async {
                let out = tokio::time::timeout(Duration::from_secs(5), connect.connect(ours))
                    .await
                    .unwrap_or_else(|_| panic!("{name:?}: a handshake was started"));
                let Err(e) = out else {
                    panic!("{name:?}: connected")
                };
                assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{name:?}: {e}");
                assert!(e.to_string().contains("is not a host name"), "{e}");
                let mut sent = Vec::new();
                theirs.read_to_end(&mut sent).await.unwrap();
                assert!(sent.is_empty(), "{name:?}: sent {} bytes", sent.len());
            });
        }
    }
}
