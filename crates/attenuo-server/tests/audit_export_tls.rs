//! `[[audit.export]]` over HTTPS to a collector whose certificate comes from a private CA made
//! in the test (ADR-0036): delivered with the sink's `ca_pem_path`, with the client
//! certificate the collector requires; refused without the CA, with another CA, for a
//! certificate that does not name the host, and without the client certificate. A refused
//! connection delivers nothing and the sink keeps retrying.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use attenuo_core::{Decision, DecisionRecord, RecordKind, ToolCall};
use attenuo_server::audit_export::config::{ExportFormat, ExportSinkConfig};
use attenuo_server::{AppState, Config};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use common::tls::{Ca, ClientCert};
use common::wait_for;

/// What the collector got: per request, whether the client showed a certificate, and the body.
type Received = Arc<Mutex<Vec<(bool, Vec<u8>)>>>;

/// An HTTPS collector on 127.0.0.1. It reads each request (headers, then `Content-Length`
/// bytes), keeps its body and whether the client showed a certificate, and answers 200.
struct TlsCollector {
    port: u16,
    got: Received,
    handshakes_failed: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for TlsCollector {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl TlsCollector {
    /// Serve a certificate for `names` issued by `server_ca`; with `client_ca`, require a
    /// client certificate that chains to it.
    async fn start(server_ca: &Ca, names: &[&str], client_ca: Option<&Ca>) -> Self {
        let provider = Arc::new(ring_provider());
        let (cert, key) = server_ca.leaf(names);
        let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap();
        let builder = match client_ca {
            None => builder.with_no_client_auth(),
            Some(ca) => {
                let mut roots = rustls::RootCertStore::empty();
                roots.add(ca.cert.der().clone()).unwrap();
                let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
                    Arc::new(roots),
                    provider,
                )
                .build()
                .unwrap();
                builder.with_client_cert_verifier(verifier)
            }
        };
        let config = builder
            .with_single_cert(
                vec![cert, server_ca.cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(key.into()),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let got: Received = Arc::default();
        let handshakes_failed = Arc::new(AtomicUsize::new(0));
        let (g, f) = (got.clone(), handshakes_failed.clone());
        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let (acceptor, g, f) = (acceptor.clone(), g.clone(), f.clone());
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        f.fetch_add(1, Ordering::SeqCst);
                        return;
                    };
                    let client_cert = tls.get_ref().1.peer_certificates().is_some();
                    let mut req = Vec::new();
                    let mut buf = [0u8; 8192];
                    let head_end = loop {
                        if let Some(i) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                            break i + 4;
                        }
                        match tls.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => req.extend_from_slice(&buf[..n]),
                        }
                    };
                    let head = String::from_utf8_lossy(&req[..head_end]).to_ascii_lowercase();
                    let len: usize = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse().ok())
                        .unwrap_or(0);
                    while req.len() < head_end + len {
                        match tls.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => req.extend_from_slice(&buf[..n]),
                        }
                    }
                    g.lock()
                        .unwrap()
                        .push((client_cert, req[head_end..head_end + len].to_vec()));
                    let _ = tls
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    let _ = tls.shutdown().await;
                });
            }
        });
        Self {
            port,
            got,
            handshakes_failed,
            task,
        }
    }

    fn url(&self) -> String {
        format!("https://127.0.0.1:{}/ingest", self.port)
    }

    fn lines(&self) -> usize {
        self.got
            .lock()
            .unwrap()
            .iter()
            .map(|(_, b)| std::str::from_utf8(b).unwrap().lines().count())
            .sum()
    }
}

fn record(i: usize) -> DecisionRecord {
    let call = ToolCall::new("attenuo", "admin.test", json!({ "i": i }));
    DecisionRecord {
        id: uuid::Uuid::new_v4(),
        at: time::OffsetDateTime::now_utc(),
        kind: RecordKind::Admin,
        chain_id: None,
        decision: Decision::Allow,
        reason: "admin_action".into(),
        originating_subject: "urn:attenuo:admin".into(),
        agents: Vec::new(),
        chain_depth: 0,
        chain_digest: attenuo_core::digest::sha256_json(&Value::Null),
        leases: Vec::new(),
        server: "attenuo".into(),
        tool: call.tool.clone(),
        arguments_digest: call.arguments_digest(),
        session_id: None,
        policy_ids: Vec::new(),
        policy_source: None,
        dpop_bound: false,
        cert_bound: false,
        decision_id: None,
        result: None,
        labels: None,
        approval: None,
        budget: None,
        usage: None,
        search: None,
        id_jag_ceiling: None,
        upstream_credential: None,
        single_writer: None,
        tenant: None,
        tenancy: None,
        access: None,
        encryption: None,
    }
}

fn secret_file(dir: &tempfile::TempDir, name: &str, text: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let p = dir.path().join(name);
    std::fs::write(&p, text).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    p
}

/// A sink to `url`, trusting `ca` when given and showing `client` when given; a server
/// started on it with three records appended.
fn start(
    dir: &tempfile::TempDir,
    url: String,
    ca: Option<&Ca>,
    client: Option<&ClientCert>,
) -> Arc<AppState> {
    let mut s = ExportSinkConfig::new("siem", ExportFormat::Webhook, url);
    s.poll_interval_ms = 10;
    s.initial_backoff_ms = 5;
    s.max_backoff_seconds = 1;
    s.ca_pem_path = ca.map(|c| c.write(dir.path(), "siem-ca.pem"));
    if let Some(c) = client {
        s.client_cert_pem_path = Some(secret_file(dir, "client.crt", &c.cert_pem));
        s.client_key_pem_path = Some(secret_file(dir, "client.key", &c.key_pem));
    }
    let mut cfg = Config::default();
    cfg.audit.sqlite_path = dir
        .path()
        .join("audit.sqlite")
        .to_string_lossy()
        .into_owned();
    cfg.audit.export = vec![s];
    let (_router, state) = attenuo_server::build(&cfg).unwrap();
    for i in 0..3 {
        state.unscoped_audit().append(record(i)).unwrap();
    }
    state
}

fn last_error(state: &AppState) -> String {
    state
        .tenants()
        .default_tenant()
        .audit_export
        .as_ref()
        .unwrap()
        .status()[0]
        .last_error
        .clone()
        .unwrap_or_default()
}

/// The collector requires a client certificate from its own CA; the sink trusts the
/// collector's private CA and shows that certificate: every record arrives, over a
/// connection that carried the client certificate.
#[tokio::test]
async fn a_private_ca_and_a_client_certificate_reach_the_collector() {
    let server_ca = Ca::new("siem server CA");
    let client_ca = Ca::new("siem client CA");
    let client = client_ca.client(|_| {});
    let collector = TlsCollector::start(&server_ca, &["127.0.0.1"], Some(&client_ca)).await;
    let dir = tempfile::tempdir().unwrap();
    let state = start(&dir, collector.url(), Some(&server_ca), Some(&client));
    let head = state.unscoped_audit().export_head().unwrap();
    wait_for(|| collector.lines() as u64 >= head).await;
    assert!(collector.got.lock().unwrap().iter().all(|(cert, _)| *cert));
    assert_eq!(collector.handshakes_failed.load(Ordering::SeqCst), 0);
}

/// Each way the connection must not be made: nothing arrives, the sink retries, and its
/// error names the TLS cause.
#[tokio::test]
async fn the_collector_is_refused_without_its_ca_with_another_ca_or_another_name() {
    let server_ca = Ca::new("siem server CA");
    let other_ca = Ca::new("another CA");
    let client_ca = Ca::new("siem client CA");
    struct Case<'a> {
        what: &'a str,
        names: &'a [&'a str],
        trust: Option<&'a Ca>,
        require_client: bool,
        error: &'a str,
    }
    let cases = [
        Case {
            what: "no ca_pem_path (a private CA is not a web PKI root)",
            names: &["127.0.0.1"],
            trust: None,
            require_client: false,
            error: "certificate",
        },
        Case {
            what: "another CA",
            names: &["127.0.0.1"],
            trust: Some(&other_ca),
            require_client: false,
            error: "certificate",
        },
        Case {
            what: "a certificate for another name",
            names: &["siem.example"],
            trust: Some(&server_ca),
            require_client: false,
            error: "certificate",
        },
        Case {
            what: "no client certificate where one is required",
            names: &["127.0.0.1"],
            trust: Some(&server_ca),
            require_client: true,
            error: "request failed",
        },
    ];
    for case in cases {
        let collector = TlsCollector::start(
            &server_ca,
            case.names,
            case.require_client.then_some(&client_ca),
        )
        .await;
        let dir = tempfile::tempdir().unwrap();
        let state = start(&dir, collector.url(), case.trust, None);
        let s = state.clone();
        wait_for(move || {
            s.tenants()
                .default_tenant()
                .audit_export
                .as_ref()
                .unwrap()
                .status()[0]
                .consecutive_failures
                >= 2
        })
        .await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(collector.lines(), 0, "{}: nothing is delivered", case.what);
        let e = last_error(&state);
        assert!(e.contains(case.error), "{}: {e}", case.what);
    }
}

/// The *ring* crypto provider, as the server builds its TLS with. rustls deprecates the
/// constructor (no post-quantum key exchange); attenuo builds rustls with `ring` only.
#[allow(deprecated)]
fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}
