//! `[admin_ui.tls]`: the console listener over TLS, through [`attenuo_server::run`], the code
//! `serve` runs, with certificates made at run time.
//!
//! Covers: the console answers over TLS with the security headers on every answer; a plain
//! HTTP request to it gets no answer, and the console router served without TLS answers 500;
//! `POST /admin/tls/reload` swaps the console certificate (alone, and together with
//! `[server.tls]`), and a refused console file leaves every certificate as it was; the
//! answer without `[admin_ui.tls]` keeps its shape; start is refused on files that cannot be
//! used. The console without `[admin_ui.tls]` is covered by `tests/admin_ui.rs`.

// Configs are built field by field, as in the other server tests.
#![allow(clippy::field_reassign_with_default)]

mod common;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use attenuo_server::admin_ui::{CSP, SECURITY_HEADERS};
use attenuo_server::config::{ClientCertificates, ServerTlsSection};
use attenuo_server::Config;
use common::tls::{pem, Ca};
use common::Running;
use reqwest::header::HeaderMap;
use reqwest::{redirect, StatusCode};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::CertificateDer;
use serde_json::{json, Value};
use sha2::Digest;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const TOOL: &str = "admin.tls.reload";

/// The admin bearer, made at run time.
fn admin_token() -> String {
    format!("console-tls-test-{}", "a".repeat(40))
}

/// Write a certificate for `127.0.0.1` issued by `ca` (with the CA after it) and its key into
/// `dir` as `name.crt` and `name.key` (mode 0600). Returns the two paths.
fn write_files(ca: &Ca, dir: &Path, name: &str) -> (PathBuf, PathBuf) {
    let (cert, key) = ca.leaf(&["127.0.0.1"]);
    let cert_path = dir.join(format!("{name}.crt"));
    let key_path = dir.join(format!("{name}.key"));
    let ca_pem = std::fs::read_to_string(ca.write(dir, "ca.pem")).unwrap();
    std::fs::write(&cert_path, format!("{}{ca_pem}", pem("CERTIFICATE", &cert))).unwrap();
    write_key(&key_path, &pem("PRIVATE KEY", &key));
    (cert_path, key_path)
}

fn write_key(path: &Path, text: &str) {
    std::fs::write(path, text).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

/// The first certificate of a PEM file.
fn file_leaf(path: &Path) -> CertificateDer<'static> {
    let pem = std::fs::read(path).unwrap();
    CertificateDer::pem_slice_iter(&pem)
        .next()
        .unwrap()
        .unwrap()
}

/// The digest of `args` as the audit record of a reload carries it.
fn digest(args: Value) -> String {
    attenuo_core::ToolCall::new("attenuo", TOOL, args).arguments_digest()
}

fn sha256_der(der: &CertificateDer<'_>) -> String {
    hex::encode(sha2::Sha256::digest(der.as_ref()))
}

fn section(cert: PathBuf, key: PathBuf) -> ServerTlsSection {
    ServerTlsSection {
        cert_pem_path: cert,
        key_pem_path: key,
        client_certificates: ClientCertificates::Off,
        key_exchange: Default::default(),
    }
}

/// A config with the console on (writes allowed, so the reload is on its listener too) and
/// `[admin_ui.tls]` from `console` (`ca`'s files in `dir/console.*`).
fn console_config(dir: &Path, ca: &Ca) -> Config {
    let mut cfg = Config::default();
    cfg.audit.sqlite_path = dir.join("audit.sqlite").to_string_lossy().into_owned();
    cfg.admin.token = Some(admin_token());
    cfg.admin_ui.enabled = true;
    cfg.admin_ui.allow_write = true;
    cfg.admin_ui.listen = common::free_port();
    let (cert, key) = write_files(ca, dir, "console");
    cfg.admin_ui.tls = Some(section(cert, key));
    cfg
}

/// A server run as `serve` runs one, with the console over TLS and, with `main_tls`, the main
/// listener over TLS too (its files in `dir/main.*`).
struct Server {
    dir: tempfile::TempDir,
    ca: Ca,
    console: SocketAddr,
    main_tls: bool,
    running: Running,
    state: Arc<attenuo_server::AppState>,
}

impl Server {
    async fn start(main_tls: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let ca = Ca::new("console-tls test CA");
        let mut cfg = console_config(dir.path(), &ca);
        if main_tls {
            let (cert, key) = write_files(&ca, dir.path(), "main");
            cfg.server.public_url = Some("https://localhost:8443".into());
            cfg.server.tls = Some(section(cert, key));
        }
        let console = cfg.admin_ui.listen;
        let (router, state) = attenuo_server::build(&cfg).unwrap();
        let running = Running::start(cfg, state.clone(), router).await;
        // `run` binds the console listener before it serves; poll until it accepts.
        let end = Instant::now() + Duration::from_secs(20);
        while tokio::net::TcpStream::connect(console).await.is_err() {
            assert!(Instant::now() < end, "the console listener never bound");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Self {
            dir,
            ca,
            console,
            main_tls,
            running,
            state,
        }
    }

    async fn stop(self) {
        self.running.stop(self.state).await;
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// `https://{console}{path}`.
    fn console_url(&self, path: &str) -> String {
        format!("https://{}{path}", self.console)
    }

    /// A client that trusts the test CA only and follows no redirect.
    fn client(&self) -> reqwest::Client {
        reqwest::Client::builder()
            .tls_built_in_root_certs(false)
            .add_root_certificate(self.ca.reqwest_root())
            .redirect(redirect::Policy::none())
            .build()
            .unwrap()
    }

    /// The first certificate `addr` sends on a new TLS connection.
    async fn served_leaf(&self, addr: SocketAddr) -> CertificateDer<'static> {
        let config = self
            .ca
            .rustls_client(&[&rustls::version::TLS13], &[b"http/1.1"]);
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let name = rustls::pki_types::ServerName::try_from("127.0.0.1").unwrap();
        let stream = connector.connect(name, tcp).await.unwrap();
        stream.get_ref().1.peer_certificates().unwrap()[0]
            .clone()
            .into_owned()
    }

    /// `POST /admin/tls/reload` on the console listener itself.
    async fn reload(&self) -> (StatusCode, Value) {
        let resp = self
            .client()
            .post(self.console_url("/admin/tls/reload"))
            .bearer_auth(admin_token())
            .header("content-type", "application/json")
            .body("{}")
            .send()
            .await
            .unwrap();
        let status = resp.status();
        assert_security_headers(resp.headers());
        (status, resp.json().await.unwrap_or(Value::Null))
    }

    /// The audit records of `admin.tls.reload`, oldest first, read over the console.
    async fn reload_records(&self) -> Vec<Value> {
        let v: Value = self
            .client()
            .get(self.console_url("/admin/audit?from=1&limit=1000"))
            .bearer_auth(admin_token())
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        v["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["record"].clone())
            .filter(|r| r["tool"] == TOOL)
            .collect()
    }
}

fn assert_security_headers(h: &HeaderMap) {
    for (name, value) in SECURITY_HEADERS {
        assert_eq!(
            h.get(*name).and_then(|v| v.to_str().ok()),
            Some(*value),
            "{name}"
        );
    }
    assert_eq!(h["content-security-policy"], CSP);
}

/// Over TLS the console serves its page, assets, redirects, 304s, 401s, 404s and admin
/// answers, each with every security header. Kills: serving the console listener in plain
/// HTTP when `[admin_ui.tls]` is set (every request here fails its handshake).
#[tokio::test]
async fn the_console_over_tls_answers_with_the_security_headers_on_every_answer() {
    let s = Server::start(false).await;
    let client = s.client();
    let index = client
        .get(s.console_url("/admin/ui/"))
        .send()
        .await
        .unwrap();
    assert_eq!(index.status(), StatusCode::OK);
    assert_security_headers(index.headers());
    let etag = index.headers()["etag"].clone();
    assert!(index.text().await.unwrap().contains("<html"));

    let token = admin_token();
    let requests = [
        (
            client.get(s.console_url("/admin/ui/app.js")),
            StatusCode::OK,
        ),
        (client.get(s.console_url("/favicon.svg")), StatusCode::OK),
        (
            client
                .get(s.console_url("/admin/ui/"))
                .header("if-none-match", etag),
            StatusCode::NOT_MODIFIED,
        ),
        (client.get(s.console_url("/")), StatusCode::SEE_OTHER),
        (
            client.get(s.console_url("/admin/whoami")),
            StatusCode::UNAUTHORIZED,
        ),
        (
            client
                .get(s.console_url("/admin/whoami"))
                .bearer_auth(&token),
            StatusCode::OK,
        ),
        (
            client.get(s.console_url("/no/such/path")),
            StatusCode::NOT_FOUND,
        ),
        (
            client
                .get(s.console_url("/admin/root-token"))
                .bearer_auth(&token),
            StatusCode::NOT_FOUND,
        ),
    ];
    for (req, status) in requests {
        let r = req.send().await.unwrap();
        assert_eq!(r.status(), status, "{}", r.url());
        assert_security_headers(r.headers());
    }
    // A reload over TLS carries them too (checked in `reload`).
    let (status, _) = s.reload().await;
    assert_eq!(status, StatusCode::OK);
    // The certificate served is the one of `[admin_ui.tls]`.
    assert_eq!(
        s.served_leaf(s.console).await,
        file_leaf(&s.path("console.crt"))
    );
    s.stop().await;
}

/// A plain HTTP request to the TLS console gets no HTTP answer: the handshake fails and the
/// connection closes. The console router served by something that speaks no TLS answers 500
/// to every request, with the security headers. Kills: serving the console listener in plain
/// HTTP when `[admin_ui.tls]` is set.
#[tokio::test]
async fn plain_http_to_the_tls_console_is_refused() {
    let s = Server::start(false).await;
    let mut tcp = tokio::net::TcpStream::connect(s.console).await.unwrap();
    tcp.write_all(b"GET /admin/ui/ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    // The server closes the connection; a reset counts as closed too.
    let read = tokio::time::timeout(Duration::from_secs(10), tcp.read_to_end(&mut buf)).await;
    assert!(read.is_ok(), "the plain connection was not closed");
    let text = String::from_utf8_lossy(&buf);
    assert!(!text.contains("HTTP/1."), "{text}");
    assert!(!text.contains("<html"), "{text}");
    let plain = reqwest::Client::new()
        .get(format!("http://{}/admin/ui/", s.console))
        .send()
        .await;
    assert!(plain.is_err(), "{plain:?}");
    // Counted as failed handshakes (the count may land just after the connection closes).
    let failures = "attenuo_tls_handshake_failures_total{reason=\"protocol\"} ";
    common::wait_for(|| {
        s.state.metrics.render().lines().any(|l| {
            l.strip_prefix(failures)
                .and_then(|v| v.parse::<u64>().ok())
                .is_some_and(|n| n >= 2)
        })
    })
    .await;

    // The router itself, served in plain HTTP outside `run`: 500, never the console.
    let dir = tempfile::tempdir().unwrap();
    let cfg = console_config(dir.path(), &s.ca);
    let (_, state) = attenuo_server::build(&cfg).unwrap();
    let spawned =
        attenuo_proxy::testing::spawn_router(attenuo_server::admin_ui::router(state, &cfg))
            .await
            .unwrap();
    for path in ["/admin/ui/", "/admin/whoami", "/"] {
        let r = reqwest::Client::new()
            .get(spawned.url(path))
            .bearer_auth(admin_token())
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::INTERNAL_SERVER_ERROR, "{path}");
        assert_security_headers(r.headers());
        assert!(r.text().await.unwrap().is_empty(), "{path}");
    }
    s.stop().await;
}

/// With `[admin_ui.tls]` only, a reload puts a renewed console certificate in force for new
/// connections, answers it under `admin_ui` (no top-level certificate members: there is no
/// `[server.tls]`), and records it. Kills: leaving the console out of the reload.
#[tokio::test]
async fn a_reload_swaps_the_console_certificate() {
    let s = Server::start(false).await;
    let old = s.served_leaf(s.console).await;
    assert_eq!(old, file_leaf(&s.path("console.crt")));
    write_files(&s.ca, s.dir.path(), "console");
    let new = file_leaf(&s.path("console.crt"));
    assert_ne!(old, new);
    let (status, body) = s.reload().await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let console = &body["admin_ui"];
    assert_eq!(console["changed"], true, "{body}");
    assert_eq!(console["certificate_sha256"], sha256_der(&new));
    assert_eq!(console["previous_certificate_sha256"], sha256_der(&old));
    assert_eq!(console["chain_length"], 2);
    assert!(console["not_after"].as_str().unwrap().ends_with('Z'));
    let keys: Vec<&str> = body
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(keys, ["admin_ui", "audit_id"], "{body}");
    assert_eq!(s.served_leaf(s.console).await, new);

    // Audited as allow, with the console's paths and digests under `admin_ui` in the digested
    // arguments.
    let records = s.reload_records().await;
    let last = records.last().unwrap();
    assert_eq!(last["decision"], "allow", "{last}");
    assert_eq!(last["reason"], "admin_action", "{last}");
    let mut member = console.clone();
    member["cert_pem_path"] = json!(s.path("console.crt"));
    member["key_pem_path"] = json!(s.path("console.key"));
    assert_eq!(
        last["arguments_digest"],
        digest(json!({ "admin_ui": member })),
        "{last}"
    );
    s.stop().await;
}

/// With both sections, one reload swaps both certificates; when the console's new files are
/// refused, neither changes (the main listener's renewed files are not put in force either),
/// the refusal names `[admin_ui.tls]`, and it is audited as a deny. Kills: leaving the console
/// out of the reload (the refusal would not happen, and the main certificate would swap).
#[tokio::test]
async fn a_bad_console_certificate_leaves_every_old_certificate_serving() {
    let s = Server::start(true).await;
    assert!(s.main_tls);
    let main_addr = s.running.addr();
    let old_main = s.served_leaf(main_addr).await;
    let old_console = s.served_leaf(s.console).await;
    assert_ne!(old_main, old_console);

    // Main renewed, console given a key of another certificate.
    write_files(&s.ca, s.dir.path(), "main");
    let (_, other_key) = s.ca.leaf(&["127.0.0.1"]);
    write_key(&s.path("console.key"), &pem("PRIVATE KEY", &other_key));
    let (status, body) = s.reload().await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["error"], "tls_key_mismatch", "{body}");
    let detail = body["detail"].as_str().unwrap_or_default();
    assert!(
        detail.starts_with("[admin_ui.tls] cert_pem_path and key_pem_path: "),
        "{body}"
    );
    assert!(
        !detail.contains(&s.dir.path().display().to_string()),
        "{body}"
    );
    assert_eq!(s.served_leaf(main_addr).await, old_main);
    assert_eq!(s.served_leaf(s.console).await, old_console);
    // Audited as a deny that names the refused section, with both sections' paths.
    let records = s.reload_records().await;
    let last = records.last().unwrap();
    assert_eq!(last["decision"], "deny", "{last}");
    assert_eq!(last["reason"], "tls_key_mismatch", "{last}");
    assert_eq!(
        last["arguments_digest"],
        digest(json!({
            "cert_pem_path": s.path("main.crt"),
            "key_pem_path": s.path("main.key"),
            "previous_certificate_sha256": sha256_der(&old_main),
            "refused_section": "[admin_ui.tls]",
            "admin_ui": {
                "cert_pem_path": s.path("console.crt"),
                "key_pem_path": s.path("console.key"),
                "previous_certificate_sha256": sha256_der(&old_console),
            },
        })),
        "{last}"
    );

    // Fixed: both swap in one reload, one record.
    write_files(&s.ca, s.dir.path(), "console");
    let (new_main, new_console) = (
        file_leaf(&s.path("main.crt")),
        file_leaf(&s.path("console.crt")),
    );
    let (status, body) = s.reload().await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["certificate_sha256"], sha256_der(&new_main));
    assert_eq!(
        body["admin_ui"]["certificate_sha256"],
        sha256_der(&new_console)
    );
    assert_eq!(s.served_leaf(main_addr).await, new_main);
    assert_eq!(s.served_leaf(s.console).await, new_console);
    let after = s.reload_records().await;
    assert_eq!(after.len(), records.len() + 1);
    s.stop().await;
}

/// Without `[admin_ui.tls]` the reload answer has exactly the members it had before the
/// console could speak TLS, and the console listener speaks plain HTTP.
#[tokio::test]
async fn without_console_tls_the_reload_answer_keeps_its_shape() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Ca::new("console-tls shape CA");
    let mut cfg = console_config(dir.path(), &ca);
    cfg.admin_ui.tls = None;
    let (cert, key) = write_files(&ca, dir.path(), "main");
    cfg.server.public_url = Some("https://localhost:8443".into());
    cfg.server.tls = Some(section(cert, key));
    let console = cfg.admin_ui.listen;
    let (router, state) = attenuo_server::build(&cfg).unwrap();
    let running = Running::start(cfg, state.clone(), router).await;
    let end = Instant::now() + Duration::from_secs(20);
    let page = loop {
        if let Ok(r) = reqwest::get(format!("http://{console}/admin/ui/")).await {
            break r;
        }
        assert!(Instant::now() < end, "the console listener never answered");
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert_eq!(page.status(), StatusCode::OK);
    assert_security_headers(page.headers());
    let resp = reqwest::Client::new()
        .post(format!("http://{console}/admin/tls/reload"))
        .bearer_auth(admin_token())
        .header("content-type", "application/json")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    let mut keys: Vec<&str> = body
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "audit_id",
            "certificate_sha256",
            "chain_length",
            "changed",
            "not_after",
            "not_before",
            "previous_certificate_sha256",
        ],
        "{body}"
    );
    running.stop(state).await;
}

/// Start is refused, with a message that names `[admin_ui.tls]`, the setting and the path, on
/// a key of another certificate, a missing file, a key file open to others, and a client
/// certificate setting; a file that cannot be used is not looked at while the console is off.
#[tokio::test]
async fn start_is_refused_on_a_bad_console_certificate_or_key() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Ca::new("console-tls start CA");
    let cfg = console_config(dir.path(), &ca);
    let tls = cfg.admin_ui.tls.clone().unwrap();
    // Each start on a database of its own: a state that is built holds its database.
    let n = std::sync::atomic::AtomicUsize::new(0);
    let fresh = |c: &mut Config| {
        let i = n.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        c.audit.sqlite_path = dir
            .path()
            .join(format!("audit-{i}.sqlite"))
            .to_string_lossy()
            .into_owned();
    };
    let refused = |edit: &dyn Fn(&mut Config)| {
        let mut c = cfg.clone();
        fresh(&mut c);
        edit(&mut c);
        format!(
            "{:#}",
            attenuo_server::build(&c)
                .err()
                .expect("start must be refused")
        )
    };

    let (_, other_key) = ca.leaf(&["127.0.0.1"]);
    let other = dir.path().join("other.key");
    write_key(&other, &pem("PRIVATE KEY", &other_key));
    let err = refused(&|c| c.admin_ui.tls.as_mut().unwrap().key_pem_path = other.clone());
    assert!(err.starts_with("[admin_ui.tls] cert_pem_path "), "{err}");
    assert!(
        err.contains("does not belong to the first certificate"),
        "{err}"
    );

    let missing = dir.path().join("missing.crt");
    let err = refused(&|c| c.admin_ui.tls.as_mut().unwrap().cert_pem_path = missing.clone());
    assert!(
        err.starts_with(&format!(
            "[admin_ui.tls] cert_pem_path {}",
            missing.display()
        )),
        "{err}"
    );
    assert!(err.contains("cannot read"), "{err}");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let open = dir.path().join("open.key");
        std::fs::copy(&tls.key_pem_path, &open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = refused(&|c| c.admin_ui.tls.as_mut().unwrap().key_pem_path = open.clone());
        assert!(err.starts_with("[admin_ui.tls] key_pem_path "), "{err}");
        assert!(err.contains("gives others access"), "{err}");
    }

    let err = refused(&|c| {
        c.admin_ui.tls.as_mut().unwrap().client_certificates = ClientCertificates::Optional;
    });
    assert!(
        err.contains("[admin_ui.tls] client_certificates = \"optional\" is not supported"),
        "{err}"
    );

    // The good files start; with the console off, its files are not read.
    let mut good = cfg.clone();
    fresh(&mut good);
    let _ = attenuo_server::build(&good).unwrap();
    let mut off = cfg.clone();
    fresh(&mut off);
    off.admin_ui.enabled = false;
    off.admin_ui.tls.as_mut().unwrap().cert_pem_path = missing;
    let _ = attenuo_server::build(&off).unwrap();
}
