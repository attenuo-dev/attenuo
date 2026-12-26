//! SPIFFE X.509 bundles as the CAs of `tls_client_auth` (ADR-0028):
//! `tls_client_spiffe_bundle_url` on `[[agents]]` and `[[peps]]` entries. Real sockets through
//! [`attenuo_server::run`], with the native TLS listener, the forwarding listener of ADR-0021,
//! an HTTPS bundle endpoint, and a manual clock for the refresh and the maximum age.
//!
//! Covers: an X.509-SVID accepted at hop 0 and at an exchange, from the handshake and from a
//! trusted proxy, with the record's `spiffe_bundle` member in its digest; the one answer for
//! another trust domain, another SPIFFE ID, two URI names, a certificate of another entry's
//! bundle, a self-signed certificate with the right ID; a bundle with a non-CA root, a
//! malformed and an oversized bundle; the endpoint down before the first fetch and after a good
//! fetch (until the maximum age, then refused); a root rotation with no reload (the new root at
//! once, the removed root within the refresh time); the fetch bounds under hostile anonymous
//! traffic; certificate-bound tokens; an agents reload on an open connection; a PEP; the metrics;
//! and the start refusals. With the `https_spiffe` endpoint profile (ADR-0034): an endpoint that
//! presents an X.509-SVID checked against the bootstrap bundle, the state file, a rotation
//! with no reload, an endpoint with another SPIFFE ID, and the start refusals.

// Configs are built field by field, as in the other server tests.
#![allow(clippy::field_reassign_with_default)]

mod common;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use attenuo_core::ManualClock;
use attenuo_policy::{ArgType, ToolAttrs};
use attenuo_proxy::testing::{spawn_router, FakeMcpServer, Spawned};
use attenuo_proxy::UpstreamConfig;
use attenuo_server::{AppState, Config};
use attenuo_token::DpopKey;
use axum::routing::get;
use axum::{Json, Router};
use base64::Engine as _;
use common::tls::{Ca, ClientCert, TlsKeyServer};
use common::{free_port, sha256_hex, Running};
use reqwest::{Method, StatusCode};
use serde_json::{json, Value};
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const ADMIN: &str = "spiffe-test-admin-token-0123456789abcdef";
const ISSUER: &str = "https://attenuo.test";
const PUBLIC_URL: &str = "https://localhost:8443";
const IDP: &str = "https://idp.test";
const CLIENT_AUD: &str = "attenuo-client";
const EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const JWT: &str = "urn:ietf:params:oauth:token-type:jwt";
const ID_TOKEN: &str = "urn:ietf:params:oauth:token-type:id_token";
const FAILED: &str = "client_authentication_failed";

const CODER: &str = "spiffe://example.org/ns/agents/sa/coder";
const REVIEWER: &str = "spiffe://example.org/ns/agents/sa/reviewer";
const STRANGER: &str = "spiffe://other.org/ns/agents/sa/stranger";
const GATEWAY: &str = "spiffe://example.org/ns/peps/sa/gateway";
/// The SPIFFE ID of the bundle endpoint's X.509-SVID in the `https_spiffe` tests.
const ENDPOINT: &str = "spiffe://example.org/spire/server";

const POLICY: &str = r#"
@id("allow")
permit(principal, action, resource);
"#;

/// A fake IdP with one Ed25519 key, at `/jwks`.
struct Idp {
    key: DpopKey,
    server: Spawned,
}

impl Idp {
    async fn start() -> Self {
        let key = DpopKey::generate().unwrap();
        let mut jwk = key.public_jwk().clone();
        jwk["kid"] = "idp-1".into();
        jwk["alg"] = "EdDSA".into();
        let set = json!({ "keys": [jwk] });
        let app = Router::new().route(
            "/jwks",
            get(move || {
                let d = set.clone();
                async move { Json(d) }
            }),
        );
        Self {
            key,
            server: spawn_router(app).await.unwrap(),
        }
    }

    fn id_token(&self, sub: &str, now: OffsetDateTime) -> String {
        let t = now.unix_timestamp();
        self.key.sign_jws(
            &json!({"alg": "EdDSA", "kid": "idp-1", "typ": "JWT"}),
            &json!({"iss": IDP, "aud": CLIENT_AUD, "sub": sub, "iat": t, "exp": t + 300,
                    "jti": uuid::Uuid::new_v4().to_string()}),
        )
    }
}

/// The bundle document of `roots`, with `extra` members.
fn bundle(roots: &[&Ca], extra: Value) -> Value {
    let mut keys: Vec<Value> = roots
        .iter()
        .map(|r| {
            json!({"use": "x509-svid", "kty": "EC", "crv": "P-256",
                   "x5c": [base64::engine::general_purpose::STANDARD.encode(r.cert.der())]})
        })
        .collect();
    // A JWT-SVID key, as a real bundle has: skipped.
    keys.push(
        json!({"use": "jwt-svid", "kty": "OKP", "crv": "Ed25519", "kid": "jwt-1",
                     "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}),
    );
    let mut doc = json!({ "keys": keys });
    for (k, v) in extra.as_object().cloned().unwrap_or_default() {
        doc[k] = v;
    }
    doc
}

/// An X.509-SVID `ca` issues for these URI names.
fn svid(ca: &Ca, uris: &[&str]) -> ClientCert {
    ca.client(|p| {
        p.subject_alt_names = uris
            .iter()
            .map(|u| rcgen::SanType::URI((*u).try_into().unwrap()))
            .collect();
    })
}

/// What a test changes in the config.
#[derive(Clone, Default)]
struct Opts {
    /// `[token] tls_client_certificate_bound_access_tokens`.
    bound: bool,
    /// The path `coder` and `reviewer` fetch their bundle from (default `/bundle`).
    path: Option<&'static str>,
    /// The SPIFFE ID of `coder` (default [`CODER`]).
    coder_id: Option<&'static str>,
    /// More sections, as TOML.
    extra: String,
    /// The `https_spiffe` profile (ADR-0034) for `coder`, `reviewer` and `gateway`: the
    /// endpoint presents an X.509-SVID of [`ENDPOINT`] from the example.org root, checked
    /// against `bootstrap.json` first; `stranger` is left out.
    https_spiffe: bool,
    /// The endpoint SPIFFE ID the entries name with `https_spiffe` (default [`ENDPOINT`]).
    endpoint_id: Option<&'static str>,
}

/// The server's files and helpers that outlive one config.
struct Harness {
    dir: tempfile::TempDir,
    ca: Ca,
    idp: Idp,
    /// The bundle endpoint, at `/bundle` (example.org) and `/other` (other.org).
    spire: TlsKeyServer,
    /// The roots of example.org, and of other.org.
    root: Ca,
    other: Ca,
    server_files: (PathBuf, PathBuf),
    forwarded: SocketAddr,
    clock: Arc<ManualClock>,
    _upstream: Spawned,
    running: Running,
    state: Arc<AppState>,
}

/// The lists of a test: `planner` (a secret), `coder` and `reviewer` (example.org, one source),
/// `stranger` (other.org) and the PEP `gateway` (example.org).
fn lists(dir: &Path, spire: &TlsKeyServer, opts: &Opts) -> String {
    let ca = dir.join("spire-ca.pem").display().to_string();
    let url = spire.url(opts.path.unwrap_or("/bundle"));
    let entry = |kind: &str, id: &str, url: &str, san: &str| {
        format!(
            "[[{kind}]]\nid = \"{id}\"\ntls_client_spiffe_bundle_url = \"{url}\"\n\
             tls_client_spiffe_bundle_ca_pem_path = \"{ca}\"\n\
             tls_client_auth_san_uri = \"{san}\"\n\n"
        )
    };
    if opts.https_spiffe {
        let entry = |kind: &str, id: &str, san: &str| {
            format!(
                "[[{kind}]]\nid = \"{id}\"\ntls_client_spiffe_bundle_url = \"{url}\"\n\
                 tls_client_spiffe_bundle_profile = \"https_spiffe\"\n\
                 tls_client_spiffe_bundle_endpoint_spiffe_id = \"{}\"\n\
                 tls_client_spiffe_bundle_bootstrap_path = \"{}\"\n\
                 tls_client_spiffe_bundle_state_path = \"{}\"\n\
                 tls_client_auth_san_uri = \"{san}\"\n\n",
                opts.endpoint_id.unwrap_or(ENDPOINT),
                dir.join("bootstrap.json").display(),
                dir.join("state/bundle.json").display(),
            )
        };
        return format!(
            "[[agents]]\nid = \"planner\"\nsecret_sha256 = \"{}\"\n\n{}{}{}",
            sha256_hex("planner-secret"),
            entry("agents", "coder", opts.coder_id.unwrap_or(CODER)),
            entry("agents", "reviewer", REVIEWER),
            entry("peps", "gateway", GATEWAY),
        );
    }
    format!(
        "[[agents]]\nid = \"planner\"\nsecret_sha256 = \"{}\"\n\n{}{}{}{}",
        sha256_hex("planner-secret"),
        entry("agents", "coder", &url, opts.coder_id.unwrap_or(CODER)),
        entry("agents", "reviewer", &url, REVIEWER),
        entry("agents", "stranger", &spire.url("/other"), STRANGER),
        entry("peps", "gateway", &url, GATEWAY),
    )
}

fn write_config(h: (&Path, &(PathBuf, PathBuf), &Idp, SocketAddr), opts: &Opts, lists: &str) {
    let (dir, server_files, idp, forwarded) = h;
    let path = dir.join("attenuo.toml");
    let tmp = dir.join("attenuo.toml.tmp");
    std::fs::write(
        &tmp,
        format!(
            "[server]\npublic_url = \"{PUBLIC_URL}\"\n\n\
             [server.tls]\ncert_pem_path = \"{}\"\nkey_pem_path = \"{}\"\n\
             client_certificates = \"optional\"\n\n\
             [server.forwarded_client_cert]\nlisten = \"{forwarded}\"\n\
             trusted_peers = [\"127.0.0.1/32\"]\n\n\
             [issuer]\nissuer = \"{ISSUER}\"\nprivate_key_pem_path = \"{}\"\n\n\
             [audit]\nsqlite_path = \"{}\"\n\n\
             [admin]\ntoken = \"{ADMIN}\"\n\n\
             [dev]\nallow_root_mint = true\n\n{}\
             [token]\ntls_client_certificate_bound_access_tokens = {}\n\n\
             [[idps]]\nissuer = \"{IDP}\"\njwks_url = \"{}\"\nallowed_algs = [\"EdDSA\"]\n\
             client_ids = {{ coder = \"{CLIENT_AUD}\" }}\n\n\
             [[root_grants]]\nissuer = \"{IDP}\"\nagent = \"planner\"\ncapabilities = [\"github:*\"]\n\n\
             [[root_grants]]\nissuer = \"{IDP}\"\nagent = \"coder\"\ncapabilities = [\"github:*\"]\n\n\
             {lists}",
            server_files.0.display(),
            server_files.1.display(),
            dir.join("keys/issuer.pem").display(),
            dir.join("audit.sqlite").display(),
            opts.extra,
            opts.bound,
            idp.server.url("/jwks"),
        ),
    )
    .unwrap();
    std::fs::rename(&tmp, &path).unwrap();
}

fn load(dir: &Path, upstream: &Spawned) -> anyhow::Result<Config> {
    let mut cfg = Config::load(&dir.join("attenuo.toml"))?;
    let policy = dir.join("policies.cedar");
    std::fs::write(&policy, POLICY).unwrap();
    cfg.policy.policies_path = Some(policy);
    let repo = || ToolAttrs::new().with_input("repo", ArgType::String);
    cfg.policy.catalog = BTreeMap::from([(
        "github".to_string(),
        BTreeMap::from([("read_file".to_string(), repo().readonly(true))]),
    )]);
    cfg.upstreams = vec![UpstreamConfig::new("github", upstream.url("/mcp"))];
    Ok(cfg)
}

/// How a request reaches the server.
#[derive(Clone, Copy, Debug)]
enum Via<'a> {
    /// The main listener over TLS, with this certificate in the handshake.
    Native(Option<&'a ClientCert>),
    /// The forwarding listener, with the headers a trusted proxy sets for this certificate.
    Fwd(Option<&'a ClientCert>),
}

impl Harness {
    async fn start(opts: Opts) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let ca = Ca::new("spiffe test server CA");
        let spire_ca = Ca::new("spiffe test bundle endpoint CA");
        spire_ca.write(dir.path(), "spire-ca.pem");
        let root = Ca::new("example.org SPIRE root");
        let spire = if opts.https_spiffe {
            // SPIRE's own server SVID, from the trust domain's root.
            let (cert, key) = root.leaf_with(&[], |p| {
                p.subject_alt_names = vec![rcgen::SanType::URI(ENDPOINT.try_into().unwrap())];
                p.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
            });
            std::fs::create_dir(dir.path().join("state")).unwrap();
            std::fs::write(
                dir.path().join("bootstrap.json"),
                bundle(&[&root], json!({"spiffe_sequence": 1})).to_string(),
            )
            .unwrap();
            TlsKeyServer::start_with_identity(vec![cert], key).await
        } else {
            TlsKeyServer::start(&spire_ca).await
        };
        let other = Ca::new("other.org SPIRE root");
        spire.serve("/bundle", bundle(&[&root], json!({"spiffe_sequence": 1})));
        spire.serve("/other", bundle(&[&other], json!({})));
        let idp = Idp::start().await;
        let server_files = ca.write_server_files(dir.path(), &["127.0.0.1"]);
        let forwarded = free_port();
        let upstream = FakeMcpServer::new(&["read_file"]).spawn().await.unwrap();
        let l = lists(dir.path(), &spire, &opts);
        write_config((dir.path(), &server_files, &idp, forwarded), &opts, &l);
        let cfg = load(dir.path(), &upstream).unwrap();
        let clock = ManualClock::new();
        let (router, state) = attenuo_server::build_with_clock(&cfg, clock.clone()).unwrap();
        let running = Running::start(cfg, state.clone(), router).await;
        let h = Self {
            dir,
            ca,
            idp,
            spire,
            root,
            other,
            server_files,
            forwarded,
            clock,
            _upstream: upstream,
            running,
            state,
        };
        let a = h
            .send(Via::Native(None), Method::GET, "/healthz", None, None)
            .await;
        assert_eq!(a.status, StatusCode::OK);
        h
    }

    async fn stop(self) {
        self.running.stop(self.state).await;
    }

    fn now(&self) -> OffsetDateTime {
        use attenuo_core::Clock as _;
        self.clock.now_utc()
    }

    fn advance(&self, secs: u64) {
        self.clock.advance(Duration::from_secs(secs));
    }

    async fn send(
        &self,
        via: Via<'_>,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<&Value>,
    ) -> Answer {
        let (client, url) = match via {
            Via::Native(cert) => (self.ca.reqwest_client(cert), self.running.https_url(path)),
            Via::Fwd(_) => (
                reqwest::Client::builder().no_proxy().build().unwrap(),
                format!("http://{}{path}", self.forwarded),
            ),
        };
        let mut req = client
            .request(method, url)
            .header("accept", "application/json, text/event-stream");
        if let Via::Fwd(Some(cert)) = via {
            req = req.header(
                "Client-Cert",
                format!(
                    ":{}:",
                    base64::engine::general_purpose::STANDARD.encode(cert.der.as_ref())
                ),
            );
        }
        if let Some(t) = token {
            req = req.bearer_auth(t);
        }
        if let Some(b) = body {
            req = req
                .header("content-type", "application/json")
                .body(b.to_string());
        }
        Answer::of(req.send().await.unwrap()).await
    }

    async fn token(&self, via: Via<'_>, body: &Value) -> Answer {
        self.send(via, Method::POST, "/token", None, Some(body))
            .await
    }

    /// A root token for `planner` from the dev mint.
    async fn root_token(&self) -> String {
        let a = self
            .send(
                Via::Native(None),
                Method::POST,
                "/admin/root-token",
                Some(ADMIN),
                Some(
                    &json!({"subject": "alice", "issuer": IDP, "agent": "planner",
                             "capabilities": ["github:*"]}),
                ),
            )
            .await;
        a.ok("the dev mint");
        a.body["access_token"].as_str().unwrap().into()
    }

    /// An exchange from a fresh root token to `actor`, which names itself with `client_id`
    /// and authenticates with the certificate of `via`.
    async fn exchange(&self, via: Via<'_>, actor: &str) -> Answer {
        let root = self.root_token().await;
        self.token(via, &exchange_body(&root, actor)).await
    }

    /// Hop 0 for `coder` with an ID token, by the certificate of `via`.
    async fn intake(&self, via: Via<'_>) -> Answer {
        let body = json!({
            "grant_type": EXCHANGE, "subject_token": self.idp.id_token("alice", self.now()),
            "subject_token_type": ID_TOKEN, "client_id": "coder",
            "authorization_details": [{"type": "attenuo_capabilities",
                "capabilities": [{"server": "github", "tool": "read_file"}]}],
        });
        self.token(via, &body).await
    }

    /// Rewrite the config with `opts` and reload the agents.
    async fn reload(&self, opts: &Opts) -> Answer {
        let l = lists(self.dir.path(), &self.spire, opts);
        write_config(
            (
                self.dir.path(),
                &self.server_files,
                &self.idp,
                self.forwarded,
            ),
            opts,
            &l,
        );
        self.send(
            Via::Native(None),
            Method::POST,
            "/admin/agents/reload",
            Some(ADMIN),
            Some(&json!({})),
        )
        .await
    }

    async fn audit(&self) -> Vec<Value> {
        let a = self
            .send(
                Via::Native(None),
                Method::GET,
                "/admin/audit?from=1&limit=1000",
                Some(ADMIN),
                None,
            )
            .await;
        a.body["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["record"].clone())
            .collect()
    }

    async fn last(&self, tool: &str) -> Value {
        self.audit()
            .await
            .into_iter()
            .rfind(|r| r["tool"] == tool)
            .unwrap_or_else(|| panic!("no {tool} record"))
    }

    fn claims(&self, token: &str) -> attenuo_token::Claims {
        self.state
            .tenants()
            .default_tenant()
            .keys()
            .verifier
            .verify(token, self.now())
            .unwrap()
            .claims
    }

    /// A raw TLS 1.3 connection presenting `cert`, kept open across requests.
    async fn connect(
        &self,
        cert: &ClientCert,
    ) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
        let config = self.ca.rustls_client_with(cert.resolver());
        let tcp = tokio::net::TcpStream::connect(self.running.addr())
            .await
            .unwrap();
        let name = rustls::pki_types::ServerName::try_from("127.0.0.1").unwrap();
        tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(name, tcp)
            .await
            .unwrap()
    }

    fn metric(&self, name: &str) -> String {
        let text = self.state.metrics.render();
        text.lines()
            .find(|l| l.starts_with(&format!("attenuo_{name}")))
            .unwrap_or_else(|| panic!("no {name} in {text}"))
            .rsplit(' ')
            .next()
            .unwrap()
            .to_owned()
    }
}

/// An HTTP answer: status and body.
#[derive(Debug)]
struct Answer {
    status: StatusCode,
    body: Value,
}

impl Answer {
    async fn of(resp: reqwest::Response) -> Self {
        let status = resp.status();
        let text = resp.text().await.unwrap();
        let body = serde_json::from_str(&text).unwrap_or(Value::Null);
        Self { status, body }
    }

    fn code(&self) -> &str {
        self.body["code"].as_str().unwrap_or_default()
    }

    fn ok(&self, what: &str) {
        assert_eq!(self.status, StatusCode::OK, "{what}: {}", self.body);
    }

    /// Refused with the one answer of a refused client certificate.
    fn refused(&self, what: &str) {
        assert_eq!(
            self.status,
            StatusCode::UNAUTHORIZED,
            "{what}: {}",
            self.body
        );
        assert_eq!(self.code(), FAILED, "{what}: {}", self.body);
    }

    fn access_token(&self) -> &str {
        self.body["access_token"].as_str().unwrap()
    }
}

fn exchange_body(parent: &str, actor: &str) -> Value {
    json!({
        "grant_type": EXCHANGE, "subject_token": parent, "subject_token_type": JWT,
        "actor": actor, "client_id": actor,
        "authorization_details": [{"type": "attenuo_capabilities",
            "capabilities": [{"server": "github", "tool": "read_file"}]}],
    })
}

/// One `POST` on `stream` (kept alive), read by its `Content-Length`.
async fn request_on<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    path: &str,
    body: &Value,
) -> (u16, Value) {
    let body = body.to_string();
    stream
        .write_all(
            format!(
                "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n\
                 Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    stream.flush().await.unwrap();
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = stream.read(&mut chunk).await.unwrap();
        assert!(n > 0, "closed before a full response");
        buf.extend_from_slice(&chunk[..n]);
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
            let len = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .map_or(0, |v| v.trim().parse::<usize>().unwrap());
            if buf.len() >= end + 4 + len {
                let status = head
                    .split_whitespace()
                    .nth(1)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                let v = serde_json::from_slice(&buf[end + 4..end + 4 + len]).unwrap_or(Value::Null);
                return (status, v);
            }
        }
    }
}

/// The SHA-256 of a set of roots as the record names it: each root's length (8 bytes) and DER,
/// sorted.
fn roots_sha256(roots: &[&Ca]) -> String {
    use sha2::Digest;
    let mut ders: Vec<&[u8]> = roots.iter().map(|r| r.cert.der().as_ref()).collect();
    ders.sort_unstable();
    let mut h = sha2::Sha256::new();
    for d in ders {
        h.update((d.len() as u64).to_be_bytes());
        h.update(d);
    }
    hex::encode(h.finalize())
}

// --- authentication -----------------------------------------------------------------------

/// An X.509-SVID from a root of the trust domain's bundle authenticates its agent at hop 0
/// and at an exchange, from the handshake and from the trusted proxy. The record says
/// `tls_client_auth`, and `client_cert` names the bundle's roots and sequence, in the digest
/// too. One fetch serves the agents and the PEP that share the URL.
#[tokio::test]
async fn an_svid_from_the_bundle_authenticates_its_agent() {
    let h = Harness::start(Opts::default()).await;
    let coder = svid(&h.root, &[CODER]);
    for (via, source) in [
        (Via::Native(Some(&coder)), "tls"),
        (Via::Fwd(Some(&coder)), "forwarded"),
    ] {
        let a = h.intake(via).await;
        a.ok(source);
        let r = h.last("token.root").await;
        let requested = h
            .state
            .tenants()
            .default_tenant()
            .keys()
            .verifier
            .verify(a.access_token(), h.now())
            .unwrap()
            .chain
            .hops[0]
            .capabilities
            .clone();
        let member = json!({"x5t#S256": coder.x5t_s256(), "source": source,
                            "spiffe_bundle": {"roots_sha256": roots_sha256(&[&h.root]),
                                              "sequence": 1}});
        let args = json!({"agent": "coder", "requested": requested, "credential": "id_token",
                          "idp": IDP, "agent_auth": "tls_client_auth", "dpop_bound": false,
                          "client_cert": member});
        assert_eq!(
            r["arguments_digest"],
            attenuo_core::ToolCall::new("attenuo", "token.root", args).arguments_digest(),
            "{source}: {r}"
        );
        h.exchange(via, "coder").await.ok(source);
        assert_eq!(h.last("token.exchange").await["agents"][1], "coder");
    }
    // The other agent of the trust domain, and the agent of the other trust domain.
    h.exchange(Via::Native(Some(&svid(&h.root, &[REVIEWER]))), "reviewer")
        .await
        .ok("reviewer");
    h.exchange(Via::Fwd(Some(&svid(&h.other, &[STRANGER]))), "stranger")
        .await
        .ok("stranger");
    assert_eq!(h.spire.hits("/bundle"), 1, "one fetch for the shared URL");
    assert_eq!(h.spire.hits("/other"), 1);
    assert_eq!(h.metric("spiffe_bundle_fetches_total{result=\"ok\"}"), "2");
    assert_eq!(h.metric("spiffe_bundles_unusable"), "0");
    h.stop().await;
}

/// Every refusal is the one answer, 401 `client_authentication_failed`, and writes no
/// record: the entry's ID in another trust domain, another entry's SPIFFE ID, two URI names,
/// a certificate of the other trust domain's root with this entry's ID (and with that trust
/// domain's ID, for an entry of this one), a self-signed certificate with the right ID.
#[tokio::test]
async fn every_refusal_is_the_one_answer() {
    let h = Harness::start(Opts::default()).await;
    let before = h.audit().await.len();
    let self_signed = ClientCert::made("coder", |p| {
        p.subject_alt_names = vec![rcgen::SanType::URI(CODER.try_into().unwrap())];
    });
    for (cert, agent, what) in [
        (
            svid(&h.root, &["spiffe://other.org/ns/agents/sa/coder"]),
            "coder",
            "the ID in another trust domain",
        ),
        (svid(&h.root, &[REVIEWER]), "coder", "another entry's ID"),
        (
            svid(&h.root, &[CODER, "spiffe://example.org/extra"]),
            "coder",
            "two URI names",
        ),
        (svid(&h.other, &[CODER]), "coder", "another bundle's root"),
        (
            svid(&h.root, &[STRANGER]),
            "stranger",
            "a root of example.org for an ID of other.org",
        ),
        (self_signed, "coder", "self-signed with the right ID"),
        (svid(&h.root, &[CODER]), "nobody", "an unknown id"),
        (svid(&h.root, &[CODER]), "planner", "a secret-only entry"),
    ] {
        for via in [Via::Native(Some(&cert)), Via::Fwd(Some(&cert))] {
            h.exchange(via, agent)
                .await
                .refused(&format!("{what} {via:?}"));
        }
    }
    let records = h.audit().await;
    assert!(
        records[before..]
            .iter()
            .all(|r| r["tool"] != "token.exchange"),
        "a refusal writes no record"
    );
    h.stop().await;
}

/// A bundle that breaks a rule is refused whole, before the first good fetch (no one is
/// authenticated) and after it (the last good bundle stays in force): a root that is not a
/// CA, an `x5c` with two certificates, no `x509-svid` key, a document that is not JSON (an
/// HTML error page), an oversized one, an older `spiffe_sequence`.
#[tokio::test]
async fn a_bad_bundle_is_refused_whole() {
    let h = Harness::start(Opts::default()).await;
    let coder = svid(&h.root, &[CODER]);
    let leaf = svid(&h.root, &[REVIEWER]);
    let not_ca = json!({"keys": [{"use": "x509-svid",
        "x5c": [base64::engine::general_purpose::STANDARD.encode(leaf.der.as_ref())]}]});
    let two = json!({"keys": [{"use": "x509-svid", "x5c": [
        base64::engine::general_purpose::STANDARD.encode(h.root.cert.der()),
        base64::engine::general_purpose::STANDARD.encode(h.other.cert.der())]}]});
    let big = json!({"keys": [], "padding": "x".repeat(300 * 1024)});
    let bad = [
        not_ca,
        two,
        json!({"keys": [{"use": "jwt-svid", "kid": "k"}]}),
        json!("<html>"),
        big,
    ];
    // Before any good fetch: refused, and each refused document is fetched once per backoff.
    for (i, doc) in bad.iter().enumerate() {
        h.spire.serve("/bundle", doc.clone());
        h.advance(61);
        h.exchange(Via::Native(Some(&coder)), "coder")
            .await
            .refused(&format!("bad bundle {i} first"));
        h.exchange(Via::Native(Some(&coder)), "coder")
            .await
            .refused(&format!("bad bundle {i}, in the backoff"));
        assert_eq!(h.spire.hits("/bundle"), i + 1, "bad bundle {i}");
    }
    // This source, and the one of `stranger`, not fetched yet.
    assert_eq!(h.metric("spiffe_bundles_unusable"), "2");
    // A good bundle after the backoff.
    h.spire
        .serve("/bundle", bundle(&[&h.root], json!({"spiffe_sequence": 5})));
    h.advance(61);
    h.exchange(Via::Native(Some(&coder)), "coder")
        .await
        .ok("good bundle");
    // After it: each bad one leaves it in force, an older sequence too.
    let mut bad = bad.to_vec();
    bad.push(bundle(&[&h.other], json!({"spiffe_sequence": 4})));
    for (i, doc) in bad.iter().enumerate() {
        h.spire.serve("/bundle", doc.clone());
        h.advance(301);
        h.exchange(Via::Native(Some(&coder)), "coder")
            .await
            .ok(&format!("the last good bundle after bad bundle {i}"));
    }
    h.exchange(Via::Native(Some(&svid(&h.other, &[CODER]))), "coder")
        .await
        .refused("the roots of the older bundle are not in force");
    assert!(h.metric("spiffe_bundle_fetches_total{result=\"refused\"}") != "0");
    h.stop().await;
}

/// The endpoint down before the first fetch: no one is authenticated, and the next fetch
/// waits for the backoff. Down after a good fetch: the last good bundle works until its
/// maximum age (3600 seconds after the fetch), then no one is authenticated until a fetch
/// succeeds.
#[tokio::test]
async fn an_endpoint_that_is_down() {
    let h = Harness::start(Opts::default()).await;
    let coder = svid(&h.root, &[CODER]);
    h.spire.unserve("/bundle");
    for _ in 0..5 {
        h.exchange(Via::Native(Some(&coder)), "coder")
            .await
            .refused("down before the first fetch");
    }
    assert_eq!(h.spire.hits("/bundle"), 1, "then the backoff");
    assert_eq!(
        h.metric("spiffe_bundle_fetches_total{result=\"unavailable\"}"),
        "1"
    );
    h.spire
        .serve("/bundle", bundle(&[&h.root], json!({"spiffe_sequence": 1})));
    h.exchange(Via::Native(Some(&coder)), "coder")
        .await
        .refused("up again, within the backoff");
    h.advance(5);
    h.exchange(Via::Native(Some(&coder)), "coder")
        .await
        .ok("up again, after the backoff");
    // Down after a good fetch.
    h.spire.unserve("/bundle");
    for step in 1..=11 {
        h.advance(300);
        h.exchange(Via::Fwd(Some(&coder)), "coder")
            .await
            .ok(&format!("the last good bundle, {} s old", step * 300));
    }
    // The clock follows the wall clock too, so the steps leave a few seconds of slack.
    h.advance(290);
    h.exchange(Via::Native(Some(&coder)), "coder")
        .await
        .ok("about 3590 s old");
    h.advance(15);
    for via in [Via::Native(Some(&coder)), Via::Fwd(Some(&coder))] {
        h.exchange(via, "coder")
            .await
            .refused("past the maximum age");
    }
    // This source, and the one of `stranger`, not fetched yet.
    assert_eq!(h.metric("spiffe_bundles_unusable"), "2");
    let age: i64 = h.metric("spiffe_bundle_age_seconds").parse().unwrap();
    assert!((3600..3660).contains(&age), "{age}");
    h.spire
        .serve("/bundle", bundle(&[&h.root], json!({"spiffe_sequence": 1})));
    h.advance(60);
    h.exchange(Via::Native(Some(&coder)), "coder")
        .await
        .ok("up again");
    h.stop().await;
}

/// A root rotation with no reload: an SVID of a new root works on its first request (a
/// certificate of an issuer the bundle does not hold makes one refetch), and once the old
/// root leaves the bundle its SVIDs stop at the next refresh, at most 300 seconds later.
#[tokio::test]
async fn a_root_rotation_needs_no_reload() {
    let h = Harness::start(Opts::default()).await;
    let old = svid(&h.root, &[CODER]);
    h.exchange(Via::Native(Some(&old)), "coder").await.ok("old");
    let next = Ca::new("example.org SPIRE root 2");
    let new = svid(&next, &[CODER]);
    h.spire.serve(
        "/bundle",
        bundle(&[&h.root, &next], json!({"spiffe_sequence": 2})),
    );
    h.exchange(Via::Fwd(Some(&new)), "coder")
        .await
        .ok("the new root, at once");
    assert_eq!(h.spire.hits("/bundle"), 2, "one refetch");
    h.exchange(Via::Native(Some(&old)), "coder")
        .await
        .ok("the old root, still in the bundle");
    // The old root leaves the bundle: its SVIDs keep working until the refresh time, on an
    // open connection too, and stop then.
    h.spire
        .serve("/bundle", bundle(&[&next], json!({"spiffe_sequence": 3})));
    let mut conn = h.connect(&old).await;
    let root = h.root_token().await;
    let (status, _) = request_on(&mut conn, "/token", &exchange_body(&root, "coder")).await;
    assert_eq!(status, 200, "within the refresh time");
    h.advance(300);
    let root = h.root_token().await;
    let (status, body) = request_on(&mut conn, "/token", &exchange_body(&root, "coder")).await;
    assert_eq!(status, 401, "{body}");
    assert_eq!(body["code"], FAILED);
    h.exchange(Via::Fwd(Some(&old)), "coder")
        .await
        .refused("the removed root, from the proxy");
    h.exchange(Via::Native(Some(&new)), "coder")
        .await
        .ok("the new root");
    h.stop().await;
}

/// An anonymous caller cannot make the server fetch the bundle more than the rules allow:
/// certificates without the entry's ID make no fetch; certificates with it from a CA of its
/// own make one refetch per 30 seconds; on both listeners.
#[tokio::test]
async fn an_anonymous_caller_cannot_force_fetches() {
    let h = Harness::start(Opts::default()).await;
    let coder = svid(&h.root, &[CODER]);
    h.exchange(Via::Native(Some(&coder)), "coder")
        .await
        .ok("coder");
    assert_eq!(h.spire.hits("/bundle"), 1);
    let rogue = Ca::new("rogue");
    for i in 0..40 {
        let wrong = svid(&h.root, &[&format!("spiffe://example.org/x{i}")]);
        let forged = svid(&rogue, &[CODER]);
        for cert in [&wrong, &forged] {
            for via in [Via::Native(Some(cert)), Via::Fwd(Some(cert))] {
                h.exchange(via, "coder").await.refused("hostile");
            }
        }
    }
    assert_eq!(
        h.spire.hits("/bundle"),
        2,
        "one refetch for the unknown issuer"
    );
    // The clock follows the wall clock too, and the loop above takes some of it: 20 seconds
    // stays inside the cooldown, 20 more is past it.
    h.advance(20);
    h.exchange(Via::Fwd(Some(&svid(&rogue, &[CODER]))), "coder")
        .await
        .refused("in the cooldown");
    assert_eq!(h.spire.hits("/bundle"), 2);
    h.advance(20);
    for _ in 0..10 {
        h.exchange(Via::Fwd(Some(&svid(&rogue, &[CODER]))), "coder")
            .await
            .refused("after the cooldown");
    }
    assert_eq!(h.spire.hits("/bundle"), 3);
    h.exchange(Via::Native(Some(&coder)), "coder")
        .await
        .ok("coder still");
    h.stop().await;
}

/// Before the first fetch, certificates that do not carry the entry's SPIFFE ID (from a
/// rogue CA, or from the bundle's own root) make no fetch at all, on both listeners; the first
/// certificate that carries it does.
#[tokio::test]
async fn a_certificate_without_the_entrys_id_makes_no_fetch() {
    let h = Harness::start(Opts::default()).await;
    let rogue = Ca::new("rogue");
    for cert in [
        svid(&rogue, &["spiffe://example.org/ns/agents/sa/intruder"]),
        svid(&rogue, &[REVIEWER]),
        svid(&h.root, &[REVIEWER]),
        rogue.client(|_| {}),
    ] {
        for via in [Via::Native(Some(&cert)), Via::Fwd(Some(&cert))] {
            h.exchange(via, "coder").await.refused("without coder's ID");
        }
    }
    assert_eq!(
        h.spire.hits("/bundle"),
        0,
        "no fetch before the first that needs it"
    );
    assert_eq!(h.metric("spiffe_bundle_fetches_total{result=\"ok\"}"), "0");
    h.exchange(Via::Native(Some(&svid(&rogue, &[CODER]))), "coder")
        .await
        .refused("coder's ID from a rogue CA");
    assert_eq!(h.spire.hits("/bundle"), 1, "the ID makes the first fetch");
    h.stop().await;
}

/// With certificate-bound tokens, a token issued to an SVID is bound to it and capped at its
/// `notAfter`.
#[tokio::test]
async fn a_token_is_bound_to_the_svid() {
    let h = Harness::start(Opts {
        bound: true,
        ..Opts::default()
    })
    .await;
    let coder = svid(&h.root, &[CODER]);
    let a = h.exchange(Via::Native(Some(&coder)), "coder").await;
    a.ok("bound");
    let claims = h.claims(a.access_token());
    assert_eq!(
        claims
            .cnf
            .and_then(|c| c.cert_thumbprint().map(str::to_owned)),
        Some(coder.x5t_s256())
    );
    let short = h.root.client(|p| {
        p.subject_alt_names = vec![rcgen::SanType::URI(CODER.try_into().unwrap())];
        p.not_after = OffsetDateTime::now_utc() + time::Duration::seconds(90);
    });
    let a = h.exchange(Via::Native(Some(&short)), "coder").await;
    a.ok("short-lived");
    let not_after = (OffsetDateTime::now_utc() + time::Duration::seconds(90)).unix_timestamp();
    assert!(h.claims(a.access_token()).exp <= not_after);
    h.stop().await;
}

/// An agents reload applies on an open connection: a new SPIFFE ID for the entry refuses the
/// old one at once, and a reload that keeps the URL keeps the bundle (no fetch).
#[tokio::test]
async fn a_reload_applies_on_an_open_connection() {
    let h = Harness::start(Opts::default()).await;
    let coder = svid(&h.root, &[CODER]);
    let mut conn = h.connect(&coder).await;
    let root = h.root_token().await;
    let (status, body) = request_on(&mut conn, "/token", &exchange_body(&root, "coder")).await;
    assert_eq!(status, 200, "{body}");
    let r = h.reload(&Opts::default()).await;
    r.ok("the same lists");
    assert_eq!(r.body["agents"]["changed"], json!([]), "{}", r.body);
    let root = h.root_token().await;
    let (status, body) = request_on(&mut conn, "/token", &exchange_body(&root, "coder")).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(h.spire.hits("/bundle"), 1, "the reload kept the bundle");
    let r = h
        .reload(&Opts {
            coder_id: Some("spiffe://example.org/ns/agents/sa/coder-v2"),
            ..Opts::default()
        })
        .await;
    r.ok("a new ID");
    assert_eq!(r.body["agents"]["changed"], json!(["coder"]), "{}", r.body);
    let root = h.root_token().await;
    let (status, body) = request_on(&mut conn, "/token", &exchange_body(&root, "coder")).await;
    assert_eq!(status, 401, "{body}");
    // Another URL: a new source, fetched anew.
    h.spire
        .serve("/v2", bundle(&[&h.root], json!({"spiffe_sequence": 1})));
    h.reload(&Opts {
        path: Some("/v2"),
        ..Opts::default()
    })
    .await
    .ok("another URL");
    h.exchange(Via::Native(Some(&coder)), "coder")
        .await
        .ok("from the new URL");
    assert_eq!(h.spire.hits("/v2"), 1);
    h.stop().await;
}

/// A PEP authenticates at the AuthZEN endpoints by an SVID from the bundle.
#[tokio::test]
async fn a_pep_authenticates_by_an_svid() {
    let h = Harness::start(Opts {
        extra: "[authzen]\nallow_unsigned_chain = true\n\n".into(),
        ..Opts::default()
    })
    .await;
    let gw = svid(&h.root, &[GATEWAY]);
    let body = json!({
        "pep_id": "gateway",
        "subject": {"type": "agent", "id": "planner"},
        "action": {"name": "read_file"},
        "resource": {"type": "tool", "id": "github"},
    });
    for via in [Via::Native(Some(&gw)), Via::Fwd(Some(&gw))] {
        let a = h
            .send(
                via,
                Method::POST,
                "/access/v1/evaluation",
                None,
                Some(&body),
            )
            .await;
        assert_ne!(a.status, StatusCode::UNAUTHORIZED, "{via:?}: {}", a.body);
        let wrong = svid(&h.root, &[CODER]);
        let via_wrong = match via {
            Via::Native(_) => Via::Native(Some(&wrong)),
            Via::Fwd(_) => Via::Fwd(Some(&wrong)),
        };
        let a = h
            .send(
                via_wrong,
                Method::POST,
                "/access/v1/evaluation",
                None,
                Some(&body),
            )
            .await;
        assert_eq!(a.status, StatusCode::UNAUTHORIZED, "{via:?}: {}", a.body);
    }
    h.stop().await;
}

/// The start refusals: CRL keys with a bundle, a DNS name, a URL that is plain http to
/// another host.
#[tokio::test]
async fn the_start_refusals() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Ca::new("server");
    let server_files = ca.write_server_files(dir.path(), &["127.0.0.1"]);
    let idp = Idp::start().await;
    let upstream = FakeMcpServer::new(&["read_file"]).spawn().await.unwrap();
    for (entry, want) in [
        (
            "tls_client_spiffe_bundle_url = \"https://spire.example.org/\"\n\
             tls_client_auth_san_uri = \"spiffe://example.org/a\"\n\
             tls_client_crl_paths = [\"a.crl\"]\n",
            "the tls_client_crl_* keys do not go with tls_client_spiffe_bundle_url",
        ),
        (
            "tls_client_spiffe_bundle_url = \"https://spire.example.org/\"\n\
             tls_client_auth_san_dns = \"a.example.org\"\n",
            "needs tls_client_auth_san_uri (a SPIFFE ID)",
        ),
        (
            "tls_client_spiffe_bundle_url = \"http://spire.example.org/\"\n\
             tls_client_auth_san_uri = \"spiffe://example.org/a\"\n",
            "must be https://",
        ),
        (
            "tls_client_spiffe_bundle_url = \"https://u:s3cret@spire.example.org/\"\n\
             tls_client_auth_san_uri = \"spiffe://example.org/a\"\n",
            "tls_client_spiffe_bundle_url \"https://***@spire.example.org/\": carries user info",
        ),
    ] {
        let lists = format!("[[agents]]\nid = \"coder\"\n{entry}\n");
        write_config(
            (dir.path(), &server_files, &idp, free_port()),
            &Opts::default(),
            &lists,
        );
        let cfg = load(dir.path(), &upstream).unwrap();
        let e = attenuo_server::build(&cfg).err().unwrap();
        assert!(format!("{e:#}").contains(want), "{want}: {e:#}");
    }
}

// --- the https_spiffe endpoint profile (ADR-0034) ------------------------------------------

/// The bundle endpoint presents SPIRE's server X.509-SVID, checked against the bootstrap
/// bundle: the agent authenticates as with `https_web`, the record is the same, and the
/// bundle is written to the state file (mode 0600). A rotation published at the endpoint
/// is followed with no reload, and the state file follows it.
#[tokio::test]
async fn an_https_spiffe_endpoint_serves_the_bundle() {
    let h = Harness::start(Opts {
        https_spiffe: true,
        ..Opts::default()
    })
    .await;
    let coder = svid(&h.root, &[CODER]);
    h.intake(Via::Native(Some(&coder))).await.ok("hop 0");
    h.exchange(Via::Fwd(Some(&coder)), "coder")
        .await
        .ok("exchange");
    assert_eq!(h.last("token.exchange").await["agents"][1], "coder");
    h.exchange(Via::Native(Some(&svid(&h.root, &[REVIEWER]))), "reviewer")
        .await
        .ok("reviewer");
    assert_eq!(h.spire.hits("/bundle"), 1, "one fetch for the shared URL");
    assert_eq!(h.metric("spiffe_bundle_fetches_total{result=\"ok\"}"), "1");
    let state = h.dir.path().join("state/bundle.json");
    let read_state =
        || -> Option<Value> { serde_json::from_slice(&std::fs::read(&state).ok()?).ok() };
    let wait_for = |want: String| async move {
        for _ in 0..250 {
            if read_state().is_some_and(|s| {
                let ders: Vec<Vec<u8>> = s["bundle"]["keys"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|k| {
                        base64::engine::general_purpose::STANDARD
                            .decode(k["x5c"][0].as_str().unwrap())
                            .unwrap()
                    })
                    .collect();
                let mut sorted: Vec<&[u8]> = ders.iter().map(Vec::as_slice).collect();
                sorted.sort_unstable();
                use sha2::Digest;
                let mut d = sha2::Sha256::new();
                for der in sorted {
                    d.update((der.len() as u64).to_be_bytes());
                    d.update(der);
                }
                hex::encode(d.finalize()) == want
            }) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        false
    };
    assert!(wait_for(roots_sha256(&[&h.root])).await);
    let s = read_state().unwrap();
    assert_eq!(s["trust_domain"], "example.org");
    assert_eq!(s["endpoint_spiffe_id"], ENDPOINT);
    assert_eq!(s["attenuo_spiffe_bundle_state"], 2);
    {
        use sha2::Digest;
        let bootstrap = std::fs::read(h.dir.path().join("bootstrap.json")).unwrap();
        assert_eq!(
            s["bootstrap_sha256"],
            hex::encode(sha2::Sha256::digest(bootstrap))
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&state).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    // A new root published at the endpoint: in force at the next refresh, with no reload,
    // over a connection the bundle held vouches for.
    let next = Ca::new("example.org SPIRE root 2");
    h.spire.serve(
        "/bundle",
        bundle(&[&h.root, &next], json!({"spiffe_sequence": 2})),
    );
    h.advance(300);
    h.exchange(Via::Native(Some(&svid(&next, &[CODER]))), "coder")
        .await
        .ok("an SVID of the new root");
    assert!(wait_for(roots_sha256(&[&h.root, &next])).await);
    h.stop().await;
}

/// An endpoint whose X.509-SVID does not carry the configured endpoint SPIFFE ID gives no
/// bundle: no client is authenticated, with the one answer, and the fetch counts as
/// unavailable. No state file is written.
#[tokio::test]
async fn an_https_spiffe_endpoint_with_another_id_gives_no_bundle() {
    let h = Harness::start(Opts {
        https_spiffe: true,
        endpoint_id: Some("spiffe://example.org/spire/other-server"),
        ..Opts::default()
    })
    .await;
    let coder = svid(&h.root, &[CODER]);
    for via in [Via::Native(Some(&coder)), Via::Fwd(Some(&coder))] {
        let a = h.exchange(via, "coder").await;
        assert_eq!(a.status, StatusCode::UNAUTHORIZED, "{a:?}");
        assert_eq!(a.code(), FAILED);
        h.advance(60);
    }
    assert_eq!(h.spire.hits("/bundle"), 0, "refused in the handshake");
    assert_eq!(
        h.metric("spiffe_bundle_fetches_total{result=\"unavailable\"}"),
        "2"
    );
    assert!(!h.dir.path().join("state/bundle.json").exists());
    h.stop().await;
}

/// The `https_spiffe` start refusals, with the entry's name.
#[tokio::test]
async fn the_https_spiffe_start_refusals() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Ca::new("server");
    let server_files = ca.write_server_files(dir.path(), &["127.0.0.1"]);
    let idp = Idp::start().await;
    let upstream = FakeMcpServer::new(&["read_file"]).spawn().await.unwrap();
    let root = Ca::new("example.org SPIRE root");
    let bootstrap = dir.path().join("bootstrap.json");
    std::fs::write(&bootstrap, bundle(&[&root], json!({})).to_string()).unwrap();
    let base = format!(
        "tls_client_spiffe_bundle_url = \"https://spire.example.org/\"\n\
         tls_client_auth_san_uri = \"spiffe://example.org/a\"\n\
         tls_client_spiffe_bundle_bootstrap_path = \"{}\"\n",
        bootstrap.display()
    );
    let state = format!(
        "tls_client_spiffe_bundle_state_path = \"{}\"\n",
        dir.path().join("state.json").display()
    );
    for (entry, want) in [
        (
            format!("{base}tls_client_spiffe_bundle_profile = \"https_spiffe\"\n{state}"),
            "needs tls_client_spiffe_bundle_endpoint_spiffe_id",
        ),
        (
            format!(
                "{base}tls_client_spiffe_bundle_profile = \"https_spiffe\"\n{state}\
                 tls_client_spiffe_bundle_endpoint_spiffe_id = \"spiffe://other.org/spire\"\n"
            ),
            "is in trust domain \"other.org\"",
        ),
        (
            format!("{base}{state}tls_client_spiffe_bundle_endpoint_spiffe_id = \"{ENDPOINT}\"\n"),
            "are for tls_client_spiffe_bundle_profile = \"https_spiffe\"",
        ),
        (
            format!(
                "{base}tls_client_spiffe_bundle_profile = \"https_spiffe\"\n{state}\
                 tls_client_spiffe_bundle_endpoint_spiffe_id = \"{ENDPOINT}\"\n\
                 tls_client_spiffe_bundle_ca_pem_path = \"{}\"\n",
                bootstrap.display()
            ),
            "tls_client_spiffe_bundle_ca_pem_path is for the https_web profile",
        ),
        (
            format!("{base}tls_client_spiffe_bundle_profile = \"https_mtls\"\n"),
            "unknown variant",
        ),
    ] {
        let lists = format!("[[agents]]\nid = \"coder\"\n{entry}\n");
        write_config(
            (dir.path(), &server_files, &idp, free_port()),
            &Opts::default(),
            &lists,
        );
        let e = match load(dir.path(), &upstream) {
            Err(e) => e,
            Ok(cfg) => attenuo_server::build(&cfg).err().unwrap(),
        };
        let e = format!("{e:#}");
        assert!(e.contains(want), "{want}: {e}");
    }
}
