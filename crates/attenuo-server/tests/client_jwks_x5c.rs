//! Client certificates registered in a client's JWK Set (RFC 8705 §2.2.2, ADR-0026):
//! `tls_client_cert_from_jwks = true` on `[[agents]]` and `[[peps]]` entries with `jwks` or
//! `jwks_url`. Real sockets through [`attenuo_server::run`], the code `serve` runs, with the
//! native TLS listener, the forwarding listener of ADR-0021, and an HTTPS key server.
//!
//! Covers: an agent at hop 0 and at an exchange by a certificate in its inline `jwks` and in
//! its fetched `jwks_url` set, from the handshake and from a trusted proxy, with the records
//! and their digests; the one answer for every refusal (a certificate no key registers, one
//! registered but expired, one of an entry without the setting, one the config gives to another
//! entry, a key server that is down, a fetched set with a bad `x5c`); a rotation through
//! `jwks_url` with no reload; a key with `x5c` that still signs client assertions; the bound
//! on fetches an anonymous caller can cause, on both listeners and with the unauthenticated
//! rate limit; certificate-bound tokens, also after their certificate leaves the set; an
//! ID-JAG bound to such a certificate at hop 0; an agents reload on an open connection; a PEP
//! at the AuthZEN endpoints; and the startup refusals.

// Configs are built field by field, as in the other server tests.
#![allow(clippy::field_reassign_with_default)]

mod common;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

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

const ADMIN: &str = "x5c-test-admin-token-0123456789abcdef";
const ISSUER: &str = "https://attenuo.test";
const PUBLIC_URL: &str = "https://localhost:8443";
const IDP: &str = "https://idp.test";
const CLIENT_AUD: &str = "attenuo-client";
const EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const JWT: &str = "urn:ietf:params:oauth:token-type:jwt";
const ID_TOKEN: &str = "urn:ietf:params:oauth:token-type:id_token";
const JWT_BEARER: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const FAILED: &str = "client_authentication_failed";

const POLICY: &str = r#"
@id("allow")
permit(principal, action, resource);
"#;

fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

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

    fn id_token(&self, sub: &str) -> String {
        let t = now().unix_timestamp();
        self.key.sign_jws(
            &json!({"alg": "EdDSA", "kid": "idp-1", "typ": "JWT"}),
            &json!({"iss": IDP, "aud": CLIENT_AUD, "sub": sub, "iat": t, "exp": t + 300,
                    "jti": uuid::Uuid::new_v4().to_string()}),
        )
    }

    /// An ID-JAG for `sub` and the agent `client_id`, bound to `cert` when given.
    fn id_jag(&self, sub: &str, client_id: &str, cert: Option<&ClientCert>) -> String {
        let t = now().unix_timestamp();
        let mut claims = json!({"iss": IDP, "aud": ISSUER, "sub": sub, "client_id": client_id,
                                "iat": t, "exp": t + 300,
                                "jti": uuid::Uuid::new_v4().to_string()});
        if let Some(c) = cert {
            claims["cnf"] = json!({ "x5t#S256": c.x5t_s256() });
        }
        self.key.sign_jws(
            &json!({"alg": "EdDSA", "kid": "idp-1", "typ": "oauth-id-jag+jwt"}),
            &claims,
        )
    }
}

/// The client certificates of a test, all self-signed.
struct Certs {
    /// In the inline `jwks` of `inline`, two keys for a rotation.
    inline: ClientCert,
    inline_next: ClientCert,
    /// Served at `/remote` for `remote`: the first at start, the second after a rotation.
    remote: ClientCert,
    remote_next: ClientCert,
    /// In the inline `jwks` of `off`, an entry without the setting.
    off: ClientCert,
    /// Pinned for `pinned` by thumbprint.
    pinned: ClientCert,
    /// Served at `/pep` for the PEP `gateway`.
    gateway: ClientCert,
    /// Registered nowhere.
    stranger: ClientCert,
    /// Expired an hour ago.
    expired: ClientCert,
}

impl Certs {
    fn new() -> Self {
        let n = now();
        Self {
            inline: ClientCert::new("inline"),
            inline_next: ClientCert::new("inline"),
            remote: ClientCert::new("remote"),
            remote_next: ClientCert::new("remote"),
            off: ClientCert::new("off"),
            pinned: ClientCert::new("pinned"),
            gateway: ClientCert::new("gateway"),
            stranger: ClientCert::new("stranger"),
            expired: ClientCert::with_dates(
                "remote",
                n - time::Duration::days(2),
                n - time::Duration::hours(1),
            ),
        }
    }
}

/// A JWK Set of `keys`, as text.
fn set(keys: &[Value]) -> Value {
    json!({ "keys": keys })
}

/// What a test changes in the config.
#[derive(Clone)]
struct Opts {
    /// `[token] tls_client_certificate_bound_access_tokens`.
    bound: bool,
    /// `tls_client_cert_from_jwks` on `inline`.
    inline_on: bool,
    /// The path `remote` fetches its keys from.
    remote_path: &'static str,
    /// More sections, as TOML.
    extra: String,
    /// `[token] actor_auth`, when set.
    actor_auth: Option<&'static str>,
}

impl Default for Opts {
    fn default() -> Self {
        Self {
            bound: false,
            inline_on: true,
            remote_path: "/remote",
            extra: String::new(),
            actor_auth: None,
        }
    }
}

/// The server's files and helpers that outlive one config.
struct Harness {
    dir: tempfile::TempDir,
    ca: Ca,
    idp: Idp,
    keys: TlsKeyServer,
    certs: Certs,
    server_files: (PathBuf, PathBuf),
    forwarded: SocketAddr,
    _upstream: Spawned,
    running: Running,
    state: Arc<AppState>,
}

/// The lists of a test: `planner` (a secret), `inline` and `remote` (certificates in their
/// key sets), `off` (keys with `x5c`, setting off), `pinned`, and the PEP `gateway`.
fn lists(dir: &Path, keys: &TlsKeyServer, certs: &Certs, opts: &Opts) -> String {
    let key_ca = dir.join("keys-ca.pem").display().to_string();
    let inline = set(&[certs.inline.jwk("i1"), certs.inline_next.jwk("i2")]);
    let off = set(&[certs.off.jwk("o1")]);
    format!(
        "[[agents]]\nid = \"planner\"\nsecret_sha256 = \"{}\"\n\n\
         [[agents]]\nid = \"inline\"\njwks = '{inline}'\ntls_client_cert_from_jwks = {}\n\n\
         [[agents]]\nid = \"remote\"\njwks_url = \"{}\"\nca_pem_path = \"{key_ca}\"\n\
         tls_client_cert_from_jwks = true\n\n\
         [[agents]]\nid = \"off\"\njwks = '{off}'\n\n\
         [[agents]]\nid = \"pinned\"\ntls_client_cert_sha256 = [\"{}\"]\n\n\
         [[peps]]\nid = \"gateway\"\njwks_url = \"{}\"\nca_pem_path = \"{key_ca}\"\n\
         tls_client_cert_from_jwks = true\n",
        sha256_hex("planner-secret"),
        opts.inline_on,
        keys.url(opts.remote_path),
        certs.pinned.sha256_hex(),
        keys.url("/pep"),
    )
}

fn write_config(
    dir: &Path,
    server_files: &(PathBuf, PathBuf),
    idp: &Idp,
    forwarded: SocketAddr,
    opts: &Opts,
    lists: &str,
) -> PathBuf {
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
             [token]\ntls_client_certificate_bound_access_tokens = {}\n{}\n\
             [[idps]]\nissuer = \"{IDP}\"\njwks_url = \"{}\"\nallowed_algs = [\"EdDSA\"]\n\
             client_ids = {{ inline = \"{CLIENT_AUD}\", remote = \"{CLIENT_AUD}\" }}\n\n\
             [[root_grants]]\nissuer = \"{IDP}\"\nagent = \"planner\"\ncapabilities = [\"github:*\"]\n\n\
             [[root_grants]]\nissuer = \"{IDP}\"\nagent = \"inline\"\ncapabilities = [\"github:*\"]\n\n\
             [[root_grants]]\nissuer = \"{IDP}\"\nagent = \"remote\"\ncapabilities = [\"github:*\"]\n\n\
             {lists}",
            server_files.0.display(),
            server_files.1.display(),
            dir.join("keys/issuer.pem").display(),
            dir.join("audit.sqlite").display(),
            opts.extra,
            opts.bound,
            opts.actor_auth
                .map(|m| format!("actor_auth = \"{m}\"\n"))
                .unwrap_or_default(),
            idp.server.url("/jwks"),
        ),
    )
    .unwrap();
    std::fs::rename(&tmp, &path).unwrap();
    path
}

fn load(path: &Path, dir: &Path, upstream: &Spawned) -> anyhow::Result<Config> {
    let mut cfg = Config::load(path)?;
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
        let ca = Ca::new("x5c test server CA");
        let key_ca = Ca::new("x5c test key server CA");
        key_ca.write(dir.path(), "keys-ca.pem");
        let keys = TlsKeyServer::start(&key_ca).await;
        let certs = Certs::new();
        keys.serve("/remote", set(&[certs.remote.jwk("r1")]));
        keys.serve("/pep", set(&[certs.gateway.jwk("g1")]));
        let idp = Idp::start().await;
        let server_files = ca.write_server_files(dir.path(), &["127.0.0.1"]);
        let forwarded = free_port();
        let upstream = FakeMcpServer::new(&["read_file"]).spawn().await.unwrap();
        let l = lists(dir.path(), &keys, &certs, &opts);
        let path = write_config(dir.path(), &server_files, &idp, forwarded, &opts, &l);
        let cfg = load(&path, dir.path(), &upstream).unwrap();
        let (router, state) = attenuo_server::build(&cfg).unwrap();
        let running = Running::start(cfg, state.clone(), router).await;
        let h = Self {
            dir,
            ca,
            idp,
            keys,
            certs,
            server_files,
            forwarded,
            _upstream: upstream,
            running,
            state,
        };
        // `run` binds the forwarding listener before it serves the main one.
        let a = h
            .send(Via::Native(None), Method::GET, "/healthz", None, None)
            .await;
        assert_eq!(a.status, StatusCode::OK);
        h
    }

    async fn stop(self) {
        self.running.stop(self.state).await;
    }

    async fn send(
        &self,
        via: Via<'_>,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<&Value>,
    ) -> Answer {
        self.send_text(via, method, path, token, body.map(Value::to_string))
            .await
    }

    /// As [`Self::send`], with the JSON body as text.
    async fn send_text(
        &self,
        via: Via<'_>,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<String>,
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
            req = req.header("content-type", "application/json").body(b);
        }
        Answer::of(req.send().await.unwrap()).await
    }

    async fn token(&self, via: Via<'_>, body: &Value) -> Answer {
        self.send(via, Method::POST, "/token", None, Some(body))
            .await
    }

    /// A root token for `planner` from the dev mint.
    async fn root(&self) -> String {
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
        let root = self.root().await;
        self.token(
            via,
            &exchange_body(&root, actor, json!({"client_id": actor})),
        )
        .await
    }

    /// Hop 0 for `agent` with an ID token, by the certificate of `via`.
    async fn intake(&self, via: Via<'_>, agent: &str) -> Answer {
        let body = json!({
            "grant_type": EXCHANGE, "subject_token": self.idp.id_token("alice"),
            "subject_token_type": ID_TOKEN, "client_id": agent,
            "authorization_details": [{"type": "attenuo_capabilities",
                "capabilities": [{"server": "github", "tool": "read_file"}]}],
        });
        self.token(via, &body).await
    }

    /// Rewrite the config with `opts` and reload the agents.
    async fn reload(&self, opts: &Opts) -> Answer {
        let l = lists(self.dir.path(), &self.keys, &self.certs, opts);
        write_config(
            self.dir.path(),
            &self.server_files,
            &self.idp,
            self.forwarded,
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

    fn x5t(&self, token: &str) -> Option<String> {
        self.state
            .tenants()
            .default_tenant()
            .keys()
            .verifier
            .verify(token, now())
            .unwrap()
            .claims
            .cnf
            .and_then(|c| c.cert_thumbprint().map(str::to_owned))
    }

    /// The `exp` of a token this server issued.
    fn exp(&self, token: &str) -> i64 {
        self.state
            .tenants()
            .default_tenant()
            .keys()
            .verifier
            .verify(token, now())
            .unwrap()
            .claims
            .exp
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
}

/// An HTTP answer: status and body (JSON, or the `data:` line of an SSE answer).
#[derive(Debug)]
struct Answer {
    status: StatusCode,
    body: Value,
}

impl Answer {
    async fn of(resp: reqwest::Response) -> Self {
        let status = resp.status();
        let text = resp.text().await.unwrap();
        let body = serde_json::from_str(&text)
            .ok()
            .or_else(|| {
                text.lines()
                    .find_map(|l| l.strip_prefix("data:"))
                    .and_then(|d| serde_json::from_str(d.trim()).ok())
            })
            .unwrap_or(Value::Null);
        Self { status, body }
    }

    fn code(&self) -> &str {
        self.body["code"]
            .as_str()
            .or(self.body["error"]["data"]["reason"].as_str())
            .unwrap_or_default()
    }

    fn ok(&self, what: &str) {
        assert_eq!(self.status, StatusCode::OK, "{what}: {}", self.body);
    }

    /// Refused with 401 and `code`.
    fn refused(&self, code: &str, what: &str) {
        assert_eq!(
            self.status,
            StatusCode::UNAUTHORIZED,
            "{what}: {}",
            self.body
        );
        assert_eq!(self.code(), code, "{what}: {}", self.body);
    }

    fn access_token(&self) -> &str {
        self.body["access_token"].as_str().unwrap()
    }
}

fn exchange_body(parent: &str, actor: &str, extra: Value) -> Value {
    let mut body = json!({
        "grant_type": EXCHANGE, "subject_token": parent, "subject_token_type": JWT,
        "actor": actor,
        "authorization_details": [{"type": "attenuo_capabilities",
            "capabilities": [{"server": "github", "tool": "read_file"}]}],
    });
    for (k, v) in extra.as_object().unwrap() {
        body[k] = v.clone();
    }
    body
}

fn read_call() -> Value {
    json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
           "params": {"name": "read_file", "arguments": {"repo": "acme/api"}}})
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

/// The digest of a hop-0 record's arguments, for an ID token and no binding.
fn root_digest(h: &Harness, root: &str, agent: &str, client_cert: Value) -> String {
    let requested = h
        .state
        .tenants()
        .default_tenant()
        .keys()
        .verifier
        .verify(root, now())
        .unwrap()
        .chain
        .hops[0]
        .capabilities
        .clone();
    let args = json!({"agent": agent, "requested": requested, "credential": "id_token",
                      "idp": IDP, "agent_auth": "self_signed_tls_client_auth",
                      "dpop_bound": false, "client_cert": client_cert});
    attenuo_core::ToolCall::new("attenuo", "token.root", args).arguments_digest()
}

// --- authentication -----------------------------------------------------------------------

/// A certificate in an entry's inline `jwks` and one in its fetched `jwks_url` set
/// authenticate the agent at hop 0 and at an exchange, from the handshake and from the trusted
/// proxy. The records say `self_signed_tls_client_auth`, and `client_cert` names where the
/// certificate is registered (`x5c`), in the digest too. A pinned certificate's record is as
/// before.
#[tokio::test]
async fn a_certificate_in_the_key_set_authenticates_its_agent() {
    let h = Harness::start(Opts::default()).await;
    let c = &h.certs;
    for (agent, cert, from) in [
        ("inline", &c.inline, "jwks"),
        ("inline", &c.inline_next, "jwks"),
        ("remote", &c.remote, "jwks_url"),
    ] {
        for (via, source) in [
            (Via::Native(Some(cert)), "tls"),
            (Via::Fwd(Some(cert)), "forwarded"),
        ] {
            let what = format!("{agent} {source}");
            let a = h.intake(via, agent).await;
            a.ok(&what);
            let r = h.last("token.root").await;
            let member = json!({"x5t#S256": cert.x5t_s256(), "source": source, "x5c": from});
            assert_eq!(
                r["arguments_digest"],
                root_digest(&h, a.access_token(), agent, member),
                "{what}"
            );
            let a = h.exchange(via, agent).await;
            a.ok(&what);
            let r = h.last("token.exchange").await;
            assert_eq!(r["agents"][1], agent, "{what}: {r}");
        }
    }
    // A pinned certificate still authenticates its entry. Its record has no `x5c` member:
    // the digests in `cert_bound_tokens.rs` are unchanged.
    let a = h.exchange(Via::Native(Some(&c.pinned)), "pinned").await;
    a.ok("pinned");
    assert_eq!(h.last("token.exchange").await["agents"][1], "pinned");
    // No token is bound with the setting off.
    let a = h.intake(Via::Native(Some(&c.remote)), "remote").await;
    assert_eq!(h.x5t(a.access_token()), None);
    h.stop().await;
}

/// Every refusal is the one answer, 401 `client_authentication_failed`, and writes no record:
/// a certificate no key registers; one a key registers but expired; the certificate of an
/// entry whose keys carry `x5c` but which does not opt in; one the fetched set registers but
/// the config pins for another entry; the inline certificate of another entry.
#[tokio::test]
async fn every_refusal_is_the_one_answer() {
    let h = Harness::start(Opts::default()).await;
    let c = &h.certs;
    h.keys.serve(
        "/remote",
        set(&[c.remote.jwk("r1"), c.expired.jwk("old"), c.pinned.jwk("p1")]),
    );
    let before = h.audit().await.len();
    // A certificate that is not usable is refused before any lookup: no fetch at all.
    for via in [Via::Native(Some(&c.expired)), Via::Fwd(Some(&c.expired))] {
        h.exchange(via, "remote")
            .await
            .refused(FAILED, "an expired certificate, first");
    }
    assert_eq!(
        h.keys.hits("/remote"),
        0,
        "no fetch for an expired certificate"
    );
    for (via_cert, agent, what) in [
        (&c.stranger, "inline", "a certificate in no key set"),
        (&c.stranger, "remote", "a certificate in no fetched set"),
        (&c.expired, "remote", "an expired certificate in the set"),
        (&c.off, "off", "a key's x5c without the setting"),
        (
            &c.pinned,
            "remote",
            "a certificate pinned for another entry",
        ),
        (&c.inline, "remote", "another entry's inline certificate"),
        (&c.remote, "inline", "another entry's fetched certificate"),
        (&c.remote, "nobody", "an unknown id"),
    ] {
        for via in [Via::Native(Some(via_cert)), Via::Fwd(Some(via_cert))] {
            h.exchange(via, agent)
                .await
                .refused(FAILED, &format!("{what} ({via:?})"));
        }
    }
    // The certificates that are registered still work.
    h.exchange(Via::Native(Some(&c.remote)), "remote")
        .await
        .ok("remote");
    h.exchange(Via::Native(Some(&c.pinned)), "pinned")
        .await
        .ok("pinned");
    let records = h.audit().await;
    let exchanges = records[before..]
        .iter()
        .filter(|r| r["tool"] == "token.exchange")
        .count();
    assert_eq!(exchanges, 2, "a refusal writes no record");
    h.stop().await;
}

/// A fetched set with a bad `x5c` (another key's certificate, base64url) is refused whole, as
/// a set with a bad key is today: no certificate authenticates and no assertion verifies. A
/// key server that is down refuses the certificate the same way. Without the setting a set
/// with the same `x5c` is fine.
#[tokio::test]
async fn a_bad_or_missing_set_refuses_the_certificate() {
    let h = Harness::start(Opts {
        remote_path: "/bad",
        ..Opts::default()
    })
    .await;
    let c = &h.certs;
    let mut swapped = c.remote.jwk("r1");
    swapped["x5c"] = c.stranger.jwk("x")["x5c"].clone();
    let mut url_safe = c.remote.jwk("r1");
    url_safe["x5c"] =
        json!([base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(c.remote.der.as_ref())]);
    for bad in [swapped, url_safe] {
        h.keys.serve("/bad", set(&[bad, c.remote_next.jwk("r2")]));
        // A reload starts with an empty cache.
        h.reload(&Opts {
            remote_path: "/bad",
            ..Opts::default()
        })
        .await
        .ok("reload");
        for cert in [&c.remote, &c.remote_next] {
            h.exchange(Via::Native(Some(cert)), "remote")
                .await
                .refused(FAILED, "a set with a bad x5c");
        }
        let assertion = c.remote_next.sign_es256(
            &json!({"alg": "ES256", "kid": "r2", "typ": "JWT"}),
            &assertion_claims("remote"),
        );
        let root = h.root().await;
        h.token(
            Via::Native(None),
            &exchange_body(
                &root,
                "remote",
                json!({"client_assertion_type": ASSERTION_TYPE, "client_assertion": assertion}),
            ),
        )
        .await
        .refused(FAILED, "an assertion of a set with a bad x5c");
    }
    // Nothing served: the key server answers 404.
    h.reload(&Opts {
        remote_path: "/nothing",
        ..Opts::default()
    })
    .await
    .ok("reload");
    h.exchange(Via::Native(Some(&c.remote)), "remote")
        .await
        .refused(FAILED, "a key server that is down");
    h.stop().await;
}

/// The client rotates its certificate by publishing a new set: the new certificate works on
/// its first request, with no reload (a certificate the fresh set does not hold is a
/// refetch), and the old one stops once the set no longer holds it.
#[tokio::test]
async fn a_rotation_through_jwks_url_needs_no_reload() {
    let h = Harness::start(Opts::default()).await;
    let c = &h.certs;
    h.exchange(Via::Native(Some(&c.remote)), "remote")
        .await
        .ok("the first certificate");
    assert_eq!(h.keys.hits("/remote"), 1);
    // Both during the rotation.
    h.keys.serve(
        "/remote",
        set(&[c.remote.jwk("r1"), c.remote_next.jwk("r2")]),
    );
    h.exchange(Via::Fwd(Some(&c.remote_next)), "remote")
        .await
        .ok("the next certificate, from the proxy");
    assert_eq!(
        h.keys.hits("/remote"),
        2,
        "one refetch for the new certificate"
    );
    h.exchange(Via::Native(Some(&c.remote)), "remote")
        .await
        .ok("the first certificate, still in the set");
    // The old one leaves the set. A certificate the cached set still holds is not a refetch,
    // so the server sees the smaller set after the cache TTL. A reload with the same config
    // starts a new cache and shows it at once.
    h.keys.serve("/remote", set(&[c.remote_next.jwk("r2")]));
    let rotated = Opts {
        remote_path: "/remote",
        ..Opts::default()
    };
    let r = h.reload(&rotated).await;
    r.ok("reload");
    assert_eq!(r.body["agents"]["changed"], json!([]), "{}", r.body);
    h.exchange(Via::Native(Some(&c.remote_next)), "remote")
        .await
        .ok("the next certificate");
    h.exchange(Via::Native(Some(&c.remote)), "remote")
        .await
        .refused(FAILED, "the certificate that left the set");
    h.stop().await;
}

fn assertion_claims(client: &str) -> Value {
    let t = now().unix_timestamp();
    json!({"iss": client, "sub": client, "aud": ISSUER, "iat": t, "exp": t + 60,
           "jti": uuid::Uuid::new_v4().to_string()})
}

/// A key whose `x5c` registers a certificate is still a key for `private_key_jwt`, in an
/// inline set and in a fetched one.
#[tokio::test]
async fn a_key_with_x5c_still_signs_client_assertions() {
    let h = Harness::start(Opts::default()).await;
    let c = &h.certs;
    for (agent, cert, kid) in [("inline", &c.inline, "i1"), ("remote", &c.remote, "r1")] {
        let assertion = cert.sign_es256(
            &json!({"alg": "ES256", "kid": kid, "typ": "JWT"}),
            &assertion_claims(agent),
        );
        let root = h.root().await;
        let a = h
            .token(
                Via::Native(None),
                &exchange_body(
                    &root,
                    agent,
                    json!({"client_assertion_type": ASSERTION_TYPE,
                           "client_assertion": assertion}),
                ),
            )
            .await;
        a.ok(agent);
        assert_eq!(
            h.last("token.exchange").await["agents"][1],
            agent,
            "the exchange is the agent's"
        );
    }
    h.stop().await;
}

/// Under `[token] actor_auth = "actor_token"` client credentials are refused, a certificate
/// in a key set too: 400 `client_auth_not_accepted`, at hop 0 and at an exchange, and the key
/// set is never fetched for it.
#[tokio::test]
async fn actor_token_mode_refuses_a_certificate_in_the_key_set_without_a_fetch() {
    let h = Harness::start(Opts {
        actor_auth: Some("actor_token"),
        extra: format!(
            "[[actor_trust]]\nissuer = \"https://workload.test\"\njwks_url = \"{}\"\n\
             audience = \"{ISSUER}\"\nsubject_to_agent = \"sub\"\nallowed_algs = [\"EdDSA\"]\n\n",
            "http://127.0.0.1:9/jwks"
        ),
        ..Opts::default()
    })
    .await;
    let c = &h.certs;
    for via in [Via::Native(Some(&c.remote)), Via::Fwd(Some(&c.remote))] {
        for (a, what) in [
            (h.exchange(via, "remote").await, "exchange"),
            (h.intake(via, "remote").await, "hop 0"),
        ] {
            assert_eq!(
                a.status,
                StatusCode::BAD_REQUEST,
                "{what} {via:?}: {}",
                a.body
            );
            assert_eq!(
                a.code(),
                "client_auth_not_accepted",
                "{what} {via:?}: {}",
                a.body
            );
        }
    }
    assert_eq!(h.keys.hits("/remote"), 0, "no fetch for a refused method");
    h.stop().await;
}

// --- fetches ------------------------------------------------------------------------------

/// An anonymous caller with certificates of its own that names an entry with `jwks_url`
/// cannot make the server fetch the set more than the cache allows: one fetch, then one
/// refetch for a certificate the fresh set does not hold, then none within the 30 second
/// cooldown, however many requests and certificates. On the main listener the
/// unauthenticated limit then refuses the peer up front; on the forwarding listener a request
/// with a forwarded certificate still runs over the limit, and the cache still bounds it. A
/// set that fails to fetch is fetched again only after the backoff.
#[tokio::test]
async fn an_anonymous_caller_cannot_force_fetches() {
    let h = Harness::start(Opts {
        extra: "[limits]\ntoken_unauthenticated_requests_per_minute = 5\n\n".into(),
        ..Opts::default()
    })
    .await;
    let strangers: Vec<ClientCert> = (0..12).map(|i| ClientCert::new(&format!("s{i}"))).collect();
    let mut limited = 0;
    for s in &strangers {
        let a = h.exchange(Via::Native(Some(s)), "remote").await;
        match a.status {
            StatusCode::UNAUTHORIZED => assert_eq!(a.code(), FAILED, "{}", a.body),
            StatusCode::TOO_MANY_REQUESTS => limited += 1,
            other => panic!("{other}: {}", a.body),
        }
    }
    assert!(limited >= 6, "the peer was limited after five failures");
    assert_eq!(h.keys.hits("/remote"), 2, "one fetch and one refetch");
    for s in &strangers {
        let a = h.exchange(Via::Fwd(Some(s)), "remote").await;
        assert!(
            matches!(
                a.status,
                StatusCode::UNAUTHORIZED | StatusCode::TOO_MANY_REQUESTS
            ),
            "{}",
            a.body
        );
    }
    assert_eq!(
        h.keys.hits("/remote"),
        2,
        "the forwarding listener over its limit fetches nothing more"
    );
    // The agent itself still authenticates from the proxy, over the limit.
    h.exchange(Via::Fwd(Some(&h.certs.remote)), "remote")
        .await
        .ok("the agent's own certificate");
    // A key server that fails: one fetch, then the backoff.
    h.reload(&Opts {
        remote_path: "/down",
        ..Opts::default()
    })
    .await
    .ok("reload");
    for s in strangers.iter().take(6) {
        let a = h.exchange(Via::Fwd(Some(s)), "remote").await;
        assert_ne!(a.status, StatusCode::OK, "{}", a.body);
    }
    assert_eq!(
        h.keys.hits("/down"),
        1,
        "one failed fetch, then the backoff"
    );
    h.stop().await;
}

// --- certificate-bound tokens and ID-JAG --------------------------------------------------

/// With `tls_client_certificate_bound_access_tokens`, a token issued to a certificate from the
/// key set is bound to it, and is used with it as any bound token is. When the certificate
/// later leaves the set, it no longer authenticates the agent at `/token`, but the token
/// already bound to it keeps working with that certificate until it expires: the binding is
/// checked against the token's thumbprint, not the set (revoke the lease to end it).
#[tokio::test]
async fn a_bound_token_outlives_its_certificate_in_the_set() {
    let h = Harness::start(Opts {
        bound: true,
        ..Opts::default()
    })
    .await;
    let c = &h.certs;
    let a = h.exchange(Via::Native(Some(&c.remote)), "remote").await;
    a.ok("bound");
    let token = a.access_token().to_owned();
    assert_eq!(h.x5t(&token), Some(c.remote.x5t_s256()));
    assert_eq!(h.last("token.exchange").await["cert_bound"], true);
    let a = h.intake(Via::Native(Some(&c.inline)), "inline").await;
    a.ok("bound at hop 0");
    assert_eq!(h.x5t(a.access_token()), Some(c.inline.x5t_s256()));
    // A bound token never outlives its certificate, also one registered in a key set: a
    // certificate of the set that ends in ten minutes caps the token's `exp` there.
    let ends = now() + time::Duration::minutes(10);
    let short = ClientCert::with_dates("remote", now() - time::Duration::days(1), ends);
    h.keys
        .serve("/remote", set(&[c.remote.jwk("r1"), short.jwk("short")]));
    let a = h.exchange(Via::Native(Some(&short)), "remote").await;
    a.ok("a certificate that ends soon");
    assert_eq!(h.x5t(a.access_token()), Some(short.x5t_s256()));
    let exp = h.exp(a.access_token());
    assert!(
        exp <= ends.unix_timestamp(),
        "exp {exp} after notAfter {ends}"
    );
    assert!(exp > now().unix_timestamp() + 60, "exp {exp}");
    // Without the cap it would have run to its parent's `exp`, later than that.
    assert!(h.exp(&h.root().await) > ends.unix_timestamp());
    macro_rules! call {
        ($cert:expr) => {
            h.send(
                Via::Native($cert),
                Method::POST,
                "/mcp/github",
                Some(&token),
                Some(&read_call()),
            )
        };
    }
    call!(Some(&c.remote)).await.ok("with its certificate");
    call!(None)
        .await
        .refused("client_certificate_required", "without a certificate");
    call!(Some(&c.remote_next))
        .await
        .refused("client_certificate_mismatch", "with the next certificate");
    // The certificate leaves the set.
    h.keys.serve("/remote", set(&[c.remote_next.jwk("r2")]));
    h.reload(&Opts {
        bound: true,
        ..Opts::default()
    })
    .await
    .ok("reload");
    h.exchange(Via::Native(Some(&c.remote)), "remote")
        .await
        .refused(FAILED, "the old certificate at /token");
    call!(Some(&c.remote))
        .await
        .ok("the bound token, with the certificate that left the set");
    h.stop().await;
}

/// An ID-JAG bound to a certificate in the agent's fetched set is accepted at hop 0 from the
/// agent that authenticated with that certificate, and the root token is bound to it. One
/// bound to the agent's other certificate is `credential_cert_mismatch`.
#[tokio::test]
async fn an_id_jag_bound_to_a_certificate_in_the_set() {
    let h = Harness::start(Opts {
        bound: true,
        ..Opts::default()
    })
    .await;
    let c = &h.certs;
    h.keys.serve(
        "/remote",
        set(&[c.remote.jwk("r1"), c.remote_next.jwk("r2")]),
    );
    let jag_body = |jag: String| {
        json!({"grant_type": JWT_BEARER, "assertion": jag, "client_id": "remote",
               "authorization_details": [{"type": "attenuo_capabilities",
                   "capabilities": [{"server": "github", "tool": "read_file"}]}]})
    };
    for via in [Via::Native(Some(&c.remote)), Via::Fwd(Some(&c.remote))] {
        let jag = h.idp.id_jag("alice", "remote", Some(&c.remote));
        let a = h.token(via, &jag_body(jag)).await;
        a.ok(&format!("{via:?}"));
        assert_eq!(h.x5t(a.access_token()), Some(c.remote.x5t_s256()));
        let r = h.last("token.root").await;
        assert_eq!(r["cert_bound"], true, "{r}");
    }
    let jag = h.idp.id_jag("alice", "remote", Some(&c.remote_next));
    let a = h.token(Via::Native(Some(&c.remote)), &jag_body(jag)).await;
    assert_eq!(a.status, StatusCode::BAD_REQUEST, "{}", a.body);
    assert_eq!(a.code(), "credential_cert_mismatch", "{}", a.body);
    h.stop().await;
}

// --- reload, PEPs, startup ----------------------------------------------------------------

/// An agents reload that turns the setting off refuses the certificate on the next request of
/// a connection kept open, and names the entry under `changed`; turning it on again restores
/// it. The reload record's digest covers the setting.
#[tokio::test]
async fn an_agents_reload_applies_on_an_open_connection() {
    let h = Harness::start(Opts::default()).await;
    let c = &h.certs;
    let mut conn = h.connect(&c.inline).await;
    let body = |root: &str| exchange_body(root, "inline", json!({"client_id": "inline"}));
    let (status, v) = request_on(&mut conn, "/token", &body(&h.root().await)).await;
    assert_eq!(status, 200, "{v}");
    let off = Opts {
        inline_on: false,
        ..Opts::default()
    };
    let r = h.reload(&off).await;
    r.ok("reload");
    assert_eq!(r.body["agents"]["changed"], json!(["inline"]), "{}", r.body);
    let off_digest = r.body["agents"]["sha256"].clone();
    let (status, v) = request_on(&mut conn, "/token", &body(&h.root().await)).await;
    assert_eq!((status, v["code"].as_str()), (401, Some(FAILED)), "{v}");
    let r = h.reload(&Opts::default()).await;
    r.ok("reload");
    assert_eq!(r.body["agents"]["changed"], json!(["inline"]), "{}", r.body);
    assert_ne!(r.body["agents"]["sha256"], off_digest);
    let (status, v) = request_on(&mut conn, "/token", &body(&h.root().await)).await;
    assert_eq!(status, 200, "{v}");
    h.stop().await;
}

/// A PEP with `jwks_url` and the setting authenticates at the AuthZEN endpoints with a
/// certificate of its fetched set and `pep_id`, also in a batch; another certificate is the
/// one answer.
#[tokio::test]
async fn a_pep_authenticates_with_a_certificate_in_its_set() {
    let h = Harness::start(Opts::default()).await;
    let c = &h.certs;
    let root = h.root().await;
    let evaluation = json!({
        "pep_id": "gateway",
        "subject": {"type": "agent", "id": ""},
        "action": {"name": "read_file"},
        "resource": {"type": "tool", "id": "github/read_file"},
        "context": {"input": {"repo": "acme/api"}},
    });
    macro_rules! post {
        ($cert:expr, $path:expr, $body:expr) => {
            h.send(
                Via::Native(Some($cert)),
                Method::POST,
                $path,
                Some(&root),
                Some(&$body),
            )
        };
    }
    post!(&c.gateway, "/access/v1/evaluation", evaluation.clone())
        .await
        .ok("the PEP's certificate");
    assert_eq!(h.keys.hits("/pep"), 1);
    // With a pep_secret, at the top level or in an evaluation, the PEP authenticates with the
    // secret, so the certificate is not looked up: no refetch for a certificate not in the set.
    let mut with_secret = evaluation.clone();
    with_secret["pep_secret"] = json!("not-a-secret");
    let a = post!(&c.stranger, "/access/v1/evaluation", with_secret.clone()).await;
    assert_eq!(a.status, StatusCode::UNAUTHORIZED, "{}", a.body);
    let mut entry_secret = evaluation.clone();
    entry_secret["evaluations"] = json!([{"pep_id": "gateway", "pep_secret": "not-a-secret"}]);
    let a = post!(&c.stranger, "/access/v1/evaluations", entry_secret).await;
    assert_eq!(a.status, StatusCode::UNAUTHORIZED, "{}", a.body);
    assert_eq!(h.keys.hits("/pep"), 1, "no lookup next to a pep_secret");
    let mut batch = evaluation.clone();
    batch["evaluations"] = json!([{}, {"pep_id": "gateway"}]);
    let a = post!(&c.gateway, "/access/v1/evaluations", batch.clone()).await;
    a.ok("a batch");
    assert_eq!(a.body["evaluations"].as_array().unwrap().len(), 2);
    let a = post!(&c.stranger, "/access/v1/evaluation", evaluation.clone()).await;
    assert_eq!(a.status, StatusCode::UNAUTHORIZED, "{}", a.body);
    assert_eq!(a.body["error_description"], FAILED, "{}", a.body);
    let a = post!(&c.stranger, "/access/v1/evaluations", batch).await;
    assert_eq!(a.status, StatusCode::UNAUTHORIZED, "{}", a.body);
    // A batch that names many ids looks up only the entries with the setting.
    let mut many = evaluation.clone();
    many["evaluations"] = (0..200)
        .map(|i| json!({"pep_id": format!("pep-{i}")}))
        .chain([json!({"pep_id": "gateway"})])
        .collect();
    let a = post!(&c.stranger, "/access/v1/evaluations", many).await;
    assert_ne!(a.status, StatusCode::OK, "{}", a.body);
    assert_eq!(
        h.keys.hits("/pep"),
        2,
        "one fetch, one refetch for the stranger"
    );
    h.stop().await;
}

/// A PEP with `jwks_url` that authenticates with a client assertion is not affected by the
/// certificate setting: a body that names `pep_id` twice (the check takes the last one, as
/// every JSON member) still fetches the assertion's key and authenticates.
#[tokio::test]
async fn a_pep_assertion_with_a_duplicate_member_authenticates() {
    let h = Harness::start(Opts::default()).await;
    let c = &h.certs;
    let root = h.root().await;
    let assertion = c.gateway.sign_es256(
        &json!({"alg": "ES256", "kid": "g1", "typ": "JWT"}),
        &assertion_claims("gateway"),
    );
    let body = format!(
        r#"{{"pep_id": "nobody", "pep_id": "gateway",
            "client_assertion_type": "{ASSERTION_TYPE}", "client_assertion": "{assertion}",
            "subject": {{"type": "agent", "id": ""}}, "action": {{"name": "read_file"}},
            "resource": {{"type": "tool", "id": "github/read_file"}},
            "context": {{"input": {{"repo": "acme/api"}}}}}}"#
    );
    let a = h
        .send_text(
            Via::Native(None),
            Method::POST,
            "/access/v1/evaluation",
            Some(&root),
            Some(body),
        )
        .await;
    a.ok("an assertion next to a duplicate pep_id");
    assert_eq!(h.keys.hits("/pep"), 1);
    h.stop().await;
}

/// The startup refusals name the entry and never the file's content: a bad `x5c` in an
/// inline `jwks`, no key with `x5c`, the setting with pins, and the setting without a listener
/// that takes client certificates.
#[tokio::test]
async fn startup_refusals_name_the_entry() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Ca::new("x5c test server CA");
    let server_files = ca.write_server_files(dir.path(), &["127.0.0.1"]);
    let idp = Idp::start().await;
    let upstream = FakeMcpServer::new(&["read_file"]).spawn().await.unwrap();
    let cert = ClientCert::new("a");
    let other = ClientCert::new("b");
    let refusal = |lists: String| {
        let path = write_config(
            dir.path(),
            &server_files,
            &idp,
            free_port(),
            &Opts::default(),
            &lists,
        );
        let cfg = load(&path, dir.path(), &upstream).unwrap();
        format!(
            "{:#}",
            attenuo_server::build(&cfg)
                .err()
                .expect("the server must not start")
        )
    };
    let mut swapped = cert.jwk("k1");
    swapped["x5c"] = other.jwk("k2")["x5c"].clone();
    let e = refusal(format!(
        "[[agents]]\nid = \"coder\"\njwks = '{}'\ntls_client_cert_from_jwks = true\n",
        set(&[swapped])
    ));
    assert!(
        e.contains("[[agents]] `coder`: jwks: key 0 (kid `k1`): the public key of x5c certificate 0 is not this JWK's key"),
        "{e}"
    );
    let b64 = base64::engine::general_purpose::STANDARD.encode(other.der.as_ref());
    assert!(!e.contains(&b64[..24]), "{e}");
    let e = refusal(format!(
        "[[agents]]\nid = \"coder\"\njwks = '{}'\ntls_client_cert_from_jwks = true\n",
        set(&[cert.public_jwk("k1")])
    ));
    assert!(
        e.contains("`coder`: tls_client_cert_from_jwks = true needs a key with x5c"),
        "{e}"
    );
    let e = refusal(format!(
        "[[peps]]\nid = \"gw\"\njwks = '{}'\ntls_client_cert_from_jwks = true\n\
         tls_client_cert_sha256 = [\"{}\"]\n",
        set(&[cert.jwk("k1")]),
        cert.sha256_hex()
    ));
    assert!(
        e.contains(
            "[[peps]] `gw`: set tls_client_cert_sha256 or tls_client_cert_from_jwks, not both"
        ),
        "{e}"
    );
    // Without a listener that takes client certificates.
    let path = write_config(
        dir.path(),
        &server_files,
        &idp,
        free_port(),
        &Opts::default(),
        &format!(
            "[[agents]]\nid = \"coder\"\njwks = '{}'\ntls_client_cert_from_jwks = true\n",
            set(&[cert.jwk("k1")])
        ),
    );
    let mut cfg = load(&path, dir.path(), &upstream).unwrap();
    cfg.server.tls = None;
    cfg.server.forwarded_client_cert = None;
    let e = format!("{:#}", attenuo_server::build(&cfg).err().unwrap());
    assert!(
        e.contains("[[agents]] `coder`: tls_client_cert_from_jwks needs [server.tls]"),
        "{e}"
    );
}
