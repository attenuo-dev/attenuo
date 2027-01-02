//! Certificate-bound access tokens (RFC 8705 §3, ADR-0022): `[token]
//! tls_client_certificate_bound_access_tokens`. Real sockets through [`attenuo_server::run`],
//! the code `serve` runs, with the native TLS listener and the forwarding listener of ADR-0021.
//!
//! Covers: the binding at hop 0 and at an exchange (pinned and CA-issued certificates, from the
//! handshake and from a trusted proxy's header), `token_type`, the audit records, the setting
//! off by default, the refusal of DPoP with a certificate binding, every route that takes a
//! token (MCP `POST` and `GET`, `POST /token/renew`, the three AuthZEN routes,
//! `GET /approvals/{id}`, `POST /token` as subject token, the ext-authz adapter) with the bound
//! certificate, no certificate, another certificate, another certificate of the same CA with the
//! same SAN, and DPoP; children that keep the certificate; a DPoP parent that keeps the DPoP
//! rules; token confusion across listeners; certificate rotation; a token's lifetime capped at
//! its certificate's `notAfter`; and the startup refusals.

// Configs are built field by field, as in the other server tests.
#![allow(clippy::field_reassign_with_default)]

mod common;

use attenuo_audit::{ApprovalStore, LeaseRegistry};
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use attenuo_audit::LeaseCnf;
use attenuo_policy::{ArgType, ToolAttrs};
use attenuo_proxy::testing::{spawn_router, FakeMcpServer, Spawned};
use attenuo_proxy::{ExtAuthzRoute, UpstreamConfig};
use attenuo_server::{AppState, Config};
use attenuo_token::DpopKey;
use axum::routing::get;
use axum::{Json, Router};
use base64::Engine as _;
use common::tls::{Ca, ClientCert};
use common::{free_port, sha256_hex, Running};
use reqwest::{Method, StatusCode};
use serde_json::{json, Value};
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const ADMIN: &str = "cert-bound-test-admin-token-0123456789abcdef";
const ISSUER: &str = "https://attenuo.test";
const PUBLIC_URL: &str = "https://localhost:8443";
const IDP: &str = "https://idp.test";
const CLIENT_AUD: &str = "attenuo-client";
const EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const JWT: &str = "urn:ietf:params:oauth:token-type:jwt";
const ID_TOKEN: &str = "urn:ietf:params:oauth:token-type:id_token";
const JWT_BEARER: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const WORKLOAD: &str = "https://workload.test";
const SPIFFE_CODER: &str = "spiffe://example.org/ns/agents/sa/pki-coder";
const GATEWAY_SECRET: &str = "cert-bound-gateway-secret";

const REQUIRED: &str = "client_certificate_required";
const MISMATCH: &str = "client_certificate_mismatch";
const WITH_DPOP: &str = "dpop_with_certificate_binding";

/// Everything is allowed except a destructive call without an approval.
const POLICY: &str = r#"
@id("allow")
permit(principal, action, resource);

@id("confirm_destructive")
@obligation("approval")
forbid(principal, action, resource)
when { resource.destructive && !context.approval.present };
"#;

fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

fn uri_san(s: &str) -> rcgen::SanType {
    rcgen::SanType::URI(s.try_into().unwrap())
}

/// A fake IdP and workload issuer, one key each, and the key of the `private_key_jwt` agent
/// `jwt-agent`.
struct Idp {
    key: DpopKey,
    workload: DpopKey,
    agent_key: DpopKey,
    server: Spawned,
}

/// `key`'s public JWK with `kid`, as a JWK Set.
fn jwk_set(key: &DpopKey, kid: &str) -> Value {
    let mut jwk = key.public_jwk().clone();
    jwk["kid"] = kid.into();
    jwk["alg"] = "EdDSA".into();
    json!({ "keys": [jwk] })
}

impl Idp {
    async fn start() -> Self {
        let key = DpopKey::generate().unwrap();
        let workload = DpopKey::generate().unwrap();
        let (a, b) = (jwk_set(&key, "idp-1"), jwk_set(&workload, "wl-1"));
        let app = Router::new()
            .route(
                "/jwks",
                get(move || {
                    let d = a.clone();
                    async move { Json(d) }
                }),
            )
            .route(
                "/actor-jwks",
                get(move || {
                    let d = b.clone();
                    async move { Json(d) }
                }),
            );
        Self {
            key,
            workload,
            agent_key: DpopKey::generate().unwrap(),
            server: spawn_router(app).await.unwrap(),
        }
    }

    /// An ID-JAG for `sub` and the agent `client_id`, bound by `cnf` when given.
    fn id_jag(&self, sub: &str, client_id: &str, cnf: Option<Value>) -> String {
        let t = now().unix_timestamp();
        let mut claims = json!({"iss": IDP, "aud": ISSUER, "sub": sub, "client_id": client_id,
                                "iat": t, "exp": t + 300,
                                "jti": uuid::Uuid::new_v4().to_string()});
        if let Some(c) = cnf {
            claims["cnf"] = c;
        }
        self.key.sign_jws(
            &json!({"alg": "EdDSA", "kid": "idp-1", "typ": "oauth-id-jag+jwt"}),
            &claims,
        )
    }

    /// A workload-identity JWT for the agent `sub`, from the `[[actor_trust]]` issuer.
    fn actor_token(&self, sub: &str) -> String {
        let t = now().unix_timestamp();
        self.workload.sign_jws(
            &json!({"alg": "EdDSA", "kid": "wl-1", "typ": "JWT"}),
            &json!({"iss": WORKLOAD, "aud": ISSUER, "sub": sub, "iat": t, "exp": t + 300,
                    "jti": uuid::Uuid::new_v4().to_string()}),
        )
    }

    /// A `private_key_jwt` client assertion for `jwt-agent`.
    fn assertion(&self) -> String {
        let t = now().unix_timestamp();
        self.agent_key.sign_jws(
            &json!({"alg": "EdDSA", "kid": "agent-1", "typ": "JWT"}),
            &json!({"iss": "jwt-agent", "sub": "jwt-agent", "aud": ISSUER, "iat": t,
                    "exp": t + 60, "jti": uuid::Uuid::new_v4().to_string()}),
        )
    }

    fn id_token(&self, sub: &str) -> String {
        let t = now().unix_timestamp();
        self.key.sign_jws(
            &json!({"alg": "EdDSA", "kid": "idp-1", "typ": "JWT"}),
            &json!({"iss": IDP, "aud": CLIENT_AUD, "sub": sub, "iat": t, "exp": t + 300,
                    "jti": uuid::Uuid::new_v4().to_string()}),
        )
    }
}

/// The client certificates: self-signed ones pinned for `planner`, `coder` (two, for a
/// rotation) and `both` (with a secret), and two from one
/// intermediate CA with the same SAN URI, which both authenticate as `pki-coder`.
struct Certs {
    dir: tempfile::TempDir,
    planner: ClientCert,
    coder: ClientCert,
    coder_next: ClientCert,
    both: ClientCert,
    pki_coder: ClientCert,
    pki_coder_2: ClientCert,
}

impl Certs {
    fn new() -> Self {
        Self::until(None)
    }

    /// As [`Certs::new`], with `planner`, `coder` and `pki-coder` valid only until
    /// `not_after` when given.
    fn until(not_after: Option<OffsetDateTime>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = Ca::new("cert-bound test root CA");
        let mid = root.intermediate("cert-bound test intermediate CA");
        root.write(dir.path(), "ca.pem");
        let pinned = |name: &str| match not_after {
            Some(t) => ClientCert::with_dates(name, now() - time::Duration::days(1), t),
            None => ClientCert::new(name),
        };
        Self {
            planner: pinned("planner"),
            coder: pinned("coder"),
            coder_next: ClientCert::new("coder"),
            both: ClientCert::new("both"),
            pki_coder: mid.client(|p| {
                p.subject_alt_names = vec![uri_san(SPIFFE_CODER)];
                if let Some(t) = not_after {
                    p.not_after = t;
                }
            }),
            pki_coder_2: mid.client(|p| p.subject_alt_names = vec![uri_san(SPIFFE_CODER)]),
            dir,
        }
    }

    fn lists(&self, agent_jwks: &Value) -> String {
        let pin = |c: &ClientCert| format!("\"{}\"", c.sha256_hex());
        let ca = self.dir.path().join("ca.pem").display().to_string();
        format!(
            "[[agents]]\nid = \"planner\"\ntls_client_cert_sha256 = [{}]\n\n\
             [[agents]]\nid = \"coder\"\ntls_client_cert_sha256 = [{}, {}]\n\n\
             [[agents]]\nid = \"reviewer\"\nsecret_sha256 = \"{}\"\n\n\
             [[agents]]\nid = \"both\"\nsecret_sha256 = \"{}\"\ntls_client_cert_sha256 = [{}]\n\n\
             [[agents]]\nid = \"pki-coder\"\ntls_client_ca_pem_path = \"{ca}\"\n\
             tls_client_auth_san_uri = \"{SPIFFE_CODER}\"\n\n\
             [[agents]]\nid = \"jwt-agent\"\njwks = '{agent_jwks}'\n",
            pin(&self.planner),
            pin(&self.coder),
            pin(&self.coder_next),
            sha256_hex("reviewer-secret"),
            sha256_hex("both-secret"),
            pin(&self.both),
        )
    }
}

/// What a test changes in the config.
#[derive(Clone, Copy)]
struct Opts {
    /// `[token] tls_client_certificate_bound_access_tokens`.
    bound: bool,
    /// `[server.tls]` on the main listener, with `client_certificates = "optional"`.
    main_tls: bool,
    /// `[server.forwarded_client_cert]`, trusting `127.0.0.1` only.
    forwarded: bool,
    /// `[token] dpop`.
    dpop: &'static str,
    /// More sections, as TOML.
    extra: &'static str,
    /// `[issuer] issuer`. [`PUBLIC_URL`] turns OAuth discovery on (ADR-0031), and with it the
    /// canonical URL of `/mcp/github` that a token may be bound to (ADR-0032).
    issuer: &'static str,
}

impl Default for Opts {
    fn default() -> Self {
        Self {
            bound: true,
            main_tls: true,
            forwarded: true,
            dpop: "optional",
            extra: "",
            issuer: ISSUER,
        }
    }
}

fn write_config(
    dir: &Path,
    server_files: &(PathBuf, PathBuf),
    idp: &Idp,
    certs: &Certs,
    forwarded: SocketAddr,
    opts: Opts,
) -> PathBuf {
    let mut server = format!("[server]\npublic_url = \"{PUBLIC_URL}\"\n\n");
    if opts.main_tls {
        server += &format!(
            "[server.tls]\ncert_pem_path = \"{}\"\nkey_pem_path = \"{}\"\n\
             client_certificates = \"optional\"\n\n",
            server_files.0.display(),
            server_files.1.display(),
        );
    }
    if opts.forwarded {
        server += &format!(
            "[server.forwarded_client_cert]\nlisten = \"{forwarded}\"\n\
             trusted_peers = [\"127.0.0.1/32\"]\n\n"
        );
    }
    let path = dir.join("attenuo.toml");
    std::fs::write(
        &path,
        format!(
            "{server}[issuer]\nissuer = \"{}\"\nprivate_key_pem_path = \"{}\"\n\n\
             [audit]\nsqlite_path = \"{}\"\n\n\
             [admin]\ntoken = \"{ADMIN}\"\n\n\
             [dev]\nallow_root_mint = true\n\n{}\
             [token]\ndpop = \"{}\"\ntls_client_certificate_bound_access_tokens = {}\n\n\
             [[idps]]\nissuer = \"{IDP}\"\njwks_url = \"{}\"\nallowed_algs = [\"EdDSA\"]\n\
             client_ids = {{ planner = \"{CLIENT_AUD}\", \"pki-coder\" = \"{CLIENT_AUD}\", \
             both = \"{CLIENT_AUD}\" }}\n\n\
             [[actor_trust]]\nissuer = \"{WORKLOAD}\"\njwks_url = \"{}\"\naudience = \"{ISSUER}\"\n\
             subject_to_agent = \"sub\"\nallowed_algs = [\"EdDSA\"]\n\n\
             [[root_grants]]\nissuer = \"{IDP}\"\nagent = \"planner\"\ncapabilities = [\"github:*\"]\n\n\
             [[root_grants]]\nissuer = \"{IDP}\"\nagent = \"pki-coder\"\ncapabilities = [\"github:*\"]\n\n\
             [[root_grants]]\nissuer = \"{IDP}\"\nagent = \"both\"\ncapabilities = [\"github:*\"]\n\n{}",
            opts.issuer,
            dir.join("keys/issuer.pem").display(),
            dir.join("audit.sqlite").display(),
            opts.extra,
            opts.dpop,
            opts.bound,
            idp.server.url("/jwks"),
            idp.server.url("/actor-jwks"),
            certs.lists(&jwk_set(&idp.agent_key, "agent-1")),
        ),
    )
    .unwrap();
    path
}

/// The config of a test, with the policy, catalog, upstream and ext-authz route set in code.
fn load(path: &Path, dir: &Path, upstream: &Spawned) -> anyhow::Result<Config> {
    let mut cfg = Config::load(path)?;
    let policy = dir.join("policies.cedar");
    std::fs::write(&policy, POLICY).unwrap();
    cfg.policy.policies_path = Some(policy);
    let repo = || ToolAttrs::new().with_input("repo", ArgType::String);
    cfg.policy.catalog = BTreeMap::from([(
        "github".to_string(),
        BTreeMap::from([
            ("read_file".to_string(), repo().readonly(true)),
            ("delete_repo".to_string(), repo()),
        ]),
    )]);
    // `files` has no root grant and no catalog entry: it is only an endpoint whose URL a
    // token can name without holding a capability there (ADR-0032).
    cfg.upstreams = vec![
        UpstreamConfig::new("github", upstream.url("/mcp")),
        UpstreamConfig::new("files", upstream.url("/mcp")),
    ];
    cfg.ext_authz = vec![ExtAuthzRoute {
        server: "github".into(),
        secret_sha256: sha256_hex(GATEWAY_SECRET),
        dpop_url: None,
    }];
    Ok(cfg)
}

/// How a request reaches the server.
#[derive(Clone, Copy)]
enum Via<'a> {
    /// The main listener over TLS (`[server.tls]`), with this certificate in the handshake.
    Native(Option<&'a ClientCert>),
    /// The main listener without TLS.
    Plain,
    /// The forwarding listener, with the headers a trusted proxy sets for this certificate.
    Fwd(Option<&'a ClientCert>),
}

/// How a request carries the token.
#[derive(Clone, Copy, PartialEq)]
enum Auth {
    /// `Authorization: Bearer`.
    Bearer,
    /// `Authorization: Bearer` and a `DPoP` header (a well-formed proof by a fresh key).
    BearerAndProof,
    /// `Authorization: DPoP`, without a proof of its own (`extra` may hold one).
    DpopScheme,
}

struct Harness {
    dir: tempfile::TempDir,
    ca: Ca,
    idp: Idp,
    certs: Certs,
    forwarded: SocketAddr,
    opts: Opts,
    _upstream: Spawned,
    running: Running,
    state: Arc<AppState>,
}

/// What a stopped harness keeps for the next one: the directory (issuer key, audit log and
/// leases), the server CA, the IdP and the client certificates.
struct Kept {
    dir: tempfile::TempDir,
    ca: Ca,
    idp: Idp,
    certs: Certs,
}

impl Harness {
    async fn start(opts: Opts) -> Self {
        Self::start_on(opts, None).await
    }

    /// Start, on what a stopped harness kept when given.
    async fn start_on(opts: Opts, kept: Option<Kept>) -> Self {
        Self::start_clocked(opts, kept, attenuo_core::clock::system_clock()).await
    }

    /// Start with these client certificates, and the server reading the time from `clock`.
    async fn start_with_certs(
        opts: Opts,
        certs: Certs,
        clock: Arc<dyn attenuo_core::Clock>,
    ) -> Self {
        let kept = Kept {
            dir: tempfile::tempdir().unwrap(),
            ca: Ca::new("cert-bound test server CA"),
            idp: Idp::start().await,
            certs,
        };
        Self::start_clocked(opts, Some(kept), clock).await
    }

    async fn start_clocked(
        opts: Opts,
        kept: Option<Kept>,
        clock: Arc<dyn attenuo_core::Clock>,
    ) -> Self {
        let Kept {
            dir,
            ca,
            idp,
            certs,
        } = match kept {
            Some(k) => k,
            None => Kept {
                dir: tempfile::tempdir().unwrap(),
                ca: Ca::new("cert-bound test server CA"),
                idp: Idp::start().await,
                certs: Certs::new(),
            },
        };
        let server_files = ca.write_server_files(dir.path(), &["127.0.0.1"]);
        let forwarded = free_port();
        let upstream = FakeMcpServer::new(&["read_file", "delete_repo"])
            .spawn()
            .await
            .unwrap();
        let path = write_config(dir.path(), &server_files, &idp, &certs, forwarded, opts);
        let cfg = load(&path, dir.path(), &upstream).unwrap();
        let (router, state) = attenuo_server::build_with_clock(&cfg, clock).unwrap();
        let running = Running::start(cfg, state.clone(), router).await;
        let h = Self {
            dir,
            ca,
            idp,
            certs,
            forwarded,
            opts,
            _upstream: upstream,
            running,
            state,
        };
        // `run` binds the forwarding listener before it serves the main one.
        let a = h
            .send(h.main(None), Method::GET, "/healthz", None, None, &[])
            .await;
        assert_eq!(a.status, StatusCode::OK);
        h
    }

    async fn stop(self) {
        self.running.stop(self.state).await;
    }

    /// Stop, and keep what the next harness needs to serve the same tokens.
    async fn stop_keeping(self) -> Kept {
        self.running.stop(self.state).await;
        Kept {
            dir: self.dir,
            ca: self.ca,
            idp: self.idp,
            certs: self.certs,
        }
    }

    /// The main listener, with `cert` in the handshake when it is TLS.
    fn main<'a>(&self, cert: Option<&'a ClientCert>) -> Via<'a> {
        if self.opts.main_tls {
            Via::Native(cert)
        } else {
            Via::Plain
        }
    }

    /// One request. `token` goes in `Authorization` as `auth` says.
    async fn send(
        &self,
        via: Via<'_>,
        method: Method,
        path: &str,
        token: Option<(&str, Auth)>,
        body: Option<&Value>,
        extra: &[(&str, String)],
    ) -> Answer {
        let (client, url) = match via {
            Via::Native(cert) => {
                assert!(self.opts.main_tls);
                (self.ca.reqwest_client(cert), self.running.https_url(path))
            }
            Via::Plain => {
                assert!(!self.opts.main_tls);
                (plain_client(), self.running.url(path))
            }
            Via::Fwd(_) => (plain_client(), format!("http://{}{path}", self.forwarded)),
        };
        let mut req = client
            .request(method.clone(), url)
            .header("accept", "application/json, text/event-stream");
        if let Via::Fwd(Some(cert)) = via {
            for (k, v) in forwarded_headers(cert) {
                req = req.header(k, v);
            }
        }
        if let Some((t, auth)) = token {
            req = match auth {
                Auth::Bearer => req.bearer_auth(t),
                Auth::BearerAndProof => {
                    let key = DpopKey::generate().unwrap();
                    let proof = key.proof(
                        method.as_str(),
                        &format!("{PUBLIC_URL}{path}"),
                        Some(t),
                        now(),
                    );
                    req.bearer_auth(t).header("DPoP", proof)
                }
                Auth::DpopScheme => req.header("authorization", format!("DPoP {t}")),
            };
        }
        for (k, v) in extra {
            req = req.header(*k, v);
        }
        if let Some(b) = body {
            req = req.json(b);
        }
        Answer::of(req.send().await.unwrap()).await
    }

    /// `POST /token` with `body`.
    async fn token(&self, via: Via<'_>, body: &Value, extra: &[(&str, String)]) -> Answer {
        self.send(via, Method::POST, "/token", None, Some(body), extra)
            .await
    }

    /// A root token for `agent` from the dev mint (never bound to a certificate), bound to
    /// `key` when given.
    async fn dev_root(&self, key: Option<&DpopKey>) -> String {
        let extra: Vec<(&str, String)> = key
            .map(|k| {
                vec![(
                    "DPoP",
                    k.proof(
                        "POST",
                        &format!("{PUBLIC_URL}/admin/root-token"),
                        None,
                        now(),
                    ),
                )]
            })
            .unwrap_or_default();
        let a = self
            .send(
                self.main(None),
                Method::POST,
                "/admin/root-token",
                Some((ADMIN, Auth::Bearer)),
                Some(
                    &json!({"subject": "alice", "issuer": IDP, "agent": "planner",
                             "capabilities": ["github:*"]}),
                ),
                &extra,
            )
            .await;
        assert_eq!(a.status, StatusCode::OK, "{}", a.body);
        a.body["access_token"].as_str().unwrap().into()
    }

    /// A token for `actor`, exchanged from a fresh dev root by `cert` over `via`: bound to
    /// `cert` when the setting is on.
    async fn bound_to(&self, via: Via<'_>, actor: &str) -> String {
        let root = self.dev_root(None).await;
        let a = self
            .token(
                via,
                &exchange_body(&root, actor, json!({"client_id": actor})),
                &[],
            )
            .await;
        assert_eq!(a.status, StatusCode::OK, "{}", a.body);
        a.body["access_token"].as_str().unwrap().into()
    }

    fn cnf(&self, token: &str) -> Option<attenuo_token::Confirmation> {
        self.state
            .tenants()
            .default_tenant()
            .keys()
            .verifier
            .verify_ignoring_resources(token, now())
            .unwrap()
            .claims
            .cnf
    }

    fn x5t(&self, token: &str) -> Option<String> {
        self.cnf(token)
            .and_then(|c| c.cert_thumbprint().map(str::to_owned))
    }

    async fn audit(&self) -> Vec<Value> {
        let a = self
            .send(
                self.main(None),
                Method::GET,
                "/admin/audit?from=1&limit=1000",
                Some((ADMIN, Auth::Bearer)),
                None,
                &[],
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

    async fn count(&self, tool: &str) -> usize {
        self.audit()
            .await
            .iter()
            .filter(|r| r["tool"] == tool)
            .count()
    }
}

fn plain_client() -> reqwest::Client {
    reqwest::Client::builder().no_proxy().build().unwrap()
}

fn sf_binary(der: &[u8]) -> String {
    format!(
        ":{}:",
        base64::engine::general_purpose::STANDARD.encode(der)
    )
}

fn forwarded_headers(cert: &ClientCert) -> Vec<(&'static str, String)> {
    let mut h = vec![("Client-Cert", sf_binary(cert.der.as_ref()))];
    if !cert.chain.is_empty() {
        let chain: Vec<String> = cert.chain.iter().map(|c| sf_binary(c.as_ref())).collect();
        h.push(("Client-Cert-Chain", chain.join(", ")));
    }
    h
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

    /// The stable code: a REST error's `code`, the proxy's `error.data.reason`, or the
    /// ext-authz adapter's `error.data.code`.
    fn code(&self) -> &str {
        self.body["code"]
            .as_str()
            .or(self.body["error"]["data"]["reason"].as_str())
            .or(self.body["error"]["data"]["code"].as_str())
            .unwrap_or_default()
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
}

fn exchange_body(parent: &str, actor: &str, extra: Value) -> Value {
    let mut body = json!({
        "grant_type": EXCHANGE, "subject_token": parent, "subject_token_type": JWT,
        "actor": actor,
        "authorization_details": [{"type": "attenuo_capabilities",
            "capabilities": [{"server": "github", "tool": "read_file"},
                             {"server": "github", "tool": "delete_repo"}]}],
    });
    for (k, v) in extra.as_object().unwrap() {
        body[k] = v.clone();
    }
    body
}

fn intake_body(id_token: &str, extra: Value) -> Value {
    let mut body = json!({
        "grant_type": EXCHANGE, "subject_token": id_token, "subject_token_type": ID_TOKEN,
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

fn evaluation() -> Value {
    json!({
        "subject": {"type": "agent", "id": ""},
        "action": {"name": "read_file"},
        "resource": {"type": "tool", "id": "github/read_file"},
        "context": {"input": {"repo": "acme/api"}},
    })
}

/// A raw TCP connection to `addr` from `source`.
async fn tcp(addr: SocketAddr, source: IpAddr) -> tokio::net::TcpStream {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind(SocketAddr::new(source, 0)).unwrap();
    socket.connect(addr).await.unwrap()
}

/// One request on a raw connection, read to its end: (status, body).
async fn raw_request(
    stream: &mut tokio::net::TcpStream,
    path: &str,
    headers: &[(&str, String)],
) -> (u16, Value) {
    let extra: String = headers
        .iter()
        .map(|(k, v)| format!("{k}: {v}\r\n"))
        .collect();
    stream
        .write_all(
            format!(
                "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{extra}\
                 Content-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf).await;
    let text = String::from_utf8_lossy(&buf);
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    (status, serde_json::from_str(body).unwrap_or(Value::Null))
}

// --- issue --------------------------------------------------------------------------------

/// Hop 0 by a pinned certificate (handshake and forwarded) and by a CA-issued one, and an
/// exchange from an unbound parent: the token carries `cnf.x5t#S256` of the certificate,
/// `token_type` is `Bearer`, and the records say `cert_bound`, also in the digest. A client
/// that authenticated with its secret gets no binding, even over a connection with a
/// certificate.
#[tokio::test]
async fn tokens_are_bound_to_the_certificate_that_authenticated() {
    let h = Harness::start(Opts::default()).await;
    let c = &h.certs;
    for (via, cert, agent, how, source) in [
        (
            Via::Native(Some(&c.planner)),
            &c.planner,
            "planner",
            "self_signed_tls_client_auth",
            "tls",
        ),
        (
            Via::Fwd(Some(&c.planner)),
            &c.planner,
            "planner",
            "self_signed_tls_client_auth",
            "forwarded",
        ),
        (
            Via::Native(Some(&c.pki_coder)),
            &c.pki_coder,
            "pki-coder",
            "tls_client_auth",
            "tls",
        ),
        (
            Via::Fwd(Some(&c.pki_coder)),
            &c.pki_coder,
            "pki-coder",
            "tls_client_auth",
            "forwarded",
        ),
    ] {
        let a = h
            .token(
                via,
                &intake_body(&h.idp.id_token("alice"), json!({"client_id": agent})),
                &[],
            )
            .await;
        assert_eq!(a.status, StatusCode::OK, "{agent} {source}: {}", a.body);
        assert_eq!(a.body["token_type"], "Bearer", "{}", a.body);
        let root = a.body["access_token"].as_str().unwrap();
        assert_eq!(h.x5t(root), Some(cert.x5t_s256()), "{agent} {source}");
        assert_eq!(h.cnf(root).unwrap().key_thumbprint(), None);
        let r = h.last("token.root").await;
        assert_eq!(r["cert_bound"], true, "{r}");
        assert_ne!(r["dpop_bound"], true, "{r}");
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
                          "idp": IDP, "agent_auth": how, "dpop_bound": false,
                          "cert_bound": true,
                          "client_cert": {"x5t#S256": cert.x5t_s256(), "source": source}});
        assert_eq!(
            r["arguments_digest"],
            attenuo_core::ToolCall::new("attenuo", "token.root", args).arguments_digest()
        );
    }

    // An exchange from an unbound parent, by the actor's certificate.
    let child = h.bound_to(Via::Native(Some(&c.coder)), "coder").await;
    assert_eq!(h.x5t(&child), Some(c.coder.x5t_s256()));
    let r = h.last("token.exchange").await;
    assert_eq!(r["cert_bound"], true, "{r}");
    let child = h.bound_to(Via::Fwd(Some(&c.coder)), "coder").await;
    assert_eq!(h.x5t(&child), Some(c.coder.x5t_s256()));

    // A secret decides over the certificate: no binding, no `cert_bound`.
    let a = h
        .token(
            Via::Native(Some(&c.both)),
            &intake_body(
                &h.idp.id_token("alice"),
                json!({"client_id": "both", "client_secret": "both-secret"}),
            ),
            &[],
        )
        .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    assert_eq!(h.cnf(a.body["access_token"].as_str().unwrap()), None);
    let r = h.last("token.root").await;
    assert!(r.get("cert_bound").is_none(), "{r}");
    let root = h.dev_root(None).await;
    let a = h
        .token(
            Via::Native(Some(&c.coder)),
            &exchange_body(
                &root,
                "reviewer",
                json!({"client_id": "reviewer", "client_secret": "reviewer-secret"}),
            ),
            &[],
        )
        .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    assert_eq!(h.cnf(a.body["access_token"].as_str().unwrap()), None);
    assert!(h.last("token.exchange").await.get("cert_bound").is_none());
    h.stop().await;
}

/// Off by default: the same requests get unbound tokens, and no record says `cert_bound`.
#[tokio::test]
async fn the_setting_is_off_by_default() {
    assert!(
        !Config::default()
            .token
            .tls_client_certificate_bound_access_tokens
    );
    let h = Harness::start(Opts {
        bound: false,
        ..Opts::default()
    })
    .await;
    let c = &h.certs;
    let a = h
        .token(
            Via::Native(Some(&c.planner)),
            &intake_body(&h.idp.id_token("alice"), json!({"client_id": "planner"})),
            &[],
        )
        .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    assert_eq!(a.body["token_type"], "Bearer");
    let root = a.body["access_token"].as_str().unwrap().to_owned();
    assert_eq!(h.cnf(&root), None);
    let child = h.bound_to(Via::Fwd(Some(&c.coder)), "coder").await;
    assert_eq!(h.cnf(&child), None);
    // A bearer token, usable without a certificate.
    let a = h
        .send(
            Via::Native(None),
            Method::POST,
            "/mcp/github",
            Some((&child, Auth::Bearer)),
            Some(&read_call()),
            &[],
        )
        .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    assert!(a.body.get("result").is_some(), "{}", a.body);
    assert!(h
        .audit()
        .await
        .iter()
        .all(|r| r.get("cert_bound").is_none()));
    h.stop().await;
}

/// A token has one binding: a request that would bind to the certificate and carries a DPoP
/// proof is refused (400), at hop 0 and at an exchange of an unbound or certificate-bound
/// parent, `subject_token_dpop` included. Nothing is issued.
#[tokio::test]
async fn dpop_with_a_certificate_binding_is_refused_at_issue() {
    let h = Harness::start(Opts::default()).await;
    let c = &h.certs;
    let key = DpopKey::generate().unwrap();
    let proof = || {
        vec![(
            "DPoP",
            key.proof("POST", &format!("{PUBLIC_URL}/token"), None, now()),
        )]
    };
    // The dev mint writes `token.root` records too: take the parents first.
    let root = h.dev_root(None).await;
    let bound = h.bound_to(Via::Native(Some(&c.coder)), "coder").await;
    let roots = h.count("token.root").await;
    let exchanges = h.count("token.exchange").await;
    for via in [Via::Native(Some(&c.planner)), Via::Fwd(Some(&c.planner))] {
        let a = h
            .token(
                via,
                &intake_body(&h.idp.id_token("alice"), json!({"client_id": "planner"})),
                &proof(),
            )
            .await;
        assert_eq!(a.status, StatusCode::BAD_REQUEST, "{}", a.body);
        assert_eq!(a.body["error"], "invalid_request");
        assert_eq!(a.code(), WITH_DPOP);
    }
    let a = h
        .token(
            Via::Native(Some(&c.coder)),
            &exchange_body(&root, "coder", json!({"client_id": "coder"})),
            &proof(),
        )
        .await;
    assert_eq!(a.status, StatusCode::BAD_REQUEST, "{}", a.body);
    assert_eq!(a.code(), WITH_DPOP);
    let reviewer = || json!({"client_id": "reviewer", "client_secret": "reviewer-secret"});
    let a = h
        .token(
            Via::Native(Some(&c.coder)),
            &exchange_body(&bound, "reviewer", reviewer()),
            &proof(),
        )
        .await;
    assert_eq!(a.status, StatusCode::BAD_REQUEST, "{}", a.body);
    assert_eq!(a.code(), WITH_DPOP);
    let sign_off = key.sign_off(
        &format!("{PUBLIC_URL}/token"),
        &bound,
        key.thumbprint(),
        "reviewer",
        now(),
    );
    let mut with_sign_off = reviewer();
    with_sign_off["subject_token_dpop"] = sign_off.into();
    let a = h
        .token(
            Via::Native(Some(&c.coder)),
            &exchange_body(&bound, "reviewer", with_sign_off),
            &[],
        )
        .await;
    assert_eq!(a.status, StatusCode::BAD_REQUEST, "{}", a.body);
    assert_eq!(a.code(), WITH_DPOP);
    assert_eq!(h.count("token.root").await, roots);
    assert_eq!(h.count("token.exchange").await, exchanges);
    h.stop().await;
}

// --- every route that takes a token ---------------------------------------------------------

/// Every route that takes a token, with a token bound to a CA-issued certificate: accepted with
/// that certificate (handshake or forwarded); refused with none, with a pinned certificate of
/// another agent, with another certificate of the same CA and the same SAN (which
/// authenticates as the same agent), with a DPoP proof and with the `DPoP` scheme.
#[tokio::test]
async fn every_route_enforces_the_binding() {
    let h = Harness::start(Opts::default()).await;
    let c = &h.certs;
    let token = h
        .bound_to(Via::Native(Some(&c.pki_coder)), "pki-coder")
        .await;
    assert_eq!(h.x5t(&token), Some(c.pki_coder.x5t_s256()));
    assert_ne!(c.pki_coder.x5t_s256(), c.pki_coder_2.x5t_s256());

    // An approval of this run, for `GET /approvals/{id}`.
    let a = h
        .send(
            Via::Native(Some(&c.pki_coder)),
            Method::POST,
            "/mcp/github",
            Some((&token, Auth::Bearer)),
            Some(&json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                         "params": {"name": "delete_repo", "arguments": {"repo": "acme/api"}}})),
            &[],
        )
        .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    assert_eq!(
        a.body["error"]["data"]["reason"], "approval_required",
        "{}",
        a.body
    );
    let approval = a.body["error"]["data"]["approval_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let mut batch = evaluation();
    batch["evaluations"] = json!([{}, {}]);
    let search = json!({"subject": {"type": "agent", "id": ""},
                        "resource": {"type": "mcp_server", "id": "github"}});
    let approval_path = format!("/approvals/{approval}");
    let routes: Vec<(Method, &str, Option<Value>)> = vec![
        (Method::POST, "/mcp/github", Some(read_call())),
        // A JSON-RPC batch: one token check for the whole request.
        (
            Method::POST,
            "/mcp/github",
            Some(json!([read_call(), {"jsonrpc": "2.0", "id": 9, "method": "tools/list"}])),
        ),
        (Method::GET, "/mcp/github", None),
        (Method::DELETE, "/mcp/github", None),
        (Method::POST, "/token/renew", None),
        (Method::POST, "/access/v1/evaluation", Some(evaluation())),
        (Method::POST, "/access/v1/evaluations", Some(batch)),
        (Method::POST, "/access/v1/search/action", Some(search)),
        (Method::GET, &approval_path, None),
    ];
    for (method, path, body) in &routes {
        let send = |via, auth| {
            h.send(
                via,
                method.clone(),
                path,
                Some((&token, auth)),
                body.as_ref(),
                &[],
            )
        };
        for via in [
            Via::Native(Some(&c.pki_coder)),
            Via::Fwd(Some(&c.pki_coder)),
        ] {
            let a = send(via, Auth::Bearer).await;
            assert_ne!(a.status, StatusCode::UNAUTHORIZED, "{path}: {}", a.body);
            // `GET` and `DELETE` reach the upstream, which answers as it does (405, 400).
            assert!(
                a.status == StatusCode::OK || (*method != Method::POST && path.starts_with("/mcp")),
                "{method} {path}: {} {}",
                a.status,
                a.body
            );
        }
        send(Via::Native(None), Auth::Bearer)
            .await
            .refused(REQUIRED, &format!("{path} native, no certificate"));
        send(Via::Fwd(None), Auth::Bearer)
            .await
            .refused(REQUIRED, &format!("{path} forwarded, no header"));
        for other in [&c.planner, &c.pki_coder_2] {
            send(Via::Native(Some(other)), Auth::Bearer)
                .await
                .refused(MISMATCH, &format!("{path} native, other certificate"));
            send(Via::Fwd(Some(other)), Auth::Bearer)
                .await
                .refused(MISMATCH, &format!("{path} forwarded, other certificate"));
        }
        for auth in [Auth::BearerAndProof, Auth::DpopScheme] {
            send(Via::Native(Some(&c.pki_coder)), auth)
                .await
                .refused(WITH_DPOP, &format!("{path} with DPoP"));
            send(Via::Fwd(Some(&c.pki_coder)), auth)
                .await
                .refused(WITH_DPOP, &format!("{path} forwarded with DPoP"));
        }
    }

    // The records of the accepted requests say `cert_bound`.
    let records = h.audit().await;
    let call = records.iter().rfind(|r| r["tool"] == "read_file").unwrap();
    assert_eq!(call["cert_bound"], true, "{call}");
    assert_ne!(call["dpop_bound"], true, "{call}");
    let renew = h.last("lease.renew").await;
    assert_eq!(renew["cert_bound"], true, "{renew}");

    // The second certificate authenticates as `pki-coder` in its own right.
    let other = h
        .bound_to(Via::Fwd(Some(&c.pki_coder_2)), "pki-coder")
        .await;
    assert_eq!(h.x5t(&other), Some(c.pki_coder_2.x5t_s256()));

    // `POST /token` with it as the subject token: the same certificate only.
    let ex = || {
        exchange_body(
            &token,
            "reviewer",
            json!({"client_id": "reviewer", "client_secret": "reviewer-secret"}),
        )
    };
    let before = h.count("token.exchange").await;
    for via in [
        Via::Native(Some(&c.pki_coder_2)),
        Via::Fwd(Some(&c.pki_coder_2)),
    ] {
        h.token(via, &ex(), &[])
            .await
            .refused(MISMATCH, "exchange, same CA and SAN");
    }
    assert_eq!(h.count("token.exchange").await, before);
    // (One exchange per subject token and actor: a second is a replay.)
    let a = h.token(Via::Fwd(Some(&c.pki_coder)), &ex(), &[]).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    assert_eq!(
        h.x5t(a.body["access_token"].as_str().unwrap()),
        Some(c.pki_coder.x5t_s256())
    );

    // The ext-authz adapter never sees the agent's certificate: the gateway's own certificate
    // is not the agent's, so a certificate-bound token is refused there. (The forwarding
    // listener does not serve the adapter at all.)
    for via in [
        Via::Native(Some(&c.pki_coder)),
        Via::Fwd(Some(&c.pki_coder)),
    ] {
        let a = h
            .send(
                via,
                Method::POST,
                "/ext-authz/v1/mcp/github",
                Some((&token, Auth::Bearer)),
                Some(&read_call()),
                &[
                    ("x-attenuo-gateway-secret", GATEWAY_SECRET.into()),
                    ("x-envoy-auth-partial-body", "false".into()),
                ],
            )
            .await;
        match via {
            Via::Fwd(_) => assert_eq!(a.status, StatusCode::NOT_FOUND, "{}", a.body),
            _ => a.refused(REQUIRED, "ext-authz"),
        }
    }
    h.stop().await;
}

// --- exchange -------------------------------------------------------------------------------

/// The child of a certificate-bound token is bound to the same certificate, whoever it is for
/// and however that actor authenticated, and the request must show that certificate. Another
/// holder's certificate, no certificate and a secret with another certificate are refused, and
/// nothing is issued.
#[tokio::test]
async fn children_keep_the_certificate() {
    let h = Harness::start(Opts::default()).await;
    let c = &h.certs;
    // planner (dev mint, unbound) -> coder, bound to coder's certificate.
    let parent = h.bound_to(Via::Native(Some(&c.coder)), "coder").await;
    let x5t = Some(c.coder.x5t_s256());
    let reviewer = || json!({"client_id": "reviewer", "client_secret": "reviewer-secret"});

    let before = h.count("token.exchange").await;
    // Other holders: their own certificates are not the bound one.
    for via in [Via::Native(Some(&c.both)), Via::Fwd(Some(&c.both))] {
        h.token(
            via,
            &exchange_body(&parent, "both", json!({"client_id": "both"})),
            &[],
        )
        .await
        .refused(MISMATCH, "both's certificate");
    }
    for via in [
        Via::Native(Some(&c.pki_coder)),
        Via::Fwd(Some(&c.pki_coder)),
    ] {
        h.token(
            via,
            &exchange_body(&parent, "pki-coder", json!({"client_id": "pki-coder"})),
            &[],
        )
        .await
        .refused(MISMATCH, "pki-coder's certificate");
    }
    // No certificate: a secret alone cannot take the child.
    for via in [Via::Native(None), Via::Fwd(None)] {
        h.token(via, &exchange_body(&parent, "reviewer", reviewer()), &[])
            .await
            .refused(REQUIRED, "no certificate");
    }
    // A secret with another agent's certificate on the connection.
    for via in [Via::Native(Some(&c.planner)), Via::Fwd(Some(&c.planner))] {
        h.token(via, &exchange_body(&parent, "reviewer", reviewer()), &[])
            .await
            .refused(MISMATCH, "secret, other certificate");
    }
    assert_eq!(h.count("token.exchange").await, before);

    // An actor that authenticates by its secret, over a connection with the bound certificate:
    // its child is bound to that certificate, not unbound.
    let a = h
        .token(
            Via::Native(Some(&c.coder)),
            &exchange_body(&parent, "reviewer", reviewer()),
            &[],
        )
        .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    assert_eq!(a.body["token_type"], "Bearer");
    let child = a.body["access_token"].as_str().unwrap().to_owned();
    assert_eq!(h.x5t(&child), x5t);
    let r = h.last("token.exchange").await;
    assert_eq!(r["cert_bound"], true, "{r}");
    // A grandchild, through the forwarding listener, for an agent with a pin of its own: bound
    // to the first certificate still, so `both` could not use it with its own.
    let a = h
        .token(
            Via::Fwd(Some(&c.coder)),
            &exchange_body(
                &child,
                "both",
                json!({"client_id": "both", "client_secret": "both-secret"}),
            ),
            &[],
        )
        .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    let grandchild = a.body["access_token"].as_str().unwrap().to_owned();
    assert_eq!(h.x5t(&grandchild), x5t);
    h.send(
        Via::Native(Some(&c.both)),
        Method::POST,
        "/mcp/github",
        Some((&grandchild, Auth::Bearer)),
        Some(&read_call()),
        &[],
    )
    .await
    .refused(MISMATCH, "grandchild with both's own certificate");
    h.stop().await;
}

/// A key-bound parent keeps today's DPoP rules exactly, with the setting on and an actor that
/// authenticates with its certificate: the child is key-bound, and without a proof the
/// exchange is refused as before.
#[tokio::test]
async fn a_dpop_parent_keeps_the_dpop_rules() {
    let h = Harness::start(Opts::default()).await;
    let c = &h.certs;
    let key = DpopKey::generate().unwrap();
    let root = h.dev_root(Some(&key)).await;
    assert_eq!(
        h.cnf(&root).unwrap().key_thumbprint(),
        Some(key.thumbprint())
    );
    let ex = || exchange_body(&root, "coder", json!({"client_id": "coder"}));
    // No proof: the DPoP refusal of today, not a certificate binding.
    h.token(Via::Native(Some(&c.coder)), &ex(), &[])
        .await
        .refused("dpop_required", "DPoP parent without a proof");
    // With the parent's proof: a child bound to the same key, `token_type` DPoP.
    let proof = key.proof("POST", &format!("{PUBLIC_URL}/token"), Some(&root), now());
    let a = h
        .token(Via::Native(Some(&c.coder)), &ex(), &[("DPoP", proof)])
        .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    assert_eq!(a.body["token_type"], "DPoP");
    let child = a.body["access_token"].as_str().unwrap();
    assert_eq!(
        h.cnf(child).unwrap().key_thumbprint(),
        Some(key.thumbprint())
    );
    let r = h.last("token.exchange").await;
    assert_eq!(r["dpop_bound"], true, "{r}");
    assert!(r.get("cert_bound").is_none(), "{r}");
    h.stop().await;
}

// --- token confusion ------------------------------------------------------------------------

/// A certificate-bound token replayed where no certificate is shown: on the plain main
/// listener, with a `Client-Cert` header on it, from an untrusted peer of the forwarding
/// listener, and (without the forwarded section) with a header the server ignores.
#[tokio::test]
async fn a_bound_token_is_useless_without_its_certificate() {
    // A plain main listener next to the forwarding listener.
    let h = Harness::start(Opts {
        main_tls: false,
        ..Opts::default()
    })
    .await;
    let c = &h.certs;
    let token = h.bound_to(Via::Fwd(Some(&c.coder)), "coder").await;
    assert_eq!(h.x5t(&token), Some(c.coder.x5t_s256()));
    // The untrusted-peer step needs a second loopback address; the rest runs everywhere.
    let second_address = attenuo_proxy::testing::second_loopback_available([127, 0, 0, 2].into());
    for (method, path, body) in [
        (Method::POST, "/mcp/github", Some(read_call())),
        (Method::POST, "/token/renew", None),
        (Method::POST, "/access/v1/evaluation", Some(evaluation())),
    ] {
        h.send(
            Via::Plain,
            method.clone(),
            path,
            Some((&token, Auth::Bearer)),
            body.as_ref(),
            &[],
        )
        .await
        .refused(REQUIRED, &format!("{path} on the plain listener"));
        // A `Client-Cert` header on the plain listener is refused before any route.
        let a = h
            .send(
                Via::Plain,
                method.clone(),
                path,
                Some((&token, Auth::Bearer)),
                body.as_ref(),
                &forwarded_headers(&c.coder),
            )
            .await;
        assert_eq!(a.status, StatusCode::BAD_REQUEST, "{path}: {}", a.body);
        assert_eq!(a.code(), "client_cert_header_not_accepted");
        // The right header from a peer the forwarding listener does not trust.
        if second_address {
            let mut conn = tcp(h.forwarded, "127.0.0.2".parse().unwrap()).await;
            let mut headers = forwarded_headers(&c.coder);
            headers.push(("Authorization", format!("Bearer {token}")));
            headers.push(("X-Forwarded-For", "127.0.0.1".into()));
            let (status, v) = raw_request(&mut conn, path, &headers).await;
            assert_eq!(status, 403, "{path}: {v}");
            assert_eq!(v["code"], "forwarded_peer_not_trusted", "{v}");
        }
    }
    // The child exchange on the plain listener: refused too.
    h.token(
        Via::Plain,
        &exchange_body(
            &token,
            "reviewer",
            json!({"client_id": "reviewer", "client_secret": "reviewer-secret"}),
        ),
        &[],
    )
    .await
    .refused(REQUIRED, "exchange on the plain listener");
    // The ext-authz adapter on the plain listener.
    h.send(
        Via::Plain,
        Method::POST,
        "/ext-authz/v1/mcp/github",
        Some((&token, Auth::Bearer)),
        Some(&read_call()),
        &[
            ("x-attenuo-gateway-secret", GATEWAY_SECRET.into()),
            ("x-envoy-auth-partial-body", "false".into()),
        ],
    )
    .await
    .refused(REQUIRED, "ext-authz on the plain listener");
    h.stop().await;

    // Without the forwarded section the header is ignored: it never stands in for a
    // handshake certificate.
    let h = Harness::start(Opts {
        forwarded: false,
        ..Opts::default()
    })
    .await;
    let c = &h.certs;
    let token = h.bound_to(Via::Native(Some(&c.coder)), "coder").await;
    h.send(
        Via::Native(None),
        Method::POST,
        "/mcp/github",
        Some((&token, Auth::Bearer)),
        Some(&read_call()),
        &forwarded_headers(&c.coder),
    )
    .await
    .refused(REQUIRED, "ignored header, no handshake certificate");
    h.send(
        Via::Native(Some(&c.planner)),
        Method::POST,
        "/mcp/github",
        Some((&token, Auth::Bearer)),
        Some(&read_call()),
        &forwarded_headers(&c.coder),
    )
    .await
    .refused(MISMATCH, "ignored header, other handshake certificate");
    h.stop().await;
}

/// A bound token dies with its certificate: after a rotation the agent authenticates with the
/// new certificate, but its old tokens are refused; a new token is bound to the new one.
#[tokio::test]
async fn a_rotated_certificate_does_not_carry_the_binding() {
    let h = Harness::start(Opts::default()).await;
    let c = &h.certs;
    let old = h.bound_to(Via::Native(Some(&c.coder)), "coder").await;
    for via in [
        Via::Native(Some(&c.coder_next)),
        Via::Fwd(Some(&c.coder_next)),
    ] {
        h.send(
            via,
            Method::POST,
            "/mcp/github",
            Some((&old, Auth::Bearer)),
            Some(&read_call()),
            &[],
        )
        .await
        .refused(MISMATCH, "old token, new certificate");
        h.token(
            via,
            &exchange_body(&old, "coder", json!({"client_id": "coder"})),
            &[],
        )
        .await
        .refused(
            MISMATCH,
            "exchange of the old token with the new certificate",
        );
    }
    let new = h.bound_to(Via::Native(Some(&c.coder_next)), "coder").await;
    assert_eq!(h.x5t(&new), Some(c.coder_next.x5t_s256()));
    let a = h
        .send(
            Via::Native(Some(&c.coder_next)),
            Method::POST,
            "/mcp/github",
            Some((&new, Auth::Bearer)),
            Some(&read_call()),
            &[],
        )
        .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    assert!(a.body.get("result").is_some(), "{}", a.body);
    h.stop().await;
}

/// Rotating the server's own certificate (`POST /admin/tls/reload`) does not touch client
/// certificates: a token bound to the agent's certificate before the reload still works with
/// it after, on new connections that see the new server certificate, and still needs it.
#[tokio::test]
async fn a_bound_token_survives_a_server_certificate_reload() {
    use rustls::pki_types::pem::PemObject;
    use sha2::Digest;
    let h = Harness::start(Opts {
        forwarded: false,
        ..Opts::default()
    })
    .await;
    let c = &h.certs;
    let token = h.bound_to(Via::Native(Some(&c.coder)), "coder").await;
    assert_eq!(h.x5t(&token), Some(c.coder.x5t_s256()));
    let leaf_sha256 = || {
        let pem = std::fs::read(h.dir.path().join("server.crt")).unwrap();
        let der: rustls::pki_types::CertificateDer<'static> =
            rustls::pki_types::CertificateDer::pem_slice_iter(&pem)
                .next()
                .unwrap()
                .unwrap();
        hex::encode(sha2::Sha256::digest(der.as_ref()))
    };
    let before = leaf_sha256();
    h.ca.write_server_files(h.dir.path(), &["127.0.0.1"]);
    let after = leaf_sha256();
    assert_ne!(before, after);
    let a = h
        .send(
            h.main(None),
            Method::POST,
            "/admin/tls/reload",
            Some((ADMIN, Auth::Bearer)),
            None,
            &[],
        )
        .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    assert_eq!(a.body["previous_certificate_sha256"], before.as_str());
    assert_eq!(a.body["certificate_sha256"], after.as_str());
    // Each `send` is a new connection, so every request below sees the new server
    // certificate. The bound token works with its certificate on every route tried.
    let a = h
        .send(
            Via::Native(Some(&c.coder)),
            Method::POST,
            "/mcp/github",
            Some((&token, Auth::Bearer)),
            Some(&read_call()),
            &[],
        )
        .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    assert!(a.body.get("result").is_some(), "{}", a.body);
    let a = h
        .send(
            Via::Native(Some(&c.coder)),
            Method::POST,
            "/access/v1/evaluation",
            Some((&token, Auth::Bearer)),
            Some(&evaluation()),
            &[],
        )
        .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    let a = h
        .send(
            Via::Native(Some(&c.coder)),
            Method::POST,
            "/token/renew",
            Some((&token, Auth::Bearer)),
            None,
            &[],
        )
        .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    // And it still needs that certificate.
    h.send(
        Via::Native(None),
        Method::POST,
        "/mcp/github",
        Some((&token, Auth::Bearer)),
        Some(&read_call()),
        &[],
    )
    .await
    .refused(
        REQUIRED,
        "no certificate after the server certificate reload",
    );
    h.send(
        Via::Native(Some(&c.planner)),
        Method::POST,
        "/mcp/github",
        Some((&token, Auth::Bearer)),
        Some(&read_call()),
        &[],
    )
    .await
    .refused(
        MISMATCH,
        "another certificate after the server certificate reload",
    );
    h.stop().await;
}

/// Turning the setting off later does not unbind a token: once bound, always bound. The same
/// issuer key, audit log and certificates, the setting off: the token still needs its
/// certificate.
#[tokio::test]
async fn a_bound_token_stays_bound_with_the_setting_off() {
    let h = Harness::start(Opts::default()).await;
    let token = h.bound_to(Via::Native(Some(&h.certs.coder)), "coder").await;
    let kept = h.stop_keeping().await;
    let h = Harness::start_on(
        Opts {
            bound: false,
            ..Opts::default()
        },
        Some(kept),
    )
    .await;
    let c = &h.certs;
    assert_eq!(h.x5t(&token), Some(c.coder.x5t_s256()));
    let body = read_call();
    let call = |via| {
        h.send(
            via,
            Method::POST,
            "/mcp/github",
            Some((&token, Auth::Bearer)),
            Some(&body),
            &[],
        )
    };
    let a = call(Via::Native(Some(&c.coder))).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    assert!(a.body.get("result").is_some(), "{}", a.body);
    call(Via::Native(None))
        .await
        .refused(REQUIRED, "setting off, no certificate");
    call(Via::Fwd(Some(&c.planner)))
        .await
        .refused(MISMATCH, "setting off, other certificate");
    // And its child keeps the certificate.
    let a = h
        .token(
            Via::Native(Some(&c.coder)),
            &exchange_body(
                &token,
                "reviewer",
                json!({"client_id": "reviewer", "client_secret": "reviewer-secret"}),
            ),
            &[],
        )
        .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    assert_eq!(
        h.x5t(a.body["access_token"].as_str().unwrap()),
        Some(c.coder.x5t_s256())
    );
    h.stop().await;
}

// --- client credentials, ID-JAG and actor tokens -------------------------------------------

/// A `private_key_jwt` assertion is used once (SR-108, SR-111). An exchange of a
/// certificate-bound subject token that is refused for its binding (a DPoP proof of either
/// kind, no certificate, another certificate) is refused before the assertion is recorded, so
/// the same assertion works on the corrected request.
#[tokio::test]
async fn a_binding_refusal_does_not_use_up_the_client_assertion() {
    let h = Harness::start(Opts::default()).await;
    let c = &h.certs;
    let parent = h.bound_to(Via::Native(Some(&c.coder)), "coder").await;
    let assertion = h.idp.assertion();
    let body = |extra: Value| {
        let mut b = exchange_body(
            &parent,
            "jwt-agent",
            json!({"client_id": "jwt-agent", "client_assertion": assertion,
                   "client_assertion_type":
                       "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}),
        );
        for (k, v) in extra.as_object().unwrap() {
            b[k] = v.clone();
        }
        b
    };
    let key = DpopKey::generate().unwrap();
    let url = format!("{PUBLIC_URL}/token");
    let a = h
        .token(
            Via::Native(Some(&c.coder)),
            &body(json!({})),
            &[("DPoP", key.proof("POST", &url, None, now()))],
        )
        .await;
    assert_eq!(a.status, StatusCode::BAD_REQUEST, "{}", a.body);
    assert_eq!(a.code(), WITH_DPOP);
    let sign_off = key.sign_off(&url, &parent, key.thumbprint(), "jwt-agent", now());
    let a = h
        .token(
            Via::Native(Some(&c.coder)),
            &body(json!({"subject_token_dpop": sign_off})),
            &[],
        )
        .await;
    assert_eq!(a.status, StatusCode::BAD_REQUEST, "{}", a.body);
    assert_eq!(a.code(), WITH_DPOP);
    h.token(Via::Native(None), &body(json!({})), &[])
        .await
        .refused(REQUIRED, "assertion, no certificate");
    h.token(Via::Native(Some(&c.planner)), &body(json!({})), &[])
        .await
        .refused(MISMATCH, "assertion, other certificate");
    // Corrected: the same assertion, over the bound certificate.
    let a = h
        .token(Via::Native(Some(&c.coder)), &body(json!({})), &[])
        .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    assert_eq!(
        h.x5t(a.body["access_token"].as_str().unwrap()),
        Some(c.coder.x5t_s256())
    );
    // And now it is used up, as any assertion is after an exchange.
    let fresh = h.bound_to(Via::Native(Some(&c.coder)), "coder").await;
    let mut again = body(json!({}));
    again["subject_token"] = fresh.into();
    let a = h.token(Via::Native(Some(&c.coder)), &again, &[]).await;
    assert_eq!(a.status, StatusCode::UNAUTHORIZED, "{}", a.body);
    assert_eq!(a.code(), "client_assertion_replayed", "{}", a.body);
    h.stop().await;
}

/// An ID-JAG at hop 0, by an agent that authenticates with its certificate: an unbound one
/// gives a certificate-bound root token. One bound to a DPoP key (`cnf.jkt`) cannot be used:
/// with the `DPoP` proof it needs, the request asks for a second binding
/// (`dpop_with_certificate_binding`); without it, the ID-JAG's own rule refuses it
/// (`credential_pop_required`).
#[tokio::test]
async fn a_dpop_bound_id_jag_does_not_go_with_a_certificate_binding() {
    let h = Harness::start(Opts::default()).await;
    let c = &h.certs;
    let body = |jag: String| {
        json!({"grant_type": JWT_BEARER, "assertion": jag, "client_id": "planner",
               "authorization_details": [{"type": "attenuo_capabilities",
                   "capabilities": [{"server": "github", "tool": "read_file"}]}]})
    };
    let a = h
        .token(
            Via::Native(Some(&c.planner)),
            &body(h.idp.id_jag("alice", "planner", None)),
            &[],
        )
        .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    assert_eq!(a.body["token_type"], "Bearer");
    assert_eq!(
        h.x5t(a.body["access_token"].as_str().unwrap()),
        Some(c.planner.x5t_s256())
    );
    let key = DpopKey::generate().unwrap();
    let jkt = || Some(json!({"jkt": key.thumbprint()}));
    let proof = key.proof("POST", &format!("{PUBLIC_URL}/token"), None, now());
    for via in [Via::Native(Some(&c.planner)), Via::Fwd(Some(&c.planner))] {
        let a = h
            .token(
                via,
                &body(h.idp.id_jag("alice", "planner", jkt())),
                &[("DPoP", proof.clone())],
            )
            .await;
        assert_eq!(a.status, StatusCode::BAD_REQUEST, "{}", a.body);
        assert_eq!(a.code(), WITH_DPOP, "{}", a.body);
        let a = h
            .token(via, &body(h.idp.id_jag("alice", "planner", jkt())), &[])
            .await;
        assert_eq!(a.status, StatusCode::BAD_REQUEST, "{}", a.body);
        assert_eq!(a.body["error"], "invalid_grant", "{}", a.body);
        assert_eq!(a.code(), "credential_pop_required", "{}", a.body);
    }
    h.stop().await;
}

/// Actor tokens (`actor_auth = "either"`, the default). An exchange of a certificate-bound
/// subject token by an actor token alone, over a connection with the parent's certificate,
/// gives a child bound to that certificate; without it or with another one it is refused. An
/// actor token alone never binds an unbound parent's child; with a certificate client next to
/// it, the child is bound.
#[tokio::test]
async fn actor_tokens_and_the_certificate_binding() {
    let h = Harness::start(Opts::default()).await;
    let c = &h.certs;
    let actor =
        |agent: &str| json!({"actor_token": h.idp.actor_token(agent), "actor_token_type": JWT});
    let parent = h.bound_to(Via::Native(Some(&c.coder)), "coder").await;
    let before = h.count("token.exchange").await;
    h.token(
        Via::Native(None),
        &exchange_body(&parent, "reviewer", actor("reviewer")),
        &[],
    )
    .await
    .refused(REQUIRED, "actor token, no certificate");
    h.token(
        Via::Fwd(Some(&c.planner)),
        &exchange_body(&parent, "reviewer", actor("reviewer")),
        &[],
    )
    .await
    .refused(MISMATCH, "actor token, other certificate");
    assert_eq!(h.count("token.exchange").await, before);
    let a = h
        .token(
            Via::Native(Some(&c.coder)),
            &exchange_body(&parent, "reviewer", actor("reviewer")),
            &[],
        )
        .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    assert_eq!(
        h.x5t(a.body["access_token"].as_str().unwrap()),
        Some(c.coder.x5t_s256())
    );
    let r = h.last("token.exchange").await;
    assert_eq!(r["cert_bound"], true, "{r}");

    // An unbound parent: an actor token alone, over a certificate connection, binds nothing.
    let root = h.dev_root(None).await;
    let a = h
        .token(
            Via::Native(Some(&c.coder)),
            &exchange_body(&root, "reviewer", actor("reviewer")),
            &[],
        )
        .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    assert_eq!(h.cnf(a.body["access_token"].as_str().unwrap()), None);
    // With the certificate client next to the actor token, both are checked and the child is
    // bound to the certificate.
    let mut both = actor("coder");
    both["client_id"] = "coder".into();
    let a = h
        .token(
            Via::Native(Some(&c.coder)),
            &exchange_body(&root, "coder", both),
            &[],
        )
        .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    assert_eq!(
        h.x5t(a.body["access_token"].as_str().unwrap()),
        Some(c.coder.x5t_s256())
    );
    h.stop().await;
}

/// `[limits] token_requests_per_minute` counts an exchange refused for its certificate binding
/// before the client credential is used, as it counts any other exchange: repeated refusals
/// reach 429. An exchange that passes that check is counted once, not twice.
#[tokio::test]
async fn binding_refusals_are_counted_by_the_agent_rate_limit() {
    let h = Harness::start(Opts {
        extra: "[limits]\ntoken_requests_per_minute = 2\n\n",
        ..Opts::default()
    })
    .await;
    let c = &h.certs;
    let secret = |id: &str| json!({"client_id": id, "client_secret": format!("{id}-secret")});
    // Refused for the binding, twice; the third is over the limit.
    let parent = h.bound_to(Via::Native(Some(&c.coder)), "coder").await;
    for _ in 0..2 {
        h.token(
            Via::Native(Some(&c.planner)),
            &exchange_body(&parent, "reviewer", secret("reviewer")),
            &[],
        )
        .await
        .refused(MISMATCH, "reviewer over planner's certificate");
    }
    let a = h
        .token(
            Via::Native(Some(&c.planner)),
            &exchange_body(&parent, "reviewer", secret("reviewer")),
            &[],
        )
        .await;
    assert_eq!(a.status, StatusCode::TOO_MANY_REQUESTS, "{}", a.body);
    assert_eq!(a.code(), "rate_limited", "{}", a.body);
    // Over the limit even with the right certificate.
    let a = h
        .token(
            Via::Native(Some(&c.coder)),
            &exchange_body(&parent, "reviewer", secret("reviewer")),
            &[],
        )
        .await;
    assert_eq!(a.status, StatusCode::TOO_MANY_REQUESTS, "{}", a.body);

    // Exchanges that pass the check: two fit in the limit of two, so each counts once.
    let p1 = h
        .bound_to(Via::Native(Some(&c.pki_coder)), "pki-coder")
        .await;
    let p2 = h
        .bound_to(Via::Native(Some(&c.pki_coder)), "pki-coder")
        .await;
    for p in [&p1, &p2] {
        let a = h
            .token(
                Via::Native(Some(&c.pki_coder)),
                &exchange_body(p, "both", secret("both")),
                &[],
            )
            .await;
        assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    }
    let a = h
        .token(
            Via::Native(Some(&c.pki_coder)),
            &exchange_body(&p1, "both", secret("both")),
            &[],
        )
        .await;
    assert_eq!(a.status, StatusCode::TOO_MANY_REQUESTS, "{}", a.body);
    h.stop().await;
}

// --- one connection, many tokens ------------------------------------------------------------

/// Send one request on `stream` (kept alive) and read the answer by its `Content-Length`:
/// (status, body).
async fn request_on(
    stream: &mut tokio::net::TcpStream,
    path: &str,
    headers: &[(&str, String)],
    body: &Value,
) -> (u16, Value) {
    let body = body.to_string();
    let extra: String = headers
        .iter()
        .map(|(k, v)| format!("{k}: {v}\r\n"))
        .collect();
    stream
        .write_all(
            format!(
                "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{extra}\
                 Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    answer_on(stream).await
}

/// Read one answer on `stream` by its `Content-Length`: (status, body).
async fn answer_on(stream: &mut tokio::net::TcpStream) -> (u16, Value) {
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
                let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
                let v = serde_json::from_slice(&buf[end + 4..end + 4 + len]).unwrap_or(Value::Null);
                return (status, v);
            }
        }
    }
}

/// Requests with different tokens on one kept-alive connection each get their own answer: a
/// token bound to one certificate and a token bound to another, with each certificate, and
/// with none. On the forwarding listener (a proxy sends many clients' requests on one
/// connection) and on one TLS connection with one handshake certificate.
#[tokio::test]
async fn tokens_on_one_connection_each_get_their_own_answer() {
    let h = Harness::start(Opts::default()).await;
    let c = &h.certs;
    let a_token = h.bound_to(Via::Fwd(Some(&c.coder)), "coder").await;
    let b_token = h.bound_to(Via::Fwd(Some(&c.pki_coder)), "pki-coder").await;
    let mut conn = tcp(h.forwarded, "127.0.0.1".parse().unwrap()).await;
    let ask = |token: &str, cert: Option<&ClientCert>| {
        let mut hd = cert.map(forwarded_headers).unwrap_or_default();
        hd.push(("Authorization", format!("Bearer {token}")));
        hd
    };
    for round in 0..2 {
        for (token, cert, want) in [
            (&a_token, Some(&c.coder), None),
            (&b_token, Some(&c.coder), Some(MISMATCH)),
            (&b_token, Some(&c.pki_coder), None),
            (&a_token, Some(&c.pki_coder), Some(MISMATCH)),
            (&a_token, None, Some(REQUIRED)),
            (&b_token, Some(&c.pki_coder), None),
        ] {
            let (status, v) = request_on(
                &mut conn,
                "/access/v1/evaluation",
                &ask(token, cert),
                &evaluation(),
            )
            .await;
            match want {
                None => assert_eq!(status, 200, "round {round}: {v}"),
                Some(code) => {
                    assert_eq!(status, 401, "round {round}: {v}");
                    assert_eq!(v["code"], code, "round {round}: {v}");
                }
            }
        }
    }

    // One TLS client, one handshake certificate, kept-alive connections.
    let client = h.ca.reqwest_client(Some(&c.coder));
    for (token, ok) in [(&a_token, true), (&b_token, false), (&a_token, true)] {
        let a = Answer::of(
            client
                .post(h.running.https_url("/access/v1/evaluation"))
                .bearer_auth(token)
                .json(&evaluation())
                .send()
                .await
                .unwrap(),
        )
        .await;
        if ok {
            assert_eq!(a.status, StatusCode::OK, "{}", a.body);
        } else {
            a.refused(MISMATCH, "other token on the same TLS client");
        }
    }
    h.stop().await;
}

/// A refused request whose body arrives after its head leaves the connection open for the next
/// one, as a proxy that sends many clients' requests on one connection needs it. A body that is
/// too long to be read off, or that does not arrive, is not waited for: the connection ends with
/// the refusal.
#[tokio::test]
async fn a_refusal_before_the_body_is_read_keeps_the_connection() {
    let h = Harness::start(Opts::default()).await;
    let token = h.bound_to(Via::Fwd(Some(&h.certs.coder)), "coder").await;
    for path in [
        "/access/v1/evaluation",
        "/access/v1/evaluations",
        "/access/v1/search/action",
    ] {
        let mut conn = tcp(h.forwarded, "127.0.0.1".parse().unwrap()).await;
        let head = |len: usize| {
            format!(
                "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {token}\r\n\
                 Content-Type: application/json\r\nContent-Length: {len}\r\n\r\n"
            )
        };
        let body = evaluation().to_string();
        for _ in 0..2 {
            conn.write_all(head(body.len()).as_bytes()).await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            conn.write_all(body.as_bytes()).await.unwrap();
            let (status, v) = answer_on(&mut conn).await;
            assert_eq!(status, 401, "{path}: {v}");
            assert_eq!(v["code"], REQUIRED, "{path}: {v}");
        }
        // A long body, and a short one that never arrives.
        for len in [1 << 20, 10] {
            let mut conn = tcp(h.forwarded, "127.0.0.1".parse().unwrap()).await;
            conn.write_all(head(len).as_bytes()).await.unwrap();
            let (status, v) = tokio::time::timeout(Duration::from_secs(5), answer_on(&mut conn))
                .await
                .expect("the refusal does not wait for the body");
            assert_eq!(status, 401, "{path}: {v}");
            assert_eq!(conn.read(&mut [0u8; 8]).await.unwrap(), 0, "{path}");
        }
    }
    h.stop().await;
}

// --- startup ----------------------------------------------------------------------------------

/// The setting needs a listener that takes client certificates, and does not go with
/// `dpop = "required"`.
#[tokio::test]
async fn startup_refuses_settings_that_cannot_work() {
    let idp = Idp::start().await;
    let certs = Certs::new();
    let upstream = FakeMcpServer::new(&["read_file"]).spawn().await.unwrap();
    for (opts, needle) in [
        (
            Opts {
                main_tls: false,
                forwarded: false,
                ..Opts::default()
            },
            "needs a listener that takes client certificates",
        ),
        (
            Opts {
                dpop: "required",
                ..Opts::default()
            },
            "dpop = \"required\"",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let ca = Ca::new("startup CA");
        let files = ca.write_server_files(dir.path(), &["127.0.0.1"]);
        let path = write_config(dir.path(), &files, &idp, &certs, free_port(), opts);
        let err = load(&path, dir.path(), &upstream)
            .and_then(|cfg| attenuo_server::build(&cfg).map(|_| ()))
            .unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("tls_client_certificate_bound_access_tokens"),
            "{msg}"
        );
        assert!(msg.contains(needle), "{msg}");
    }
}

// --- ID-JAG bound to a certificate (ADR-0025) ----------------------------------------------

const CERT_REQUIRED: &str = "credential_cert_required";
const CERT_MISMATCH: &str = "credential_cert_mismatch";
const CNF_UNSUPPORTED: &str = "credential_cnf_unsupported";

/// A `jwt-bearer` body for `jag`, with the agent's credentials in `auth`.
fn jag_body(jag: &str, auth: Value) -> Value {
    let mut body = json!({"grant_type": JWT_BEARER, "assertion": jag,
        "authorization_details": [{"type": "attenuo_capabilities",
            "capabilities": [{"server": "github", "tool": "read_file"}]}]});
    for (k, v) in auth.as_object().unwrap() {
        body[k] = v.clone();
    }
    body
}

/// `cnf` binding an ID-JAG to `cert`.
fn x5t_cnf(cert: &ClientCert) -> Option<Value> {
    Some(json!({ "x5t#S256": cert.x5t_s256() }))
}

/// Refused with 400 `invalid_grant` and `code`.
fn refused_grant(a: &Answer, code: &str, what: &str) {
    assert_eq!(a.status, StatusCode::BAD_REQUEST, "{what}: {}", a.body);
    assert_eq!(a.body["error"], "invalid_grant", "{what}: {}", a.body);
    assert_eq!(a.code(), code, "{what}: {}", a.body);
}

/// An ID-JAG with `cnf.x5t#S256` is accepted at hop 0 from an agent that authenticated with
/// that certificate: pinned or CA-issued, from the handshake or from the trusted proxy. The
/// root token is bound to the same certificate, the record says so (`cert_bound`, and
/// `id_jag_cnf`, in the digest too), and a child keeps the binding.
#[tokio::test]
async fn a_certificate_bound_id_jag_is_accepted_with_its_certificate() {
    let h = Harness::start(Opts::default()).await;
    let c = &h.certs;
    for (via, cert, agent, how, source) in [
        (
            Via::Native(Some(&c.planner)),
            &c.planner,
            "planner",
            "self_signed_tls_client_auth",
            "tls",
        ),
        (
            Via::Fwd(Some(&c.planner)),
            &c.planner,
            "planner",
            "self_signed_tls_client_auth",
            "forwarded",
        ),
        (
            Via::Native(Some(&c.pki_coder)),
            &c.pki_coder,
            "pki-coder",
            "tls_client_auth",
            "tls",
        ),
        (
            Via::Fwd(Some(&c.pki_coder)),
            &c.pki_coder,
            "pki-coder",
            "tls_client_auth",
            "forwarded",
        ),
    ] {
        let jag = h.idp.id_jag("alice", agent, x5t_cnf(cert));
        let a = h
            .token(via, &jag_body(&jag, json!({"client_id": agent})), &[])
            .await;
        assert_eq!(a.status, StatusCode::OK, "{agent} {source}: {}", a.body);
        assert_eq!(a.body["token_type"], "Bearer", "{}", a.body);
        let root = a.body["access_token"].as_str().unwrap();
        assert_eq!(h.x5t(root), Some(cert.x5t_s256()), "{agent} {source}");
        let r = h.last("token.root").await;
        assert_eq!(r["cert_bound"], true, "{r}");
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
        let args = json!({"agent": agent, "requested": requested, "credential": "id-jag",
                          "idp": IDP, "agent_auth": how, "dpop_bound": false,
                          "cert_bound": true, "id_jag_cnf": "x5t#S256",
                          "client_cert": {"x5t#S256": cert.x5t_s256(), "source": source}});
        assert_eq!(
            r["arguments_digest"],
            attenuo_core::ToolCall::new("attenuo", "token.root", args).arguments_digest(),
            "{agent} {source}"
        );
        // The same ID-JAG again: used once.
        let a = h
            .token(via, &jag_body(&jag, json!({"client_id": agent})), &[])
            .await;
        refused_grant(&a, "replayed", "the ID-JAG replayed");
    }
    // An unbound ID-JAG's record has no `id_jag_cnf`.
    let a = h
        .token(
            Via::Native(Some(&c.planner)),
            &jag_body(
                &h.idp.id_jag("alice", "planner", None),
                json!({"client_id": "planner"}),
            ),
            &[],
        )
        .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    assert!(h.last("token.root").await.get("id_jag_cnf").is_none());

    // A child keeps the certificate: an exchange over a connection that shows it, for an
    // actor that authenticates by its secret; refused without the certificate.
    let jag = h.idp.id_jag("alice", "planner", x5t_cnf(&c.planner));
    let a = h
        .token(
            Via::Native(Some(&c.planner)),
            &jag_body(&jag, json!({"client_id": "planner"})),
            &[],
        )
        .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    let root = a.body["access_token"].as_str().unwrap().to_owned();
    // The root token carries `github:read_file` only.
    let child_body = || {
        let mut b = exchange_body(
            &root,
            "reviewer",
            json!({"client_id": "reviewer", "client_secret": "reviewer-secret"}),
        );
        b["authorization_details"][0]["capabilities"] =
            json!([{"server": "github", "tool": "read_file"}]);
        b
    };
    h.token(Via::Native(None), &child_body(), &[])
        .await
        .refused(REQUIRED, "child without the certificate");
    let a = h
        .token(Via::Fwd(Some(&c.planner)), &child_body(), &[])
        .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    let child = a.body["access_token"].as_str().unwrap().to_owned();
    assert_eq!(h.x5t(&child), Some(c.planner.x5t_s256()));
    for (via, refusal) in [
        (Via::Native(Some(&c.planner)), None),
        (Via::Native(None), Some(REQUIRED)),
        (Via::Native(Some(&c.coder)), Some(MISMATCH)),
    ] {
        let a = h
            .send(
                via,
                Method::POST,
                "/mcp/github",
                Some((&child, Auth::Bearer)),
                Some(&read_call()),
                &[],
            )
            .await;
        match refusal {
            None => assert_eq!(a.status, StatusCode::OK, "{}", a.body),
            Some(code) => a.refused(code, "the child on MCP"),
        }
    }
    h.stop().await;
}

/// Refusals of an ID-JAG bound to a certificate, each with nothing issued and nothing used up:
/// no certificate; a certificate on the connection that did not authenticate the agent;
/// another certificate (a pinned one, and a second one from the same CA with the same SAN); a
/// `DPoP` proof alongside; both `cnf` members; an `x5t#S256` of the wrong length or encoding;
/// an actor token alone. After them the same ID-JAG, and the same DPoP proof, still work.
#[tokio::test]
async fn a_certificate_bound_id_jag_is_refused_without_its_certificate() {
    let h = Harness::start(Opts::default()).await;
    let c = &h.certs;
    let roots = h.count("token.root").await;
    let both = || json!({"client_id": "both", "client_secret": "both-secret"});
    let jag = h.idp.id_jag("alice", "both", x5t_cnf(&c.both));

    // No certificate: the agent authenticates by its secret.
    for via in [Via::Native(None), Via::Fwd(None)] {
        refused_grant(
            &h.token(via, &jag_body(&jag, both()), &[]).await,
            CERT_REQUIRED,
            "secret, no certificate",
        );
    }
    // The bound certificate is on the connection, but the secret authenticated the agent.
    for via in [Via::Native(Some(&c.both)), Via::Fwd(Some(&c.both))] {
        refused_grant(
            &h.token(via, &jag_body(&jag, both()), &[]).await,
            CERT_REQUIRED,
            "secret, bound certificate on the connection",
        );
    }
    // Another certificate: planner's ID-JAG bound to coder's, and pki-coder's ID-JAG presented
    // with the second certificate of the same CA and the same SAN, which authenticates as
    // pki-coder too.
    let to_coder = h.idp.id_jag("alice", "planner", x5t_cnf(&c.coder));
    let pki = h.idp.id_jag("alice", "pki-coder", x5t_cnf(&c.pki_coder));
    for via in [Via::Native(Some(&c.planner)), Via::Fwd(Some(&c.planner))] {
        refused_grant(
            &h.token(
                via,
                &jag_body(&to_coder, json!({"client_id": "planner"})),
                &[],
            )
            .await,
            CERT_MISMATCH,
            "another pinned certificate",
        );
    }
    for via in [
        Via::Native(Some(&c.pki_coder_2)),
        Via::Fwd(Some(&c.pki_coder_2)),
    ] {
        refused_grant(
            &h.token(via, &jag_body(&pki, json!({"client_id": "pki-coder"})), &[])
                .await,
            CERT_MISMATCH,
            "same CA, same SAN",
        );
    }
    // An actor token alone authenticates the agent without its certificate.
    let planner_jag = h.idp.id_jag("alice", "planner", x5t_cnf(&c.planner));
    let actor = json!({"actor_token": h.idp.actor_token("planner"), "actor_token_type": JWT});
    refused_grant(
        &h.token(
            Via::Native(Some(&c.planner)),
            &jag_body(&planner_jag, actor),
            &[],
        )
        .await,
        CERT_REQUIRED,
        "actor token alone",
    );
    // A DPoP proof alongside: one binding only, whatever the certificate.
    let key = DpopKey::generate().unwrap();
    let proof = key.proof("POST", &format!("{PUBLIC_URL}/token"), None, now());
    for via in [Via::Native(Some(&c.planner)), Via::Fwd(Some(&c.planner))] {
        let a = h
            .token(
                via,
                &jag_body(&planner_jag, json!({"client_id": "planner"})),
                &[("DPoP", proof.clone())],
            )
            .await;
        assert_eq!(a.status, StatusCode::BAD_REQUEST, "{}", a.body);
        assert_eq!(a.body["error"], "invalid_request", "{}", a.body);
        assert_eq!(a.code(), WITH_DPOP, "{}", a.body);
    }
    // Both members, a member this server does not know, an `x5t#S256` of the wrong length or
    // encoding.
    let x5t = c.planner.x5t_s256();
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(&x5t)
        .unwrap();
    let std_b64 = base64::engine::general_purpose::STANDARD.encode(&raw);
    for cnf in [
        json!({"jkt": key.thumbprint(), "x5t#S256": x5t}),
        json!({"x5t#S256": x5t, "x5t": "abc"}),
        json!({ "x5t#S256": &x5t[..42] }),
        json!({ "x5t#S256": format!("{x5t}A") }),
        json!({ "x5t#S256": format!("{x5t}=") }),
        json!({ "x5t#S256": std_b64 }),
        json!({ "x5t#S256": c.planner.sha256_hex() }),
        json!({ "x5t#S256": [x5t] }),
    ] {
        let jag = h.idp.id_jag("alice", "planner", Some(cnf.clone()));
        refused_grant(
            &h.token(
                Via::Native(Some(&c.planner)),
                &jag_body(&jag, json!({"client_id": "planner"})),
                &[],
            )
            .await,
            CNF_UNSUPPORTED,
            &cnf.to_string(),
        );
    }
    assert_eq!(h.count("token.root").await, roots, "nothing was issued");

    // None of these used anything up: the same ID-JAGs with their certificates work now, and
    // the DPoP proof binds an unbound ID-JAG's root token.
    for (via, jag, auth) in [
        (
            Via::Native(Some(&c.planner)),
            &planner_jag,
            json!({"client_id": "planner"}),
        ),
        (
            Via::Fwd(Some(&c.pki_coder)),
            &pki,
            json!({"client_id": "pki-coder"}),
        ),
    ] {
        let a = h.token(via, &jag_body(jag, auth), &[]).await;
        assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    }
    let a = h
        .token(
            Via::Native(None),
            &jag_body(&h.idp.id_jag("alice", "both", None), both()),
            &[("DPoP", proof)],
        )
        .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    assert_eq!(
        h.cnf(a.body["access_token"].as_str().unwrap())
            .unwrap()
            .key_thumbprint(),
        Some(key.thumbprint())
    );
    h.stop().await;
}

/// A refused ID-JAG bound to a certificate does not use up a `private_key_jwt` assertion: an
/// agent with keys and no certificate is refused before the assertion is recorded, and the
/// same assertion works on the next request.
#[tokio::test]
async fn a_certificate_bound_id_jag_refusal_does_not_use_up_the_client_assertion() {
    let h = Harness::start(Opts {
        extra: "[[root_grants]]\nissuer = \"https://idp.test\"\nagent = \"jwt-agent\"\n\
                capabilities = [\"github:*\"]\n\n",
        ..Opts::default()
    })
    .await;
    let c = &h.certs;
    let assertion = h.idp.assertion();
    let auth = || {
        json!({"client_id": "jwt-agent", "client_assertion": assertion,
               "client_assertion_type":
                   "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"})
    };
    let bound = h.idp.id_jag("alice", "jwt-agent", x5t_cnf(&c.planner));
    for via in [Via::Native(None), Via::Native(Some(&c.planner))] {
        refused_grant(
            &h.token(via, &jag_body(&bound, auth()), &[]).await,
            CERT_REQUIRED,
            "assertion",
        );
    }
    let a = h
        .token(
            Via::Native(Some(&c.planner)),
            &jag_body(&h.idp.id_jag("alice", "jwt-agent", None), auth()),
            &[],
        )
        .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    let a = h
        .token(
            Via::Native(None),
            &jag_body(&h.idp.id_jag("alice", "jwt-agent", None), auth()),
            &[],
        )
        .await;
    assert_eq!(a.status, StatusCode::UNAUTHORIZED, "{}", a.body);
    assert_eq!(a.code(), "client_assertion_replayed", "{}", a.body);
    h.stop().await;
}

/// The certificate must come from the handshake or the trusted proxy: a `Client-Cert` header
/// on the main listener is refused before any route, the forwarding listener refuses a peer it
/// does not trust, and without the forwarded section the header is ignored.
#[tokio::test]
async fn a_certificate_bound_id_jag_takes_no_header_from_elsewhere() {
    let h = Harness::start(Opts {
        main_tls: false,
        ..Opts::default()
    })
    .await;
    let c = &h.certs;
    let jag = h.idp.id_jag("alice", "planner", x5t_cnf(&c.planner));
    let body = jag_body(&jag, json!({"client_id": "planner"}));
    let a = h
        .token(Via::Plain, &body, &forwarded_headers(&c.planner))
        .await;
    assert_eq!(a.status, StatusCode::BAD_REQUEST, "{}", a.body);
    assert_eq!(a.code(), "client_cert_header_not_accepted");
    if attenuo_proxy::testing::second_loopback_available([127, 0, 0, 2].into()) {
        let mut conn = tcp(h.forwarded, "127.0.0.2".parse().unwrap()).await;
        let (status, v) = raw_request(&mut conn, "/token", &forwarded_headers(&c.planner)).await;
        assert_eq!(status, 403, "{v}");
        assert_eq!(v["code"], "forwarded_peer_not_trusted", "{v}");
    }
    // The ID-JAG was not used up.
    let a = h.token(Via::Fwd(Some(&c.planner)), &body, &[]).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    h.stop().await;

    let h = Harness::start(Opts {
        forwarded: false,
        ..Opts::default()
    })
    .await;
    let c = &h.certs;
    let jag = h.idp.id_jag("alice", "both", x5t_cnf(&c.both));
    let a = h
        .token(
            Via::Native(None),
            &jag_body(
                &jag,
                json!({"client_id": "both", "client_secret": "both-secret"}),
            ),
            &forwarded_headers(&c.both),
        )
        .await;
    refused_grant(&a, CERT_REQUIRED, "ignored header");
    h.stop().await;
}

/// With `[token] tls_client_certificate_bound_access_tokens` off the root token would be a
/// bearer token, so an ID-JAG bound to a certificate is refused even with that certificate:
/// its binding is never dropped. With a DPoP proof it is refused for the second binding.
#[tokio::test]
async fn a_certificate_bound_id_jag_is_refused_when_tokens_are_not_bound() {
    let h = Harness::start(Opts {
        bound: false,
        ..Opts::default()
    })
    .await;
    let c = &h.certs;
    let jag = h.idp.id_jag("alice", "planner", x5t_cnf(&c.planner));
    let body = jag_body(&jag, json!({"client_id": "planner"}));
    for via in [Via::Native(Some(&c.planner)), Via::Fwd(Some(&c.planner))] {
        refused_grant(
            &h.token(via, &body, &[]).await,
            CERT_REQUIRED,
            "setting off",
        );
    }
    let key = DpopKey::generate().unwrap();
    let proof = key.proof("POST", &format!("{PUBLIC_URL}/token"), None, now());
    let a = h
        .token(
            Via::Native(Some(&c.planner)),
            &body,
            &[("DPoP", proof.clone())],
        )
        .await;
    assert_eq!(a.status, StatusCode::BAD_REQUEST, "{}", a.body);
    assert_eq!(a.code(), WITH_DPOP, "{}", a.body);
    // The proof was not used: it binds an unbound ID-JAG's root token now.
    let a = h
        .token(
            Via::Native(Some(&c.planner)),
            &jag_body(
                &h.idp.id_jag("alice", "planner", None),
                json!({"client_id": "planner"}),
            ),
            &[("DPoP", proof)],
        )
        .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    assert_eq!(a.body["token_type"], "DPoP", "{}", a.body);
    assert_eq!(h.count("token.root").await, 1);
    h.stop().await;
}

/// `[[root_grants]]` for `jwt-agent` and `[limits] token_requests_per_minute = 2`.
const JWT_AGENT_LIMITED: &str = "[[root_grants]]\nissuer = \"https://idp.test\"\n\
    agent = \"jwt-agent\"\ncapabilities = [\"github:*\"]\n\n\
    [limits]\ntoken_requests_per_minute = 2\n\n";

/// `client_assertion` fields for `jwt-agent`.
fn assertion_auth(assertion: &str) -> Value {
    json!({"client_id": "jwt-agent", "client_assertion": assertion,
           "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"})
}

/// A subject token nobody signed, whose payload has the `cnf` given.
fn forged_with_cnf(cnf: Value) -> String {
    let b64 = |v: Value| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(serde_json::to_vec(&v).unwrap())
    };
    format!(
        "{}.{}.c2ln",
        b64(json!({"alg": "none", "typ": "oauth-id-jag+jwt"})),
        b64(json!({ "cnf": cnf }))
    )
}

/// A used `private_key_jwt` assertion on a request the early `cnf` pass refuses is a replay:
/// 401 `client_assertion_replayed`, as on any other request, and it is not counted by
/// `[limits] token_requests_per_minute`, so whoever holds an old assertion cannot spend the
/// agent's budget. An unused assertion's early refusal is counted, once.
#[tokio::test]
async fn a_used_assertion_is_a_replay_before_the_early_cnf_refusal() {
    let h = Harness::start(Opts {
        extra: JWT_AGENT_LIMITED,
        ..Opts::default()
    })
    .await;
    let c = &h.certs;
    let used = h.idp.assertion();
    let unbound = || h.idp.id_jag("alice", "jwt-agent", None);
    // Counted: 1.
    let a = h
        .token(
            Via::Native(None),
            &jag_body(&unbound(), assertion_auth(&used)),
            &[],
        )
        .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    for (forged, via) in [
        (forged_with_cnf(json!("x")), Via::Native(None)),
        (
            forged_with_cnf(json!({"jkt": "k", "kid": "k"})),
            Via::Native(None),
        ),
        (
            h.idp.id_jag("alice", "jwt-agent", x5t_cnf(&c.planner)),
            Via::Native(Some(&c.planner)),
        ),
    ] {
        for _ in 0..3 {
            let a = h
                .token(via, &jag_body(&forged, assertion_auth(&used)), &[])
                .await;
            assert_eq!(a.status, StatusCode::UNAUTHORIZED, "{}", a.body);
            assert_eq!(a.code(), "client_assertion_replayed", "{}", a.body);
        }
    }
    // The agent's budget is untouched: its next request passes (counted: 2).
    let a = h
        .token(
            Via::Native(None),
            &jag_body(&unbound(), assertion_auth(&h.idp.assertion())),
            &[],
        )
        .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    // An unused assertion's early refusal is counted: over the limit now.
    let a = h
        .token(
            Via::Native(None),
            &jag_body(
                &forged_with_cnf(json!("x")),
                assertion_auth(&h.idp.assertion()),
            ),
            &[],
        )
        .await;
    assert_eq!(a.status, StatusCode::TOO_MANY_REQUESTS, "{}", a.body);
    h.stop().await;
}

/// `[limits] token_requests_per_minute` counts each early intake refusal once and each
/// request that passes once: two refusals reach the limit of two, and two issuances fit in it.
#[tokio::test]
async fn early_intake_refusals_are_counted_once() {
    let h = Harness::start(Opts {
        extra: "[limits]\ntoken_requests_per_minute = 2\n\n",
        ..Opts::default()
    })
    .await;
    let c = &h.certs;
    let planner = || json!({"client_id": "planner"});
    let to_coder = || h.idp.id_jag("alice", "planner", x5t_cnf(&c.coder));
    for _ in 0..2 {
        refused_grant(
            &h.token(
                Via::Native(Some(&c.planner)),
                &jag_body(&to_coder(), planner()),
                &[],
            )
            .await,
            CERT_MISMATCH,
            "another certificate",
        );
    }
    let a = h
        .token(
            Via::Native(Some(&c.planner)),
            &jag_body(&to_coder(), planner()),
            &[],
        )
        .await;
    assert_eq!(a.status, StatusCode::TOO_MANY_REQUESTS, "{}", a.body);
    // Passing requests, for another agent: each counts once.
    let pki = || json!({"client_id": "pki-coder"});
    for _ in 0..2 {
        let jag = h.idp.id_jag("alice", "pki-coder", x5t_cnf(&c.pki_coder));
        let a = h
            .token(Via::Native(Some(&c.pki_coder)), &jag_body(&jag, pki()), &[])
            .await;
        assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    }
    let jag = h.idp.id_jag("alice", "pki-coder", x5t_cnf(&c.pki_coder));
    let a = h
        .token(Via::Native(Some(&c.pki_coder)), &jag_body(&jag, pki()), &[])
        .await;
    assert_eq!(a.status, StatusCode::TOO_MANY_REQUESTS, "{}", a.body);
    h.stop().await;
}

/// The exchange's early binding refusal (a certificate-bound subject token without its
/// certificate) answers a used assertion as a replay too, and does not count it.
#[tokio::test]
async fn a_used_assertion_is_a_replay_before_the_early_exchange_refusal() {
    let h = Harness::start(Opts {
        extra: "[limits]\ntoken_requests_per_minute = 2\n\n",
        ..Opts::default()
    })
    .await;
    let c = &h.certs;
    let ex = |parent: &str, assertion: &str| {
        exchange_body(parent, "jwt-agent", assertion_auth(assertion))
    };
    let used = h.idp.assertion();
    let parent = h.bound_to(Via::Native(Some(&c.coder)), "coder").await;
    // Counted: 1.
    let a = h
        .token(Via::Native(Some(&c.coder)), &ex(&parent, &used), &[])
        .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    for via in [Via::Native(None), Via::Native(Some(&c.planner))] {
        for _ in 0..3 {
            let a = h.token(via, &ex(&parent, &used), &[]).await;
            assert_eq!(a.status, StatusCode::UNAUTHORIZED, "{}", a.body);
            assert_eq!(a.code(), "client_assertion_replayed", "{}", a.body);
        }
    }
    // Budget untouched (counted: 2). The parents come from other agents, each with a budget
    // of its own.
    let fresh = h.bound_to(Via::Native(Some(&c.both)), "both").await;
    let a = h
        .token(
            Via::Native(Some(&c.both)),
            &ex(&fresh, &h.idp.assertion()),
            &[],
        )
        .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    // An unused assertion's early refusal is counted: over the limit now. (That such a refusal
    // leaves the assertion unused is shown by `a_binding_refusal_does_not_use_up_the_client_assertion`.)
    let unused = h.idp.assertion();
    let other = h
        .bound_to(Via::Native(Some(&c.pki_coder)), "pki-coder")
        .await;
    let a = h.token(Via::Native(None), &ex(&other, &unused), &[]).await;
    assert_eq!(a.status, StatusCode::TOO_MANY_REQUESTS, "{}", a.body);
    h.stop().await;
}

// --- lifetime: a bound token never outlives its certificate ----------------------------------

impl Harness {
    /// The verified `exp` of `token`.
    fn exp(&self, token: &str) -> i64 {
        self.state
            .tenants()
            .default_tenant()
            .keys()
            .verifier
            .verify(token, self.state.now())
            .unwrap()
            .claims
            .exp
    }

    /// A root token for `agent` bound to `cert` with the full TTL (900 s), signed and
    /// registered directly, without the cap at the certificate's `notAfter`.
    fn bound_root_without_cap(&self, cert: &ClientCert, agent: &str) -> String {
        let now = self.state.now();
        let issued = self
            .state
            .tenants()
            .default_tenant()
            .keys()
            .issuer
            .issue_root_with(
                attenuo_core::OriginatingUser {
                    subject: "alice".into(),
                    issuer: IDP.into(),
                    authenticated_at: now,
                    attributes: Default::default(),
                },
                attenuo_core::AgentId::new(agent),
                attenuo_core::CapabilitySet::from_iter(vec![attenuo_core::Capability::new(
                    "github", "*",
                )]),
                Some(time::Duration::seconds(900)),
                now,
                &attenuo_token::IssueOptions {
                    may_act: None,
                    not_after: None,
                    cnf: Some(attenuo_token::Confirmation::x5t_s256(cert.x5t_s256())),
                    resources: Vec::new(),
                },
            )
            .unwrap();
        self.state
            .tenants()
            .default_tenant()
            .stores
            .leases
            .register(&issued.lease, None, issued.expires_at)
            .unwrap();
        self.state
            .tenants()
            .default_tenant()
            .stores
            .leases
            .bind(&issued.lease, &issued.chain.digest())
            .unwrap();
        issued.token
    }

    /// `POST /token` over `via` that must succeed: the access token.
    async fn issued(&self, via: Via<'_>, body: &Value, what: &str) -> String {
        let a = self.token(via, body, &[]).await;
        assert_eq!(a.status, StatusCode::OK, "{what}: {}", a.body);
        a.body["access_token"].as_str().unwrap().into()
    }
}

/// A whole second `secs` from now.
fn second_from_now(secs: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(now().unix_timestamp() + secs).unwrap()
}

/// Every place a certificate-bound token is minted caps its `exp` at the certificate's
/// `notAfter`: hop 0 from an ID token and from an ID-JAG (with and without `cnf.x5t#S256`),
/// pinned and CA-issued, from the handshake and from the trusted proxy; an exchange of an
/// unbound parent and of a certificate-bound one. A renewal cannot then take the lease past
/// `notAfter` either, although the lease interval would. A certificate that lives longer than
/// the token leaves the lifetime as it was.
#[tokio::test]
async fn a_bound_token_never_outlives_its_certificate() {
    // Shorter than the ID token (300 s), the lease interval (300 s) and the TTL (900 s).
    let not_after = second_from_now(120);
    let na = not_after.unix_timestamp();
    let h = Harness::start_with_certs(
        Opts::default(),
        Certs::until(Some(not_after)),
        attenuo_core::clock::system_clock(),
    )
    .await;
    let c = &h.certs;
    for (via, agent, what) in [
        (Via::Native(Some(&c.planner)), "planner", "pinned, tls"),
        (Via::Fwd(Some(&c.planner)), "planner", "pinned, forwarded"),
        (Via::Native(Some(&c.pki_coder)), "pki-coder", "CA, tls"),
        (Via::Fwd(Some(&c.pki_coder)), "pki-coder", "CA, forwarded"),
    ] {
        let id_token = intake_body(&h.idp.id_token("alice"), json!({"client_id": agent}));
        let root = h.issued(via, &id_token, what).await;
        assert!(h.x5t(&root).is_some(), "{what}");
        assert_eq!(h.exp(&root), na, "ID token, {what}");
        let cert = if agent == "planner" {
            &c.planner
        } else {
            &c.pki_coder
        };
        for cnf in [x5t_cnf(cert), None] {
            let jag = h.idp.id_jag("alice", agent, cnf.clone());
            let root = h
                .issued(via, &jag_body(&jag, json!({"client_id": agent})), what)
                .await;
            assert_eq!(h.exp(&root), na, "ID-JAG (cnf {cnf:?}), {what}");
        }
    }

    // An exchange of an unbound parent (the dev mint's, 900 s), bound to the actor's
    // certificate.
    let child = h.bound_to(Via::Native(Some(&c.coder)), "coder").await;
    assert_eq!(h.x5t(&child), Some(c.coder.x5t_s256()));
    assert_eq!(h.exp(&child), na, "exchange of an unbound parent");
    let fwd_child = h.bound_to(Via::Fwd(Some(&c.coder)), "coder").await;
    assert_eq!(
        h.exp(&fwd_child),
        na,
        "exchange of an unbound parent, forwarded"
    );
    // An exchange of a certificate-bound parent: the grandchild keeps the certificate and
    // its cap.
    let grandchild = h
        .issued(
            Via::Native(Some(&c.coder)),
            &exchange_body(
                &child,
                "reviewer",
                json!({"client_id": "reviewer", "client_secret": "reviewer-secret"}),
            ),
            "exchange of a bound parent",
        )
        .await;
    assert_eq!(h.x5t(&grandchild), Some(c.coder.x5t_s256()));
    assert!(h.exp(&grandchild) <= na, "exchange of a bound parent");
    // The same, with a bound parent that outlives the certificate (as one minted before the
    // cap would): the child is still capped at `notAfter`, not at the parent's `exp`.
    let parent = h.bound_root_without_cap(&c.planner, "planner");
    assert!(
        h.exp(&parent) > na + 600,
        "the parent outlives the certificate"
    );
    let capped = h
        .issued(
            Via::Native(Some(&c.planner)),
            &exchange_body(
                &parent,
                "reviewer",
                json!({"client_id": "reviewer", "client_secret": "reviewer-secret"}),
            ),
            "exchange of a bound parent that outlives its certificate",
        )
        .await;
    assert_eq!(h.x5t(&capped), Some(c.planner.x5t_s256()));
    assert_eq!(
        h.exp(&capped),
        na,
        "child of a parent that outlives the certificate"
    );

    // A certificate that outlives the TTL changes nothing.
    let long = h
        .bound_to(Via::Native(Some(&c.pki_coder_2)), "pki-coder")
        .await;
    let ttl = h.exp(&long) - now().unix_timestamp();
    assert!(
        (121..=900).contains(&ttl),
        "long-lived certificate: ttl {ttl}"
    );

    // A renewal right away would take the lease to now + 300 s; it stops at `notAfter`.
    let a = h
        .send(
            Via::Native(Some(&c.coder)),
            Method::POST,
            "/token/renew",
            Some((&child, Auth::Bearer)),
            None,
            &[],
        )
        .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    let renewed = OffsetDateTime::parse(
        a.body["expires_at"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    assert!(
        renewed.unix_timestamp() <= na,
        "renewed past notAfter: {}",
        a.body
    );
    assert!(a.body["expires_in"].as_i64().unwrap() <= 120, "{}", a.body);
    h.stop().await;
}

/// A certificate with less than a second left gets no token: 400 `invalid_request` /
/// `no_lifetime_left` at hop 0 and at an exchange (audited there as
/// `exchange_no_lifetime_left`), as for an actor token that expires now. Once the certificate
/// has expired, it no longer authenticates (401 `invalid_client`, as before), and the token
/// bound to it has expired with it, so it can be neither used nor renewed.
#[tokio::test]
async fn a_certificate_that_leaves_no_lifetime_gets_no_token() {
    let not_after = second_from_now(10);
    let clock = attenuo_core::ManualClock::new();
    let h = Harness::start_with_certs(
        Opts::default(),
        Certs::until(Some(not_after)),
        clock.clone(),
    )
    .await;
    let c = &h.certs;
    let root = h.dev_root(None).await;
    let bound = h.bound_to(Via::Native(Some(&c.coder)), "coder").await;
    assert_eq!(h.exp(&bound), not_after.unix_timestamp());

    // Move the server's clock forward to `at` unless it is already past it. The clock is real
    // time plus an offset, so this is done right before each request: each one then has
    // about a second of real time, whatever the runner's speed before it.
    let advance_to = |at: OffsetDateTime| {
        let now = h.state.now();
        if at > now {
            clock.advance((at - now).try_into().unwrap());
        }
    };
    // 0.3 s before `notAfter`: the certificate still authenticates (its dates are checked to
    // the second), but leaves no lifetime.
    let near_end = || advance_to(not_after - time::Duration::milliseconds(300));
    let no_lifetime = |a: &Answer, what: &str| {
        assert_eq!(a.status, StatusCode::BAD_REQUEST, "{what}: {}", a.body);
        assert_eq!(a.body["error"], "invalid_request", "{what}: {}", a.body);
        assert_eq!(a.code(), "no_lifetime_left", "{what}: {}", a.body);
    };
    let id_token = h.idp.id_token("alice");
    near_end();
    let a = h
        .token(
            Via::Native(Some(&c.planner)),
            &intake_body(&id_token, json!({"client_id": "planner"})),
            &[],
        )
        .await;
    no_lifetime(&a, "hop 0");
    assert!(
        a.body["detail"]
            .as_str()
            .is_some_and(|d| d.contains("TLS client certificate")),
        "{}",
        a.body
    );
    // The refusal did not use the ID token up: it mints a root token for a client with a
    // certificate that lives on.
    let a = h
        .token(
            Via::Native(Some(&c.both)),
            &intake_body(&id_token, json!({"client_id": "both"})),
            &[],
        )
        .await;
    assert_eq!(
        a.status,
        StatusCode::OK,
        "same ID token, long-lived certificate: {}",
        a.body
    );
    near_end();
    let a = h
        .token(
            Via::Native(Some(&c.coder)),
            &exchange_body(&root, "coder", json!({"client_id": "coder"})),
            &[],
        )
        .await;
    no_lifetime(&a, "exchange");
    let r = h.last("token.exchange").await;
    assert_eq!(r["reason"], "exchange_no_lifetime_left", "{r}");
    assert_eq!(r["decision"], "deny", "{r}");

    // Past `notAfter`: refused at authentication, and the bound token is dead.
    advance_to(not_after + time::Duration::milliseconds(1500));
    let a = h
        .token(
            Via::Native(Some(&c.coder)),
            &exchange_body(&root, "coder", json!({"client_id": "coder"})),
            &[],
        )
        .await;
    assert_eq!(a.status, StatusCode::UNAUTHORIZED, "{}", a.body);
    assert_eq!(a.body["error"], "invalid_client", "{}", a.body);
    assert_eq!(a.code(), "client_authentication_failed", "{}", a.body);
    let a = h
        .send(
            Via::Native(Some(&c.coder)),
            Method::POST,
            "/token/renew",
            Some((&bound, Auth::Bearer)),
            None,
            &[],
        )
        .await;
    a.refused("token_expired", "renewal of the bound token");
    h.stop().await;
}

// --- approvals and the holder that asked for them (ADR-0027, audit I1) ---------------------

const PEP_SECRET: &str = "cert-bound-pep-secret";

/// `[authzen] allow_unsigned_chain` with the PEP `gateway`.
fn unsigned_chain_opts() -> Opts {
    let extra: &'static str = Box::leak(
        format!(
            "[authzen]\nallow_unsigned_chain = true\n\n\
             [[peps]]\nid = \"gateway\"\nsecret_sha256 = \"{}\"\n\n",
            sha256_hex(PEP_SECRET)
        )
        .into_boxed_str(),
    );
    Opts {
        extra,
        ..Opts::default()
    }
}

fn delete_call(approval_token: Option<&str>) -> Value {
    let mut call = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                          "params": {"name": "delete_repo", "arguments": {"repo": "acme/api"}}});
    if let Some(t) = approval_token {
        call["params"]["_meta"] = json!({"dev.attenuo/approval": t});
    }
    call
}

/// An AuthZEN evaluation of `delete_repo` for `chain`, from the PEP `gateway` with no bearer
/// (the unsigned chain), presenting `approval_token` when given.
fn pep_evaluation(chain: &attenuo_core::DelegationChain, approval_token: Option<&str>) -> Value {
    let call = attenuo_core::ToolCall::new("github", "delete_repo", json!({"repo": "acme/api"}));
    let mut body = serde_json::to_value(attenuo_policy::authzen::to_request(chain, &call)).unwrap();
    if let Some(t) = approval_token {
        body["context"]["approval_token"] = json!(t);
    }
    body["pep_id"] = json!("gateway");
    body["pep_secret"] = json!(PEP_SECRET);
    body
}

/// A bound hop of the tests below: how it sends a request, and what it proves.
struct Hop<'a> {
    token: String,
    via: Via<'a>,
    dpop: Option<DpopKey>,
}

impl Hop<'_> {
    /// The scheme its token goes with.
    fn auth(&self) -> Auth {
        if self.dpop.is_some() {
            Auth::DpopScheme
        } else {
            Auth::Bearer
        }
    }

    /// The headers a request to `/mcp/github` needs: a fresh DPoP proof for a DPoP hop.
    fn headers(&self) -> Vec<(&'static str, String)> {
        self.dpop
            .iter()
            .map(|key| {
                (
                    "DPoP",
                    key.proof(
                        "POST",
                        &format!("{PUBLIC_URL}/mcp/github"),
                        Some(&self.token),
                        now(),
                    ),
                )
            })
            .collect()
    }
}

impl Harness {
    fn chain(&self, token: &str) -> attenuo_core::DelegationChain {
        self.state
            .tenants()
            .default_tenant()
            .keys()
            .verifier
            .verify(token, now())
            .unwrap()
            .chain
    }

    /// `delete_repo` over the MCP proxy as `hop`, presenting `approval_token` when given.
    async fn hop_deletes(&self, hop: &Hop<'_>, approval_token: Option<&str>) -> Answer {
        self.send(
            hop.via,
            Method::POST,
            "/mcp/github",
            Some((&hop.token, hop.auth())),
            Some(&delete_call(approval_token)),
            &hop.headers(),
        )
        .await
    }

    /// Gate `delete_repo` as `hop` and grant it as an operator: the approval id and the
    /// approval token the grant answers.
    async fn granted(&self, hop: &Hop<'_>) -> (String, String) {
        let a = self.hop_deletes(hop, None).await;
        assert_eq!(a.code(), "approval_required", "{}", a.body);
        let id = a.body["error"]["data"]["approval_id"]
            .as_str()
            .unwrap()
            .to_owned();
        (id.clone(), self.grant(&id).await)
    }

    async fn grant(&self, id: &str) -> String {
        let g = self
            .send(
                self.main(None),
                Method::POST,
                &format!("/admin/approvals/{id}"),
                Some((ADMIN, Auth::Bearer)),
                Some(&json!({"decision": "grant"})),
                &[],
            )
            .await;
        assert_eq!(g.status, StatusCode::OK, "{}", g.body);
        g.body["approval_token"].as_str().unwrap().to_owned()
    }

    async fn approval_state(&self, id: &str) -> String {
        self.admin_approval(id).await["state"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    /// `GET /admin/approvals/{id}`.
    async fn admin_approval(&self, id: &str) -> Value {
        let a = self
            .send(
                self.main(None),
                Method::GET,
                &format!("/admin/approvals/{id}"),
                Some((ADMIN, Auth::Bearer)),
                None,
                &[],
            )
            .await;
        assert_eq!(a.status, StatusCode::OK, "{}", a.body);
        a.body
    }

    /// What the lease store recorded of the `cnf` of `token`'s last hop (ADR-0033).
    fn lease_cnf(&self, token: &str) -> LeaseCnf {
        let lease = self.chain(token).hops.last().unwrap().lease.clone();
        self.state
            .tenants()
            .default_tenant()
            .stores
            .leases
            .lease_cnf(&lease)
            .unwrap()
    }

    /// Make `token`'s lease look like one issued before schema version 8: delete its
    /// `lease_cnf` row, as migration 8 leaves every lease of a run live at the upgrade.
    fn forget_cnf(&self, token: &str) {
        let lease = self.chain(token).hops.last().unwrap().lease.clone();
        let conn = rusqlite::Connection::open(self.dir.path().join("audit.sqlite")).unwrap();
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        let n = conn
            .execute("DELETE FROM lease_cnf WHERE id = ?1", [&lease.0])
            .unwrap();
        assert_eq!(n, 1);
    }

    /// Store an unbound copy of the pending approval `of`, as a PEP's unsigned chain opened
    /// before ADR-0033 (`binding` `none`): its id.
    fn unbound_twin_of(&self, of: &str) -> String {
        let mut twin = self
            .state
            .tenants()
            .default_tenant()
            .stores
            .leases
            .approval(of)
            .unwrap()
            .unwrap();
        twin.id = uuid::Uuid::new_v4().to_string();
        twin.decision_id = uuid::Uuid::new_v4().to_string();
        twin.jkt = None;
        twin.x5t_s256 = None;
        let (stored, created) = self
            .state
            .tenants()
            .default_tenant()
            .stores
            .leases
            .create_approval(&twin)
            .unwrap();
        assert!(created);
        stored.id
    }

    /// Every approval, as `GET /admin/approvals` lists them.
    async fn approvals(&self) -> Vec<Value> {
        let a = self
            .send(
                self.main(None),
                Method::GET,
                "/admin/approvals",
                Some((ADMIN, Auth::Bearer)),
                None,
                &[],
            )
            .await;
        assert_eq!(a.status, StatusCode::OK, "{}", a.body);
        a.body["approvals"].as_array().unwrap().clone()
    }

    /// The PEP's unsigned chain asks for `delete_repo`, which the policy gates, for `chain`:
    /// refused `approval_holder_required` (ADR-0033), with a diagnostic, no approval id and a
    /// `deny` record with the reason and no `approval`.
    async fn pep_is_refused_an_approval(&self, chain: &attenuo_core::DelegationChain, what: &str) {
        let v = self.pep_decides(&pep_evaluation(chain, None)).await;
        assert_eq!(v["decision"], false, "{what}: {v}");
        assert_eq!(
            v["context"]["reason"], "approval_holder_required",
            "{what}: {v}"
        );
        assert!(v["context"].get("approval_id").is_none(), "{what}: {v}");
        assert!(
            v["context"]["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .any(|d| d.as_str().unwrap().contains("no approval is opened")),
            "{what}: {v}"
        );
        let r = self.last("delete_repo").await;
        assert_eq!(r["decision"], "deny", "{what}: {r}");
        assert_eq!(r["reason"], "approval_holder_required", "{what}: {r}");
        assert_eq!(r["id"], v["context"]["decision_id"], "{what}: {r}");
        assert!(r.get("approval").is_none(), "{what}: {r}");
    }

    async fn pep_decides(&self, body: &Value) -> Value {
        let a = self
            .send(
                self.main(None),
                Method::POST,
                "/access/v1/evaluation",
                None,
                Some(body),
                &[],
            )
            .await;
        assert_eq!(a.status, StatusCode::OK, "{}", a.body);
        a.body
    }
}

fn allowed(a: &Answer) -> bool {
    a.status == StatusCode::OK && a.body.get("error").is_none() && a.body.get("result").is_some()
}

/// The checks shared by the certificate-bound and the DPoP-bound hop: the approval token
/// names the hop's binding; a PEP's unsigned chain can use neither the token nor the identical
/// retry, each refusal is `approval_invalid`, audited, and consumes nothing; and the hop
/// itself still can, by token and by identical retry.
async fn a_peps_unsigned_chain_cannot_use_the_approval_of(
    h: &Harness,
    hop: &Hop<'_>,
    want: attenuo_token::Confirmation,
) {
    let chain = h.chain(&hop.token);
    let (id, approval) = h.granted(hop).await;
    let claims = h
        .state
        .tenants()
        .default_tenant()
        .keys()
        .verifier
        .verify_approval(&approval, now())
        .unwrap();
    assert_eq!(
        claims.cnf,
        Some(want.clone()),
        "the token names the binding"
    );
    let kind = match &want {
        attenuo_token::Confirmation::Jkt(_) => "dpop",
        attenuo_token::Confirmation::X5tS256(_) => "certificate",
    };
    assert_eq!(
        h.admin_approval(&id).await["binding"],
        json!({"kind": kind, "thumbprint": want.value()}),
        "the approver sees the binding"
    );

    for (what, token) in [
        ("the approval token", Some(approval.as_str())),
        ("an identical retry", None),
    ] {
        let v = h.pep_decides(&pep_evaluation(&chain, token)).await;
        assert_eq!(v["decision"], false, "{what}: {v}");
        assert_eq!(v["context"]["reason"], "approval_invalid", "{what}: {v}");
        assert_eq!(
            h.approval_state(&id).await,
            "granted",
            "{what}: nothing consumed"
        );
        let r = h.last("delete_repo").await;
        assert_eq!(r["decision"], "deny", "{what}: {r}");
        assert_eq!(r["reason"], "approval_invalid", "{what}: {r}");
        // The record names the approval it was refused, which was not used (no `by`).
        assert_eq!(r["approval"], json!({"id": id}), "{what}: {r}");
    }

    // The hop presents its token over the MCP proxy.
    let a = h.hop_deletes(hop, Some(&approval)).await;
    assert!(allowed(&a), "{}", a.body);
    assert_eq!(h.approval_state(&id).await, "consumed");

    // A second approval, consumed by the hop's identical retry after the PEP's refusal.
    let (id, _) = h.granted(hop).await;
    let v = h.pep_decides(&pep_evaluation(&chain, None)).await;
    assert_eq!(v["context"]["reason"], "approval_invalid", "{v}");
    let a = h.hop_deletes(hop, None).await;
    assert!(allowed(&a), "{}", a.body);
    assert_eq!(h.approval_state(&id).await, "consumed");
}

/// ADR-0027 for a certificate-bound hop: its approval token carries `cnf.x5t#S256`, and only
/// a request showing that certificate consumes the approval.
#[tokio::test]
async fn a_certificate_bound_hops_approval_is_its_own() {
    let h = Harness::start(unsigned_chain_opts()).await;
    let c = &h.certs;
    let hop = Hop {
        token: h
            .bound_to(Via::Native(Some(&c.pki_coder)), "pki-coder")
            .await,
        via: Via::Native(Some(&c.pki_coder)),
        dpop: None,
    };
    let want = attenuo_token::Confirmation::X5tS256(c.pki_coder.x5t_s256());
    a_peps_unsigned_chain_cannot_use_the_approval_of(&h, &hop, want).await;
    // The same through the forwarding listener.
    let hop = Hop {
        via: Via::Fwd(Some(&c.pki_coder)),
        ..hop
    };
    let want = attenuo_token::Confirmation::X5tS256(c.pki_coder.x5t_s256());
    a_peps_unsigned_chain_cannot_use_the_approval_of(&h, &hop, want).await;
    h.stop().await;
}

/// ADR-0027 for a DPoP-bound hop: the identical retry is now checked as the token was.
#[tokio::test]
async fn a_dpop_bound_hops_approval_is_its_own() {
    let h = Harness::start(unsigned_chain_opts()).await;
    let key = DpopKey::generate().unwrap();
    let hop = Hop {
        token: h.dev_root(Some(&key)).await,
        via: h.main(None),
        dpop: Some(key),
    };
    let want = attenuo_token::Confirmation::Jkt(hop.dpop.as_ref().unwrap().thumbprint().into());
    a_peps_unsigned_chain_cannot_use_the_approval_of(&h, &hop, want).await;
    h.stop().await;
}

/// An approval the PEP itself asked for, for a bearer (unbound) hop, has no binding, and the
/// PEP consumes it by identical retry and by token, as before ADR-0027 and ADR-0033: the lease
/// store records the hop's token as bound to nothing. A decline then blocks the PEP's
/// identical call with `approval_declined` (ADR-0029).
#[tokio::test]
async fn an_approval_the_pep_asked_for_is_the_peps() {
    let mut opts = unsigned_chain_opts();
    opts.extra = Box::leak(
        format!(
            "[approvals]\ndecline_blocks_retry_seconds = 60\n\n{}",
            opts.extra
        )
        .into_boxed_str(),
    );
    let h = Harness::start(opts).await;
    let token = h.dev_root(None).await;
    assert_eq!(h.lease_cnf(&token), LeaseCnf::Recorded(None));
    let chain = h.chain(&token);
    for by_token in [false, true] {
        let v = h.pep_decides(&pep_evaluation(&chain, None)).await;
        assert_eq!(v["context"]["reason"], "approval_required", "{v}");
        let id = v["context"]["approval_id"].as_str().unwrap().to_owned();
        assert_eq!(
            h.admin_approval(&id).await["binding"],
            json!({"kind": "none"})
        );
        let approval = h.grant(&id).await;
        let claims = h
            .state
            .tenants()
            .default_tenant()
            .keys()
            .verifier
            .verify_approval(&approval, now())
            .unwrap();
        assert_eq!(claims.cnf, None);
        let v = h
            .pep_decides(&pep_evaluation(
                &chain,
                by_token.then_some(approval.as_str()),
            ))
            .await;
        assert_eq!(v["decision"], true, "by token {by_token}: {v}");
        assert_eq!(h.approval_state(&id).await, "consumed");
    }
    // The hop's own bearer request joins the PEP's pending approval: the same holder (none).
    let v = h.pep_decides(&pep_evaluation(&chain, None)).await;
    let peps = v["context"]["approval_id"].as_str().unwrap().to_owned();
    let a = h
        .hop_deletes(
            &Hop {
                token: token.clone(),
                via: h.main(None),
                dpop: None,
            },
            None,
        )
        .await;
    assert_eq!(a.code(), "approval_required", "{}", a.body);
    assert_eq!(a.body["error"]["data"]["approval_id"], peps.as_str());
    // ADR-0029 on the unsigned path: once declined, the PEP's identical call is refused
    // `approval_declined`, naming the declined approval, and opens nothing.
    let d = h
        .send(
            h.main(None),
            Method::POST,
            &format!("/admin/approvals/{peps}"),
            Some((ADMIN, Auth::Bearer)),
            Some(&json!({"decision": "decline"})),
            &[],
        )
        .await;
    assert_eq!(d.status, StatusCode::OK, "{}", d.body);
    let before = h.approvals().await.len();
    let v = h.pep_decides(&pep_evaluation(&chain, None)).await;
    assert_eq!(v["decision"], false, "{v}");
    assert_eq!(v["context"]["reason"], "approval_declined", "{v}");
    assert_eq!(v["context"]["approval_id"], peps.as_str(), "{v}");
    assert!(v["context"]["blocked_until"].is_string(), "{v}");
    let r = h.last("delete_repo").await;
    assert_eq!(r["decision"], "deny", "{r}");
    assert_eq!(r["reason"], "approval_declined", "{r}");
    assert_eq!(r["approval"]["id"], peps.as_str(), "{r}");
    assert_eq!(h.approvals().await.len(), before, "no new approval");
    h.stop().await;
}

/// `GET /approvals/{id}` answers the approval token of a granted approval of a
/// certificate-bound hop with the hop's `cnf.x5t#S256`, and that token is accepted with the
/// certificate.
#[tokio::test]
async fn the_approval_route_answers_a_certificate_bound_approval_token() {
    let h = Harness::start(Opts::default()).await;
    let c = &h.certs;
    let hop = Hop {
        token: h
            .bound_to(Via::Native(Some(&c.pki_coder)), "pki-coder")
            .await,
        via: Via::Native(Some(&c.pki_coder)),
        dpop: None,
    };
    let (id, _) = h.granted(&hop).await;
    let a = h
        .send(
            hop.via,
            Method::GET,
            &format!("/approvals/{id}"),
            Some((&hop.token, Auth::Bearer)),
            None,
            &[],
        )
        .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    let approval = a.body["approval_token"].as_str().unwrap();
    let claims = h
        .state
        .tenants()
        .default_tenant()
        .keys()
        .verifier
        .verify_approval(approval, now())
        .unwrap();
    assert_eq!(
        claims.cnf,
        Some(attenuo_token::Confirmation::X5tS256(c.pki_coder.x5t_s256()))
    );
    let a = h.hop_deletes(&hop, Some(approval)).await;
    assert!(allowed(&a), "{}", a.body);
    h.stop().await;
}

/// ADR-0033 for a bound hop: a PEP's unsigned chain cannot open an approval for it. The
/// evaluation is `decision: false` with `approval_holder_required`, a `deny` record with that
/// reason, and no approval row, while the hop's own approval is pending and while there is
/// none; the hop's own request (its token and proof) still opens its approval as before; the
/// PEP's calls that no approval gates are decided as before. For a DPoP-bound hop (dev mint)
/// and a certificate-bound one (an exchange), native and forwarded.
#[tokio::test]
async fn a_peps_unsigned_chain_opens_no_approval_for_a_bound_hop_adr0033() {
    let h = Harness::start(unsigned_chain_opts()).await;
    let c = &h.certs;
    let key = DpopKey::generate().unwrap();
    let cert_token = h
        .bound_to(Via::Native(Some(&c.pki_coder)), "pki-coder")
        .await;
    let hops = [
        (
            "dpop",
            Hop {
                token: h.dev_root(Some(&key)).await,
                via: h.main(None),
                dpop: Some(key),
            },
        ),
        (
            "certificate",
            Hop {
                token: cert_token.clone(),
                via: Via::Native(Some(&c.pki_coder)),
                dpop: None,
            },
        ),
        (
            "certificate, forwarded",
            Hop {
                token: h.bound_to(Via::Fwd(Some(&c.pki_coder)), "pki-coder").await,
                via: Via::Fwd(Some(&c.pki_coder)),
                dpop: None,
            },
        ),
    ];
    for (what, hop) in &hops {
        let chain = h.chain(&hop.token);
        assert!(
            matches!(h.lease_cnf(&hop.token), LeaseCnf::Recorded(Some(_))),
            "{what}"
        );
        let before = h.approvals().await.len();
        h.pep_is_refused_an_approval(&chain, what).await;
        assert_eq!(h.approvals().await.len(), before, "{what}: no approval row");

        // The hop itself asks, with its token and proof: its approval opens as before.
        let a = h.hop_deletes(hop, None).await;
        assert_eq!(a.code(), "approval_required", "{what}: {}", a.body);
        let id = a.body["error"]["data"]["approval_id"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_eq!(h.approvals().await.len(), before + 1, "{what}");
        // While it is pending, the PEP is refused again and opens no twin.
        h.pep_is_refused_an_approval(&chain, what).await;
        assert_eq!(h.approvals().await.len(), before + 1, "{what}: no twin");
        assert!(
            h.admin_approval(&id)
                .await
                .get("same_call_waiting")
                .is_none(),
            "{what}"
        );
        // A call no approval gates is still decided for the PEP.
        let read = attenuo_core::ToolCall::new("github", "read_file", json!({"repo": "acme/api"}));
        let mut body =
            serde_json::to_value(attenuo_policy::authzen::to_request(&chain, &read)).unwrap();
        body["pep_id"] = json!("gateway");
        body["pep_secret"] = json!(PEP_SECRET);
        let v = h.pep_decides(&body).await;
        assert_eq!(v["decision"], true, "{what}: {v}");
        // Granted, the hop's approval is the hop's (ADR-0027): the PEP is refused it.
        h.grant(&id).await;
        let v = h.pep_decides(&pep_evaluation(&chain, None)).await;
        assert_eq!(v["context"]["reason"], "approval_invalid", "{what}: {v}");
        let a = h.hop_deletes(hop, None).await;
        assert!(allowed(&a), "{what}: {}", a.body);
        assert_eq!(h.approval_state(&id).await, "consumed", "{what}");
    }
    h.stop().await;
}

/// Every mint path records the `cnf` of the token it issued with its lease (ADR-0033): the dev
/// mint with and without a DPoP key, hop 0 from an ID token bound to a certificate, an
/// exchange bound to a certificate, and the exchange of a DPoP-bound parent. Only the
/// thumbprint the token carries is kept.
#[tokio::test]
async fn every_mint_path_records_the_tokens_cnf_adr0033() {
    let h = Harness::start(Opts::default()).await;
    let c = &h.certs;
    let bearer = h.dev_root(None).await;
    assert_eq!(h.lease_cnf(&bearer), LeaseCnf::Recorded(None));
    let key = DpopKey::generate().unwrap();
    let dpop = h.dev_root(Some(&key)).await;
    let jkt = attenuo_token::Confirmation::Jkt(key.thumbprint().into());
    assert_eq!(h.lease_cnf(&dpop), LeaseCnf::Recorded(Some(jkt.clone())));
    let x5t = attenuo_token::Confirmation::X5tS256(c.pki_coder.x5t_s256());
    let a = h
        .token(
            Via::Native(Some(&c.pki_coder)),
            &intake_body(&h.idp.id_token("alice"), json!({"client_id": "pki-coder"})),
            &[],
        )
        .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    let hop0 = a.body["access_token"].as_str().unwrap().to_owned();
    assert_eq!(h.cnf(&hop0), Some(x5t.clone()));
    assert_eq!(h.lease_cnf(&hop0), LeaseCnf::Recorded(Some(x5t.clone())));
    let child = h.bound_to(Via::Fwd(Some(&c.pki_coder)), "pki-coder").await;
    assert_eq!(h.lease_cnf(&child), LeaseCnf::Recorded(Some(x5t)));
    // The DPoP-bound parent's child, bound to the same key.
    let proof = key.proof("POST", &format!("{PUBLIC_URL}/token"), Some(&dpop), now());
    let a = h
        .token(
            Via::Native(Some(&c.coder)),
            &exchange_body(&dpop, "coder", json!({"client_id": "coder"})),
            &[("DPoP", proof)],
        )
        .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    let token = a.body["access_token"].as_str().unwrap().to_owned();
    assert_eq!(h.lease_cnf(&token), LeaseCnf::Recorded(Some(jkt)));
    h.stop().await;
}

/// ADR-0033: a `cnf` that cannot be recorded fails the issuance (a 5xx, no token), and it is
/// recorded before the lease is bound to its chain, so no PEP can ever match a chain whose
/// lease has no binding record. The store is made to refuse every `lease_cnf` insert; the dev
/// mint and an exchange then answer 5xx with no `access_token`, and no lease binding is
/// written. Once the store accepts the rows again, both mint as before.
#[tokio::test]
async fn a_cnf_that_cannot_be_recorded_fails_the_issuance_adr0033() {
    let h = Harness::start(Opts::default()).await;
    let c = &h.certs;
    let parent = h.dev_root(None).await;
    let db = || {
        let conn = rusqlite::Connection::open(h.dir.path().join("audit.sqlite")).unwrap();
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        conn
    };
    let count = |table: &str| -> i64 {
        db().query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
            .unwrap()
    };
    db().execute_batch(
        "CREATE TRIGGER refuse_cnf BEFORE INSERT ON lease_cnf \
         BEGIN SELECT RAISE(ABORT, 'refused by the test'); END;",
    )
    .unwrap();
    let (bindings, cnfs) = (count("lease_bindings"), count("lease_cnf"));

    let root = h
        .send(
            h.main(None),
            Method::POST,
            "/admin/root-token",
            Some((ADMIN, Auth::Bearer)),
            Some(
                &json!({"subject": "alice", "issuer": IDP, "agent": "planner",
                         "capabilities": ["github:*"]}),
            ),
            &[],
        )
        .await;
    let exchange = h
        .token(
            Via::Native(Some(&c.pki_coder)),
            &exchange_body(&parent, "pki-coder", json!({"client_id": "pki-coder"})),
            &[],
        )
        .await;
    for (what, a) in [("dev mint", &root), ("exchange", &exchange)] {
        assert!(
            a.status.is_server_error(),
            "{what}: {} {}",
            a.status,
            a.body
        );
        assert!(a.body.get("access_token").is_none(), "{what}: {}", a.body);
    }
    // Recorded before the binding: a failed record leaves no bound lease behind.
    assert_eq!(count("lease_bindings"), bindings, "no lease was bound");
    assert_eq!(count("lease_cnf"), cnfs);

    db().execute_batch("DROP TRIGGER refuse_cnf;").unwrap();
    let token = h.dev_root(None).await;
    assert_eq!(h.lease_cnf(&token), LeaseCnf::Recorded(None));
    let child = h
        .bound_to(Via::Native(Some(&c.pki_coder)), "pki-coder")
        .await;
    assert!(matches!(h.lease_cnf(&child), LeaseCnf::Recorded(Some(_))));
    assert_eq!(count("lease_bindings"), bindings + 3);
    h.stop().await;
}

/// ADR-0033 for a lease issued before the upgrade (no `lease_cnf` row, as migration 8 leaves
/// every lease of a run that was live at the upgrade): a PEP's unsigned chain cannot tell
/// whether the hop's token is bound, so it is refused an approval (fail safe), with the
/// reason and a `deny` record, for a bound hop and for a bearer hop alike. The hop's own
/// request, which proves what its token has, still opens its approval, and the PEP's calls
/// that no approval gates are decided as before.
#[tokio::test]
async fn a_lease_from_before_the_upgrade_gives_a_pep_no_approval_adr0033() {
    let h = Harness::start(unsigned_chain_opts()).await;
    let key = DpopKey::generate().unwrap();
    for (what, hop) in [
        (
            "bearer",
            Hop {
                token: h.dev_root(None).await,
                via: h.main(None),
                dpop: None,
            },
        ),
        (
            "dpop",
            Hop {
                token: h.dev_root(Some(&key)).await,
                via: h.main(None),
                dpop: Some(key),
            },
        ),
    ] {
        h.forget_cnf(&hop.token);
        assert_eq!(h.lease_cnf(&hop.token), LeaseCnf::Unrecorded, "{what}");
        let chain = h.chain(&hop.token);
        let before = h.approvals().await.len();
        h.pep_is_refused_an_approval(&chain, what).await;
        assert_eq!(h.approvals().await.len(), before, "{what}");
        let a = h.hop_deletes(&hop, None).await;
        assert_eq!(a.code(), "approval_required", "{what}: {}", a.body);
        assert_eq!(h.approvals().await.len(), before + 1, "{what}");
        let v = h.pep_decides(&pep_evaluation(&chain, None)).await;
        assert_eq!(
            v["context"]["reason"], "approval_holder_required",
            "{what}: {v}"
        );
    }
    h.stop().await;
}

/// The twin case of ADR-0027, which ADR-0033 leaves only for approvals stored before the
/// upgrade: the DPoP-bound hop gates a call and opens its approval, and a PEP's unbound
/// approval of the same call, opened before the upgrade, is still waiting (written straight to
/// the store here, as the PEP's call cannot open it any more). The two look alike except for
/// `binding`; each names the other in `same_call_waiting` so the approver can tell. Granting
/// the hop's lets only the hop through: the PEP is refused, naming it, while its own waits.
#[tokio::test]
async fn twin_approvals_of_one_call_show_their_holders() {
    let h = Harness::start(unsigned_chain_opts()).await;
    let key = DpopKey::generate().unwrap();
    let hop = Hop {
        token: h.dev_root(Some(&key)).await,
        via: h.main(None),
        dpop: Some(key),
    };
    let chain = h.chain(&hop.token);
    let a = h.hop_deletes(&hop, None).await;
    assert_eq!(a.code(), "approval_required", "{}", a.body);
    let hops = a.body["error"]["data"]["approval_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let peps = h.unbound_twin_of(&hops);
    assert_ne!(peps, hops);
    // The PEP's call now opens no third approval, and joins neither.
    h.pep_is_refused_an_approval(&chain, "twin").await;
    assert_eq!(h.approvals().await.len(), 2);

    let p = h.admin_approval(&peps).await;
    assert_eq!(p["binding"], json!({"kind": "none"}), "{p}");
    assert_eq!(p["same_call_waiting"], json!([hops]), "{p}");
    let o = h.admin_approval(&hops).await;
    assert_eq!(
        o["binding"],
        json!({"kind": "dpop", "thumbprint": hop.dpop.as_ref().unwrap().thumbprint()}),
        "{o}"
    );
    assert_eq!(o["same_call_waiting"], json!([peps]), "{o}");
    let list = h
        .send(
            h.main(None),
            Method::GET,
            "/admin/approvals?state=pending",
            Some((ADMIN, Auth::Bearer)),
            None,
            &[],
        )
        .await;
    let listed = list.body["approvals"].as_array().unwrap();
    assert_eq!(listed.len(), 2, "{}", list.body);
    assert!(
        listed.iter().all(|a| a["same_call_waiting"].is_array()),
        "{}",
        list.body
    );

    // The originating user, with an ID token, sees the twin too (`GET` and the grant's
    // answer); the hop, with its delegation token, never does.
    let user_get = h
        .send(
            h.main(None),
            Method::GET,
            &format!("/approvals/{peps}"),
            Some((&h.idp.id_token("alice"), Auth::Bearer)),
            None,
            &[],
        )
        .await;
    assert_eq!(user_get.status, StatusCode::OK, "{}", user_get.body);
    assert_eq!(user_get.body["binding"], json!({"kind": "none"}));
    assert_eq!(user_get.body["same_call_waiting"], json!([hops]));
    let path = format!("/approvals/{hops}");
    let key = hop.dpop.as_ref().unwrap();
    let proof = key.proof(
        "GET",
        &format!("{PUBLIC_URL}{path}"),
        Some(&hop.token),
        now(),
    );
    let hop_get = h
        .send(
            hop.via,
            Method::GET,
            &path,
            Some((&hop.token, hop.auth())),
            None,
            &[("DPoP", proof)],
        )
        .await;
    assert_eq!(hop_get.status, StatusCode::OK, "{}", hop_get.body);
    assert_eq!(hop_get.body["binding"]["kind"], "dpop");
    assert!(
        hop_get.body.get("same_call_waiting").is_none(),
        "{}",
        hop_get.body
    );
    let granted = h
        .send(
            h.main(None),
            Method::POST,
            &path,
            Some((&h.idp.id_token("alice"), Auth::Bearer)),
            Some(&json!({"decision": "grant"})),
            &[],
        )
        .await;
    assert_eq!(granted.status, StatusCode::OK, "{}", granted.body);
    assert_eq!(granted.body["same_call_waiting"], json!([peps]));

    let v = h.pep_decides(&pep_evaluation(&chain, None)).await;
    assert_eq!(v["context"]["reason"], "approval_invalid", "{v}");
    assert_eq!(h.last("delete_repo").await["approval"], json!({"id": hops}));
    assert_eq!(h.approval_state(&hops).await, "granted");
    let a = h.hop_deletes(&hop, None).await;
    assert!(allowed(&a), "{}", a.body);
    assert_eq!(h.approval_state(&hops).await, "consumed");
    assert_eq!(h.approval_state(&peps).await, "pending");
    // Once nothing else is live for the call, the PEP's approval names no twin.
    assert!(h
        .admin_approval(&peps)
        .await
        .get("same_call_waiting")
        .is_none());
    h.stop().await;
}

/// ADR-0029: a decline blocks asking again only for the holder that asked. A PEP's unbound
/// approval of the DPoP-bound hop's call, stored before the upgrade (ADR-0033) and declined,
/// does not block the hop; the hop's own decline blocks the hop, naming it; and the PEP's
/// unsigned chain is refused an approval for the bound hop (`approval_holder_required`)
/// whether or not a decline blocks it.
#[tokio::test]
async fn a_decline_blocks_only_its_own_holder_adr0029() {
    let mut opts = unsigned_chain_opts();
    opts.extra = Box::leak(
        format!(
            "[approvals]\ndecline_blocks_retry_seconds = 60\n\n{}",
            opts.extra
        )
        .into_boxed_str(),
    );
    let h = Harness::start(opts).await;
    let key = DpopKey::generate().unwrap();
    let hop = Hop {
        token: h.dev_root(Some(&key)).await,
        via: h.main(None),
        dpop: Some(key),
    };
    let chain = h.chain(&hop.token);
    let decline = |id: String| {
        let h = &h;
        async move {
            let d = h
                .send(
                    h.main(None),
                    Method::POST,
                    &format!("/admin/approvals/{id}"),
                    Some((ADMIN, Auth::Bearer)),
                    Some(&json!({"decision": "decline"})),
                    &[],
                )
                .await;
            assert_eq!(d.status, StatusCode::OK, "{}", d.body);
        }
    };

    let a = h.hop_deletes(&hop, None).await;
    assert_eq!(a.code(), "approval_required", "{}", a.body);
    let first = a.body["error"]["data"]["approval_id"]
        .as_str()
        .unwrap()
        .to_owned();
    // The PEP's approval from before the upgrade, declined: not the hop's holder, so the hop
    // is asked as usual.
    let peps = h.unbound_twin_of(&first);
    decline(peps.clone()).await;
    let a = h.hop_deletes(&hop, None).await;
    assert_eq!(a.code(), "approval_required", "{}", a.body);
    let hops = a.body["error"]["data"]["approval_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(hops, first, "the hop joins its own pending approval");
    decline(hops.clone()).await;

    // The hop is now blocked by its own decline.
    let a = h.hop_deletes(&hop, None).await;
    assert_eq!(a.code(), "approval_declined", "{}", a.body);
    assert_eq!(a.body["error"]["data"]["approval_id"], hops.as_str());
    // The PEP is refused an approval for the bound hop.
    h.pep_is_refused_an_approval(&chain, "declined").await;
    h.stop().await;
}

/// A certificate-bound token may also be bound to a resource (ADR-0032), at hop 0 (an ID token
/// at `POST /token`) and in an exchange: each binding is checked on its own, and the resource
/// is refused before the IdP's token is read when it is not an endpoint here.
#[tokio::test]
async fn a_certificate_bound_token_may_be_bound_to_a_resource_adr0032() {
    let h = Harness::start(Opts {
        issuer: PUBLIC_URL,
        ..Opts::default()
    })
    .await;
    let c = &h.certs;
    let github = format!("{PUBLIC_URL}/mcp/github");

    // Hop 0, by the planner's certificate, bound to `/mcp/github`.
    let a = h
        .token(
            Via::Native(Some(&c.planner)),
            &intake_body(
                &h.idp.id_token("alice"),
                json!({"client_id": "planner", "resource": github}),
            ),
            &[],
        )
        .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    let root = a.body["access_token"].as_str().unwrap().to_owned();
    assert_eq!(h.x5t(&root), Some(c.planner.x5t_s256()));
    let claims = h
        .state
        .tenants()
        .default_tenant()
        .keys()
        .verifier
        .verify_ignoring_resources(&root, now())
        .unwrap()
        .claims;
    assert_eq!(claims.resources, std::slice::from_ref(&github));
    let hr = &h;
    let call = |token: String, cert| async move {
        hr.send(
            Via::Native(cert),
            Method::POST,
            "/mcp/github",
            Some((&token, Auth::Bearer)),
            Some(&read_call()),
            &[],
        )
        .await
    };
    let ok = call(root.clone(), Some(&c.planner)).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.body);
    assert!(ok.body["error"].is_null(), "{}", ok.body);
    // The resource does not stand in for the certificate.
    call(root.clone(), Some(&c.both))
        .await
        .refused(MISMATCH, "the resource is right, the certificate is not");

    // A child keeps the resource and the certificate: the exchange shows the bound one.
    let a = h
        .token(
            Via::Native(Some(&c.planner)),
            &exchange_body(
                &root,
                "reviewer",
                json!({"client_id": "reviewer", "client_secret": "reviewer-secret",
                       "authorization_details": [{"type": "attenuo_capabilities",
                           "capabilities": [{"server": "github", "tool": "read_file"}]}]}),
            ),
            &[],
        )
        .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    let child = a.body["access_token"].as_str().unwrap().to_owned();
    assert_eq!(h.x5t(&child), Some(c.planner.x5t_s256()));
    let claims = h
        .state
        .tenants()
        .default_tenant()
        .keys()
        .verifier
        .verify_ignoring_resources(&child, now())
        .unwrap()
        .claims;
    assert_eq!(claims.resources, std::slice::from_ref(&github));
    let ok = call(child.clone(), Some(&c.planner)).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.body);
    call(child, Some(&c.coder))
        .await
        .refused(MISMATCH, "the child with another certificate");

    // Not an endpoint of this server: refused at hop 0 with `invalid_target`, nothing minted.
    let before = h.count("token.root").await;
    let a = h
        .token(
            Via::Native(Some(&c.planner)),
            &intake_body(
                &h.idp.id_token("alice"),
                json!({"client_id": "planner", "resource": PUBLIC_URL}),
            ),
            &[],
        )
        .await;
    assert_eq!(a.status, StatusCode::BAD_REQUEST, "{}", a.body);
    assert_eq!(a.body["error"], "invalid_target", "{}", a.body);
    assert_eq!(a.code(), "resource_unknown", "{}", a.body);
    assert_eq!(h.count("token.root").await, before);

    // An endpoint here, but the root grant holds nothing there: refused at hop 0 with
    // `resource_without_capability`, after the ID token verified, and nothing minted or
    // recorded.
    let files = format!("{PUBLIC_URL}/mcp/files");
    for resource in [json!(files), json!([github, files])] {
        let a = h
            .token(
                Via::Native(Some(&c.planner)),
                &intake_body(
                    &h.idp.id_token("alice"),
                    json!({"client_id": "planner", "resource": resource}),
                ),
                &[],
            )
            .await;
        assert_eq!(a.status, StatusCode::BAD_REQUEST, "{}", a.body);
        assert_eq!(a.body["error"], "invalid_target", "{}", a.body);
        assert_eq!(a.code(), "resource_without_capability", "{}", a.body);
        assert!(a.body.get("decision_id").is_none(), "{}", a.body);
    }
    assert_eq!(h.count("token.root").await, before);
    // A bad ID token with the same resource is refused for the token: the capability check
    // needs the root's capabilities, so it comes after the IdP's credential is verified.
    let a = h
        .token(
            Via::Native(Some(&c.planner)),
            &intake_body(
                "not-a-jwt",
                json!({"client_id": "planner", "resource": files}),
            ),
            &[],
        )
        .await;
    assert_ne!(a.code(), "resource_without_capability", "{}", a.body);
    h.stop().await;
}

// --- Workload Authorization Grants (ADR-0042, experimental) ----------------------------------

/// A WAG from `wip`, for `sub`, signed by the workload key of [`Idp`].
fn wag(idp: &Idp, wip: &str, sub: &str) -> String {
    let t = now().unix_timestamp();
    idp.workload.sign_jws(
        &json!({"alg": "EdDSA", "kid": "wl-1", "typ": "oauth-wag+jwt"}),
        &json!({"iss": wip, "aud": ISSUER, "sub": sub, "iat": t, "exp": t + 200,
                "jti": uuid::Uuid::new_v4().to_string()}),
    )
}

fn wag_body(wag: &str, extra: Value) -> Value {
    let mut body = json!({"grant_type": JWT_BEARER, "assertion": wag,
        "authorization_details": [{"type": "attenuo_capabilities",
            "capabilities": [{"server": "github", "tool": "read_file"}]}]});
    for (k, v) in extra.as_object().unwrap() {
        body[k] = v.clone();
    }
    body
}

/// WAGs with client certificates: in "platform" mode the platform authenticates with its
/// certificate and the root token is bound to it, a `DPoP` proof as well is refused (and the
/// platform counted by `[limits] token_requests_per_minute`), and a
/// platform's client assertion is used once; in "none" mode a client id with a certificate is
/// a client credential, and refused.
#[tokio::test]
async fn workload_authorization_grants_with_client_certificates() {
    let idp = Idp::start().await;
    let keys = idp.server.url("/actor-jwks");
    let entry = |wip: &str, prefix: &str, auth: &str| {
        format!(
            "[[wag_issuers]]\nprofile = \"draft-carleton-workload-authz-grant-02\"\n\
             issuer = \"{wip}\"\njwks_url = \"{keys}\"\nallowed_algs = [\"EdDSA\"]\n\
             subject_prefix = \"{prefix}\"\n{auth}\ncapabilities = [\"github:read_file\"]\n\n"
        )
    };
    let extra = [
        "[limits]\ntoken_requests_per_minute = 3\n\n".to_string(),
        entry(
            "https://wip-a.test",
            "wag-a/",
            "client_auth = \"platform\"\nplatform_client = \"planner\"",
        ),
        entry("https://wip-b.test", "wag-b/", "client_auth = \"none\""),
        entry(
            "https://wip-c.test",
            "wag-c/",
            "client_auth = \"platform\"\nplatform_client = \"jwt-agent\"",
        ),
    ]
    .concat();
    let opts = Opts {
        extra: Box::leak(extra.into_boxed_str()),
        ..Opts::default()
    };
    let kept = Kept {
        dir: tempfile::tempdir().unwrap(),
        ca: Ca::new("cert-bound test server CA"),
        idp,
        certs: Certs::new(),
    };
    let h = Harness::start_on(opts, Some(kept)).await;
    let c = &h.certs;

    // "platform": the platform's certificate binds the token.
    let a = h
        .token(
            Via::Native(Some(&c.planner)),
            &wag_body(
                &wag(&h.idp, "https://wip-a.test", "w1"),
                json!({"client_id": "planner"}),
            ),
            &[],
        )
        .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    assert_eq!(
        h.x5t(a.body["access_token"].as_str().unwrap()),
        Some(c.planner.x5t_s256())
    );
    // With a `DPoP` proof as well: a second binding, refused before anything is used up.
    let roots = h.count("token.root").await;
    let key = DpopKey::generate().unwrap();
    let proof = vec![(
        "DPoP",
        key.proof("POST", &format!("{PUBLIC_URL}/token"), None, now()),
    )];
    let a = h
        .token(
            Via::Native(Some(&c.planner)),
            &wag_body(
                &wag(&h.idp, "https://wip-a.test", "w2"),
                json!({"client_id": "planner"}),
            ),
            &proof,
        )
        .await;
    assert_eq!(a.status, StatusCode::BAD_REQUEST, "{}", a.body);
    assert_eq!(a.code(), WITH_DPOP);
    // Refused before the WAG is read: even a WAG that would fail verification.
    let t = now().unix_timestamp();
    let forged = h.idp.key.sign_jws(
        &json!({"alg": "EdDSA", "kid": "wl-1", "typ": "oauth-wag+jwt"}),
        &json!({"iss": "https://wip-a.test", "aud": ISSUER, "sub": "w2", "iat": t,
                "exp": t + 200, "jti": uuid::Uuid::new_v4().to_string()}),
    );
    let proof = vec![(
        "DPoP",
        key.proof("POST", &format!("{PUBLIC_URL}/token"), None, now()),
    )];
    let a = h
        .token(
            Via::Native(Some(&c.planner)),
            &wag_body(&forged, json!({"client_id": "planner"})),
            &proof,
        )
        .await;
    assert_eq!(a.status, StatusCode::BAD_REQUEST, "{}", a.body);
    assert_eq!(a.code(), WITH_DPOP);
    assert_eq!(h.count("token.root").await, roots);
    // Each of those refusals counted the platform client, as every refusal after it
    // authenticated does: its fourth request in the minute is over the limit of 3.
    let a = h
        .token(
            Via::Native(Some(&c.planner)),
            &wag_body(
                &wag(&h.idp, "https://wip-a.test", "w2"),
                json!({"client_id": "planner"}),
            ),
            &[],
        )
        .await;
    assert_eq!(a.status, StatusCode::TOO_MANY_REQUESTS, "{}", a.body);

    // "none": a client id with a certificate is a client credential.
    let a = h
        .token(
            Via::Native(Some(&c.planner)),
            &wag_body(
                &wag(&h.idp, "https://wip-b.test", "w3"),
                json!({"client_id": "planner"}),
            ),
            &[],
        )
        .await;
    assert_eq!(a.status, StatusCode::BAD_REQUEST, "{}", a.body);
    assert_eq!(a.code(), "client_auth_not_accepted");
    let a = h
        .token(
            Via::Native(None),
            &wag_body(&wag(&h.idp, "https://wip-b.test", "w3"), json!({})),
            &[],
        )
        .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);

    // "platform" with a client assertion: recorded once it authenticates.
    let assertion = h.idp.assertion();
    let with_assertion = |sub: &str| {
        wag_body(
            &wag(&h.idp, "https://wip-c.test", sub),
            json!({"client_id": "jwt-agent", "client_assertion": assertion,
                   "client_assertion_type":
                       "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}),
        )
    };
    let a = h.token(Via::Native(None), &with_assertion("w4"), &[]).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    let a = h.token(Via::Native(None), &with_assertion("w5"), &[]).await;
    assert_eq!(a.status, StatusCode::UNAUTHORIZED, "{}", a.body);
    assert_eq!(a.code(), "client_assertion_replayed", "{}", a.body);
    h.stop().await;
}

/// `require_dpop` on a "platform" entry whose platform client can authenticate only with a TLS
/// client certificate cannot be met with certificate-bound tokens on (the token is bound to the
/// certificate, which takes no DPoP proof as well): the server refuses to start. A platform
/// client with a secret as well starts; with the setting off, so does the certificate-only one.
#[tokio::test]
async fn require_dpop_with_a_certificate_only_platform_refuses_to_start() {
    let idp = Idp::start().await;
    let keys = idp.server.url("/actor-jwks");
    let certs = Certs::new();
    let upstream = FakeMcpServer::new(&["read_file"]).spawn().await.unwrap();
    let entry = |platform: &str| {
        format!(
            "[[wag_issuers]]\nprofile = \"draft-carleton-workload-authz-grant-02\"\n\
             issuer = \"https://wip-a.test\"\njwks_url = \"{keys}\"\nallowed_algs = [\"EdDSA\"]\n\
             subject_prefix = \"wag-a/\"\nclient_auth = \"platform\"\n\
             platform_client = \"{platform}\"\nrequire_dpop = true\n\
             capabilities = [\"github:read_file\"]\n\n"
        )
    };
    for (platform, bound, refused) in [
        ("planner", true, true),
        ("both", true, false),
        ("planner", false, false),
    ] {
        let opts = Opts {
            bound,
            extra: Box::leak(entry(platform).into_boxed_str()),
            ..Opts::default()
        };
        let dir = tempfile::tempdir().unwrap();
        let ca = Ca::new("startup CA");
        let files = ca.write_server_files(dir.path(), &["127.0.0.1"]);
        let path = write_config(dir.path(), &files, &idp, &certs, free_port(), opts);
        let built = load(&path, dir.path(), &upstream)
            .and_then(|cfg| attenuo_server::build(&cfg).map(|_| ()));
        match (refused, built) {
            (true, Err(err)) => {
                let msg = format!("{err:#}");
                assert!(msg.contains("require_dpop"), "{msg}");
                assert!(msg.contains("only with a TLS client certificate"), "{msg}");
            }
            (false, Ok(())) => {}
            (want, got) => panic!("{platform} bound={bound}: refused {want}, got {got:?}"),
        }
    }
}
