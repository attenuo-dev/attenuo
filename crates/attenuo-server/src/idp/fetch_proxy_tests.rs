//! What fetches keys reaches a loopback host directly, whatever `HTTP_PROXY`, `HTTPS_PROXY`
//! and `ALL_PROXY` say, and any other host through the proxy they name. One test for each user
//! of [`jwks::FetchClient`]; the one for the console's sign-in is in
//! `crate::console_oidc::flow_tests`.
//!
//! The test of a user makes its client with the functions a server start calls, and compares
//! the requests that arrived at a server on `127.0.0.1` and at the proxy with what it expects
//! of each.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use serde_json::{json, Value};
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use super::{jwks, wag, CredentialKind, IdpRegistry};
use crate::config::{AgentConfig, Config};

/// Set in the process that runs a test's checks.
const CHILD: &str = "ATTENUO_TEST_FETCH_PROXY_CHILD";

/// Whether this process is the one that runs the checks of the test `path` (its
/// `module_path!()`) `::name`. The proxy variables are process-wide, so the checks have a
/// process of their own: the test runs this binary again for itself alone, reads the result,
/// and gets `false`.
pub(crate) fn alone(path: &str, name: &str) -> bool {
    if std::env::var_os(CHILD).is_some() {
        return true;
    }
    let test = format!("{}::{name}", path.split_once("::").unwrap().1);
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([test.as_str(), "--exact", "--test-threads=1", "--nocapture"])
        .env(CHILD, "1")
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "the checks failed:\n{text}");
    // The run must have been this test, not an empty filter.
    assert!(text.contains("1 passed"), "the checks did not run:\n{text}");
    false
}

/// A server on `127.0.0.1` that notes each request it gets: the method and the target, or
/// `TLS` when a TLS handshake begins, which it does not answer.
pub(crate) struct Server {
    pub(crate) port: u16,
    seen: Arc<Mutex<Vec<String>>>,
}

impl Server {
    /// Answers the path of an entry of `answers` with its body, or with a redirect to it when
    /// it is a string, and everything else with 502, as a proxy that reaches nothing does.
    pub(crate) async fn start(answers: impl Fn(&str) -> Vec<(&'static str, Value)>) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let answers = Arc::new(answers(&format!("http://127.0.0.1:{port}")));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let notes = Arc::clone(&seen);
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let (answers, notes) = (Arc::clone(&answers), Arc::clone(&notes));
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0; 4096];
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        match s.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                        if buf[0] == 0x16 {
                            notes.lock().unwrap().push("TLS".into());
                            return;
                        }
                    }
                    let head = String::from_utf8_lossy(&buf).into_owned();
                    let line = head.lines().next().unwrap();
                    let (request, _) = line.rsplit_once(' ').unwrap();
                    // The whole request is read before it is noted and answered.
                    let body = head.lines().find_map(|l| {
                        let (name, value) = l.split_once(':')?;
                        let found = name.eq_ignore_ascii_case("content-length");
                        found.then(|| value.trim().parse::<usize>().unwrap())
                    });
                    let end = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                    while buf.len() < end + body.unwrap_or(0) {
                        match s.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    notes.lock().unwrap().push(request.to_owned());
                    let target = request.split_once(' ').unwrap().1;
                    let answer = match answers.iter().find(|(path, _)| *path == target) {
                        None => "HTTP/1.1 502 Bad Gateway\r\ncontent-length: 0\r\n".to_owned(),
                        Some((_, Value::String(to))) => {
                            format!("HTTP/1.1 302 Found\r\nlocation: {to}\r\ncontent-length: 0\r\n")
                        }
                        Some((_, doc)) => {
                            let doc = doc.to_string();
                            let n = doc.len();
                            let answer = format!("connection: close\r\n\r\n{doc}");
                            let _ = s
                                .write_all(
                                    format!("HTTP/1.1 200 OK\r\ncontent-length: {n}\r\n{answer}")
                                        .as_bytes(),
                                )
                                .await;
                            return;
                        }
                    };
                    let _ = s
                        .write_all(format!("{answer}connection: close\r\n\r\n").as_bytes())
                        .await;
                });
            }
        });
        Self { port, seen }
    }

    pub(crate) fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }

    /// How many requests there were since the last [`Self::seen`].
    pub(crate) fn count(&self) -> usize {
        self.seen.lock().unwrap().len()
    }

    /// The requests since the last call.
    pub(crate) fn seen(&self) -> Vec<String> {
        std::mem::take(&mut self.seen.lock().unwrap())
    }
}

/// The proxy that this process's environment names from now on, for every scheme, after a
/// check that a client of this process uses it for a loopback host when nothing tells it not
/// to. Call it before a client is built.
pub(crate) async fn proxy() -> Server {
    let proxy = Server::start(|_| Vec::new()).await;
    for v in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
        std::env::set_var(v, proxy.url(""));
        std::env::set_var(v.to_ascii_lowercase(), proxy.url(""));
    }
    for v in ["NO_PROXY", "no_proxy", "REQUEST_METHOD"] {
        std::env::remove_var(v);
    }
    let url = "http://127.0.0.1:9/control";
    let _ = attenuo_tls::http_client_builder(attenuo_tls::Peer::Other)
        .build()
        .unwrap()
        .get(url)
        .send()
        .await;
    assert_eq!(proxy.seen(), [format!("GET {url}")], "the control");
    proxy
}

fn b64(v: &Value) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v.to_string())
}

/// A token whose signature is not checked: no key set in these tests holds its key.
pub(crate) fn token(typ: &str, claims: &Value) -> String {
    let header = json!({"alg": "ES256", "kid": "k", "typ": typ});
    format!("{}.{}.{}", b64(&header), b64(claims), "A".repeat(86))
}

const NO_KEYS: &str = "/jwks";
const DISCOVERY: &str = "/.well-known/openid-configuration";

/// A server that answers `/jwks` with an empty key set.
async fn key_server() -> Server {
    Server::start(|_| vec![(NO_KEYS, json!({"keys": []}))]).await
}

/// A CA certificate of this test.
fn ca() -> rcgen::Certificate {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    params.self_signed(&key).unwrap()
}

async fn verify_id_token(idp: &Value) {
    let registry =
        IdpRegistry::from_config(&[serde_json::from_value(idp.clone()).unwrap()], "").unwrap();
    let id_token = token("JWT", &json!({"iss": idp["issuer"], "sub": "alice"}));
    registry
        .verify(
            &id_token,
            CredentialKind::IdToken,
            "planner",
            OffsetDateTime::now_utc(),
        )
        .await
        .unwrap_err();
}

/// The discovery document and the key set of an `[[idps]]` entry; the discovered `jwks_uri`
/// is chosen for by its own host.
#[tokio::test]
async fn an_idp_on_loopback_is_reached_directly() {
    if !alone(module_path!(), "an_idp_on_loopback_is_reached_directly") {
        return;
    }
    let proxy = proxy().await;
    let idp = Server::start(|url| {
        vec![
            (
                DISCOVERY,
                json!({"issuer": url, "jwks_uri": format!("{url}/jwks")}),
            ),
            (NO_KEYS, json!({"keys": []})),
        ]
    })
    .await;
    verify_id_token(&json!({"issuer": idp.url("")})).await;
    assert_eq!(idp.seen(), [format!("GET {DISCOVERY}"), "GET /jwks".into()]);
    assert_eq!(proxy.seen(), [""; 0]);

    // With a key URL of its own, by each name of the host.
    for host in ["127.0.0.1", "localhost", "127.1"] {
        let url = format!("http://{host}:{}/jwks", idp.port);
        verify_id_token(&json!({"issuer": "https://idp.test", "jwks_url": url})).await;
        assert_eq!(idp.seen(), ["GET /jwks"], "{host}");
        assert_eq!(proxy.seen(), [""; 0], "{host}");
    }
    // Nothing listens there, and this machine may have no IPv6: only the proxy is looked at.
    let url = format!("http://[::1]:{}/jwks", idp.port);
    verify_id_token(&json!({"issuer": "https://idp.test", "jwks_url": url})).await;
    assert_eq!(proxy.seen(), [""; 0], "[::1]");

    // A discovered key URL on another host goes through the proxy.
    let idp = Server::start(|url| {
        let doc = json!({"issuer": url, "jwks_uri": "https://keys.test/jwks"});
        vec![(DISCOVERY, doc)]
    })
    .await;
    verify_id_token(&json!({"issuer": idp.url("")})).await;
    assert_eq!(idp.seen(), [format!("GET {DISCOVERY}")]);
    assert_eq!(proxy.seen(), ["CONNECT keys.test:443"]);
}

/// The time limit holds for a loopback host and for one behind the proxy.
#[tokio::test]
async fn a_fetch_ends_at_its_time_limit() {
    if !alone(module_path!(), "a_fetch_ends_at_its_time_limit") {
        return;
    }
    // It takes connections and never answers.
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", silent.local_addr().unwrap());
    std::env::set_var("HTTP_PROXY", &url);
    for v in ["NO_PROXY", "no_proxy", "REQUEST_METHOD"] {
        std::env::remove_var(v);
    }
    let client = jwks::fetch_client(Duration::from_millis(200), &[]).unwrap();
    for url in [url.as_str(), "http://keys.test/"] {
        let sent = tokio::time::timeout(Duration::from_secs(30), client.get(url).send());
        let answer = sent.await.expect("the client has a time limit");
        assert!(answer.unwrap_err().is_timeout(), "{url}");
    }
}

/// An entry with `ca_pem_path` has a client of its own.
#[tokio::test]
async fn an_entry_with_a_ca_file_reaches_loopback_directly() {
    if !alone(
        module_path!(),
        "an_entry_with_a_ca_file_reaches_loopback_directly",
    ) {
        return;
    }
    let proxy = proxy().await;
    let keys = key_server().await;
    let dir = tempfile::tempdir().unwrap();
    let ca_file = dir.path().join("ca.pem");
    std::fs::write(&ca_file, ca().pem()).unwrap();
    for host in ["127.0.0.1", "localhost"] {
        verify_id_token(&json!({
            "issuer": "https://idp.test",
            "jwks_url": format!("https://{host}:{}/jwks", keys.port),
            "ca_pem_path": ca_file,
        }))
        .await;
        assert_eq!(keys.seen(), ["TLS"], "{host}");
        assert_eq!(proxy.seen(), [""; 0], "{host}");
    }
    verify_id_token(&json!({
        "issuer": "https://idp.test",
        "jwks_url": "https://keys.test/jwks",
        "ca_pem_path": ca_file,
    }))
    .await;
    assert_eq!(proxy.seen(), ["CONNECT keys.test:443"]);
}

#[tokio::test]
async fn an_actor_token_issuer_on_loopback_is_reached_directly() {
    if !alone(
        module_path!(),
        "an_actor_token_issuer_on_loopback_is_reached_directly",
    ) {
        return;
    }
    let proxy = proxy().await;
    let keys = key_server().await;
    let registry = crate::actor::ActorTrustRegistry::from_config(&[
        serde_json::from_value(json!({
            "issuer": "https://ci.test", "jwks_url": keys.url("/jwks"),
            "audience": "attenuo", "subject_to_agent": "sub",
        }))
        .unwrap(),
        serde_json::from_value(json!({
            "spiffe_trust_domain": "example.org", "spiffe_bundle_url": keys.url("/jwks"),
            "audience": "attenuo", "subject_to_agent": "spiffe_path",
        }))
        .unwrap(),
    ])
    .unwrap();
    for claims in [
        json!({"iss": "https://ci.test", "sub": "coder"}),
        json!({"sub": "spiffe://example.org/coder"}),
    ] {
        registry
            .verify(&token("JWT", &claims), OffsetDateTime::now_utc())
            .await
            .unwrap_err();
        assert_eq!(keys.seen(), ["GET /jwks"], "{claims}");
        assert_eq!(proxy.seen(), [""; 0], "{claims}");
    }
}

/// `jwks_url` of an `[[agents]]` and of a `[[peps]]` entry.
#[tokio::test]
async fn a_clients_key_url_on_loopback_is_reached_directly() {
    if !alone(
        module_path!(),
        "a_clients_key_url_on_loopback_is_reached_directly",
    ) {
        return;
    }
    let proxy = proxy().await;
    let keys = key_server().await;
    let entry: AgentConfig =
        serde_json::from_value(json!({"id": "coder", "jwks_url": keys.url("/jwks")})).unwrap();
    let policy = crate::clientauth::AssertionPolicy::from_config(&Config::default());
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let assertion = token(
        "JWT",
        &json!({"iss": "coder", "sub": "coder", "aud": policy.audience, "jti": "1",
                "iat": now, "exp": now + 30}),
    );
    for clients in [
        crate::clientauth::Clients::agents(std::slice::from_ref(&entry), policy.clone()),
        crate::clientauth::Clients::peps(std::slice::from_ref(&entry), policy.clone()),
    ] {
        clients.unwrap().fetch_key(Some(&assertion)).await;
        assert_eq!(keys.seen(), ["GET /jwks"]);
        assert_eq!(proxy.seen(), [""; 0]);
    }
}

#[tokio::test]
async fn a_workload_grant_issuer_on_loopback_is_reached_directly() {
    if !alone(
        module_path!(),
        "a_workload_grant_issuer_on_loopback_is_reached_directly",
    ) {
        return;
    }
    let proxy = proxy().await;
    let keys = key_server().await;
    let mut config = Config::default();
    config.issuer.issuer = "https://attenuo.example".into();
    config.wag_issuers = vec![serde_json::from_value(json!({
        "profile": "draft-carleton-workload-authz-grant-02", "issuer": "https://wip.test",
        "jwks_url": keys.url("/jwks"), "allowed_algs": ["ES256"],
        "subject_prefix": "wag/agents/", "client_auth": "none", "capabilities": ["a:b"],
    }))
    .unwrap()];
    let registry = wag::WagRegistry::from_config(&config).unwrap();
    let grant = token("oauth-wag+jwt", &json!({"iss": "https://wip.test"}));
    let entry = registry.find(&grant).unwrap();
    registry
        .verify(entry, &grant, OffsetDateTime::now_utc())
        .await
        .unwrap_err();
    assert_eq!(keys.seen(), ["GET /jwks"]);
    assert_eq!(proxy.seen(), [""; 0]);
}

/// The SPIFFE bundle of a client's certificate: with the web PKI roots, with the CAs of a file
/// alone, and with the endpoint's own SPIFFE ID (`https_spiffe`).
#[tokio::test]
async fn a_spiffe_bundle_endpoint_on_loopback_is_reached_directly() {
    use crate::client_spiffe::{Profile, Sources};
    if !alone(
        module_path!(),
        "a_spiffe_bundle_endpoint_on_loopback_is_reached_directly",
    ) {
        return;
    }
    let proxy = proxy().await;
    let endpoint = key_server().await;
    let dir = tempfile::tempdir().unwrap();
    let ca = ca();
    let ca_file = dir.path().join("ca.pem");
    std::fs::write(&ca_file, ca.pem()).unwrap();
    let bootstrap = dir.path().join("bootstrap.json");
    let x5c = base64::engine::general_purpose::STANDARD.encode(ca.der());
    let bundle = json!({"keys": [{"use": "x509-svid", "kty": "EC", "crv": "P-256", "x5c": [x5c]}]});
    std::fs::write(&bootstrap, bundle.to_string()).unwrap();
    // One state file for each bundle URL.
    let spiffe = |state: &str| dir.path().join(state);
    let (here, there) = (spiffe("here.json"), spiffe("there.json"));
    let settings = |state| crate::client_spiffe_endpoint::Settings {
        id: "spiffe://example.org/spire/server",
        bootstrap_path: &bootstrap,
        state_path: state,
    };
    let (spiffe_here, spiffe_there) = (settings(&here), settings(&there));
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let mut sources = Sources::new(attenuo_core::clock::system_clock(), None, Vec::new());
    for (n, plain, here, there) in [
        (
            1,
            true,
            Profile::Web { ca_pem_path: None },
            Profile::Web { ca_pem_path: None },
        ),
        (
            2,
            false,
            Profile::Web {
                ca_pem_path: Some(&ca_file),
            },
            Profile::Web {
                ca_pem_path: Some(&ca_file),
            },
        ),
        (
            3,
            false,
            Profile::Spiffe(&spiffe_here),
            Profile::Spiffe(&spiffe_there),
        ),
    ] {
        let scheme = if plain { "http" } else { "https" };
        let url = format!("{scheme}://127.0.0.1:{}/{n}", endpoint.port);
        let source = sources.source(&url, "example.org", here).unwrap();
        // A bundle that holds no known issuer is fetched anew.
        let _ = source.bundle(now, |_| false).await;
        let expected = if plain {
            format!("GET /{n}")
        } else {
            "TLS".into()
        };
        assert_eq!(endpoint.seen(), [expected], "{url}");
        assert_eq!(proxy.seen(), [""; 0], "{url}");

        let url = format!("https://spire.test/{n}");
        let source = sources.source(&url, "example.org", there).unwrap();
        let _ = source.bundle(now, |_| false).await;
        assert_eq!(proxy.seen(), ["CONNECT spire.test:443"], "{url}");
    }
}

/// A redirect is not followed, wherever it points, so no request leaves for its target:
/// neither directly nor through the proxy.
#[tokio::test]
async fn a_redirect_from_loopback_is_not_followed() {
    if !alone(module_path!(), "a_redirect_from_loopback_is_not_followed") {
        return;
    }
    let proxy = proxy().await;
    let other = key_server().await;
    let to_other = other.url("/jwks");
    let keys = Server::start(|url| {
        vec![
            ("/other", json!(to_other)),
            ("/itself", json!(format!("{url}/jwks"))),
            ("/plain", json!("http://keys.test/jwks")),
            ("/tls", json!("https://keys.test/jwks")),
            (NO_KEYS, json!({"keys": []})),
        ]
    })
    .await;
    let client = jwks::fetch_client(Duration::from_secs(10), &[]).unwrap();
    for path in ["/other", "/itself", "/plain", "/tls"] {
        let e = jwks::fetch_json(&client, &keys.url(path), 1 << 16)
            .await
            .unwrap_err();
        assert!(e.contains("redirects are not followed"), "{path}: {e}");
        assert_eq!(keys.seen(), [format!("GET {path}")]);
        assert_eq!(other.seen(), [""; 0], "{path}");
        assert_eq!(proxy.seen(), [""; 0], "{path}");
    }
}
