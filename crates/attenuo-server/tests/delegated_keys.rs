//! Tokens signed by delegated keys (ADR-0041 section 2), over HTTP, with the issuer key held by
//! a fake Vault: a token verifies with the published JWK Set alone, and the certificate of its
//! key with the Vault key; Vault is asked once for a key and never for a token; while it is
//! away tokens are signed until the key ends and then `503 signer_unavailable` is answered; a
//! restart lists the keys of the run before; the audit log stays signed by the issuer key. No
//! setting turns this on: the server is made by a constructor for tests.

mod common;
mod fake_vault;

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use attenuo_core::Clock;
use attenuo_proxy::testing::{spawn_router, Spawned};
use attenuo_server::config::DelegatedKeyTimes;
use attenuo_server::{AppState, Config};
use attenuo_token::{Issuer, KeyCertificate};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use reqwest::StatusCode;
use serde_json::{json, Value};
use time::OffsetDateTime;

use fake_vault::{Asks, FakeVault, Mode};

const JWKS: &str = "/.well-known/jwks.json";
const CERTIFICATES: &str = "/.well-known/attenuo-key-certificates.json";
const LIFETIME: i64 = 3_600;
const AHEAD: i64 = 300;
/// `[issuer] max_ttl_seconds` and `[approvals] ttl_seconds`.
const TOKENS: i64 = 900;
const APPROVALS: i64 = 1_200;

/// The system clock plus what the test adds.
#[derive(Debug, Default)]
struct MovedClock(AtomicI64);

impl MovedClock {
    /// Read `seconds` later than the system clock, from now on.
    fn ahead(&self, seconds: i64) {
        self.0.store(seconds, Ordering::SeqCst);
    }
}

impl Clock for MovedClock {
    fn now_utc(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc() + time::Duration::seconds(self.0.load(Ordering::SeqCst))
    }
    fn now(&self) -> Instant {
        Instant::now()
    }
}

struct Server {
    http: Spawned,
    state: Arc<AppState>,
}

struct Bed {
    vault: FakeVault,
    dir: tempfile::TempDir,
    admin: String,
    clock: Arc<MovedClock>,
    client: reqwest::Client,
}

impl Bed {
    fn new() -> Self {
        let vault = FakeVault::start("transit", "attenuo-issuer");
        let dir = tempfile::tempdir().unwrap();
        let token = dir.path().join("vault-token");
        std::fs::write(&token, vault.token()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        Self {
            vault,
            dir,
            admin: fake_vault::random_token(),
            clock: Arc::default(),
            client: reqwest::Client::new(),
        }
    }

    /// The config, with `vault` at the end of `[issuer.vault]` and `more` at its own end.
    fn config(&self, vault: &str, more: &str) -> Config {
        let path = self.dir.path().join("attenuo.toml");
        let kid = Issuer::public_key_id(self.vault.public_key(1));
        // The keys of a file are refused with the Postgres store.
        let audit = if more.contains("postgres") {
            String::new()
        } else {
            let file = self.dir.path().join("audit.sqlite");
            let file = file.display();
            format!("[audit]\nsqlite_path = \"{file}\"\ncheckpoint_every = 1000\n")
        };
        let text = format!(
            "[issuer]\nissuer = \"https://attenuo.test\"\nmax_ttl_seconds = {TOKENS}\n\n\
             [issuer.vault]\naddress = \"{}\"\nkey = \"attenuo-issuer\"\ntoken_path = \"{}\"\n\
             key_version = 1\nexpected_kids = [\"{kid}\"]\ntimeout_ms = 300\nmax_attempts = 2\n\
             {vault}\n\
             [approvals]\nttl_seconds = {APPROVALS}\n\n\
             {audit}\n\
             [admin]\ntoken = \"{}\"\n\n[dev]\nallow_root_mint = true\n\n{more}",
            self.vault.address(),
            self.dir.path().join("vault-token").display(),
            self.admin,
        );
        std::fs::write(&path, text).unwrap();
        Config::load(&path).unwrap()
    }

    fn state(&self, config: &Config) -> anyhow::Result<AppState> {
        let times =
            DelegatedKeyTimes::new(Some(LIFETIME.unsigned_abs()), Some(AHEAD.unsigned_abs()));
        let clock = self.clock.clone();
        AppState::from_config_with_delegated_keys_for_tests(config, clock, times?)
    }

    async fn start(&self) -> Server {
        let config = self.config("", "");
        let state = Arc::new(self.state(&config).unwrap());
        let router = attenuo_server::router(state.clone(), Vec::new(), &config);
        let http = spawn_router(router).await.unwrap();
        Server { http, state }
    }

    async fn send(&self, request: reqwest::RequestBuilder) -> (StatusCode, Value) {
        let answer = request.send().await.unwrap();
        (answer.status(), answer.json().await.unwrap_or(Value::Null))
    }

    async fn get(&self, on: &Server, path: &str) -> Value {
        let request = self.client.get(on.http.url(path)).bearer_auth(&self.admin);
        let (status, body) = self.send(request).await;
        assert_eq!(status, StatusCode::OK, "{path} {body}");
        body
    }

    async fn mint(&self, on: &Server) -> (StatusCode, Value) {
        let request = self.client.post(on.http.url("/admin/root-token"));
        let body = json!({"subject": "alice", "issuer": "https://idp.test",
                          "agent": "planner", "capabilities": ["github:*"]});
        self.send(request.bearer_auth(&self.admin).json(&body))
            .await
    }

    async fn token(&self, on: &Server) -> String {
        let (status, body) = self.mint(on).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["access_token"].as_str().unwrap().into()
    }

    /// `POST /token/renew` with `token`.
    async fn renew(&self, on: &Server, token: &str) -> (StatusCode, Value) {
        let request = self.client.post(on.http.url("/token/renew"));
        self.send(request.bearer_auth(token)).await
    }

    /// Wait until the JWK Set lists `n` keys.
    async fn listed(&self, on: &Server, n: usize) -> Vec<String> {
        let start = Instant::now();
        loop {
            let kids = kids(&self.get(on, JWKS).await["keys"]);
            if kids.len() == n {
                return kids;
            }
            assert!(start.elapsed() < Duration::from_secs(60), "{kids:?}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn readiness(&self, on: &Server) -> Value {
        self.get(on, "/readyz").await["checks"]["delegated_key"].clone()
    }
}

impl Server {
    async fn stop(self) {
        let released = self.state.released();
        drop(self.http);
        drop(self.state);
        tokio::time::timeout(Duration::from_secs(30), released)
            .await
            .expect("the state is dropped");
    }
}

/// The `kid`s of a list of keys or certificates, in order.
fn kids(list: &Value) -> Vec<String> {
    let of = |k: &Value| k["kid"].as_str().unwrap().to_owned();
    list.as_array().unwrap().iter().map(of).collect()
}

/// Check the signature of `token` with the keys of `jwks` alone; the `kid` that signed it.
fn verified(token: &str, jwks: &Value) -> String {
    let (signed, signature) = token.rsplit_once('.').unwrap();
    let decode = |text: &str| URL_SAFE_NO_PAD.decode(text).unwrap();
    let header: Value = serde_json::from_slice(&decode(signed.split('.').next().unwrap())).unwrap();
    let kid = header["kid"].as_str().unwrap();
    let keys = jwks["keys"].as_array().unwrap();
    let key = keys.iter().find(|k| k["kid"] == kid).expect("a listed key");
    let public = decode(key["x"].as_str().unwrap());
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, public)
        .verify(signed.as_bytes(), &decode(signature))
        .expect("the token verifies with the listed key");
    kid.to_owned()
}

/// A token verifies with the JWK Set alone; the document beside it has a certificate for every
/// key of the set, which verifies with the Vault key; and nothing in either says more than the
/// public half.
#[tokio::test(flavor = "multi_thread")]
async fn a_token_verifies_with_the_published_keys_and_their_certificates() {
    let bed = Bed::new();
    let server = bed.start().await;
    // Vault signs the audit log and refuses everything else: no token needs it.
    bed.vault.set_mode(Mode::FailOnly(Asks::Tokens, 503));
    let tokens = [bed.token(&server).await, bed.token(&server).await];
    let jwks = bed.get(&server, JWKS).await;
    let kid = verified(&tokens[0], &jwks);
    assert_eq!(verified(&tokens[1], &jwks), kid);
    let vault_key = bed.vault.public_key(1);
    assert_eq!(kids(&jwks["keys"]), [kid.as_str()], "not the issuer key");

    let document = bed.get(&server, CERTIFICATES).await;
    assert_eq!(document["format"], "attenuo-key-certificates-v1");
    let list = document["certificates"].as_array().unwrap();
    assert_eq!(kids(&document["certificates"]), [kid.as_str()]);
    let certificate: KeyCertificate = serde_json::from_value(list[0].clone()).unwrap();
    certificate.verify(&vault_key).unwrap();
    assert_eq!(certificate.iss, "https://attenuo.test");
    assert_eq!(certificate.certified_by, Issuer::public_key_id(vault_key));
    assert_eq!(certificate.x, jwks["keys"][0]["x"]);
    // Trusted for as long as the longest thing the key signs: here an approval.
    let (end, until) = (certificate.not_after, certificate.verify_until);
    assert_eq!(until - end, APPROVALS);
    assert_eq!(end - certificate.not_before, LIFETIME);
    let members = |v: &Value| v.as_object().unwrap().keys().cloned().collect::<Vec<_>>();
    assert_eq!(members(&document), ["format", "certificates"]);
    assert_eq!(members(&jwks), ["keys"]);
    let mut of_key = members(&jwks["keys"][0]);
    of_key.sort();
    assert_eq!(of_key, ["alg", "crv", "kid", "kty", "use", "x"]);

    // Both may be kept for half of the time a key is listed before it signs.
    for path in [JWKS, CERTIFICATES] {
        let answer = bed.client.get(server.http.url(path)).send().await.unwrap();
        let cache = answer.headers()["cache-control"].to_str().unwrap();
        assert_eq!(cache, format!("public, max-age={}", AHEAD / 2), "{path}");
    }
    assert_eq!(bed.readiness(&server).await, "ok");

    // The audit log is signed by the issuer key, and holds the key's record.
    server.state.unscoped_audit().settle_checkpoints().unwrap();
    let checkpoint = bed.get(&server, "/admin/audit/checkpoint").await;
    assert_eq!(checkpoint["kid"], certificate.certified_by);
    assert_eq!(bed.get(&server, "/admin/audit/verify").await["ok"], true);
    // Nothing on disk is a private key, and no file is new but the store's.
    server.stop().await;
    for entry in std::fs::read_dir(bed.dir.path()).unwrap() {
        let path = entry.unwrap().path();
        let bytes = std::fs::read(&path).unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains("PRIVATE KEY"));
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let known = ["attenuo.toml", "vault-token"].contains(&name.as_str());
        assert!(known || name.starts_with("audit.sqlite"), "{name}");
    }
}

/// The next key is listed by itself when its time comes, and signs when the one before ends.
#[tokio::test(flavor = "multi_thread")]
async fn the_next_key_is_listed_first_and_signs_later() {
    let bed = Bed::new();
    let server = bed.start().await;
    let one = verified(&bed.token(&server).await, &bed.get(&server, JWKS).await);
    // Within the time in which the next key is asked for, long before it signs.
    bed.clock.ahead(LIFETIME - 60 - 2 * AHEAD + 10);
    let listed = bed.listed(&server, 2).await;
    assert_eq!(listed[0], one, "the one that signs is first");
    let jwks = bed.get(&server, JWKS).await;
    let late = bed.token(&server).await;
    assert_eq!(verified(&late, &jwks), one);
    // Past the change and before the end of the first key: with the set read before it.
    bed.clock.ahead(LIFETIME - 60 + 10);
    let start = Instant::now();
    loop {
        if verified(&bed.token(&server).await, &jwks) == listed[1] {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "still the old key"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (status, body) = bed.renew(&server, &late).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(bed.readiness(&server).await, "ok");
}

/// Vault is away past the end of the key: `503 signer_unavailable` from then on, readiness
/// says so and stays ready, and a new key signs soon after Vault is back.
#[tokio::test(flavor = "multi_thread")]
async fn a_vault_that_stays_away_ends_the_signing_and_nothing_else() {
    let bed = Bed::new();
    let server = bed.start().await;
    bed.vault.set_mode(Mode::Down);
    bed.token(&server).await;
    bed.clock.ahead(LIFETIME - 60);
    let last = bed.token(&server).await;
    let jwks = bed.get(&server, JWKS).await;
    let one = verified(&last, &jwks);
    bed.clock.ahead(LIFETIME);
    let (status, body) = bed.mint(&server).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["code"], "signer_unavailable", "{body}");
    assert!(!body.to_string().contains(&bed.vault.address()), "{body}");
    assert_eq!(bed.readiness(&server).await, "none");
    // What it signed verifies to its end, and the set still lists the key.
    assert_eq!(verified(&last, &bed.get(&server, JWKS).await), one);
    bed.vault.set_mode(Mode::Normal);
    bed.listed(&server, 2).await;
    let next = verified(&bed.token(&server).await, &bed.get(&server, JWKS).await);
    assert_ne!(next, one);
    // The state is worked out once more after the key is in force.
    let start = Instant::now();
    while bed.readiness(&server).await != "ok" {
        assert!(start.elapsed() < Duration::from_secs(20));
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A token of the run before is taken after a restart, for as long as it lives; once its key is
/// past its time it is one of an unknown key.
#[tokio::test(flavor = "multi_thread")]
async fn a_restart_takes_the_tokens_of_the_run_before() {
    let bed = Bed::new();
    let first = bed.start().await;
    let token = bed.token(&first).await;
    let one = verified(&token, &bed.get(&first, JWKS).await);
    first.stop().await;

    let second = bed.start().await;
    let listed = bed.listed(&second, 2).await;
    assert_eq!(listed[1], one, "the key of the run before comes after");
    let (status, body) = bed.renew(&second, &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let own = bed.token(&second).await;
    let jwks = bed.get(&second, JWKS).await;
    assert_eq!(verified(&own, &jwks), listed[0]);
    assert_eq!(bed.get(&second, "/admin/audit/verify").await["ok"], true);

    bed.clock.ahead(LIFETIME + APPROVALS + 60);
    let (status, body) = bed.renew(&second, &token).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["code"], "invalid_token", "{body}");
    assert!(!bed.listed(&second, 1).await.contains(&one));
}

/// A keys reload would take the delegated keys away: it is refused, and changes nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_keys_reload_is_refused_while_delegated_keys_sign() {
    let bed = Bed::new();
    let server = bed.start().await;
    let token = bed.token(&server).await;
    let reload = bed.client.post(server.http.url("/admin/keys/reload"));
    let (status, body) = bed
        .send(reload.bearer_auth(&bed.admin).json(&json!({})))
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "reload_unavailable", "{body}");
    verified(&token, &bed.get(&server, JWKS).await);
    let (status, body) = bed.renew(&server, &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// A key service that is away refuses the start, as it does without delegated keys; and what is
/// not built for delegated keys is refused before the key service is asked for anything.
#[tokio::test(flavor = "multi_thread")]
async fn a_start_that_cannot_be_served_is_refused() {
    let bed = Bed::new();
    let refused = |config: &Config, what: &str| {
        let e = format!("{:#}", bed.state(config).err().expect("refused"));
        assert!(e.contains(what), "{e}");
    };
    let store = "[store]\nbackend = \"postgres\"\nurl = \"postgres://nobody@127.0.0.1:1/none\"\ntls = \"disable\"\nreplication = \"async_accepted\"\n";
    let why = "delegated token keys are not built for the Postgres store yet";
    refused(&bed.config("", store), why);
    refused(&bed.config("", "[tenancy]\nenabled = true\n"), "tenancy");
    // The setting itself, in the section that will have it.
    let config = bed.config("token_signing = \"delegated\"\n", "");
    let e = attenuo_server::build(&config).err().expect("refused");
    let e = format!("{e:#}");
    assert!(
        e.contains("token_signing") && e.contains("not accepted yet"),
        "{e}"
    );
    assert_eq!(bed.vault.reads.load(Ordering::SeqCst), 0);
    assert_eq!(bed.vault.signs.load(Ordering::SeqCst), 0);
    // The key can be read, and nothing certified.
    bed.vault.set_mode(Mode::FailOnly(Asks::Tokens, 503));
    assert!(bed.state(&bed.config("", "")).is_err());
}
