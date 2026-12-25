//! Tokens signed by delegated keys (ADR-0041 section 2), over HTTP, with the issuer key held by
//! a fake Vault: a token verifies with the published JWK Set alone, and the certificate of its
//! key with the Vault key; Vault is asked once for a key and never for a token; while it is
//! away tokens are signed until the key ends and then `503 signer_unavailable` is answered; a
//! restart lists the keys of the run before; the audit log stays signed by the issuer key; a
//! keys reload keeps the keys that the new issuer keys vouch for; and a withdrawal ends them
//! all, whatever else does not work. No setting turns this on: the server is made by a
//! constructor for tests.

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
const AUDIT_KEYS: &str = "/.well-known/attenuo-audit-keys.json";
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
            client: attenuo_tls::http_client_builder(attenuo_tls::Peer::Other)
                .build()
                .unwrap(),
        }
    }

    /// The config, with `vault` at the end of `[issuer.vault]` and `more` at its own end.
    fn config(&self, vault: &str, more: &str) -> Config {
        self.rewrite(1, &[1], "", &format!("{vault}\n{more}"))
    }

    /// Write the config with `version` of the Vault key to sign, `pinned` as its versions,
    /// `issuer` at the end of `[issuer]`, and `more` right after `[issuer.vault]`.
    fn rewrite(&self, version: u64, pinned: &[u64], issuer: &str, more: &str) -> Config {
        let path = self.dir.path().join("attenuo.toml");
        let kid = |v: &u64| Issuer::public_key_id(self.vault.public_key(*v));
        let kids: Vec<String> = pinned.iter().map(kid).collect();
        let text = format!(
            "[issuer]\nissuer = \"https://attenuo.test\"\nmax_ttl_seconds = {TOKENS}\n{issuer}\n\n\
             [issuer.vault]\naddress = \"{}\"\nkey = \"attenuo-issuer\"\ntoken_path = \"{}\"\n\
             key_version = {version}\nexpected_kids = {kids:?}\ntimeout_ms = 300\n\
             max_attempts = 2\n{more}\n\
             [approvals]\nttl_seconds = {APPROVALS}\n\n\
             [audit]\nsqlite_path = \"{}\"\ncheckpoint_every = 1000\n\n\
             [admin]\ntoken = \"{}\"\n\n[dev]\nallow_root_mint = true\n",
            self.vault.address(),
            self.dir.path().join("vault-token").display(),
            self.dir.path().join("audit.sqlite").display(),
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
        self.start_with(&self.config("", "")).await
    }

    async fn start_with(&self, config: &Config) -> Server {
        let state = Arc::new(self.state(config).unwrap());
        let router = attenuo_server::router(state.clone(), Vec::new(), config);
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

    /// `POST /admin/keys/reload` with `body`.
    async fn reload(&self, on: &Server, body: &Value) -> (StatusCode, Value) {
        let request = self.client.post(on.http.url("/admin/keys/reload"));
        self.send(request.bearer_auth(&self.admin).json(body)).await
    }

    /// Ask for tokens until `kid` signs one, and answer that one.
    async fn signs_with(&self, on: &Server, kid: &str) -> String {
        let start = Instant::now();
        loop {
            let token = self.token(on).await;
            if verified(&token, &self.get(on, JWKS).await) == kid {
                return token;
            }
            assert!(start.elapsed() < Duration::from_secs(20), "another key");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Run `sql` on the store's file, beside the server.
    fn sql(&self, sql: &str) {
        let file = self.dir.path().join("audit.sqlite");
        let store = rusqlite::Connection::open(file).unwrap();
        store.busy_timeout(Duration::from_secs(20)).unwrap();
        store.execute_batch(sql).unwrap();
    }

    async fn readiness(&self, on: &Server) -> Value {
        // Not ready just after a restart, while the fence for DPoP proofs holds.
        let (_, body) = self.send(self.client.get(on.http.url("/readyz"))).await;
        body["checks"]["delegated_key"].clone()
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

fn withdraw() -> Value {
    json!({"withdraw_delegated_keys": true})
}

/// The raw Ed25519 public key `x` as a PEM file.
fn public_pem(x: &[u8]) -> String {
    use base64::engine::general_purpose::STANDARD;
    let prefix = [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    let der = [&prefix[..], x].concat();
    let body = STANDARD.encode(der);
    format!("-----BEGIN PUBLIC KEY-----\n{body}\n-----END PUBLIC KEY-----\n")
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
    aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ED25519, public)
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
    // The issuer key is in no JWK Set of tokens. The document with the keys of the audit log has
    // it twice: it signs the log, and it certified the key above.
    let audit = bed.get(&server, AUDIT_KEYS).await;
    assert_eq!(kids(&audit["keys"]), [certificate.certified_by.as_str()]);
    assert_eq!(audit["authorities"], audit["keys"]);
    assert_eq!(members(&audit), ["format", "keys", "authorities"]);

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

/// A rotation of the issuer key: the key in use goes on, tokens keep verifying, and the next
/// key, which the new authority certifies, is made at once and not an hour later.
#[tokio::test(flavor = "multi_thread")]
async fn a_keys_reload_keeps_the_key_in_use_and_has_the_next_one_certified() {
    let bed = Bed::new();
    let server = bed.start().await;
    let token = bed.token(&server).await;
    let one = verified(&token, &bed.get(&server, JWKS).await);
    bed.vault.rotate_key();
    let authority = Issuer::public_key_id(bed.vault.public_key(2));
    bed.rewrite(2, &[1, 2], "", "");
    let (status, body) = bed.reload(&server, &json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["signing_kid"], json!(authority), "{body}");
    assert_eq!(body["audit_signing_kid"], json!(authority), "{body}");
    assert_eq!(body["token_signing_kid"], json!(one), "{body}");
    assert!(body.get("withdrawal").is_none() && body.get("refused").is_none());
    // The file asks for direct signing, which is not what this server started with.
    let at_a_start = "read at a start only";
    let warnings = body["warnings"].to_string();
    assert!(warnings.contains(at_a_start), "{body}");

    // The key before, the next one, and the retired issuer key, which may have signed tokens.
    let listed = bed.listed(&server, 3).await;
    assert_eq!(listed[0], one, "it still signs");
    let certificates = bed.get(&server, CERTIFICATES).await;
    let certificates = certificates["certificates"].as_array().unwrap();
    let next = certificates.iter().find(|c| c["kid"] != one).unwrap();
    assert_eq!(next["certified_by"], authority);
    let next = next["kid"].as_str().unwrap();
    assert!(listed.iter().any(|kid| kid == next), "{listed:?}");
    let jwks = bed.get(&server, JWKS).await;
    assert_eq!(verified(&bed.token(&server).await, &jwks), one);
    let (status, body) = bed.renew(&server, &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // The new key signs with the set read before it did.
    bed.clock.ahead(AHEAD + 5);
    verified(&bed.signs_with(&server, next).await, &jwks);
    let (status, body) = bed.renew(&server, &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(bed.get(&server, "/admin/audit/verify").await["ok"], true);
}

/// A rotation that leaves the old issuer key out, as after its theft: every key it certified
/// goes with it at once, and one of the new authority signs when the answer is there.
#[tokio::test(flavor = "multi_thread")]
async fn a_keys_reload_that_drops_the_issuer_key_ends_the_keys_it_certified() {
    let bed = Bed::new();
    let server = bed.start().await;
    let token = bed.token(&server).await;
    let one = verified(&token, &bed.get(&server, JWKS).await);
    bed.vault.rotate_key();
    bed.vault.hide_below(2);
    bed.rewrite(2, &[2], "", "");
    let (status, body) = bed.reload(&server, &json!({})).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["code"], "keys_reload_drops_current", "{body}");
    assert_eq!(bed.renew(&server, &token).await.0, StatusCode::OK);
    let flags = json!({"allow_drop_current": true, "allow_drop_audit_key": true});
    let (status, body) = bed.reload(&server, &flags).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let new = body["token_signing_kid"].as_str().expect("a key signs");
    assert_ne!(new, one);
    let jwks = bed.get(&server, JWKS).await;
    assert_eq!(kids(&jwks["keys"]), [new], "the old key is listed no more");
    assert_eq!(verified(&bed.token(&server).await, &jwks), new);
    let (status, body) = bed.renew(&server, &token).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
}

/// A withdrawal: no token of the keys before is taken any more, on this run of the server or on
/// the next, another key signs when it is answered, and it has a record of its own.
#[tokio::test(flavor = "multi_thread")]
async fn a_withdrawal_ends_the_keys_and_another_one_signs() {
    let bed = Bed::new();
    let server = bed.start().await;
    let token = bed.token(&server).await;
    let one = verified(&token, &bed.get(&server, JWKS).await);
    let (status, body) = bed.reload(&server, &withdraw()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let withdrawal = &body["withdrawal"];
    assert_eq!(withdrawal["withdrawn"], json!([one]), "{body}");
    assert_eq!(withdrawal["in_force"], json!([one]), "{body}");
    assert_eq!(withdrawal["read_failed"], false, "{body}");
    assert!(body.get("refused").is_none(), "{body}");
    // The reload after it changed nothing, and has its own record.
    assert_eq!(body["changed"], false, "{body}");
    let records = bed.get(&server, "/admin/audit?limit=20").await;
    let id_of = |tool: &str| {
        let entries = records["entries"].as_array().unwrap();
        let found = entries.iter().find(|e| e["record"]["tool"] == tool);
        found.unwrap_or_else(|| panic!("{tool} {records}"))["record"]["id"].clone()
    };
    assert_eq!(withdrawal["audit_id"], id_of("admin.keys.withdraw"));
    assert_eq!(body["audit_id"], id_of("admin.keys.reload"));

    let new = body["token_signing_kid"].as_str().expect("a key signs");
    let jwks = bed.get(&server, JWKS).await;
    assert_eq!(kids(&jwks["keys"]), [new]);
    let (status, body) = bed.renew(&server, &token).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(verified(&bed.token(&server).await, &jwks), new);
    server.stop().await;
    let second = bed.start().await;
    assert!(!bed.listed(&second, 2).await.contains(&one));
    let (status, body) = bed.renew(&second, &token).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
}

/// The key service is away, which is when a withdrawal may be needed: the keys go all the same,
/// the answer says that no key was reloaded and that none signs, and one signs once it is back.
#[tokio::test(flavor = "multi_thread")]
async fn a_withdrawal_needs_no_key_service() {
    let bed = Bed::new();
    let server = bed.start().await;
    let token = bed.token(&server).await;
    let one = verified(&token, &bed.get(&server, JWKS).await);
    bed.vault.set_mode(Mode::Down);
    let (status, body) = bed.reload(&server, &withdraw()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["withdrawal"]["withdrawn"], json!([one]), "{body}");
    assert_eq!(body["refused"]["error"], "keys_signer_failed", "{body}");
    assert!(body["refused"]["detail"].is_string(), "{body}");
    assert_eq!(body["token_signing_kid"], Value::Null, "{body}");
    assert_eq!(
        (&body["changed"], &body["audit_id"]),
        (&json!(false), &Value::Null),
        "{body}"
    );
    assert_eq!(
        bed.renew(&server, &token).await.0,
        StatusCode::UNAUTHORIZED,
        "at once"
    );
    let (status, body) = bed.mint(&server).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["code"], "signer_unavailable", "{body}");
    assert_eq!(bed.readiness(&server).await, "none");
    bed.vault.set_mode(Mode::Normal);
    assert_ne!(bed.listed(&server, 1).await, [one]);
    bed.token(&server).await;
}

/// A row that cannot be read stops the signing at the next start, and a withdrawal is the way
/// out of it: it takes that row too, and the server signs again at once.
#[tokio::test(flavor = "multi_thread")]
async fn a_withdrawal_takes_a_row_that_cannot_be_read() {
    let bed = Bed::new();
    bed.start().await.stop().await;
    bed.sql(
        "INSERT INTO delegated_keys (tenant, kid, node, certified_by, not_before, not_after, \
         verify_until, certificate, created_at) SELECT tenant, 'damaged', node, certified_by, \
         not_before, not_after, verify_until, '{}', created_at FROM delegated_keys",
    );
    let server = bed.start().await;
    assert_eq!(bed.readiness(&server).await, "none");
    assert_eq!(
        bed.mint(&server).await.0,
        StatusCode::SERVICE_UNAVAILABLE,
        "nothing is signed while the rows are not known"
    );
    let (status, body) = bed.reload(&server, &withdraw()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["withdrawal"]["read_failed"], true, "{body}");
    let withdrawn = body["withdrawal"]["withdrawn"].as_array().unwrap();
    assert!(
        withdrawn.len() == 2 && withdrawn.contains(&json!("damaged")),
        "{body}"
    );
    let new = body["token_signing_kid"].as_str().expect("a key signs");
    let token = bed.token(&server).await;
    assert_eq!(verified(&token, &bed.get(&server, JWKS).await), new);
}

/// The audit log takes nothing: the withdrawal stands, says that it has no record, and is
/// counted; and no new key is used, since a key without a record never is.
#[tokio::test(flavor = "multi_thread")]
async fn a_withdrawal_stands_while_the_audit_log_fails() {
    let bed = Bed::new();
    let server = bed.start().await;
    let token = bed.token(&server).await;
    bed.sql(
        "CREATE TRIGGER broken BEFORE INSERT ON audit \
         BEGIN SELECT RAISE(ABORT, 'broken'); END;",
    );
    let (status, body) = bed.reload(&server, &withdraw()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["withdrawal"]["audit_id"], Value::Null, "{body}");
    assert_eq!(
        body["withdrawal"]["withdrawn"].as_array().unwrap().len(),
        1,
        "{body}"
    );
    assert_eq!(body["token_signing_kid"], Value::Null, "{body}");
    assert_eq!(
        bed.renew(&server, &token).await.0,
        StatusCode::UNAUTHORIZED,
        "it is not trusted"
    );
    let metrics = server.state.metrics.render();
    let counted = "attenuo_admin_actions_unaudited_total{tool=\"admin.keys.withdraw\"} 1\n";
    assert!(metrics.contains(counted), "{metrics}");
    bed.sql("DROP TRIGGER broken;");
    bed.listed(&server, 1).await;
    bed.token(&server).await;
}

/// The key service is away for so long that the audit log takes no ordinary record without a
/// checkpoint any more. The withdrawal is recorded all the same, in the checkpoint slack.
#[tokio::test(flavor = "multi_thread")]
async fn a_withdrawal_is_recorded_past_the_bound_of_unsigned_records() {
    let bed = Bed::new();
    bed.config("", "");
    let file = bed.dir.path().join("attenuo.toml");
    let text = std::fs::read_to_string(&file).unwrap();
    let text = text.replace("checkpoint_every = 1000", "checkpoint_every = 2");
    std::fs::write(&file, text).unwrap();
    let server = bed.start_with(&Config::load(&file).unwrap()).await;
    bed.vault.set_mode(Mode::Down);
    let mut minted = 0;
    while bed.mint(&server).await.0 == StatusCode::OK {
        minted += 1;
        assert!(minted < 20, "the log has a bound");
    }
    let (status, body) = bed.reload(&server, &withdraw()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["withdrawal"]["audit_id"].is_string(), "{body}");
    assert_eq!(
        body["withdrawal"]["withdrawn"].as_array().unwrap().len(),
        1,
        "{body}"
    );
    // Another one finds no key to take, and gets none of the slack.
    let (status, body) = bed.reload(&server, &withdraw()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["withdrawal"]["withdrawn"], json!([]), "{body}");
    assert_eq!(body["withdrawal"]["audit_id"], Value::Null, "{body}");
    let warnings = body["warnings"].to_string();
    assert!(warnings.contains("no delegated token key"), "{body}");
}

/// A keys reload while no key signs and none can be made: it is applied, and the answer says
/// that no token is signed.
#[tokio::test(flavor = "multi_thread")]
async fn a_keys_reload_says_that_no_key_signs() {
    let bed = Bed::new();
    let server = bed.start().await;
    bed.vault.set_mode(Mode::FailOnly(Asks::Certificates, 503));
    bed.clock.ahead(LIFETIME);
    let (status, body) = bed.reload(&server, &json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body.get("token_signing_kid"), Some(&Value::Null), "{body}");
    bed.vault.set_mode(Mode::Normal);
    let start = Instant::now();
    while !bed.reload(&server, &json!({})).await.1["token_signing_kid"].is_string() {
        assert!(start.elapsed() < Duration::from_secs(20), "no key");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    bed.token(&server).await;
}

/// The store does not take the withdrawal: `503`, no key is trusted on this server from then
/// on, and it goes on trying until the store takes it.
#[tokio::test(flavor = "multi_thread")]
async fn a_withdrawal_that_the_store_refuses_is_a_503_and_is_made_later() {
    let bed = Bed::new();
    let server = bed.start().await;
    let token = bed.token(&server).await;
    let one = verified(&token, &bed.get(&server, JWKS).await);
    bed.sql(
        "CREATE TRIGGER broken BEFORE UPDATE ON delegated_keys \
         BEGIN SELECT RAISE(ABORT, 'broken'); END;",
    );
    let (status, body) = bed.reload(&server, &withdraw()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["code"], "delegated_keys_not_withdrawn", "{body}");
    assert_eq!(body["error"], "temporarily_unavailable", "{body}");
    // Who asked is in the audit log, though nothing was withdrawn yet.
    let records = bed.get(&server, "/admin/audit?limit=20").await;
    let records = records["entries"].as_array().unwrap().iter();
    let mut asked = records.filter(|e| e["record"]["tool"] == "admin.keys.withdraw");
    let refusal = &asked.next().expect("a record")["record"];
    assert_eq!(refusal["decision"], "deny", "{refusal}");
    assert_eq!(refusal["reason"], "delegated_keys_not_withdrawn");
    assert!(asked.next().is_none());
    assert!(kids(&bed.get(&server, JWKS).await["keys"]).is_empty());
    assert_eq!(bed.renew(&server, &token).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(bed.mint(&server).await.0, StatusCode::SERVICE_UNAVAILABLE);
    bed.sql("DROP TRIGGER broken;");
    assert_ne!(bed.listed(&server, 1).await, [one]);
    bed.token(&server).await;
}

/// A key that was a delegated one can never be a retired issuer key, which is trusted with no
/// end to it and for the audit log: neither at a reload nor at a start.
#[tokio::test(flavor = "multi_thread")]
async fn a_delegated_key_listed_as_a_retired_issuer_key_is_refused() {
    let bed = Bed::new();
    let server = bed.start().await;
    let token = bed.token(&server).await;
    let key = bed.get(&server, JWKS).await["keys"][0].clone();
    let x = URL_SAFE_NO_PAD.decode(key["x"].as_str().unwrap()).unwrap();
    let file = bed.dir.path().join("delegated.pub");
    std::fs::write(&file, public_pem(&x)).unwrap();
    let previous = format!("previous_key_paths = [\"{}\"]", file.display());
    bed.rewrite(1, &[1], &previous, "");
    let (status, body) = bed.reload(&server, &json!({})).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["code"], "key_file_delegated", "{body}");
    let kid = key["kid"].as_str().unwrap();
    assert!(body.to_string().contains(kid), "{body}");
    assert_eq!(bed.renew(&server, &token).await.0, StatusCode::OK);
    // In the list for the audit log no more than there.
    let audit = format!("previous_audit_key_paths = [\"{}\"]", file.display());
    let audit_config = bed.rewrite(1, &[1], &audit, "");
    let (status, body) = bed.reload(&server, &json!({})).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["code"], "key_file_delegated", "{body}");
    let detail = body["detail"].as_str().unwrap();
    assert!(detail.contains("previous_audit_key_paths"), "{detail}");
    let config = bed.rewrite(1, &[1], &previous, "");
    // A withdrawn one is a delegated key too.
    let (status, body) = bed.reload(&server, &withdraw()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["refused"]["error"], "key_file_delegated", "{body}");
    server.stop().await;
    let direct = attenuo_server::build(&config).map(|_| ());
    for started in [bed.state(&config).map(|_| ()), direct] {
        let e = format!("{:#}", started.expect_err("refused"));
        assert!(e.contains(kid) && e.contains("previous_key_paths"), "{e}");
    }
    let e = format!("{:#}", bed.state(&audit_config).map(|_| ()).unwrap_err());
    assert!(
        e.contains(kid) && e.contains("previous_audit_key_paths"),
        "{e}"
    );
}

/// The change back to direct signing: the issuer key signs the tokens from the start on, and
/// the tokens and keys of before are taken and listed until their time, or until they are
/// withdrawn.
#[tokio::test(flavor = "multi_thread")]
async fn after_a_change_back_the_keys_of_before_are_trusted_until_withdrawn() {
    let bed = Bed::new();
    let first = bed.start().await;
    let token = bed.token(&first).await;
    let one = verified(&token, &bed.get(&first, JWKS).await);
    first.stop().await;

    let config = bed.config("", "");
    let (router, state) = attenuo_server::build_with_clock(&config, bed.clock.clone()).unwrap();
    let http = spawn_router(router).await.unwrap();
    let direct = Server { http, state };
    let issuer_key = Issuer::public_key_id(bed.vault.public_key(1));
    let jwks = bed.get(&direct, JWKS).await;
    assert_eq!(kids(&jwks["keys"]), [issuer_key.as_str(), one.as_str()]);
    let certificates = bed.get(&direct, CERTIFICATES).await;
    assert_eq!(kids(&certificates["certificates"]), [one.as_str()]);
    let audit = bed.get(&direct, AUDIT_KEYS).await;
    assert_eq!(kids(&audit["authorities"]), [issuer_key.as_str()]);
    assert_eq!(verified(&bed.token(&direct).await, &jwks), issuer_key);
    let (status, body) = bed.renew(&direct, &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(bed.readiness(&direct).await, Value::Null, "nothing to say");

    let (status, body) = bed.reload(&direct, &json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.get("token_signing_kid").is_none(), "{body}");
    let warnings = body["warnings"].to_string();
    assert!(!warnings.contains("read at a start only"), "{body}");
    assert_eq!(bed.renew(&direct, &token).await.0, StatusCode::OK);
    let (status, body) = bed.reload(&direct, &withdraw()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["withdrawal"]["withdrawn"], json!([one]), "{body}");
    assert_eq!(bed.renew(&direct, &token).await.0, StatusCode::UNAUTHORIZED);
    let jwks = bed.get(&direct, JWKS).await;
    assert_eq!(kids(&jwks["keys"]), [issuer_key.as_str()]);
    assert_eq!(verified(&bed.token(&direct).await, &jwks), issuer_key);
    assert_eq!(bed.get(&direct, "/admin/audit/verify").await["ok"], true);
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
    let tenancy = "[tenancy]\nenabled = true\n";
    refused(
        &bed.config("", tenancy),
        "cannot be used with [tenancy] enabled",
    );
    // The setting itself, in the section that will have it, by the start of a server; with
    // tenancy on too, which a config can turn on.
    for more in ["", tenancy] {
        let config = bed.config("token_signing = \"delegated\"\n", more);
        let e = attenuo_server::build(&config).err().expect("refused");
        let e = format!("{e:#}");
        assert!(
            e.contains("token_signing") && e.contains("not accepted yet"),
            "{e}"
        );
    }
    assert_eq!(bed.vault.reads.load(Ordering::SeqCst), 0);
    assert_eq!(bed.vault.signs.load(Ordering::SeqCst), 0);
    // Everything but the certificate of the first key.
    bed.vault.set_mode(Mode::FailOnly(Asks::Certificates, 503));
    refused(&bed.config("", ""), "the first delegated token key");
}
