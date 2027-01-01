//! `[issuer.gcp_kms]` (ADR-0041): the issuer key held by Google Cloud KMS, against a fake of it
//! and of the metadata server over real HTTP (`fake_gcp_kms`). Nothing here has run against
//! Google.
//!
//! Tokens and audit checkpoints are signed by the key version the config names and verify with
//! the published JWKS and with `aws-lc-rs`. Only versions whose `kid` `expected_kids` lists are
//! trusted. Every answer is held to what was asked: the version's name, the algorithm, the
//! checksums both ways, and the signature under the pinned key. Google down, slow, throttling,
//! redirecting or refusing mints nothing and answers `503 signer_unavailable`; what fails for
//! tokens leaves the audit log signing, and the other way round; the server recovers when Google
//! does. A refused access token is replaced once; an expired one is never sent. Versions change
//! by a keys reload, and a destroyed one stays trusted through the file of its public key. No key
//! or token is written in this file: each is made when the test runs.

mod fake_gcp_kms;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Once};
use std::time::{Duration, Instant};

use attenuo_proxy::testing::{spawn_router, Spawned};
use attenuo_server::config::DelegatedKeyTimes;
use attenuo_server::{AppState, Config};
use attenuo_token::KeyCertificate;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use reqwest::StatusCode;
use serde_json::{json, Value};

use fake_gcp_kms::{pem_of, pem_of_der, random_token, Asks, FakeGcp, Life, Mode, MARKER};

/// A little more than the signer's fail-fast window, after which one request is a probe.
const PAST_FAIL_FAST: Duration = Duration::from_millis(2_150);
/// A little more than the shortest time between two access tokens.
const PAST_REFRESH: Duration = Duration::from_millis(1_100);

/// What a config file for these tests varies.
#[derive(Clone)]
struct Opts {
    endpoint: String,
    key: String,
    key_version: u64,
    verify_versions: Vec<u64>,
    kids: Vec<String>,
    token_signing: &'static str,
    rate: u32,
    /// More keys of `[issuer.gcp_kms]`.
    extra: String,
    /// More keys of `[issuer]`, before `[issuer.gcp_kms]`.
    issuer_extra: String,
    timeout_ms: u64,
    max_attempts: u32,
    checkpoint_every: u64,
    /// More of the config file, at its end.
    tail: String,
}

impl Opts {
    /// Version 1 of `gcp` signs and is the only one pinned.
    fn of(gcp: &FakeGcp) -> Self {
        Self {
            endpoint: gcp.endpoint(),
            key: gcp.key(),
            key_version: 1,
            verify_versions: Vec::new(),
            kids: vec![kid(gcp.public_key(1))],
            token_signing: "direct",
            rate: 1000,
            extra: String::new(),
            issuer_extra: String::new(),
            timeout_ms: 300,
            max_attempts: 2,
            checkpoint_every: 2,
            tail: String::new(),
        }
    }

    /// `version` signs, `verify` stay trusted, and all of them are pinned.
    fn versions(gcp: &FakeGcp, version: u64, verify: &[u64]) -> Self {
        let all = std::iter::once(&version).chain(verify);
        Self {
            key_version: version,
            verify_versions: verify.to_vec(),
            kids: all.map(|v| kid(gcp.public_key(*v))).collect(),
            ..Self::of(gcp)
        }
    }

    fn section(&self) -> String {
        format!(
            "[issuer.gcp_kms]\nkey = \"{}\"\nkey_version = {}\nverify_versions = {:?}\n\
             expected_kids = {}\ntoken_signing = \"{}\"\nmax_signatures_per_second = {}\n\
             credentials = \"metadata\"\nendpoint = \"{}\"\ntimeout_ms = {}\n\
             max_attempts = {}\n{}\n",
            self.key,
            self.key_version,
            self.verify_versions,
            serde_json::to_string(&self.kids).unwrap(),
            self.token_signing,
            self.rate,
            self.endpoint,
            self.timeout_ms,
            self.max_attempts,
            self.extra,
        )
    }
}

/// Write `<dir>/attenuo.toml` with `section` (that of the key service, or none) and the rest as
/// `o` says: a file audit log, an admin token and the dev root mint.
fn write_config_with(dir: &Path, admin: &str, o: &Opts, section: &str) -> PathBuf {
    let path = dir.join("attenuo.toml");
    let tmp = dir.join("attenuo.toml.tmp");
    std::fs::write(
        &tmp,
        format!(
            "[issuer]\nissuer = \"https://attenuo.test\"\n{}\n{section}\n\
             [audit]\nsqlite_path = \"{}\"\ncheckpoint_every = {}\n\n\
             [admin]\ntoken = \"{admin}\"\n\n\
             [dev]\nallow_root_mint = true\n\n{}",
            o.issuer_extra,
            dir.join("audit.sqlite").display(),
            o.checkpoint_every,
            o.tail,
        ),
    )
    .unwrap();
    std::fs::rename(&tmp, &path).unwrap();
    path
}

fn write_config(dir: &Path, admin: &str, o: &Opts) -> PathBuf {
    write_config_with(dir, admin, o, &o.section())
}

struct Harness {
    gcp: FakeGcp,
    dir: tempfile::TempDir,
    admin: String,
    server: Spawned,
    state: Arc<AppState>,
    client: reqwest::Client,
}

impl Harness {
    async fn start() -> Self {
        let gcp = FakeGcp::start();
        let opts = Opts::of(&gcp);
        Self::start_opts(gcp, &opts).await
    }

    async fn start_opts(gcp: FakeGcp, opts: &Opts) -> Self {
        let dir = tempfile::tempdir().unwrap();
        Self::start_in(gcp, dir, opts, &opts.section()).await
    }

    async fn start_in(gcp: FakeGcp, dir: tempfile::TempDir, opts: &Opts, section: &str) -> Self {
        capture_logs();
        let admin = random_token();
        let path = write_config_with(dir.path(), &admin, opts, section);
        let cfg = Config::load(&path).unwrap();
        let (router, state) = attenuo_server::build(&cfg).unwrap();
        Self::serve(gcp, dir, admin, router, state).await
    }

    /// As [`Harness::start_opts`], with delegated keys that sign the tokens. No setting does it.
    async fn start_delegated(gcp: FakeGcp, opts: &Opts) -> Self {
        capture_logs();
        let dir = tempfile::tempdir().unwrap();
        let admin = random_token();
        let cfg = Config::load(&write_config(dir.path(), &admin, opts)).unwrap();
        let times = DelegatedKeyTimes::new(Some(3_600), Some(300)).unwrap();
        let clock = Arc::new(attenuo_core::SystemClock);
        let state = AppState::from_config_with_delegated_keys_for_tests(&cfg, clock, times);
        let state = Arc::new(state.unwrap());
        let router = attenuo_server::router(state.clone(), Vec::new(), &cfg);
        Self::serve(gcp, dir, admin, router, state).await
    }

    async fn serve(
        gcp: FakeGcp,
        dir: tempfile::TempDir,
        admin: String,
        router: axum::Router,
        state: Arc<AppState>,
    ) -> Self {
        Self {
            gcp,
            dir,
            admin,
            server: spawn_router(router).await.unwrap(),
            state,
            client: reqwest::Client::new(),
        }
    }

    /// Write the config again as `opts` (what a reload then reads).
    fn rewrite(&self, opts: &Opts) {
        write_config(self.dir.path(), &self.admin, opts);
    }

    fn url(&self, path: &str) -> String {
        self.server.url(path)
    }

    async fn mint_response(&self, capabilities: &[String]) -> reqwest::Response {
        self.client
            .post(self.url("/admin/root-token"))
            .bearer_auth(&self.admin)
            .json(&json!({"subject": "alice", "issuer": "https://idp.test",
                          "agent": "planner", "capabilities": capabilities}))
            .send()
            .await
            .unwrap()
    }

    /// `POST /admin/root-token`: the status and the body.
    async fn mint(&self) -> (StatusCode, Value) {
        let resp = self.mint_response(&["github:*".into()]).await;
        (resp.status(), resp.json().await.unwrap_or(Value::Null))
    }

    async fn token(&self) -> String {
        let (status, v) = self.mint().await;
        assert_eq!(status, StatusCode::OK, "{v}");
        v["access_token"].as_str().unwrap().to_owned()
    }

    async fn get(&self, path: &str) -> (StatusCode, Value) {
        let request = self.client.get(self.url(path)).bearer_auth(&self.admin);
        let resp = request.send().await.unwrap();
        (resp.status(), resp.json().await.unwrap_or(Value::Null))
    }

    async fn post(&self, path: &str, body: Value) -> (StatusCode, Value) {
        let request = self.client.post(self.url(path)).bearer_auth(&self.admin);
        let resp = request.json(&body).send().await.unwrap();
        (resp.status(), resp.json().await.unwrap_or(Value::Null))
    }

    async fn checkpoint(&self) -> (StatusCode, Value) {
        self.get("/admin/audit/checkpoint").await
    }

    async fn reload(&self) -> (StatusCode, Value) {
        self.post("/admin/keys/reload", json!({})).await
    }

    /// Reload `opts`, which must go through.
    async fn reload_as(&self, opts: &Opts) -> Value {
        self.rewrite(opts);
        let (status, v) = self.reload().await;
        assert_eq!(status, StatusCode::OK, "{v}");
        v
    }

    /// The `kid`s of the JWKS, in order.
    async fn kids(&self) -> Vec<String> {
        let (_, jwks) = self.get("/.well-known/jwks.json").await;
        let keys = jwks["keys"].as_array().unwrap().iter();
        keys.map(|k| k["kid"].as_str().unwrap().to_owned())
            .collect()
    }

    async fn renew(&self, token: &str) -> StatusCode {
        let request = self.client.post(self.url("/token/renew"));
        request.bearer_auth(token).send().await.unwrap().status()
    }

    async fn log_verifies(&self) {
        let (status, report) = self.get("/admin/audit/verify").await;
        assert_eq!(status, StatusCode::OK, "{report}");
        assert_eq!(report["ok"], true, "{report}");
    }

    /// The `/readyz` checks `signer`, `signer_audit`, `signer_token` and `signer_credentials`,
    /// none of which makes the server unready.
    async fn checks(&self) -> [String; 4] {
        let (status, v) = self.get("/readyz").await;
        assert_eq!(status, StatusCode::OK, "{v}");
        [
            "signer",
            "signer_audit",
            "signer_token",
            "signer_credentials",
        ]
        .map(|c| v["checks"][c].as_str().unwrap_or("none").to_owned())
    }

    fn metric_line(&self, prefix: &str) -> u64 {
        let text = self.state.metrics.render();
        let line = text.lines().find_map(|l| l.strip_prefix(prefix));
        line.unwrap_or_else(|| panic!("no {prefix} in the metrics"))
            .trim()
            .parse()
            .unwrap()
    }

    fn metric(&self, result: &str) -> u64 {
        self.metric_line(&format!(
            "attenuo_signer_requests_total{{result=\"{result}\"}} "
        ))
    }

    fn fail_fast(&self) -> u64 {
        self.metric_line("attenuo_signer_fail_fast_total ")
    }

    /// Checkpoints are signed after the commit, on a thread: wait for them.
    fn settle(&self) {
        self.state.unscoped_audit().settle_checkpoints().unwrap();
    }
}

/// The `kid` of a raw Ed25519 public key, as the server computes it.
fn kid(raw: [u8; 32]) -> String {
    attenuo_token::Issuer::public_key_id(raw)
}

/// Check the JWS signature of `token` against `raw` with `aws-lc-rs`, and return its header.
fn verify_jws(token: &str, raw: [u8; 32]) -> Value {
    let (input, sig) = token.rsplit_once('.').unwrap();
    let sig = URL_SAFE_NO_PAD.decode(sig).unwrap();
    aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ED25519, raw)
        .verify(input.as_bytes(), &sig)
        .expect("the token is signed by this key version");
    let header = input.split('.').next().unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).unwrap()).unwrap()
}

#[track_caller]
fn assert_signer_unavailable((status, v): (StatusCode, Value)) {
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert_eq!(v["error"], "temporarily_unavailable", "{v}");
    assert_eq!(v["code"], "signer_unavailable", "{v}");
    assert!(v.get("access_token").is_none(), "{v}");
}

/// A record of a call under the chain of `token`.
fn record(h: &Harness, token: &str) -> attenuo_core::DecisionRecord {
    let keys = h.state.tenants().default_tenant().keys();
    let now = time::OffsetDateTime::now_utc();
    let chain = keys.verifier.verify(token, now).unwrap().chain;
    let call = attenuo_core::ToolCall::new("github", "list", json!({}));
    let decision = attenuo_core::Decision::Allow;
    attenuo_core::DecisionRecord::new(now, decision, "test", &chain, &call, Vec::new())
}

#[tokio::test]
async fn tokens_and_checkpoints_are_signed_by_the_key_at_google() {
    let h = Harness::start().await;
    let pk1 = h.gcp.public_key(1);
    assert_eq!(h.kids().await, [kid(pk1)]);
    // The self-test (two signatures) and the secret material (one) at the start; the public key
    // was read once, with one access token.
    assert_eq!((h.gcp.signs(), h.gcp.reads()), (3, 1));
    assert_eq!(h.gcp.tokens_asked(), 1);

    let token = h.token().await;
    let header = verify_jws(&token, pk1);
    assert_eq!(
        (&header["kid"], &header["alg"]),
        (&json!(kid(pk1)), &json!("EdDSA"))
    );
    // The server's own verifier takes it: renewal checks the token.
    assert_eq!(h.renew(&token).await, StatusCode::OK);
    // Google got the message itself, not a digest of it.
    let input = token.rsplit_once('.').unwrap().0;
    assert!(h.gcp.messages().iter().any(|m| m == input.as_bytes()));
    h.settle();
    let made = h.gcp.signs();
    assert!(made >= 5, "{made}");
    assert_eq!(h.metric("ok"), made as u64);

    let (status, cp) = h.checkpoint().await;
    assert_eq!(status, StatusCode::OK, "{cp}");
    assert_eq!(cp["kid"], kid(pk1), "{cp}");
    let cp: attenuo_audit::Checkpoint = serde_json::from_value(cp).unwrap();
    assert!(attenuo_token::verify_detached(
        &pk1,
        attenuo_audit::CHECKPOINT_CONTEXT,
        &cp.signing_payload(),
        &cp.signature
    ));
    h.log_verifies().await;
    assert_eq!(h.checks().await, ["ok"; 4]);
    // All of it with the one access token.
    assert_eq!(h.gcp.tokens_asked(), 1);
}

/// The certificates that `h` publishes, each checked with the public key of the version that
/// `certified_by` names among `versions`.
async fn certificates(h: &Harness, versions: &[u64]) -> Vec<KeyCertificate> {
    let (status, v) = h.get("/.well-known/attenuo-key-certificates.json").await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let list: Vec<KeyCertificate> = serde_json::from_value(v["certificates"].clone()).unwrap();
    for certificate in &list {
        let mut keys = versions.iter().map(|v| h.gcp.public_key(*v));
        let key = keys.find(|k| kid(*k) == certificate.certified_by);
        certificate.verify(&key.expect("a version")).unwrap();
    }
    list
}

/// With delegated keys (ADR-0041 section 2) Google certifies a key and signs the audit log, and
/// no token: a token verifies with the published key, and that with the version at Google.
#[tokio::test]
async fn a_delegated_key_is_certified_at_google_and_signs_the_tokens() {
    let gcp = FakeGcp::start();
    let opts = Opts::of(&gcp);
    let h = Harness::start_delegated(gcp, &opts).await;
    let refused = Mode::RefuseOnly(Asks::Tokens, 503, "UNAVAILABLE");
    h.gcp.set_mode(refused);
    let token = h.token().await;
    let list = certificates(&h, &[1]).await;
    let [certificate] = &list[..] else {
        panic!("{list:?}");
    };
    assert_eq!(h.kids().await, [certificate.kid.as_str()]);
    let x = URL_SAFE_NO_PAD.decode(&certificate.x).unwrap();
    let header = verify_jws(&token, x.try_into().unwrap());
    assert_eq!(header["kid"], json!(certificate.kid));
    assert_eq!(h.renew(&token).await, StatusCode::OK);
    let input = token.rsplit_once('.').unwrap().0;
    assert!(!h.gcp.messages().iter().any(|m| m == input.as_bytes()));
    h.settle();
    let (status, checkpoint) = h.checkpoint().await;
    assert_eq!(status, StatusCode::OK, "{checkpoint}");
    assert_eq!(checkpoint["kid"], kid(h.gcp.public_key(1)));
    h.log_verifies().await;
}

/// The keys reload through Google keeps the rules of delegated keys: with the old version still
/// trusted the key in use goes on and the new version certifies the next one; a retired key that
/// was a delegated one is refused; and a version that is left out takes its keys with it.
#[tokio::test(flavor = "multi_thread")]
async fn a_keys_reload_at_google_keeps_the_rules_of_delegated_keys() {
    let gcp = FakeGcp::start();
    let opts = Opts::of(&gcp);
    let h = Harness::start_delegated(gcp, &opts).await;
    let token = h.token().await;
    let one = certificates(&h, &[1]).await.remove(0);

    let two = h.gcp.add_version();
    let v = h.reload_as(&Opts::versions(&h.gcp, two, &[1])).await;
    assert_eq!(v["signing_kid"], json!(kid(h.gcp.public_key(two))), "{v}");
    assert_eq!(v["token_signing_kid"], json!(one.kid), "{v}");
    let started = Instant::now();
    let next = loop {
        let list = certificates(&h, &[1, two]).await;
        if let Some(next) = list.into_iter().find(|c| c.kid != one.kid) {
            break next;
        }
        assert!(started.elapsed() < Duration::from_secs(20), "no next key");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(next.certified_by, kid(h.gcp.public_key(two)));
    assert_eq!(h.renew(&token).await, StatusCode::OK);

    // As a retired key it would be trusted with no end.
    let retired = h.dir.path().join("retired.pem");
    let x = URL_SAFE_NO_PAD.decode(&one.x).unwrap();
    std::fs::write(&retired, pem_of(x.try_into().unwrap())).unwrap();
    let mut opts = Opts::versions(&h.gcp, two, &[1]);
    opts.issuer_extra = format!("previous_key_paths = [\"{}\"]", retired.display());
    h.rewrite(&opts);
    let (status, v) = h.reload().await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(v["code"], "key_file_delegated", "{v}");
    assert_eq!(h.renew(&token).await, StatusCode::OK);
    h.log_verifies().await;

    h.rewrite(&Opts::versions(&h.gcp, two, &[]));
    let flags = json!({"allow_drop_current": true, "allow_drop_audit_key": true});
    let (status, v) = h.post("/admin/keys/reload", flags).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_ne!(v["token_signing_kid"], json!(one.kid), "{v}");
    assert!(!h.kids().await.contains(&one.kid));
    assert_eq!(h.renew(&token).await, StatusCode::UNAUTHORIZED);
}

/// A withdrawal of all delegated keys asks Google for nothing: with Google and the metadata
/// server away the keys go, and another one signs once they are back.
#[tokio::test(flavor = "multi_thread")]
async fn a_withdrawal_of_delegated_keys_needs_no_google() {
    let gcp = FakeGcp::start();
    let opts = Opts::of(&gcp);
    let h = Harness::start_delegated(gcp, &opts).await;
    let token = h.token().await;
    let one = certificates(&h, &[1]).await.remove(0);
    h.gcp.set_mode(Mode::Down);
    h.gcp.metadata_down(true);
    let withdraw = json!({"withdraw_delegated_keys": true});
    let (status, v) = h.post("/admin/keys/reload", withdraw).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["withdrawal"]["withdrawn"], json!([one.kid]), "{v}");
    assert!(v["refused"]["error"].is_string(), "{v}");
    assert_eq!(h.renew(&token).await, StatusCode::UNAUTHORIZED);
    assert_signer_unavailable(h.mint().await);
    h.gcp.metadata_down(false);
    h.gcp.set_mode(Mode::Normal);
    let started = Instant::now();
    while h.mint().await.0 != StatusCode::OK {
        assert!(started.elapsed() < Duration::from_secs(30), "no new key");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let list = certificates(&h, &[1]).await;
    assert!(!list.is_empty() && list.iter().all(|c| c.kid != one.kid));
    assert_eq!(h.renew(&token).await, StatusCode::UNAUTHORIZED);
}

/// A kid that is pinned and that no version of the section has does not stop the start: it is
/// left over from a rotation. The log names it.
#[tokio::test]
async fn a_pin_that_no_version_has_is_named_in_the_log() {
    let gcp = FakeGcp::start();
    let left_over = kid(gcp.public_key(gcp.add_version()));
    let mut opts = Opts::of(&gcp);
    opts.kids.push(left_over.clone());
    let h = Harness::start_opts(gcp, &opts).await;
    assert_eq!(h.kids().await, [kid(h.gcp.public_key(1))]);
    let logs = logs();
    let line = logs.lines().find(|l| l.contains(&left_over));
    assert!(line.is_some_and(|l| l.contains("expected_kids lists kids that neither")));
}

#[tokio::test]
async fn an_outage_mints_nothing_fails_fast_and_the_server_recovers() {
    let h = Harness::start().await;
    h.gcp.set_mode(Mode::Down);
    let (status, v) = h.mint().await;
    let detail = v["detail"].as_str().unwrap().to_owned();
    assert_signer_unavailable((status, v));
    for secret in [&h.gcp.token(), "127.0.0.1", &h.gcp.key()] {
        assert!(!detail.contains(secret), "{detail}");
    }
    assert_eq!(h.metric("unavailable"), 1);
    assert_eq!(h.checks().await, ["failing", "none", "failing", "ok"]);

    // Within the window tokens are refused without asking. The audit log has a window of its
    // own: its first signature asks (two attempts), the next one does not.
    let (signs, fast) = (h.gcp.signs(), h.fail_fast());
    let started = Instant::now();
    assert_signer_unavailable(h.mint().await);
    assert_eq!((h.gcp.signs(), h.fail_fast()), (signs, fast + 1));
    assert_signer_unavailable(h.checkpoint().await);
    assert_signer_unavailable(h.checkpoint().await);
    assert_eq!((h.gcp.signs(), h.fail_fast()), (signs + 2, fast + 2));
    assert!(started.elapsed() < Duration::from_secs(1));

    // After the window one probe asks (two attempts), and fails: the window opens again.
    std::thread::sleep(PAST_FAIL_FAST);
    h.gcp.set_mode(Mode::Refuse(503, "UNAVAILABLE"));
    assert_signer_unavailable(h.mint().await);
    assert_signer_unavailable(h.mint().await);
    assert_eq!(h.gcp.signs(), signs + 4);

    h.gcp.set_mode(Mode::Normal);
    std::thread::sleep(PAST_FAIL_FAST);
    verify_jws(&h.token().await, h.gcp.public_key(1));
    let (status, v) = h.checkpoint().await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(h.checks().await, ["ok"; 4]);
    h.log_verifies().await;
}

/// While Google refuses to sign tokens the audit log goes on being signed, and while it refuses
/// to sign the audit log tokens go on being signed.
#[tokio::test]
async fn an_outage_of_one_class_leaves_the_other_signing() {
    let gcp = FakeGcp::start();
    let opts = Opts {
        checkpoint_every: 8,
        ..Opts::of(&gcp)
    };
    let h = Harness::start_opts(gcp, &opts).await;
    let audit = h.state.unscoped_audit().clone();
    let token = h.token().await;
    h.settle();
    let only = |asks| Mode::RefuseOnly(asks, 503, "UNAVAILABLE");
    h.gcp.set_mode(only(Asks::Tokens));
    assert_signer_unavailable(h.mint().await);
    let checkpoints = "attenuo_audit_checkpoints_total ";
    let before = h.metric_line(checkpoints);
    for _ in 0..10 {
        assert_signer_unavailable(h.mint().await);
        attenuo_audit::AuditSink::append(audit.as_ref(), record(&h, &token)).unwrap();
        h.settle();
    }
    assert!(h.metric_line(checkpoints) > before);
    let (status, v) = h.checkpoint().await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(h.checks().await, ["failing", "ok", "failing", "ok"]);

    h.gcp.set_mode(only(Asks::Audit));
    std::thread::sleep(PAST_FAIL_FAST);
    h.token().await;
    assert_signer_unavailable(h.checkpoint().await);
    let fast = h.fail_fast();
    assert_signer_unavailable(h.checkpoint().await);
    assert!(h.fail_fast() > fast, "the audit window is open");
    for _ in 0..3 {
        verify_jws(&h.token().await, h.gcp.public_key(1));
    }
    assert_eq!(h.checks().await, ["failing", "failing", "ok", "ok"]);

    h.gcp.set_mode(Mode::Normal);
    std::thread::sleep(PAST_FAIL_FAST);
    let (status, v) = h.checkpoint().await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(h.checks().await, ["ok"; 4]);
}

/// A used-up quota is `throttled`: asked once, not again until the probe, only for the class
/// that met it, and answered with `Retry-After`.
#[tokio::test]
async fn a_used_up_quota_is_not_asked_again() {
    let h = Harness::start().await;
    h.settle();
    let quota = Mode::RefuseOnly(Asks::Tokens, 429, "RESOURCE_EXHAUSTED");
    h.gcp.set_mode(quota);
    let signs = h.gcp.signs();
    let resp = h.mint_response(&["github:*".into()]).await;
    assert_eq!(resp.headers()["retry-after"], "1");
    assert_signer_unavailable((resp.status(), resp.json().await.unwrap()));
    assert_eq!(h.gcp.signs(), signs + 1, "a 429 was tried again");
    assert_eq!((h.metric("throttled"), h.metric("unavailable")), (1, 0));
    assert_signer_unavailable(h.mint().await);
    assert_eq!(h.gcp.signs(), signs + 1);
    let (status, v) = h.checkpoint().await;
    assert_eq!(status, StatusCode::OK, "{v}");
    h.gcp.set_mode(Mode::Normal);
    std::thread::sleep(PAST_FAIL_FAST);
    h.token().await;
}

/// `max_signatures_per_second` holds tokens back at once with `Retry-After`, opens no window and
/// leaves the audit log its part; a keys reload changes it.
#[tokio::test]
async fn the_limit_holds_tokens_back_and_leaves_the_audit_log_its_part() {
    let gcp = FakeGcp::start();
    let opts = Opts {
        rate: 5,
        ..Opts::of(&gcp)
    };
    let started = Instant::now();
    let h = Harness::start_opts(gcp, &opts).await;
    let held_back = || h.metric_line("attenuo_signer_rate_limited_total{class=\"token\"} ");
    let mut refused = 0;
    let mut slowest = Duration::ZERO;
    for _ in 0..40 {
        let asked = Instant::now();
        let resp = h.mint_response(&["github:*".into()]).await;
        if resp.status() == StatusCode::OK {
            continue;
        }
        slowest = slowest.max(asked.elapsed());
        refused += 1;
        assert_eq!(resp.headers()["retry-after"], "1");
        assert_signer_unavailable((resp.status(), resp.json().await.unwrap()));
    }
    assert!(refused > 0);
    // At five a second a slot is 200 ms away: a token does not wait for one.
    assert!(slowest < Duration::from_millis(150), "{slowest:?}");
    assert_eq!(held_back(), refused);
    let (status, v) = h.checkpoint().await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let most = 5.0 * (1.0 + started.elapsed().as_secs_f64());
    assert!((h.gcp.signs() as f64) <= most, "{} > {most}", h.gcp.signs());
    assert_eq!(h.fail_fast(), 0);
    assert_eq!((h.metric("throttled"), h.metric("unavailable")), (0, 0));

    std::thread::sleep(PAST_REFRESH);
    h.reload_as(&Opts::of(&h.gcp)).await;
    // A higher limit adds no slot, and what it keeps for the audit log comes in first: 200 of
    // the thousand a second. Tokens have the rest.
    std::thread::sleep(Duration::from_millis(500));
    let before = held_back();
    for _ in 0..15 {
        h.token().await;
    }
    assert_eq!(held_back(), before);
}

#[tokio::test]
async fn a_slow_answer_ends_within_the_bound() {
    let h = Harness::start().await;
    h.settle();
    h.gcp.set_mode(Mode::Slow(Duration::from_secs(3)));
    let started = Instant::now();
    let answer = h.mint().await;
    let took = started.elapsed();
    assert_signer_unavailable(answer);
    // Two attempts of 300 ms and a pause of at most 100 ms, far under the fake's 3 s.
    assert!(took < Duration::from_millis(1_200), "{took:?}");
    assert_eq!(h.metric("timeout"), 1);
    h.gcp.set_mode(Mode::Normal);
    std::thread::sleep(PAST_FAIL_FAST);
    h.token().await;
}

/// Everything that is wrong with an answer: nothing is minted, it is counted under its kind,
/// and only what was damaged on its way is asked for again.
#[tokio::test]
async fn an_answer_that_is_not_what_was_asked_for_is_never_used() {
    let h = Harness::start().await;
    // An `INVALID_ARGUMENT` is about something else than the size only for a message no longer
    // than one Google signed. A whole token is far longer than what each case below asks for
    // first, the signature over the user, whose length changes with the digits of its times.
    // `an_invalid_message_is_too_long_until_a_longer_one_was_signed` has the other side.
    h.token().await;
    for (mode, result, asked) in [
        (Mode::OtherKey, "bad_signature", 1),
        (Mode::Flipped, "bad_signature", 1),
        (Mode::Short, "bad_signature", 1),
        (Mode::OtherName, "bad_response", 1),
        (Mode::NoChecksum, "bad_response", 1),
        (Mode::Huge, "bad_response", 1),
        (Mode::Redirect, "bad_response", 1),
        (Mode::NotVerified(2), "unavailable", 2),
        (Mode::SignatureDamaged(2), "unavailable", 2),
        (Mode::Refuse(400, "INVALID_ARGUMENT"), "bad_response", 1),
        (Mode::Refuse(400, "FAILED_PRECONDITION"), "denied", 1),
        (Mode::Refuse(403, "PERMISSION_DENIED"), "denied", 1),
        (Mode::Refuse(404, "NOT_FOUND"), "bad_response", 1),
        (Mode::Refuse(500, "INTERNAL"), "unavailable", 2),
        (Mode::Refuse(504, "DEADLINE_EXCEEDED"), "unavailable", 2),
    ] {
        h.settle();
        let (before, signs) = (h.metric(result), h.gcp.signs());
        h.gcp.set_mode(mode);
        let answer = h.mint().await;
        h.gcp.set_mode(Mode::Normal);
        assert!(!answer.1.to_string().contains(MARKER), "{mode:?}");
        assert_signer_unavailable(answer);
        assert_eq!(h.metric(result), before + 1, "{mode:?}");
        assert_eq!(h.gcp.signs(), signs + asked, "{mode:?}");
        std::thread::sleep(PAST_FAIL_FAST);
    }
    // The redirect was not followed, and none of the refusals was about the access token.
    assert_eq!(h.gcp.followed(), 0);
    assert_eq!(h.gcp.tokens_asked(), 1);
    h.token().await;
}

/// One failure that may pass is retried, damage on the way in either direction included.
#[tokio::test]
async fn one_failed_request_is_retried() {
    let h = Harness::start().await;
    for mode in [
        Mode::RefuseSigns(1, 500, "INTERNAL"),
        Mode::NotVerified(1),
        Mode::SignatureDamaged(1),
    ] {
        h.settle();
        let signs = h.gcp.signs();
        h.gcp.set_mode(mode);
        verify_jws(&h.token().await, h.gcp.public_key(1));
        // The token has two signatures; one of them was asked for twice.
        h.settle();
        assert!(h.gcp.signs() >= signs + 3, "{mode:?}");
    }
    assert_eq!(h.metric("unavailable"), 0);
}

/// Google refuses the access token: another one is got and the signature is asked for once
/// more, in the same request.
#[tokio::test]
async fn a_refused_access_token_is_replaced_once() {
    let h = Harness::start().await;
    h.settle();
    std::thread::sleep(PAST_REFRESH);
    let old = h.gcp.token();
    h.gcp.revoke_token(false);
    let signs = h.gcp.signs();
    verify_jws(&h.token().await, h.gcp.public_key(1));
    h.settle();
    assert!(h.gcp.signs() > signs + 2);
    assert_eq!(h.gcp.tokens_asked(), 2);
    assert_ne!(h.gcp.token(), old);
    assert_eq!(h.metric("denied"), 0);

    // The metadata server gives the refused token again: asking once more would be no use.
    std::thread::sleep(PAST_REFRESH);
    h.gcp.revoke_token(true);
    let signs = h.gcp.signs();
    assert_signer_unavailable(h.mint().await);
    assert_eq!(h.gcp.signs(), signs + 1);
    assert_eq!(h.gcp.tokens_asked(), 3);
    assert_eq!(h.metric("denied"), 1);
    // It has a new one again, and the probe finds it.
    h.gcp.revoke_token(false);
    std::thread::sleep(PAST_FAIL_FAST);
    h.token().await;
}

/// Refused for something else than the access token, no other one is asked for.
#[tokio::test]
async fn a_missing_permission_asks_for_no_new_access_token() {
    let h = Harness::start().await;
    h.settle();
    std::thread::sleep(PAST_REFRESH);
    // Refused once for the token, so that there has been one before.
    h.gcp.revoke_token(true);
    assert_signer_unavailable(h.mint().await);
    h.gcp.revoke_token(false);
    std::thread::sleep(PAST_FAIL_FAST);
    h.token().await;
    h.settle();
    let (signs, asked) = (h.gcp.signs(), h.gcp.tokens_asked());
    h.gcp.set_mode(Mode::Refuse(403, "PERMISSION_DENIED"));
    assert_signer_unavailable(h.mint().await);
    assert_eq!((h.gcp.signs(), h.gcp.tokens_asked()), (signs + 1, asked));
}

/// The access token expires while the metadata server is down: nothing is asked of Google with
/// it, `/readyz` shows it and stays ready, and the server recovers by itself.
#[tokio::test]
async fn an_access_token_that_expires_is_not_sent() {
    let gcp = FakeGcp::start_with(Duration::from_secs(4));
    let opts = Opts::of(&gcp);
    let h = Harness::start_opts(gcp, &opts).await;
    h.token().await;
    h.settle();
    // So short a token is always near its end, and that is no failure.
    assert_eq!(h.checks().await, ["ok", "ok", "ok", "expiring"]);
    h.gcp.metadata_down(true);
    std::thread::sleep(Duration::from_millis(4_100));
    let signs = h.gcp.signs();
    assert_signer_unavailable(h.mint().await);
    assert_eq!(h.gcp.signs(), signs);
    assert_eq!(h.checks().await[3], "failing");

    h.gcp.metadata_down(false);
    std::thread::sleep(PAST_FAIL_FAST);
    verify_jws(&h.token().await, h.gcp.public_key(1));
    assert_eq!(h.checks().await[3], "ok");
}

/// Before an access token expires another one is got in the background, and no request waits.
#[tokio::test]
async fn an_access_token_is_renewed_before_it_expires() {
    let gcp = FakeGcp::start_with(Duration::from_secs(4));
    let opts = Opts::of(&gcp);
    let h = Harness::start_opts(gcp, &opts).await;
    h.gcp.revoke_token(false);
    let waited = Instant::now();
    while h.gcp.tokens_asked() < 2 {
        assert!(waited.elapsed() < Duration::from_secs(4), "no new token");
        std::thread::sleep(Duration::from_millis(50));
    }
    std::thread::sleep(Duration::from_millis(200));
    h.token().await;
    assert_eq!(h.checks().await[3], "ok");
    assert_eq!(h.gcp.tokens_asked(), 2);
}

/// The rotation the deploying guide describes: a new version is published first and signs
/// later; the old one's public key moves to a file before the version is destroyed.
#[tokio::test]
async fn a_rotation_goes_in_force_by_keys_reloads() {
    let h = Harness::start().await;
    let old_token = h.token().await;
    let (status, v) = h.checkpoint().await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(h.gcp.add_version(), 2);
    let (pk1, pk2) = (h.gcp.public_key(1), h.gcp.public_key(2));
    // A version nobody named is not in the JWKS.
    let v = h.reload_as(&Opts::of(&h.gcp)).await;
    assert_eq!(v["verifying_kids"], json!([kid(pk1)]), "{v}");

    let v = h.reload_as(&Opts::versions(&h.gcp, 1, &[2])).await;
    assert_eq!(v["verifying_kids"], json!([kid(pk1), kid(pk2)]), "{v}");
    verify_jws(&h.token().await, pk1);

    let v = h.reload_as(&Opts::versions(&h.gcp, 2, &[1])).await;
    assert_eq!(v["signing_kid"], kid(pk2), "{v}");
    assert_eq!(v["previous_signing_kid"], kid(pk1), "{v}");
    assert_eq!(v["audit_signing_kid"], kid(pk2), "{v}");
    assert_eq!(h.kids().await, [kid(pk2), kid(pk1)]);
    assert_eq!(verify_jws(&h.token().await, pk2)["kid"], kid(pk2));
    assert_eq!(h.renew(&old_token).await, StatusCode::OK);
    h.log_verifies().await;

    // Destroyed, its public key cannot be read any more: the reload says what to do.
    h.gcp.set_life(1, Life::Destroyed);
    let (status, v) = h.reload().await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(v["code"], "keys_signer_failed", "{v}");
    let detail = v["detail"].as_str().unwrap();
    assert!(
        detail.contains("previous_key_paths") && detail.ends_with("in force are unchanged"),
        "{detail}"
    );
    // Left out without the file, it would take the log's checkpoints with it.
    h.rewrite(&Opts::versions(&h.gcp, 2, &[]));
    let (status, v) = h.reload().await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(v["code"], "keys_reload_drops_audit_key", "{v}");
    let file = h.dir.path().join("version-1.pub");
    std::fs::write(&file, pem_of(pk1)).unwrap();
    let with_file = Opts {
        issuer_extra: format!("previous_key_paths = [\"{}\"]\n", file.display()),
        ..Opts::versions(&h.gcp, 2, &[])
    };
    h.reload_as(&with_file).await;
    assert_eq!(h.kids().await, [kid(pk2), kid(pk1)]);
    assert_eq!(h.renew(&old_token).await, StatusCode::OK);
    h.log_verifies().await;

    // A start on a copy of that log (the running server holds the log itself): refused without
    // the file, and with it, not.
    let copy = tempfile::tempdir().unwrap();
    rusqlite::Connection::open(h.dir.path().join("audit.sqlite"))
        .unwrap()
        .execute(
            "VACUUM INTO ?1",
            [copy.path().join("audit.sqlite").to_str().unwrap()],
        )
        .unwrap();
    let err = start_error_in(copy.path(), &Opts::versions(&h.gcp, 2, &[]));
    let list = "previous_audit_key_paths (previous_key_paths only if the tokens it signed must go on verifying)";
    for part in [&kid(pk1), "verify_versions", "[issuer.gcp_kms]", list] {
        assert!(err.contains(part), "{err}");
    }
    // Each list the refusal names is enough, though Google still has the version enabled.
    let for_the_log = Opts {
        issuer_extra: format!("previous_audit_key_paths = [\"{}\"]\n", file.display()),
        ..Opts::versions(&h.gcp, 2, &[])
    };
    for opts in [&for_the_log, &with_file] {
        let path = write_config(copy.path(), &h.admin, opts);
        attenuo_server::build(&Config::load(&path).unwrap())
            .map(drop)
            .expect("the start goes through");
    }
}

/// A reload that cannot use Google changes nothing.
#[tokio::test]
async fn a_reload_during_an_outage_changes_nothing() {
    let h = Harness::start().await;
    h.gcp.add_version();
    h.rewrite(&Opts::versions(&h.gcp, 2, &[1]));
    for mode in [
        Mode::Down,
        Mode::Refuse(403, "PERMISSION_DENIED"),
        Mode::OtherKey,
    ] {
        h.gcp.set_mode(mode);
        let (status, v) = h.reload().await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{mode:?}: {v}");
        assert_eq!(v["code"], "keys_signer_failed", "{v}");
        let detail = v["detail"].as_str().unwrap();
        assert!(detail.ends_with("in force are unchanged"), "{detail}");
        assert!(!detail.contains(MARKER), "{detail}");
    }
    h.gcp.set_mode(Mode::Normal);
    assert_eq!(h.kids().await, [kid(h.gcp.public_key(1))]);
    // The audit log met the outage too.
    std::thread::sleep(PAST_FAIL_FAST);
    verify_jws(&h.token().await, h.gcp.public_key(1));
}

/// From a key file to Google Cloud KMS and back, by keys reloads: what either signed keeps
/// verifying.
#[tokio::test]
async fn the_key_moves_from_a_file_and_back() {
    let gcp = FakeGcp::start();
    let dir = tempfile::tempdir().unwrap();
    let file_key = attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
        issuer: "https://attenuo.test".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: time::Duration::minutes(5),
    });
    let pem = dir.path().join("issuer.pem");
    std::fs::write(&pem, file_key.private_key_pem()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&pem, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let google = dir.path().join("google.pub");
    std::fs::write(&google, pem_of(gcp.public_key(1))).unwrap();
    let in_file = Opts {
        issuer_extra: format!(
            "private_key_pem_path = \"{}\"\nprevious_key_paths = [\"{}\"]\n",
            pem.display(),
            google.display()
        ),
        ..Opts::of(&gcp)
    };
    let at_google = Opts {
        issuer_extra: format!("previous_key_paths = [\"{}\"]\n", pem.display()),
        ..Opts::of(&gcp)
    };
    let h = Harness::start_in(gcp, dir, &in_file, "").await;
    let (_, ready) = h.get("/readyz").await;
    assert!(
        ready["checks"].get("signer_credentials").is_none(),
        "{ready}"
    );
    let first = h.token().await;
    assert_eq!(h.gcp.signs(), 0);

    h.reload_as(&at_google).await;
    let second = h.token().await;
    verify_jws(&second, h.gcp.public_key(1));
    assert_eq!(h.renew(&first).await, StatusCode::OK);
    assert_eq!(h.checks().await, ["ok"; 4]);
    h.settle();

    write_config_with(h.dir.path(), &h.admin, &in_file, "");
    let (status, v) = h.reload().await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["signing_kid"], file_key.key_id(), "{v}");
    let signs = h.gcp.signs();
    h.token().await;
    assert_eq!(h.gcp.signs(), signs);
    assert_eq!(h.renew(&second).await, StatusCode::OK);
    h.log_verifies().await;
    // The access token went with its signer.
    let (_, ready) = h.get("/readyz").await;
    assert!(
        ready["checks"].get("signer_credentials").is_none(),
        "{ready}"
    );
}

/// A lease is revoked while Google is down, also at the bound of unsigned entries.
#[tokio::test]
async fn revocation_works_during_an_outage() {
    let h = Harness::start().await;
    let mut tokens = Vec::new();
    for _ in 0..6 {
        tokens.push(h.token().await);
    }
    h.settle();
    h.gcp.set_mode(Mode::Down);
    for token in &tokens {
        let keys = h.state.tenants().default_tenant().keys();
        let now = time::OffsetDateTime::now_utc();
        let lease = keys.verifier.verify(token, now).unwrap().chain.hops[0]
            .lease
            .0
            .clone();
        let started = Instant::now();
        let (status, v) = h
            .post(&format!("/admin/leases/{lease}/revoke"), json!({}))
            .await;
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(status, StatusCode::OK, "{v}");
        assert_eq!(v["revoked"], 1, "{v}");
        assert_ne!(h.renew(token).await, StatusCode::OK, "the lease is revoked");
    }
    h.gcp.set_mode(Mode::Normal);
    std::thread::sleep(PAST_FAIL_FAST);
    h.token().await;
    h.log_verifies().await;
}

/// Google refuses a message for its size: the caller is told to ask for less, and the next
/// token is signed at once.
#[tokio::test]
async fn a_message_google_refuses_for_its_size_is_the_callers_to_change() {
    let h = Harness::start().await;
    h.token().await;
    h.settle();
    let long: Vec<String> = (0..200).map(|i| format!("github:tool_{i}")).collect();
    for (code, word) in [(400, "INVALID_ARGUMENT"), (413, "")] {
        let failed = h.metric("bad_response");
        h.gcp.set_mode(Mode::RefuseLonger(2_000, code, word));
        let resp = h.mint_response(&long).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let v: Value = resp.json().await.unwrap();
        assert_eq!(v["code"], "signer_message_too_large", "{v}");
        assert_eq!(h.metric("bad_response"), failed);
        // No window opened.
        h.token().await;
    }
    // One no longer than those Google signed is refused for something else.
    h.settle();
    h.gcp.set_mode(Mode::Refuse(400, "INVALID_ARGUMENT"));
    assert_signer_unavailable(h.mint().await);
}

/// Google does not say that a message is too long: an `INVALID_ARGUMENT` for one that is longer
/// than all it signed is taken for that. After a start it has signed the self-test only, so the
/// same refusal of the same request is the caller's to change before the first token, and a
/// failure of the signer after it.
#[tokio::test]
async fn an_invalid_message_is_too_long_until_a_longer_one_was_signed() {
    let h = Harness::start().await;
    let refuse = Mode::Refuse(400, "INVALID_ARGUMENT");
    let counted = |h: &Harness| (h.metric("message_too_large"), h.metric("bad_response"));

    h.gcp.set_mode(refuse);
    let (status, v) = h.mint().await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["code"], "signer_message_too_large", "{v}");
    assert_eq!(counted(&h), (1, 0));

    // No window opened, so a token is signed at once.
    h.gcp.set_mode(Mode::Normal);
    h.token().await;
    h.settle();
    h.gcp.set_mode(refuse);
    assert_signer_unavailable(h.mint().await);
    assert_eq!(counted(&h), (1, 1));
}

fn start_error_in(dir: &Path, opts: &Opts) -> String {
    capture_logs();
    let cfg = Config::load(&write_config(dir, &random_token(), opts)).unwrap();
    match attenuo_server::build(&cfg) {
        Ok(_) => panic!("the server started"),
        Err(e) => format!("{e:#}"),
    }
}

fn start_error(opts: &Opts) -> String {
    start_error_in(tempfile::tempdir().unwrap().path(), opts)
}

/// What the config says is refused before anything is asked of anyone.
#[test]
fn a_section_that_cannot_work_is_refused_before_anything_is_sent() {
    let gcp = FakeGcp::start();
    let ok = Opts::of(&gcp);
    let with = |change: &dyn Fn(&mut Opts)| {
        let mut o = ok.clone();
        change(&mut o);
        start_error(&o)
    };
    for (err, says) in [
        (
            with(&|o| o.token_signing = "delegated"),
            "token_signing = \"delegated\" is not accepted yet",
        ),
        (
            with(&|o| o.key += "/cryptoKeyVersions/1"),
            "without a version",
        ),
        (with(&|o| o.key_version = 0), "key_version starts at 1"),
        (
            with(&|o| o.verify_versions = vec![1]),
            "lists 1, which is key_version",
        ),
        (with(&|o| o.verify_versions = vec![2, 2]), "lists 2 twice"),
        (
            with(&|o| o.verify_versions = (2..19).collect()),
            "more than 16",
        ),
        // The key is required, so nothing about leaving it out.
        (
            with(&|o| o.rate = 4),
            "max_signatures_per_second is 4; it must be at least 5. Two a second",
        ),
        (
            with(&|o| (o.timeout_ms, o.max_attempts) = (1000, 3)),
            "more than 2500 ms",
        ),
        (
            with(&|o| o.endpoint = "https://kms.example".into()),
            "googleapis.com",
        ),
        (
            with(&|o| o.endpoint = "https://cloudkms.googleapis.com.example".into()),
            "googleapis.com",
        ),
        (
            with(&|o| o.endpoint = "http://cloudkms.googleapis.com".into()),
            "endpoint",
        ),
        (
            with(&|o| o.endpoint = "http://192.0.2.1:80".into()),
            "endpoint",
        ),
        (with(&|o| o.endpoint += "/v1"), "no path"),
        (
            with(&|o| o.issuer_extra = "private_key_pem_path = \"issuer.pem\"\n".into()),
            "both private_key_pem_path and [issuer.gcp_kms]",
        ),
        (
            with(&|o| {
                o.extra = "\n[issuer.vault]\naddress = \"http://127.0.0.1:1\"\nkey = \"k\"\n\
                           token_path = \"t\"\nkey_version = 1\nexpected_kids = []\n"
                    .into();
            }),
            "both [issuer.vault] and [issuer.gcp_kms]",
        ),
        (
            with(&|o| o.tail = "[tenancy]\nenabled = true\ndirectory = \"tenants\"\n".into()),
            "[tenancy] enabled = true",
        ),
    ] {
        assert!(err.contains(says), "{says:?} is not in {err}");
    }
    assert_eq!((gcp.tokens_asked(), gcp.reads(), gcp.signs()), (0, 0, 0));
}

/// What Google answers at a start is held to the config and to what was asked.
#[test]
fn a_start_refuses_a_key_it_cannot_trust() {
    let gcp = FakeGcp::start();
    let ok = Opts::of(&gcp);
    let pk1 = gcp.public_key(1);
    // No pins: the kid to check is named.
    let err = start_error(&Opts {
        kids: vec![],
        ..ok.clone()
    });
    assert!(
        err.contains("expected_kids is empty") && err.contains(&kid(pk1)),
        "{err}"
    );
    // The pin of another key.
    gcp.add_version();
    let other = vec![kid(gcp.public_key(2))];
    let err = start_error(&Opts {
        kids: other,
        ..ok.clone()
    });
    assert!(
        err.contains("not trusted to sign") && err.contains(&kid(pk1)),
        "{err}"
    );
    // A version to verify with that nobody pinned.
    let err = start_error(&Opts {
        verify_versions: vec![2],
        ..ok.clone()
    });
    assert!(
        err.contains("verify_versions") && err.contains(&kid(gcp.public_key(2))),
        "{err}"
    );
    // A version that is not there, disabled, or destroyed.
    let err = start_error(&Opts {
        key_version: 7,
        ..ok.clone()
    });
    assert!(err.contains("HTTP 404 NOT_FOUND"), "{err}");
    for life in [Life::Disabled, Life::Destroyed] {
        gcp.set_life(1, life);
        let err = start_error(&ok);
        assert!(
            err.contains("FAILED_PRECONDITION") && err.contains("enabled"),
            "{err}"
        );
    }
    gcp.set_life(1, Life::Enabled);
    // Another key: Google does not say whether there is one.
    let err = start_error(&Opts {
        key: format!("{}-2", ok.key),
        ..ok.clone()
    });
    assert!(
        err.contains("cloudkms.cryptoKeyVersions.useToSign"),
        "{err}"
    );

    // Members of the answer.
    let spki = |prefix: &str, raw: [u8; 32]| {
        json!(pem_of_der(
            &[&hex::decode(prefix).unwrap()[..], &raw].concat()
        ))
    };
    let x25519 = spki("302a300506032b656e032100", pk1);
    let longer = spki("302b300506032b6570032200", pk1);
    let mut identity = [0u8; 32];
    identity[0] = 1;
    for (member, value, says) in [
        (
            "algorithm",
            json!("EC_SIGN_P256_SHA256"),
            "`EC_SIGN_P256_SHA256`",
        ),
        ("algorithm", json!("ed25519 with words"), "`another one`"),
        ("algorithm", Value::Null, "algorithm"),
        (
            "name",
            json!(format!("{}/cryptoKeyVersions/2", ok.key)),
            "another key version",
        ),
        ("name", Value::Null, "another key version"),
        ("pem", x25519, "SubjectPublicKeyInfo"),
        ("pem", longer, "SubjectPublicKeyInfo"),
        ("pem", json!("no key"), "SubjectPublicKeyInfo"),
        ("pem", json!(pem_of(identity)), "small order"),
        ("pem", Value::Null, "no pem"),
        ("pemCrc32c", json!("1"), "damaged"),
        ("pemCrc32c", Value::Null, "no pemCrc32c"),
    ] {
        gcp.show(1, member, value.clone());
        let err = start_error(&ok);
        assert!(err.contains(says), "{member} {value}: {err}");
        gcp.show_all(1);
    }

    // The protection level is taken as it is, unless one is asked for.
    let pinned = |level: &str| Opts {
        extra: format!("protection_level = \"{level}\"\n"),
        ..ok.clone()
    };
    let err = start_error(&pinned("HSM"));
    assert!(
        err.contains("SOFTWARE") && err.contains("software only"),
        "{err}"
    );
    gcp.show(1, "protectionLevel", json!("HSM"));
    let err = start_error(&pinned("SOFTWARE"));
    assert!(err.contains("protection level is HSM"), "{err}");
    gcp.show(1, "protectionLevel", json!("SOMETHING_NEW"));
    let err = start_error(&pinned("SOFTWARE"));
    assert!(err.contains("not one attenuo knows"), "{err}");
    gcp.show_all(1);

    // Signatures at the start that do not verify, and ones that differ for one message.
    gcp.set_mode(Mode::OtherKey);
    let err = start_error(&ok);
    assert!(err.contains("self-test"), "{err}");
    gcp.set_mode(Mode::Normal);
    gcp.hedge(1);
    let err = start_error(&Opts::of(&gcp));
    assert!(err.contains("self-test"), "{err}");
}

/// What a start says when there is no access token, or no Google.
#[test]
fn a_start_says_who_did_not_answer() {
    let gcp = FakeGcp::start();
    let ok = Opts::of(&gcp);
    gcp.metadata_down(true);
    let err = start_error(&ok);
    assert!(
        err.contains("the metadata server") && !err.contains(MARKER),
        "{err}"
    );
    assert_eq!(gcp.reads(), 0);
    gcp.metadata_down(false);
    gcp.set_mode(Mode::Down);
    let err = start_error(&ok);
    assert!(err.contains("reading the public keys of"), "{err}");
    gcp.set_mode(Mode::Redirect);
    let err = start_error(&ok);
    assert!(err.contains("307") && !err.contains(MARKER), "{err}");
    assert_eq!(gcp.followed(), 0);
    gcp.set_mode(Mode::Normal);
    // Google takes no token this metadata server gives.
    gcp.revoke_token(true);
    let err = start_error(&ok);
    assert!(err.contains("does not take the access token"), "{err}");
    assert!(!err.contains(&gcp.token()), "{err}");
}

static LOGS: Mutex<Vec<u8>> = Mutex::new(Vec::new());

struct Logs;

impl std::io::Write for Logs {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        LOGS.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Keep every log line of the process, at every level and of every thread. Called before the
/// first server starts, whichever test that is.
fn capture_logs() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(|| Logs)
            .init();
    });
}

fn logs() -> String {
    String::from_utf8_lossy(&LOGS.lock().unwrap()).into_owned()
}

/// The access token is in no log line at any level, no answer, no audit record, no metric and no
/// `Debug`, and neither is the text of Google's answers.
#[tokio::test]
async fn no_access_token_and_no_answer_reaches_an_output() {
    let h = Harness::start().await;
    let mut tokens = vec![h.gcp.token()];
    let mut shown = String::new();
    h.token().await;
    std::thread::sleep(PAST_REFRESH);
    tokens.push(h.gcp.revoke_token(false));
    h.token().await;
    std::thread::sleep(PAST_REFRESH);
    tokens.push(h.gcp.revoke_token(true));
    shown += &h.mint().await.1.to_string();
    tokens.push(h.gcp.revoke_token(false));
    for mode in [
        Mode::Refuse(403, "PERMISSION_DENIED"),
        Mode::Refuse(500, MARKER),
        Mode::Redirect,
        Mode::OtherKey,
        Mode::Down,
    ] {
        std::thread::sleep(PAST_FAIL_FAST);
        h.gcp.set_mode(mode);
        shown += &h.mint().await.1.to_string();
        shown += &h.reload().await.1.to_string();
    }
    h.gcp.set_mode(Mode::Normal);
    std::thread::sleep(PAST_FAIL_FAST);
    h.token().await;
    h.settle();
    shown += &h.get("/readyz").await.1.to_string();
    shown += &h.state.metrics.render();
    shown += &format!("{:?}", h.state.tenants().default_tenant().keys().issuer);
    let db = std::fs::read(h.dir.path().join("audit.sqlite")).unwrap();
    shown += &String::from_utf8_lossy(&db);
    let logs = logs();
    for line in [
        "Google refused the access token; asking again with a new one",
        "a signature failed; failing fast",
        "Google Cloud KMS signs again",
        "read a public key",
    ] {
        assert!(logs.contains(line), "no log line with {line:?}");
    }
    for secret in tokens.iter().map(String::as_str).chain([MARKER]) {
        assert!(!logs.contains(secret), "a log line holds {secret:?}");
        assert!(!shown.contains(secret), "an output holds {secret:?}");
    }
}
