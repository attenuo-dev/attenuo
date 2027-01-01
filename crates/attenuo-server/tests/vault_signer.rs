//! `[issuer.vault]` (ADR-0035): the issuer key held by Vault's Transit engine, against a fake
//! Vault over real HTTP (`fake_vault`). Tokens, approval tokens and audit checkpoints are
//! signed by the Vault key and verify with the published JWKS. Only the versions whose `kid`
//! `expected_kids` lists are trusted, and the signing version's must be; a point of small
//! order is refused at load. Every signature Vault returns is checked before it is used
//! (another key's signature, a flipped bit, another version's prefix are refused). Vault
//! down, slow, redirecting or refusing the token mints nothing and answers
//! `503 signer_unavailable`; after a failure the signer fails fast and then probes; the server
//! recovers when Vault does; a retry covers one failed request; a renewed token file is read
//! again; a lease revocation works while Vault is down at the bound of unsigned entries; a
//! rotation in Vault goes in force by pinning and reloading; a reload puts a new CA file in
//! force; a reload that cannot use Vault changes nothing; and startup refuses every
//! combination it cannot serve. No key, token or credential is written in this file: each is made when the
//! test runs.

mod common;
mod fake_vault;

use attenuo_audit::ApprovalStore;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use attenuo_proxy::testing::{spawn_router, Spawned};
use attenuo_server::{AppState, Config};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use reqwest::StatusCode;
use serde_json::{json, Value};

use fake_vault::{Asks, FakeVault, Mode};

const MOUNT: &str = "transit";
const KEY: &str = "attenuo-issuer";

/// A little more than the signer's fail-fast window, after which one request is a probe.
const PAST_FAIL_FAST: Duration = Duration::from_millis(2_150);

/// Write `content` to `path` with mode 0600, as a secret file must be.
fn write_secret(path: &Path, content: &str) {
    std::fs::write(path, content).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

/// What a config file for these tests varies.
struct Opts<'a> {
    address: String,
    /// `key_version`, as TOML (`1`, `"latest"`).
    key_version: &'a str,
    /// `expected_kids`.
    kids: Vec<String>,
    /// More keys of `[issuer.vault]`.
    vault_extra: &'a str,
    /// More keys of `[issuer]`, before `[issuer.vault]`.
    issuer_extra: &'a str,
    /// `timeout_ms` and `max_attempts` of `[issuer.vault]`.
    timeout_ms: u64,
    max_attempts: u32,
    /// `[audit] checkpoint_every`.
    checkpoint_every: u64,
    /// More of the config file, after `[audit]` and its keys (a `[audit.retention]`, a
    /// `[policy]`).
    tail: &'a str,
    /// More of the config file, at its end (`[[admin.operators]]`, `[[agents]]`).
    end: &'a str,
}

impl<'a> Opts<'a> {
    /// Version 1 of `vault` signs and is the only one pinned.
    fn of(vault: &FakeVault) -> Self {
        Opts {
            address: vault.address(),
            key_version: "1",
            kids: vec![kid(vault.public_key(1))],
            vault_extra: "",
            issuer_extra: "",
            timeout_ms: 300,
            max_attempts: 2,
            checkpoint_every: 2,
            tail: "",
            end: "",
        }
    }
}

/// Write `<dir>/attenuo.toml`: an `[issuer.vault]` with the token in `<dir>/vault-token`,
/// a 300 ms timeout and two attempts, a file audit log with a checkpoint every 2 entries, an
/// admin token and the dev root mint (each but the last two as `o` says).
fn write_config(dir: &Path, admin: &str, o: &Opts) -> PathBuf {
    let path = dir.join("attenuo.toml");
    let tmp = dir.join("attenuo.toml.tmp");
    std::fs::write(
        &tmp,
        format!(
            "[issuer]\nissuer = \"https://attenuo.test\"\n{}\n\
             [issuer.vault]\naddress = \"{}\"\nkey = \"{KEY}\"\ntoken_path = \"{}\"\n\
             key_version = {}\nexpected_kids = {}\n\
             timeout_ms = {}\nmax_attempts = {}\n{}\n\
             [audit]\nsqlite_path = \"{}\"\ncheckpoint_every = {}\n\n{}\n\
             [admin]\ntoken = \"{admin}\"\n\n\
             [dev]\nallow_root_mint = true\n\n{}",
            o.issuer_extra,
            o.address,
            dir.join("vault-token").display(),
            o.key_version,
            serde_json::to_string(&o.kids).unwrap(),
            o.timeout_ms,
            o.max_attempts,
            o.vault_extra,
            dir.join("audit.sqlite").display(),
            o.checkpoint_every,
            o.tail,
            o.end,
        ),
    )
    .unwrap();
    std::fs::rename(&tmp, &path).unwrap();
    path
}

struct Harness {
    vault: FakeVault,
    dir: tempfile::TempDir,
    admin: String,
    server: Spawned,
    state: Arc<AppState>,
    client: reqwest::Client,
}

impl Harness {
    async fn start() -> Self {
        let vault = FakeVault::start(MOUNT, KEY);
        let opts = Opts::of(&vault);
        Self::start_opts(vault, &opts).await
    }

    /// A server for `vault` with version 1 pinned and signing, and the extra keys.
    async fn start_with(vault: FakeVault, vault_extra: &str, issuer_extra: &str) -> Self {
        let opts = Opts {
            vault_extra,
            issuer_extra,
            ..Opts::of(&vault)
        };
        Self::start_opts(vault, &opts).await
    }

    async fn start_opts(vault: FakeVault, opts: &Opts<'_>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let admin = fake_vault::random_token();
        write_secret(
            &dir.path().join("vault-token"),
            &format!("{}\n", vault.token()),
        );
        let path = write_config(dir.path(), &admin, opts);
        let cfg = Config::load(&path).unwrap();
        let (router, state) = attenuo_server::build(&cfg).unwrap();
        Self {
            vault,
            dir,
            admin,
            server: spawn_router(router).await.unwrap(),
            state,
            client: reqwest::Client::new(),
        }
    }

    /// Write the config again with `key_version` and `kids` (what a reload then reads).
    fn rewrite(&self, key_version: &str, kids: Vec<String>, vault_extra: &str) {
        write_config(
            self.dir.path(),
            &self.admin,
            &Opts {
                key_version,
                kids,
                vault_extra,
                ..Opts::of(&self.vault)
            },
        );
    }

    fn url(&self, path: &str) -> String {
        self.server.url(path)
    }

    /// `POST /admin/root-token`: the status and the body.
    async fn mint(&self) -> (StatusCode, Value) {
        let resp = self.mint_response().await;
        let status = resp.status();
        (status, resp.json().await.unwrap_or(Value::Null))
    }

    async fn mint_response(&self) -> reqwest::Response {
        self.client
            .post(self.url("/admin/root-token"))
            .bearer_auth(&self.admin)
            .json(&json!({"subject": "alice", "issuer": "https://idp.test",
                          "agent": "planner", "capabilities": ["github:*"]}))
            .send()
            .await
            .unwrap()
    }

    async fn token(&self) -> String {
        let (status, v) = self.mint().await;
        assert_eq!(status, StatusCode::OK, "{v}");
        v["access_token"].as_str().unwrap().to_owned()
    }

    async fn get(&self, path: &str) -> (StatusCode, Value) {
        self.get_as(path, &self.admin).await
    }

    async fn get_as(&self, path: &str, bearer: &str) -> (StatusCode, Value) {
        let resp = self
            .client
            .get(self.url(path))
            .bearer_auth(bearer)
            .send()
            .await
            .unwrap();
        let status = resp.status();
        (status, resp.json().await.unwrap_or(Value::Null))
    }

    async fn post(&self, path: &str, body: Value) -> (StatusCode, Value) {
        let resp = self
            .client
            .post(self.url(path))
            .bearer_auth(&self.admin)
            .json(&body)
            .send()
            .await
            .unwrap();
        let status = resp.status();
        (status, resp.json().await.unwrap_or(Value::Null))
    }

    async fn jwks(&self) -> Value {
        self.client
            .get(self.url("/.well-known/jwks.json"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
    }

    async fn reload(&self) -> (StatusCode, Value) {
        self.post("/admin/keys/reload", json!({})).await
    }

    async fn renew(&self, token: &str) -> StatusCode {
        self.client
            .post(self.url("/token/renew"))
            .bearer_auth(token)
            .send()
            .await
            .unwrap()
            .status()
    }

    fn metric_line(&self, prefix: &str) -> u64 {
        let text = self.state.metrics.render();
        text.lines()
            .find_map(|l| l.strip_prefix(prefix))
            .unwrap_or_else(|| panic!("no {prefix} in the metrics"))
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

    /// Signatures of `class` that `max_signatures_per_second` held back.
    fn held_back(&self, class: &str) -> u64 {
        self.metric_line(&format!(
            "attenuo_signer_rate_limited_total{{class=\"{class}\"}} "
        ))
    }

    fn signs(&self) -> usize {
        self.vault.signs.load(Ordering::SeqCst)
    }
}

/// The `kid` of a raw Ed25519 public key, as the server computes it.
fn kid(raw: [u8; 32]) -> String {
    attenuo_token::Issuer::public_key_id(raw)
}

/// Check the JWS signature of `token` against `raw` (the Vault version's public key), and
/// return its header.
fn verify_jws(token: &str, raw: [u8; 32]) -> Value {
    let (input, sig) = token.rsplit_once('.').unwrap();
    let sig = URL_SAFE_NO_PAD.decode(sig).unwrap();
    aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ED25519, raw)
        .verify(input.as_bytes(), &sig)
        .expect("the token is signed by this Vault key version");
    let header = input.split('.').next().unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).unwrap()).unwrap()
}

/// The `kid`s of a JWKS, in order.
fn kids(jwks: &Value) -> Vec<String> {
    jwks["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["kid"].as_str().unwrap().to_owned())
        .collect()
}

fn assert_signer_unavailable(status: StatusCode, v: &Value) {
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert_eq!(v["error"], "temporarily_unavailable", "{v}");
    assert_eq!(v["code"], "signer_unavailable", "{v}");
    assert!(v.get("access_token").is_none(), "{v}");
}

#[tokio::test]
async fn tokens_and_checkpoints_are_signed_by_the_vault_key() {
    let h = Harness::start().await;
    let v1 = h.vault.public_key(1);
    // The JWKS publishes the Vault key, with the kid of a file key holding the same key.
    let jwks = h.jwks().await;
    assert_eq!(kids(&jwks), [kid(v1)]);
    assert_eq!(jwks["keys"][0]["x"], URL_SAFE_NO_PAD.encode(v1));
    // Self-test (two signatures) and the secret material (one) at startup.
    assert_eq!(h.signs(), 3);
    assert_eq!(h.metric("ok"), 3);

    let token = h.token().await;
    let header = verify_jws(&token, v1);
    assert_eq!(header["kid"], kid(v1));
    assert_eq!(header["alg"], "EdDSA");
    // The server's own verifier takes it: renewal checks the token.
    assert_eq!(h.renew(&token).await, StatusCode::OK);
    // ou_sig and the JWS, and the checkpoints the audit records reached: every signature
    // Vault made was counted, and each one verified. Checkpoints are signed after the
    // commit, on the signer's thread: wait for them, so that both counts are read at rest.
    h.state.unscoped_audit().settle_checkpoints().unwrap();
    let made = h.signs();
    assert!(made >= 5, "{made}");
    assert_eq!(h.metric("ok"), u64::try_from(made).unwrap());

    // An audit checkpoint signed by the Vault key, and the log verifies with the JWKS.
    let (status, cp) = h.get("/admin/audit/checkpoint").await;
    assert_eq!(status, StatusCode::OK, "{cp}");
    assert_eq!(cp["kid"], kid(v1), "{cp}");
    let cp: attenuo_audit::Checkpoint = serde_json::from_value(cp).unwrap();
    assert!(attenuo_token::verify_detached(
        &v1,
        attenuo_audit::CHECKPOINT_CONTEXT,
        &cp.signing_payload(),
        &cp.signature
    ));
    let (status, report) = h.get("/admin/audit/verify").await;
    assert_eq!(status, StatusCode::OK, "{report}");
    assert_eq!(report["ok"], true, "{report}");
    // `/readyz` shows the signer.
    let (_, ready) = h.get("/readyz").await;
    assert_eq!(ready["checks"]["signer"], "ok", "{ready}");
    // Every request carried `X-Vault-Request` (the fake answers 412 without it).
    assert_eq!(h.vault.missing_request_header(), 0);
    // No private key anywhere in the directory: only the token file, the config and the log.
    for entry in std::fs::read_dir(h.dir.path()).unwrap() {
        let text = std::fs::read(entry.unwrap().path()).unwrap();
        assert!(!String::from_utf8_lossy(&text).contains("PRIVATE KEY"));
    }
}

#[tokio::test]
async fn vault_down_mints_nothing_fails_fast_and_the_server_recovers() {
    let h = Harness::start().await;
    h.vault.set_mode(Mode::Down);
    let (status, v) = h.mint().await;
    assert_signer_unavailable(status, &v);
    // The detail names no token or address.
    let detail = v["detail"].as_str().unwrap();
    assert!(
        !detail.contains(&h.vault.token()) && !detail.contains("127.0.0.1"),
        "{detail}"
    );
    assert_eq!(h.metric("unavailable"), 1);
    let (_, ready) = h.get("/readyz").await;
    assert_eq!(ready["checks"]["signer"], "failing", "{ready}");
    assert_eq!(ready["checks"]["signer_token"], "failing", "{ready}");

    // Within the window: refused at once, without asking Vault.
    let (signs, fast) = (h.signs(), h.fail_fast());
    let started = Instant::now();
    let (status, v) = h.mint().await;
    assert_signer_unavailable(status, &v);
    assert_eq!(h.signs(), signs);
    assert_eq!(h.fail_fast(), fast + 1);
    // A checkpoint cannot be signed either: the audit path refuses too. It has a window of its
    // own, so the first one asks Vault (two attempts), and the next one does not.
    for _ in 0..2 {
        let (status, v) = h.get("/admin/audit/checkpoint").await;
        assert_signer_unavailable(status, &v);
    }
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(h.signs(), signs + 2);
    assert_eq!(h.fail_fast(), fast + 2);

    // After the window, one probe asks Vault, still failing; the window opens again.
    std::thread::sleep(PAST_FAIL_FAST);
    h.vault.set_mode(Mode::Status(503));
    let (status, v) = h.mint().await;
    assert_signer_unavailable(status, &v);
    assert_eq!(h.signs(), signs + 4, "one probe, two attempts");
    let (status, _) = h.mint().await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(h.signs(), signs + 4);

    // Vault answers again: the next probe succeeds and the window closes.
    h.vault.set_mode(Mode::Normal);
    std::thread::sleep(PAST_FAIL_FAST);
    let token = h.token().await;
    verify_jws(&token, h.vault.public_key(1));
    h.token().await;
    let (_, ready) = h.get("/readyz").await;
    assert_eq!(ready["checks"]["signer_token"], "ok", "{ready}");
    let (status, v) = h.get("/admin/audit/checkpoint").await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let (_, ready) = h.get("/readyz").await;
    assert_eq!(ready["checks"]["signer"], "ok", "{ready}");
}

/// The statuses of a node that cannot serve a request yet, each with words of the hint that
/// says what it means.
const NOT_YET: [(u16, &str); 3] = [
    (412, "does not yet have the data"),
    (472, "disaster recovery secondary"),
    (473, "performance standby"),
];

/// One answer of 412, 472 or 473 is asked again, and the signature succeeds.
#[tokio::test]
async fn a_node_that_cannot_serve_yet_is_asked_again() {
    // No checkpoint in the background, so that the counts are of the tokens alone.
    let vault = FakeVault::start(MOUNT, KEY);
    let opts = Opts {
        checkpoint_every: 0,
        ..Opts::of(&vault)
    };
    let h = Harness::start_opts(vault, &opts).await;
    for (status, _) in NOT_YET {
        let signs = h.signs();
        h.vault.set_mode(Mode::FailSigns(1, status));
        let token = h.token().await;
        verify_jws(&token, h.vault.public_key(1));
        // The refused one, then both signatures of a root token.
        assert_eq!(h.signs(), signs + 3, "{status}");
    }
    assert_eq!(h.fail_fast(), 0);
    assert_eq!(h.metric("unavailable"), 0);
}

/// A node that goes on answering so: `503 signer_unavailable` after every attempt, and the
/// fail-fast window opens and closes as for a Vault that is down.
#[tokio::test]
async fn a_node_that_never_serves_refuses_and_opens_the_window() {
    let vault = FakeVault::start(MOUNT, KEY);
    let opts = Opts {
        checkpoint_every: 0,
        ..Opts::of(&vault)
    };
    let h = Harness::start_opts(vault, &opts).await;
    for (i, (status, _)) in (0..).zip(NOT_YET) {
        h.vault.set_mode(Mode::Status(status));
        let (signs, fast) = (h.signs(), h.fail_fast());
        let (code, v) = h.mint().await;
        assert_signer_unavailable(code, &v);
        assert_eq!(h.signs(), signs + 2, "{status}: two attempts");
        assert_eq!(h.metric("unavailable"), i + 1, "{status}");
        assert_eq!(h.metric("bad_response"), 0, "{status}");
        let (code, v) = h.mint().await;
        assert_signer_unavailable(code, &v);
        assert_eq!(h.signs(), signs + 2, "{status}: not asked in the window");
        assert_eq!(h.fail_fast(), fast + 1, "{status}");

        h.vault.set_mode(Mode::Normal);
        std::thread::sleep(PAST_FAIL_FAST);
        h.token().await;
        h.token().await;
        let (_, ready) = h.get("/readyz").await;
        assert_eq!(ready["checks"]["signer_token"], "ok", "{status}: {ready}");
    }
}

/// A start against such a node reads the key `max_attempts` times and then fails, with the
/// status and what it means.
#[tokio::test]
async fn a_start_against_a_node_that_cannot_serve_names_the_status() {
    for (status, means) in NOT_YET {
        let vault = FakeVault::start(MOUNT, KEY);
        let dir = tempfile::tempdir().unwrap();
        write_secret(
            &dir.path().join("vault-token"),
            &format!("{}\n", vault.token()),
        );
        let admin = fake_vault::random_token();
        let path = write_config(dir.path(), &admin, &Opts::of(&vault));
        let cfg = Config::load(&path).unwrap();
        vault.set_mode(Mode::Status(status));
        let e = attenuo_server::build(&cfg).map(drop).unwrap_err();
        let text = format!("{e:#}");
        assert!(text.contains(&format!("HTTP {status}")), "{text}");
        assert!(text.contains(means), "{text}");
        assert!(!text.contains(&vault.token()), "{text}");
        assert_eq!(vault.reads.load(Ordering::SeqCst), 2, "{status}");
    }
}

/// The three `/readyz` checks of the signer: `signer`, `signer_audit`, `signer_token`.
async fn signer_checks(h: &Harness) -> [String; 3] {
    let (status, v) = h.get("/readyz").await;
    assert_eq!(
        status,
        StatusCode::OK,
        "a failing signer is not unready: {v}"
    );
    ["signer", "signer_audit", "signer_token"]
        .map(|c| v["checks"][c].as_str().unwrap_or("none").to_owned())
}

/// While Vault refuses to sign tokens the audit log goes on being signed, on demand and by its
/// own thread, and while it refuses to sign the audit log tokens go on being signed.
#[tokio::test]
async fn an_outage_of_one_class_leaves_the_other_signing() {
    let vault = FakeVault::start(MOUNT, KEY);
    let opts = Opts {
        checkpoint_every: 8,
        ..Opts::of(&vault)
    };
    let h = Harness::start_opts(vault, &opts).await;
    let audit = h.state.unscoped_audit().clone();
    h.vault.set_mode(Mode::FailOnly(Asks::Tokens, 503));
    let (status, v) = h.mint().await;
    assert_signer_unavailable(status, &v);
    // Tokens fail fast now, and every boundary of the log (every 8 records) is still signed.
    for i in 0..10 {
        let (status, _) = h.mint().await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        attenuo_audit::AuditSink::append(audit.as_ref(), old_record(i, 1)).unwrap();
        audit.settle_checkpoints().unwrap();
    }
    assert!(!checkpoint_seqs(&h).await.is_empty());
    let (status, v) = h.get("/admin/audit/checkpoint").await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(signer_checks(&h).await, ["failing", "ok", "failing"]);

    // The reverse, for as long as the log is below its bound of unsigned records. The next
    // token is the probe of the token window.
    h.vault.set_mode(Mode::FailOnly(Asks::Audit, 503));
    std::thread::sleep(PAST_FAIL_FAST);
    h.token().await;
    let (status, v) = h.get("/admin/audit/checkpoint").await;
    assert_signer_unavailable(status, &v);
    let fast = h.fail_fast();
    let (status, v) = h.get("/admin/audit/checkpoint").await;
    assert_signer_unavailable(status, &v);
    assert!(h.fail_fast() > fast, "the audit window is open");
    for _ in 0..3 {
        verify_jws(&h.token().await, h.vault.public_key(1));
    }
    assert_eq!(signer_checks(&h).await, ["failing", "failing", "ok"]);

    h.vault.set_mode(Mode::Normal);
    std::thread::sleep(PAST_FAIL_FAST);
    let (status, v) = h.get("/admin/audit/checkpoint").await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(signer_checks(&h).await, ["ok", "ok", "ok"]);
}

/// Vault's `429` (a quota) is `throttled`: asked once, not again until the probe, only for the
/// class that met it, and answered as `503` with `Retry-After`.
#[tokio::test]
async fn a_vault_that_is_asked_too_often_is_not_asked_again() {
    let h = Harness::start().await;
    h.state.unscoped_audit().settle_checkpoints().unwrap();
    h.vault.set_mode(Mode::FailOnly(Asks::Tokens, 429));
    let signs = h.signs();
    let resp = h.mint_response().await;
    assert_eq!(resp.headers()["retry-after"], "1");
    let status = resp.status();
    assert_signer_unavailable(status, &resp.json().await.unwrap());
    assert_eq!(h.signs(), signs + 1, "a 429 was tried again");
    assert_eq!((h.metric("throttled"), h.metric("unavailable")), (1, 0));
    let (status, v) = h.mint().await;
    assert_signer_unavailable(status, &v);
    assert_eq!(h.signs(), signs + 1);
    let (status, v) = h.get("/admin/audit/checkpoint").await;
    assert_eq!(status, StatusCode::OK, "{v}");
    // The probe closes the window.
    h.vault.set_mode(Mode::Normal);
    std::thread::sleep(PAST_FAIL_FAST);
    h.token().await;
    h.token().await;
    assert_eq!(h.held_back("token"), 0, "no limit is set");
}

/// With `max_signatures_per_second`, more mints than it allows are refused at once with
/// `Retry-After`, no window opens, and the audit log is still signed.
#[tokio::test]
async fn the_limit_holds_tokens_back_and_leaves_the_audit_log_its_part() {
    let vault = FakeVault::start(MOUNT, KEY);
    let started = Instant::now();
    let h = Harness::start_with(vault, "max_signatures_per_second = 5\n", "").await;
    let mut refused = 0;
    for _ in 0..40 {
        let resp = h.mint_response().await;
        if resp.status() == StatusCode::OK {
            continue;
        }
        refused += 1;
        assert_eq!(resp.headers()["retry-after"], "1");
        let status = resp.status();
        assert_signer_unavailable(status, &resp.json().await.unwrap());
    }
    assert!(refused > 0);
    assert_eq!(h.held_back("token"), refused);
    let (status, v) = h.get("/admin/audit/checkpoint").await;
    assert_eq!(status, StatusCode::OK, "{v}");
    // At most a full bucket and what came in since, whoever asked.
    let most = 5.0 * (1.0 + started.elapsed().as_secs_f64());
    assert!((h.signs() as f64) <= most, "{} > {most}", h.signs());
    // Vault failed nothing, so no window is open and the signer is not failing.
    assert_eq!(h.fail_fast(), 0);
    assert_eq!((h.metric("throttled"), h.metric("unavailable")), (0, 0));
    assert_eq!(signer_checks(&h).await, ["ok", "ok", "ok"]);
    std::thread::sleep(Duration::from_millis(1_100));
    h.token().await;
}

/// A keys reload puts `max_signatures_per_second` in force, and takes it away again.
#[tokio::test]
async fn a_keys_reload_changes_the_limit() {
    let h = Harness::start().await;
    let kids = vec![kid(h.vault.public_key(1))];
    let burst = || async {
        let before = h.held_back("token");
        for _ in 0..15 {
            h.mint().await;
        }
        h.held_back("token") - before
    };
    assert_eq!(burst().await, 0);
    h.rewrite("1", kids.clone(), "max_signatures_per_second = 5\n");
    let (status, v) = h.reload().await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert!(burst().await > 0);
    h.rewrite("1", kids, "");
    let (status, v) = h.reload().await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(burst().await, 0);
}

#[tokio::test]
async fn a_slow_vault_times_out_within_the_bound() {
    let h = Harness::start().await;
    h.vault.set_mode(Mode::Slow(Duration::from_secs(3)));
    let before = h.metric("timeout");
    let started = Instant::now();
    let (status, v) = h.mint().await;
    let took = started.elapsed();
    assert_signer_unavailable(status, &v);
    // Two attempts of 300 ms each and one pause of at most 100 ms, far under the fake's 3 s.
    assert!(took < Duration::from_millis(1_200), "{took:?}");
    assert_eq!(h.metric("timeout"), before + 1);
    h.vault.set_mode(Mode::Normal);
    std::thread::sleep(PAST_FAIL_FAST);
    h.token().await;
}

#[tokio::test]
async fn a_signature_that_does_not_verify_is_never_used() {
    let h = Harness::start().await;
    for (mode, result) in [
        (Mode::OtherKey, "bad_signature"),
        (Mode::Flipped, "bad_signature"),
        (Mode::OtherVersion, "bad_response"),
        // A valid signature in an answer past 256 KiB is not read.
        (Mode::Huge, "bad_response"),
    ] {
        h.vault.set_mode(mode);
        let before = h.metric(result);
        let (status, v) = h.mint().await;
        assert_signer_unavailable(status, &v);
        assert_eq!(h.metric(result), before + 1, "{mode:?}");
        std::thread::sleep(PAST_FAIL_FAST);
    }
    h.vault.set_mode(Mode::Normal);
    h.token().await;
}

#[tokio::test]
async fn redirects_are_not_followed() {
    let h = Harness::start().await;
    h.vault.set_mode(Mode::Redirect);
    let (status, v) = h.mint().await;
    assert_signer_unavailable(status, &v);
    assert_eq!(h.vault.followed(), 0);
    assert_eq!(h.metric("unavailable"), 1);
}

#[tokio::test]
async fn one_failed_request_is_retried() {
    let h = Harness::start().await;
    h.vault.set_mode(Mode::FailSigns(1, 500));
    h.token().await;
    // The checkpoint signer's requests are done before each failure is set, so that the
    // mint is the one that meets it.
    h.state.unscoped_audit().settle_checkpoints().unwrap();
    // Two failures exhaust the two attempts.
    h.vault.set_mode(Mode::FailSigns(2, 502));
    let (status, v) = h.mint().await;
    assert_signer_unavailable(status, &v);
    // A refused request (a 400) is not retried.
    std::thread::sleep(PAST_FAIL_FAST);
    h.state.unscoped_audit().settle_checkpoints().unwrap();
    let signs = h.signs();
    h.vault.set_mode(Mode::FailSigns(5, 400));
    let (status, v) = h.mint().await;
    assert_signer_unavailable(status, &v);
    assert_eq!(h.signs(), signs + 1);
}

#[tokio::test]
async fn a_refused_token_is_read_again_from_its_file() {
    let h = Harness::start().await;
    // Revoked at Vault, and the file not updated: refused, nothing minted.
    let fresh = h.vault.rotate_token();
    let before = h.metric("denied");
    let (status, v) = h.mint().await;
    assert_signer_unavailable(status, &v);
    assert_eq!(h.metric("denied"), before + 1);
    // A Vault Agent writes the new token: the next refusal reads it and the mint succeeds.
    write_secret(&h.dir.path().join("vault-token"), &fresh);
    std::thread::sleep(PAST_FAIL_FAST);
    let token = h.token().await;
    verify_jws(&token, h.vault.public_key(1));
}

/// The rotation the deploying guide describes, with pins: rotate in Vault (version 1 still
/// signs, version 2 is not trusted), pin version 2's kid and reload (published, not signing),
/// then sign with version 2 and reload.
#[tokio::test]
async fn a_rotation_in_vault_goes_in_force_by_pinning_and_reloading() {
    let h = Harness::start().await;
    let old_token = h.token().await;
    let v2 = h.vault.rotate_key();
    assert_eq!(v2, 2);
    let (pk1, pk2) = (h.vault.public_key(1), h.vault.public_key(2));
    // A reload without the new kid pinned: version 2 is left out of the JWKS.
    let (status, v) = h.reload().await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["signing_kid"], kid(pk1), "{v}");
    assert_eq!(kids(&h.jwks().await), [kid(pk1)]);
    // Pinned: published, and version 1 still signs.
    h.rewrite("1", vec![kid(pk1), kid(pk2)], "");
    let (status, v) = h.reload().await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["verifying_kids"], json!([kid(pk1), kid(pk2)]), "{v}");
    verify_jws(&h.token().await, pk1);
    // Version 2 signs.
    h.rewrite("2", vec![kid(pk1), kid(pk2)], "");
    let (status, v) = h.reload().await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["signing_kid"], kid(pk2), "{v}");
    assert_eq!(v["previous_signing_kid"], kid(pk1), "{v}");
    assert_eq!(v["verifying_kids"], json!([kid(pk2), kid(pk1)]), "{v}");
    assert_eq!(v["audit_signing_kid"], kid(pk2), "{v}");
    assert_eq!(kids(&h.jwks().await), [kid(pk2), kid(pk1)]);
    let header = verify_jws(&h.token().await, pk2);
    assert_eq!(header["kid"], kid(pk2));
    // A token of version 1 still verifies, and so does the log.
    assert_eq!(h.renew(&old_token).await, StatusCode::OK);
    let (_, report) = h.get("/admin/audit/verify").await;
    assert_eq!(report["ok"], true, "{report}");

    // A reload while Vault is down changes nothing.
    h.vault.set_mode(Mode::Down);
    let (status, v) = h.reload().await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(v["code"], "keys_signer_failed", "{v}");
    assert!(
        v["detail"]
            .as_str()
            .unwrap()
            .ends_with("in force are unchanged"),
        "{v}"
    );
    h.vault.set_mode(Mode::Normal);
    assert_eq!(kids(&h.jwks().await), [kid(pk2), kid(pk1)]);
}

/// `key_version = "latest"` signs with a new version only once its kid is pinned: a reload
/// after a rotation in Vault is refused until then, and so is a start.
#[tokio::test]
async fn latest_signs_with_a_new_version_only_once_it_is_pinned() {
    let vault = FakeVault::start(MOUNT, KEY);
    let opts = Opts {
        key_version: "\"latest\"",
        ..Opts::of(&vault)
    };
    let h = Harness::start_opts(vault, &opts).await;
    let pk1 = h.vault.public_key(1);
    h.rewrite("\"latest\"", vec![kid(pk1)], "");
    h.vault.rotate_key();
    let pk2 = h.vault.public_key(2);
    let (status, v) = h.reload().await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(v["code"], "keys_signer_failed", "{v}");
    let detail = v["detail"].as_str().unwrap();
    assert!(detail.contains("not trusted to sign"), "{detail}");
    assert!(detail.contains(&kid(pk2)), "{detail}");
    assert_eq!(kids(&h.jwks().await), [kid(pk1)]);
    let err = start_error_with(
        &h.vault,
        &Opts {
            key_version: "\"latest\"",
            kids: vec![kid(pk1)],
            ..Opts::of(&h.vault)
        },
    );
    assert!(err.contains("not trusted to sign"), "{err}");
    h.rewrite("\"latest\"", vec![kid(pk1), kid(pk2)], "");
    let (status, v) = h.reload().await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["signing_kid"], kid(pk2), "{v}");
}

/// A version that leaves Vault's listing (trimmed, or below `min_decryption_version`) after
/// it signed audit checkpoints: the reload refuses to drop it, and so does a start.
#[tokio::test]
async fn a_version_that_signed_the_log_cannot_leave_without_notice() {
    let h = Harness::start().await;
    h.token().await;
    let (status, _) = h.get("/admin/audit/checkpoint").await;
    assert_eq!(status, StatusCode::OK);
    h.vault.rotate_key();
    let (pk1, pk2) = (h.vault.public_key(1), h.vault.public_key(2));
    let pins = vec![kid(pk1), kid(pk2)];
    h.rewrite("2", pins.clone(), "");
    let (status, v) = h.reload().await;
    assert_eq!(status, StatusCode::OK, "{v}");
    h.vault.hide_below(2);
    // Pinned version 1 no longer listed: a reload pinning it is refused, with why.
    h.rewrite("1", pins.clone(), "");
    let (status, v) = h.reload().await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert!(
        v["detail"]
            .as_str()
            .unwrap()
            .contains("min_decryption_version"),
        "{v}"
    );
    // Signing with version 2, version 1 gone: it signed checkpoints the log holds.
    h.rewrite("2", pins.clone(), "");
    let (status, v) = h.reload().await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(v["code"], "keys_reload_drops_audit_key", "{v}");
    // A server started on a copy of that log is refused too (the running one holds the
    // file's single-writer fence).
    let copy = tempfile::tempdir().unwrap();
    rusqlite::Connection::open(h.dir.path().join("audit.sqlite"))
        .unwrap()
        .execute(
            "VACUUM INTO ?1",
            [copy.path().join("audit.sqlite").to_str().unwrap()],
        )
        .unwrap();
    write_secret(&copy.path().join("vault-token"), &h.vault.token());
    let config = |issuer_extra: &str| {
        let opts = Opts {
            key_version: "2",
            kids: pins.clone(),
            issuer_extra,
            ..Opts::of(&h.vault)
        };
        write_config(copy.path(), &h.admin, &opts)
    };
    let path = config("");
    let err = format!(
        "{:#}",
        attenuo_server::build(&Config::load(&path).unwrap())
            .err()
            .expect("a start that drops a key of the log")
    );
    assert!(
        err.contains(&kid(pk1)) && err.contains("audit verify"),
        "{err}"
    );
    // Listed as a key that must go, it is not asked for: the start passes, and its head is
    // signed with version 2.
    let path = config(&format!("dropped_audit_kids = [{:?}]", kid(pk1)));
    let started = attenuo_server::build(&Config::load(&path).unwrap());
    assert!(started.is_ok(), "{:#}", started.err().unwrap());
    let newest: String = rusqlite::Connection::open(copy.path().join("audit.sqlite"))
        .unwrap()
        .query_row(
            "SELECT kid FROM checkpoints ORDER BY seq DESC LIMIT 1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(newest, kid(pk2));
}

/// M-3: the deploying guide's order for retiring a version (its public key into a file of
/// `previous_key_paths` and a reload first, Vault's trim and the unpin after) keeps the
/// reload and a start working, and the log verifying, while the log holds checkpoints the
/// version signed.
#[tokio::test]
async fn a_version_retired_in_the_documented_order_keeps_start_and_reload_working() {
    use base64::engine::general_purpose::STANDARD;
    let h = Harness::start().await;
    h.token().await;
    let (status, _) = h.get("/admin/audit/checkpoint").await;
    assert_eq!(status, StatusCode::OK);
    h.vault.rotate_key();
    let (pk1, pk2) = (h.vault.public_key(1), h.vault.public_key(2));
    h.rewrite("2", vec![kid(pk1), kid(pk2)], "");
    let (status, v) = h.reload().await;
    assert_eq!(status, StatusCode::OK, "{v}");
    // 1. Version 1's public key into a PEM file, listed in previous_key_paths; reload.
    let der = [&SPKI_ED25519[..], &pk1[..]].concat();
    let pem = format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        STANDARD.encode(der)
    );
    let pem_path = h.dir.path().join("vault-v1.pub");
    std::fs::write(&pem_path, pem).unwrap();
    let previous = format!("previous_key_paths = [\"{}\"]", pem_path.display());
    let write = |kids: Vec<String>| {
        write_config(
            h.dir.path(),
            &h.admin,
            &Opts {
                key_version: "2",
                kids,
                issuer_extra: &previous,
                ..Opts::of(&h.vault)
            },
        )
    };
    write(vec![kid(pk1), kid(pk2)]);
    let (status, v) = h.reload().await;
    assert_eq!(status, StatusCode::OK, "{v}");
    // 3. Vault forgets version 1 and it is unpinned; the reload goes through.
    h.vault.hide_below(2);
    write(vec![kid(pk2)]);
    let (status, v) = h.reload().await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert!(kids(&h.jwks().await).contains(&kid(pk1)));
    let (_, report) = h.get("/admin/audit/verify").await;
    assert_eq!(report["ok"], true, "{report}");
    // And a start on a copy of the log, with that config.
    let copy = tempfile::tempdir().unwrap();
    rusqlite::Connection::open(h.dir.path().join("audit.sqlite"))
        .unwrap()
        .execute(
            "VACUUM INTO ?1",
            [copy.path().join("audit.sqlite").to_str().unwrap()],
        )
        .unwrap();
    write_secret(&copy.path().join("vault-token"), &h.vault.token());
    let path = write_config(
        copy.path(),
        &h.admin,
        &Opts {
            key_version: "2",
            kids: vec![kid(pk2)],
            issuer_extra: &previous,
            ..Opts::of(&h.vault)
        },
    );
    let _started =
        attenuo_server::build(&Config::load(&path).unwrap()).expect("the start goes through");
}

/// A version that Vault still lists is an issuer key: its file in the list for the audit log only
/// is refused, at a reload and at a start. Unpinned in the same edit it moves there, and the log
/// still verifies.
#[tokio::test]
async fn a_version_moves_to_the_audit_list_when_it_is_unpinned() {
    use base64::engine::general_purpose::STANDARD;
    let h = Harness::start().await;
    let old = h.token().await;
    assert_eq!(h.get("/admin/audit/checkpoint").await.0, StatusCode::OK);
    h.vault.rotate_key();
    let (pk1, pk2) = (h.vault.public_key(1), h.vault.public_key(2));
    let der = [&SPKI_ED25519[..], &pk1[..]].concat();
    let body = STANDARD.encode(der);
    let pem = format!("-----BEGIN PUBLIC KEY-----\n{body}\n-----END PUBLIC KEY-----\n");
    let pem_path = h.dir.path().join("vault-v1.pub");
    std::fs::write(&pem_path, pem).unwrap();
    let audit = format!("previous_audit_key_paths = [\"{}\"]", pem_path.display());
    let write = |kids: Vec<String>| {
        let opts = Opts {
            key_version: "2",
            kids,
            issuer_extra: &audit,
            ..Opts::of(&h.vault)
        };
        write_config(h.dir.path(), &h.admin, &opts)
    };
    let path = write(vec![kid(pk1), kid(pk2)]);
    let (status, v) = h.reload().await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(v["code"], "key_duplicate", "{v}");
    let started = attenuo_server::build(&Config::load(&path).unwrap()).map(|_| ());
    let e = format!("{:#}", started.unwrap_err());
    for text in [v["detail"].as_str().unwrap(), &e] {
        assert!(
            text.contains(&kid(pk1)) && text.contains("another version of the issuer key"),
            "{text}"
        );
    }
    verify_jws(&old, h.vault.public_key(1));

    write(vec![kid(pk2)]);
    let (status, v) = h
        .post("/admin/keys/reload", json!({"allow_drop_current": true}))
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(kids(&h.jwks().await), [kid(pk2)]);
    let (_, document) = h.get("/.well-known/attenuo-audit-keys.json").await;
    assert_eq!(kids(&document), [kid(pk2), kid(pk1)]);
    let (_, report) = h.get("/admin/audit/verify").await;
    assert_eq!(report["ok"], true, "{report}");

    // A start on a copy of the log goes through with that config, and not without the list.
    let copy = tempfile::tempdir().unwrap();
    rusqlite::Connection::open(h.dir.path().join("audit.sqlite"))
        .unwrap()
        .execute(
            "VACUUM INTO ?1",
            [copy.path().join("audit.sqlite").to_str().unwrap()],
        )
        .unwrap();
    write_secret(&copy.path().join("vault-token"), &h.vault.token());
    let start = |issuer_extra: &str| {
        let opts = Opts {
            key_version: "2",
            kids: vec![kid(pk2)],
            issuer_extra,
            ..Opts::of(&h.vault)
        };
        let path = write_config(copy.path(), &h.admin, &opts);
        attenuo_server::build(&Config::load(&path).unwrap()).map(drop)
    };
    let e = format!("{:#}", start("").unwrap_err());
    let list = "previous_audit_key_paths (previous_key_paths only if the tokens it signed must go on verifying)";
    for part in [&kid(pk1), "audit verify", "[issuer.vault]", list] {
        assert!(e.contains(part), "{e}");
    }
    start(&audit).expect("the start goes through");
}

/// The DER prefix of an Ed25519 `SubjectPublicKeyInfo` (RFC 8410), before the 32 key bytes.
const SPKI_ED25519: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// M-3: the `kid` pipeline of the deploying guide. Its `printf` writes the SPKI prefix in
/// octal escapes (`dash` has no `\x`), and its known answer is the `kid` the server computes
/// for that key.
#[test]
fn the_guides_kid_pipeline_and_known_answer_match_the_server() {
    use base64::engine::general_purpose::STANDARD;
    let guide = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/guides/deploying.md"),
    )
    .unwrap();
    assert!(
        !guide.contains("printf '\\x"),
        "a \\x escape in a printf of the guide"
    );
    // Every printf of the prefix decodes to exactly the SPKI prefix.
    let printfs: Vec<&str> = guide
        .match_indices("printf '\\060")
        .map(|(i, _)| {
            let rest = &guide[i + "printf '".len()..];
            &rest[..rest.find('\'').unwrap()]
        })
        .collect();
    assert_eq!(printfs.len(), 2, "the kid and the PEM pipelines");
    for p in printfs {
        let bytes: Vec<u8> = p
            .split('\\')
            .skip(1)
            .map(|o| u8::from_str_radix(o, 8).unwrap())
            .collect();
        assert_eq!(bytes, SPKI_ED25519, "{p}");
    }
    // The known answer.
    let b64 = "11qYAYKxCrfVS/7TyWQHOg7hcvPaplMlrwIaaPcHURo=";
    let answer = "M2Zyxue6fHdQCIasOrhMHQ";
    assert!(
        guide.contains(&format!("`B64=\"{b64}\"`")),
        "the guide's example key"
    );
    assert!(
        guide.contains(&format!("`{answer}`")),
        "the guide's known answer"
    );
    let raw: [u8; 32] = STANDARD.decode(b64).unwrap().try_into().unwrap();
    assert_eq!(kid(raw), answer);
}

/// Moving from a key file to Vault: the file's key is listed as a retired key, so tokens it
/// signed keep verifying, and a reload from the file to Vault works without a restart.
#[tokio::test]
async fn a_key_file_can_be_retired_for_vault() {
    let dir = tempfile::tempdir().unwrap();
    let old = attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
        issuer: "https://attenuo.test".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: time::Duration::minutes(5),
    });
    write_secret(&dir.path().join("old.pem"), &old.private_key_pem());
    let vault = FakeVault::start(MOUNT, KEY);
    let issuer_extra = format!(
        "previous_key_paths = [\"{}\"]\n",
        dir.path().join("old.pem").display()
    );
    let h = Harness::start_with(vault, "", &issuer_extra).await;
    assert_eq!(
        kids(&h.jwks().await),
        [kid(h.vault.public_key(1)), old.key_id()]
    );
    drop(dir);
}

#[tokio::test]
async fn vault_over_https_with_a_private_ca() {
    let ca = common::tls::Ca::new("vault test CA");
    let dir = tempfile::tempdir().unwrap();
    let ca_path = ca.write(dir.path(), "vault-ca.pem");
    let vault = FakeVault::start_tls(MOUNT, KEY, &ca);
    assert!(vault.address().starts_with("https://"));
    let extra = format!("ca_pem_path = \"{}\"\n", ca_path.display());
    let h = Harness::start_with(vault, &extra, "").await;
    verify_jws(&h.token().await, h.vault.public_key(1));
    assert!(common::connected_to("key_service"));

    // Without the CA, the built-in roots do not know Vault's certificate: no start.
    let other = FakeVault::start_tls(MOUNT, KEY, &ca);
    let err = start_error(&other, "", "");
    assert!(err.contains("reading the key"), "{err}");
}

/// A reload connects to Vault again and puts the new client in force, though the keys are the
/// same: here a CA file replaced along with Vault's certificate.
#[tokio::test]
async fn a_reload_puts_a_new_ca_file_in_force() {
    let (old_ca, new_ca) = (
        common::tls::Ca::new("vault test CA 1"),
        common::tls::Ca::new("vault test CA 2"),
    );
    let ca_dir = tempfile::tempdir().unwrap();
    let ca_path = old_ca.write(ca_dir.path(), "vault-ca.pem");
    let vault = FakeVault::start_tls(MOUNT, KEY, &old_ca);
    let extra = format!("ca_pem_path = \"{}\"\n", ca_path.display());
    let h = Harness::start_with(vault, &extra, "").await;
    h.token().await;
    // Vault's certificate changes CA: the client in force does not trust it.
    new_ca.write(ca_dir.path(), "vault-ca.pem");
    h.vault.set_tls_ca(&new_ca);
    let (status, v) = h.mint().await;
    assert_signer_unavailable(status, &v);
    // The reload reads the new CA file; the keys are unchanged, and signing works again.
    let (status, v) = h.reload().await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["signing_kid"], v["previous_signing_kid"], "{v}");
    verify_jws(&h.token().await, h.vault.public_key(1));
    let (status, _) = h.get("/admin/audit/checkpoint").await;
    assert_eq!(status, StatusCode::OK);
}

/// A lease revocation stands while Vault is down and the audit log is at its bound of
/// unsigned entries (it is only not audited once the checkpoint slack is used up), never
/// waits behind the signer, and the log recovers and verifies once Vault answers.
#[tokio::test]
async fn revocation_works_while_vault_is_down_at_the_checkpoint_boundary() {
    let h = Harness::start().await;
    let mut tokens = Vec::new();
    for _ in 0..6 {
        tokens.push(h.token().await);
    }
    let lease_of = |token: &str| {
        h.state
            .tenants()
            .default_tenant()
            .keys()
            .verifier
            .verify(token, time::OffsetDateTime::now_utc())
            .unwrap()
            .chain
            .hops[0]
            .lease
            .0
            .clone()
    };
    // Checkpoints are signed after the commit: the count is taken once they are all in.
    h.state.unscoped_audit().settle_checkpoints().unwrap();
    let checkpoints = h.metric_line("attenuo_audit_checkpoints_total ");
    h.vault.set_mode(Mode::Down);
    let mut unaudited = 0;
    for token in &tokens {
        let started = Instant::now();
        let (status, v) = h
            .post(
                &format!("/admin/leases/{}/revoke", lease_of(token)),
                json!({"reason": "test"}),
            )
            .await;
        // Never the SQLite busy timeout (5 s): the signer's wait is bounded below it.
        assert!(
            started.elapsed() < Duration::from_millis(2_000),
            "{:?}",
            started.elapsed()
        );
        assert_eq!(status, StatusCode::OK, "{v}");
        assert_eq!(v["revoked"], 1, "{v}");
        if v["audit_id"].is_null() {
            unaudited += 1;
        }
        assert_ne!(h.renew(token).await, StatusCode::OK, "the lease is revoked");
    }
    // With a checkpoint every 2 entries the log holds at most 2 + 2 + 2 - 1 = 5 entries past
    // its newest checkpoint, the last 2 only in the slack: of 6 revocations, the last ones
    // found it used up.
    assert!(unaudited >= 1, "{unaudited}");
    assert_eq!(
        h.metric_line("attenuo_audit_checkpoints_total "),
        checkpoints
    );

    // Vault answers again: the head is checkpointed, the next append is written, and the log
    // verifies.
    h.vault.set_mode(Mode::Normal);
    std::thread::sleep(PAST_FAIL_FAST);
    let token = h.token().await;
    let (status, v) = h
        .post(
            &format!("/admin/leases/{}/revoke", lease_of(&token)),
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert!(v["audit_id"].is_string(), "{v}");
    assert!(h.metric_line("attenuo_audit_checkpoints_total ") > checkpoints);
    let (_, report) = h.get("/admin/audit/verify").await;
    assert_eq!(report["ok"], true, "{report}");
}

/// The lease id of a token the harness minted.
fn lease_of(h: &Harness, token: &str) -> String {
    h.state
        .tenants()
        .default_tenant()
        .keys()
        .verifier
        .verify(token, time::OffsetDateTime::now_utc())
        .unwrap()
        .chain
        .hops[0]
        .lease
        .0
        .clone()
}

/// An admin-like record of no chain, written `days_ago` days ago (old enough to prune).
fn old_record(i: usize, days_ago: i64) -> attenuo_core::DecisionRecord {
    use attenuo_core::{Decision, RecordKind, ToolCall};
    let call = ToolCall::new("attenuo", "admin.test", json!({ "i": i }));
    attenuo_core::DecisionRecord {
        id: uuid::Uuid::new_v4(),
        at: time::OffsetDateTime::now_utc() - time::Duration::days(days_ago),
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

/// Seqs of the stored checkpoints.
async fn checkpoint_seqs(h: &Harness) -> Vec<u64> {
    h.state
        .unscoped_audit()
        .checkpoints_between(0, u64::MAX)
        .unwrap()
        .iter()
        .map(|c| c.seq)
        .collect()
}

/// M-1, as amended by ADR-0037: a prune signs twice before its transaction, holding the
/// log's connection but no transaction and not the write gate, each signature within its own
/// 2.5 s budget. With a Vault that signs, but takes 3 s each time, the first signature runs
/// out of its budget, the prune fails having written nothing, and a lease revocation sent
/// while it runs is answered (and audited) within that budget, not after the signatures.
#[tokio::test]
async fn a_slow_vault_cannot_hold_a_prune_past_the_signing_budget() {
    let vault = FakeVault::start(MOUNT, KEY);
    let shipped = tempfile::tempdir().unwrap();
    let tail = format!(
        "[audit.retention]\nprune = \"manual\"\n\n\
         [audit.sink]\nkind = \"file\"\npath = \"{}\"\n",
        shipped.path().join("shipped.jsonl").display()
    );
    let opts = Opts {
        timeout_ms: 2_400,
        max_attempts: 1,
        checkpoint_every: 10,
        tail: &tail,
        ..Opts::of(&vault)
    };
    let h = Arc::new(Harness::start_opts(vault, &opts).await);
    for i in 0..10 {
        attenuo_audit::AuditSink::append(h.state.unscoped_audit().as_ref(), old_record(i, 200))
            .unwrap();
    }
    // The prune waits for the sink to have shipped the checkpoint it prunes through.
    let sink = h.state.checkpoint_sink.as_ref().unwrap();
    let waited = Instant::now();
    while sink.handle().delivered() < 1 {
        assert!(
            waited.elapsed() < Duration::from_secs(10),
            "the sink ships nothing"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // Seq 11, the token's record: the head has no checkpoint, so the prune signs a "before"
    // checkpoint first, then its anchor.
    let token = h.token().await;
    assert_eq!(checkpoint_seqs(&h).await, [10]);
    h.vault
        .set_mode(Mode::SlowSigns(Duration::from_millis(3_000)));
    let started = Instant::now();
    let pruning = {
        let h = Arc::clone(&h);
        tokio::spawn(async move {
            let r = h.post("/admin/audit/prune", json!({"through": 10})).await;
            (r, started.elapsed())
        })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (status, v) = h
        .post(
            &format!("/admin/leases/{}/revoke", lease_of(&h, &token)),
            json!({}),
        )
        .await;
    let revoked_after = started.elapsed();
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["revoked"], 1, "{v}");
    assert!(v["audit_id"].is_string(), "{v}");
    // One signature's budget (2.5 s) and a margin; the two signatures would take 6 s.
    assert!(
        revoked_after < Duration::from_millis(3_500),
        "{revoked_after:?}"
    );
    let ((status, v), pruned_after) = pruning.await.unwrap();
    assert_signer_unavailable(status, &v);
    assert!(
        pruned_after < Duration::from_millis(3_500),
        "{pruned_after:?}"
    );
    // Nothing of the prune was written; the log verifies once Vault answers again.
    h.vault.set_mode(Mode::Normal);
    std::thread::sleep(PAST_FAIL_FAST);
    assert_eq!(checkpoint_seqs(&h).await, [10]);
    let (_, report) = h.get("/admin/audit/verify").await;
    assert_eq!(report["ok"], true, "{report}");
}

/// M-1, as amended by ADR-0037: appends that reach several checkpoint boundaries get one
/// checkpoint, at the last, signed after their commit. With a checkpoint every 4 entries
/// (at most 4 + 4 - 1 = 7 ordinary entries past the newest checkpoint) and a Vault that takes
/// 800 ms a signature, eight appends at once commit in about two signatures' time, not
/// eight, and a lease revocation sent meanwhile is answered at once: it never queues behind
/// an append that waits for the signer.
///
/// Before ADR-0037 this ran with a checkpoint every entry, the batch signing once inside
/// its transaction. Now the bound allows only one unsigned entry at `checkpoint_every = 1`,
/// so each record there waits for a signature of its own.
#[tokio::test]
async fn a_batch_across_many_boundaries_signs_once() {
    let vault = FakeVault::start(MOUNT, KEY);
    let opts = Opts {
        timeout_ms: 1_000,
        max_attempts: 1,
        checkpoint_every: 4,
        ..Opts::of(&vault)
    };
    let h = Arc::new(Harness::start_opts(vault, &opts).await);
    let token = h.token().await;
    // Start from a checkpoint of the head.
    h.state
        .unscoped_audit()
        .checkpoint_signed(time::OffsetDateTime::now_utc())
        .unwrap();
    let before = checkpoint_seqs(&h).await.len();
    let head = h.state.unscoped_audit().len().unwrap();
    h.vault
        .set_mode(Mode::SlowSigns(Duration::from_millis(800)));
    let started = Instant::now();
    let appends: Vec<_> = (0..8)
        .map(|i| {
            let h = Arc::clone(&h);
            tokio::task::spawn_blocking(move || {
                attenuo_audit::AuditSink::append(
                    h.state.unscoped_audit().as_ref(),
                    old_record(i, 1),
                )
            })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (status, v) = h
        .post(
            &format!("/admin/leases/{}/revoke", lease_of(&h, &token)),
            json!({}),
        )
        .await;
    let revoked_after = started.elapsed();
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["revoked"], 1, "{v}");
    for a in appends {
        a.await.unwrap().unwrap();
    }
    let all_after = started.elapsed();
    // Signed one at a time, the nine records would take 7.2 s.
    assert!(
        revoked_after < Duration::from_millis(1_500),
        "{revoked_after:?}"
    );
    assert!(all_after < Duration::from_millis(4_500), "{all_after:?}");
    h.state.unscoped_audit().settle_checkpoints().unwrap();
    let added = checkpoint_seqs(&h).await.len() - before;
    assert_eq!(h.state.unscoped_audit().len().unwrap(), head + 9);
    assert!((1..9).contains(&added), "{added} checkpoints for 9 records");
    h.vault.set_mode(Mode::Normal);
    let (_, report) = h.get("/admin/audit/verify").await;
    assert_eq!(report["ok"], true, "{report}");
}

/// M-2, as amended by ADR-0037: while Vault is down, ordinary records are written up to
/// `checkpoint_every + min(64, checkpoint_every) - 1` entries past the newest checkpoint (3
/// at every 2), and an operator's revocations `min(64, checkpoint_every)` (2) further; an
/// agent's renewal never goes past the ordinary bound. Past the slack a revocation stands
/// unaudited and is counted. Once Vault answers, the head is checkpointed with no append,
/// off a multiple of `checkpoint_every`, and the bound counts from that checkpoint. Both the
/// server's verify and the offline export verify that `attenuo audit verify` runs pass across
/// the gaps.
#[tokio::test]
async fn revocations_use_the_checkpoint_slack_and_the_log_verifies_across_the_gap() {
    let h = Harness::start().await;
    let live = h.token().await;
    let mut tokens = Vec::new();
    for _ in 0..6 {
        tokens.push(h.token().await);
    }
    // An even head with its checkpoint, so that the head checkpointed after the outage
    // (head + 5) is no multiple of 2.
    if h.state.unscoped_audit().len().unwrap() % 2 == 1 {
        attenuo_audit::AuditSink::append(h.state.unscoped_audit().as_ref(), old_record(0, 1))
            .unwrap();
    }
    h.state
        .unscoped_audit()
        .checkpoint_signed(time::OffsetDateTime::now_utc())
        .unwrap();
    let head = h.state.unscoped_audit().len().unwrap() as u64;
    assert_eq!(checkpoint_seqs(&h).await.last(), Some(&head));
    let unaudited = |h: &Harness| {
        h.metric_line("attenuo_admin_actions_unaudited_total{tool=\"admin.lease.revoke\"} ")
    };
    let revoke = |token: String| {
        let h = &h;
        async move {
            let (status, v) = h
                .post(
                    &format!("/admin/leases/{}/revoke", lease_of(h, &token)),
                    json!({}),
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{v}");
            assert_eq!(v["revoked"], 1, "{v}");
            v["audit_id"].clone()
        }
    };
    assert_eq!(unaudited(&h), 0);
    h.vault.set_mode(Mode::Down);
    // head + 1 and + 2 are under the ordinary bound; so is an agent's renewal at head + 3.
    assert!(revoke(tokens[0].clone()).await.is_string());
    assert!(revoke(tokens[1].clone()).await.is_string());
    assert_eq!(h.renew(&live).await, StatusCode::OK);
    assert_eq!(h.state.unscoped_audit().len().unwrap() as u64, head + 3);
    // The ordinary bound: an agent's renewal cannot use the slack. It is refused, and
    // nothing is written.
    assert_ne!(h.renew(&live).await, StatusCode::OK);
    assert_eq!(h.state.unscoped_audit().len().unwrap() as u64, head + 3);
    // The slack takes min(64, 2) = 2 revocations, head + 4 and + 5. The next two are not
    // audited.
    for t in &tokens[2..4] {
        assert!(revoke(t.clone()).await.is_string());
    }
    for t in &tokens[4..6] {
        assert!(revoke(t.clone()).await.is_null());
    }
    assert_eq!(unaudited(&h), 2);
    assert_eq!(h.state.unscoped_audit().len().unwrap() as u64, head + 5);
    for t in &tokens {
        assert_ne!(h.renew(t).await, StatusCode::OK, "the lease is revoked");
    }
    assert_eq!(checkpoint_seqs(&h).await.last(), Some(&head));
    // Vault is back: the head, head + 5, is checkpointed with no append.
    h.vault.set_mode(Mode::Normal);
    std::thread::sleep(PAST_FAIL_FAST);
    h.state.unscoped_audit().settle_checkpoints().unwrap();
    assert_eq!(h.state.unscoped_audit().len().unwrap() as u64, head + 5);
    assert_eq!(checkpoint_seqs(&h).await.last(), Some(&(head + 5)));
    // Down again: the bound counts from the checkpoint at head + 5, not from a multiple.
    // Renewals are written up to head + 8 and refused at head + 9.
    h.vault.set_mode(Mode::Down);
    for _ in 0..3 {
        assert_eq!(h.renew(&live).await, StatusCode::OK);
    }
    assert_ne!(h.renew(&live).await, StatusCode::OK);
    assert_eq!(h.state.unscoped_audit().len().unwrap() as u64, head + 8);
    // Back again: the head, head + 8 (also a multiple of 2), is checkpointed with no append.
    h.vault.set_mode(Mode::Normal);
    std::thread::sleep(PAST_FAIL_FAST);
    h.state.unscoped_audit().settle_checkpoints().unwrap();
    assert_eq!(checkpoint_seqs(&h).await.last(), Some(&(head + 8)));
    // A renewal at head + 9 owes no checkpoint (the multiple at head + 8 has one).
    assert_eq!(h.renew(&live).await, StatusCode::OK);
    h.state.unscoped_audit().settle_checkpoints().unwrap();
    assert_eq!(h.state.unscoped_audit().len().unwrap() as u64, head + 9);
    assert_eq!(checkpoint_seqs(&h).await.last(), Some(&(head + 8)));
    // A checkpoint of the head, as the timer would make, so that the export below has no
    // unsigned tail.
    let (status, cp) = h.get("/admin/audit/checkpoint").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(cp["seq"], head + 9, "{cp}");
    let (_, report) = h.get("/admin/audit/verify").await;
    assert_eq!(report["ok"], true, "{report}");
    // The export, verified offline with the JWKS as `attenuo audit verify` does.
    let text = h
        .client
        .get(h.url("/admin/audit/export"))
        .bearer_auth(&h.admin)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let export = attenuo_audit::parse_export(&text).unwrap();
    let keys = attenuo_audit::CheckpointKeys::from_jwks(&h.jwks().await).unwrap();
    let report = attenuo_audit::verify_export_with(
        &export,
        &keys,
        attenuo_audit::VerifyOptions {
            allow_unsigned_tail: false,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(report.report.ok, "{report:?}");
}

/// M-2c: a policy, operators or agents reload whose audit record cannot be written is not
/// applied: `admin_action_not_audited`, and what was in force stays in force.
#[tokio::test]
async fn a_reload_that_cannot_be_audited_is_not_applied() {
    let vault = FakeVault::start(MOUNT, KEY);
    let dir_policies = tempfile::tempdir().unwrap();
    let policies = dir_policies.path().join("policies.cedar");
    std::fs::write(&policies, POLICY_A).unwrap();
    let tail = format!("[policy]\npolicies_path = \"{}\"\n", policies.display());
    let opts = Opts {
        tail: &tail,
        ..Opts::of(&vault)
    };
    let h = Harness::start_opts(vault, &opts).await;
    // Take Vault away with the log at its ordinary bound: the next record needs a signature.
    let (_, before) = h.get("/admin/policies").await;
    h.token().await;
    down_at_the_bound(&h);
    let head = h.state.unscoped_audit().len().unwrap();
    std::fs::write(&policies, POLICY_B).unwrap();
    let (status, v) = h.post("/admin/policies/reload", json!({})).await;
    assert_not_audited(status, &v);
    let (_, after) = h.get("/admin/policies").await;
    assert_eq!(after, before);
    let (status, v) = h.post("/admin/operators/reload", json!({})).await;
    assert_not_audited(status, &v);
    let (status, v) = h.post("/admin/agents/reload", json!({})).await;
    assert_not_audited(status, &v);
    assert_eq!(
        h.state.unscoped_audit().len().unwrap(),
        head,
        "nothing was written"
    );
    // Vault is back: the same reload goes through, and is audited.
    h.vault.set_mode(Mode::Normal);
    std::thread::sleep(PAST_FAIL_FAST);
    let (status, v) = h.post("/admin/policies/reload", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert!(v["audit_id"].is_string(), "{v}");
    let (_, after) = h.get("/admin/policies").await;
    assert_ne!(after, before);
}

/// One `[[admin.operators]]` entry, for `token`.
fn operator(name: &str, token: &str, role: &str) -> String {
    format!(
        "[[admin.operators]]\nname = \"{name}\"\ntoken_sha256 = \"{}\"\nrole = \"{role}\"\n",
        attenuo_server::operators::token_sha256_hex(token)
    )
}

/// One `[[agents]]` entry, for `secret`.
fn agent(id: &str, secret: &str) -> String {
    format!(
        "[[agents]]\nid = \"{id}\"\nsecret_sha256 = \"{}\"\n",
        attenuo_server::operators::token_sha256_hex(secret)
    )
}

/// Checkpoint the head, then append ordinary records up to the ordinary bound (every 2:
/// 2 + 2 - 1 = 3 entries past that checkpoint), so that the next ordinary record waits for
/// the signer and the next slack record uses the slack. Before ADR-0037 the next record after
/// an odd head (a boundary) was the one that needed a signature.
///
/// With a fast Vault the signer would sign a boundary among those 3 at once: use it with a
/// slow Vault (the next record then waits for the pass), or [`down_at_the_bound`].
fn to_the_bound(h: &Harness) {
    h.state
        .unscoped_audit()
        .checkpoint_signed(time::OffsetDateTime::now_utc())
        .unwrap();
    for i in 0..3 {
        attenuo_audit::AuditSink::append(h.state.unscoped_audit().as_ref(), old_record(i, 1))
            .unwrap();
    }
}

/// Checkpoint the head, take Vault away, and bring the log to its ordinary bound
/// ([`to_the_bound`]) with nothing able to sign meanwhile.
fn down_at_the_bound(h: &Harness) {
    h.state
        .unscoped_audit()
        .checkpoint_signed(time::OffsetDateTime::now_utc())
        .unwrap();
    h.vault.set_mode(Mode::Down);
    for i in 0..3 {
        attenuo_audit::AuditSink::append(h.state.unscoped_audit().as_ref(), old_record(i, 1))
            .unwrap();
    }
}

/// M-2 (third review): while Vault is down at the bound of unsigned entries, an operators or
/// agents reload that only takes away (an operator removed, an agent removed) is applied, and its
/// record goes into the checkpoint slack, so a leaked credential can be taken away. One that
/// adds or widens anything (a higher role, a new operator, a new agent) is not applied. Once
/// Vault is back the log verifies across the gap.
#[tokio::test]
async fn a_reload_that_only_takes_away_is_applied_while_vault_is_down() {
    let vault = FakeVault::start(MOUNT, KEY);
    let t: Vec<String> = (0..6).map(|_| fake_vault::random_token()).collect();
    let file = |ops: &[(&str, usize, &str)], agents: &[(&str, usize)]| -> String {
        let mut out = String::new();
        for (name, i, role) in ops {
            out += &operator(name, &t[*i], role);
        }
        for (id, i) in agents {
            out += &agent(id, &t[*i]);
        }
        out
    };
    let start = file(
        &[("alice", 0, "viewer"), ("bob", 1, "operator")],
        &[("a1", 2), ("a2", 3)],
    );
    let opts = Opts {
        end: &start,
        ..Opts::of(&vault)
    };
    let h = Harness::start_opts(vault, &opts).await;
    let rewrite = |end: &str| {
        write_config(
            h.dir.path(),
            &h.admin,
            &Opts {
                end,
                ..Opts::of(&h.vault)
            },
        );
    };
    let authenticates = |token: &str| {
        h.state
            .admin_credentials
            .snapshot()
            .authenticate(token, time::OffsetDateTime::now_utc())
            .map(|id| id.role.as_str())
            .ok()
    };
    assert_eq!(authenticates(&t[1]), Some("operator"));
    let unaudited = |h: &Harness, tool: &str| {
        h.metric_line(&format!(
            "attenuo_admin_actions_unaudited_total{{tool=\"{tool}\"}} "
        ))
    };
    h.token().await;
    down_at_the_bound(&h);
    let head = h.state.unscoped_audit().len().unwrap();

    // Bob is removed: applied, and recorded in the slack.
    rewrite(&file(&[("alice", 0, "viewer")], &[("a1", 2), ("a2", 3)]));
    let (status, v) = h.post("/admin/operators/reload", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["removed"], json!(["bob"]), "{v}");
    assert!(v["audit_id"].is_string(), "{v}");
    assert_eq!(authenticates(&t[1]), None);
    // Agent a2 is removed: the same.
    rewrite(&file(&[("alice", 0, "viewer")], &[("a1", 2)]));
    let (status, v) = h.post("/admin/agents/reload", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["agents"]["removed"], json!(["a2"]), "{v}");
    assert!(v["audit_id"].is_string(), "{v}");
    assert_eq!(h.state.unscoped_audit().len().unwrap(), head + 2);

    // A higher role, a new operator, a new agent: not applied.
    rewrite(&file(&[("alice", 0, "operator")], &[("a1", 2)]));
    let (status, v) = h.post("/admin/operators/reload", json!({})).await;
    assert_not_audited(status, &v);
    assert_eq!(authenticates(&t[0]), Some("viewer"));
    rewrite(&file(
        &[("alice", 0, "viewer"), ("carol", 4, "viewer")],
        &[("a1", 2)],
    ));
    let (status, v) = h.post("/admin/operators/reload", json!({})).await;
    assert_not_audited(status, &v);
    assert_eq!(authenticates(&t[4]), None);
    let agents_before = h
        .state
        .tenants()
        .default_tenant()
        .clients
        .snapshot()
        .sha256()
        .0
        .to_string();
    // A new agent in place of a removed one is not a removal.
    rewrite(&file(&[("alice", 0, "viewer")], &[("a3", 5)]));
    let (status, v) = h.post("/admin/agents/reload", json!({})).await;
    assert_not_audited(status, &v);
    assert_eq!(
        h.state
            .tenants()
            .default_tenant()
            .clients
            .snapshot()
            .sha256()
            .0,
        agents_before
    );
    // Nothing changed is no narrowing either: refused, not recorded in the slack.
    rewrite(&file(&[("alice", 0, "viewer")], &[("a1", 2)]));
    let (status, v) = h.post("/admin/operators/reload", json!({})).await;
    assert_not_audited(status, &v);
    assert_eq!(h.state.unscoped_audit().len().unwrap(), head + 2);
    assert_eq!(unaudited(&h, "admin.operators.reload"), 0);

    // Vault is back: the log verifies across the gap.
    h.vault.set_mode(Mode::Normal);
    std::thread::sleep(PAST_FAIL_FAST);
    h.token().await;
    let (_, report) = h.get("/admin/audit/verify").await;
    assert_eq!(report["ok"], true, "{report}");
}

/// L-2 (third review): an admin action that changes nothing uses no checkpoint slack. While
/// Vault is down at the bound, the first revocation of a lease takes the slack; revoking it
/// again revokes nothing, so its record is appended as any other, fails, and is logged and
/// counted instead.
#[tokio::test]
async fn a_revocation_that_revokes_nothing_uses_no_slack() {
    let h = Harness::start().await;
    let token = h.token().await;
    down_at_the_bound(&h);
    let head = h.state.unscoped_audit().len().unwrap();
    let path = format!("/admin/leases/{}/revoke", lease_of(&h, &token));
    let (status, v) = h.post(&path, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["revoked"], 1, "{v}");
    assert!(v["audit_id"].is_string(), "{v}");
    let (status, v) = h.post(&path, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["revoked"], 0, "{v}");
    assert!(v["audit_id"].is_null(), "{v}");
    assert_eq!(h.state.unscoped_audit().len().unwrap(), head + 1);
    assert_eq!(
        h.metric_line("attenuo_admin_actions_unaudited_total{tool=\"admin.lease.revoke\"} "),
        1
    );
}

/// M-1 (third review): an operators or agents reload whose client goes away while its audit
/// record waits on a slow Vault still ends: the record and the swap are one task, so a
/// recorded reload is always applied.
#[tokio::test]
async fn a_reload_whose_client_goes_away_is_recorded_and_applied() {
    let vault = FakeVault::start(MOUNT, KEY);
    let t: Vec<String> = (0..3).map(|_| fake_vault::random_token()).collect();
    let start = operator("alice", &t[0], "viewer") + &agent("a1", &t[1]);
    let opts = Opts {
        timeout_ms: 2_000,
        max_attempts: 1,
        end: &start,
        ..Opts::of(&vault)
    };
    let h = Harness::start_opts(vault, &opts).await;
    let rewrite = |end: &str| {
        write_config(
            h.dir.path(),
            &h.admin,
            &Opts {
                timeout_ms: 2_000,
                max_attempts: 1,
                end,
                ..Opts::of(&h.vault)
            },
        );
    };
    let impatient = reqwest::Client::builder()
        .timeout(Duration::from_millis(200))
        .build()
        .unwrap();
    h.token().await;
    h.vault
        .set_mode(Mode::SlowSigns(Duration::from_millis(800)));
    for (route, end, tool) in [
        (
            "/admin/operators/reload",
            operator("alice", &t[0], "viewer")
                + &operator("carol", &t[2], "viewer")
                + &agent("a1", &t[1]),
            "admin.operators.reload",
        ),
        (
            "/admin/agents/reload",
            operator("alice", &t[0], "viewer")
                + &operator("carol", &t[2], "viewer")
                + &agent("a1", &t[1])
                + &agent("a2", &t[2]),
            "admin.agents.reload",
        ),
    ] {
        to_the_bound(&h);
        let head = h.state.unscoped_audit().len().unwrap();
        let agents_before = h
            .state
            .tenants()
            .default_tenant()
            .clients
            .snapshot()
            .sha256()
            .0
            .to_string();
        rewrite(&end);
        let sent = impatient
            .post(h.url(route))
            .bearer_auth(&h.admin)
            .json(&json!({}))
            .send()
            .await;
        assert!(sent.is_err(), "the client gave up before the answer");
        // The reload goes on without its client.
        let deadline = Instant::now() + Duration::from_secs(5);
        while h.state.unscoped_audit().len().unwrap() == head && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        // Give the swap, which follows the record in the same task, its moment.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let entry = h
            .state
            .unscoped_audit()
            .entry_at(head + 1)
            .unwrap()
            .expect("the reload was recorded");
        assert_eq!(entry.record.tool, tool);
        if tool == "admin.operators.reload" {
            assert!(h
                .state
                .admin_credentials
                .snapshot()
                .authenticate(&t[2], time::OffsetDateTime::now_utc())
                .is_ok());
        } else {
            assert_ne!(
                h.state
                    .tenants()
                    .default_tenant()
                    .clients
                    .snapshot()
                    .sha256()
                    .0,
                agents_before
            );
        }
    }
}

const POLICY_A: &str = "@id(\"reads\")\npermit(principal, action, resource);\n";
const POLICY_B: &str = "@id(\"nothing\")\nforbid(principal, action, resource);\n";

fn assert_not_audited(status: StatusCode, v: &Value) {
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert_eq!(v["code"], "admin_action_not_audited", "{v}");
}

/// A granted approval's token is signed by Vault, once, and verifies under the version's key; a
/// reload to another version signs it again. While Vault is down an approval whose token was
/// not signed yet is shown without one, and one whose token was signed still shows it.
#[tokio::test]
async fn an_approval_token_is_signed_by_vault() {
    use attenuo_audit::{Approval, ApprovalMethod, ApprovalState, Approver};
    let h = Harness::start().await;
    let token = h.token().await;
    let now = time::OffsetDateTime::now_utc();
    let verified = h
        .state
        .tenants()
        .default_tenant()
        .keys()
        .verifier
        .verify(&token, now)
        .unwrap();
    let lease = verified.chain.hops[0].lease.clone();
    let granted = |call_hash: String| {
        let a = Approval {
            id: uuid::Uuid::new_v4().to_string(),
            chain_id: lease.clone(),
            lease: lease.clone(),
            call_hash,
            server: "github".into(),
            tool: "delete_repo".into(),
            arguments: json!({}),
            labels: Vec::new(),
            untrusted_args: Vec::new(),
            untrusted_args_left_out: 0,
            index_incomplete: false,
            decision_id: uuid::Uuid::new_v4().to_string(),
            chain: verified.chain.clone(),
            created_at: now,
            expires_at: now + time::Duration::minutes(10),
            state: ApprovalState::Pending,
            approver: None,
            decided_at: None,
            consumed_by: None,
            jkt: None,
            x5t_s256: None,
        };
        let (a, _) = h
            .state
            .tenants()
            .default_tenant()
            .stores
            .leases
            .create_approval(&a)
            .unwrap();
        let approver = Approver {
            subject: "urn:attenuo:admin".into(),
            method: ApprovalMethod::AdminToken,
        };
        h.state
            .tenants()
            .default_tenant()
            .stores
            .leases
            .decide_approval(&a.id, true, &approver, now)
            .unwrap();
        a
    };
    let a = granted("ab".repeat(32));
    let (status, v) = h.get_as(&format!("/approvals/{}", a.id), &token).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let approval_token = v["approval_token"]
        .as_str()
        .expect("a granted approval's token");
    let header = verify_jws(approval_token, h.vault.public_key(1));
    assert_eq!(header["typ"], attenuo_token::APPROVAL_TOKEN_TYPE);
    assert_eq!(header["kid"], kid(h.vault.public_key(1)));

    // Polling does not ask Vault again: the same token, no request.
    let (signs, asked) = (h.signs(), h.metric("ok"));
    let again = h.get_as(&format!("/approvals/{}", a.id), &token).await.1;
    assert_eq!(again["approval_token"], approval_token);
    let (_, by_operator) = h.get(&format!("/admin/approvals/{}", a.id)).await;
    assert_eq!(by_operator["approval_token"], approval_token);
    assert_eq!((h.signs(), h.metric("ok")), (signs, asked));

    // Version 2 signs after a reload: the token is signed again, once, with its key.
    h.vault.rotate_key();
    let (pk1, pk2) = (h.vault.public_key(1), h.vault.public_key(2));
    h.rewrite("2", vec![kid(pk1), kid(pk2)], "");
    let (status, v) = h.reload().await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let v = h.get_as(&format!("/approvals/{}", a.id), &token).await.1;
    let new = v["approval_token"].as_str().expect("signed again");
    assert_eq!(verify_jws(new, pk2)["kid"], kid(pk2));

    h.vault.set_mode(Mode::Down);
    let v = h.get_as(&format!("/approvals/{}", a.id), &token).await.1;
    assert_eq!(v["approval_token"], new);
    let b = granted("cd".repeat(32));
    let (status, v) = h.get_as(&format!("/approvals/{}", b.id), &token).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["state"], "granted", "{v}");
    assert!(v.get("approval_token").is_none(), "{v}");
}

/// The startup error of a server for `vault`, with version 1 pinned and signing, `vault_extra`
/// in `[issuer.vault]` and `issuer_extra` in `[issuer]`.
fn start_error(vault: &FakeVault, vault_extra: &str, issuer_extra: &str) -> String {
    start_error_with(
        vault,
        &Opts {
            vault_extra,
            issuer_extra,
            ..Opts::of(vault)
        },
    )
}

fn start_error_with(vault: &FakeVault, opts: &Opts) -> String {
    let dir = tempfile::tempdir().unwrap();
    write_secret(&dir.path().join("vault-token"), &vault.token());
    let path = write_config(dir.path(), &fake_vault::random_token(), opts);
    let cfg = Config::load(&path).unwrap();
    match attenuo_server::build(&cfg) {
        Ok(_) => panic!("the server started"),
        Err(e) => format!("{e:#}"),
    }
}

/// The whole text of a start that Vault did not give the key, as `{:#}` and `{:?}` show it:
/// one message, with no cause under it.
#[test]
fn a_start_that_cannot_read_the_key_prints_this_text() {
    let vault = FakeVault::start(MOUNT, KEY);
    let dir = tempfile::tempdir().unwrap();
    write_secret(&dir.path().join("vault-token"), &vault.token());
    let opts = Opts::of(&vault);
    let path = write_config(dir.path(), &fake_vault::random_token(), &opts);
    let cfg = Config::load(&path).unwrap();
    for (status, rest) in [
        (503, "the backend is unavailable: HTTP 503: fake status"),
        (
            404,
            "the backend's answer is not a signature: HTTP 404: fake status (no such mount or \
             key: check mount and key)",
        ),
        (
            403,
            "the backend refused the credential or the key: HTTP 403: fake status (check the \
             token, its policy, the mount and the key name: Vault answers 403 for any path the \
             policy does not cover)",
        ),
        (
            429,
            "too many signatures were asked for: HTTP 429: fake status (Vault limits the rate \
             of requests: see its rate limit quotas)",
        ),
    ] {
        vault.set_mode(Mode::Status(status));
        let e = attenuo_server::build(&cfg).err().expect("no start");
        let want = format!("[issuer.vault] reading the key {MOUNT}/{KEY}: vault signer: {rest}");
        assert_eq!(format!("{e:#}"), want, "{status}");
        let debug = format!("{e:?}");
        let shown = debug.split("\n\nStack backtrace").next().unwrap();
        assert_eq!(shown, want, "{status}");
    }
}

#[test]
fn startup_refuses_what_it_cannot_serve() {
    let vault = FakeVault::start(MOUNT, KEY);
    let pk1 = vault.public_key(1);
    // A wrong token: refused, and the token is not in the message.
    let dir = tempfile::tempdir().unwrap();
    let wrong = fake_vault::random_token();
    write_secret(&dir.path().join("vault-token"), &wrong);
    let path = write_config(dir.path(), &fake_vault::random_token(), &Opts::of(&vault));
    let err = format!(
        "{:#}",
        attenuo_server::build(&Config::load(&path).unwrap())
            .err()
            .unwrap()
    );
    assert!(err.contains("refused the credential"), "{err}");
    assert!(
        err.contains("its policy, the mount and the key name"),
        "{err}"
    );
    assert!(
        !err.contains(&wrong) && !err.contains(&vault.token()),
        "{err}"
    );

    // A key file and Vault together.
    let err = start_error(&vault, "", "private_key_pem_path = \"issuer.pem\"\n");
    assert!(
        err.contains("both private_key_pem_path and [issuer.vault]: the signing key is either"),
        "{err}"
    );
    // No pins: refused, and the kid to check is named.
    let err = start_error_with(
        &vault,
        &Opts {
            kids: Vec::new(),
            ..Opts::of(&vault)
        },
    );
    assert!(
        err.contains("expected_kids is empty") && err.contains(&kid(pk1)),
        "{err}"
    );
    // A key that is not the pinned one (Vault, or whoever answers for it, names another).
    let stranger = attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
        issuer: "https://attenuo.test".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: time::Duration::minutes(5),
    })
    .key_id();
    let err = start_error_with(
        &vault,
        &Opts {
            kids: vec![stranger],
            ..Opts::of(&vault)
        },
    );
    assert!(
        err.contains("not trusted to sign") && err.contains(&kid(pk1)),
        "{err}"
    );
    // A version Vault does not have.
    let err = start_error_with(
        &vault,
        &Opts {
            key_version: "7",
            ..Opts::of(&vault)
        },
    );
    assert!(err.contains("has no version 7"), "{err}");
    // A key that is not Ed25519.
    vault.set_key_type("ecdsa-p256");
    let err = start_error(&vault, "", "");
    assert!(err.contains("`ecdsa-p256`"), "{err}");
    vault.set_key_type("ed25519");
    // A self-test signature that does not verify.
    vault.set_mode(Mode::OtherKey);
    let err = start_error(&vault, "", "");
    assert!(err.contains("self-test"), "{err}");
    vault.set_mode(Mode::Normal);
    // Vault answers 404 (another mount).
    let err = start_error(&vault, "mount = \"elsewhere\"\n", "");
    assert!(err.contains("no such mount or key"), "{err}");
    // A standby redirects to the active node: not followed, and named.
    vault.set_mode(Mode::Standby);
    let err = start_error(&vault, "", "");
    assert!(
        err.contains("standby") && err.contains("https://vault-active.test:8200"),
        "{err}"
    );
    vault.set_mode(Mode::Normal);
    drop(vault);

    // The identity point, under which `R` = identity, `s` = 0 verifies for any message: the
    // self-test would pass, so the key is refused when it is read.
    let probe = FakeVault::start(MOUNT, KEY);
    probe.serve_identity_key();
    let mut identity = [0u8; 32];
    identity[0] = 1;
    let err = start_error_with(
        &probe,
        &Opts {
            kids: vec![kid(identity)],
            ..Opts::of(&probe)
        },
    );
    assert!(err.contains("small order"), "{err}");
    drop(probe);

    // Nothing listening.
    let vault = FakeVault::start(MOUNT, KEY);
    let closed = attenuo_proxy::testing::refused_addr();
    let opts = Opts {
        address: closed.url(""),
        ..Opts::of(&vault)
    };
    let token = vault.token();
    let dir = tempfile::tempdir().unwrap();
    write_secret(&dir.path().join("vault-token"), &token);
    let path = write_config(dir.path(), &fake_vault::random_token(), &opts);
    let err = format!(
        "{:#}",
        attenuo_server::build(&Config::load(&path).unwrap())
            .err()
            .unwrap()
    );
    assert!(err.contains("unavailable"), "{err}");
}

#[test]
fn startup_refuses_a_wait_above_the_bound() {
    let vault = FakeVault::start(MOUNT, KEY);
    let dir = tempfile::tempdir().unwrap();
    write_secret(&dir.path().join("vault-token"), &vault.token());
    // `timeout_ms` and `max_attempts` are written by `write_config`; this file sets its own.
    let path = dir.path().join("attenuo.toml");
    std::fs::write(
        &path,
        format!(
            "[issuer]\nissuer = \"https://attenuo.test\"\n\n[issuer.vault]\naddress = \"{}\"\n\
             key = \"{KEY}\"\ntoken_path = \"{}\"\nkey_version = 1\nexpected_kids = [\"{}\"]\n\
             timeout_ms = 1000\nmax_attempts = 3\n\n[audit]\nsqlite_path = \":memory:\"\n",
            vault.address(),
            dir.path().join("vault-token").display(),
            kid(vault.public_key(1)),
        ),
    )
    .unwrap();
    let err = format!(
        "{:#}",
        attenuo_server::build(&Config::load(&path).unwrap())
            .err()
            .unwrap()
    );
    assert!(
        err.contains("3200 ms") && err.contains("more than 2500 ms"),
        "{err}"
    );
    assert_eq!(
        vault.reads.load(Ordering::SeqCst),
        0,
        "nothing was asked of Vault"
    );
}

#[test]
fn startup_refuses_a_token_file_open_to_others_and_cleartext_off_loopback() {
    let vault = FakeVault::start(MOUNT, KEY);
    let dir = tempfile::tempdir().unwrap();
    let token_path = dir.path().join("vault-token");
    write_secret(&token_path, &vault.token());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let path = write_config(dir.path(), &fake_vault::random_token(), &Opts::of(&vault));
        let err = format!(
            "{:#}",
            attenuo_server::build(&Config::load(&path).unwrap())
                .err()
                .unwrap()
        );
        assert!(err.contains("token_path"), "{err}");
        assert!(!err.contains(&vault.token()), "{err}");
    }
    let path = write_config(
        dir.path(),
        &fake_vault::random_token(),
        &Opts {
            address: "http://vault.example:8200".into(),
            ..Opts::of(&vault)
        },
    );
    let err = format!(
        "{:#}",
        attenuo_server::build(&Config::load(&path).unwrap())
            .err()
            .unwrap()
    );
    assert!(err.contains("cleartext"), "{err}");
}
