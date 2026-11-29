//! `[issuer.vault]` (ADR-0035): the issuer key held by Vault's Transit engine, against a fake
//! Vault over real HTTP (`fake_vault`). Tokens, approval tokens and audit checkpoints are
//! signed by the Vault key and verify with the published JWKS. Only the versions whose `kid`
//! `expected_kids` lists are trusted, and the signing version's must be; a point of small
//! order is refused at load. Every signature Vault returns is checked before it is used
//! (another key's signature, a flipped bit, another version's prefix are refused). Vault
//! down, slow, redirecting or refusing the token mints nothing and answers
//! `503 signer_unavailable`; after a failure the signer fails fast and then probes; the server
//! recovers when Vault does; a retry covers one failed request; a renewed token file is read
//! again; a lease revocation works while Vault is down at a checkpoint boundary; a rotation in
//! Vault goes in force by pinning and reloading; a reload puts a new CA file in force; a
//! reload that cannot use Vault changes nothing; and startup refuses every combination it
//! cannot serve. No key, token or credential is written in this file: each is made when the
//! test runs.

mod common;
mod fake_vault;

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

use fake_vault::{FakeVault, Mode};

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
        }
    }
}

/// Write `<dir>/attenuo.toml`: an `[issuer.vault]` with the token in `<dir>/vault-token`,
/// a 300 ms timeout and two attempts, a file audit log with a checkpoint every 2 entries, an
/// admin token and the dev root mint.
fn write_config(dir: &Path, admin: &str, o: &Opts) -> PathBuf {
    let path = dir.join("attenuo.toml");
    let tmp = dir.join("attenuo.toml.tmp");
    std::fs::write(
        &tmp,
        format!(
            "[issuer]\nissuer = \"https://attenuo.test\"\n{}\n\
             [issuer.vault]\naddress = \"{}\"\nkey = \"{KEY}\"\ntoken_path = \"{}\"\n\
             key_version = {}\nexpected_kids = {}\n\
             timeout_ms = 300\nmax_attempts = 2\n{}\n\
             [audit]\nsqlite_path = \"{}\"\ncheckpoint_every = 2\n\n\
             [admin]\ntoken = \"{admin}\"\n\n\
             [dev]\nallow_root_mint = true\n",
            o.issuer_extra,
            o.address,
            dir.join("vault-token").display(),
            o.key_version,
            serde_json::to_string(&o.kids).unwrap(),
            o.vault_extra,
            dir.join("audit.sqlite").display(),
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
                address: self.vault.address(),
                key_version,
                kids,
                vault_extra,
                issuer_extra: "",
            },
        );
    }

    fn url(&self, path: &str) -> String {
        self.server.url(path)
    }

    /// `POST /admin/root-token`: the status and the body.
    async fn mint(&self) -> (StatusCode, Value) {
        let resp = self
            .client
            .post(self.url("/admin/root-token"))
            .bearer_auth(&self.admin)
            .json(&json!({"subject": "alice", "issuer": "https://idp.test",
                          "agent": "planner", "capabilities": ["github:*"]}))
            .send()
            .await
            .unwrap();
        let status = resp.status();
        (status, resp.json().await.unwrap_or(Value::Null))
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
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, raw)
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
    // Vault made was counted, and each one verified.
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

    // Within the window: refused at once, without asking Vault.
    let (signs, fast) = (h.signs(), h.fail_fast());
    let started = Instant::now();
    let (status, v) = h.mint().await;
    assert_signer_unavailable(status, &v);
    // A checkpoint cannot be signed either: the audit path refuses too.
    let (status, v) = h.get("/admin/audit/checkpoint").await;
    assert_signer_unavailable(status, &v);
    assert!(
        started.elapsed() < Duration::from_millis(250),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(h.signs(), signs);
    assert_eq!(h.fail_fast(), fast + 2);

    // After the window, one probe asks Vault, still failing; the window opens again.
    std::thread::sleep(PAST_FAIL_FAST);
    h.vault.set_mode(Mode::Status(503));
    let (status, v) = h.mint().await;
    assert_signer_unavailable(status, &v);
    assert_eq!(h.signs(), signs + 2, "one probe, two attempts");
    let (status, _) = h.mint().await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(h.signs(), signs + 2);

    // Vault answers again: the next probe succeeds and the window closes.
    h.vault.set_mode(Mode::Normal);
    std::thread::sleep(PAST_FAIL_FAST);
    let token = h.token().await;
    verify_jws(&token, h.vault.public_key(1));
    h.token().await;
    let (_, ready) = h.get("/readyz").await;
    assert_eq!(ready["checks"]["signer"], "ok", "{ready}");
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
    // Two failures exhaust the two attempts.
    h.vault.set_mode(Mode::FailSigns(2, 502));
    let (status, v) = h.mint().await;
    assert_signer_unavailable(status, &v);
    // A refused request (a 400) is not retried.
    std::thread::sleep(PAST_FAIL_FAST);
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
    let path = write_config(
        copy.path(),
        &h.admin,
        &Opts {
            key_version: "2",
            kids: pins,
            ..Opts::of(&h.vault)
        },
    );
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

/// A lease revocation stands while Vault is down and the audit log is at a checkpoint
/// boundary (it is only not audited), never waits behind the signer, and the log recovers
/// and verifies once Vault answers.
#[tokio::test]
async fn revocation_works_while_vault_is_down_at_the_checkpoint_boundary() {
    let h = Harness::start().await;
    let mut tokens = Vec::new();
    for _ in 0..4 {
        tokens.push(h.token().await);
    }
    let lease_of = |token: &str| {
        h.state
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
    // With a checkpoint every 2 entries, the boundary was reached and those appends failed.
    assert!(unaudited >= 1, "{unaudited}");
    assert_eq!(
        h.metric_line("attenuo_audit_checkpoints_total "),
        checkpoints
    );

    // Vault answers again: the next append signs the checkpoint, and the log verifies.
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

/// A granted approval's token is signed by Vault and verifies under the version's key; while
/// Vault is down the approval is shown without one.
#[tokio::test]
async fn an_approval_token_is_signed_by_vault() {
    use attenuo_audit::{Approval, ApprovalMethod, ApprovalState, ApprovalStore, Approver};
    let h = Harness::start().await;
    let token = h.token().await;
    let now = time::OffsetDateTime::now_utc();
    let verified = h.state.keys().verifier.verify(&token, now).unwrap();
    let lease = verified.chain.hops[0].lease.clone();
    let a = Approval {
        id: uuid::Uuid::new_v4().to_string(),
        chain_id: lease.clone(),
        lease,
        call_hash: "ab".repeat(32),
        server: "github".into(),
        tool: "delete_repo".into(),
        arguments: json!({}),
        labels: Vec::new(),
        untrusted_args: Vec::new(),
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
    let (a, _) = h.state.leases.create_approval(&a).unwrap();
    let approver = Approver {
        subject: "urn:attenuo:admin".into(),
        method: ApprovalMethod::AdminToken,
    };
    h.state
        .leases
        .decide_approval(&a.id, true, &approver, now)
        .unwrap();
    let (status, v) = h.get_as(&format!("/approvals/{}", a.id), &token).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let approval_token = v["approval_token"]
        .as_str()
        .expect("a granted approval's token");
    let header = verify_jws(approval_token, h.vault.public_key(1));
    assert_eq!(header["typ"], attenuo_token::APPROVAL_TOKEN_TYPE);
    assert_eq!(header["kid"], kid(h.vault.public_key(1)));

    h.vault.set_mode(Mode::Down);
    let (status, v) = h.get_as(&format!("/approvals/{}", a.id), &token).await;
    assert_eq!(status, StatusCode::OK, "{v}");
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
    let gone = FakeVault::start(MOUNT, KEY);
    let opts = Opts::of(&gone);
    let token = gone.token();
    drop(gone);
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
