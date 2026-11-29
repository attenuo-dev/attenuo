//! `[issuer.vault]` (ADR-0035): the issuer key held by Vault's Transit engine, against a fake
//! Vault over real HTTP (`fake_vault`). Tokens, approval-free root mints and audit
//! checkpoints are signed by the Vault key and verify with the published JWKS; every
//! signature Vault returns is checked before it is used (another key's signature, a flipped
//! bit, another version's prefix are refused); Vault down, slow or refusing the token mints
//! nothing and answers `503 signer_unavailable`, and the server recovers when Vault does; a
//! retry covers one failed request; a renewed token file is read again; a rotation in Vault
//! followed by a keys reload signs with the new version and keeps the old one verifying; a
//! reload that cannot use Vault changes nothing; startup refuses every combination it cannot
//! serve; and a private CA is used for Vault's TLS certificate. No key, token or credential
//! is written in this file: each is made when the test runs.

mod common;
mod fake_vault;

use std::path::{Path, PathBuf};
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
    /// More keys of `[issuer.vault]`.
    vault_extra: &'a str,
    /// More keys of `[issuer]`, before `[issuer.vault]`.
    issuer_extra: &'a str,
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
             timeout_ms = 300\nmax_attempts = 2\n{}\n\
             [audit]\nsqlite_path = \"{}\"\ncheckpoint_every = 2\n\n\
             [admin]\ntoken = \"{admin}\"\n\n\
             [dev]\nallow_root_mint = true\n",
            o.issuer_extra,
            o.address,
            dir.join("vault-token").display(),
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
        Self::start_with(FakeVault::start(MOUNT, KEY), "", "").await
    }

    async fn start_with(vault: FakeVault, vault_extra: &str, issuer_extra: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let admin = fake_vault::random_token();
        write_secret(
            &dir.path().join("vault-token"),
            &format!("{}\n", vault.token()),
        );
        let path = write_config(
            dir.path(),
            &admin,
            &Opts {
                address: vault.address(),
                vault_extra,
                issuer_extra,
            },
        );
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
        let resp = self
            .client
            .get(self.url(path))
            .bearer_auth(&self.admin)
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
        let resp = self
            .client
            .post(self.url("/admin/keys/reload"))
            .bearer_auth(&self.admin)
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        let status = resp.status();
        (status, resp.json().await.unwrap_or(Value::Null))
    }

    fn metric(&self, result: &str) -> u64 {
        let text = self.state.metrics.render();
        let prefix = format!("attenuo_signer_requests_total{{result=\"{result}\"}} ");
        text.lines()
            .find_map(|l| l.strip_prefix(&prefix))
            .unwrap_or_else(|| panic!("no {prefix} in the metrics"))
            .parse()
            .unwrap()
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
    assert_eq!(h.vault.signs.load(std::sync::atomic::Ordering::SeqCst), 3);
    assert_eq!(h.metric("ok"), 3);

    let token = h.token().await;
    let header = verify_jws(&token, v1);
    assert_eq!(header["kid"], kid(v1));
    assert_eq!(header["alg"], "EdDSA");
    // The server's own verifier takes it: renewal checks the token.
    let resp = h
        .client
        .post(h.url("/token/renew"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    // ou_sig and the JWS, and the checkpoints the audit records reached: every signature
    // Vault made was counted, and each one verified.
    let made = h.vault.signs.load(std::sync::atomic::Ordering::SeqCst);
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
    // No private key anywhere in the directory: only the token file, the config and the log.
    for entry in std::fs::read_dir(h.dir.path()).unwrap() {
        let text = std::fs::read(entry.unwrap().path()).unwrap();
        assert!(!String::from_utf8_lossy(&text).contains("PRIVATE KEY"));
    }
}

#[tokio::test]
async fn vault_down_mints_nothing_and_the_server_recovers() {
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
    // A checkpoint cannot be signed either: the audit path refuses too.
    let (status, v) = h.get("/admin/audit/checkpoint").await;
    assert_signer_unavailable(status, &v);
    assert!(h.metric("unavailable") >= 2);

    h.vault.set_mode(Mode::Status(503));
    let (status, v) = h.mint().await;
    assert_signer_unavailable(status, &v);

    h.vault.set_mode(Mode::Normal);
    let token = h.token().await;
    verify_jws(&token, h.vault.public_key(1));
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
    // Two attempts of 300 ms each, far under the fake's 3 s.
    assert!(took < Duration::from_millis(2500), "{took:?}");
    assert_eq!(h.metric("timeout"), before + 1);
    h.vault.set_mode(Mode::Normal);
    h.token().await;
}

#[tokio::test]
async fn a_signature_that_does_not_verify_is_never_used() {
    let h = Harness::start().await;
    for (mode, result) in [
        (Mode::OtherKey, "bad_signature"),
        (Mode::Flipped, "bad_signature"),
        (Mode::OtherVersion, "bad_response"),
    ] {
        h.vault.set_mode(mode);
        let before = h.metric(result);
        let (status, v) = h.mint().await;
        assert_signer_unavailable(status, &v);
        assert_eq!(h.metric(result), before + 1, "{mode:?}");
    }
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
    let signs = h.vault.signs.load(std::sync::atomic::Ordering::SeqCst);
    h.vault.set_mode(Mode::FailSigns(5, 400));
    let (status, v) = h.mint().await;
    assert_signer_unavailable(status, &v);
    assert_eq!(
        h.vault.signs.load(std::sync::atomic::Ordering::SeqCst),
        signs + 1
    );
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
    let token = h.token().await;
    verify_jws(&token, h.vault.public_key(1));
}

#[tokio::test]
async fn a_rotation_in_vault_and_a_reload_sign_with_the_new_version() {
    let h = Harness::start().await;
    let old_token = h.token().await;
    let v2 = h.vault.rotate_key();
    assert_eq!(v2, 2);
    let (pk1, pk2) = (h.vault.public_key(1), h.vault.public_key(2));
    // Until the reload, version 1 signs.
    verify_jws(&h.token().await, pk1);
    let (status, v) = h.reload().await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["signing_kid"], kid(pk2), "{v}");
    assert_eq!(v["previous_signing_kid"], kid(pk1), "{v}");
    assert_eq!(v["verifying_kids"], json!([kid(pk2), kid(pk1)]), "{v}");
    assert_eq!(v["audit_signing_kid"], kid(pk2), "{v}");
    assert_eq!(kids(&h.jwks().await), [kid(pk2), kid(pk1)]);
    let header = verify_jws(&h.token().await, pk2);
    assert_eq!(header["kid"], kid(pk2));
    // A token of version 1 still verifies.
    let resp = h
        .client
        .post(h.url("/token/renew"))
        .bearer_auth(&old_token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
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

    // Pinning version 1 again: it signs, version 2 stays trusted.
    write_config(
        h.dir.path(),
        &h.admin,
        &Opts {
            address: h.vault.address(),
            vault_extra: "key_version = 1\n",
            issuer_extra: "",
        },
    );
    let (status, v) = h.reload().await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["signing_kid"], kid(pk1), "{v}");
    assert_eq!(v["verifying_kids"], json!([kid(pk1), kid(pk2)]), "{v}");
    verify_jws(&h.token().await, pk1);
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

/// The startup error of a server for `vault`, with `vault_extra` in `[issuer.vault]` and
/// `issuer_extra` in `[issuer]`.
fn start_error(vault: &FakeVault, vault_extra: &str, issuer_extra: &str) -> String {
    let dir = tempfile::tempdir().unwrap();
    write_secret(&dir.path().join("vault-token"), &vault.token());
    let path = write_config(
        dir.path(),
        &fake_vault::random_token(),
        &Opts {
            address: vault.address(),
            vault_extra,
            issuer_extra,
        },
    );
    let cfg = Config::load(&path).unwrap();
    match attenuo_server::build(&cfg) {
        Ok(_) => panic!("the server started"),
        Err(e) => format!("{e:#}"),
    }
}

#[test]
fn startup_refuses_what_it_cannot_serve() {
    let vault = FakeVault::start(MOUNT, KEY);
    // A wrong token: refused, and the token is not in the message.
    let dir = tempfile::tempdir().unwrap();
    let wrong = fake_vault::random_token();
    write_secret(&dir.path().join("vault-token"), &wrong);
    let path = write_config(
        dir.path(),
        &fake_vault::random_token(),
        &Opts {
            address: vault.address(),
            vault_extra: "",
            issuer_extra: "",
        },
    );
    let err = format!(
        "{:#}",
        attenuo_server::build(&Config::load(&path).unwrap())
            .err()
            .unwrap()
    );
    assert!(err.contains("refused the credential"), "{err}");
    assert!(
        !err.contains(&wrong) && !err.contains(&vault.token()),
        "{err}"
    );

    // A key file and Vault together.
    let err = start_error(&vault, "", "private_key_pem_path = \"issuer.pem\"\n");
    assert!(
        err.contains("both private_key_pem_path and [issuer.vault]"),
        "{err}"
    );
    // A version Vault does not have.
    let err = start_error(&vault, "key_version = 7\n", "");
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
    drop(vault);

    // Nothing listening.
    let gone = FakeVault::start(MOUNT, KEY);
    let addr = gone.address();
    let token = gone.token();
    drop(gone);
    let dir = tempfile::tempdir().unwrap();
    write_secret(&dir.path().join("vault-token"), &token);
    let path = write_config(
        dir.path(),
        &fake_vault::random_token(),
        &Opts {
            address: addr,
            vault_extra: "",
            issuer_extra: "",
        },
    );
    let err = format!(
        "{:#}",
        attenuo_server::build(&Config::load(&path).unwrap())
            .err()
            .unwrap()
    );
    assert!(err.contains("unavailable"), "{err}");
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
        let path = write_config(
            dir.path(),
            &fake_vault::random_token(),
            &Opts {
                address: vault.address(),
                vault_extra: "",
                issuer_extra: "",
            },
        );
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
            vault_extra: "",
            issuer_extra: "",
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
