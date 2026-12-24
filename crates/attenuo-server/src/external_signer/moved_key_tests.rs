//! The issuer key moves between Vault, Google Cloud KMS and a file by keys reloads, and the
//! server keeps one limit on signatures all the while. The limiter goes by a clock moved by
//! hand, so while a test does not move it, each signature is one slot less and nothing comes
//! back.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::StatusCode;
use serde_json::{json, Value};
use tower::ServiceExt as _;

use super::limiter::{with_manual_time, Limiter, ManualTime};
use super::test_vault::TestVault;
use crate::config::Config;
use crate::issuer_keys::IssuerKeys;
use crate::state::AppState;

/// The fake of the integration tests, for the crate's own.
#[allow(dead_code, unreachable_pub)]
#[path = "../../tests/fake_gcp_kms/mod.rs"]
mod fake_gcp_kms;
use fake_gcp_kms::{FakeGcp, Mode};

/// Both key services, and the config file of a server over them.
struct Bed {
    root: PathBuf,
    _tmp: tempfile::TempDir,
    admin: String,
    vault: TestVault,
    gcp: FakeGcp,
}

/// A server of the bed.
struct Server {
    state: Arc<AppState>,
    app: axum::Router,
    limiter: Arc<Limiter>,
    time: Arc<ManualTime>,
}

impl Bed {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let vault = TestVault::start();
        crate::state::write_private_key(&tmp.path().join("vault-token"), vault.token()).unwrap();
        Self {
            root: tmp.path().to_path_buf(),
            _tmp: tmp,
            admin: uuid::Uuid::new_v4().simple().to_string(),
            vault,
            gcp: FakeGcp::start(),
        }
    }

    fn path(&self) -> PathBuf {
        self.root.join("attenuo.toml")
    }

    /// `[issuer]` with the key in Vault.
    fn vault(&self, limit: Option<u32>) -> String {
        let limit = limit.map_or(String::new(), |l| {
            format!("max_signatures_per_second = {l}\n")
        });
        format!(
            "[issuer.vault]\naddress = \"{}\"\nkey = \"issuer\"\nkey_version = 1\n\
             expected_kids = [\"{}\"]\ntoken_path = \"{}\"\n{limit}",
            self.vault.address(),
            self.vault.kid("issuer"),
            self.root.join("vault-token").display(),
        )
    }

    /// `[issuer]` with the key at Google, where a limit is always set.
    fn google(&self, limit: u32) -> String {
        format!(
            "[issuer.gcp_kms]\nkey = \"{}\"\nkey_version = 1\nexpected_kids = [\"{}\"]\n\
             token_signing = \"direct\"\nmax_signatures_per_second = {limit}\n\
             credentials = \"metadata\"\nendpoint = \"{}\"\n",
            self.gcp.key(),
            attenuo_token::Issuer::public_key_id(self.gcp.public_key(1)),
            self.gcp.endpoint(),
        )
    }

    /// `[issuer]` with the key in a file.
    fn file(&self) -> String {
        let key = attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
            issuer: "https://attenuo.example".into(),
            audience: "attenuo".into(),
            max_depth: 4,
            default_ttl: time::Duration::minutes(5),
        });
        let path = self.root.join("issuer.pem");
        if !path.exists() {
            crate::state::write_private_key(&path, &key.private_key_pem()).unwrap();
        }
        format!("[issuer]\nprivate_key_pem_path = \"{}\"\n", path.display())
    }

    fn write(&self, issuer: &str) {
        let text = format!(
            "[server]\nlisten = \"127.0.0.1:0\"\npublic_url = \"https://attenuo.example\"\n\
             [admin]\ntoken = \"{}\"\n[audit]\nsqlite_path = \"{}\"\n{issuer}",
            self.admin,
            self.root.join("audit.sqlite").display(),
        );
        std::fs::write(self.path(), text).unwrap();
    }

    fn start(&self, issuer: &str) -> Server {
        self.write(issuer);
        let config = Config::load(&self.path()).unwrap();
        let (state, time) = with_manual_time(|| AppState::from_config(&config).unwrap());
        let state = Arc::new(state);
        Server {
            app: crate::router(Arc::clone(&state), Vec::new(), &config),
            limiter: Arc::clone(&state.signature_limiter),
            state,
            time,
        }
    }

    /// Both services together.
    fn signatures(&self) -> usize {
        self.vault.signatures() + self.gcp.signs()
    }

    /// Reload the keys as `issuer` has them.
    async fn reload(&self, server: &Server, issuer: &str) -> (StatusCode, Value) {
        self.write(issuer);
        let request = axum::http::Request::post("/admin/keys/reload")
            .header("authorization", format!("Bearer {}", self.admin))
            .header("content-type", "application/json")
            .body(Body::from(
                "{\"allow_drop_current\": true, \"allow_drop_audit_key\": true}",
            ))
            .unwrap();
        let resp = server.app.clone().oneshot(request).await.unwrap();
        let status = resp.status();
        let body = axum::body::to_bytes(resp.into_body(), 1 << 20).await;
        let body = serde_json::from_slice(&body.unwrap()).unwrap();
        (status, body)
    }

    /// [`Bed::reload`], which must go through: the limit it says is in force now, and the one
    /// before. The record of the reload says the same as the answer.
    async fn move_to(&self, server: &Server, issuer: &str) -> [Option<Value>; 2] {
        let (status, body) = self.reload(server, issuer).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let mut args = json!({ "path": self.path() });
        for member in [
            "signing_kid",
            "previous_signing_kid",
            "changed",
            "verifying_kids",
            "added",
            "removed",
            "restart_needed",
            "max_signatures_per_second",
            "previous_max_signatures_per_second",
        ] {
            if let Some(value) = body.get(member) {
                args[member] = value.clone();
            }
        }
        let log = Arc::clone(&server.state.tenants().default_tenant().stores.audit);
        let records = attenuo_audit::AuditSink::range(&*log, 1, 1_000).unwrap();
        let record = &records.last().unwrap().record;
        assert_eq!(body["audit_id"], json!(record.id));
        let call = attenuo_core::ToolCall::new(crate::routes::AUDIT_SERVER, &record.tool, args);
        assert_eq!(record.arguments_digest, call.arguments_digest());
        [
            "max_signatures_per_second",
            "previous_max_signatures_per_second",
        ]
        .map(|field| body.get(field).cloned())
    }
}

impl Server {
    fn keys(&self) -> Arc<IssuerKeys> {
        self.state.tenants().default_tenant().keys()
    }

    /// Sign as tokens are until none is left for them: how many there were.
    fn use_up(&self, keys: &IssuerKeys) -> usize {
        (0..10_000)
            .take_while(|_| keys.issuer.secret_material().is_ok())
            .count()
    }
}

/// From Vault to Google and back the server has one limiter: no move fills it again, the signer
/// in use before takes from it beside the new one, and each change of the limit is named in the
/// answer and in the record.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_limiter_holds_over_a_move_to_google_and_back() {
    let bed = Bed::new();
    let s = bed.start(&bed.vault(Some(100)));
    let spent = |when: &str| {
        assert!(Arc::ptr_eq(&s.limiter, &s.state.signature_limiter));
        assert_eq!(s.time.passed(), Duration::ZERO, "{when}");
        assert_eq!(s.limiter.counted(), ["default"], "{when}");
        let slots = usize::try_from(s.limiter.slots()).unwrap();
        assert_eq!(slots + bed.signatures(), 100, "{when}");
    };
    spent("a start with Vault");
    let old = s.keys();

    // The same limit is no change, and is not named.
    assert_eq!(bed.move_to(&s, &bed.google(100)).await, [None, None]);
    assert_eq!(s.keys().issuer.signer_backend(), Some("gcp_kms"));
    assert_eq!(bed.gcp.signs(), 2, "the self-test alone");
    spent("a move to Google");
    old.issuer.self_test().unwrap();
    spent("a signature of the key in Vault, asked for before the move");
    assert_eq!(bed.move_to(&s, &bed.vault(Some(100))).await, [None, None]);
    spent("a move back to Vault");

    // Another limit goes in force with the move, for the signer there was too.
    let named = bed.move_to(&s, &bed.google(10)).await;
    assert_eq!(named, [Some(json!(10)), Some(json!(100))]);
    assert_eq!(s.limiter.rate(), Some(10));
    assert_eq!(s.use_up(&old), 8, "all but the fifth kept for the log");
    assert!(s.keys().issuer.self_test().is_err());
    // The signer at Google holds a share of the default tenant's by itself.
    drop(old);
    assert_eq!(s.limiter.counted(), ["default"]);

    // Refused: the keys and the limit stay.
    bed.gcp.set_mode(Mode::Down);
    let (status, body) = bed.reload(&s, &bed.google(50)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["code"], "keys_signer_failed");
    assert_eq!(s.limiter.rate(), Some(10));
    bed.gcp.set_mode(Mode::Normal);

    // Back to a Vault with no limit, and to Google, where there always is one.
    let named = bed.move_to(&s, &bed.vault(None)).await;
    assert_eq!(named, [Some(Value::Null), Some(json!(10))]);
    assert_eq!(s.limiter.rate(), None);
    let old = s.keys();
    let named = bed.move_to(&s, &bed.google(20)).await;
    assert_eq!(named, [Some(json!(20)), Some(Value::Null)]);
    assert_eq!(s.use_up(&old), 16, "the signer that had no limit has one");
    drop(old);
    assert_eq!(s.limiter.counted(), ["default"]);

    // A key file has no limit of its own, and leaves the one there is.
    assert_eq!(bed.move_to(&s, &bed.file()).await, [None, None]);
    assert_eq!(s.limiter.rate(), Some(20));
    assert!(s.limiter.counted().is_empty());
    assert_eq!(bed.move_to(&s, &bed.google(20)).await, [None, None]);
}

/// A server that started with a key file has no limit until a reload moves the key to Google.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_first_limit_comes_with_the_move_from_a_file() {
    let bed = Bed::new();
    let s = bed.start(&bed.file());
    assert_eq!(s.limiter.rate(), None);
    let named = bed.move_to(&s, &bed.google(10)).await;
    assert_eq!(named, [Some(json!(10)), Some(Value::Null)]);
    assert!(Arc::ptr_eq(&s.limiter, &s.state.signature_limiter));
    assert_eq!(s.use_up(&s.keys()), 8);
}

/// With the key at Google, tokens leave the audit log its fifth of the limit, and a keys reload
/// gets its self-test signed when nothing is left: it owes the slots, and the audit log waits
/// for the ones after them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_audit_log_keeps_its_part_with_the_key_at_google() {
    let bed = Bed::new();
    let s = bed.start(&bed.google(10));
    // The self-test and the secret material of the start.
    assert_eq!(bed.gcp.signs(), 3);
    assert_eq!(s.use_up(&s.keys()), 5);
    assert_eq!(s.limiter.slots(), 2, "what is kept for the audit log");
    let log = s.keys().issuer.detached_signer();
    for _ in 0..2 {
        log.sign("test-log", b"a checkpoint").unwrap();
    }
    assert_eq!((s.limiter.slots(), bed.gcp.signs()), (0, 10));
    assert_eq!(s.time.passed(), Duration::ZERO);

    let named = bed.move_to(&s, &bed.google(10)).await;
    assert_eq!(named, [None, None]);
    assert_eq!(s.time.passed(), Duration::ZERO, "the reload waited");
    assert_eq!(bed.gcp.signs(), 12);
    // Two slots are owed, and the third to come in is the log's: 300 ms at ten a second.
    s.keys()
        .issuer
        .detached_signer()
        .sign("test-log", b"the next")
        .unwrap();
    assert_eq!(s.time.passed(), Duration::from_millis(300));
}
