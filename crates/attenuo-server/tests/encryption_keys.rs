//! `GET /admin/encryption/keys`: the key bundle of a store whose keys are wrapped by a real
//! key file and by a (fake) Vault. The bundle is the rows and nothing else, no key is in it in
//! any encoding, and the key service is not asked. Each bundle given out has its record in the
//! audit log, and without the record there is no bundle.

#![cfg(unix)]

mod common;
mod fake_vault;

use std::sync::Arc;
use std::time::{Duration, Instant};

use attenuo_audit::seal::{IndexKey, SealingDek};
use attenuo_audit::{AuditEntry, CommitFault, KeyBundle, KeyRow, KeyRowPurpose, KeyRowState};
use attenuo_core::{Decision, DecisionRecord, RecordKind, TenantId};
use attenuo_kms::vault::{VaultConnection, VaultSettings, VaultWrapper};
use attenuo_kms::{FileWrapper, KeyPurpose, KeyWrapper, WrapContext};
use attenuo_proxy::testing::{spawn_router, Spawned};
use attenuo_server::{AppState, Config};
use base64::engine::general_purpose::{STANDARD, URL_SAFE};
use base64::Engine as _;
use fake_vault::wrap::Op;
use fake_vault::FakeVault;
use reqwest::StatusCode;
use serde_json::{json, Value};
use time::OffsetDateTime;

const ADMIN: &str = "encryption-keys-test-token";
const PATH: &str = "/admin/encryption/keys";
const TOOL: &str = "admin.encryption.keys.export";
const POLICIES: &str = "policies.cedar";

struct Harness {
    server: Spawned,
    state: Arc<AppState>,
    dir: tempfile::TempDir,
}

impl Harness {
    async fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.audit.sqlite_path = dir.path().join("a.db").to_string_lossy().into_owned();
        cfg.admin.token = Some(ADMIN.into());
        let policies = dir.path().join(POLICIES);
        std::fs::write(&policies, "").unwrap();
        cfg.policy.policies_path = Some(policies);
        let (router, state) = attenuo_server::build(&cfg).unwrap();
        Self {
            server: spawn_router(router).await.unwrap(),
            state,
            dir,
        }
    }

    fn policies(&self) -> std::path::PathBuf {
        self.dir.path().join(POLICIES)
    }

    async fn get(&self) -> reqwest::Response {
        let request = reqwest::Client::new().get(self.server.url(PATH));
        request.bearer_auth(ADMIN).send().await.unwrap()
    }

    fn insert(&self, tenant: &TenantId, row: &KeyRow) {
        let store = self.state.unscoped_leases();
        assert!(store.insert_key_row(tenant, row).unwrap());
    }

    fn head(&self) -> Option<AuditEntry> {
        self.state.unscoped_audit().head().unwrap()
    }

    /// The records of bundles given out in the default chain, oldest first.
    fn exports(&self) -> Vec<DecisionRecord> {
        let log = self.state.unscoped_audit();
        let entries = log.range(1, 1000).unwrap().into_iter();
        let records = entries.map(|e| e.record);
        records.filter(|r| r.tool == TOOL).collect()
    }

    /// One wrapped key of the default tenant, so that there is a bundle to give.
    fn one_key(&self) {
        let kek = key_file(self.dir.path());
        let tenant = TenantId::default_tenant();
        let (row, _) = new_key(&kek, &tenant, "dek-1", KeyRowPurpose::Dek, 0);
        self.insert(&tenant, &row);
    }
}

/// No key and no bundle is in `body`, an answer in place of one.
#[track_caller]
fn no_bundle(body: &str) {
    let v: Value = serde_json::from_str(body).unwrap();
    assert!(v.get("keys").is_none(), "{v}");
    assert!(!body.contains("wrapped") && !body.contains("dek-1"), "{v}");
}

/// A new key `id` of `tenant` wrapped by `kek`, and its bytes.
fn new_key(
    kek: &dyn KeyWrapper,
    tenant: &TenantId,
    id: &str,
    purpose: KeyRowPurpose,
    minute: i64,
) -> (KeyRow, [u8; 32]) {
    let name = tenant.as_str();
    let (material, commitment, of) = match purpose {
        KeyRowPurpose::Dek => {
            let (key, material) = SealingDek::generate(name, id).unwrap();
            (material, key.commitment(), KeyPurpose::Dek)
        }
        KeyRowPurpose::Index => {
            let (key, material) = IndexKey::generate(name, id).unwrap();
            (material, key.commitment(), KeyPurpose::Index)
        }
    };
    let ctx = WrapContext::new(name, id, of).unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    let wrapped = kek.wrap(material.expose(), &ctx, deadline).unwrap();
    let row = KeyRow {
        id: id.into(),
        purpose,
        kek_backend: kek.backend().into(),
        kek_ref: kek.key_ref().into(),
        kek_version: wrapped.kek_version(),
        wrapped: wrapped.as_bytes().to_vec(),
        commitment: commitment.to_string(),
        state: KeyRowState::Active,
        claimed_by: Some(format!("node-a/{}", "0".repeat(32))),
        claimed_epoch: Some(4),
        created_at: OffsetDateTime::UNIX_EPOCH + time::Duration::minutes(29_000_000 + minute),
        retired_at: None,
    };
    (row, *material.expose())
}

/// The ways `key` could be written in a text: hex, a list of numbers, and base64 of both
/// alphabets wherever in a longer value the key starts.
fn encodings(key: &[u8; 32]) -> Vec<String> {
    let hex = hex::encode(key);
    let numbers = |sep: &str| key.map(|b| b.to_string()).join(sep);
    let mut out = vec![hex.to_uppercase(), hex, numbers(","), numbers(", ")];
    for skip in 0..3 {
        // Whole groups of three bytes, so that the text does not hang on what is around them.
        let part = &key[skip..skip + 27];
        out.extend([STANDARD.encode(part), URL_SAFE.encode(part)]);
    }
    out
}

fn vault(dir: &std::path::Path) -> (FakeVault, VaultWrapper) {
    use std::os::unix::fs::PermissionsExt as _;
    let vault = FakeVault::start("transit", "issuer");
    vault.make_wrap_key("kek");
    let token_path = dir.join("vault-token");
    std::fs::write(&token_path, vault.token()).unwrap();
    std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let connection = VaultConnection::open(VaultSettings {
        section: "[encryption.vault]",
        address: &vault.address(),
        mount: "transit",
        namespace: None,
        token_path: &token_path,
        roots: None,
        timeout: Duration::from_secs(5),
    })
    .unwrap();
    let kek = VaultWrapper::new(&connection, "[encryption.vault]", "kek").unwrap();
    (vault, kek)
}

fn key_file(dir: &std::path::Path) -> FileWrapper {
    use std::os::unix::fs::PermissionsExt as _;
    let path = dir.join("kek");
    std::fs::write(&path, STANDARD.encode([7u8; 32])).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    FileWrapper::open(&path).unwrap()
}

/// With each backend: the answer reads as a strict bundle that is the store's rows of this
/// tenant in order, holds no key in any encoding, and is made without the key service.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_bundle_is_the_rows_and_no_key_with_either_backend() {
    let h = Harness::start().await;
    let default = TenantId::default_tenant();
    let (vault, vault_kek) = vault(h.dir.path());
    let file_kek = key_file(h.dir.path());

    let mut rows = Vec::new();
    let mut keys = Vec::new();
    let keks: [&dyn KeyWrapper; 2] = [&vault_kek, &file_kek];
    for (n, kek) in keks.into_iter().enumerate() {
        for (m, purpose) in [KeyRowPurpose::Index, KeyRowPurpose::Dek]
            .into_iter()
            .enumerate()
        {
            let id = format!("{}-{}", kek.backend(), purpose.as_str());
            let minute = i64::try_from(10 - 2 * n - m).unwrap();
            let (row, key) = new_key(kek, &default, &id, purpose, minute);
            h.insert(&default, &row);
            rows.push(row);
            keys.push(key);
        }
    }
    // Another tenant's key is no part of the answer.
    let other = TenantId::parse("other").unwrap();
    let (row, _) = new_key(&file_kek, &other, "other-dek", KeyRowPurpose::Dek, 0);
    h.insert(&other, &row);
    let calls = vault.calls(Op::Decrypt);
    assert!(h.head().is_none());

    let answer = h.get().await;
    assert_eq!(answer.status(), StatusCode::OK);
    assert_eq!(answer.headers()["content-type"], "application/json");
    assert_eq!(answer.headers()["cache-control"], "no-store");
    let text = answer.text().await.unwrap();
    let bundle = KeyBundle::parse(&text).unwrap();
    assert_eq!(bundle.tenant(), &default);
    rows.sort_by_key(|r| r.created_at);
    assert_eq!(bundle.keys(), rows);
    assert_eq!(bundle.keys()[0].id, "file-dek", "the oldest first");

    let lower = text.to_lowercase();
    for key in &keys {
        for form in encodings(key) {
            assert!(!text.contains(&form), "a key is in the answer");
            // Whatever the case of the text.
            assert!(
                !lower.contains(&form.to_lowercase()),
                "a key is in the answer"
            );
        }
    }
    // The search finds what is there: the bytes of a commitment.
    let there = hex::decode(&rows[0].commitment).unwrap();
    let there = encodings(&there.try_into().unwrap());
    assert!(there.iter().any(|form| text.contains(form)));

    assert_eq!(
        vault.calls(Op::Decrypt),
        calls,
        "no call of the key service"
    );

    // The record of it is in the log: who took it, when and how many keys, which one not.
    let record = h.head().unwrap().record;
    assert_eq!(
        (record.kind, record.tool.as_str(), record.server.as_str()),
        (RecordKind::Admin, TOOL, "attenuo")
    );
    assert_eq!(record.originating_subject, "urn:attenuo:admin");
    assert_eq!(
        (&record.decision, record.reason.as_str()),
        (&Decision::Allow, "admin_action")
    );
    let arguments = json!({ "keys": 4 });
    assert_eq!(
        record.arguments_digest,
        attenuo_core::digest::sha256_json(&arguments)
    );
    assert_eq!(record.at, bundle.exported_at());
    let text = serde_json::to_string(&record).unwrap();
    for row in &rows {
        assert!(!text.contains(&row.id), "{text}");
    }
    // Every call has its own.
    assert_eq!(h.get().await.status(), StatusCode::OK);
    assert_eq!(h.exports().len(), 2);
}

/// Whenever the record cannot be written, or may be, there is no bundle in the answer; the
/// next call that can write its record gets one.
#[tokio::test]
async fn without_its_record_no_bundle_is_given() {
    let h = Harness::start().await;
    h.one_key();
    let refused = |answer: reqwest::Response, say: &'static str| async move {
        assert_eq!(answer.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = answer.text().await.unwrap();
        no_bundle(&body);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["code"], "admin_action_not_audited", "{v}");
        assert!(v["detail"].as_str().unwrap().contains(say), "{v}");
    };

    let log = h.state.unscoped_audit();
    let sql = |text: &str| {
        log.with_connection(|c| c.execute_batch(text).map_err(Into::into))
            .unwrap();
    };
    sql(&format!(
        "CREATE TRIGGER refuse BEFORE INSERT ON audit WHEN NEW.tool = '{TOOL}' \
         BEGIN SELECT RAISE(ABORT, 'refused'); END;"
    ));
    for _ in 0..2 {
        refused(h.get().await, "could not be written").await;
    }
    assert!(h.exports().is_empty());
    sql("DROP TRIGGER refuse;");

    // The commit's outcome is open: with the record in the log, and without it.
    for (fault, records) in [
        (CommitFault::ErrorAfterCommit, 1),
        (CommitFault::AutoRolledBack, 1),
    ] {
        log.fail_next_commit(fault, true);
        refused(h.get().await, "could not say whether").await;
        assert_eq!(h.exports().len(), records, "{fault:?}");
    }

    let answer = h.get().await;
    assert_eq!(answer.status(), StatusCode::OK);
    let bundle = KeyBundle::parse(&answer.text().await.unwrap()).unwrap();
    let records = h.exports();
    assert_eq!(records.len(), 2);
    assert_eq!(records[1].at, bundle.exported_at());
}

/// The record of a bundle is on disk before the bundle leaves, on a store at `durability =
/// "normal"`, whose commits are not synced: a trigger of the log's own connection notes the level
/// inside each transaction. The record of another admin action commits as the store is set.
#[tokio::test]
async fn the_record_of_a_bundle_is_synced_and_other_admin_records_are_not() {
    let h = Harness::start().await;
    h.one_key();
    let log = h.state.unscoped_audit();
    log.with_connection(|c| {
        Ok(c.execute_batch(
            "CREATE TEMP TABLE seen (tool TEXT, level INTEGER);
             CREATE TEMP TRIGGER on_insert AFTER INSERT ON main.audit BEGIN
                 INSERT INTO seen SELECT NEW.tool, synchronous FROM pragma_synchronous;
             END;",
        )?)
    })
    .unwrap();
    std::fs::write(h.policies(), "not a policy").unwrap();
    let request = reqwest::Client::new().post(h.server.url("/admin/policies/reload"));
    let refused = request.bearer_auth(ADMIN).send().await.unwrap();
    assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(h.get().await.status(), StatusCode::OK);

    let seen: Vec<(String, i64)> = log
        .with_connection(|c| {
            let mut read = c.prepare("SELECT tool, level FROM seen ORDER BY rowid")?;
            let rows = read.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
            Ok(rows.collect::<Result<_, _>>()?)
        })
        .unwrap();
    let (normal, full) = (1, 2);
    let want = [
        ("admin.policies.reload".to_owned(), normal),
        (TOOL.to_owned(), full),
    ];
    assert_eq!(seen, want);
}

/// Many calls at once: each gets a bundle or is told to come back, since one is there at a time,
/// and there are as many records as bundles given out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn calls_at_once_each_have_their_record() {
    let h = Harness::start().await;
    h.one_key();
    let answers = futures_util::future::join_all((0..8).map(|_| h.get())).await;
    let mut given = 0;
    for answer in answers {
        let status = answer.status();
        let body = answer.text().await.unwrap();
        if status == StatusCode::OK {
            KeyBundle::parse(&body).unwrap();
            given += 1;
            continue;
        }
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        no_bundle(&body);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["code"], "overloaded", "{v}");
    }
    assert!(given > 0);
    assert_eq!(h.exports().len(), given);
}

/// One call after another: ten of them in a minute, each finding the place of the one before
/// free, and the next one is refused with no record.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ten_bundles_in_a_minute_and_no_more() {
    let h = Harness::start().await;
    h.one_key();
    for n in 0..10 {
        let answer = h.get().await;
        assert_eq!(answer.status(), StatusCode::OK, "{n}");
        KeyBundle::parse(&answer.text().await.unwrap()).unwrap();
    }
    let answer = h.get().await;
    assert_eq!(answer.status(), StatusCode::TOO_MANY_REQUESTS);
    let retry = answer.headers()["retry-after"].to_str().unwrap().to_owned();
    assert!((1..=60).contains(&retry.parse::<u64>().unwrap()), "{retry}");
    let body = answer.text().await.unwrap();
    no_bundle(&body);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["code"], "rate_limited", "{v}");
    assert_eq!(h.exports().len(), 10);
}

/// A tenant with no key rows, which is every tenant of a released server.
#[tokio::test]
async fn a_tenant_without_keys_has_no_bundle() {
    let h = Harness::start().await;
    let answer = h.get().await;
    assert_eq!(answer.status(), StatusCode::NOT_FOUND);
    let body: Value = answer.json().await.unwrap();
    assert_eq!(
        (&body["error"], &body["code"]),
        (&"not_found".into(), &"no_encryption_keys".into()),
        "{body}"
    );
    let url = h.server.url(PATH);
    let anonymous = reqwest::get(url).await.unwrap();
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
    // Nothing was given out, so nothing is recorded, and a server with no keys has the log it
    // always had.
    assert!(h.head().is_none());
}
