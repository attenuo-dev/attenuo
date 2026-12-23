//! `GET /admin/encryption/keys`: the key bundle of a store whose keys are wrapped by a real
//! key file and by a (fake) Vault. The bundle is the rows and nothing else, no key is in it in
//! any encoding, and the key service is not asked.

#![cfg(unix)]

mod common;
mod fake_vault;

use std::sync::Arc;
use std::time::{Duration, Instant};

use attenuo_audit::seal::{IndexKey, SealingDek};
use attenuo_audit::{KeyBundle, KeyRow, KeyRowPurpose, KeyRowState};
use attenuo_core::TenantId;
use attenuo_kms::vault::{VaultConnection, VaultSettings, VaultWrapper};
use attenuo_kms::{FileWrapper, KeyPurpose, KeyWrapper, WrapContext};
use attenuo_proxy::testing::{spawn_router, Spawned};
use attenuo_server::{AppState, Config};
use base64::engine::general_purpose::{STANDARD, URL_SAFE};
use base64::Engine as _;
use fake_vault::wrap::Op;
use fake_vault::FakeVault;
use reqwest::StatusCode;
use serde_json::Value;
use time::OffsetDateTime;

const ADMIN: &str = "encryption-keys-test-token";
const PATH: &str = "/admin/encryption/keys";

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
        let (router, state) = attenuo_server::build(&cfg).unwrap();
        Self {
            server: spawn_router(router).await.unwrap(),
            state,
            dir,
        }
    }

    async fn get(&self) -> reqwest::Response {
        let request = reqwest::Client::new().get(self.server.url(PATH));
        request.bearer_auth(ADMIN).send().await.unwrap()
    }

    fn insert(&self, tenant: &TenantId, row: &KeyRow) {
        let store = self.state.unscoped_leases();
        assert!(store.insert_key_row(tenant, row).unwrap());
    }

    fn head(&self) -> Option<u64> {
        self.state.unscoped_audit().head().unwrap().map(|h| h.seq)
    }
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
    let (calls, head) = (vault.calls(Op::Decrypt), h.head());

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
    assert_eq!(h.head(), head, "the route writes no audit record");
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
}
