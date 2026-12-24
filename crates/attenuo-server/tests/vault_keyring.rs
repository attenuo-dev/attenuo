//! A tenant's key ring over the `vault` key wrapper, against the fake Vault: what a refused
//! token, a policy taken away, a rotation, a slow Vault and a Vault that answers another key's
//! ciphertext do to sealing and opening. No running server builds a key ring yet
//! (`[encryption]` is refused at start), so the rings are built here.

#![cfg(unix)]

mod common;
mod fake_vault;

use std::collections::HashMap;
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ::ring::rand::SecureRandom as _;
use attenuo_audit::open_check::KeyUnwrap as _;
use attenuo_audit::seal::{Cell, KeyPart, SealingDek};
use attenuo_audit::{AuditError, KeyRefusal, KeyRow, KeyRowPurpose, KeyRowState, MemoryLeaseStore};
use attenuo_core::{DecisionRecord, TenantId};
use attenuo_kms::testing::ManualClock;
use attenuo_kms::vault::{VaultCheckError, VaultConnection, VaultSettings, VaultWrapper};
use attenuo_kms::{
    CacheConfig, KeyCache, KeyWrapper, WrapContext, WrapError, WrapErrorKind, Wrapped, KEY_LEN,
    RETRY_PAUSE,
};
use attenuo_server::encryption::import_check::{key_check, KekCheck};
use attenuo_server::encryption::offline::{open_key, opens_rows, RowsNotOpened};
use attenuo_server::encryption::ring::{
    ChainCommitments, ChainKey, CommittedKeys, KeyEvent, KeyRing, NodeClaim, RingConfig, RingError,
    RingParts, SealedRecord, MAKE_BACKOFF,
};
use attenuo_server::encryption::wrapper::{build_wrapper, OpeningWrapper};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use fake_vault::wrap::{Fault, Op};
use fake_vault::{FakeVault, Mode};
use serde_json::json;
use zeroize::Zeroizing;

const ACME: &str = "acme";
const GLOBEX: &str = "globex";
const CACHE: Duration = Duration::from_secs(300);
const BOUND: Duration = Duration::from_secs(900);

type ChainKeys = HashMap<(String, KeyRowPurpose, String), ChainKey>;

/// The commitments "in the chain": what the tests wrote from the rings' key records.
#[derive(Default)]
struct Chain(Mutex<ChainKeys>);

impl ChainCommitments for Chain {
    fn committed(
        &self,
        tenant: &TenantId,
        purpose: KeyRowPurpose,
        id: &str,
    ) -> Result<Option<ChainKey>, AuditError> {
        let key = (tenant.as_str().to_owned(), purpose, id.to_owned());
        Ok(self.0.lock().unwrap().get(&key).cloned())
    }

    fn newest(
        &self,
        tenant: &TenantId,
        purpose: KeyRowPurpose,
    ) -> Result<Option<String>, AuditError> {
        let held = self.0.lock().unwrap();
        let of = held
            .iter()
            .filter(|((t, p, _), _)| t == tenant.as_str() && *p == purpose);
        Ok(of
            .max_by_key(|(_, k)| k.made_at)
            .map(|((_, _, id), _)| id.clone()))
    }

    fn all_committed(
        &self,
        tenant: &TenantId,
        purpose: KeyRowPurpose,
    ) -> Result<CommittedKeys, AuditError> {
        let held = self.0.lock().unwrap();
        Ok(held
            .iter()
            .filter(|((t, p, _), _)| t == tenant.as_str() && *p == purpose)
            .map(|((_, _, id), key)| (id.clone(), Ok(key.clone())))
            .collect())
    }

    fn index_keys(&self, tenant: &TenantId) -> Result<Vec<String>, AuditError> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .keys()
            .filter(|(t, p, _)| t == tenant.as_str() && *p == KeyRowPurpose::Index)
            .map(|(_, _, id)| id.clone())
            .collect())
    }
}

struct Fx {
    vault: FakeVault,
    _dir: tempfile::TempDir,
    token_path: PathBuf,
    connection: Arc<VaultConnection>,
    rows: Arc<MemoryLeaseStore>,
    chain: Arc<Chain>,
    clock: Arc<ManualClock>,
    cache: Arc<KeyCache>,
}

fn write_token(path: &Path, token: &str) {
    let next = path.with_extension("next");
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&next)
        .unwrap();
    writeln!(f, "{token}").unwrap();
    std::fs::rename(&next, path).unwrap();
}

impl Fx {
    /// A Vault with a key for each tenant, `kek-<tenant>`, and one token for both.
    fn new() -> Self {
        let vault = FakeVault::start("transit", "issuer");
        for t in [ACME, GLOBEX] {
            vault.make_wrap_key(&format!("kek-{t}"));
        }
        let dir = tempfile::tempdir().unwrap();
        let token_path = dir.path().join("token");
        write_token(&token_path, &vault.token());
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
        let clock = Arc::new(ManualClock::default());
        Self {
            vault,
            _dir: dir,
            token_path,
            connection,
            rows: Arc::default(),
            chain: Arc::default(),
            cache: Arc::new(KeyCache::new(CacheConfig::default(), clock.clone())),
            clock,
        }
    }

    /// A new process: a new cache; its rings are new too.
    fn restart(&mut self) {
        self.cache = Arc::new(KeyCache::new(CacheConfig::default(), self.clock.clone()));
    }

    fn kek(&self, tenant: &str) -> VaultWrapper {
        let key = format!("kek-{tenant}");
        VaultWrapper::new(&self.connection, "[encryption.vault]", &key).unwrap()
    }

    fn ring_with(&self, tenant: &str, wrapper: Arc<dyn KeyWrapper>, config: RingConfig) -> KeyRing {
        KeyRing::new(
            TenantId::parse(tenant).unwrap(),
            RingParts {
                store: self.rows.clone(),
                wrapper,
                cache: self.cache.clone(),
                clock: self.clock.clone(),
                chain: self.chain.clone(),
                node: NodeClaim::for_process("node-a", 1).unwrap(),
                may_write: Arc::new(|| Ok(())),
                first_keys: true,
                config,
            },
        )
        .unwrap()
    }

    fn ring(&self, tenant: &str) -> KeyRing {
        self.ring_with(tenant, Arc::new(self.kek(tenant)), RingConfig::default())
    }

    /// Seal a record and write its key records to the chain, as the audit writer does.
    fn seal(&self, ring: &KeyRing) -> Result<SealedRecord, RingError> {
        let sealed = ring.seal_record(&record(ring.tenant().as_str()))?;
        let mut chain = self.chain.0.lock().unwrap();
        for r in sealed.key_records() {
            let purpose = match r.event {
                KeyEvent::DekCreated => KeyRowPurpose::Dek,
                KeyEvent::IndexKeyCreated => KeyRowPurpose::Index,
            };
            assert_eq!(r.kek_backend, "vault");
            chain.insert(
                (r.tenant.as_str().to_owned(), purpose, r.key_id.clone()),
                ChainKey {
                    commitment: r.commitment.clone(),
                    made_at: r.made_at,
                },
            );
        }
        ring.confirm_recorded(sealed.key_records());
        Ok(sealed)
    }
}

fn record(tenant: &str) -> DecisionRecord {
    serde_json::from_value(json!({
        "id": uuid::Uuid::new_v4().to_string(),
        "at": "2026-12-09T10:00:00Z",
        "kind": "decision",
        "chain_id": "lease-root",
        "decision": "deny",
        "reason": "policy_deny",
        "originating_subject": "user:alice",
        "agents": ["agent:planner"],
        "chain_depth": 1,
        "chain_digest": "cd",
        "leases": ["lease-root"],
        "server": "github",
        "tool": "create_issue",
        "arguments_digest": "ad",
        "tenant": tenant
    }))
    .unwrap()
}

fn cell(tenant: &str) -> Cell<'_> {
    Cell {
        tenant,
        table: "leases",
        column: "subject",
        row_key: &[KeyPart::Int(1)],
    }
}

#[test]
fn a_new_process_opens_what_was_sealed_under_a_vault_kek() {
    let mut fx = Fx::new();
    let ring = fx.ring(ACME);
    let sealed = fx.seal(&ring).unwrap();
    assert_eq!(sealed.key_records()[0].kek_ref, "transit/kek-acme");
    assert_eq!(sealed.key_records()[0].kek_version, 1);
    // The KEK is rotated: new keys go under version 2, and the old ones still open.
    fx.vault.rotate_wrap_key("kek-acme");
    drop(ring);
    fx.restart();
    let ring = fx.ring(ACME);
    ring.open_record(sealed.envelope()).unwrap();
    let after = fx.seal(&ring).unwrap();
    assert_eq!(after.key_records()[0].kek_version, 2);
    ring.open_record(after.envelope()).unwrap();
}

#[test]
fn an_expired_shared_token_keeps_every_tenant_working_within_the_bound() {
    let fx = Fx::new();
    let rings = [fx.ring(ACME), fx.ring(GLOBEX)];
    let sealed = [0, 1].map(|i| fx.seal(&rings[i]).unwrap());
    let deks = [0, 1].map(|i| rings[i].active_dek().unwrap());
    fx.vault.rotate_token();
    fx.clock.advance(CACHE);
    for i in [0, 1] {
        rings[i].open_record(sealed[i].envelope()).unwrap();
        fx.seal(&rings[i]).unwrap();
        rings[i].seal_value(&cell([ACME, GLOBEX][i]), b"v").unwrap();
        assert_eq!(rings[i].active_dek().as_ref(), Some(&deks[i]));
    }
    // Past the bound nothing opens or seals, and it is the credential that says why.
    fx.clock.advance(BOUND - CACHE);
    for i in [0, 1] {
        match rings[i].open_record(sealed[i].envelope()) {
            Err(RingError::Unavailable(e)) => {
                assert_eq!(e.kind(), WrapErrorKind::CredentialRefused);
            }
            other => panic!("{other:?}"),
        }
    }
    // A new token: both work again, and what was sealed opens.
    write_token(&fx.token_path, &fx.vault.rotate_token());
    fx.clock.advance(RETRY_PAUSE);
    for i in [0, 1] {
        rings[i].open_record(sealed[i].envelope()).unwrap();
        fx.seal(&rings[i]).unwrap();
    }
}

#[test]
fn a_policy_removed_for_one_tenants_key_stops_that_tenant_only() {
    let fx = Fx::new();
    let (acme, globex) = (fx.ring(ACME), fx.ring(GLOBEX));
    let ours = fx.seal(&acme).unwrap();
    let theirs = fx.seal(&globex).unwrap();
    fx.vault.deny_wrap_key("kek-acme", true);
    fx.clock.advance(CACHE);
    assert!(matches!(
        acme.open_record(ours.envelope()),
        Err(RingError::Withdrawn(WrapErrorKind::KeyDenied))
    ));
    assert!(matches!(
        acme.seal_value(&cell(ACME), b"v"),
        Err(RingError::Withdrawn(WrapErrorKind::KeyDenied))
    ));
    globex.open_record(theirs.envelope()).unwrap();
    fx.seal(&globex).unwrap();
    // Restored: what was sealed opens at once, and it seals again once the ring's back-off
    // after the refusal has passed.
    fx.vault.deny_wrap_key("kek-acme", false);
    acme.open_record(ours.envelope()).unwrap();
    fx.clock.advance(MAKE_BACKOFF);
    fx.seal(&acme).unwrap();
}

/// A Vault that gives back another key than the row's is caught by the commitment in the
/// chain, and nothing opens or seals under that key.
#[test]
fn a_vault_that_answers_another_keys_ciphertext_opens_nothing() {
    let mut fx = Fx::new();
    let ring = fx.ring(ACME);
    let sealed = fx.seal(&ring).unwrap();
    let mut other = [0u8; 32];
    ::ring::rand::SystemRandom::new().fill(&mut other).unwrap();
    let other = json!({"data": {"plaintext": STANDARD.encode(other)}});
    let other = Fault::Raw(200, other.to_string());
    drop(ring);
    fx.restart();
    let ring = fx.ring(ACME);
    fx.vault.set_fault(Op::Decrypt, Some(other.clone()));
    assert!(matches!(
        ring.open_record(sealed.envelope()),
        Err(RingError::CommitmentMismatch(_))
    ));
    fx.vault.set_fault(Op::Decrypt, None);
    fx.restart();
    let ring = fx.ring(ACME);
    ring.open_record(sealed.envelope()).unwrap();
    // A new key that comes back as another is not used either.
    fx.vault.set_fault(Op::Decrypt, Some(other));
    let globex = fx.ring(GLOBEX);
    assert!(matches!(
        globex.seal_value(&cell(GLOBEX), b"v"),
        Err(RingError::CommitmentMismatch(_))
    ));
    assert_eq!(globex.active_dek(), None);
}

/// The deadline the ring gives, held to [`KMS_TIMEOUT`], and from the test's word on cut to
/// [`HURRIED`]: so the ring's first calls, which must succeed, have time on a busy machine, and
/// the one that must not does not make the test wait. What each hurried unwrap came to is kept.
struct Hurried {
    inner: VaultWrapper,
    now: AtomicBool,
    unwraps: Mutex<Vec<Option<WrapErrorKind>>>,
}

const KMS_TIMEOUT: Duration = Duration::from_secs(9);
const HURRIED: Duration = Duration::from_millis(400);

impl Hurried {
    fn by(&self, deadline: Instant) -> Instant {
        let now = Instant::now();
        assert!(deadline <= now + KMS_TIMEOUT, "the ring's kms_timeout");
        if self.now.load(Ordering::SeqCst) {
            deadline.min(now + HURRIED)
        } else {
            deadline
        }
    }
}

impl KeyWrapper for Hurried {
    fn backend(&self) -> &'static str {
        self.inner.backend()
    }
    fn key_ref(&self) -> &str {
        self.inner.key_ref()
    }
    fn wrap(
        &self,
        key: &[u8; KEY_LEN],
        ctx: &WrapContext,
        by: Instant,
    ) -> Result<Wrapped, WrapError> {
        self.inner.wrap(key, ctx, self.by(by))
    }
    fn unwrap(
        &self,
        wrapped: &Wrapped,
        ctx: &WrapContext,
        by: Instant,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, WrapError> {
        let result = self.inner.unwrap(wrapped, ctx, self.by(by));
        if self.now.load(Ordering::SeqCst) {
            let kind = result.as_ref().err().map(WrapError::kind);
            self.unwraps.lock().unwrap().push(kind);
        }
        result
    }
    fn rewrap(
        &self,
        wrapped: &Wrapped,
        ctx: &WrapContext,
        by: Instant,
    ) -> Result<Wrapped, WrapError> {
        self.inner.rewrap(wrapped, ctx, self.by(by))
    }
}

/// A Vault slower than the ring's deadline holds a use up until then at most, and only the
/// first of them: a hundred uses make one call, which ends at its deadline, and get the kept key.
#[test]
fn a_slow_vault_holds_up_one_use() {
    let fx = Fx::new();
    let config = RingConfig {
        kms_timeout: KMS_TIMEOUT,
        ..RingConfig::default()
    };
    let kek = Arc::new(Hurried {
        inner: fx.kek(ACME),
        now: AtomicBool::new(false),
        unwraps: Mutex::default(),
    });
    let ring = fx.ring_with(ACME, kek.clone(), config);
    let sealed = fx.seal(&ring).unwrap();
    // No answer for as long as the test runs, so only a deadline ends a call.
    fx.vault
        .set_mode(Mode::Slow(Duration::from_secs(24 * 3600)));
    kek.now.store(true, Ordering::SeqCst);
    fx.clock.advance(CACHE);
    let before = fx.vault.calls(Op::Decrypt);
    for _ in 0..50 {
        ring.open_record(sealed.envelope()).unwrap();
        ring.seal_value(&cell(ACME), b"v").unwrap();
    }
    assert_eq!(
        *kek.unwraps.lock().unwrap(),
        [Some(WrapErrorKind::Timeout)],
        "one use waited, until its deadline"
    );
    // None, when the time was over before the request got there.
    assert!(fx.vault.calls(Op::Decrypt) - before <= 1);
}

/// `[encryption]` with the fake Vault's key `kek-acme`.
fn section(fx: &Fx) -> attenuo_server::config::EncryptionSection {
    toml::from_str(&format!(
        "backend = \"vault\"\n[vault]\naddress = {:?}\nkey = \"kek-{ACME}\"\ntoken_path = {:?}\n",
        fx.vault.address(),
        fx.token_path
    ))
    .unwrap()
}

/// Wrap a key and have it back.
fn works(w: &dyn KeyWrapper) {
    let ctx = WrapContext::new(ACME, "dek-1", attenuo_kms::KeyPurpose::Dek).unwrap();
    let soon = || Instant::now() + Duration::from_secs(10);
    let wrapped = w.wrap(&[7; KEY_LEN], &ctx, soon()).unwrap();
    assert_eq!(*w.unwrap(&wrapped, &ctx, soon()).unwrap(), [7; KEY_LEN]);
}

/// The wrapper of `[encryption.vault]`: opened at once, or not at all, for a command; for a
/// server, opened once the token file is there. Vault is not asked before the first call.
#[test]
fn the_section_opens_vaults_key_now_or_once_its_token_is_there() {
    let fx = Fx::new();
    let section = section(&fx);
    let soon = || Instant::now() + Duration::from_secs(10);
    let w = build_wrapper(&section).unwrap();
    assert_eq!((w.backend(), w.key_ref()), ("vault", "transit/kek-acme"));
    works(&*w);

    std::fs::remove_file(&fx.token_path).unwrap();
    let e = build_wrapper(&section).err().unwrap().to_string();
    assert!(
        e.contains("token_path") && e.contains("does not exist"),
        "{e}"
    );
    let w = OpeningWrapper::start(&section).unwrap();
    assert_eq!((w.backend(), w.key_ref()), ("vault", "transit/kek-acme"));
    let ctx = WrapContext::new(ACME, "dek-1", attenuo_kms::KeyPurpose::Dek).unwrap();
    let e = w.wrap(&[7; KEY_LEN], &ctx, soon()).unwrap_err();
    // attenuo has no credential: the class that withdraws nobody's keys.
    assert_eq!(e.kind(), WrapErrorKind::CredentialRefused, "{e}");
    assert!(matches!(w.check(soon()), Err(VaultCheckError::Failed(_))));
    assert!(!w.is_open());

    write_token(&fx.token_path, &fx.vault.token());
    w.check(soon()).unwrap();
    works(&w);
    fx.vault.set_wrap_key_exportable(&format!("kek-{ACME}"));
    let e = w.check(soon()).unwrap_err();
    assert!(matches!(e, VaultCheckError::Unsuitable { .. }), "{e}");
}

/// The key of a command that turns encryption on ([`open_key`]): it works now or it is an
/// error, whatever Vault makes of it, and rows of another key are told from an outage.
#[test]
fn a_command_opens_vaults_key_now_or_fails() {
    let fx = Fx::new();
    let section = section(&fx);
    let name = format!("kek-{ACME}");
    let key = open_key(&section).unwrap();
    assert_eq!(
        (key.backend(), key.key_ref()),
        ("vault", "transit/kek-acme")
    );

    let ctx = WrapContext::new("default", "dek-1", attenuo_kms::KeyPurpose::Dek).unwrap();
    let soon = Instant::now() + Duration::from_secs(10);
    let wrapped = key.wrap(&[7; KEY_LEN], &ctx, soon).unwrap();
    let mut row = KeyRow {
        id: "dek-1".into(),
        purpose: KeyRowPurpose::Dek,
        kek_backend: "vault".into(),
        kek_ref: key.key_ref().into(),
        kek_version: wrapped.kek_version(),
        wrapped: wrapped.as_bytes().to_vec(),
        commitment: "ab".repeat(32),
        state: KeyRowState::Active,
        claimed_by: None,
        claimed_epoch: None,
        created_at: time::OffsetDateTime::now_utc(),
        retired_at: None,
    };
    opens_rows(&*key, std::slice::from_ref(&row)).unwrap();
    fx.vault.set_mode(Mode::Status(503));
    let e = opens_rows(&*key, std::slice::from_ref(&row)).unwrap_err();
    assert!(matches!(e, RowsNotOpened::Unavailable(_)), "{e:?}");
    assert!(open_key(&section).is_err(), "an outage is an error");
    fx.vault.set_mode(Mode::Normal);
    // The key can be read, and does not wrap or does not unwrap.
    for op in [Op::Encrypt, Op::Decrypt] {
        let denied = Fault::Errors(403, vec!["permission denied".into()]);
        fx.vault.set_fault(op, Some(denied));
        assert!(open_key(&section).is_err());
        fx.vault.set_fault(op, None);
    }
    open_key(&section).unwrap();
    // One of the other purpose does not open, also after one that does.
    let good = row.clone();
    row.purpose = KeyRowPurpose::Index;
    let e = opens_rows(&*key, &[good, row]).unwrap_err();
    assert!(
        matches!(&e, RowsNotOpened::Refused { id, .. } if id == "dek-1"),
        "{e:?}"
    );

    fx.vault.set_wrap_key_exportable(&name);
    let e = format!("{:#}", open_key(&section).err().unwrap());
    assert!(e.contains("exportable"), "{e}");
    fx.vault.delete_wrap_key(&name);
    fx.vault.let_encrypt_create();
    assert!(open_key(&section).is_err());
    assert!(!fx.vault.has_wrap_key(&name), "the command makes no key");
    std::fs::remove_file(&fx.token_path).unwrap();
    let e = format!("{:#}", open_key(&section).err().unwrap());
    assert!(e.contains("token_path"), "{e}");
}

/// The check of stored keys, of `attenuo store import` and `attenuo audit verify --open`, with
/// Vault's key: the row's key comes back, and an outage is told from a refusal.
#[test]
fn stored_keys_are_checked_with_vaults_key() {
    let fx = Fx::new();
    let section = section(&fx);
    let tenant = TenantId::parse(ACME).unwrap();
    let kek = build_wrapper(&section).unwrap();
    let (dek, material) = SealingDek::generate(ACME, "dek-1").unwrap();
    let ctx = WrapContext::new(ACME, "dek-1", attenuo_kms::KeyPurpose::Dek).unwrap();
    let soon = Instant::now() + Duration::from_secs(10);
    let wrapped = kek.wrap(material.expose(), &ctx, soon).unwrap();
    let mut row = KeyRow {
        id: "dek-1".into(),
        purpose: KeyRowPurpose::Dek,
        kek_backend: kek.backend().into(),
        kek_ref: kek.key_ref().into(),
        kek_version: wrapped.kek_version(),
        wrapped: wrapped.as_bytes().to_vec(),
        commitment: dek.commitment().to_string(),
        state: KeyRowState::Active,
        claimed_by: None,
        claimed_epoch: None,
        created_at: time::OffsetDateTime::now_utc(),
        retired_at: None,
    };

    let import = key_check(Some(&section)).unwrap().unwrap();
    let open = KekCheck::new(build_wrapper(&section).unwrap());
    import.check(&tenant, &row, soon).unwrap();
    let key = open.unwrap_key(&tenant, &row).unwrap();
    assert_eq!(key.expose(), material.expose());

    fx.vault.set_mode(Mode::Status(503));
    let e = open.unwrap_key(&tenant, &row).err().unwrap();
    assert!(matches!(e, KeyRefusal::Unavailable { .. }), "{e:?}");
    fx.vault.set_mode(Mode::Normal);
    // The key of another tenant's row does not open as this one's.
    let other = TenantId::parse("other").unwrap();
    let e = open.unwrap_key(&other, &row).err().unwrap();
    assert!(matches!(e, KeyRefusal::NotUnwrapped { .. }), "{e:?}");
    // The key of a row that names another reference is asked for all the same. The refusal
    // names both references when the key does not unwrap.
    row.kek_ref = "transit/other".into();
    open.unwrap_key(&tenant, &row).unwrap();
    import.check(&tenant, &row, soon).unwrap();
    let e = import.check(&other, &row, soon).unwrap_err();
    assert!(matches!(e, KeyRefusal::OtherKek { .. }), "{e:?}");
}

/// What a server does not start with: a setting that is wrong stays so, token file or not.
#[test]
fn a_wrong_setting_of_the_section_refuses_the_start() {
    use std::os::unix::fs::PermissionsExt as _;
    let fx = Fx::new();
    let good = section(&fx);
    let with = |change: &dyn Fn(&mut attenuo_server::config::EncryptionVaultSection)| {
        let mut s = good.clone();
        change(s.vault.as_mut().unwrap());
        s
    };
    let refused = |s, what: &str| {
        for e in [
            OpeningWrapper::start(&s).expect_err(what).to_string(),
            build_wrapper(&s).err().expect(what).to_string(),
        ] {
            assert!(e.contains(what), "{what}: {e}");
            assert!(!e.contains(&fx.vault.token()), "{e}");
        }
    };
    let missing = fx.token_path.with_extension("missing");
    for token in [&fx.token_path, &missing] {
        refused(
            with(&|v| {
                v.token_path = token.clone();
                v.address = "http://vault.example:8200".into();
            }),
            "cleartext",
        );
        refused(
            with(&|v| {
                v.token_path = token.clone();
                v.key = "a/b".into();
            }),
            "[encryption.vault] key",
        );
        refused(
            with(&|v| {
                v.token_path = token.clone();
                v.ca_pem_path = Some(missing.clone());
            }),
            "ca_pem_path",
        );
    }
    let open_to_all = std::fs::Permissions::from_mode(0o644);
    std::fs::set_permissions(&fx.token_path, open_to_all).unwrap();
    refused(good.clone(), "0644");
}
