//! `attenuo store import` of an encrypted SQLite store into Postgres (plan PR 8), with real key
//! rings over a real key file: everything the source holds opens on the target with the same
//! KEK, and a source whose keys the target could not use is refused before anything is written.
//!
//! The database comes from `ATTENUO_TEST_POSTGRES_URL`, as for `tenancy/cluster_tests.rs`. A
//! build that reads sealed records is played by `ImportOptions::reading_for_tests` and
//! `read_as_sealed_build_for_tests`; no shipped build is one.
#![cfg(feature = "postgres")]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};

use attenuo_audit::postgres::{import_sqlite, ImportError, ImportOptions, ImportReport};
use attenuo_audit::record_seal::{ChainKeyRecords, RecordSealer, RecordSealing};
use attenuo_audit::sealed_log::{DEK_CREATED_TOOL, INDEX_KEY_CREATED_TOOL};
use attenuo_audit::value_seal::{TenantSealer, ValueSealing};
use attenuo_audit::{
    enable_encryption_record, Approval, ApprovalState, ApprovalStore, AuditEntry, AuditLog,
    AuditRetention, AuditSink, CheckpointKeys, ConnectionChange, ConnectionCredential,
    ConnectionUser, CredentialKind, Durability, EncryptionState, Fence, HopLimit, KeyCheck, KeyRow,
    KeyRowPurpose, KeyRowState, KeyRowsIn, LeaseRegistry, LeaseTree, NewConnectionId, NewNotice,
    NoticeOutbox, PasswordSource, PostgresAudit, PostgresConfig, PostgresLeaseStore, PruneExpect,
    PruneLimits, RunLimits, SetValuesSealed, SqliteAudit, SqliteEncryptionStep, SqliteLeaseStore,
    UserConnectionsIn, PRUNE_TOOL, SEALED_READER_VERSION,
};
use attenuo_core::{
    AgentId, Capability, CapabilitySet, Decision, DecisionRecord, DelegationChain, LeaseId, Limits,
    OriginatingUser, RecordKind, TenantId, ToolCall,
};
use attenuo_kms::{CacheConfig, KeyCache, SystemClock, WrapErrorKind};
use attenuo_token::{Issuer, IssuerConfig};
use serde_json::json;
use time::{Duration, OffsetDateTime};

use super::chain_keys::ChainKeys;
use super::ring::{KeyRing, NodeClaim, RingConfig, RingParts};
use super::ring_tests::{record, Kek, ACME};
use super::sealer::RingSealer;
use crate::config::EncryptionSection;
use attenuo_encryption::build_wrapper;
use attenuo_encryption::{key_check, KekCheck};

/// Write a key file of 32 bytes of `byte` at `path`, that only its owner may read.
fn write_key(path: &Path, byte: u8) {
    use base64::Engine as _;
    let text = base64::engine::general_purpose::STANDARD.encode([byte; 32]);
    std::fs::write(path, text).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn section(key: &Path) -> EncryptionSection {
    toml::from_str(&format!("backend = \"file\"\nkey_path = {key:?}")).unwrap()
}

fn default_tenant() -> TenantId {
    TenantId::default_tenant()
}

/// The default tenant's keys in one process.
struct Rings {
    ring: Arc<KeyRing>,
    sealer: Arc<RingSealer>,
}

impl Rings {
    fn new(
        node: &str,
        log: Weak<dyn ChainKeyRecords>,
        rows: Arc<dyn KeyRowsIn>,
        key: &Path,
    ) -> Arc<Self> {
        let clock = Arc::new(SystemClock);
        let chain = Arc::new(ChainKeys::new(log));
        let parts = RingParts {
            store: rows,
            wrapper: build_wrapper(&section(key)).unwrap(),
            cache: Arc::new(KeyCache::new(CacheConfig::default(), clock.clone())),
            clock,
            chain: chain.clone(),
            node: NodeClaim::for_process(node, 1).unwrap(),
            may_write: Arc::new(|| Ok(())),
            first_keys: true,
            config: RingConfig::default(),
        };
        let ring = Arc::new(KeyRing::new(default_tenant(), parts).unwrap());
        let sealer = Arc::new(RingSealer::new(ring.clone(), chain));
        Arc::new(Self { ring, sealer })
    }

    /// Every entry with its record, opened when it is sealed.
    fn opened(&self, entries: &[AuditEntry]) -> Vec<(u64, bool, DecisionRecord)> {
        let open = |e: &AuditEntry| match e.envelope() {
            Some(envelope) => self.ring.open_record(envelope).unwrap(),
            None => e.record.clone(),
        };
        let row = |e: &AuditEntry| (e.seq, e.is_sealed(), open(e));
        entries.iter().map(row).collect()
    }
}

impl RecordSealing for Rings {
    fn tenant(&self, tenant: &TenantId) -> Option<Arc<dyn RecordSealer>> {
        let sealer: Arc<dyn RecordSealer> = self.sealer.clone();
        tenant.is_default().then_some(sealer)
    }
}

impl ValueSealing for Rings {
    fn tenant(&self, tenant: &TenantId) -> Option<Arc<dyn TenantSealer>> {
        let sealer: Arc<dyn TenantSealer> = self.sealer.clone();
        tenant.is_default().then_some(sealer)
    }

    fn platform(&self) -> Option<Arc<dyn TenantSealer>> {
        None
    }
}

fn issuer() -> Issuer {
    Issuer::generate(IssuerConfig {
        issuer: "https://attenuo.test".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: Duration::minutes(5),
    })
}

pub(super) fn verify_keys(issuer: &Issuer) -> CheckpointKeys {
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use base64::Engine as _;
    let key = |(kid, pem): (String, String)| {
        let text: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        let der = STANDARD.decode(text).unwrap();
        let x = URL_SAFE_NO_PAD.encode(&der[der.len() - 32..]);
        json!({"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig", "kid": kid, "x": x})
    };
    let keys: Vec<_> = issuer.trusted_public_keys().into_iter().map(key).collect();
    CheckpointKeys::from_jwks(&json!({ "keys": keys })).unwrap()
}

/// One process of the source.
struct Process {
    log: Arc<SqliteAudit>,
    store: SqliteLeaseStore,
    rows: Arc<SqliteLeaseStore>,
    rings: Arc<Rings>,
}

impl Process {
    fn start(node: &str, path: &Path, key: &Path, issuer: &Issuer) -> Self {
        let log = SqliteAudit::open(path).unwrap();
        let log = Arc::new(log.with_checkpointing(issuer.detached_signer(), 0));
        let durability = Durability::default();
        let rows = Arc::new(SqliteLeaseStore::open_for_key_rows(path, durability).unwrap());
        let of: Arc<dyn ChainKeyRecords> = log.clone();
        let rings = Rings::new(node, Arc::downgrade(&of), rows.clone(), key);
        log.set_record_sealing(rings.clone()).unwrap();
        let store = SqliteLeaseStore::open_sealed(path, durability, rings.clone()).unwrap();
        Self {
            log,
            store,
            rows,
            rings,
        }
    }

    fn append(&self) -> AuditEntry {
        let mut r = record(ACME);
        r.tenant = None;
        self.log.append(r).unwrap()
    }

    fn prune(&self, through: u64) {
        let limits = PruneLimits {
            min_age: Duration::ZERO,
            sink: None,
            now: OffsetDateTime::now_utc(),
        };
        let by = |arguments: &serde_json::Value| {
            let call = ToolCall::new("attenuo", PRUNE_TOOL, arguments.clone());
            let mut r = record(ACME);
            r.tenant = None;
            r.kind = RecordKind::Admin;
            r.decision = Decision::Allow;
            r.server = call.server.clone();
            r.tool = call.tool.clone();
            r.arguments_digest = call.arguments_digest();
            r
        };
        self.log
            .prune_through_expecting(through, None, &PruneExpect::default(), &limits, &by)
            .unwrap();
        while !self.log.prune_step(100).unwrap().done {}
    }
}

fn lease(n: u32) -> LeaseId {
    LeaseId::new(format!("lease-{n}"))
}

/// The user `n`, who signs in at tools.
fn alice(n: u32) -> ConnectionUser {
    ConnectionUser::new("https://idp.example", format!("alice-{n}")).unwrap()
}

fn refresh_token(text: String) -> ConnectionCredential {
    let kind = CredentialKind::RefreshToken;
    ConnectionCredential::new(kind, text.into(), serde_json::Map::new()).unwrap()
}

/// The connections of the user `n` at two providers, one that got a newer credential and one that
/// needs a sign-in, and a number after them that no row has.
fn write_connections(store: &SqliteLeaseStore, n: u32) {
    let (t, now) = (default_tenant(), OffsetDateTime::now_utc());
    let sign_in = |provider: &str| {
        let token = refresh_token(format!("{provider}-first-{n}"));
        let put = store.put_user_connection(
            &t,
            NewConnectionId::random().unwrap(),
            provider,
            &alice(n),
            &token,
            now,
        );
        put.unwrap().at
    };
    let (github, slack) = (sign_in("github"), sign_in("slack"));
    let newer = refresh_token(format!("github-newer-{n}"));
    let got = store.replace_connection_credential(&t, "github", &github, &newer, now);
    assert!(matches!(got, Ok(ConnectionChange::Done(_))), "{got:?}");
    let got = store.mark_connection_sign_in_needed(&t, &slack, now);
    assert!(matches!(got, Ok(ConnectionChange::Done(_))), "{got:?}");
    let gone = sign_in("gone");
    assert!(store.delete_connection(&t, &gone.id).unwrap().is_some());
}

/// What a store reads of the connections [`write_connections`] made: every member but the token
/// is in its `Debug` text.
fn read_connections<S: UserConnectionsIn>(store: &S, n: u32) -> String {
    let (t, who) = (default_tenant(), alice(n));
    let read = |provider: &str| {
        let found = store.user_connection(&t, provider, &who).unwrap().unwrap();
        let token = found.credential.as_ref().map(|c| c.token().to_owned());
        assert_eq!(found.user, who);
        format!("{found:?} {token:?}")
    };
    let own = store.connections_of_user(&t, &who).unwrap();
    assert_eq!(own.len(), 2, "{own:?}");
    let text = format!("{} {} {own:?}", read("github"), read("slack"));
    assert!(text.contains(&format!("github-newer-{n}")), "{text}");
    assert!(text.contains("SignInNeeded"), "{text}");
    text
}

/// Values in every sealed column a tenant's tables have, for the leases and the approval `n`.
fn write_values(store: &SqliteLeaseStore, n: u32) {
    let now = OffsetDateTime::now_utc();
    let id = lease(n);
    store.register(&id, None, now + Duration::hours(1)).unwrap();
    store
        .record_originating_user(&id, "https://idp.example", &format!("alice-{n}"))
        .unwrap();
    let limits = HopLimit {
        cap: 0,
        server: "banking".into(),
        tool: format!("send-money-{n}"),
        limits: Limits::default().with_calls(30),
    };
    store.record_hop_limits(&id, &[limits]).unwrap();
    let approval = Approval {
        id: format!("00000000-0000-4000-8000-{n:012}"),
        chain_id: id.clone(),
        lease: id.clone(),
        call_hash: format!("hash-{n}"),
        server: "github".into(),
        tool: "delete_repo".into(),
        arguments: json!({"repo": "alice/site", "n": n}),
        labels: Vec::new(),
        untrusted_args: Vec::new(),
        untrusted_args_left_out: 0,
        index_incomplete: false,
        decision_id: format!("decision-{n}"),
        chain: DelegationChain::root(
            OriginatingUser {
                subject: format!("alice-{n}"),
                issuer: "https://idp.example".into(),
                authenticated_at: now,
                attributes: std::collections::BTreeMap::new(),
            },
            AgentId::new("agent:planner"),
            CapabilitySet::from_iter(vec![Capability::new("github", "*")]),
            now,
            Duration::hours(1),
            id.clone(),
        )
        .unwrap(),
        created_at: now,
        expires_at: now + Duration::hours(1),
        state: ApprovalState::Pending,
        approver: None,
        decided_at: None,
        consumed_by: None,
        jkt: None,
        x5t_s256: None,
    };
    store.create_approval(&approval).unwrap();
    let (event, body) = (format!("event-{n}"), format!("{{\"n\":{n}}}"));
    let notice = NewNotice {
        event_id: &event,
        kind: "approval.pending",
        approval_id: &approval.id,
        body: body.as_bytes(),
    };
    store.outbox_insert(notice, now).unwrap();
    store.revoke(&id, &format!("reason-{n}"), now).unwrap();
}

/// What a store with keys reads: [`read_values`] and [`read_connections`].
fn read_sealed<S>(store: &S, n: u32) -> String
where
    S: LeaseRegistry + LeaseTree + ApprovalStore + RunLimits + NoticeOutbox + UserConnectionsIn,
{
    format!("{} {}", read_values(store, n), read_connections(store, n))
}

/// What the server reads of the values [`write_values`] wrote.
fn read_values<S>(store: &S, n: u32) -> String
where
    S: LeaseRegistry + LeaseTree + ApprovalStore + RunLimits + NoticeOutbox,
{
    let id = lease(n);
    let approvals = store.approvals(None, None, None, 100).unwrap();
    let notices = store.outbox_open_between_of("approval", 0, i64::MAX, 100);
    let body = |n: attenuo_audit::OutboxNotice| String::from_utf8(n.body).unwrap();
    let bodies: Vec<String> = notices.unwrap().into_iter().map(body).collect();
    let text = format!(
        "{:?} {:?} {:?} {:?} {bodies:?}",
        store.originating_user(&id).unwrap(),
        store.hop_limits(&id).unwrap(),
        store.get(&id).unwrap(),
        approvals,
    );
    for part in ["alice-", "send-money-", "reason-"] {
        let part = format!("{part}{n}");
        assert!(text.contains(&part), "{part} in {text}");
    }
    assert!(text.contains("alice/site"), "{text}");
    text
}

/// A stopped server's encrypted store and what it held.
struct Encrypted {
    path: PathBuf,
    key: PathBuf,
    /// Where the key file was moved to between the two processes: some rows name this path.
    moved: PathBuf,
    issuer: Issuer,
    entries: Vec<AuditEntry>,
    opened: Vec<(u64, bool, DecisionRecord)>,
    values: [String; 2],
    rows: Vec<KeyRow>,
}

impl Encrypted {
    /// The rows of `purpose` that the chain has a record of, or has none of.
    fn rows_of(&self, purpose: KeyRowPurpose, recorded: bool) -> Vec<&KeyRow> {
        let in_chain = |id: &str| {
            let info = |e: &AuditEntry| e.record.encryption.clone();
            self.entries.iter().filter_map(info).any(|i| i.key_id == id)
        };
        self.rows
            .iter()
            .filter(|r| r.purpose == purpose && in_chain(&r.id) == recorded)
            .collect()
    }
}

/// Two processes one after the other, each with a data key of its own: records and values
/// sealed under both, one index key, the first data key retired, and a spare nobody used. The
/// log is pruned past the record that encryption was turned on and the first key records, so
/// the retained ones are those the prune wrote again. The key file has another path from the
/// second process on, as after a move of it, so the rows name two references of one KEK.
fn encrypted_store(dir: &Path) -> Encrypted {
    let (path, key) = (dir.join("source.sqlite"), dir.join("kek"));
    let moved = dir.join("moved-kek");
    write_key(&key, 7);
    write_key(&moved, 7);
    let issuer = issuer();
    drop(SqliteAudit::open(&path).unwrap());
    drop(SqliteLeaseStore::open(&path).unwrap());
    attenuo_audit::read_as_sealed_build_for_tests(&path.to_string_lossy());

    // The step that turns encryption on, with the run-limit keys sealed under the first data key.
    let step = SqliteEncryptionStep::begin(&path).unwrap();
    step.passed().unwrap();
    let (id, now) = (uuid::Uuid::new_v4(), OffsetDateTime::now_utc());
    let turned_on = enable_encryption_record("ops", "file", &key.to_string_lossy(), id, now);
    assert!(step.record(turned_on.unwrap()).unwrap());
    let first = Process::start("node-a", &path, &key, &issuer);
    assert!(step.seal_hmac_keys(&*first.rings.sealer).unwrap());
    drop(step);
    first.append();
    let through = first.log.checkpoint_signed(OffsetDateTime::now_utc());
    let through = through.unwrap().seq;
    first.append();
    write_values(&first.store, 1);
    write_connections(&first.store, 1);
    let old = first.rings.ring.active_dek().unwrap();
    drop(first);

    let second = Process::start("node-a", &path, &moved, &issuer);
    second.append();
    write_values(&second.store, 2);
    write_connections(&second.store, 2);
    // A process that stopped before it sealed anything: its spare has no record.
    let idle = Process::start("node-b", &path, &moved, &issuer);
    assert!(idle.rings.ring.maintain().unwrap().spare_made);
    drop(idle);
    let now = OffsetDateTime::now_utc();
    assert!(second
        .rows
        .retire_key_row(&default_tenant(), &old, now)
        .unwrap());
    second
        .rows
        .set_values_sealed_at_for_tests(&default_tenant(), Some(now))
        .unwrap();
    second.prune(through);
    second.append();
    second.log.checkpoint_signed(now).unwrap();
    second.log.settle_checkpoints().unwrap();

    let entries = second.log.range(1, 1000).unwrap();
    let source = Encrypted {
        opened: second.rings.opened(&entries),
        entries,
        values: [1, 2].map(|n| read_sealed(&second.store, n)),
        rows: second.rows.key_rows(&default_tenant()).unwrap(),
        path,
        key,
        moved,
        issuer,
    };
    for path in [&source.key, &source.moved] {
        let reference = path.display().to_string();
        assert!(source.rows.iter().any(|r| r.kek_ref == reference));
    }
    assert_eq!(source.entries[0].seq, through + 1, "the log is pruned");
    let tools = |tool: &str| {
        let is = |e: &&AuditEntry| !e.is_sealed() && e.record.tool == tool;
        source.entries.iter().filter(is).count()
    };
    assert_eq!(tools(INDEX_KEY_CREATED_TOOL), 1, "written again");
    assert_eq!(tools(DEK_CREATED_TOOL), 2);
    let deks: std::collections::BTreeSet<&str> = source
        .entries
        .iter()
        .filter_map(|e| Some(e.envelope()?.header().dek.as_str()))
        .collect();
    assert_eq!(deks.len(), 2, "records under two data keys are retained");
    assert_eq!(source.rows_of(KeyRowPurpose::Dek, true).len(), 2);
    assert!(!source.rows_of(KeyRowPurpose::Dek, false).is_empty());
    for state in [
        KeyRowState::Spare,
        KeyRowState::Active,
        KeyRowState::Retired,
    ] {
        assert!(source.rows.iter().any(|r| r.state == state), "{state:?}");
    }
    source
}

/// Change the file with a plain connection that leaves its checks and triggers out.
fn raw(path: &Path, sql: &str) {
    let c = rusqlite::Connection::open(path).unwrap();
    let triggers: Vec<String> = c
        .prepare(
            "SELECT name FROM sqlite_schema WHERE type = 'trigger' AND name LIKE 'encryption%'",
        )
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    for t in triggers {
        c.execute_batch(&format!("DROP TRIGGER \"{t}\"")).unwrap();
    }
    c.execute_batch("PRAGMA ignore_check_constraints = ON")
        .unwrap();
    c.execute_batch(sql).unwrap();
}

/// An empty schema `attenuo store migrate` made, dropped at the end.
struct Target {
    config: PostgresConfig,
    admin: PostgresLeaseStore,
}

impl Target {
    fn new(test: &str) -> Option<Self> {
        let Ok(url) = std::env::var("ATTENUO_TEST_POSTGRES_URL") else {
            let required = std::env::var("ATTENUO_REQUIRE_POSTGRES").is_ok_and(|v| v == "1");
            assert!(!required, "ATTENUO_TEST_POSTGRES_URL is not set");
            eprintln!("{test}: skipped, ATTENUO_TEST_POSTGRES_URL is not set");
            return None;
        };
        let mut config = PostgresConfig::new(url);
        if std::env::var_os("PGPASSWORD").is_some() {
            config.password = PasswordSource::Env("PGPASSWORD".into());
        }
        config.schema = format!("pgkeyimport_{}", uuid::Uuid::new_v4().simple());
        PostgresLeaseStore::migrate(&config).expect("migrate a fresh schema");
        let admin = PostgresLeaseStore::open(&config, &Fence::new()).expect("open it");
        Some(Self { config, admin })
    }

    fn text(&self, sql: &str) -> String {
        self.admin.with_raw_tx(|tx| tx.value_text(sql)).unwrap()
    }

    /// Neither a marker nor a row: the schema takes an import as if none had been tried.
    fn assert_untouched(&self) {
        let found = self.text(
            "SELECT concat_ws(' ', (SELECT count(*) FROM audit_meta \
                 WHERE key = 'import_from_sqlite'), \
             (SELECT value FROM audit_meta WHERE key = 'min_reader_version'), \
             (SELECT count(*) FROM audit), (SELECT count(*) FROM leases), \
             (SELECT count(*) FROM encryption_keys), (SELECT count(*) FROM encryption_state))",
        );
        assert_eq!(found, "0 1 0 0 0 0");
    }

    fn import(
        &self,
        source: &Path,
        issuer: &Issuer,
        kek: Option<Arc<dyn KeyCheck>>,
        options: ImportOptions,
    ) -> Result<ImportReport, ImportError> {
        let options = match kek {
            Some(kek) => options.key_check(kek),
            None => options,
        };
        import_sqlite(source, &self.config, &verify_keys(issuer), options)
    }
}

impl Drop for Target {
    fn drop(&mut self) {
        let sql = format!("DROP SCHEMA IF EXISTS {} CASCADE", self.config.schema);
        if let Err(e) = self.admin.execute_batch(&sql) {
            eprintln!("could not drop the test schema {}: {e}", self.config.schema);
        }
    }
}

fn sealed_build() -> ImportOptions {
    ImportOptions::default().reading_for_tests(SEALED_READER_VERSION)
}

/// The check a target with `key` as its `[encryption] key_path` gives.
fn with_key(key: &Path) -> Option<Arc<dyn KeyCheck>> {
    key_check(Some(&section(key))).unwrap()
}

/// The copy is the source's entries, values and key rows, and a server with the same KEK opens
/// all of them on Postgres, and goes on sealing there. The target has the KEK at a third path:
/// the reference of a row is a name, and the KEK that unwraps the key is the right one.
#[test]
fn an_encrypted_store_goes_over_and_opens_with_the_same_kek() {
    let Some(target) = Target::new("an_encrypted_store_goes_over_and_opens_with_the_same_kek")
    else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let source = encrypted_store(dir.path());
    let here = dir.path().join("target-kek");
    write_key(&here, 7);

    // The key at either path the rows name passes too.
    for key in [&source.key, &source.moved] {
        let dry = sealed_build().dry_run(true);
        target
            .import(&source.path, &source.issuer, with_key(key), dry)
            .unwrap_or_else(|e| panic!("{}: {e}", key.display()));
    }
    let dry = target
        .import(
            &source.path,
            &source.issuer,
            with_key(&here),
            sealed_build().dry_run(true),
        )
        .expect("a dry run");
    target.assert_untouched();
    let report = target
        .import(
            &source.path,
            &source.issuer,
            with_key(&here),
            sealed_build().batch_rows(2),
        )
        .expect("the import");
    assert_eq!(report.tables, dry.tables);
    let rows = |name: &str| {
        let table = report.tables.iter().find(|t| t.table == name);
        table
            .unwrap_or_else(|| panic!("{name} is not in the report"))
            .rows
    };
    assert_eq!(rows("encryption_keys"), source.rows.len() as u64);
    assert_eq!(rows("encryption_state"), 1);
    assert_eq!(rows("encryption_forget"), 0);
    assert_eq!(rows("user_connections"), 4);
    let said = |r: &ImportReport| r.not_copied.iter().any(|n| n.starts_with("encryption:"));
    assert!(!said(&report), "nothing was left clear: {report:?}");

    attenuo_audit::read_as_sealed_build_for_tests(&target.config.schema);
    let fence = attenuo_audit::postgres::lead_for_tests(&target.config).unwrap();
    let log = PostgresAudit::open(&target.config, &fence).unwrap();
    let log = Arc::new(log.with_checkpointing(source.issuer.detached_signer(), 0));
    let rows = PostgresLeaseStore::open_for_key_rows(&target.config, &fence).unwrap();
    let rows = Arc::new(rows);
    let of: Arc<dyn ChainKeyRecords> = log.clone();
    let rings = Rings::new("node-a", Arc::downgrade(&of), rows.clone(), &here);
    log.set_record_sealing(rings.clone()).unwrap();
    let store = PostgresLeaseStore::open_sealed(&target.config, &fence, rings.clone()).unwrap();
    // A server starts on the copy as on the source, and has the source's run-limit keys.
    assert_eq!(log.encryption_state().unwrap(), EncryptionState::Enabled);
    let run_limits = store.run_limit_keys();
    let first = &source.rows_of(KeyRowPurpose::Dek, true)[0].id;
    assert_eq!(run_limits.sealed_under(), std::slice::from_ref(first));
    assert!(!run_limits.are_open());
    run_limits.open(rings.clone()).unwrap();
    assert!(run_limits.are_open());

    let entries = log.range(1, 1000).unwrap();
    assert_eq!(
        entries, source.entries,
        "as stored: nothing is sealed again"
    );
    assert_eq!(rings.opened(&entries), source.opened);
    assert_eq!([1, 2].map(|n| read_sealed(&store, n)), source.values);
    assert_eq!(rows.key_rows(&default_tenant()).unwrap(), source.rows);

    // A user who signs in again has the new connection only, though the old one was stored by the
    // other store.
    let old = store.connections_of_user(&default_tenant(), &alice(1));
    let old = old.unwrap().remove(0);
    let again = refresh_token("github-again".into());
    let now = OffsetDateTime::now_utc();
    let put = store
        .put_user_connection(
            &default_tenant(),
            NewConnectionId::random().unwrap(),
            "github",
            &alice(1),
            &again,
            now,
        )
        .unwrap();
    assert_eq!(put.replaced.len(), 1);
    assert_eq!(put.replaced[0].id, old.at.id);
    let place = |id: &str| {
        let sql = format!("SELECT position::text FROM user_connections WHERE id = '{id}'");
        target.text(&sql).parse::<i64>().unwrap()
    };
    assert!(place(&put.at.id) > 6, "after every number SQLite gave");

    let mut next = record(ACME);
    next.tenant = None;
    let next = log.append(next).unwrap();
    assert!(next.is_sealed());
    log.checkpoint_signed(OffsetDateTime::now_utc()).unwrap();
    let verified = log.verify_chain_signed(&verify_keys(&source.issuer));
    assert!(verified.unwrap().ok);
}

/// The refusal `code`, with a sentence that holds all of `words` and nothing of a wrapped key.
fn refused(r: Result<ImportReport, ImportError>, code: &str, words: &[&str], source: &Encrypted) {
    let e = r.expect_err(code);
    assert!(matches!(e, ImportError::Refused { .. }), "{e:?}");
    let text = e.to_string();
    assert_eq!(e.code(), Some(code), "{text}");
    for w in words {
        assert!(text.contains(w), "{w} in: {text}");
    }
    for row in &source.rows {
        assert!(!text.contains(&hex::encode(&row.wrapped)), "{text}");
    }
}

/// A source whose keys the target could not use is refused before anything is written, dry run
/// or not, and after every refusal the same target takes the source as it was.
#[test]
fn a_source_whose_keys_the_target_cannot_use_is_refused_before_a_write() {
    let Some(target) =
        Target::new("a_source_whose_keys_the_target_cannot_use_is_refused_before_a_write")
    else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let source = encrypted_store(dir.path());
    let good = || with_key(&source.key);
    let check =
        |path: &Path, kek: &dyn Fn() -> Option<Arc<dyn KeyCheck>>, code: &str, words: &[&str]| {
            for dry in [true, false] {
                let options = sealed_build().dry_run(dry);
                let r = target.import(path, &source.issuer, kek(), options);
                refused(r, code, words, &source);
                target.assert_untouched();
            }
        };

    // No `[encryption]` in the target's config.
    let none = || key_check(None).unwrap();
    check(
        &source.path,
        &none,
        "encryption_not_configured",
        &["[encryption]"],
    );
    let one_reference = |name: &str, backend: &str, reference: &str| {
        let sql = format!(
            "UPDATE encryption_keys SET kek_backend = '{backend}', kek_ref = '{reference}'"
        );
        changed(&source, name, &sql)
    };
    let of_key = one_reference("one.sqlite", "file", &source.key.display().to_string());
    // Another key at another path: the answer names both.
    let elsewhere = dir.path().join("elsewhere");
    write_key(&elsewhere, 8);
    let other_ref = || with_key(&elsewhere);
    let both = [
        "tenant default",
        &format!("`{}`", source.key.display()),
        &format!("`{}`", elsewhere.display()),
        "(`unwrap_refused`)",
    ];
    check(&of_key, &other_ref, "kek_mismatch", &both);
    // Another key in the file at the same path.
    write_key(&source.key, 8);
    check(
        &of_key,
        &good,
        "key_not_unwrapped",
        &["tenant default", "(`unwrap_refused`)"],
    );
    write_key(&source.key, 7);
    // A key service that does not answer.
    let down = || -> Option<Arc<dyn KeyCheck>> {
        let kek = Kek::default();
        kek.fail_all(Some(WrapErrorKind::Timeout));
        Some(Arc::new(KekCheck::new(Arc::new(kek))))
    };
    let of_fake = {
        use attenuo_kms::KeyWrapper as _;
        let kek = Kek::default();
        one_reference("fake.sqlite", kek.backend(), kek.key_ref())
    };
    let words = ["tenant default", "(`timeout`)", "0 of "];
    check(&of_fake, &down, "kek_unavailable", &words);
    // Rows of another backend.
    let words = ["backend `fake`", "backend `file`", "(`other_backend`)"];
    check(&of_fake, &good, "kek_mismatch", &words);

    let used = source.rows_of(KeyRowPurpose::Dek, true);
    let index = source.rows_of(KeyRowPurpose::Index, true)[0];
    let spare = source.rows_of(KeyRowPurpose::Dek, false)[0];
    let (one, two) = (used[0], used[1]);
    let set = |row: &KeyRow, what: String| {
        format!(
            "UPDATE encryption_keys SET {what} WHERE dek_id = '{}'",
            row.id
        )
    };

    // The commitment of a key in use, and of a spare the chain does not know.
    let zeros = "0".repeat(64);
    for row in [one, index, spare] {
        let sql = set(row, format!("commitment = '{zeros}'"));
        let path = changed(&source, "commitment.sqlite", &sql);
        check(
            &path,
            &good,
            "key_commitment_mismatch",
            &[&row.id, "tenant default"],
        );
    }
    // Another key of this KEK under the id of a key in use, with its own commitment: the row
    // agrees with itself, and only the chain's record does not.
    let forged = another_key(&source.key, &one.id);
    good()
        .unwrap()
        .check(
            &default_tenant(),
            &forged,
            std::time::Instant::now() + std::time::Duration::from_secs(10),
        )
        .expect("the row alone is right");
    let sql = set(
        one,
        format!(
            "commitment = '{}', wrapped = x'{}'",
            forged.commitment,
            hex::encode(&forged.wrapped)
        ),
    );
    let path = changed(&source, "forged.sqlite", &sql);
    check(
        &path,
        &good,
        "key_commitment_mismatch",
        &[&one.id, "record in the audit chain"],
    );
    // A spare whose wrapped key was changed: nothing in the chain names it, the KEK does.
    let cut = format!(
        "wrapped = zeroblob(60), kek_ref = '{}'",
        source.key.display()
    );
    let sql = set(spare, cut);
    let path = changed(&source, "wrapped.sqlite", &sql);
    check(&path, &good, "key_not_unwrapped", &[&spare.id]);

    // The row of a key that sealed records, and of the index key. The answer is about the first
    // entry that names the key: the prune left records before the key records it wrote again.
    let sealed = "the sealed record at seq";
    for (row, place) in [(one, sealed), (index, sealed), (two, "has a record of")] {
        let sql = format!("DELETE FROM encryption_keys WHERE dek_id = '{}'", row.id);
        let path = changed(&source, "row.sqlite", &sql);
        check(
            &path,
            &good,
            "key_row_missing",
            &[&row.id, "tenant default", place],
        );
    }
    // A value under a key without a row, and under one without a record.
    let rename = |from: &str, to: &str| {
        format!("UPDATE hop_limits SET limits = replace(limits, '{from}', '{to}')")
    };
    let gone = "0".repeat(one.id.len());
    let path = changed(&source, "value.sqlite", &rename(&one.id, &gone));
    check(
        &path,
        &good,
        "key_row_missing",
        &[&gone, "hop_limits.limits", "tenant default"],
    );
    let path = changed(&source, "unrecorded.sqlite", &rename(&one.id, &spare.id));
    check(
        &path,
        &good,
        "key_record_missing",
        &[&spare.id, "hop_limits.limits"],
    );
    let cut = "UPDATE hop_limits SET limits = substr(limits, 1, 40)";
    let path = changed(&source, "cut.sqlite", cut);
    check(
        &path,
        &good,
        "bad_value",
        &["hop_limits", "broken envelope"],
    );
    // The run-limit keys are held to their data key as every sealed value is, and are sealed
    // all three or not at all.
    let platform = |from: &str, to: &str, of: &str| {
        format!("UPDATE budget_meta SET value = replace(value, '{from}', '{to}') WHERE {of}")
    };
    for name in ["value_key", "span_key", "user_key"] {
        let place = format!("the sealed run-limit key {name} of budget_meta");
        let of = format!("key = '{name}'");
        for (to, code) in [
            (&gone, "key_row_missing"),
            (&spare.id, "key_record_missing"),
        ] {
            let path = changed(&source, "limits.sqlite", &platform(&one.id, to, &of));
            check(&path, &good, code, &[to, &place, "tenant default"]);
        }
    }
    let hex_key = "f".repeat(64);
    let clear = |of: &str| format!("UPDATE budget_meta SET value = '{hex_key}' WHERE {of}");
    let path = changed(&source, "limits.sqlite", &clear("key = 'span_key'"));
    let some = "some of the keys are sealed and some are not";
    check(&path, &good, "bad_value", &["budget_meta.value", some]);
    let cut = "UPDATE budget_meta SET value = substr(value, 1, 40)";
    let path = changed(&source, "limits.sqlite", cut);
    check(&path, &good, "bad_value", &["budget_meta.value"]);
    // In the clear beside sealed records, which no step leaves: no server starts on it either.
    let path = changed(&source, "limits.sqlite", &clear("1"));
    let words = ["the keys of its run limits are in the clear"];
    check(&path, &good, "bad_value", &words);
    // The source has all its values sealed. A clear one among them, and a tag column that does
    // not fit its carrier: the server refuses each at its next read of the row.
    let clear = "UPDATE hop_limits SET limits = '[]'";
    let hash = "UPDATE approvals SET call_hash = 'hash-1'";
    let subject = "UPDATE lease_subjects SET subject = 'alice-1'";
    let null = "UPDATE lease_subjects SET issuer = NULL";
    for (sql, words) in [
        (clear, ["hop_limits.limits", "a clear value"]),
        (hash, ["approvals.call_hash", "no tag"]),
        (subject, ["lease_subjects.subject", "no tag"]),
        (null, ["lease_subjects.issuer", "a clear value"]),
    ] {
        let path = changed(&source, "form.sqlite", sql);
        check(&path, &good, "bad_value", &words);
    }
    // Rows no store writes, which Postgres would refuse halfway through the copy.
    for (what, words) in [
        ("created_at = '2026-12-23T10:00:00+16:00'", "time"),
        ("kek_version = 0", "KEK version"),
        ("tenant = 'Acme'", "not a tenant's name"),
    ] {
        let path = changed(&source, "row-form.sqlite", &set(spare, what.into()));
        check(&path, &good, "bad_value", &["encryption_keys", words]);
    }

    // A shipped build, with every key right, says what it says today.
    let r = target.import(
        &source.path,
        &source.issuer,
        good(),
        ImportOptions::default(),
    );
    refused(
        r,
        "encryption",
        &[
            "table encryption_keys holds rows: the file was written with customer-held \
           encryption keys, which this version does not import",
        ],
        &source,
    );
    target.assert_untouched();

    target
        .import(&source.path, &source.issuer, good(), sealed_build())
        .expect("the target still takes the source as it was");
}

/// A copy of the source's file named `name`, changed by `sql`.
fn changed(source: &Encrypted, name: &str, sql: &str) -> PathBuf {
    let path = source.path.with_file_name(name);
    // The file and its `-wal`, in one.
    let _ = std::fs::remove_file(&path);
    let c = rusqlite::Connection::open(&source.path).unwrap();
    c.execute("VACUUM INTO ?1", [path.to_str().unwrap()])
        .unwrap();
    raw(&path, sql);
    path
}

/// A row for a data key `id` of the default tenant that is not the source's, wrapped under the
/// key file `key` as a ring would.
fn another_key(key: &Path, id: &str) -> KeyRow {
    use attenuo_kms::{KeyPurpose, WrapContext};
    let wrapper = build_wrapper(&section(key)).unwrap();
    let (dek, material) = attenuo_audit::seal::SealingDek::generate("default", id).unwrap();
    let ctx = WrapContext::new("default", id, KeyPurpose::Dek).unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let wrapped = wrapper.wrap(material.expose(), &ctx, deadline).unwrap();
    KeyRow {
        id: id.into(),
        purpose: KeyRowPurpose::Dek,
        kek_backend: wrapper.backend().into(),
        kek_ref: wrapper.key_ref().into(),
        kek_version: wrapped.kek_version(),
        wrapped: wrapped.as_bytes().to_vec(),
        commitment: dek.commitment().to_string(),
        state: KeyRowState::Active,
        claimed_by: None,
        claimed_epoch: None,
        created_at: OffsetDateTime::UNIX_EPOCH,
        retired_at: None,
    }
}

/// A source without keys goes over as it always did, also with `[encryption]` in the target's
/// config: the report then says that the copy is clear. A section whose KEK cannot be used is
/// an error before the import starts.
#[test]
fn a_clear_store_stays_clear_beside_an_encryption_section() {
    let test = "a_clear_store_stays_clear_beside_an_encryption_section";
    let Some(target) = Target::new(test) else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let (path, key) = (dir.path().join("clear.sqlite"), dir.path().join("kek"));
    let issuer = issuer();
    let log = SqliteAudit::open(&path).unwrap();
    let log = log.with_checkpointing(issuer.detached_signer(), 0);
    let mut r = record(ACME);
    r.tenant = None;
    log.append(r).unwrap();
    log.checkpoint_signed(OffsetDateTime::now_utc()).unwrap();
    drop(log);
    write_values(&SqliteLeaseStore::open(&path).unwrap(), 1);

    assert!(key_check(Some(&section(&key))).is_err(), "no key file");
    write_key(&key, 7);
    let with = target
        .import(
            &path,
            &issuer,
            with_key(&key),
            ImportOptions::default().dry_run(true),
        )
        .unwrap();
    let without = target
        .import(&path, &issuer, None, ImportOptions::default())
        .unwrap();
    let extra: Vec<&&str> = with
        .not_copied
        .iter()
        .filter(|n| !without.not_copied.contains(n))
        .collect();
    assert_eq!(extra.len(), 1, "{extra:?}");
    assert!(extra[0].contains("stays clear"), "{extra:?}");
    assert_eq!(with.tables, without.tables);
    let encryption = |t: &attenuo_audit::postgres::TableDigest| t.table.starts_with("encryption");
    assert!(!without.tables.iter().any(encryption));

    // A forget marker is no key: beside it everything is as clear as before.
    raw(
        &path,
        "INSERT INTO encryption_forget (tenant, generation) VALUES ('gone', 1)",
    );
    let Some(target) = Target::new(test) else {
        return;
    };
    let options = sealed_build().dry_run(true);
    let marked = target
        .import(&path, &issuer, with_key(&key), options)
        .unwrap();
    assert!(marked.tables.iter().any(encryption));
    assert_eq!(marked.not_copied, with.not_copied);
}
