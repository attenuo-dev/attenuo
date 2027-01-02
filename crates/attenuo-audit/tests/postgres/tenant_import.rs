//! `attenuo tenant import` (the tenancy design, section 4.2): a stopped single-tenant
//! server's SQLite file, pruned and signed, brought into a store enabled for tenancy as a
//! tenant, on a SQLite target and on a Postgres target. The copy verifies under the source's
//! key, every copied table reads back the same under the tenant, and no row of another tenant
//! changes. Every refusal leaves the target as it was; the source is never changed. The source
//! is hostile: a record that claims a tenant, a record from the future, a live lease hidden by
//! a clock set back, a row bound passed, a trigger or a view of its own, a chain that does not
//! verify under the keys given, are each refused before anything is written. After the import,
//! the tenant is held until its two `tenant.import` records exist, and its chain is served only
//! with a key of its own.
//!
//! The Postgres target runs only with `ATTENUO_TEST_POSTGRES_URL`; the SQLite target always.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use attenuo_audit::postgres::{
    import_sqlite, lead_for_tests, tenant_import_between_for_tests, tenant_import_within_for_tests,
};
use attenuo_audit::sqlite::tenant_import_on_for_tests;
use attenuo_audit::tenant_import::{
    self as import, codes, import_in_facts, import_record, imports_named, tenant_import,
    ImportPins, ImportPoint, ImportProgress, ImportRecord, TenantImport, TenantImportError,
    TenantImportMarker, TenantImportReport, TenantImportTarget, IMPORT_TOOL,
    TENANT_IMPORT_MISMATCH, TENANT_IMPORT_PENDING, TENANT_IMPORT_UNJUDGED,
    TENANT_IMPORT_UNRECORDED,
};
use attenuo_audit::{
    canonical_record_json, entry_hash_from_json, Approval, ApprovalMethod, ApprovalState,
    ApprovalStore, Approver, AuditError, AuditExportCursors, AuditLog, AuditRetention, AuditSink,
    AuditStore, ChainImport, ChainOptions, Checkpoint, CheckpointTrust, ExportSinkSpec,
    ExportStart, Fence, Filesystem, HopLimit, KeyHistoryIn, LeaseRegistry, NewNotice, NoticeOutbox,
    PasswordSource, PostgresAudit, PostgresConfig, PostgresLeaseStore, PruneLimits, ReplayStore,
    RunLabel, RunLimits, RunState, SqliteAudit, SqliteLeaseStore, WriterFence,
};
use attenuo_core::fingerprint::{Fingerprint, FingerprintKind};
use attenuo_core::windows::window_charges;
use attenuo_core::{
    Charge, DecisionRecord, LeaseId, LimitKind, Limits, TenantId, ToolCall, WindowKind,
};
use attenuo_token::Issuer;
use serde_json::json;
use time::{Duration, OffsetDateTime};

use crate::audit::{issuer, jwks_of, keys, keys_of, now, prune_record};
use crate::common::{chain, record, user};
use crate::import::{file_digest, HeadChecks, Target, BATCH_BUDGET};
use crate::import_chains::{enabled_store, hack, options, Keys};

const PLAIN: ChainOptions = ChainOptions {
    slack: false,
    synced: false,
};

fn tenant(name: &str) -> TenantId {
    TenantId::parse(name).unwrap()
}

/// [`import::import_progress`] with every marker of the store pinned as it is, as the config of
/// an operator who copied the lines of each import has it. The pin itself is
/// `an_import_is_judged_under_its_pin`.
fn import_progress(
    store: &dyn AuditStore,
    tenant: &TenantId,
    own: Option<&CheckpointTrust>,
) -> Result<ImportProgress, AuditError> {
    let facts = store.tenancy_facts()?;
    import::progress_in(store, &facts, &ImportPins::of_store(&facts), tenant, own)
}

/// [`import::complete_import`] with the pins of [`import_progress`].
fn complete_import(
    store: &dyn AuditStore,
    tenant: &TenantId,
    own: Option<&CheckpointTrust>,
    now: OffsetDateTime,
    hook: &mut dyn FnMut(ImportPoint) -> Result<(), AuditError>,
) -> Result<ImportProgress, AuditError> {
    let pins = ImportPins::of_store(&store.tenancy_facts()?);
    import::complete_import(store, &pins, tenant, own, now, hook)
}

fn id(s: &str) -> LeaseId {
    LeaseId::new(s)
}

/// The real clock: the source's leases and approvals are made against it, and all of them
/// have ended by the tests' `now`, which is later.
fn wall() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

fn calls(lease: &str, max: u64) -> Charge {
    Charge {
        hop: 0,
        cap: 0,
        lease: id(lease),
        kind: LimitKind::Calls,
        arg: None,
        value: None,
        amount: 1,
        max,
        usage: false,
    }
}

/// An approval of the source's run `s0`, by its hop `lease`, numbered `n`.
fn approval(n: u32, lease: &str, expires_at: OffsetDateTime) -> Approval {
    let p = &lease[..lease.len() - 1];
    Approval {
        id: format!("00000000-0000-4000-9000-{n:012}"),
        chain_id: id(&format!("{p}0")),
        lease: id(lease),
        call_hash: format!("src-h{n}"),
        server: "github".into(),
        tool: "delete_repo".into(),
        arguments: json!({"repo": "carol/site", "n": n}),
        labels: Vec::new(),
        untrusted_args: Vec::new(),
        untrusted_args_left_out: 0,
        index_incomplete: false,
        decision_id: format!("src-gated-{n}"),
        chain: chain("carol", (&format!("{p}0"), lease)),
        created_at: wall(),
        expires_at,
        state: ApprovalState::Pending,
        approver: None,
        decided_at: None,
        consumed_by: None,
        jkt: None,
        x5t_s256: None,
    }
}

/// A stopped single-tenant server's file at `dir/<name>`, signed by `signer` every two
/// records: ten records, pruned through 4, its head signed; an export cursor; leases (one
/// revoked) with bindings, subjects, resources, `cnf`, hop limits and a run label; budget
/// charges; two approvals, one granted and one pending that has run out; notices, one of them
/// delivered; and rows of the tables that are not moved (per-user windows, spans, replay
/// markers, an MCP session); two records after the prune, the last the head. Every lease and
/// approval ended by the tests' `now`.
fn single(dir: &Path, name: &str, signer: &Issuer) -> PathBuf {
    single_as(dir, name, signer, "s", 0)
}

/// [`single`], its leases named `<p>0` to `<p>2`, its other ids made with `p`, its approvals
/// numbered from `n`: a second source whose ids are not the first's.
fn single_as(dir: &Path, name: &str, signer: &Issuer, p: &str, n0: u32) -> PathBuf {
    let path = dir.join(name);
    let l = |i: u32| id(&format!("{p}{i}"));
    let log = SqliteAudit::open(&path)
        .unwrap()
        .with_checkpointing(signer.detached_signer(), 2);
    for i in 0..10 {
        log.append(record(1000 + i)).unwrap();
        log.settle_checkpoints().unwrap();
    }
    let limits = PruneLimits {
        min_age: Duration::days(90),
        sink: None,
        now: now(),
    };
    log.prune_through(4, Some("cd".repeat(32)), &limits, prune_record)
        .unwrap();
    while !log.prune_step(100).unwrap().done {}
    for i in 10..12 {
        log.append(record(1000 + i)).unwrap();
        log.settle_checkpoints().unwrap();
    }
    log.export_register(
        &[ExportSinkSpec {
            name: "siem".into(),
            max_lag_records: Some(1_000),
            start: ExportStart::Beginning,
        }],
        now(),
    )
    .unwrap();
    log.checkpoint_signed(now()).unwrap();
    log.settle_checkpoints().unwrap();
    drop(log);

    let store = SqliteLeaseStore::open(&path).unwrap();
    let exp = wall() + Duration::hours(1);
    store.register(&l(0), None, exp).unwrap();
    store.register(&l(1), Some(&l(0)), exp).unwrap();
    store.register(&l(2), Some(&l(0)), exp).unwrap();
    store.bind(&l(0), &format!("chain-digest-{p}0")).unwrap();
    store
        .record_originating_user(&l(0), "https://idp.example", "carol")
        .unwrap();
    store.record_subject(&l(1), "dave").unwrap();
    store
        .record_resources(&l(0), &["https://api.example/".to_string()])
        .unwrap();
    store.record_cnf(&l(0), None).unwrap();
    store
        .record_hop_limits(
            &l(1),
            &[HopLimit {
                cap: 0,
                server: "banking".into(),
                tool: "send_money".into(),
                limits: Limits::default().with_calls(30),
            }],
        )
        .unwrap();
    store
        .add_label(
            &l(0),
            &RunLabel {
                source: "github/read_file".into(),
                decision_id: format!("{p}-d-label"),
                seq: 5,
                at: wall(),
                left_out: false,
            },
        )
        .unwrap();
    for n in 0..3 {
        store
            .charge(
                &format!("{p}-d-{n}"),
                &[calls(&format!("{p}1"), 30)],
                wall(),
            )
            .unwrap();
    }
    let (granted, _) = store
        .create_approval(&approval(n0 + 1, &format!("{p}1"), exp))
        .unwrap();
    store
        .decide_approval(
            &granted.id,
            true,
            &Approver {
                subject: "carol".into(),
                method: ApprovalMethod::IdToken,
            },
            wall(),
        )
        .unwrap();
    store
        .create_approval(&approval(n0 + 2, &format!("{p}1"), exp))
        .unwrap();
    for n in 1..=3 {
        store
            .outbox_insert(
                NewNotice {
                    event_id: &format!("{p}-evt-{n}"),
                    kind: "approval.pending",
                    approval_id: &approval(n0 + 2, &format!("{p}1"), exp).id,
                    body: format!("{{\"n\":{n}}}").as_bytes(),
                },
                wall(),
            )
            .unwrap();
    }
    let first = store.outbox_open(1).unwrap()[0].id;
    store.outbox_delivered(first, wall()).unwrap();
    // The tables that are not moved.
    store
        .add_spans(
            &l(0),
            6,
            &[Fingerprint::of(FingerprintKind::Leaf, "src span")],
        )
        .unwrap();
    let call = ToolCall::new("bank", "send_money", json!({"amount": 5}));
    let windows = window_charges(
        &user("carol"),
        &call,
        Some("amount"),
        &WindowKind::ALL,
        wall(),
    );
    store
        .charge_windowed(&format!("{p}-d-w"), &[], &windows, wall(), false)
        .unwrap();
    store
        .use_all_once(
            &[(format!("iss\n{p}-jti").as_str(), 4_000_000_000)],
            1_000,
            100,
        )
        .unwrap();
    store
        .record_session(
            "5e55101100000000000000000000000000000000000000000000000000000002",
            "github",
            &l(0),
            wall(),
        )
        .unwrap();
    store.revoke(&l(2), "test", wall()).unwrap();
    drop(store);
    checkpoint_wal(&path);
    path
}

/// The head record of the file at `path` changed by `change`, hashed again, its checkpoint
/// signed again by `signer`: a source made by hand whose chain still verifies.
fn forge_head(path: &Path, signer: &Issuer, change: impl FnOnce(&mut DecisionRecord)) {
    let c = rusqlite::Connection::open(path).unwrap();
    let (seq, prev, json): (i64, String, String) = c
        .query_row(
            "SELECT seq, prev_hash, record_json FROM audit ORDER BY seq DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    drop(c);
    let mut record: DecisionRecord = serde_json::from_str(&json).unwrap();
    change(&mut record);
    let json = canonical_record_json(&record);
    let seq = u64::try_from(seq).unwrap();
    let hash = entry_hash_from_json(seq, &prev, &json);
    let cp = Checkpoint::sign(&signer.detached_signer(), seq, &hash, now()).unwrap();
    hack(
        path,
        &format!(
            "UPDATE audit SET record_json = '{}', entry_hash = '{hash}' WHERE seq = {seq};
             DELETE FROM checkpoints WHERE seq = {seq};
             INSERT INTO checkpoints (seq, head_hash, at, kid, signature)
             VALUES ({seq}, '{hash}', '{}', '{}', '{}');",
            json.replace('\'', "''"),
            cp.at,
            cp.kid,
            cp.signature
        ),
    );
}

/// The ask of the tests: `source` as `name`, under the JWK Set of `signers`, now.
fn ask(name: &str, source: &Path, signers: &[&Issuer]) -> TenantImport {
    TenantImport::new(name, source, jwks_of(signers), "ops", now())
}

/// One target of the tests: an enabled SQLite file, or an enabled Postgres schema (the same
/// store moved there by `attenuo store import`).
enum Side {
    Sqlite(PathBuf),
    /// The schema, and the fence of the test's node once it leads it.
    Postgres(Box<Target>, std::cell::OnceCell<Fence>),
}

impl Side {
    fn target(&self) -> TenantImportTarget<'_> {
        match self {
            Self::Sqlite(p) => TenantImportTarget::Sqlite(p),
            Self::Postgres(t, _) => TenantImportTarget::Postgres(&t.config),
        }
    }

    fn name(&self) -> &'static str {
        match self {
            Self::Sqlite(_) => "sqlite",
            Self::Postgres(..) => "postgres",
        }
    }

    fn text(&self, sql: &str) -> String {
        match self {
            Self::Sqlite(p) => {
                let c = rusqlite::Connection::open(p).unwrap();
                c.query_row(sql, [], |r| r.get::<_, Option<String>>(0))
                    .unwrap()
                    .unwrap_or_default()
            }
            Self::Postgres(t, _) => t.text(&format!("SELECT coalesce(({sql})::text, '')")),
        }
    }

    fn int(&self, sql: &str) -> i64 {
        match self {
            Self::Sqlite(p) => {
                let c = rusqlite::Connection::open(p).unwrap();
                c.query_row(sql, [], |r| r.get(0)).unwrap()
            }
            Self::Postgres(t, _) => t.int(sql),
        }
    }

    /// Change the target by hand (its guards on), as a writer of the store would.
    fn exec(&self, sql: &str) {
        match self {
            Self::Sqlite(p) => {
                rusqlite::Connection::open(p)
                    .unwrap()
                    .execute_batch(sql)
                    .unwrap();
            }
            Self::Postgres(t, _) => t.batch(sql).unwrap(),
        }
    }

    /// Replace the import marker of `tenant` behind the store's back, its guards off.
    fn rewrite_marker(&self, tenant: &str, marker: &TenantImportMarker) {
        let sql = format!(
            "UPDATE audit_meta SET value = '{}' WHERE key = 'tenant_import:{tenant}'",
            marker.to_text()
        );
        self.hack(&sql);
    }

    /// Run `sql` behind the store's back, its guards off.
    fn hack(&self, sql: &str) {
        match self {
            Self::Sqlite(p) => crate::import_chains::hack(p, sql),
            Self::Postgres(t, _) => t
                .batch(&format!(
                    "BEGIN; SET LOCAL session_replication_role = replica; {sql}; COMMIT"
                ))
                .unwrap(),
        }
    }

    /// The tables of the target.
    fn tables(&self) -> Vec<String> {
        let sql = match self {
            Self::Sqlite(_) => {
                "SELECT group_concat(name, ',') FROM (SELECT name FROM sqlite_schema \
                 WHERE type = 'table' AND name NOT LIKE 'sqlite%' ORDER BY name)"
            }
            Self::Postgres(..) => {
                "SELECT string_agg(relname::text, ',' ORDER BY relname) FROM pg_catalog.pg_class \
                 WHERE relnamespace = to_regnamespace(current_schema()) AND relkind = 'r'"
            }
        };
        self.text(sql).split(',').map(str::to_owned).collect()
    }

    /// The tables of the target with a `tenant` column.
    fn tenant_tables(&self) -> Vec<String> {
        let sql = match self {
            Self::Sqlite(_) => {
                "SELECT group_concat(name, ',') FROM (SELECT m.name FROM sqlite_schema m, \
                 pragma_table_info(m.name) p WHERE m.type = 'table' AND p.name = 'tenant' \
                 ORDER BY m.name)"
            }
            Self::Postgres(..) => {
                "SELECT string_agg(c.relname::text, ',' ORDER BY c.relname) \
                 FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid = a.attrelid \
                 WHERE c.relnamespace = to_regnamespace(current_schema()) AND c.relkind = 'r' \
                 AND a.attname = 'tenant' AND NOT a.attisdropped"
            }
        };
        self.text(sql).split(',').map(str::to_owned).collect()
    }

    /// Every table's row count and the whole of `audit_meta`: what a refusal must leave as it
    /// was.
    fn state(&self) -> BTreeMap<String, String> {
        let mut out: BTreeMap<String, String> = self
            .tables()
            .into_iter()
            .map(|t| {
                let n = self.int(&format!("SELECT count(*) FROM \"{t}\""));
                (t, n.to_string())
            })
            .collect();
        let meta = match self {
            Self::Sqlite(_) => {
                "SELECT group_concat(key || '=' || value, ';') FROM (SELECT key, value \
                 FROM audit_meta ORDER BY key)"
            }
            Self::Postgres(..) => {
                "SELECT string_agg(key || '=' || value, ';' ORDER BY key COLLATE \"C\") \
                 FROM audit_meta"
            }
        };
        out.insert("audit_meta:".into(), self.text(meta));
        out
    }

    /// The rows of `tenant` in each table with a `tenant` column.
    fn rows_of(&self, tenant: &str) -> BTreeMap<String, i64> {
        self.tenant_tables()
            .into_iter()
            .map(|t| {
                let n = self.int(&format!(
                    "SELECT count(*) FROM \"{t}\" WHERE tenant = '{tenant}'"
                ));
                (t, n)
            })
            .collect()
    }

    /// The triggers that are off (Postgres), or the triggers by name (SQLite).
    fn triggers(&self) -> String {
        match self {
            Self::Sqlite(_) => self.text(
                "SELECT group_concat(name || ':' || sql, ';') FROM (SELECT name, sql \
                 FROM sqlite_schema WHERE type = 'trigger' ORDER BY name)",
            ),
            Self::Postgres(t, _) => t.triggers_off().to_string(),
        }
    }

    /// The store, opened, leading on Postgres.
    fn open(&self, k: &Keys) -> Box<dyn AuditStore> {
        match self {
            Self::Sqlite(p) => Box::new(
                SqliteAudit::open(p)
                    .unwrap()
                    .with_checkpointing(k.default.detached_signer(), 1000),
            ),
            Self::Postgres(t, fence) => {
                let fence = fence.get_or_init(|| lead_for_tests(&t.config).unwrap());
                Box::new(
                    PostgresAudit::open(&t.config, fence)
                        .unwrap()
                        .with_checkpointing(k.default.detached_signer(), 1000),
                )
            }
        }
    }
}

/// The targets of `test` under `dir`: an enabled SQLite file always, and the same store on
/// Postgres when a database is given. Each holds the default chain, the platform chain,
/// `acme`'s chain and `beta`'s imported chain, and the lease tables of the default tenant.
fn sides(test: &str, dir: &Path, k: &Keys) -> Vec<Side> {
    let sq = dir.join("sqlite-target");
    std::fs::create_dir_all(&sq).unwrap();
    let mut out = vec![Side::Sqlite(enabled_store(&sq, k))];
    if let Some(config) = crate::base(test) {
        out.push(Side::Postgres(
            Box::new(postgres_target(&config, dir, k)),
            std::cell::OnceCell::new(),
        ));
    }
    out
}

/// The enabled store of [`sides`], moved to a new Postgres schema.
fn postgres_target(config: &PostgresConfig, dir: &Path, k: &Keys) -> Target {
    let pg = dir.join(format!("pg-target-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&pg).unwrap();
    let path = enabled_store(&pg, k);
    let key_dir = k.dir(&pg);
    let target = Target::new(config);
    import_sqlite(
        &path,
        &target.config,
        &keys(&k.default),
        options(&key_dir).unwrap(),
    )
    .expect("the enabled store moves to Postgres");
    target
}

/// `r` is refused with `code`; its detail.
#[track_caller]
fn refused(r: Result<TenantImportReport, TenantImportError>, code: &str) -> String {
    match r {
        Err(e) => {
            assert_eq!(e.code(), Some(code), "{e}");
            assert_eq!(e.exit_code(), 2, "{e}");
            e.to_string()
        }
        Ok(other) => panic!("expected the refusal {code}, got {other:?}"),
    }
}

/// `r` is refused with `code`, and the target is as `before` and the source unchanged.
#[track_caller]
fn refused_clean(
    side: &Side,
    before: &BTreeMap<String, String>,
    source: &Path,
    r: Result<TenantImportReport, TenantImportError>,
    code: &str,
) -> String {
    let source_before = file_digest(source);
    let why = refused(r, code);
    assert_eq!(&side.state(), before, "{}: nothing is written", side.name());
    assert_eq!(file_digest(source), source_before);
    why
}

fn imported(r: Result<TenantImportReport, TenantImportError>) -> TenantImportMarker {
    match r {
        Ok(TenantImportReport::Imported(m, _)) => *m,
        other => panic!("expected an import, got {other:?}"),
    }
}

/// The design's round trip, on each target: a pruned single-tenant store becomes `gamma`.
/// The import's chain is the source's, as an imported chain whose own section starts after the
/// source's head; it verifies under the source's key and under nothing else; every copied
/// table reads back under `gamma`; the tables that are not moved hold nothing of it; the
/// marker reads back as written, names the source's key and the source's head; the source file
/// is not changed by a byte; every trigger is on. An import again of the same source answers
/// that it is done and writes nothing.
#[test]
fn a_pruned_single_tenant_store_becomes_a_tenant_and_verifies_under_its_key() {
    let test = "a_pruned_single_tenant_store_becomes_a_tenant_and_verifies_under_its_key";
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let source = single(dir.path(), "single.db", &src_key);
    let source_before = file_digest(&source);
    for side in sides(test, dir.path(), &k) {
        let triggers = side.triggers();
        let ask = ask("gamma", &source, &[&src_key]);
        let marker = imported(tenant_import(side.target(), &ask));
        assert_eq!(
            file_digest(&source),
            source_before,
            "the source is not changed"
        );
        assert_eq!(
            side.triggers(),
            triggers,
            "{}: every trigger is on",
            side.name()
        );
        assert_eq!(marker.source_kids, vec![src_key.key_id()]);
        assert_eq!(marker.source_jwks["keys"].as_array().unwrap().len(), 1);
        assert!(marker.source_jwks["keys"][0].get("d").is_none());
        assert_eq!(
            marker.source_head_seq, 13,
            "ten records, the prune record, two more"
        );
        let stored = side.text("SELECT value FROM audit_meta WHERE key = 'tenant_import:gamma'");
        assert_eq!(TenantImportMarker::parse(&stored).unwrap(), marker);

        // The same source again: done already, nothing written.
        let before = side.state();
        match tenant_import(side.target(), &ask) {
            Ok(TenantImportReport::Already(m, _)) => assert_eq!(*m, marker),
            other => panic!("expected done already, got {other:?}"),
        }
        assert_eq!(side.state(), before);

        // The chain, as an imported chain under `gamma`.
        assert_eq!(
            side.int("SELECT genesis_version FROM chain_meta WHERE tenant = 'gamma'"),
            1
        );
        assert_eq!(
            side.int("SELECT v2_from_seq FROM chain_meta WHERE tenant = 'gamma'"),
            14
        );
        assert_eq!(
            side.int("SELECT count(*) FROM tenant_audit WHERE tenant = 'gamma'"),
            9,
            "the records above the anchor, through 4"
        );
        let store = side.open(&k);
        let g = tenant("gamma");
        let source_keys = keys(&src_key);
        let trust = CheckpointTrust::of_keys(&keys(&issuer())).with_source_keys(&source_keys);
        let r = store
            .chain_verify_signed(&g, &trust.uncapped_keys())
            .unwrap();
        assert!(
            r.ok && r.pruned_through == Some(4),
            "{}: {r:?}",
            side.name()
        );
        assert_eq!(r.last_signed_seq, Some(13));
        // Under the keys of the target's own chains, it does not.
        for other in [&k.default, &k.platform, &k.acme] {
            let r = store.chain_verify_signed(&g, &keys(other)).unwrap();
            assert!(!r.ok, "{}: {r:?}", side.name());
        }
        assert!(matches!(
            import_progress(&*store, &g, None).unwrap(),
            ImportProgress::Pending {
                tenant_done: false,
                platform_done: false,
                ..
            }
        ));
        drop(store);

        // The copied tables, under `gamma`.
        let rows = side.rows_of("gamma");
        for (table, n) in [
            ("leases", 3),
            ("lease_bindings", 1),
            ("lease_subjects", 2),
            ("lease_resources", 1),
            ("lease_cnf", 1),
            ("hop_limits", 1),
            ("run_labels", 1),
            ("approvals", 2),
            ("budget_counters", 1),
            ("budget_charges", 3),
            ("notice_outbox", 2),
            ("tenant_export_cursors", 1),
        ] {
            assert_eq!(rows[table], n, "{}: table {table}", side.name());
        }
        assert_eq!(
            side.text("SELECT tenant FROM leases WHERE id = 's2'"),
            "gamma",
            "the lease is the tenant's"
        );
        assert_eq!(
            side.int("SELECT count(*) FROM leases WHERE id = 's2' AND revoked_at IS NOT NULL"),
            1
        );
        // What is not moved holds nothing of `gamma`.
        for table in [
            "user_windows",
            "user_window_charges",
            "run_spans",
            "run_span_counts",
            "used_credentials",
            "lease_sessions",
        ] {
            assert_eq!(
                rows[table],
                0,
                "{}: table {table} is not moved",
                side.name()
            );
        }
    }
}

/// A dry run makes every check and the copy, and writes nothing: the target is as it was, and
/// an import after it goes through.
#[test]
fn a_dry_run_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let source = single(dir.path(), "single.db", &src_key);
    for side in sides("a_dry_run_writes_nothing", dir.path(), &k) {
        let before = side.state();
        let mut a = ask("gamma", &source, &[&src_key]);
        a.dry_run = true;
        let dry = match tenant_import(side.target(), &a) {
            Ok(TenantImportReport::DryRun(m, _)) => *m,
            other => panic!("expected a dry run, got {other:?}"),
        };
        assert_eq!(side.state(), before, "{}: nothing is written", side.name());
        a.dry_run = false;
        let done = imported(tenant_import(side.target(), &a));
        assert_eq!(done.source_digest, dry.source_digest);
        assert_ne!(side.state(), before);
    }
}

/// An import writes no row of another tenant: every row of the default tenant, `acme`, `beta`
/// and the platform is as it was, table by table.
#[test]
fn an_import_never_writes_a_row_of_another_tenant() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let source = single(dir.path(), "single.db", &src_key);
    for side in sides(
        "an_import_never_writes_a_row_of_another_tenant",
        dir.path(),
        &k,
    ) {
        let others = ["default", "acme", "beta", "platform"];
        let before: Vec<_> = others.iter().map(|t| side.rows_of(t)).collect();
        let audit = side.int("SELECT count(*) FROM audit");
        imported(tenant_import(
            side.target(),
            &ask("gamma", &source, &[&src_key]),
        ));
        let after: Vec<_> = others.iter().map(|t| side.rows_of(t)).collect();
        assert_eq!(before, after, "{}", side.name());
        assert_eq!(side.int("SELECT count(*) FROM audit"), audit);
    }
}

/// A target that holds anything of the tenant is refused: a tenant with a chain of its own, an
/// imported tenant, a name with only a row of the lease tables, a name with an import marker of
/// another source. A retired name is refused by name.
#[test]
fn an_import_into_a_used_name_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let other_key = issuer();
    let source = single(dir.path(), "single.db", &src_key);
    let other = single(dir.path(), "other.db", &other_key);
    for side in sides("an_import_into_a_used_name_is_refused", dir.path(), &k) {
        side.exec(
            "INSERT INTO leases (id, parent, expires_at, revoked_at, revoke_reason, tenant) \
             VALUES ('only-lease', NULL, '2026-01-01T00:00:00Z', NULL, NULL, 'delta')",
        );
        side.exec(
            "INSERT INTO tenant_names (tenant, state, changed_at, record_id) \
             VALUES ('gone', 'retired', '2026-01-01T00:00:00Z', NULL)",
        );
        imported(tenant_import(
            side.target(),
            &ask("gamma", &other, &[&other_key]),
        ));
        let before = side.state();
        for (name, code) in [
            ("acme", codes::TENANT_EXISTS),
            ("beta", codes::TENANT_EXISTS),
            ("delta", codes::TENANT_EXISTS),
            ("gamma", codes::TENANT_EXISTS),
            ("gone", codes::TENANT_NAME_RETIRED),
        ] {
            let why = refused_clean(
                &side,
                &before,
                &source,
                tenant_import(side.target(), &ask(name, &source, &[&src_key])),
                code,
            );
            assert!(why.contains(name), "{why}");
        }
        // The same source with one row changed: the same head, another digest, so another
        // source.
        let changed = crate::import_chains::changed(
            &other,
            "other-changed.db",
            "UPDATE leases SET revoke_reason = 'changed' WHERE id = 's2'",
        );
        refused_clean(
            &side,
            &before,
            &changed,
            tenant_import(side.target(), &ask("gamma", &changed, &[&other_key])),
            codes::TENANT_EXISTS,
        );
    }
}

/// An opened copy of a log is no store: it is refused by its own code, on each target, and
/// nothing is written.
#[test]
fn an_opened_copy_is_no_source_of_an_import() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let key = issuer();
    let source = crate::import::opened_copy(dir.path());
    for side in sides("an_opened_copy_is_no_source_of_an_import", dir.path(), &k) {
        let why = refused_clean(
            &side,
            &side.state(),
            &source,
            tenant_import(side.target(), &ask("gamma", &source, &[&key])),
            "opened_copy",
        );
        assert!(why.contains("is an opened copy of an audit log"), "{why}");
    }
}

/// A name whose row says `served` while its last act retired it (a stop between a retire's
/// records and its row) is not given to an import: its chain holds rows.
#[test]
fn an_import_onto_a_served_name_whose_last_act_retired_it_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let key = issuer();
    let source = single(dir.path(), "single.db", &key);
    let test = "an_import_onto_a_served_name_whose_last_act_retired_it_is_refused";
    for side in sides(test, dir.path(), &k) {
        let store = side.open(&k);
        store.tenant_names_serve(&[tenant("left")], wall()).unwrap();
        let tool = attenuo_audit::TOOL_TENANT_RETIRED;
        let record = crate::audit::admin_record(1, attenuo_core::RecordKind::Admin, tool);
        for chain in [tenant("left"), TenantId::platform()] {
            store.chain_append(&chain, record.clone(), PLAIN).unwrap();
        }
        let names = store.tenant_names().unwrap();
        let row = names.iter().find(|r| r.tenant == tenant("left")).unwrap();
        assert_eq!(row.state, attenuo_audit::NameState::Served);
        drop(store);
        if matches!(side, Side::Postgres(..)) {
            side.exec("UPDATE cluster_lease SET lease_until = '-infinity'");
        }
        let before = side.state();
        let r = tenant_import(side.target(), &ask("left", &source, &[&key]));
        refused_clean(&side, &before, &source, r, codes::TENANT_EXISTS);
    }
}

/// An id of a copied table the target holds under any tenant is refused, and nothing is
/// written: a lease id, an approval id, a budget charge's decision id; an open notice's event
/// id is refused as its own code.
#[test]
fn a_uuid_collision_is_refused_and_nothing_is_written() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let base = single(dir.path(), "single.db", &src_key);
    let cases = [
        (
            "lease",
            "UPDATE leases SET id = 'r0' WHERE id = 's2'",
            codes::UUID_COLLISION,
            "r0",
        ),
        (
            "approval",
            "UPDATE approvals SET id = '00000000-0000-4000-8000-000000000001' \
             WHERE id = '00000000-0000-4000-9000-000000000001'",
            codes::UUID_COLLISION,
            "00000000-0000-4000-8000-000000000001",
        ),
        (
            "charge",
            "UPDATE budget_charges SET decision_id = 'd-1' WHERE decision_id = 's-d-1'",
            codes::UUID_COLLISION,
            "d-1",
        ),
        (
            "notice",
            "UPDATE notice_outbox SET event_id = 'evt-3' WHERE event_id = 's-evt-3'",
            codes::EVENT_ID_COLLISION,
            "evt-3",
        ),
        // A row that names a lease of the target (another tenant's) is refused too, though its
        // own key is new: it would share that lease's counters.
        (
            "parent",
            "UPDATE leases SET parent = 'r0' WHERE id = 's1'",
            codes::UUID_COLLISION,
            "r0",
        ),
        (
            "approval-lease",
            "UPDATE approvals SET lease = 'r0'",
            codes::UUID_COLLISION,
            "r0",
        ),
        (
            "charge-lease",
            "UPDATE budget_charges SET lease = 'r0' WHERE decision_id = 's-d-1'",
            codes::UUID_COLLISION,
            "r0",
        ),
        (
            "approval-chain",
            "UPDATE approvals SET chain_id = 'r0'",
            codes::UUID_COLLISION,
            "r0",
        ),
        (
            "label-chain",
            "UPDATE run_labels SET chain_id = 'r0' \
             WHERE chain_id = (SELECT min(chain_id) FROM run_labels)",
            codes::UUID_COLLISION,
            "r0",
        ),
    ];
    let sides = sides(
        "a_uuid_collision_is_refused_and_nothing_is_written",
        dir.path(),
        &k,
    );
    for (name, sql, code, shown) in cases {
        let source = crate::import_chains::changed(&base, &format!("{name}.db"), sql);
        for side in &sides {
            let before = side.state();
            let why = refused_clean(
                side,
                &before,
                &source,
                tenant_import(side.target(), &ask("gamma", &source, &[&src_key])),
                code,
            );
            assert!(why.contains(shown), "{name}: {why}");
        }
    }
}

/// A lease of the source that is live now is refused, with the count.
#[test]
fn a_source_with_a_live_lease_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let source = single(dir.path(), "single.db", &src_key);
    let store = SqliteLeaseStore::open(&source).unwrap();
    store
        .register(&id("live"), None, now() + Duration::days(1))
        .unwrap();
    drop(store);
    for side in sides("a_source_with_a_live_lease_is_refused", dir.path(), &k) {
        let before = side.state();
        let why = refused_clean(
            &side,
            &before,
            &source,
            tenant_import(side.target(), &ask("gamma", &source, &[&src_key])),
            codes::LIVE_LEASES,
        );
        assert!(why.contains("1 live lease"), "{why}");
    }
}

/// A lease counts as live at now, the target's time, whatever times the source gives. A source
/// whose clock was set back, its newest record long before now, still shows a lease that is
/// live now: it is refused. A lease that ended before now is history. A lease that ends two
/// minutes after now is live even when the source's newest record is timed four minutes ahead
/// (within the five minutes a record may be ahead): the source's times never move the cutoff.
/// A revocation that is not an RFC 3339 time is refused, not read as a revocation.
#[test]
fn a_source_with_a_clock_set_back_still_shows_its_live_lease() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let source = single(dir.path(), "single.db", &src_key);
    // The source's records are of the tests' first days; now is 200 days later.
    let store = SqliteLeaseStore::open(&source).unwrap();
    store
        .register(&id("set-back"), None, now() + Duration::minutes(1))
        .unwrap();
    store
        .register(
            &id("between"),
            None,
            crate::common::t0() + Duration::days(100),
        )
        .unwrap();
    drop(store);
    checkpoint_wal(&source);
    let sides = sides(
        "a_source_with_a_clock_set_back_still_shows_its_live_lease",
        dir.path(),
        &k,
    );
    for side in &sides {
        let before = side.state();
        let why = refused_clean(
            side,
            &before,
            &source,
            tenant_import(side.target(), &ask("gamma", &source, &[&src_key])),
            codes::LIVE_LEASES,
        );
        assert!(why.contains("1 live lease"), "{why}");
    }
    // Ended a minute before now: history, with the lease that ended between.
    let ended = crate::import_chains::changed(
        &source,
        "ended.db",
        &format!(
            "UPDATE leases SET expires_at = '{}' WHERE id = 'set-back'",
            rfc3339(now() - Duration::minutes(1))
        ),
    );
    imported(tenant_import(
        sides[0].target(),
        &ask("gamma", &ended, &[&src_key]),
    ));
    // A newest record four minutes ahead of now, and a lease that ends two minutes after
    // now: live.
    let ahead = crate::import_chains::changed(
        &source,
        "ahead.db",
        &format!(
            "UPDATE leases SET expires_at = '{}' WHERE id = 'set-back'",
            rfc3339(now() + Duration::minutes(2))
        ),
    );
    forge_head(&ahead, &src_key, |r| r.at = now() + Duration::minutes(4));
    // Into a target of its own: the first import holds the source's key.
    let other = dir.path().join("other-target");
    std::fs::create_dir_all(&other).unwrap();
    let other = Side::Sqlite(enabled_store(&other, &k));
    let before = other.state();
    let why = refused_clean(
        &other,
        &before,
        &ahead,
        tenant_import(other.target(), &ask("gamma", &ahead, &[&src_key])),
        codes::LIVE_LEASES,
    );
    assert!(why.contains("1 live lease"), "{why}");
    // A live lease whose revocation is not a time is not revoked: refused as a bad record.
    let revoked = crate::import_chains::changed(
        &source,
        "revoked.db",
        "UPDATE leases SET revoked_at = 'soon', revoke_reason = 'test' WHERE id = 'set-back'",
    );
    let why = refused_clean(
        &other,
        &before,
        &revoked,
        tenant_import(other.target(), &ask("gamma", &revoked, &[&src_key])),
        codes::BAD_RECORD,
    );
    assert!(why.contains("revocation"), "{why}");
}

fn rfc3339(t: OffsetDateTime) -> String {
    t.format(&time::format_description::well_known::Rfc3339)
        .unwrap()
}

/// Every page of the file's write-ahead log moved into the file, so that a copy of the file
/// alone holds every row.
pub(crate) fn checkpoint_wal(path: &Path) {
    let c = rusqlite::Connection::open(path).unwrap();
    c.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
        .unwrap();
}

/// A pending approval that has not run out is refused; one that ran out is history.
#[test]
fn a_source_with_a_pending_approval_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let source = single(dir.path(), "single.db", &src_key);
    let store = SqliteLeaseStore::open(&source).unwrap();
    let until = now() + Duration::hours(1);
    store.register(&id("s9"), Some(&id("s0")), until).unwrap();
    store.create_approval(&approval(9, "s9", until)).unwrap();
    store.revoke(&id("s9"), "test", wall()).unwrap();
    drop(store);
    for side in sides(
        "a_source_with_a_pending_approval_is_refused",
        dir.path(),
        &k,
    ) {
        let before = side.state();
        let why = refused_clean(
            &side,
            &before,
            &source,
            tenant_import(side.target(), &ask("gamma", &source, &[&src_key])),
            codes::PENDING_APPROVALS,
        );
        assert!(why.contains("1 pending approval"), "{why}");
    }
}

/// What a lease says of itself is held to rules: its id in the columns that name one, the
/// subject, the reason of its revocation and the time of it. At the bounds each is taken.
#[test]
fn a_lease_of_a_source_is_held_to_the_rules_of_the_import() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let source = single(dir.path(), "single.db", &src_key);
    let store = SqliteLeaseStore::open(&source).unwrap();
    store
        .register(&id("s9"), Some(&id("s0")), now() + Duration::hours(1))
        .unwrap();
    store.revoke(&id("s9"), "test", wall()).unwrap();
    drop(store);
    checkpoint_wal(&source);
    let with = |name: &str, sql: &str| crate::import_chains::changed(&source, name, sql);
    let lease = |set: String| format!("UPDATE leases SET {set} WHERE id = 's9'");
    let subject = |s: &str| format!("UPDATE lease_subjects SET subject = '{s}'");
    let late = |d: Duration| rfc3339(now() + d);
    let refused = [
        (lease("id = '../../x'".into()), codes::BAD_RECORD, "../../x"),
        (
            lease(format!("id = '{}'", "a".repeat(65))),
            codes::BAD_RECORD,
            "no such id",
        ),
        (lease("id = ''".into()), codes::BAD_RECORD, "no such id"),
        (
            lease("id = 's\u{e9}'".into()),
            codes::BAD_RECORD,
            "no such id",
        ),
        (
            "UPDATE budget_counters SET lease = '../x' \
             WHERE lease = (SELECT min(lease) FROM budget_counters)"
                .into(),
            codes::BAD_RECORD,
            "budget_counters of the source names the lease \"../x\"",
        ),
        (
            "UPDATE lease_subjects SET id = 'a b' \
             WHERE id = (SELECT min(id) FROM lease_subjects)"
                .into(),
            codes::BAD_RECORD,
            "lease_subjects of the source names the lease \"a b\"",
        ),
        (
            lease("parent = 's 0'".into()),
            codes::BAD_RECORD,
            "leases of the source names the lease \"s 0\"",
        ),
        (
            lease(format!("revoke_reason = '{}'", "\u{e9}".repeat(501))),
            codes::BAD_LEASE,
            "\"s9\" is too long",
        ),
        (
            lease("revoke_reason = 'a' || char(27) || 'b'".into()),
            codes::BAD_LEASE,
            "holds a control character",
        ),
        (
            lease("revoke_reason = 'a' || char(8238) || 'b'".into()),
            codes::BAD_LEASE,
            "holds an invisible formatting character",
        ),
        (
            lease("revoke_reason = ' '".into()),
            codes::BAD_LEASE,
            "is blank",
        ),
        (
            lease(format!(
                "revoked_at = '{}'",
                late(Duration::minutes(5) + Duration::seconds(30))
            )),
            codes::FUTURE_RECORD,
            "the revocation of lease \"s9\"",
        ),
        (
            subject(&"a".repeat(256)),
            codes::BAD_LEASE,
            "longer than 255 bytes",
        ),
        (
            "UPDATE approvals SET chain_id = 'a b'".into(),
            codes::BAD_RECORD,
            "approvals of the source names the lease \"a b\"",
        ),
        (
            "UPDATE run_labels SET chain_id = 'a b' \
             WHERE chain_id = (SELECT min(chain_id) FROM run_labels)"
                .into(),
            codes::BAD_RECORD,
            "run_labels of the source names the lease \"a b\"",
        ),
        (
            "UPDATE lease_subjects SET subject = 'a' || char(8203)".into(),
            codes::BAD_LEASE,
            "holds an invisible formatting character",
        ),
        // Two faults: the one whose way out is a wait is named last.
        (
            format!(
                "{}; {}",
                lease("revoke_reason = ''".into()),
                lease("parent = 's 0'".into())
            ),
            codes::BAD_RECORD,
            "names the lease \"s 0\"",
        ),
        (subject(""), codes::BAD_LEASE, "is refused: empty"),
    ];
    let refused: Vec<_> = refused
        .into_iter()
        .enumerate()
        .map(|(n, (sql, code, says))| (with(&format!("refused-{n}.db"), &sql), code, says))
        .collect();
    for side in sides(
        "a_lease_of_a_source_is_held_to_the_rules_of_the_import",
        dir.path(),
        &k,
    ) {
        let before = side.state();
        for (from, code, says) in &refused {
            let why = refused_clean(
                &side,
                &before,
                from,
                tenant_import(side.target(), &ask("gamma", from, &[&src_key])),
                code,
            );
            assert!(why.contains(says), "{says}: {why}");
        }
    }
    let taken = [
        lease(format!(
            "revoke_reason = '{}', revoked_at = '{}'",
            "\u{e9}".repeat(500),
            late(Duration::minutes(5) - Duration::seconds(30))
        )),
        lease(format!("id = '{}'", "a".repeat(64))),
        lease("revoke_reason = NULL".into()),
        subject(&"a".repeat(255)),
    ];
    for (n, sql) in taken.iter().enumerate() {
        let from = with(&format!("taken-{n}.db"), sql);
        let target = dir.path().join(format!("target-{n}"));
        std::fs::create_dir_all(&target).unwrap();
        let side = Side::Sqlite(enabled_store(&target, &k));
        imported(tenant_import(
            side.target(),
            &ask("gamma", &from, &[&src_key]),
        ));
    }
}

/// A granted approval that no call has used and that has not run out is refused, whatever became
/// of its lease, and so is one whose end does not read. Once it is used, or has run out, it is
/// history.
#[test]
fn a_source_with_a_granted_approval_that_has_not_expired_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let source = single(dir.path(), "single.db", &src_key);
    let store = SqliteLeaseStore::open(&source).unwrap();
    let until = now() + Duration::hours(1);
    store.register(&id("s9"), Some(&id("s0")), until).unwrap();
    let (granted, _) = store.create_approval(&approval(9, "s9", until)).unwrap();
    let approver = Approver {
        subject: "carol".into(),
        method: ApprovalMethod::IdToken,
    };
    store
        .decide_approval(&granted.id, true, &approver, wall())
        .unwrap();
    store.revoke(&id("s9"), "test", wall()).unwrap();
    drop(store);
    checkpoint_wal(&source);
    let with = |name: &str, set: &str| {
        let sql = format!("UPDATE approvals SET {set} WHERE id = '{}'", granted.id);
        crate::import_chains::changed(&source, name, &sql)
    };
    let unreadable = with("unreadable.db", "expires_at = 'later'");
    for side in sides(
        "a_source_with_a_granted_approval_that_has_not_expired_is_refused",
        dir.path(),
        &k,
    ) {
        let before = side.state();
        for from in [&source, &unreadable] {
            let why = refused_clean(
                &side,
                &before,
                from,
                tenant_import(side.target(), &ask("gamma", from, &[&src_key])),
                codes::GRANTED_APPROVALS,
            );
            assert!(why.contains("1 granted approval"), "{why}");
        }
    }
    let over = format!("expires_at = '{}'", rfc3339(now() - Duration::minutes(1)));
    let used = "state = 'consumed', consumed_by = 'src-d-9'";
    for (n, set) in [over.as_str(), used].into_iter().enumerate() {
        let from = with(&format!("history-{n}.db"), set);
        let target = dir.path().join(format!("target-{n}"));
        std::fs::create_dir_all(&target).unwrap();
        let side = Side::Sqlite(enabled_store(&target, &k));
        imported(tenant_import(
            side.target(),
            &ask("gamma", &from, &[&src_key]),
        ));
    }
}

/// A record of the source's chain that names a tenant (hashed and signed so that the chain
/// verifies) is refused: no record of a single-tenant store does.
#[test]
fn a_v1_record_claiming_a_tenant_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let source = single(dir.path(), "single.db", &src_key);
    forge_head(&source, &src_key, |r| r.tenant = Some("acme".into()));
    for side in sides("a_v1_record_claiming_a_tenant_is_refused", dir.path(), &k) {
        let before = side.state();
        refused_clean(
            &side,
            &before,
            &source,
            tenant_import(side.target(), &ask("gamma", &source, &[&src_key])),
            codes::BAD_RECORD,
        );
    }
}

/// A record, a checkpoint or an anchor timed more than five minutes after now is refused.
#[test]
fn a_record_from_the_future_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let source = single(dir.path(), "single.db", &src_key);
    let record = crate::import_chains::changed(&source, "record.db", "");
    forge_head(&record, &src_key, |r| r.at = now() + Duration::minutes(6));
    let ahead = rfc3339(now() + Duration::hours(1));
    let anchor = crate::import_chains::changed(
        &source,
        "anchor.db",
        &format!("UPDATE audit_anchors SET at = '{ahead}'"),
    );
    let sides = sides("a_record_from_the_future_is_refused", dir.path(), &k);
    for (file, what) in [(&record, "record"), (&anchor, "anchor")] {
        for side in &sides {
            let before = side.state();
            let why = refused_clean(
                side,
                &before,
                file,
                tenant_import(side.target(), &ask("gamma", file, &[&src_key])),
                codes::FUTURE_RECORD,
            );
            assert!(why.contains(what), "{why}");
        }
    }
    // Five minutes ahead is allowed: a clock a little ahead is not refused.
    let near = crate::import_chains::changed(&source, "near.db", "");
    forge_head(&near, &src_key, |r| r.at = now() + Duration::minutes(4));
    imported(tenant_import(
        sides[0].target(),
        &ask("gamma", &near, &[&src_key]),
    ));
}

/// A table of the source with more rows than allowed is refused before any copy.
#[test]
fn a_source_past_the_row_bound_is_refused_before_any_copy() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let source = single(dir.path(), "single.db", &src_key);
    for side in sides(
        "a_source_past_the_row_bound_is_refused_before_any_copy",
        dir.path(),
        &k,
    ) {
        let before = side.state();
        let mut a = ask("gamma", &source, &[&src_key]);
        // The source's largest copied table is its audit table, of 9 rows.
        a.max_rows = 8;
        let why = refused_clean(
            &side,
            &before,
            &source,
            tenant_import(side.target(), &a),
            codes::TOO_LARGE,
        );
        assert!(why.contains("audit"), "{why}");
        a.max_rows = 9;
        imported(tenant_import(side.target(), &a));
    }
}

/// A trigger and a view of the source, which would write if they ran, never run: the source is
/// read only, and its file does not change.
#[test]
fn a_source_trigger_never_runs() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let source = single(dir.path(), "single.db", &src_key);
    let c = rusqlite::Connection::open(&source).unwrap();
    c.execute_batch(
        "CREATE TABLE IF NOT EXISTS temp.x (n INTEGER);
         CREATE TRIGGER planted AFTER UPDATE ON leases BEGIN
             INSERT INTO audit_meta (key, value) VALUES ('planted', 'yes');
         END;
         CREATE VIEW planted_view AS SELECT * FROM leases;",
    )
    .unwrap();
    drop(c);
    let source_before = file_digest(&source);
    for side in sides("a_source_trigger_never_runs", dir.path(), &k) {
        imported(tenant_import(
            side.target(),
            &ask("gamma", &source, &[&src_key]),
        ));
        assert_eq!(file_digest(&source), source_before);
        assert_eq!(
            side.int("SELECT count(*) FROM audit_meta WHERE key = 'planted'"),
            0
        );
    }
}

/// A source that served tenants is refused: a row of another tenant than the default, a
/// tenancy marker, a chain of a tenant.
#[test]
fn a_source_that_served_tenants_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let source = single(dir.path(), "single.db", &src_key);
    let row = crate::import_chains::changed(
        &source,
        "row.db",
        "UPDATE leases SET tenant = 'acme' WHERE id = 's2'",
    );
    let window = crate::import_chains::changed(
        &source,
        "window.db",
        "UPDATE user_windows SET tenant = 'acme'",
    );
    let sides = sides("a_source_that_served_tenants_is_refused", dir.path(), &k);
    let enabled = match &sides[0] {
        Side::Sqlite(p) => p.clone(),
        Side::Postgres(..) => unreachable!(),
    };
    let enabled_copy = crate::import_chains::changed(&enabled, "served.db", "");
    // A row of the platform in the key history, which the import leaves behind.
    let platform_key = crate::import_chains::changed(
        &source,
        "platform-key.db",
        &crate::common::history::insert_sql(false, &[("tenant", "'platform'")]),
    );
    // The tenancy marker alone, with the record format gate it comes with.
    let marker: String = rusqlite::Connection::open(&enabled)
        .unwrap()
        .query_row(
            "SELECT value FROM audit_meta WHERE key = 'tenancy'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let marker_only = crate::import_chains::changed(
        &source,
        "marker.db",
        &format!(
            "INSERT INTO audit_meta (key, value) VALUES ('tenancy', '{}'); \
             UPDATE audit_meta SET value = '2' WHERE key = 'min_reader_version'",
            marker.replace('\'', "''")
        ),
    );
    // An import marker with no chain, as a file whose chains were taken out has.
    let import_only = crate::import_chains::changed(
        &source,
        "import.db",
        &format!(
            "INSERT INTO audit_meta (key, value) VALUES ('tenancy', '{}'); \
             INSERT INTO audit_meta (key, value) VALUES ('tenant_import:acme', '{{}}'); \
             UPDATE audit_meta SET value = '2' WHERE key = 'min_reader_version'",
            marker.replace('\'', "''")
        ),
    );
    // A served store whose marker names another platform record.
    let named: serde_json::Value = serde_json::from_str(&marker).unwrap();
    let other_record = crate::import_chains::changed(
        &enabled,
        "record.db",
        &format!(
            "UPDATE audit_meta SET value = replace(value, '{}', \
             '00000000-0000-4000-8000-000000000009') WHERE key = 'tenancy'",
            named["platform_record_id"].as_str().unwrap()
        ),
    );
    for file in [
        &row,
        &window,
        &platform_key,
        &enabled_copy,
        &marker_only,
        &import_only,
        &other_record,
    ] {
        for side in &sides {
            let before = side.state();
            refused_clean(
                side,
                &before,
                file,
                tenant_import(side.target(), &ask("gamma", file, &[&src_key, &k.default])),
                codes::SOURCE_HAS_TENANTS,
            );
        }
    }
}

/// A source with a row of customer-held encryption keys, or with a connection of a user, is
/// refused, before a value of it is copied: its values can be sealed under keys the target does
/// not have.
#[test]
fn a_source_with_encryption_keys_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let source = single(dir.path(), "single.db", &src_key);
    let key = crate::import_chains::changed(
        &source,
        "key.db",
        "INSERT INTO encryption_keys (tenant, dek_id, purpose, kek_backend, kek_ref, \
         kek_version, wrapped, commitment, state, created_at) VALUES ('default', 'd1', \
         'dek', 'file', 'r', 1, x'00', printf('%064d', 0), 'active', \
         '2026-01-01T00:00:00Z')",
    );
    let sealed = crate::import_chains::changed(
        &source,
        "sealed.db",
        "INSERT INTO encryption_state (tenant, values_sealed_at) \
         VALUES ('default', '2026-01-01T00:00:00Z')",
    );
    let connected = crate::import_chains::changed(
        &source,
        "connected.db",
        &crate::common::connections::insert_sql(&[("tenant", "'default'")]),
    );
    for side in sides("a_source_with_encryption_keys_is_refused", dir.path(), &k) {
        let before = side.state();
        for (file, table) in [
            (&key, "encryption_keys"),
            (&sealed, "encryption_state"),
            (&connected, "user_connections"),
        ] {
            let why = refused_clean(
                &side,
                &before,
                file,
                tenant_import(side.target(), &ask("gamma", file, &[&src_key])),
                "encryption",
            );
            assert!(why.contains(table), "{why}");
        }
    }
}

/// A source with delegated token keys is refused without a file to write their rows to. With
/// one, every row is in it as stored, the withdrawn ones too, and the target has none; an
/// import that does not happen leaves no file, and a file that is there is not written over.
#[test]
fn the_delegated_keys_of_a_source_go_to_a_file() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let source = single(dir.path(), "single.db", &src_key);
    let row = |kid: &str, tenant: &str, withdrawn: &str| {
        format!(
            "INSERT INTO delegated_keys (tenant, kid, node, certified_by, not_before, \
             not_after, verify_until, certificate, created_at, withdrawn_at) \
             VALUES ('{tenant}', '{kid}', 'single', 'authority', 1, 2, 3, \
             '{{\"kid\": \"{kid}\"}}', '2026-01-01T00:00:00Z', {withdrawn});"
        )
    };
    let rows = row("k1", "default", "NULL") + &row("k2", "default", "'2026-01-02T00:00:00Z'");
    let holds = crate::import_chains::changed(&source, "holds.db", &rows);
    let foreign = crate::import_chains::changed(&source, "foreign.db", &row("k1", "acme", "NULL"));
    let ended = row("k1", "default", "'2026-01-02T00:00:00Z'");
    let ended = crate::import_chains::changed(&source, "ended.db", &ended);
    let out = dir.path().join("keys.jsonl");
    let with_file = |ask: TenantImport| TenantImport {
        delegated_keys_out: Some(out.clone()),
        ..ask
    };
    for side in sides(
        "the_delegated_keys_of_a_source_go_to_a_file",
        dir.path(),
        &k,
    ) {
        let before = side.state();
        let import = |ask: &TenantImport| tenant_import(side.target(), ask);
        let plain = ask("gamma", &holds, &[&src_key]);
        let why = refused_clean(
            &side,
            &before,
            &holds,
            import(&plain),
            codes::DELEGATED_KEYS,
        );
        assert!(
            why.contains("2 certificate(s)") && why.contains("--delegated-keys-out"),
            "{why}"
        );
        let other = with_file(ask("gamma", &foreign, &[&src_key]));
        refused_clean(
            &side,
            &before,
            &foreign,
            import(&other),
            codes::SOURCE_HAS_TENANTS,
        );
        // One row is enough, and one of a key that was withdrawn long ago.
        let one = ask("gamma", &ended, &[&src_key]);
        for dry_run in [true, false] {
            let one = TenantImport {
                dry_run,
                ..one.clone()
            };
            refused_clean(&side, &before, &ended, import(&one), codes::DELEGATED_KEYS);
        }
        // A dry run and a refusal of the target leave no file.
        let dry = with_file(TenantImport {
            dry_run: true,
            ..plain.clone()
        });
        match import(&dry).unwrap() {
            TenantImportReport::DryRun(_, given) => assert_eq!(given.delegated_keys, 2),
            other => panic!("{other:?}"),
        }
        let taken = with_file(ask("acme", &holds, &[&src_key]));
        assert!(import(&taken).is_err());
        assert!(!out.exists());
        // Somebody's file is left alone, and a dry run says so too.
        std::fs::write(&out, "mine").unwrap();
        let ask = with_file(plain);
        for ask in [&dry, &ask] {
            let why = refused_clean(&side, &before, &holds, import(ask), codes::DELEGATED_KEYS);
            assert!(why.contains("is there already"), "{why}");
            assert_eq!(std::fs::read_to_string(&out).unwrap(), "mine");
        }
        std::fs::remove_file(&out).unwrap();

        import(&ask).unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        let lines: Vec<serde_json::Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(
            lines,
            [("k1", None), ("k2", Some("2026-01-02T00:00:00Z"))].map(|(kid, withdrawn)| json!({
                "tenant": "default", "kid": kid, "node": "single", "epoch": null,
                "certified_by": "authority", "not_before": 1, "not_after": 2,
                "verify_until": 3, "certificate": format!("{{\"kid\": \"{kid}\"}}"),
                "created_at": "2026-01-01T00:00:00Z", "withdrawn_at": withdrawn,
            }))
        );
        assert_eq!(
            side.int("SELECT count(*) FROM delegated_keys WHERE tenant = 'gamma'"),
            0
        );
        // Run again, as after a commit that was not confirmed: the file is the one it wants. One
        // that lacks a row, or has more, is not.
        assert!(matches!(import(&ask), Ok(TenantImportReport::Already(..))));
        assert_eq!(std::fs::read_to_string(&out).unwrap(), text);
        let first = text.split_inclusive('\n').next().unwrap();
        for other in [first.to_owned(), format!("{text}{first}")] {
            std::fs::write(&out, &other).unwrap();
            refused(import(&ask), codes::DELEGATED_KEYS);
            assert_eq!(std::fs::read_to_string(&out).unwrap(), other);
        }
        std::fs::remove_file(&out).unwrap();
    }
}

/// The keys given must name every key that signed a retained checkpoint or anchor, and hold
/// public keys only; the chain must verify under them.
#[test]
fn the_keys_given_are_checked_against_the_source() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let stranger = issuer();
    let source = single(dir.path(), "single.db", &src_key);
    // A checkpoint whose signature is another checkpoint's.
    let swapped = crate::import_chains::changed(
        &source,
        "swapped.db",
        "UPDATE checkpoints SET signature = (SELECT signature FROM checkpoints \
         ORDER BY seq LIMIT 1) WHERE seq = (SELECT max(seq) FROM checkpoints)",
    );
    for side in sides(
        "the_keys_given_are_checked_against_the_source",
        dir.path(),
        &k,
    ) {
        let before = side.state();
        let why = refused_clean(
            &side,
            &before,
            &source,
            tenant_import(side.target(), &ask("gamma", &source, &[&stranger])),
            codes::KEYS_MISSING,
        );
        assert!(why.contains(&src_key.key_id()), "{why}");
        let mut private = ask("gamma", &source, &[&src_key]);
        private.jwks["keys"][0]["d"] = json!("AAAA");
        refused_clean(
            &side,
            &before,
            &source,
            tenant_import(side.target(), &private),
            codes::KEYS_MISSING,
        );
        let mut empty = ask("gamma", &source, &[&src_key]);
        empty.jwks = json!({"keys": []});
        refused_clean(
            &side,
            &before,
            &source,
            tenant_import(side.target(), &empty),
            codes::JWKS_INVALID,
        );
        refused_clean(
            &side,
            &before,
            &swapped,
            tenant_import(side.target(), &ask("gamma", &swapped, &[&src_key])),
            codes::SOURCE_UNVERIFIED,
        );
        // Keys more than the signers are taken; only the signers are kept.
        let m = imported(tenant_import(
            side.target(),
            &ask("gamma", &source, &[&src_key, &stranger]),
        ));
        assert_eq!(m.source_kids, vec![src_key.key_id()]);
    }
}

/// A key of the source that the target holds is refused (design 4.8: a key never serves two
/// chains): the `[issuer]` key, the platform key, another tenant's key, the key of another
/// import's source, or a key the target's configuration names.
#[test]
fn a_source_key_the_target_holds_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let sides = sides("a_source_key_the_target_holds_is_refused", dir.path(), &k);
    for (n, key) in [&k.default, &k.platform, &k.acme, &k.beta_source]
        .into_iter()
        .enumerate()
    {
        let source = single(dir.path(), &format!("shared-{n}.db"), key);
        for side in &sides {
            let before = side.state();
            let why = refused_clean(
                side,
                &before,
                &source,
                tenant_import(side.target(), &ask("gamma", &source, &[key])),
                codes::KEY_SHARED,
            );
            assert!(why.contains(&key.key_id()), "{why}");
        }
    }
    let source = single(dir.path(), "single.db", &src_key);
    for side in &sides {
        let before = side.state();
        let mut held = ask("gamma", &source, &[&src_key]);
        held.held_kids
            .insert(src_key.key_id(), "tenant delta's keys".into());
        let why = refused_clean(
            side,
            &before,
            &source,
            tenant_import(side.target(), &held),
            codes::KEY_SHARED,
        );
        assert!(why.contains("delta"), "{why}");
    }
    // A second import of a source signed by the first import's key is refused.
    let first = &sides[0];
    imported(tenant_import(
        first.target(),
        &ask("gamma", &source, &[&src_key]),
    ));
    let again = single(dir.path(), "again.db", &src_key);
    let before = first.state();
    refused_clean(
        first,
        &before,
        &again,
        tenant_import(first.target(), &ask("delta", &again, &[&src_key])),
        codes::KEY_SHARED,
    );
    // A key that only another import's marker names (here added to the marker's key set, so
    // the marker no longer reads as written) is taken all the same.
    let named = issuer();
    let named_jwks = jwks_of(&[&named]);
    first.exec(&format!(
        "UPDATE audit_meta SET value = json_set(value, '$.source_jwks.keys[#]', json('{}')) \
         WHERE key = 'tenant_import:gamma'",
        named_jwks["keys"][0]
    ));
    let third = single(dir.path(), "third.db", &named);
    let before = first.state();
    let why = refused_clean(
        first,
        &before,
        &third,
        tenant_import(first.target(), &ask("delta", &third, &[&named])),
        codes::KEY_SHARED,
    );
    assert!(why.contains("tenant_import:gamma"), "{why}");
}

/// The names and the target's state: a name that is not a tenant's, the default and the
/// platform; an operator name that is not allowed; a target that is not enabled; a target or
/// source in use.
#[test]
fn the_name_the_operator_and_the_target_are_checked() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let source = single(dir.path(), "single.db", &src_key);
    let sides = sides(
        "the_name_the_operator_and_the_target_are_checked",
        dir.path(),
        &k,
    );
    for side in &sides {
        let before = side.state();
        for name in ["default", "platform", "Gamma", "", "a/b"] {
            refused_clean(
                side,
                &before,
                &source,
                tenant_import(side.target(), &ask(name, &source, &[&src_key])),
                codes::BAD_NAME,
            );
        }
        let mut bad = ask("gamma", &source, &[&src_key]);
        bad.operator = "Ops Team".into();
        refused_clean(
            side,
            &before,
            &source,
            tenant_import(side.target(), &bad),
            codes::OPERATOR_INVALID,
        );
    }
    // A source that a server holds.
    {
        let held = WriterFence::acquire(&source).unwrap();
        refused(
            tenant_import(sides[0].target(), &ask("gamma", &source, &[&src_key])),
            codes::IN_USE,
        );
        drop(held);
    }
    // A target not enabled for tenancy.
    let plain = dir.path().join("plain");
    std::fs::create_dir_all(&plain).unwrap();
    let plain = crate::import::populated(&plain, &k.default, 5, 0);
    refused(
        tenant_import(
            TenantImportTarget::Sqlite(&plain),
            &ask("gamma", &source, &[&src_key]),
        ),
        codes::TARGET_NOT_ENABLED,
    );
    for side in &sides {
        match side {
            Side::Sqlite(p) => {
                let held = WriterFence::acquire(p).unwrap();
                refused(
                    tenant_import(side.target(), &ask("gamma", &source, &[&src_key])),
                    codes::IN_USE,
                );
                drop(held);
            }
            Side::Postgres(t, _) => {
                let empty = Target::new(&t.config);
                refused(
                    tenant_import(
                        TenantImportTarget::Postgres(&empty.config),
                        &ask("gamma", &source, &[&src_key]),
                    ),
                    codes::TARGET_NOT_ENABLED,
                );
                let before = side.state();
                let fence = lead_for_tests(&t.config).unwrap();
                refused_clean(
                    side,
                    &before,
                    &source,
                    tenant_import(side.target(), &ask("gamma", &source, &[&src_key])),
                    codes::IN_USE,
                );
                drop(fence);
            }
        }
    }
}

/// A report says what the source gives: the records above its newest prune anchor, its
/// checkpoints and anchors, and each copied table's rows as they are in the target, the same
/// for a dry run, a real run and an import again.
#[test]
fn a_report_says_what_was_copied() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let source = single(dir.path(), "single.db", &src_key);
    SqliteAudit::open(&source)
        .unwrap()
        .add_key_history(
            &TenantId::default_tenant(),
            &[
                crate::common::history::row(1, 1),
                crate::common::history::tokens_row(2, 2),
            ],
        )
        .unwrap();
    checkpoint_wal(&source);
    let rows_of = |r| match r {
        Ok(
            TenantImportReport::Imported(_, rows)
            | TenantImportReport::DryRun(_, rows)
            | TenantImportReport::Already(_, rows),
        ) => rows,
        other => panic!("{other:?}"),
    };
    for side in sides("a_report_says_what_was_copied", dir.path(), &k) {
        let mut a = ask("gamma", &source, &[&src_key]);
        a.dry_run = true;
        let dry = rows_of(tenant_import(side.target(), &a));
        a.dry_run = false;
        let real = rows_of(tenant_import(side.target(), &a));
        assert_eq!(dry, real);
        assert_eq!(rows_of(tenant_import(side.target(), &a)), real);
        assert_eq!((real.entries, real.pruned_through), (9, Some(4)));
        // The key history stays behind, and the report counts it.
        assert_eq!(real.key_history_left, 2);
        assert!(real.tables.iter().all(|t| t.table != "key_history"));
        let stored = side.rows_of("gamma");
        assert_eq!(stored["key_history"], 0);
        for (n, table) in [
            (real.entries, "tenant_audit"),
            (real.checkpoints, "tenant_checkpoints"),
            (real.anchors, "tenant_audit_anchors"),
        ] {
            assert_eq!(i64::try_from(n).unwrap(), stored[table], "{table}");
        }
        assert_eq!(real.anchors, 1);
        assert!(real.checkpoints > 1);
        let total: u64 = real.tables.iter().map(|t| t.rows).sum();
        assert!(total > 0);
        for t in &real.tables {
            assert_eq!(t.sha256.len(), 64, "{t:?}");
            if let Some(n) = stored.get(&t.table) {
                assert_eq!(i64::try_from(t.rows).unwrap(), *n, "{t:?}");
            }
        }
        for table in ["leases", "approvals", "budget_charges"] {
            assert!(real.tables.iter().any(|t| t.table == table), "{table}");
        }
    }
}

/// A SQLite target on a network filesystem is refused before its lock is taken, as `store
/// enable-tenancy` refuses it: the file lock there does not show that a server has it open.
#[test]
fn a_target_on_a_network_filesystem_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let source = single(dir.path(), "single.db", &src_key);
    let sq = dir.path().join("target");
    std::fs::create_dir_all(&sq).unwrap();
    let side = Side::Sqlite(enabled_store(&sq, &k));
    let Side::Sqlite(path) = &side else {
        unreachable!()
    };
    let before = side.state();
    // Held, so an answer of `in_use` would show that the lock was asked first.
    let held = WriterFence::acquire(path).unwrap();
    for dry_run in [true, false] {
        let mut a = ask("gamma", &source, &[&src_key]);
        a.dry_run = dry_run;
        let why = refused_clean(
            &side,
            &before,
            &source,
            tenant_import_on_for_tests(path, Filesystem::Network("nfs"), &a),
            codes::NETWORK_FILESYSTEM,
        );
        assert!(why.contains("(nfs)") && why.contains("local disk"), "{why}");
    }
    drop(held);
    imported(tenant_import_on_for_tests(
        path,
        Filesystem::Other,
        &ask("gamma", &source, &[&src_key]),
    ));
}

/// A commit that fails is not confirmed (exit code 4), on both stores: the import run again
/// reads the marker, finds none here, and imports.
#[test]
fn an_import_whose_commit_fails_is_not_confirmed() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let source = single(dir.path(), "single.db", &src_key);
    for side in sides(
        "an_import_whose_commit_fails_is_not_confirmed",
        dir.path(),
        &k,
    ) {
        // A deferred foreign key is checked at the commit, after every statement passed.
        let (fails, undo) = match &side {
            Side::Sqlite(_) => (
                "CREATE TABLE parent (id INTEGER PRIMARY KEY);
                 CREATE TABLE child (id INTEGER REFERENCES parent (id)
                     DEFERRABLE INITIALLY DEFERRED);
                 CREATE TRIGGER fail_commit AFTER INSERT ON audit_meta
                 BEGIN INSERT INTO child (id) VALUES (1); END",
                "DROP TRIGGER fail_commit; DROP TABLE child; DROP TABLE parent",
            ),
            Side::Postgres(..) => (
                "CREATE TABLE parent (id TEXT PRIMARY KEY);
                 ALTER TABLE audit_meta ADD CONSTRAINT fail_commit FOREIGN KEY (key)
                     REFERENCES parent (id) DEFERRABLE INITIALLY DEFERRED NOT VALID",
                "ALTER TABLE audit_meta DROP CONSTRAINT fail_commit; DROP TABLE parent",
            ),
        };
        side.exec(fails);
        let before = side.state();
        let a = ask("gamma", &source, &[&src_key]);
        let e = tenant_import(side.target(), &a).unwrap_err();
        assert!(
            matches!(e, TenantImportError::NotConfirmed(_)),
            "{}: {e}",
            side.name()
        );
        assert_eq!(e.exit_code(), 4);
        assert_eq!(side.state(), before, "{}", side.name());
        side.exec(undo);
        imported(tenant_import(side.target(), &a));
    }
}

/// A commit that comes with a warning, as one not replicated to a synchronous standby does, is
/// not confirmed (exit code 4). Here it was made, so the import run again finds its marker.
#[test]
fn an_import_whose_commit_warns_is_not_confirmed() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let source = single(dir.path(), "single.db", &src_key);
    let test = "an_import_whose_commit_warns_is_not_confirmed";
    for side in sides(test, dir.path(), &k) {
        if matches!(side, Side::Sqlite(_)) {
            continue;
        }
        // A trigger on a table of the store is refused before, so the marker's insert reaches a
        // table of the test's own through a check.
        let own = format!("{}_warns", side.text("SELECT current_schema()"));
        side.exec(&format!(
            "CREATE SCHEMA {own}; CREATE TABLE {own}.notes (key text); \
             CREATE FUNCTION {own}.warn() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN \
             RAISE WARNING 'test: at commit'; RETURN NULL; END $f$; \
             CREATE CONSTRAINT TRIGGER warn AFTER INSERT ON {own}.notes \
             DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION {own}.warn(); \
             CREATE FUNCTION {own}.note(k text) RETURNS boolean LANGUAGE plpgsql AS $f$ BEGIN \
             INSERT INTO {own}.notes VALUES (k); RETURN true; END $f$; \
             ALTER TABLE audit_meta ADD CONSTRAINT test_note CHECK ({own}.note(key)) NOT VALID"
        ));
        let a = ask("gamma", &source, &[&src_key]);
        let e = tenant_import(side.target(), &a).unwrap_err();
        assert!(matches!(e, TenantImportError::NotConfirmed(_)), "{e}");
        assert_eq!(e.exit_code(), 4);
        let again = tenant_import(side.target(), &a);
        assert!(
            matches!(again, Ok(TenantImportReport::Already(..))),
            "{again:?}"
        );
        side.exec(&format!("DROP SCHEMA {own} CASCADE"));
    }
}

/// On Postgres the import holds the migration's lock before its transaction takes its snapshot,
/// so an import that committed just before is seen: the same source is done already, and rows
/// of the tenant from another writer are refused. Taken the other way round, the snapshot could
/// be older than the lock, and the second import would find nothing.
#[test]
fn an_import_that_committed_just_before_is_seen() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let source = single(dir.path(), "single.db", &src_key);
    let test = "an_import_that_committed_just_before_is_seen";
    for side in sides(test, dir.path(), &k) {
        let Side::Postgres(t, _) = &side else {
            continue;
        };
        // The marker a first import of this source commits, from a dry run of it.
        let mut a = ask("gamma", &source, &[&src_key]);
        a.dry_run = true;
        let Ok(TenantImportReport::DryRun(first, _)) = tenant_import(side.target(), &a) else {
            panic!("the dry run");
        };
        a.dry_run = false;
        let holds_lock = "DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_locks \
                          WHERE locktype = 'advisory' AND pid = pg_backend_pid()) \
                          THEN RAISE EXCEPTION 'no lock yet'; END IF; \
                          IF transaction_timestamp() <> statement_timestamp() \
                          THEN RAISE EXCEPTION 'a transaction began before'; END IF; END $$;";
        let other = format!(
            "{holds_lock} INSERT INTO audit_meta (key, value) \
             VALUES ('tenant_import:gamma', '{}')",
            first.to_text()
        );
        match tenant_import_between_for_tests(&t.config, &a, &other) {
            Ok(TenantImportReport::Already(m, _)) => assert_eq!(m, first),
            other => panic!("expected done already, got {other:?}"),
        }
        assert_eq!(
            side.rows_of("gamma")["tenant_audit"],
            0,
            "nothing was copied"
        );
    }
}

/// A connection whose session changes before the transaction (a pooler in transaction mode)
/// holds no lock in it: refused, and nothing is written.
#[test]
fn an_import_on_a_session_that_moved_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let source = single(dir.path(), "single.db", &src_key);
    let test = "an_import_on_a_session_that_moved_is_refused";
    for side in sides(test, dir.path(), &k) {
        let Side::Postgres(t, _) = &side else {
            continue;
        };
        let before = side.state();
        for dry_run in [true, false] {
            let mut a = ask("gamma", &source, &[&src_key]);
            a.dry_run = dry_run;
            refused_clean(
                &side,
                &before,
                &source,
                tenant_import_between_for_tests(&t.config, &a, "SELECT pg_advisory_unlock_all()"),
                codes::SESSION_MOVED,
            );
        }
    }
}

/// Through a pooler in transaction mode, as `store enable-tenancy`: a run whose statements
/// reach more than one server session is refused `session_moved` (or `in_use`, when an earlier
/// run left its lock with the pooler) and writes nothing, and is never an error of the
/// database. A run whose statements all reached one session is an ordinary run.
#[test]
fn an_import_through_a_pooler_in_transaction_mode_is_refused() {
    let test = "an_import_through_a_pooler_in_transaction_mode_is_refused";
    let Some(base) = crate::base(test) else {
        return;
    };
    let Some(pooled) = crate::enable::pooled_in_transaction_mode(test) else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let source = single(dir.path(), "single.db", &src_key);
    let _pooler = crate::privileges::the_pooler();
    let done = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|s| {
        // Ends the other clients also when an assertion below fails.
        let _busy = crate::enable::Busy(&done);
        for _ in 0..3 {
            let (c, done) = (pooled(&base), &done);
            s.spawn(move || {
                while !done.load(std::sync::atomic::Ordering::SeqCst) {
                    // Whatever it answers, it holds a session of the pooler for a while.
                    let _ = attenuo_audit::postgres::privileges::check_backend_pid(&c);
                }
            });
        }
        let mut moved = 0;
        // A target of its own for each few runs: a refused run can leave its lock behind.
        for _ in 0..30 {
            let side = Side::Postgres(
                Box::new(postgres_target(&base, dir.path(), &k)),
                std::cell::OnceCell::new(),
            );
            let Side::Postgres(t, _) = &side else {
                unreachable!()
            };
            let before = side.state();
            for dry_run in [true, false] {
                let mut a = ask("gamma", &source, &[&src_key]);
                a.dry_run = dry_run;
                match tenant_import(TenantImportTarget::Postgres(&pooled(&t.config)), &a) {
                    Ok(TenantImportReport::DryRun(..)) if dry_run => {}
                    Ok(TenantImportReport::Imported(..)) if !dry_run => continue,
                    Ok(other) => panic!("{other:?}"),
                    Err(e) => {
                        let code = e.code().unwrap_or_else(|| panic!("not a refusal: {e}"));
                        assert!([codes::SESSION_MOVED, codes::IN_USE].contains(&code), "{e}");
                        moved += u32::from(code == codes::SESSION_MOVED);
                    }
                }
                assert_eq!(side.state(), before);
            }
            if moved >= 4 {
                return;
            }
        }
        panic!("only {moved} runs reached a second server session");
    });
}

/// On Postgres another session that holds the migration's lock (a migration, another command),
/// or that keeps the leader lease's row locked past `lock_timeout` (a node taking over), is
/// `in_use`, not a database error, and nothing is written. Once it is gone the import runs.
#[test]
fn an_import_beside_another_session_is_in_use() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let source = single(dir.path(), "single.db", &src_key);
    let test = "an_import_beside_another_session_is_in_use";
    for side in sides(test, dir.path(), &k) {
        let Side::Postgres(t, _) = &side else {
            continue;
        };
        let before = side.state();
        let mut quick = t.config.clone();
        quick.lock_timeout = std::time::Duration::from_millis(300);
        let lock = attenuo_audit::postgres::migrate_lock_id_for_tests(&t.config.schema);
        for held in [
            format!("SELECT pg_advisory_xact_lock({lock})::text"),
            "SELECT id::text FROM cluster_lease WHERE id = 1 FOR UPDATE".to_owned(),
        ] {
            let errors = t.while_held(&held, || {
                [true, false].map(|dry_run| {
                    let mut a = ask("gamma", &source, &[&src_key]);
                    a.dry_run = dry_run;
                    tenant_import(TenantImportTarget::Postgres(&quick), &a)
                })
            });
            for r in errors {
                refused_clean(&side, &before, &source, r, codes::IN_USE);
            }
        }
        imported(tenant_import(
            TenantImportTarget::Postgres(&quick),
            &ask("gamma", &source, &[&src_key]),
        ));
    }
}

/// The tenant is held until both `tenant.import` records exist: the first at `v2_from_seq` of
/// its chain, then the platform's. A run stopped between them finishes on the next run, and
/// each record is the one the marker names.
#[test]
fn a_tenant_with_an_import_marker_is_held_until_both_import_records_exist() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let source = single(dir.path(), "single.db", &src_key);
    for side in sides(
        "a_tenant_with_an_import_marker_is_held_until_both_import_records_exist",
        dir.path(),
        &k,
    ) {
        let marker = imported(tenant_import(
            side.target(),
            &ask("gamma", &source, &[&src_key]),
        ));
        let store = side.open(&k);
        let g = tenant("gamma");
        let own = issuer();
        store
            .chain_set_signer(&g, Some(own.detached_signer()))
            .unwrap();
        store
            .chain_set_signer(&TenantId::platform(), Some(k.platform.detached_signer()))
            .unwrap();
        // Stopped after the tenant's record.
        let mut stop = |p: ImportPoint| {
            if p == ImportPoint::AfterTenant {
                Err(AuditError::Storage("stopped".into()))
            } else {
                Ok(())
            }
        };
        assert!(complete_import(&*store, &g, None, now(), &mut stop).is_err());
        assert!(matches!(
            import_progress(&*store, &g, None).unwrap(),
            ImportProgress::Pending {
                tenant_done: true,
                platform_done: false,
                ..
            }
        ));
        let mut go = |_: ImportPoint| Ok(());
        let done = complete_import(&*store, &g, None, now(), &mut go).unwrap();
        assert_eq!(done, ImportProgress::Done(Box::new(marker.clone())));
        // Done: nothing more is written.
        let platform_head = store
            .chain_head(&TenantId::platform())
            .unwrap()
            .unwrap()
            .seq;
        complete_import(&*store, &g, None, now(), &mut go).unwrap();
        assert_eq!(
            store
                .chain_head(&TenantId::platform())
                .unwrap()
                .unwrap()
                .seq,
            platform_head
        );
        let first = store.chain_range(&g, 14, 1).unwrap().remove(0);
        assert_eq!(first.seq, 14);
        assert_eq!(first.record.id, marker.tenant_record_id);
        assert_eq!(first.record.tool, IMPORT_TOOL);
        assert_eq!(first.record.tenant.as_deref(), Some("gamma"));
        let twin = store
            .chain_entry_by_record_id(
                &TenantId::platform(),
                &marker.platform_record_id.to_string(),
            )
            .unwrap()
            .unwrap();
        assert_eq!(twin.record.tool, IMPORT_TOOL);
        assert_eq!(twin.record.originating_subject, marker.subject());
    }
}

/// The records of an import take no place of the tenants' share of the writer: they are written
/// while another tenant holds the whole share, and with a cap for a chain that has none yet.
/// Any other record of the tenant's is refused then.
#[test]
fn an_imports_records_are_written_while_the_writers_share_is_full() {
    const TEST: &str = "an_imports_records_are_written_while_the_writers_share_is_full";
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let source = single(dir.path(), "single.db", &src_key);
    for side in sides(TEST, dir.path(), &k) {
        let marker = imported(tenant_import(
            side.target(),
            &ask("gamma", &source, &[&src_key]),
        ));
        let store = side.open(&k);
        let g = tenant("gamma");
        store
            .chain_set_signer(&g, Some(issuer().detached_signer()))
            .unwrap();
        store
            .chain_set_signer(&TenantId::platform(), Some(k.platform.detached_signer()))
            .unwrap();
        let shares = store.chain_shares();
        shares.set_default_cap(1);
        shares.set_tenants_total(1);
        let other = attenuo_audit::ChainRef::of(&tenant("acme"));
        let held = shares.hold(&other, false).unwrap().expect("a place");
        let done = complete_import(&*store, &g, None, now(), &mut |_| Ok(())).unwrap();
        assert_eq!(
            done,
            ImportProgress::Done(Box::new(marker)),
            "{}",
            side.name()
        );
        let refused = store.chain_append(&g, record(2000), PLAIN);
        assert!(
            matches!(refused, Err(AuditError::Overloaded(_))),
            "{}: {refused:?}",
            side.name()
        );
        drop(held);
        store.chain_append(&g, record(2000), PLAIN).unwrap();
    }
}

/// Until the marker's `tenant.import` record is there the store refuses every other record of
/// the tenant's own section, so the import can still be finished whatever was tried first. A
/// tenant whose first own record is not the one its marker names (the marker changed behind
/// the store's back) is refused when read, and nothing more is written for it.
#[test]
fn a_first_own_record_other_than_the_import_record_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let source = single(dir.path(), "single.db", &src_key);
    for side in sides(
        "a_first_own_record_other_than_the_import_record_is_refused",
        dir.path(),
        &k,
    ) {
        let marker = imported(tenant_import(
            side.target(),
            &ask("gamma", &source, &[&src_key]),
        ));
        let store = side.open(&k);
        let g = tenant("gamma");
        let own = issuer();
        store
            .chain_set_signer(&g, Some(own.detached_signer()))
            .unwrap();
        store
            .chain_set_signer(&TenantId::platform(), Some(k.platform.detached_signer()))
            .unwrap();
        match store.chain_append(&g, record(3000), PLAIN) {
            Err(AuditError::Tenancy { code, .. }) => {
                assert_eq!(code, TENANT_IMPORT_PENDING, "{}", side.name());
            }
            other => panic!("{}: expected a refusal, got {other:?}", side.name()),
        }
        assert_eq!(store.chain_head(&g).unwrap().unwrap().seq, 13);
        // The refused record left nothing in the way.
        let done = complete_import(&*store, &g, None, now(), &mut |_| Ok(())).unwrap();
        assert_eq!(done, ImportProgress::Done(Box::new(marker.clone())));
        let twins = || {
            store
                .chain_head(&TenantId::platform())
                .unwrap()
                .unwrap()
                .seq
        };
        let platform_head = twins();
        // Its record a second time is refused, as the second of two runs would see it.
        match store.chain_append(
            &g,
            import_record(&marker, &g, ImportRecord::Tenant, now()),
            PLAIN,
        ) {
            Err(AuditError::Tenancy { code, .. }) => assert_eq!(code, TENANT_IMPORT_MISMATCH),
            other => panic!("{}: expected a refusal, got {other:?}", side.name()),
        }
        assert_eq!(store.chain_append(&g, record(3001), PLAIN).unwrap().seq, 15);

        // A marker that names another record than the one at the first own seq.
        let changed = TenantImportMarker {
            tenant_record_id: uuid::Uuid::new_v4(),
            ..marker.clone()
        };
        side.rewrite_marker("gamma", &changed);
        for result in [
            import_progress(&*store, &g, None),
            complete_import(&*store, &g, None, now(), &mut |_| Ok(())),
        ] {
            match result {
                Err(AuditError::Tenancy { code, .. }) => {
                    assert_eq!(code, TENANT_IMPORT_MISMATCH, "{}", side.name());
                }
                other => panic!("{}: expected a mismatch, got {other:?}", side.name()),
            }
        }
        assert_eq!(store.chain_head(&g).unwrap().unwrap().seq, 15);
        assert_eq!(twins(), platform_head, "{}", side.name());
    }
}

/// What the facts alone say of each import, a read any node may make: the same codes for a
/// chain without its marker, a marker without its chain and a marker of another head, and the
/// marker itself for an import that agrees, whether its records are written or not.
#[test]
fn the_facts_alone_tell_an_import_that_does_not_agree() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let source = single(dir.path(), "single.db", &src_key);
    let section_dir = dir.path().join("section");
    std::fs::create_dir_all(&section_dir).unwrap();
    for side in sides(
        "the_facts_alone_tell_an_import_that_does_not_agree",
        dir.path(),
        &k,
    ) {
        let marker = imported(tenant_import(
            side.target(),
            &ask("gamma", &source, &[&src_key]),
        ));
        let store = side.open(&k);
        let planted = tenant("planted");
        store
            .chain_import(
                &planted,
                &section_of(&section_dir, &src_key),
                &keys(&src_key),
            )
            .unwrap();
        side.exec(
            "INSERT INTO audit_meta (key, value) VALUES ('tenant_import:acme', '{\"state\":\"done\"}')",
        );
        let facts = store.tenancy_facts().unwrap();
        let pins = ImportPins::of_store(&facts);
        let code = |t: &str| match import_in_facts(&facts, &pins, &tenant(t)) {
            Err(AuditError::Tenancy { code, .. }) => code,
            other => panic!("{}: {t}: {other:?}", side.name()),
        };
        assert_eq!(code("planted"), TENANT_IMPORT_UNRECORDED);
        assert_eq!(code("acme"), TENANT_IMPORT_MISMATCH);
        assert_eq!(
            import_in_facts(&facts, &pins, &tenant("gamma")).unwrap(),
            Some(marker.clone())
        );
        assert_eq!(
            import_in_facts(&facts, &pins, &tenant("delta")).unwrap(),
            None
        );
        assert_eq!(
            imports_named(&facts, &pins).into_iter().collect::<Vec<_>>(),
            vec!["acme", "beta", "gamma", "planted"],
            "{}",
            side.name()
        );
        let mut moved = marker.clone();
        moved.source_head_seq += 1;
        side.rewrite_marker("gamma", &moved);
        let facts = store.tenancy_facts().unwrap();
        let pins = ImportPins::of_store(&facts);
        assert!(matches!(
            import_in_facts(&facts, &pins, &tenant("gamma")),
            Err(AuditError::Tenancy {
                code: TENANT_IMPORT_MISMATCH,
                ..
            })
        ));
    }
}

/// The pins an operator's config holds decide which marker of a tenant counts, on each store:
/// the one the import printed is taken; with no pin the import is `tenant_import_unpinned`; a
/// marker put in its place is `tenant_import_mismatch`, also one with the source's real keys
/// and head that differs in the operator alone; and a pin whose marker is gone, or that names
/// a tenant never imported, is too. The lines the import prints pin the marker as stored.
#[test]
fn an_import_is_judged_under_its_pin() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let source = single(dir.path(), "single.db", &src_key);
    for side in sides("an_import_is_judged_under_its_pin", dir.path(), &k) {
        let at = side.name();
        let g = tenant("gamma");
        let ask = ask("gamma", &source, &[&src_key]);
        let mut dry = ask.clone();
        dry.dry_run = true;
        let dry = tenant_import(side.target(), &dry).unwrap();
        assert_eq!(dry.pin_lines(&g), [import::DRY_RUN_PIN_NOTE], "{at}");
        let done = tenant_import(side.target(), &ask).unwrap();
        let lines = done.pin_lines(&g);
        let marker = imported(Ok(done));
        assert_eq!(lines[0], import::PIN_NOTE, "{at}");
        assert_eq!(lines[1], "[tenancy.imports.gamma]", "{at}");
        let stored = side.text("SELECT value FROM audit_meta WHERE key = 'tenant_import:gamma'");
        let digest = attenuo_core::digest::sha256_bytes(stored.as_bytes());
        assert_eq!(lines[2], format!("marker = \"sha256:{digest}\""), "{at}");
        // An import again of the same source prints the same lines.
        let again = tenant_import(side.target(), &ask).unwrap();
        assert_eq!(again.pin_lines(&g), lines, "{at}");

        let mut pins = ImportPins::default();
        pins.pin(g.clone(), &format!("sha256:{digest}")).unwrap();
        let store = side.open(&k);
        let judged = |pins: &ImportPins, t: &TenantId| {
            let facts = store.tenancy_facts().unwrap();
            match import_in_facts(&facts, pins, t) {
                Ok(found) => {
                    // The other readers of an import answer under the same pins.
                    let read = import::import_progress(&*store, pins, t, None).unwrap();
                    assert_eq!(read.marker(), found.as_ref());
                    found.map(|_| "taken").ok_or("not imported")
                }
                Err(AuditError::Tenancy { code, detail }) => {
                    let read = import::import_progress(&*store, pins, t, None).unwrap_err();
                    assert!(read.to_string().contains(code), "{read}");
                    let done =
                        import::complete_import(&*store, pins, t, None, now(), &mut |_| Ok(()));
                    assert!(done.unwrap_err().to_string().contains(code));
                    let none = CheckpointTrust::default();
                    let drops = import::drops_anchor_key(&*store, &facts, pins, t, &none, &none);
                    assert!(drops.unwrap_err().to_string().contains(code));
                    assert!(
                        !detail.contains(&digest),
                        "a refusal gives no digest to copy"
                    );
                    Err(code)
                }
                Err(e) => panic!("{at}: {e}"),
            }
        };
        assert_eq!(judged(&pins, &g), Ok("taken"), "{at}");
        let unpinned = import::TENANT_IMPORT_UNPINNED;
        assert_eq!(judged(&ImportPins::none(), &g), Err(unpinned), "{at}");
        assert_eq!(judged(&pins, &tenant("delta")), Err("not imported"), "{at}");
        // Every member counts, not only the keys.
        let mut other = marker.clone();
        other.operator = "someone-else".into();
        side.rewrite_marker("gamma", &other);
        assert_eq!(judged(&pins, &g), Err(TENANT_IMPORT_MISMATCH), "{at}");
        side.hack("DELETE FROM audit_meta WHERE key = 'tenant_import:gamma'");
        assert_eq!(judged(&pins, &g), Err(TENANT_IMPORT_MISMATCH), "{at}");
        let facts = store.tenancy_facts().unwrap();
        assert_eq!(pins.without_marker(&facts), Some(&g), "{at}");
        // A pin alone, for a tenant with no imported chain.
        let mut typo = ImportPins::default();
        typo.pin(tenant("delta"), &format!("sha256:{digest}"))
            .unwrap();
        assert_eq!(
            judged(&typo, &tenant("delta")),
            Err(TENANT_IMPORT_MISMATCH),
            "{at}"
        );
        assert!(imports_named(&facts, &typo).contains("delta"), "{at}");
        let own = side.int("SELECT count(*) FROM tenant_audit WHERE tenant = 'gamma' AND seq > 13");
        assert_eq!(own, 0, "{at}: nothing was written");
    }
}

/// An import again of a source whose marker in the target was changed is not done already: its
/// answer ends with the lines that pin the marker found, so one that names other keys, or
/// another head, is another source's.
#[test]
fn an_import_again_does_not_pin_a_marker_with_other_keys() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let source = single(dir.path(), "single.db", &src_key);
    let test = "an_import_again_does_not_pin_a_marker_with_other_keys";
    for side in sides(test, dir.path(), &k) {
        let ask = ask("gamma", &source, &[&src_key]);
        let marker = imported(tenant_import(side.target(), &ask));
        let mut other = marker.clone();
        let planted = issuer();
        other.source_kids = vec![planted.key_id()];
        other.source_jwks = jwks_of(&[&planted]);
        TenantImportMarker::parse(&other.to_text()).expect("a marker of the form written");
        side.rewrite_marker("gamma", &other);
        match tenant_import(side.target(), &ask) {
            Err(e) => assert_eq!(e.code(), Some(codes::TENANT_EXISTS), "{e:?}"),
            other => panic!("{}: {other:?}", side.name()),
        }
    }
}

/// The tenant's next record is of the tenant's own section, and its checkpoint, signed by the
/// tenant's key, covers the import: the chain verifies under the tenant's key and the source's
/// keys marked as a source's, and under neither alone. A source key as the tenant's signer, or
/// trusted for every row, is refused.
#[test]
fn an_imported_chain_needs_the_tenants_key_to_be_served() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let source = single(dir.path(), "single.db", &src_key);
    for side in sides(
        "an_imported_chain_needs_the_tenants_key_to_be_served",
        dir.path(),
        &k,
    ) {
        let marker = imported(tenant_import(
            side.target(),
            &ask("gamma", &source, &[&src_key]),
        ));
        let store = side.open(&k);
        let g = tenant("gamma");
        let own = issuer();
        let source_keys = marker.source_keys().unwrap();
        // A source's key never counts for every row of the chain.
        let wide = CheckpointTrust::of_keys(&keys(&src_key));
        assert!(store.chain_apply_trust(&g, wide).is_err());
        let trust = CheckpointTrust::of_keys(&keys(&own)).with_source_keys(&source_keys);
        store.chain_apply_trust(&g, trust.clone()).unwrap();
        store
            .chain_set_signer(&g, Some(own.detached_signer()))
            .unwrap();
        store
            .chain_set_signer(&TenantId::platform(), Some(k.platform.detached_signer()))
            .unwrap();
        let mut go = |_: ImportPoint| Ok(());
        complete_import(&*store, &g, None, now(), &mut go).unwrap();
        let next = store.chain_append(&g, record(2000), PLAIN).unwrap();
        assert_eq!(next.seq, 15);
        assert_eq!(next.record.tenant.as_deref(), Some("gamma"));
        let cp = store.chain_checkpoint_signed(&g, now()).unwrap();
        assert_eq!(cp.seq, 15);
        assert_eq!(cp.kid, own.key_id());
        assert_eq!(cp.tenant.as_deref(), Some("gamma"));
        let r = store
            .chain_verify_signed(&g, &store.chain_trust(&g).uncapped_keys())
            .unwrap();
        assert!(r.ok && r.last_signed_seq == Some(15), "{r:?}");
        let r = store
            .chain_verify_signed(
                &g,
                &CheckpointTrust::of_keys(&keys(&issuer()))
                    .with_source_keys(&source_keys)
                    .uncapped_keys(),
            )
            .unwrap();
        assert!(!r.ok, "the source's keys alone do not serve it: {r:?}");
        let r = store.chain_verify_signed(&g, &keys(&own)).unwrap();
        assert!(
            !r.ok,
            "the tenant's key alone does not verify the imported section"
        );
        let r = store.chain_verify_signed(&g, &keys(&k.platform)).unwrap();
        assert!(!r.ok, "the platform's key does not serve it");
    }
}

/// An imported chain with no marker, and a marker for a chain that is not imported, are
/// refused when read.
#[test]
fn an_import_without_its_marker_or_chain_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let section_dir = dir.path().join("section");
    std::fs::create_dir_all(&section_dir).unwrap();
    for side in sides(
        "an_import_without_its_marker_or_chain_is_refused",
        dir.path(),
        &k,
    ) {
        let store = side.open(&k);
        let section = section_of(&section_dir, &src_key);
        let planted = tenant("planted");
        store
            .chain_import(&planted, &section, &keys(&src_key))
            .unwrap();
        match import_progress(&*store, &planted, None) {
            Err(AuditError::Tenancy { code, .. }) => assert_eq!(code, TENANT_IMPORT_UNRECORDED),
            other => panic!("expected unrecorded, got {other:?}"),
        }
        assert_eq!(
            import_progress(&*store, &tenant("acme"), None).unwrap(),
            ImportProgress::NotImported
        );
        drop(store);
        side.exec(
            "INSERT INTO audit_meta (key, value) VALUES ('tenant_import:acme', '{\"state\":\"done\"}')",
        );
        let store = side.open(&k);
        match import_progress(&*store, &tenant("acme"), None) {
            Err(AuditError::Tenancy { code, .. }) => assert_eq!(code, TENANT_IMPORT_MISMATCH),
            other => panic!("expected a mismatch, got {other:?}"),
        }
    }
}

/// What a pruned single-tenant store signed by `signer` retains, for `chain_import`.
fn section_of(dir: &Path, signer: &Issuer) -> ChainImport {
    let path = dir.join(format!("section-{}.db", uuid::Uuid::new_v4().simple()));
    let log = SqliteAudit::open(&path)
        .unwrap()
        .with_checkpointing(signer.detached_signer(), 2);
    for i in 0..4 {
        log.append(record(3000 + i)).unwrap();
        log.settle_checkpoints().unwrap();
    }
    log.checkpoint_signed(now()).unwrap();
    ChainImport {
        entries: log.range(1, 100).unwrap(),
        checkpoints: log.checkpoints_between(0, u64::MAX).unwrap(),
        anchors: Vec::new(),
    }
}

/// Two imported sections swapped past the guards, by a writer of the file, do not verify
/// under either tenant's keys.
#[test]
fn swapping_two_imported_v1_sections_fails_verify() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let (a_key, b_key) = (issuer(), issuer());
    let a = single(dir.path(), "a.db", &a_key);
    let b = single_as(dir.path(), "b.db", &b_key, "t", 50);
    let sq = dir.path().join("target");
    std::fs::create_dir_all(&sq).unwrap();
    let path = enabled_store(&sq, &k);
    let side = Side::Sqlite(path.clone());
    let ma = imported(tenant_import(side.target(), &ask("gamma", &a, &[&a_key])));
    let mb = imported(tenant_import(side.target(), &ask("delta", &b, &[&b_key])));
    hack(
        &path,
        "UPDATE tenant_audit SET tenant = 'swap' WHERE tenant = 'gamma';
         UPDATE tenant_audit SET tenant = 'gamma' WHERE tenant = 'delta';
         UPDATE tenant_audit SET tenant = 'delta' WHERE tenant = 'swap';",
    );
    let store = side.open(&k);
    for (t, m) in [("gamma", &ma), ("delta", &mb)] {
        let keys = CheckpointTrust::of_keys(&keys(&issuer()))
            .with_source_keys(&m.source_keys().unwrap())
            .uncapped_keys();
        let r = store.chain_verify_signed(&tenant(t), &keys).unwrap();
        assert!(!r.ok, "{t}: {r:?}");
    }
}

/// A tenant's reads never yield another chain's row: the imported `gamma` and the native
/// `acme` hold records of the same ids; each chain answers its own.
#[test]
fn a_tenants_reads_never_yield_another_chains_row() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let source = single(dir.path(), "single.db", &src_key);
    for side in sides(
        "a_tenants_reads_never_yield_another_chains_row",
        dir.path(),
        &k,
    ) {
        imported(tenant_import(
            side.target(),
            &ask("gamma", &source, &[&src_key]),
        ));
        let store = side.open(&k);
        let g = tenant("gamma");
        let acme = tenant("acme");
        store
            .chain_set_signer(&acme, Some(k.acme.detached_signer()))
            .unwrap();
        for i in 5..10 {
            store.chain_append(&acme, record(1000 + i), PLAIN).unwrap();
        }
        let mine = store.chain_range(&g, 1, 100).unwrap();
        assert!(!mine.is_empty());
        for e in &mine {
            assert!(e.record.tenant.is_none(), "an imported row names no tenant");
            let found = store
                .chain_entry_by_record_id(&g, &e.record.id.to_string())
                .unwrap()
                .unwrap();
            assert_eq!(found.entry_hash, e.entry_hash);
            if let Some(theirs) = store
                .chain_entry_by_record_id(&acme, &e.record.id.to_string())
                .unwrap()
            {
                assert_eq!(theirs.record.tenant.as_deref(), Some("acme"));
                assert_ne!(theirs.entry_hash, e.entry_hash);
            }
        }
        for other in ["acme", "beta"] {
            let theirs = store.chain_range(&tenant(other), 1, 1000).unwrap();
            for e in &theirs {
                assert!(
                    !mine.iter().any(|m| m.entry_hash == e.entry_hash),
                    "{other} yields a row of gamma"
                );
            }
        }
    }
}

/// An export cursor of the source past the head of its chain, in any of its three positions, is
/// refused before anything is written (exit 2): copied as the tenant's, it would skip the
/// tenant's first own records, and a prune would delete them unexported.
#[test]
fn an_export_cursor_past_the_sources_head_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let base = single(dir.path(), "single.db", &src_key);
    let sides = sides(
        "an_export_cursor_past_the_sources_head_is_refused",
        dir.path(),
        &k,
    );
    for column in ["delivered_seq", "last_sent_seq", "inflight_through"] {
        let source = crate::import_chains::changed(
            &base,
            &format!("{column}.db"),
            &format!("UPDATE audit_export_cursors SET {column} = 999 WHERE name = 'siem'"),
        );
        for side in &sides {
            let before = side.state();
            let why = refused_clean(
                side,
                &before,
                &source,
                tenant_import(side.target(), &ask("gamma", &source, &[&src_key])),
                "bad_value",
            );
            assert!(
                why.contains(column) && why.contains("past the head"),
                "{why}"
            );
        }
    }
}

/// A copied row that a trigger of the target changes as it is written is caught by the read
/// back: the digests differ, the import fails (exit 3), and nothing is kept.
#[test]
fn a_target_trigger_that_changes_a_copied_row_fails_the_read_back() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let source = single(dir.path(), "single.db", &src_key);
    let sq = dir.path().join("rogue-target");
    std::fs::create_dir_all(&sq).unwrap();
    let side = Side::Sqlite(enabled_store(&sq, &k));
    side.exec(
        "CREATE TRIGGER rogue AFTER INSERT ON notice_outbox WHEN NEW.tenant = 'gamma' \
         BEGIN UPDATE notice_outbox SET attempts = attempts + 1 WHERE id = NEW.id; END;",
    );
    let before = side.state();
    match tenant_import(side.target(), &ask("gamma", &source, &[&src_key])) {
        Err(e @ TenantImportError::Failed(_)) => {
            assert_eq!(e.exit_code(), 3);
            assert!(e.to_string().contains("notice_outbox"), "{e}");
        }
        other => panic!("expected the read back to fail, got {other:?}"),
    }
    assert_eq!(side.state(), before, "nothing is kept");
}

/// What the target's database says in an error (a trigger's message, a constraint's name)
/// reaches the
/// command's answer escaped, and nothing is kept.
#[test]
fn a_store_errors_text_is_shown_escaped() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let source = single(dir.path(), "single.db", &src_key);
    let hostile = "gone\u{1b}[2J \u{202e}wrong\u{2028}way";
    for side in sides("a_store_errors_text_is_shown_escaped", dir.path(), &k) {
        side.exec(&match side {
            Side::Sqlite(_) => format!(
                "CREATE TRIGGER planted BEFORE INSERT ON notice_outbox BEGIN \
                 SELECT RAISE(ABORT, '{hostile}'); END;"
            ),
            // A trigger there is refused before the copy; a constraint's name is in the error.
            Side::Postgres(..) => format!(
                "ALTER TABLE notice_outbox ADD CONSTRAINT \"{hostile}\" CHECK (tenant <> 'gamma')"
            ),
        });
        let before = side.state();
        let e = tenant_import(side.target(), &ask("gamma", &source, &[&src_key])).unwrap_err();
        assert!(matches!(e, TenantImportError::Failed(_)), "{e:?}");
        assert!(
            e.to_string()
                .contains("gone\\u{1b}[2J \\u{202e}wrong\\u{2028}way"),
            "{}: {e}",
            side.name()
        );
        assert_eq!(side.state(), before, "{}: nothing is kept", side.name());
    }
}

/// Another session that holds the lease's row past the wait for it: the import answers
/// `in_use`, whichever of the config's two timeouts is the shorter, and writes nothing. Once
/// the row is free the same import goes through. Any other error of that statement is an error
/// still.
#[test]
fn an_import_that_cannot_lock_the_lease_is_in_use() {
    let test = "an_import_that_cannot_lock_the_lease_is_in_use";
    let Some(base) = crate::base(test) else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let source = single(dir.path(), "single.db", &src_key);
    let target = postgres_target(&base, dir.path(), &k);
    // The holder's own transaction may idle for longer than the wait.
    let long = std::time::Duration::from_secs(30);
    let mut patient = target.config.clone();
    patient.idle_in_transaction_timeout = long;
    patient.transaction_timeout = long;
    patient.io_timeout = long;
    let holder = PostgresLeaseStore::open(&patient, &Fence::new()).unwrap();
    for (lock_ms, statement_ms) in crate::enable::WAITS {
        let mut config = target.config.clone();
        config.lock_timeout = std::time::Duration::from_millis(lock_ms);
        config.statement_timeout = std::time::Duration::from_millis(statement_ms);
        let r = holder
            .with_raw_tx(|tx| {
                tx.batch("SELECT 1 FROM cluster_lease WHERE id = 1 FOR UPDATE")?;
                Ok(tenant_import(
                    TenantImportTarget::Postgres(&config),
                    &ask("gamma", &source, &[&src_key]),
                ))
            })
            .unwrap();
        let why = refused(r, codes::IN_USE);
        assert!(
            why.contains("still holds") && why.contains("nothing was changed"),
            "{why}"
        );
        assert_eq!(
            target.int("SELECT count(*) FROM audit_meta WHERE key = 'tenant_import:gamma'"),
            0
        );
    }
    target
        .batch("ALTER TABLE cluster_lease RENAME TO cluster_lease_away")
        .unwrap();
    let ask = ask("gamma", &source, &[&src_key]);
    let e = tenant_import(TenantImportTarget::Postgres(&target.config), &ask).unwrap_err();
    assert!(matches!(e, TenantImportError::Error(_)), "{e:?}");
    target
        .batch("ALTER TABLE cluster_lease_away RENAME TO cluster_lease")
        .unwrap();
    imported(tenant_import(
        TenantImportTarget::Postgres(&target.config),
        &ask,
    ));
}

/// A session that changed the lease's row and commits while the import waits for it: a node is
/// taking over. The import answers `in_use` as for a held lease, not an error, and writes
/// nothing.
#[test]
fn an_import_whose_lease_row_changes_during_the_wait_is_in_use() {
    let test = "an_import_whose_lease_row_changes_during_the_wait_is_in_use";
    let Some(base) = crate::base(test) else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let source = single(dir.path(), "single.db", &src_key);
    let target = postgres_target(&base, dir.path(), &k);
    let holder = PostgresLeaseStore::open(&target.config, &Fence::new()).unwrap();
    let watcher = PostgresLeaseStore::open(&target.config, &Fence::new()).unwrap();
    let r = std::thread::scope(|scope| {
        let command = holder
            .with_raw_tx(|tx| {
                tx.batch(
                    "UPDATE cluster_lease SET node_id = 'n9', epoch = epoch + 1, \
                     lease_until = now() + interval '30 seconds' WHERE id = 1; \
                     UPDATE cluster_epoch SET epoch = epoch + 1, node_id = 'n9'",
                )?;
                let pid = tx.value_i64("SELECT pg_backend_pid()")?;
                let command = scope.spawn(|| {
                    tenant_import(
                        TenantImportTarget::Postgres(&target.config),
                        &ask("gamma", &source, &[&src_key]),
                    )
                });
                let pid = i32::try_from(pid).unwrap();
                let waits = crate::wait_blocked(&watcher, pid, 1, || command.is_finished());
                assert!(waits, "the import waits for the row");
                Ok(command)
            })
            .unwrap();
        command.join().unwrap()
    });
    let why = refused(r, codes::IN_USE);
    assert!(!why.contains("still holds"), "{why}");
    for sql in [
        "SELECT count(*) FROM audit_meta WHERE key = 'tenant_import:gamma'",
        "SELECT count(*) FROM tenant_audit WHERE tenant = 'gamma'",
        "SELECT count(*) FROM chain_meta WHERE tenant = 'gamma'",
    ] {
        assert_eq!(target.int(sql), 0, "{sql}");
    }
}

/// A tenant whose `tenant.import` record was pruned with the rows after it reads as done: the
/// record was written before them. Read as not written, the tenant would be held for good.
#[test]
fn an_import_record_pruned_with_later_rows_reads_as_written() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    // No export cursor: one that has delivered nothing would hold the prune back.
    let source = crate::import_chains::changed(
        &single(dir.path(), "single.db", &src_key),
        "no-cursor.db",
        "DELETE FROM audit_export_cursors",
    );
    for side in sides(
        "an_import_record_pruned_with_later_rows_reads_as_written",
        dir.path(),
        &k,
    ) {
        let marker = imported(tenant_import(
            side.target(),
            &ask("gamma", &source, &[&src_key]),
        ));
        let store = side.open(&k);
        let g = tenant("gamma");
        let own = issuer();
        let trust =
            CheckpointTrust::of_keys(&keys(&own)).with_source_keys(&marker.source_keys().unwrap());
        store.chain_apply_trust(&g, trust).unwrap();
        store
            .chain_set_signer(&g, Some(own.detached_signer()))
            .unwrap();
        store
            .chain_set_signer(&TenantId::platform(), Some(k.platform.detached_signer()))
            .unwrap();
        complete_import(
            &*store,
            &g,
            None,
            crate::common::t0() + Duration::days(1),
            &mut |_| Ok(()),
        )
        .unwrap();
        // Records 15 to 18, signed at 16 and at 18.
        for i in 0..4 {
            store.chain_append(&g, record(2000 + i), PLAIN).unwrap();
            if i % 2 == 1 {
                store.chain_checkpoint_signed(&g, now()).unwrap();
            }
        }
        let retention = store.chain_retention(&g).unwrap();
        let limits = PruneLimits {
            min_age: Duration::days(90),
            sink: None,
            now: now(),
        };
        retention
            .prune_through_expecting(16, None, &Default::default(), &limits, &prune_record)
            .unwrap();
        while !retention.prune_step(100).unwrap().done {}
        drop(retention);
        let first = store.chain_range(&g, 14, 1).unwrap();
        assert!(first.first().is_some_and(|e| e.seq > 14), "{first:?}");
        let own_keys = CheckpointTrust::of_keys(&keys(&own));
        assert_eq!(
            import_progress(&*store, &g, Some(&own_keys)).unwrap(),
            ImportProgress::Done(Box::new(marker))
        );
        // The anchor counts under the keys given, not under those in force on the chain: under
        // a key that did not sign it (the tenant's files lost the one that did), it covers
        // nothing. With no key at hand nothing is said of the rows.
        let other = CheckpointTrust::of_keys(&keys(&issuer()));
        missing(&*store, &other, side.name());
        match import_progress(&*store, &g, None) {
            Err(AuditError::Tenancy { code, .. }) => {
                assert_eq!(code, TENANT_IMPORT_UNJUDGED, "{}", side.name());
            }
            other => panic!("{}: judged with no key: {other:?}", side.name()),
        }
        // The same rows without the anchor that says they were pruned.
        side.hack("DELETE FROM tenant_audit_anchors WHERE tenant = 'gamma' AND through_seq >= 14");
        missing(&*store, &own_keys, side.name());
    }
}

/// `gamma`'s import reads as one that does not agree with its marker.
#[track_caller]
fn missing(store: &dyn AuditStore, own: &CheckpointTrust, at: &str) {
    match import_progress(store, &tenant("gamma"), Some(own)) {
        Err(AuditError::Tenancy { code, detail }) => {
            assert_eq!(code, TENANT_IMPORT_MISMATCH, "{at}: {detail}");
            assert!(
                detail.contains("no prune anchor that verifies"),
                "{at}: {detail}"
            );
        }
        other => panic!("{at}: a missing import record read as {other:?}"),
    }
}

/// A `tenant.import` record that is gone while a later row of the chain is kept is missing, not
/// pruned: no anchor covers its place. The anchor the source's own prune left, below the
/// import, does not count.
#[test]
fn an_import_record_missing_with_no_anchor_does_not_agree() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let source = single(dir.path(), "single.db", &src_key);
    for side in sides(
        "an_import_record_missing_with_no_anchor_does_not_agree",
        dir.path(),
        &k,
    ) {
        let marker = imported(tenant_import(
            side.target(),
            &ask("gamma", &source, &[&src_key]),
        ));
        let anchors = "SELECT count(*) FROM tenant_audit_anchors WHERE tenant = 'gamma'";
        assert!(side.int(anchors) > 0, "the source was pruned");
        let store = side.open(&k);
        let g = tenant("gamma");
        let own = issuer();
        let trust =
            CheckpointTrust::of_keys(&keys(&own)).with_source_keys(&marker.source_keys().unwrap());
        store.chain_apply_trust(&g, trust).unwrap();
        store
            .chain_set_signer(&g, Some(own.detached_signer()))
            .unwrap();
        store
            .chain_set_signer(&TenantId::platform(), Some(k.platform.detached_signer()))
            .unwrap();
        complete_import(&*store, &g, None, now(), &mut |_| Ok(())).unwrap();
        store.chain_append(&g, record(2000), PLAIN).unwrap();
        assert_eq!(
            import_progress(&*store, &g, None).unwrap(),
            ImportProgress::Done(Box::new(marker.clone()))
        );
        side.hack(&format!(
            "DELETE FROM tenant_audit WHERE tenant = 'gamma' AND seq = {}",
            marker.source_head_seq + 1
        ));
        let own_keys = CheckpointTrust::of_keys(&keys(&own));
        missing(&*store, &own_keys, side.name());
        // An anchor nobody signed, planted over its place, says nothing more: the source's own
        // anchors, which do verify, end below it.
        store.chain_append(&g, record(2001), PLAIN).unwrap();
        side.hack(&planted_anchor(15, 16, &own.key_id()));
        missing(&*store, &own_keys, side.name());
    }
}

/// An anchor of `gamma`'s chain through `through` with its prune record at `prune_seq`, naming
/// the key `kid`, with a signature nobody made.
fn planted_anchor(through: u64, prune_seq: u64, kid: &str) -> String {
    let hash = |seq: u64| {
        format!("(SELECT entry_hash FROM tenant_audit WHERE tenant = 'gamma' AND seq = {seq})")
    };
    format!(
        "INSERT INTO tenant_audit_anchors (tenant, through_seq, through_hash, prune_seq, \
         prune_entry_hash, previous_through_seq, archive_sha256, at, kid, signature, state, \
         shipped_at) SELECT 'gamma', {through}, {}, {prune_seq}, {}, max(through_seq), NULL, \
         '2026-01-01T00:00:00Z', '{kid}', '{}', 'deleting', NULL \
         FROM tenant_audit_anchors WHERE tenant = 'gamma'",
        hash(through),
        hash(prune_seq),
        "A".repeat(86)
    )
}

/// A checkpoint of `gamma`'s chain at `seq`, naming the key `kid`, with a signature nobody made.
fn planted_checkpoint(seq: u64, kid: &str) -> String {
    format!(
        "INSERT INTO tenant_checkpoints (tenant, seq, head_hash, at, kid, signature) \
         SELECT 'gamma', {seq}, entry_hash, '2026-01-01T00:00:00Z', '{kid}', '{}' \
         FROM tenant_audit WHERE tenant = 'gamma' AND seq = {seq}",
        "A".repeat(86)
    )
}

/// A row of `gamma`'s own section at `seq` on `prev`, hashed right: what a login with the
/// INSERT grant can build.
fn forged_own_row(seq: u64, prev: &str, n: usize) -> String {
    let mut r = record(n);
    r.tenant = Some("gamma".into());
    let json = canonical_record_json(&r).replace('\'', "''");
    format!(
        "INSERT INTO tenant_audit (tenant, seq, prev_hash, entry_hash, record_id, at, decision, \
         reason, originating_subject, agents, chain_depth, chain_digest, leases, server, tool, \
         arguments_digest, session_id, policy_ids, record_json, kind, chain_id, epoch) \
         SELECT 'gamma', {seq}, x.p, audit_entry_hash({seq}, x.p, x.j), x.j::json ->> 'id', \
         x.j::json ->> 'at', x.j::json ->> 'decision', x.j::json ->> 'reason', \
         x.j::json ->> 'originating_subject', x.j::json ->> 'agents', \
         (x.j::json ->> 'chain_depth')::bigint, x.j::json ->> 'chain_digest', \
         x.j::json ->> 'leases', x.j::json ->> 'server', x.j::json ->> 'tool', \
         x.j::json ->> 'arguments_digest', x.j::json ->> 'session_id', \
         x.j::json ->> 'policy_ids', x.j, coalesce(x.j::json ->> 'kind', 'decision'), \
         x.j::json ->> 'chain_id', (SELECT epoch FROM cluster_epoch WHERE id = 1) \
         FROM (SELECT ({prev})::text AS p, '{json}'::text AS j) x"
    )
}

/// The head of `gamma`'s chain moved to `seq` with the hash `hash` (an SQL expression).
fn forged_head(seq: u64, hash: &str) -> String {
    format!(
        "UPDATE tenant_audit_heads SET seq = {seq}, entry_hash = {hash}, \
         epoch = (SELECT epoch FROM cluster_epoch WHERE id = 1) WHERE tenant = 'gamma'"
    )
}

/// A login with the runtime role alone, on the store of a target.
struct Runtime {
    login: String,
    secret: String,
    config: PostgresConfig,
}

impl Runtime {
    fn new(base: &PostgresConfig, target: &Target, dir: &Path) -> Self {
        let (login, secret) = (crate::fresh("rt"), crate::fresh("pw"));
        let file = dir.join("pw");
        crate::write_secret(&file, &format!("{secret}\n"));
        let mut config = target.config.clone();
        config.url = crate::replace_user(&base.url, &login);
        config.password = PasswordSource::File(file);
        Self {
            login,
            secret,
            config,
        }
    }

    /// Run `steps` as the login, in one transaction. The login exists only meanwhile.
    fn write(&self, side: &Side, steps: &[String]) {
        side.exec(&format!(
            "CREATE ROLE {} LOGIN PASSWORD '{}' IN ROLE attenuo_runtime",
            self.login, self.secret
        ));
        let wrote = PostgresLeaseStore::open(&self.config, &Fence::new())
            .and_then(|rt| rt.execute_batch(&format!("BEGIN; {}; COMMIT", steps.join("; "))));
        side.exec(&format!("DROP ROLE {}", self.login));
        wrote.unwrap();
    }
}

/// `gamma` imported into `side` with its two records, under a key of its own, and `more` own
/// records after them. Answers the store, the key and the marker.
fn gamma_with_records(
    side: &Side,
    k: &Keys,
    source: &Path,
    src_key: &Issuer,
    more: usize,
) -> (Box<dyn AuditStore>, Issuer, TenantImportMarker) {
    let marker = imported(tenant_import(
        side.target(),
        &ask("gamma", source, &[src_key]),
    ));
    let store = side.open(k);
    let (g, own) = (tenant("gamma"), issuer());
    let trust =
        CheckpointTrust::of_keys(&keys(&own)).with_source_keys(&marker.source_keys().unwrap());
    store.chain_apply_trust(&g, trust).unwrap();
    store
        .chain_set_signer(&g, Some(own.detached_signer()))
        .unwrap();
    store
        .chain_set_signer(&TenantId::platform(), Some(k.platform.detached_signer()))
        .unwrap();
    let at = crate::common::t0() + Duration::days(1);
    complete_import(&*store, &g, None, at, &mut |_| Ok(())).unwrap();
    for i in 0..more {
        store.chain_append(&g, record(2000 + i), PLAIN).unwrap();
    }
    (store, own, marker)
}

/// A prune of `gamma`'s chain through `through`, its anchor stored and nothing deleted.
fn stored_prune(store: &dyn AuditStore, through: u64) {
    let limits = PruneLimits {
        min_age: Duration::days(90),
        sink: None,
        now: now(),
    };
    store
        .chain_retention(&tenant("gamma"))
        .unwrap()
        .prune_through_expecting(through, None, &Default::default(), &limits, &prune_record)
        .unwrap();
}

/// `gamma`'s import does not agree under `own` for the newest anchor over its record, through
/// `through`. The error names the key the anchor names, `kid`, and says what ends the hold:
/// that key put back, when `own` lacks it; no key, when `own` has it.
#[track_caller]
fn newest_unverified(
    store: &dyn AuditStore,
    own: &CheckpointTrust,
    (through, kid): (u64, &str),
    at: &str,
) {
    match import_progress(store, &tenant("gamma"), Some(own)) {
        Err(AuditError::Tenancy { code, detail }) => {
            assert_eq!(code, TENANT_IMPORT_MISMATCH, "{at}: {detail}");
            let said = format!("the newest prune anchor over the `tenant.import` record of tenant `gamma`, through seq {through}, does not verify");
            assert!(detail.contains(&said), "{at}: {detail}");
            assert!(detail.contains(&format!("{kid:?}")), "{at}: {detail}");
            let known = own.kids().any(|k| k == kid);
            let put_back = "put that key back among the tenant's retired keys";
            let planted = "is not one this key signed";
            let section = "docs/design/tenancy-enable-and-import.md, section 4.2";
            assert_eq!(detail.contains(put_back), !known, "{at}: {detail}");
            assert_eq!(detail.contains(planted), known, "{at}: {detail}");
            assert_eq!(detail.contains(section), known, "{at}: {detail}");
        }
        other => panic!("{at}: an anchor no key verifies read as {other:?}"),
    }
}

/// The newest anchor stored over an import record must verify under the keys the tenant is
/// about to get, from the moment it is stored: while its prune has deleted nothing, and also
/// when an older anchor over the record verifies. With no key at hand this is not asked.
#[test]
fn the_newest_anchor_over_an_import_record_must_verify() {
    const TEST: &str = "the_newest_anchor_over_an_import_record_must_verify";
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let source = crate::import_chains::changed(
        &single(dir.path(), "single.db", &src_key),
        "no-cursor.db",
        "DELETE FROM audit_export_cursors",
    );
    for side in sides(TEST, dir.path(), &k) {
        let (store, old, marker) = gamma_with_records(&side, &k, &source, &src_key, 2);
        let g = tenant("gamma");
        let done = ImportProgress::Done(Box::new(marker.clone()));
        let under = |i: &[&Issuer]| CheckpointTrust::of_keys(&keys_of(i));
        let next = issuer();
        // The anchors the source left are below the record: nothing is asked of them.
        let read = |own: Option<&CheckpointTrust>| import_progress(&*store, &g, own).unwrap();
        assert_eq!(read(Some(&under(&[&next]))), done, "{}", side.name());

        let first = store.chain_checkpoint_signed(&g, now()).unwrap().seq;
        stored_prune(&*store, first);
        let row = "SELECT count(*) FROM tenant_audit WHERE tenant = 'gamma' AND seq = 14";
        assert_eq!(side.int(row), 1, "nothing is deleted yet");
        assert_eq!(read(Some(&under(&[&old]))), done, "{}", side.name());
        assert_eq!(read(None), done, "{}: no key at hand", side.name());
        let named = (first, &*old.key_id());
        newest_unverified(&*store, &under(&[&next]), named, side.name());
        // Asked under no keys, the store names the newest anchor whoever signed it.
        let nobody = CheckpointTrust::default();
        let newest = |twin| store.import_rows(&g, 14, twin, Some(&nobody)).unwrap();
        assert_eq!(
            newest(marker.platform_record_id).unverified_anchor,
            Some(attenuo_audit::UnverifiedAnchor {
                through_seq: first,
                kid: old.key_id(),
            }),
            "{}",
            side.name()
        );
        // The same anchor with another signature: the key it names is there, and did not make
        // it.
        let signature = |to: &str| {
            side.hack(&format!(
                "UPDATE tenant_audit_anchors SET signature = {to} \
                 WHERE tenant = 'gamma' AND through_seq = {first}"
            ));
        };
        let signed = side.text(&format!(
            "SELECT signature FROM tenant_audit_anchors \
             WHERE tenant = 'gamma' AND through_seq = {first}"
        ));
        signature(&format!("'{}'", "A".repeat(86)));
        newest_unverified(&*store, &under(&[&old]), named, side.name());
        newest_unverified(&*store, &under(&[&next]), named, side.name());
        signature(&format!("'{signed}'"));
        let retention = store.chain_retention(&g).unwrap();
        while !retention.prune_step(100).unwrap().done {}
        drop(retention);
        assert_eq!(read(Some(&under(&[&old]))), done, "{}", side.name());

        // A second prune, signed with the next key: the first anchor, which the old key
        // verifies, does not stand for it.
        let both = under(&[&next, &old]).with_source_keys(&marker.source_keys().unwrap());
        store.chain_apply_trust(&g, both).unwrap();
        store
            .chain_set_signer(&g, Some(next.detached_signer()))
            .unwrap();
        for i in 0..2 {
            store.chain_append(&g, record(2100 + i), PLAIN).unwrap();
        }
        let second = store.chain_checkpoint_signed(&g, now()).unwrap().seq;
        stored_prune(&*store, second);
        let named = (second, &*next.key_id());
        newest_unverified(&*store, &under(&[&old]), named, side.name());
        for own in [under(&[&next]), under(&[&next, &old])] {
            assert_eq!(read(Some(&own)), done, "{}", side.name());
        }
        let retention = store.chain_retention(&g).unwrap();
        while !retention.prune_step(100).unwrap().done {}
        missing(&*store, &under(&[&old]), side.name());
        match import_progress(&*store, &g, Some(&under(&[&old]))) {
            Err(AuditError::Tenancy { detail, .. }) => {
                assert!(
                    detail.contains(&format!("{:?}", next.key_id())),
                    "the key to put back is named: {detail}"
                );
            }
            other => panic!("{}: {other:?}", side.name()),
        }
        assert_eq!(read(Some(&under(&[&next]))), done, "{}", side.name());
    }
}

/// How many anchors that name a trusted key and do not verify a read passes over on Postgres
/// before it gives up (`ANCHOR_SCAN_MAX`).
const PASSED_OVER: u64 = 256;

/// A login with the runtime role can plant anchors that name the tenant's key above the one
/// that key signed. The read that asks what a set of keys vouches for passes over 256 of them
/// and finds the older anchor; with one more it gives up and says so, and that says nothing of
/// the import: it is not judged as one that does not agree.
#[test]
fn a_scan_of_planted_anchors_gives_up_past_its_limit() {
    const TEST: &str = "a_scan_of_planted_anchors_gives_up_past_its_limit";
    let Some(config) = crate::base(TEST) else {
        return;
    };
    // Before the schema is made: its migrations grant to the roles that are there.
    if !crate::audit::roles_ready(TEST, &config) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let source = crate::import_chains::changed(
        &single(dir.path(), "single.db", &src_key),
        "no-cursor.db",
        "DELETE FROM audit_export_cursors",
    );
    let target = postgres_target(&config, dir.path(), &k);
    let runtime = Runtime::new(&config, &target, dir.path());
    let side = Side::Postgres(Box::new(target), std::cell::OnceCell::new());
    let (store, own, _) = gamma_with_records(&side, &k, &source, &src_key, 2);
    let g = tenant("gamma");
    let signed = store.chain_checkpoint_signed(&g, now()).unwrap().seq;
    stored_prune(&*store, signed);
    let retention = store.chain_retention(&g).unwrap();
    while !retention.prune_step(100).unwrap().done {}
    drop(retention);
    let trust = CheckpointTrust::of_keys(&keys(&own));
    let through = || store.pruned_through_under(&g, &trust);
    assert_eq!(through().unwrap(), Some(signed));
    // As the schema asks, each planted anchor names the head of the chain as its prune's record
    // and ends at a row with a checkpoint: the row before, which the login wrote too. The first
    // row it writes has no such row before it, and no anchor.
    let head = store.chain_head(&g).unwrap().unwrap().seq;
    let plant = |from: u64, n: u64| {
        let hash_at = |seq: u64| {
            format!("(SELECT entry_hash FROM tenant_audit WHERE tenant = 'gamma' AND seq = {seq})")
        };
        let mut steps = vec!["SET LOCAL attenuo.tenant = 'gamma'".to_owned()];
        for s in from..from + n {
            steps.push(forged_own_row(s, &hash_at(s - 1), 3000 + s as usize));
            steps.push(forged_head(s, &hash_at(s)));
            if s > head + 1 {
                steps.push(planted_anchor(s - 1, s, &own.key_id()));
            }
            steps.push(planted_checkpoint(s, &own.key_id()));
        }
        runtime.write(&side, &steps);
    };

    plant(head + 1, PASSED_OVER + 1);
    assert_eq!(through().unwrap(), Some(signed), "the older one is found");
    let newest = head + PASSED_OVER;
    newest_unverified(&*store, &trust, (newest, &own.key_id()), "at the limit");

    plant(newest + 2, 1);
    for (what, e) in [
        ("the read", through().unwrap_err()),
        (
            "the import",
            import_progress(&*store, &g, Some(&trust)).unwrap_err(),
        ),
    ] {
        assert!(matches!(e, AuditError::Storage(_)), "{what}: {e:?}");
        assert!(
            e.to_string().contains("more than 256 prune anchor rows"),
            "{what}: {e}"
        );
    }
}

/// A login with the runtime role alone writes `gamma`'s own section without its import record,
/// in one transaction and through every guard of the schema: the head moved past the record's
/// place, two later rows, a checkpoint and a prune anchor over that place. It can sign
/// neither, so the import does not agree: the missing record does not read as pruned.
#[test]
fn an_import_record_left_out_under_an_anchor_nobody_signed_does_not_agree() {
    const TEST: &str = "an_import_record_left_out_under_an_anchor_nobody_signed_does_not_agree";
    let Some(config) = crate::base(TEST) else {
        return;
    };
    // Before the schema is made: its migrations grant to the roles that are there.
    if !crate::audit::roles_ready(TEST, &config) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let source = single(dir.path(), "single.db", &src_key);
    let target = postgres_target(&config, dir.path(), &k);
    let runtime = Runtime::new(&config, &target, dir.path());
    let side = Side::Postgres(Box::new(target), std::cell::OnceCell::new());
    let marker = imported(tenant_import(
        side.target(),
        &ask("gamma", &source, &[&src_key]),
    ));
    let store = side.open(&k);
    let (g, own) = (tenant("gamma"), issuer());
    let own_keys = CheckpointTrust::of_keys(&keys(&own));
    assert_eq!(marker.source_head_seq, 13);
    assert_eq!(store.chain_head(&g).unwrap().unwrap().seq, 13);
    let hash_at = |seq: u64| {
        format!("(SELECT entry_hash FROM tenant_audit WHERE tenant = 'gamma' AND seq = {seq})")
    };
    let gap = format!("'{}'", "ab".repeat(32));
    let steps = [
        "SET LOCAL attenuo.tenant = 'gamma'".to_owned(),
        forged_head(14, &gap),
        forged_own_row(15, &gap, 2100),
        forged_head(15, &hash_at(15)),
        planted_checkpoint(15, &own.key_id()),
        forged_own_row(16, &hash_at(15), 2101),
        forged_head(16, &hash_at(16)),
        planted_anchor(15, 16, &own.key_id()),
    ];
    runtime.write(&side, &steps);
    assert_eq!(store.chain_head(&g).unwrap().unwrap().seq, 16);
    let first = store.chain_range(&g, 14, 1).unwrap();
    assert_eq!(first[0].seq, 15, "no row at the record's place");
    missing(&*store, &own_keys, side.name());
    // The step that would write the record and give the tenant its keys refuses it too.
    match complete_import(&*store, &g, Some(&own_keys), now(), &mut |_| Ok(())) {
        Err(AuditError::Tenancy { code, .. }) => assert_eq!(code, TENANT_IMPORT_MISMATCH),
        other => panic!("a chain with no import record was finished: {other:?}"),
    }
}

/// A config whose platform key is not the one the target's platform chain was started with is
/// another deployment's: `config_mismatch`, for a new import and for one made already.
#[test]
fn a_config_of_other_servers_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let source = single(dir.path(), "single.db", &src_key);
    for side in sides("a_config_of_other_servers_is_refused", dir.path(), &k) {
        let before = side.state();
        let mut a = ask("gamma", &source, &[&src_key]);
        let refuses = |a: &TenantImport| {
            for dry_run in [true, false] {
                let mut a = a.clone();
                a.dry_run = dry_run;
                let detail = refused(tenant_import(side.target(), &a), codes::CONFIG_MISMATCH);
                assert!(detail.contains(&k.platform.key_id()), "{detail}");
            }
        };
        a.platform_kids = Some([issuer().key_id()].into());
        refuses(&a);
        a.platform_kids = Some([].into());
        refuses(&a);
        assert_eq!(side.state(), before, "nothing is written");
        // A platform key rotated since: the first one is among the retired ones.
        a.platform_kids = Some([issuer().key_id(), k.platform.key_id()].into());
        imported(tenant_import(side.target(), &a));
        a.platform_kids = Some([issuer().key_id()].into());
        refuses(&a);
    }
}

/// An import into Postgres with a login that does not own the schema is refused by name, on a
/// dry run too, before anything is written.
#[test]
fn an_import_with_a_login_that_does_not_own_the_schema_is_refused() {
    let test = "an_import_with_a_login_that_does_not_own_the_schema_is_refused";
    let Some(base) = crate::base(test) else {
        return;
    };
    if !crate::audit::roles_ready(test, &base) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let source = single(dir.path(), "single.db", &src_key);
    for side in sides(test, dir.path(), &k) {
        let Side::Postgres(t, _) = &side else {
            continue;
        };
        let before = side.state();
        let mut runtime = t.config.clone();
        runtime.session_role = Some("attenuo_runtime".into());
        for dry_run in [true, false] {
            let mut a = ask("gamma", &source, &[&src_key]);
            a.dry_run = dry_run;
            let r = tenant_import(TenantImportTarget::Postgres(&runtime), &a);
            let detail = refused(r, codes::NOT_OWNER);
            assert!(detail.contains("attenuo_runtime"), "{detail}");
        }
        assert_eq!(side.state(), before);
    }
}

/// A log of more rows than one insert takes goes in whole and in order, on both stores: the
/// import verifies it as read back, so a row missed between two batches fails it. On Postgres
/// a batch ends at 1,000 rows or at 8 MiB of records, whichever comes first.
#[test]
fn a_long_log_is_imported_whole() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let source = dir.path().join("long.db");
    let log = SqliteAudit::open(&source)
        .unwrap()
        .with_checkpointing(src_key.detached_signer(), 10_000);
    for i in 0..2_500 {
        let mut r = record(i);
        // The last twenty records hold a mebibyte each.
        if i >= 2_480 {
            r.policy_ids = vec!["p".repeat(1024 * 1024)];
        }
        log.append(r).unwrap();
    }
    log.checkpoint_signed(now()).unwrap();
    log.settle_checkpoints().unwrap();
    drop(log);
    drop(SqliteLeaseStore::open(&source).unwrap());
    checkpoint_wal(&source);
    for side in sides("a_long_log_is_imported_whole", dir.path(), &k) {
        let r = tenant_import(side.target(), &ask("gamma", &source, &[&src_key]));
        let Ok(TenantImportReport::Imported(m, rows)) = r else {
            panic!("{r:?}");
        };
        assert_eq!((m.source_head_seq, rows.entries), (2_500, 2_500));
        assert_eq!(side.rows_of("gamma")["tenant_audit"], 2_500);
        if matches!(side, Side::Postgres(..)) {
            // The rows of one statement have one `cmin`. The third batch is 480 small records
            // and eight large ones.
            let batches = "SELECT string_agg(n::text, ' ' ORDER BY first) FROM \
                           (SELECT count(*) AS n, min(seq) AS first FROM tenant_audit \
                            WHERE tenant = 'gamma' GROUP BY cmin::text) b";
            assert_eq!(side.text(batches), "1000 1000 488 8 4");
        }
    }
}

/// A stopped server's file `<dir>/large.db` with `n` records of a mebibyte each, signed at its
/// head: eight of them are a batch of an import into Postgres.
fn large_records(dir: &Path, signer: &Issuer, n: usize) -> PathBuf {
    let source = dir.join("large.db");
    let log = SqliteAudit::open(&source)
        .unwrap()
        .with_checkpointing(signer.detached_signer(), 10_000);
    for i in 0..n {
        let mut r = record(i);
        r.policy_ids = vec!["p".repeat(1024 * 1024)];
        log.append(r).unwrap();
    }
    log.checkpoint_signed(now()).unwrap();
    log.settle_checkpoints().unwrap();
    drop(log);
    drop(SqliteLeaseStore::open(&source).unwrap());
    checkpoint_wal(&source);
    source
}

/// On Postgres the deferred checks of the imported chain's head run after each batch of its
/// rows, not at the commit, which would then take longer the longer the log is.
#[test]
fn an_import_checks_the_head_after_each_batch() {
    let Some(config) = crate::base("an_import_checks_the_head_after_each_batch") else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let source = large_records(dir.path(), &src_key, 18);
    let target = postgres_target(&config, dir.path(), &k);
    let checks = HeadChecks::watch(&target);
    imported(tenant_import(
        TenantImportTarget::Postgres(&target.config),
        &ask("gamma", &source, &[&src_key]),
    ));
    assert_eq!(checks.batches("gamma"), "8 to 8, 8 to 16, 2 to 18");
    assert_eq!(checks.late("gamma"), 0, "a check left to the commit");
}

/// On Postgres each batch of an import's rows has its own time: an import whose batches together
/// last longer than one of them may goes through.
#[test]
fn each_batch_of_an_import_has_its_own_time() {
    let Some(config) = crate::base("each_batch_of_an_import_has_its_own_time") else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let src_key = issuer();
    let source = large_records(dir.path(), &src_key, 18);
    let target = postgres_target(&config, dir.path(), &k);
    let checks = HeadChecks::paced(&target);
    let started = std::time::Instant::now();
    imported(tenant_import_within_for_tests(
        &target.config,
        &ask("gamma", &source, &[&src_key]),
        BATCH_BUDGET,
    ));
    assert!(started.elapsed() > BATCH_BUDGET, "the import was not paced");
    assert_eq!(checks.batches("gamma"), "8 to 8, 8 to 16, 2 to 18");
}
