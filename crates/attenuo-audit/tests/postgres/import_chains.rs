//! `attenuo store import` of a store with tenancy on (the tenancy design, section 4.3): an
//! enabled SQLite store with two tenants, one of them imported (version 1), and the platform
//! chain, moved to Postgres chain by chain, each chain verified under its own keys in the
//! copy's transaction; and every refusal of a chain, its keys or its markers before anything
//! is written.

use std::path::{Path, PathBuf};

use attenuo_audit::postgres::{
    import_sqlite, lead_for_tests, ChainKeys, ImportError, ImportOptions, ImportReport, ImportStep,
};
use attenuo_audit::tenant_import::{import_record, marker_for_tests, ImportRecord};
use attenuo_audit::{
    complete_enable, genesis_v2, AuditChainsIn, AuditLog, AuditRetention, AuditSink, AuditTenancy,
    ChainImport, ChainOptions, ChainRef, Checkpoint, CheckpointTrust, EnablePoint, ExportSinkSpec,
    ExportStart, InForceMark, PostgresAudit, PruneLimits, SqliteAudit, TenancyMarker, TenancyState,
    TENANCY_READER_VERSION,
};
use attenuo_core::{DecisionRecord, TenantId};
use attenuo_token::Issuer;
use serde_json::Value;
use time::Duration;

use crate::audit::{issuer, jwks_of, keys, now, prune_record};
use crate::common::record;
use crate::import::{file_digest, populated, refused, setup, HeadChecks, Target, BATCH_BUDGET};

const PLAIN: ChainOptions = ChainOptions {
    slack: false,
    synced: false,
};

/// The name a test gives `acme`'s row of `tenant_names`, with an offset, so that the copy is
/// held to the instant and not to the text.
const ACME_NAMED_AT: &str = "2026-06-01T12:00:00.123456+02:00";

fn tenant(name: &str) -> TenantId {
    TenantId::parse(name).unwrap()
}

/// The keys of an enabled store: the default chain's (the server's `[issuer]`), the platform
/// chain's, `acme`'s, `beta`'s own and the key of the store `beta`'s chain was imported from.
pub(crate) struct Keys {
    pub(crate) default: Issuer,
    pub(crate) platform: Issuer,
    pub(crate) acme: Issuer,
    pub(crate) beta: Issuer,
    pub(crate) beta_source: Issuer,
}

impl Keys {
    pub(crate) fn new() -> Self {
        Self {
            default: issuer(),
            platform: issuer(),
            acme: issuer(),
            beta: issuer(),
            beta_source: issuer(),
        }
    }

    /// The keys directory as an operator gives it: `<chain>.json` and
    /// `beta.source.json`, under `dir`.
    pub(crate) fn dir(&self, dir: &Path) -> PathBuf {
        let keys = dir.join("chain-keys");
        std::fs::create_dir_all(&keys).unwrap();
        for (name, i) in [
            ("platform.json", &self.platform),
            ("acme.json", &self.acme),
            ("beta.json", &self.beta),
            ("beta.source.json", &self.beta_source),
        ] {
            write_jwks(&keys.join(name), &jwks_of(&[i]));
        }
        keys
    }
}

fn write_jwks(path: &Path, jwks: &Value) {
    std::fs::write(path, serde_json::to_vec(jwks).unwrap()).unwrap();
}

/// The import options of a build that reads the tenancy records, with the keys of `dir`.
pub(crate) fn options(dir: &Path) -> Result<ImportOptions, ImportError> {
    Ok(ImportOptions::default()
        .reading_for_tests(TENANCY_READER_VERSION)
        .chain_keys(ChainKeys::from_dir(dir)?))
}

/// A single-tenant store signed by `source`, pruned once: ten entries signed every two,
/// pruned through 4, its head signed; what it retains, for `chain_import`.
fn imported_section(dir: &Path, source: &Issuer) -> ChainImport {
    let path = dir.join("beta-source.db");
    let log = SqliteAudit::open(&path)
        .unwrap()
        .with_checkpointing(source.detached_signer(), 2);
    for i in 0..10 {
        log.append(record(i)).unwrap();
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
    log.checkpoint_signed(now()).unwrap();
    log.settle_checkpoints().unwrap();
    let mut anchors = log.anchors_before(u64::MAX, 100).unwrap();
    anchors.sort_by_key(|a| a.anchor.through_seq);
    ChainImport {
        entries: log.range(1, 1000).unwrap(),
        checkpoints: log.checkpoints_between(0, u64::MAX).unwrap(),
        anchors,
    }
}

/// An enabled SQLite store under `dir`, with the lease tables of [`populated`]: the default
/// chain (its tenancy record E among its records), the platform chain (its first record and
/// one more), `acme`'s chain of its own (pruned once, an export cursor, a name) and `beta`'s
/// chain imported from a pruned single-tenant store and gone on with records of its own.
pub(crate) fn enabled_store(dir: &Path, k: &Keys) -> PathBuf {
    enabled_store_marked(dir, k, None)
}

/// [`enabled_store`], its tenancy marker carrying `mark` as the place of the cluster's digests
/// in force before the enable (only the Postgres command writes one; the file is taken as it
/// is).
fn enabled_store_marked(dir: &Path, k: &Keys, mark: Option<InForceMark>) -> PathBuf {
    let path = populated(dir, &k.default, 30, 0);
    let section = imported_section(dir, &k.beta_source);
    let log = SqliteAudit::open_reading_for_tests(&path, TENANCY_READER_VERSION)
        .unwrap()
        .with_checkpointing(k.default.detached_signer(), 10);
    let marker = TenancyMarker {
        pre_enable_in_force: mark,
        ..TenancyMarker::new("ops", now()).unwrap()
    };
    log.enable_mark(&marker).unwrap();
    let platform = TenantId::platform();
    log.chain_set_signer(&platform, Some(k.platform.detached_signer()))
        .unwrap();
    let mut none = |_: EnablePoint| Ok(());
    complete_enable(&log, &k.platform.key_id(), now(), false, &mut none).unwrap();
    assert!(matches!(
        log.tenancy_state().unwrap(),
        TenancyState::Enabled(_)
    ));
    log.checkpoint_signed(now()).unwrap();
    log.chain_append(&platform, record(500), PLAIN).unwrap();
    log.chain_checkpoint_signed(&platform, now()).unwrap();

    // `acme`: twelve records, a checkpoint every two, pruned through 6.
    let acme = tenant("acme");
    log.chain_set_signer(&acme, Some(k.acme.detached_signer()))
        .unwrap();
    for i in 0..12 {
        log.chain_append(&acme, record(600 + i), PLAIN).unwrap();
        if i % 2 == 1 {
            log.chain_checkpoint_signed(&acme, now()).unwrap();
        }
    }
    let limits = PruneLimits {
        min_age: Duration::days(90),
        sink: None,
        now: now(),
    };
    let retention = log.chain_retention(&acme).unwrap();
    retention
        .prune_through_expecting(6, None, &Default::default(), &limits, &prune_record)
        .unwrap();
    while !retention.prune_step(100).unwrap().done {}
    drop(retention);
    log.chain_checkpoint_signed(&acme, now()).unwrap();
    log.chain_export_cursors(&acme)
        .unwrap()
        .export_register(
            &[ExportSinkSpec {
                name: "siem".into(),
                max_lag_records: Some(1_000),
                start: ExportStart::Beginning,
            }],
            now(),
        )
        .unwrap();

    // `beta`: the imported section, then records of its own under its own key.
    let beta = tenant("beta");
    let meta = log
        .chain_import(&beta, &section, &keys(&k.beta_source))
        .unwrap();
    assert!(meta.is_imported());
    log.chain_set_signer(&beta, Some(k.beta.detached_signer()))
        .unwrap();
    // The import's marker, whose record starts the tenant's own section.
    let marker = marker_for_tests(&log.chain_head(&beta).unwrap().unwrap(), &k.beta_source);
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute(
            "INSERT INTO audit_meta (key, value) VALUES ('tenant_import:beta', ?1)",
            [marker.to_text()],
        )
        .unwrap();
    let first = import_record(&marker, &beta, ImportRecord::Tenant, now());
    log.chain_append(&beta, first, PLAIN).unwrap();
    for i in 1..3 {
        log.chain_append(&beta, record(700 + i), PLAIN).unwrap();
    }
    log.chain_checkpoint_signed(&beta, now()).unwrap();
    drop(log);
    // A tenant's name, as the server writes it.
    hack(
        &path,
        &format!("INSERT INTO tenant_names VALUES ('acme', 'served', '{ACME_NAMED_AT}', NULL)"),
    );
    path
}

/// Change the SQLite file at `path` by hand, its triggers dropped first: a hostile file.
pub(crate) fn hack(path: &Path, sql: &str) {
    let c = rusqlite::Connection::open(path).unwrap();
    let triggers: Vec<String> = c
        .prepare("SELECT name FROM sqlite_master WHERE type = 'trigger'")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    for t in triggers {
        c.execute_batch(&format!("DROP TRIGGER \"{t}\"")).unwrap();
    }
    c.execute_batch(sql).unwrap();
}

/// A copy of `path` named `name` beside it, changed by `sql` (nothing when empty).
pub(crate) fn changed(path: &Path, name: &str, sql: &str) -> PathBuf {
    let copy = path.with_file_name(name);
    std::fs::copy(path, &copy).unwrap();
    if !sql.is_empty() {
        hack(&copy, sql);
    }
    copy
}

/// SQL that makes `table` again without any constraint of its own (no key, no `CHECK`, no
/// collation), its rows kept: a file made by hand, whose tables hold what SQLite would have
/// refused.
pub(crate) fn unconstrained(table: &str) -> String {
    format!(
        "CREATE TABLE loose AS SELECT * FROM {table}; DROP TABLE {table}; \
         ALTER TABLE loose RENAME TO {table};"
    )
}

/// The rows of the chain tables of `target`, all together.
fn chain_rows(target: &Target) -> i64 {
    target.int(
        "SELECT (SELECT count(*) FROM chain_meta) + (SELECT count(*) FROM tenant_audit) \
         + (SELECT count(*) FROM tenant_checkpoints) \
         + (SELECT count(*) FROM tenant_audit_anchors) \
         + (SELECT count(*) FROM tenant_audit_heads) \
         + (SELECT count(*) FROM tenant_export_cursors) \
         + (SELECT count(*) FROM tenant_names) \
         + (SELECT count(*) FROM audit_meta WHERE key = 'tenancy' \
            OR left(key, 14) = 'tenant_import:')",
    )
}

/// Nothing was written: no marker, no row.
#[track_caller]
fn untouched(target: &Target) {
    assert_eq!(target.marker(), "none");
    assert_eq!(target.rows(), 0);
    assert_eq!(chain_rows(target), 0);
}

/// The test's refusal: `r` is refused with `code` and nothing was written.
#[track_caller]
fn refused_clean(target: &Target, r: Result<ImportReport, ImportError>, code: &str) -> String {
    let why = refused(r, code);
    untouched(target);
    why
}

/// The design's round trip: an enabled store with two tenants, one imported (version 1), and
/// the platform chain, moved to Postgres. Each chain's report is the source's, verified under
/// its own keys; the tables' digests match; the tenancy state of the copy is the source's
/// (enabled); the markers are copied as stored; the anchor insert triggers are all on again;
/// the source file is not changed by a byte. A build that reads only the first record format
/// refuses the file. The copy is a working store: a node of a build that reads the tenancy
/// records opens it enabled, each chain verifies there and takes the next record.
#[test]
fn an_enabled_store_moves_to_postgres_chain_by_chain() {
    let Some((config, _, dir)) = setup("an_enabled_store_moves_to_postgres_chain_by_chain") else {
        return;
    };
    let k = Keys::new();
    let path = enabled_store(dir.path(), &k);
    let key_dir = k.dir(dir.path());
    let before = file_digest(&path);
    let target = Target::new(&config);

    // The shipped build reads the first record format only: the file is refused.
    refused_clean(
        &target,
        import_sqlite(
            &path,
            &target.config,
            &keys(&k.default),
            ImportOptions::default().chain_keys(ChainKeys::from_dir(&key_dir).unwrap()),
        ),
        "unknown_schema",
    );

    let offs = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = std::sync::Arc::clone(&offs);
    let report = import_sqlite(
        &path,
        &target.config,
        &keys(&k.default),
        options(&key_dir).unwrap().on_step(move |s, _| {
            if s == ImportStep::TenantAnchorTriggerOff {
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            Ok(())
        }),
    )
    .expect("the enabled store imports");
    // The tenant anchor trigger is turned off for the one chain with anchors of its own
    // (`acme`), not for `beta` (imported anchors only) or the platform chain (none).
    assert_eq!(offs.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(file_digest(&path), before, "the source is not changed");
    assert_eq!(target.marker(), "done");
    assert!(report.verify.ok);
    assert_eq!(report.tenancy.as_deref(), Some("enabled"));
    assert_eq!(report.markers, ["tenancy", "tenant_import:beta"]);
    // The import marker is copied byte for byte, so the pin of the source's config stays: the
    // lines printed give the digest of the marker in the file and of the one in the target.
    let in_file: String = rusqlite::Connection::open(&path)
        .unwrap()
        .query_row(
            "SELECT value FROM audit_meta WHERE key = 'tenant_import:beta'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let digest = attenuo_core::digest::sha256_bytes(in_file.as_bytes());
    assert_eq!(
        report.pin_lines()[1..],
        [
            "[tenancy.imports.beta]".to_owned(),
            format!("marker = \"sha256:{digest}\"")
        ]
    );
    let names: Vec<&str> = report.chains.iter().map(|c| c.tenant.as_str()).collect();
    assert_eq!(names, ["acme", "beta", "platform"]);
    let acme = &report.chains[0];
    assert_eq!(
        (acme.genesis_version, acme.pruned_through),
        (2, Some(6)),
        "{acme:?}"
    );
    assert!(acme.verify.ok && acme.verify.anchors == 1, "{acme:?}");
    let beta = &report.chains[1];
    assert_eq!(
        (beta.genesis_version, beta.base_seq, beta.v2_from_seq),
        (1, 4, 12),
        "{beta:?}"
    );
    assert_eq!(beta.pruned_through, Some(4));
    assert_eq!(beta.head.as_ref().map(|h| h.0), Some(14));
    assert!(beta.verify.ok && beta.verify.last_signed_seq == Some(14));
    let platform = &report.chains[2];
    assert_eq!(platform.head.as_ref().map(|h| h.0), Some(2));
    for t in [
        "chain_meta",
        "tenant_audit",
        "tenant_checkpoints",
        "tenant_audit_anchors",
        "tenant_export_cursors",
        "tenant_names",
    ] {
        let d = report
            .tables
            .iter()
            .find(|d| d.table == t)
            .unwrap_or_else(|| panic!("{t} digested"));
        assert!(d.rows > 0, "{t}");
    }
    assert_eq!(target.triggers_off(), 0, "a trigger is off");
    target.assert_anchor_rule_holds();
    // The tenant anchor rule holds again: an anchor no prune wrote is refused.
    let forged = target.batch(
        "SELECT set_config('attenuo.tenant', 'acme', true); \
         INSERT INTO tenant_audit_anchors (tenant, through_seq, through_hash, prune_seq, \
         prune_entry_hash, previous_through_seq, archive_sha256, at, kid, signature, state, \
         shipped_at) VALUES ('acme', 9, repeat('0', 64), 100, repeat('0', 64), 6, NULL, \
         '2026-10-22T21:00:00Z', 'k', 's', 'done', NULL)",
    );
    assert!(forged.is_err(), "a forged tenant anchor is taken");
    // The name's time is the instant the source held.
    assert_eq!(
        target.text(
            "SELECT to_char(changed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS.US') \
             FROM tenant_names WHERE tenant = 'acme'"
        ),
        "2026-06-01 10:00:00.123456"
    );
    // The heads: one per chain, each its newest row.
    assert_eq!(
        target.int("SELECT count(*) FROM tenant_audit_heads"),
        3,
        "one head per chain"
    );
    assert_eq!(
        target.int("SELECT seq FROM tenant_audit_heads WHERE tenant = 'beta'"),
        14
    );

    // A node of a build that reads the tenancy records opens the copy enabled.
    attenuo_audit::read_as_tenancy_build_for_tests(&target.config.schema);
    let fence = lead_for_tests(&target.config).unwrap();
    let log = PostgresAudit::open(&target.config, &fence).unwrap();
    assert!(matches!(
        log.tenancy_state().unwrap(),
        TenancyState::Enabled(_)
    ));
    let acme_t = tenant("acme");
    let beta_t = tenant("beta");
    let r = log.chain_verify_signed(&acme_t, &keys(&k.acme)).unwrap();
    assert!(r.ok && r.pruned_through == Some(6), "{r:?}");
    let both = CheckpointTrust::of_keys(&keys(&k.beta))
        .with_source_keys(&keys(&k.beta_source))
        .uncapped_keys();
    let r = log.chain_verify_signed(&beta_t, &both).unwrap();
    assert!(r.ok && r.last_signed_seq == Some(14), "{r:?}");
    let r = log
        .chain_verify_signed(&TenantId::platform(), &keys(&k.platform))
        .unwrap();
    assert!(r.ok, "{r:?}");
    assert!(log.verify_chain().unwrap().ok);
    log.chain_set_signer(&acme_t, Some(k.acme.detached_signer()))
        .unwrap();
    let next = log.chain_append(&acme_t, record(900), PLAIN).unwrap();
    assert_eq!(next.seq, 14);
    drop(log);

    // An import again is refused: the schema is not empty.
    refused(
        import_sqlite(
            &path,
            &target.config,
            &keys(&k.default),
            options(&key_dir).unwrap(),
        ),
        "not_empty",
    );
}

/// A tenancy marker that names the place of the digests in force before the enable is
/// copied byte for byte: the copy's marker is the source's text, it reads back with the same
/// place, and the copy is judged enabled and verifies like a marker without one.
#[test]
fn a_marker_with_an_in_force_place_imports_as_it_is() {
    let Some((config, _, dir)) = setup("a_marker_with_an_in_force_place_imports_as_it_is") else {
        return;
    };
    let k = Keys::new();
    let mark = InForceMark { epoch: 3, seq: 7 };
    let path = enabled_store_marked(dir.path(), &k, Some(mark));
    let key_dir = k.dir(dir.path());
    let source: String = rusqlite::Connection::open(&path)
        .unwrap()
        .query_row(
            "SELECT value FROM audit_meta WHERE key = 'tenancy'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(source.contains("pre_enable_in_force"), "{source}");
    let target = Target::new(&config);

    let report = import_sqlite(
        &path,
        &target.config,
        &keys(&k.default),
        options(&key_dir).unwrap(),
    )
    .expect("the enabled store imports");
    assert!(report.verify.ok);
    assert_eq!(report.tenancy.as_deref(), Some("enabled"));
    assert_eq!(report.markers, ["tenancy", "tenant_import:beta"]);
    let copied = target.text("SELECT value FROM audit_meta WHERE key = 'tenancy'");
    assert_eq!(copied, source, "the marker is copied as stored");
    let parsed = TenancyMarker::parse(&copied).unwrap();
    assert_eq!(parsed.pre_enable_in_force, Some(mark));
    assert_eq!(parsed.to_text(), source);
}

/// Each chain is verified under its own keys, given out of band, never under the default
/// chain's: a chain whose keys are missing, or do not hold the key that signed it, is
/// `keys_missing`; a key given for two chains (the default chain's, the platform's, a source
/// store's) is `key_shared`; a chain that does not verify under its keys is
/// `source_unverified`. Each is refused before anything is written, with the file named.
#[test]
fn store_import_verifies_each_chain_under_its_own_keys() {
    let Some((config, _, dir)) = setup("store_import_verifies_each_chain_under_its_own_keys")
    else {
        return;
    };
    let k = Keys::new();
    let path = enabled_store(dir.path(), &k);
    let target = Target::new(&config);
    let try_keys = |name: &str, change: &dyn Fn(&Path), code: &str| -> String {
        let keys_dir = dir.path().join(name);
        std::fs::create_dir_all(&keys_dir).unwrap();
        let made = k.dir(&keys_dir);
        change(&made);
        let r =
            options(&made).and_then(|o| import_sqlite(&path, &target.config, &keys(&k.default), o));
        refused_clean(&target, r, code)
    };
    // No keys at all: the first chain is named, with the file it needs.
    let why = refused_clean(
        &target,
        import_sqlite(
            &path,
            &target.config,
            &keys(&k.default),
            ImportOptions::default().reading_for_tests(TENANCY_READER_VERSION),
        ),
        "keys_missing",
    );
    assert!(why.contains("acme.json"), "{why}");
    let why = try_keys(
        "no-platform",
        &|d| std::fs::remove_file(d.join("platform.json")).unwrap(),
        "keys_missing",
    );
    assert!(why.contains("platform.json"), "{why}");
    let why = try_keys(
        "no-source",
        &|d| std::fs::remove_file(d.join("beta.source.json")).unwrap(),
        "keys_missing",
    );
    assert!(why.contains("beta.source.json"), "{why}");
    // A JWK Set that does not hold the key that signed the chain.
    let why = try_keys(
        "other-key",
        &|d| write_jwks(&d.join("acme.json"), &jwks_of(&[&issuer()])),
        "keys_missing",
    );
    assert!(
        why.contains("acme") && why.contains(&k.acme.key_id()),
        "{why}"
    );
    // The default chain's keys given as a tenant's: shared, and so is the platform's given
    // as a tenant's, or a tenant's own key given as the source store's.
    let why = try_keys(
        "default-as-acme",
        &|d| write_jwks(&d.join("acme.json"), &jwks_of(&[&k.default, &k.acme])),
        "key_shared",
    );
    assert!(why.contains("the default chain"), "{why}");
    try_keys(
        "platform-as-acme",
        &|d| write_jwks(&d.join("acme.json"), &jwks_of(&[&k.platform, &k.acme])),
        "key_shared",
    );
    try_keys(
        "own-as-source",
        &|d| {
            write_jwks(
                &d.join("beta.source.json"),
                &jwks_of(&[&k.beta_source, &k.beta]),
            )
        },
        "key_shared",
    );
    // The source store's keys given as the chain's own too: a source store's key vouches
    // for the imported section only, so it is never one of the chain's own.
    try_keys(
        "source-as-own",
        &|d| write_jwks(&d.join("beta.json"), &jwks_of(&[&k.beta, &k.beta_source])),
        "key_shared",
    );
    // The source store's keys swapped for others: the import marker names the ones the
    // section was imported with.
    let why = try_keys(
        "other-source",
        &|d| write_jwks(&d.join("beta.source.json"), &jwks_of(&[&issuer()])),
        "tenant_import_mismatch",
    );
    assert!(why.contains("beta.source.json"), "{why}");
    // A row of a tenant's chain changed by hand: the chain does not verify.
    let key_dir = k.dir(dir.path());
    let broken = changed(
        &path,
        "acme-broken.db",
        "UPDATE tenant_audit SET reason = 'changed' WHERE tenant = 'acme' AND seq = 9",
    );
    let why = refused_clean(
        &target,
        import_sqlite(
            &broken,
            &target.config,
            &keys(&k.default),
            options(&key_dir).unwrap(),
        ),
        "source_unverified",
    );
    assert!(why.contains("acme"), "{why}");
    // With every chain's keys, it imports.
    import_sqlite(
        &path,
        &target.config,
        &keys(&k.default),
        options(&key_dir).unwrap(),
    )
    .expect("imports with each chain's keys");
}

/// The keys directory is held to what it may hold: a private key, a file that is not a JWK
/// Set, a name that is not a chain's, and the platform chain's source store keys are
/// refused before the source is read.
#[test]
fn the_keys_directory_holds_public_keys_of_chains_only() {
    let dir = tempfile::tempdir().unwrap();
    let k = Keys::new();
    let try_dir = |name: &str, file: &str, body: &[u8]| -> (&'static str, String) {
        let d = dir.path().join(name);
        std::fs::create_dir_all(&d).unwrap();
        let made = k.dir(&d);
        std::fs::write(made.join(file), body).unwrap();
        let e = ChainKeys::from_dir(&made).unwrap_err();
        (e.code().unwrap(), e.to_string())
    };
    let mut private = jwks_of(&[&k.acme]);
    // A private part, built at run time: any member `d` is refused.
    private["keys"][0]["d"] = Value::String("x".repeat(43));
    let (code, why) = try_dir(
        "private",
        "acme.json",
        &serde_json::to_vec(&private).unwrap(),
    );
    assert_eq!(code, "jwks_private", "{why}");
    assert!(why.contains("acme.json"), "{why}");
    assert_eq!(try_dir("not-json", "acme.json", b"{").0, "jwks_invalid");
    assert_eq!(
        try_dir("empty", "acme.json", br#"{"keys": []}"#).0,
        "jwks_invalid"
    );
    let jwks = serde_json::to_vec(&jwks_of(&[&k.acme])).unwrap();
    assert_eq!(try_dir("default", "default.json", &jwks).0, "jwks_invalid");
    assert_eq!(try_dir("upper", "Acme.json", &jwks).0, "jwks_invalid");
    assert_eq!(
        try_dir("platform-source", "platform.source.json", &jwks).0,
        "jwks_invalid"
    );
    // A file past 1 MiB, however valid its start, and a directory of a key file's name.
    let mut big = serde_json::to_vec(&jwks_of(&[&k.acme])).unwrap();
    big.resize(1024 * 1024 + 1, b' ');
    let (code, why) = try_dir("big", "acme.json", &big);
    assert_eq!(code, "jwks_invalid", "{why}");
    assert!(why.contains("at most"), "{why}");
    let d = dir.path().join("a-directory");
    std::fs::create_dir_all(&d).unwrap();
    let made = k.dir(&d);
    std::fs::remove_file(made.join("acme.json")).unwrap();
    std::fs::create_dir(made.join("acme.json")).unwrap();
    let e = ChainKeys::from_dir(&made).unwrap_err();
    assert_eq!(e.code(), Some("jwks_invalid"), "{e}");
    // Refused as no file, before any read (a named pipe would block a read).
    assert!(e.to_string().contains("is not a file"), "{e}");
    // A symbolic link is followed to the file it names (a secret mounted by an orchestrator
    // is one); a link to a directory, or to nothing, is refused.
    #[cfg(unix)]
    {
        let d = dir.path().join("links");
        std::fs::create_dir_all(&d).unwrap();
        let made = k.dir(&d);
        let real = d.join("acme-keys");
        std::fs::rename(made.join("acme.json"), &real).unwrap();
        std::os::unix::fs::symlink(&real, made.join("acme.json")).unwrap();
        ChainKeys::from_dir(&made).expect("a link to a key file is read");
        std::fs::remove_file(made.join("acme.json")).unwrap();
        std::os::unix::fs::symlink(&d, made.join("acme.json")).unwrap();
        let e = ChainKeys::from_dir(&made).unwrap_err();
        assert_eq!(e.code(), Some("jwks_invalid"), "{e}");
        assert!(e.to_string().contains("is not a file"), "{e}");
        std::fs::remove_file(made.join("acme.json")).unwrap();
        std::os::unix::fs::symlink(d.join("gone"), made.join("acme.json")).unwrap();
        let e = ChainKeys::from_dir(&made).unwrap_err();
        assert_eq!(e.code(), Some("jwks_invalid"), "{e}");
    }
    // A file of another name is not read.
    let d = dir.path().join("other");
    std::fs::create_dir_all(&d).unwrap();
    let made = k.dir(&d);
    std::fs::write(made.join("README"), b"not keys").unwrap();
    ChainKeys::from_dir(&made).unwrap();
}

/// The markers are held to the chains: an imported chain without its import marker
/// (`tenant_import_unrecorded`), an import marker of a chain that was not imported, or that is
/// not a JSON object, or whose source store keys (`source_jwks`) are not the ones given
/// (`tenant_import_mismatch`), the tenancy marker changed or gone
/// (`tenancy_marker_mismatch`, `tenant_rows_without_tenancy`), with the record format gate
/// below the tenancy records' (`tenancy_marker_mismatch`), and the platform chain's first
/// record gone with its chain's rows (`tenancy_records_mismatch`).
#[test]
fn the_tenancy_markers_are_held_to_the_chains() {
    let Some((config, _, dir)) = setup("the_tenancy_markers_are_held_to_the_chains") else {
        return;
    };
    let k = Keys::new();
    let path = enabled_store(dir.path(), &k);
    let key_dir = k.dir(dir.path());
    let target = Target::new(&config);
    let try_file = |name: &str, sql: &str, code: &str| -> String {
        let copy = changed(&path, name, sql);
        refused_clean(
            &target,
            import_sqlite(
                &copy,
                &target.config,
                &keys(&k.default),
                options(&key_dir).unwrap(),
            ),
            code,
        )
    };
    let why = try_file(
        "unrecorded.db",
        "DELETE FROM audit_meta WHERE key = 'tenant_import:beta'",
        "tenant_import_unrecorded",
    );
    assert!(why.contains("beta"), "{why}");
    let why = try_file(
        "not-imported.db",
        "INSERT INTO audit_meta (key, value) VALUES ('tenant_import:acme', '{}')",
        "tenant_import_mismatch",
    );
    assert!(why.contains("tenant_import:acme"), "{why}");
    try_file(
        "no-chain.db",
        "INSERT INTO audit_meta (key, value) VALUES ('tenant_import:gamma', '{}')",
        "tenant_import_mismatch",
    );
    try_file(
        "not-object.db",
        "UPDATE audit_meta SET value = '[1]' WHERE key = 'tenant_import:beta'",
        "tenant_import_mismatch",
    );
    // Over 64 KiB, with the right keys in it.
    let mut large = serde_json::json!({ "source_jwks": jwks_of(&[&k.beta_source]) });
    large["padding"] = Value::String("a".repeat(70 * 1024));
    let why = try_file(
        "too-large.db",
        &format!("UPDATE audit_meta SET value = '{large}' WHERE key = 'tenant_import:beta'"),
        "tenant_import_mismatch",
    );
    assert!(why.contains("JSON object"), "{why}");
    // The marker names other source keys than the ones the import verified the section
    // under, or none: a server would trust the marker's.
    let why = try_file(
        "other-source-keys.db",
        &format!(
            "UPDATE audit_meta SET value = '{}' WHERE key = 'tenant_import:beta'",
            serde_json::json!({ "source_jwks": jwks_of(&[&k.beta_source, &issuer()]) })
        ),
        "tenant_import_mismatch",
    );
    assert!(why.contains("source_jwks"), "{why}");
    try_file(
        "no-source-keys.db",
        "UPDATE audit_meta SET value = '{}' WHERE key = 'tenant_import:beta'",
        "tenant_import_mismatch",
    );
    try_file(
        "marker-changed.db",
        "UPDATE audit_meta SET value = replace(value, '\"ops\"', '\"eve\"') \
         WHERE key = 'tenancy'",
        "tenancy_records_mismatch",
    );
    try_file(
        "marker-gone.db",
        "DELETE FROM audit_meta WHERE key = 'tenancy'",
        "tenant_rows_without_tenancy",
    );
    let why = try_file(
        "reader-1.db",
        "UPDATE audit_meta SET value = '1' WHERE key = 'min_reader_version'",
        "tenancy_marker_mismatch",
    );
    assert!(why.contains("min_reader_version"), "{why}");
    try_file(
        "platform-gone.db",
        "DELETE FROM tenant_audit WHERE tenant = 'platform'; \
         DELETE FROM tenant_checkpoints WHERE tenant = 'platform'",
        "tenancy_records_mismatch",
    );
}

/// Every row of the chain tables is checked before anything is written: rows of a chain
/// `chain_meta` does not list, a `chain_meta` row whose genesis is not its form's, the
/// anchors of an imported section that are not where an import puts them, an export cursor
/// past its chain's head, a name's time that is not an instant, a record holding U+0000,
/// each with the chain or table it is in.
#[test]
fn the_chain_rows_are_checked_before_anything_is_written() {
    let Some((config, _, dir)) = setup("the_chain_rows_are_checked_before_anything_is_written")
    else {
        return;
    };
    let k = Keys::new();
    let path = enabled_store(dir.path(), &k);
    let key_dir = k.dir(dir.path());
    let target = Target::new(&config);
    let try_file = |name: &str, sql: &str, code: &str| -> String {
        let copy = changed(&path, name, sql);
        refused_clean(
            &target,
            import_sqlite(
                &copy,
                &target.config,
                &keys(&k.default),
                options(&key_dir).unwrap(),
            ),
            code,
        )
    };
    for table in ["tenant_audit", "tenant_checkpoints", "tenant_audit_anchors"] {
        let why = try_file(
            &format!("orphan-{table}.db"),
            &format!("UPDATE {table} SET tenant = 'ghost' WHERE tenant = 'acme'"),
            "bad_value",
        );
        assert!(why.contains(table) && why.contains("ghost"), "{why}");
    }
    let why = try_file(
        "genesis.db",
        &format!(
            "UPDATE chain_meta SET genesis_hash = '{}' WHERE tenant = 'acme'",
            "0".repeat(64)
        ),
        "bad_value",
    );
    assert!(why.contains("genesis"), "{why}");
    try_file(
        "chain-name.db",
        "UPDATE chain_meta SET tenant = '9acme' WHERE tenant = 'acme'; \
         UPDATE tenant_audit SET tenant = '9acme' WHERE tenant = 'acme'; \
         UPDATE tenant_checkpoints SET tenant = '9acme' WHERE tenant = 'acme'; \
         UPDATE tenant_audit_anchors SET tenant = '9acme' WHERE tenant = 'acme'; \
         DELETE FROM tenant_export_cursors",
        "bad_value",
    );
    let why = try_file(
        "deleting.db",
        "UPDATE tenant_audit_anchors SET state = 'deleting' WHERE tenant = 'beta'",
        "bad_value",
    );
    assert!(why.contains("imported section"), "{why}");
    try_file(
        "base-gone.db",
        "DELETE FROM tenant_audit_anchors WHERE tenant = 'beta'",
        "bad_value",
    );
    let why = try_file(
        "cursor.db",
        "UPDATE tenant_export_cursors SET delivered_seq = 99 WHERE tenant = 'acme'",
        "bad_value",
    );
    assert!(why.contains("delivered_seq"), "{why}");
    try_file(
        "cursor-name.db",
        "UPDATE tenant_export_cursors SET tenant = 'Not A Name'",
        "bad_value",
    );
    for (name, at) in [
        ("time-text.db", "yesterday"),
        ("time-nanos.db", "2026-06-01T12:00:00.1234567Z"),
        ("time-no-zone.db", "2026-06-01T12:00:00"),
    ] {
        let why = try_file(
            name,
            &format!("UPDATE tenant_names SET changed_at = '{at}'"),
            "bad_value",
        );
        assert!(why.contains("changed_at"), "{why}");
    }
    // What Postgres refuses and a file made without SQLite's own constraints may hold: a
    // name's state, two rows of one key, an imported anchor whose prune record is not past
    // its boundary or that does not name the one before it.
    let why = try_file(
        "name-state.db",
        &format!(
            "{} UPDATE tenant_names SET state = 'gone'",
            unconstrained("tenant_names")
        ),
        "bad_value",
    );
    assert!(why.contains("state"), "{why}");
    let why = try_file(
        "meta-twice.db",
        &format!(
            "{} INSERT INTO chain_meta SELECT * FROM chain_meta WHERE tenant = 'acme'",
            unconstrained("chain_meta")
        ),
        "bad_value",
    );
    assert!(why.contains("chain_meta holds two rows"), "{why}");
    let why = try_file(
        "checkpoint-twice.db",
        &format!(
            "{} INSERT INTO tenant_checkpoints SELECT * FROM tenant_checkpoints \
             WHERE tenant = 'acme' AND seq = 8",
            unconstrained("tenant_checkpoints")
        ),
        "bad_value",
    );
    assert!(why.contains("tenant_checkpoints holds two rows"), "{why}");
    let why = try_file(
        "prune-below.db",
        &format!(
            "{} UPDATE tenant_audit_anchors SET prune_seq = through_seq WHERE tenant = 'beta'",
            unconstrained("tenant_audit_anchors")
        ),
        "bad_value",
    );
    assert!(why.contains("prune record past its boundary"), "{why}");
    try_file(
        "unlinked.db",
        "UPDATE tenant_audit_anchors SET previous_through_seq = 2 WHERE tenant = 'beta'",
        "bad_value",
    );
    // A tenant compared under another collation than the bytes: `chain_meta` made with
    // `NOCASE`, and a row of `acme` moved under `ACME`, which it would match.
    let why = try_file(
        "nocase.db",
        "CREATE TABLE cm AS SELECT * FROM chain_meta; DROP TABLE chain_meta; \
         CREATE TABLE chain_meta (tenant TEXT COLLATE NOCASE PRIMARY KEY, \
         genesis_version INTEGER, v2_from_seq INTEGER, genesis_hash TEXT, base_seq INTEGER); \
         INSERT INTO chain_meta SELECT * FROM cm; DROP TABLE cm; \
         UPDATE tenant_audit SET tenant = 'ACME' WHERE tenant = 'acme' \
         AND seq = (SELECT max(seq) FROM tenant_audit WHERE tenant = 'acme')",
        "bad_value",
    );
    assert!(
        why.contains("chain_meta does not list") && why.contains("ACME"),
        "{why}"
    );
    // Rows of a chain where nothing verifies or copies them: under its newest anchor (`acme`
    // is pruned through 6), a checkpoint below it, a row at seq 0.
    let why = try_file(
        "below-floor.db",
        &format!(
            "{} CREATE TEMP TABLE x AS SELECT * FROM tenant_audit \
             WHERE tenant = 'acme' AND seq = 7; \
             UPDATE x SET seq = 3, entry_hash = CASE substr(entry_hash, 1, 1) WHEN '3' \
             THEN '4' ELSE '3' END || substr(entry_hash, 2); \
             INSERT INTO tenant_audit SELECT * FROM x",
            unconstrained("tenant_audit")
        ),
        "bad_value",
    );
    assert!(why.contains("keeps a row at seq 3"), "{why}");
    let why = try_file(
        "checkpoint-below.db",
        "CREATE TEMP TABLE x AS SELECT * FROM tenant_checkpoints \
         WHERE tenant = 'acme' AND seq = 8; \
         UPDATE x SET seq = 2; INSERT INTO tenant_checkpoints SELECT * FROM x",
        "bad_value",
    );
    assert!(why.contains("keeps a checkpoint at seq 2"), "{why}");
    let why = try_file(
        "seq-zero.db",
        &format!(
            "{} CREATE TEMP TABLE x AS SELECT * FROM tenant_audit \
             WHERE tenant = 'platform' AND seq = 2; \
             UPDATE x SET seq = 0, entry_hash = CASE substr(entry_hash, 1, 1) WHEN '0' \
             THEN '1' ELSE '0' END || substr(entry_hash, 2); \
             INSERT INTO tenant_audit SELECT * FROM x",
            unconstrained("tenant_audit")
        ),
        "bad_value",
    );
    assert!(why.contains("keeps a row at seq 0"), "{why}");
    // A tenant's export cursor whose blind key is wrapped (customer-held keys, schema 21),
    // which this version does not import, as the default chain's.
    let why = try_file(
        "wrapped-cursor.db",
        "UPDATE tenant_export_cursors SET blind_key = NULL, blind_key_wrapped = randomblob(40) \
         WHERE tenant = 'acme'",
        "encryption",
    );
    assert!(why.contains("tenant_export_cursors"), "{why}");
    // A seq that is not an integer, under the floor: refused as any other row there.
    let why = try_file(
        "below-floor-real.db",
        &format!(
            "{} CREATE TEMP TABLE x AS SELECT * FROM tenant_audit \
             WHERE tenant = 'acme' AND seq = 7; \
             UPDATE x SET seq = 2.5, entry_hash = CASE substr(entry_hash, 1, 1) WHEN '2' \
             THEN '3' ELSE '2' END || substr(entry_hash, 2); \
             INSERT INTO tenant_audit SELECT * FROM x",
            unconstrained("tenant_audit")
        ),
        "bad_value",
    );
    assert!(why.contains("keeps a row at seq 2.5"), "{why}");
    // A value past 16 MiB in the markers, or in a row the tenancy judge reads whole.
    let why = try_file(
        "huge-marker.db",
        "UPDATE audit_meta SET value = value || hex(zeroblob(8400000)) WHERE key = 'tenancy'",
        "bad_value",
    );
    assert!(
        why.contains("audit_meta holds a key or value larger"),
        "{why}"
    );
    let why = try_file(
        "huge-row.db",
        "UPDATE tenant_audit SET reason = hex(zeroblob(8400000)) \
         WHERE tenant = 'platform' AND seq = 2",
        "bad_value",
    );
    // Refused before the judge reads it: by the table, not by the copy's read of the row.
    assert!(why.contains("tenant_audit holds a value larger"), "{why}");
    // The same for the default chain, whose rows the judge reads whole too.
    let why = try_file(
        "huge-default-row.db",
        "UPDATE audit SET reason = hex(zeroblob(8400000)) \
         WHERE seq = (SELECT max(seq) FROM audit)",
        "bad_value",
    );
    assert!(why.contains("table audit holds a value larger"), "{why}");
    // A tenant past 16 MiB, in any tenant table, refused before the checks that read tenants
    // back (a chain chain_meta does not list, a name a table may not hold).
    for table in [
        "tenant_audit",
        "tenant_checkpoints",
        "tenant_audit_anchors",
        "tenant_export_cursors",
        "tenant_names",
    ] {
        let why = try_file(
            &format!("huge-tenant-{table}.db"),
            &format!(
                "{} UPDATE {table} SET tenant = hex(zeroblob(8400000)) \
                 WHERE rowid = (SELECT min(rowid) FROM {table})",
                unconstrained(table)
            ),
            "bad_value",
        );
        assert!(
            why.contains(&format!("table {table} holds a value larger")),
            "{why}"
        );
    }
    // An entry of a tenant's chain after its newest checkpoint, timed days ahead: no
    // checkpoint vouches for its time.
    let ahead = changed(&path, "ahead.db", "");
    {
        let log = SqliteAudit::open_reading_for_tests(&ahead, TENANCY_READER_VERSION).unwrap();
        let mut r = record(960);
        r.at = time::OffsetDateTime::now_utc() + Duration::days(3);
        log.chain_append(&tenant("acme"), r, PLAIN).unwrap();
    }
    let why = refused_clean(
        &target,
        import_sqlite(
            &ahead,
            &target.config,
            &keys(&k.default),
            options(&key_dir).unwrap(),
        ),
        "tail_ahead",
    );
    assert!(why.contains("acme"), "{why}");
    // A record of a tenant's chain holding U+0000, signed: SQLite hashed and kept it,
    // Postgres cannot.
    let nul = changed(&path, "nul.db", "");
    {
        let log = SqliteAudit::open_reading_for_tests(&nul, TENANCY_READER_VERSION)
            .unwrap()
            .with_checkpointing(k.default.detached_signer(), 10);
        let acme = tenant("acme");
        log.chain_set_signer(&acme, Some(k.acme.detached_signer()))
            .unwrap();
        let mut r = record(950);
        // Only in the record's text, as an escape: the columns hold no NUL.
        r.upstream_credential = Some("c\u{0}x".into());
        log.chain_append(&acme, r, PLAIN).unwrap();
        log.chain_checkpoint_signed(&acme, now()).unwrap();
    }
    let why = refused_clean(
        &target,
        import_sqlite(
            &nul,
            &target.config,
            &keys(&k.default),
            options(&key_dir).unwrap(),
        ),
        "bad_value",
    );
    assert!(why.contains("acme") && why.contains("U+0000"), "{why}");
}

/// A chain is held to its signatures, not to its hash chain alone, which a writer of the file
/// can make: a chain that keeps rows and no signed checkpoint is `chain_unsigned`, and the
/// default chain's tenancy record past its chain's newest checkpoint is
/// `tenancy_records_unsigned`. An entry past a chain's newest checkpoint is copied and
/// reported, as the default chain's.
#[test]
fn a_chain_or_tenancy_record_no_signature_covers_is_refused() {
    let Some((config, _, dir)) = setup("a_chain_or_tenancy_record_no_signature_covers_is_refused")
    else {
        return;
    };
    let k = Keys::new();
    let path = enabled_store(dir.path(), &k);
    let key_dir = k.dir(dir.path());
    let target = Target::new(&config);
    let try_file = |name: &str, sql: &str, code: &str| -> String {
        let copy = changed(&path, name, sql);
        refused_clean(
            &target,
            import_sqlite(
                &copy,
                &target.config,
                &keys(&k.default),
                options(&key_dir).unwrap(),
            ),
            code,
        )
    };
    let why = try_file(
        "platform-unsigned.db",
        "DELETE FROM tenant_checkpoints WHERE tenant = 'platform'",
        "chain_unsigned",
    );
    assert!(why.contains("platform"), "{why}");
    // The platform chain signed at seq 0 only: its rows pass as an unsigned tail, but its
    // first record, the one the tenancy state rests on, is signed by nothing.
    let genesis = Checkpoint::sign_in(
        &k.platform.detached_signer(),
        &ChainRef::of(&TenantId::platform()),
        0,
        &genesis_v2("platform"),
        now(),
    )
    .unwrap();
    let why = try_file(
        "p1-unsigned.db",
        &format!(
            "DELETE FROM tenant_checkpoints WHERE tenant = 'platform'; \
             INSERT INTO tenant_checkpoints (tenant, seq, head_hash, at, kid, signature) \
             VALUES ('platform', 0, '{}', '{}', '{}', '{}')",
            genesis.head_hash, genesis.at, genesis.kid, genesis.signature
        ),
        "tenancy_records_unsigned",
    );
    assert!(why.contains("platform chain's first record"), "{why}");
    let why = try_file(
        "e-unsigned.db",
        "DELETE FROM checkpoints WHERE seq = (SELECT max(seq) FROM checkpoints)",
        "tenancy_records_unsigned",
    );
    assert!(why.contains("default chain"), "{why}");
    // Entries after a chain's newest checkpoint: copied, and reported per chain.
    let tail = changed(&path, "tail.db", "");
    {
        let log = SqliteAudit::open_reading_for_tests(&tail, TENANCY_READER_VERSION).unwrap();
        for i in 0..2 {
            log.chain_append(&tenant("acme"), record(970 + i), PLAIN)
                .unwrap();
        }
    }
    let report = import_sqlite(
        &tail,
        &target.config,
        &keys(&k.default),
        options(&key_dir).unwrap(),
    )
    .expect("an unsigned tail is copied");
    let acme = &report.chains[0];
    assert_eq!(acme.tenant, "acme");
    assert_eq!(acme.verify.unsigned_tail, 2, "{acme:?}");
}

/// A copy stopped at a step of the chains (a hook error, as a crash would stop it) leaves
/// the target with the marker `pending` and nothing else, every trigger on; a run again
/// finishes it. A dry run writes nothing.
#[test]
fn an_interrupted_chain_copy_leaves_only_the_marker() {
    let Some((config, _, dir)) = setup("an_interrupted_chain_copy_leaves_only_the_marker") else {
        return;
    };
    let k = Keys::new();
    let path = enabled_store(dir.path(), &k);
    let key_dir = k.dir(dir.path());
    let target = Target::new(&config);
    let report = import_sqlite(
        &path,
        &target.config,
        &keys(&k.default),
        options(&key_dir).unwrap().dry_run(true),
    )
    .expect("the dry run passes");
    assert!(report.dry_run && report.chains.len() == 3);
    untouched(&target);
    assert_eq!(target.triggers_off(), 0);
    for stop in [ImportStep::TenantAnchorTriggerOff, ImportStep::TenantChains] {
        let r = import_sqlite(
            &path,
            &target.config,
            &keys(&k.default),
            options(&key_dir).unwrap().on_step(move |s, _| {
                if s == stop {
                    Err(format!("stopped at {s:?}"))
                } else {
                    Ok(())
                }
            }),
        );
        assert!(matches!(r, Err(ImportError::Unfinished(_))), "{r:?}");
        assert_eq!(target.marker(), "pending");
        assert_eq!(chain_rows(&target), 0, "{stop:?}");
        assert_eq!(target.triggers_off(), 0, "{stop:?}");
    }
    let report = import_sqlite(
        &path,
        &target.config,
        &keys(&k.default),
        options(&key_dir).unwrap(),
    )
    .expect("a run again finishes it");
    assert_eq!(report.chains.len(), 3);
    assert_eq!(target.marker(), "done");
    assert_eq!(target.triggers_off(), 0);
}

/// A row written into the target by another session during the copy (a name, a marker, an
/// export cursor, a chain) is
/// found by the check after it: the copy is not kept (`copy_differs`), and the target holds
/// the marker `pending` and nothing of the copy.
#[test]
fn a_chain_copy_that_differs_is_not_kept() {
    let Some((config, _, dir)) = setup("a_chain_copy_that_differs_is_not_kept") else {
        return;
    };
    let k = Keys::new();
    let path = enabled_store(dir.path(), &k);
    let key_dir = k.dir(dir.path());
    for (plant, found) in [
        (
            "SET LOCAL attenuo.scope = 'platform'; \
             INSERT INTO tenant_names VALUES ('zeta', 'served', now(), NULL)",
            "tenant_names",
        ),
        (
            "INSERT INTO audit_meta (key, value) VALUES ('tenant_import:zeta', '{}')",
            "tenancy markers",
        ),
        (
            "SET LOCAL attenuo.tenant = 'zeta'; \
             INSERT INTO tenant_export_cursors (tenant, name, delivered_seq, created_at, \
             blind_key) VALUES ('zeta', 'siem', 0, '2026-01-01T00:00:00Z', \
             decode(repeat('00', 32), 'hex'))",
            "tenant_export_cursors",
        ),
        (
            "SET LOCAL attenuo.scope = 'platform'; SET LOCAL attenuo.tenant = 'zeta'; \
             INSERT INTO chain_meta (tenant, genesis_version, v2_from_seq, base_seq) \
             VALUES ('zeta', 2, 1, 0)",
            "table chain_meta",
        ),
    ] {
        let target = std::sync::Arc::new(Target::new(&config));
        let t = std::sync::Arc::clone(&target);
        let options = options(&key_dir).unwrap().on_step(move |step, _| {
            if step == ImportStep::TenantChains {
                t.batch(plant).map_err(|e| e.to_string())?;
            }
            Ok(())
        });
        let err = import_sqlite(&path, &target.config, &keys(&k.default), options).unwrap_err();
        assert!(matches!(err, ImportError::Unfinished(_)), "{err:?}");
        assert_eq!(err.code(), Some("copy_differs"), "{err}");
        assert!(err.to_string().contains(found), "{err}");
        assert_eq!(target.marker(), "pending");
        // Nothing of the copy: only what the other session wrote.
        assert_eq!(
            target.int("SELECT count(*) FROM chain_meta WHERE tenant <> 'zeta'"),
            0
        );
    }
}

/// [`enabled_store`], `acme`'s chain gone on with `records` and signed at its new head only.
fn enabled_store_with(dir: &Path, k: &Keys, records: Vec<DecisionRecord>) -> PathBuf {
    let path = enabled_store(dir, k);
    let log = SqliteAudit::open_reading_for_tests(&path, TENANCY_READER_VERSION)
        .unwrap()
        .with_checkpointing(k.default.detached_signer(), 10_000);
    let acme = tenant("acme");
    log.chain_set_signer(&acme, Some(k.acme.detached_signer()))
        .unwrap();
    for r in records {
        log.chain_append(&acme, r, PLAIN).unwrap();
    }
    log.chain_checkpoint_signed(&acme, now()).unwrap();
    drop(log);
    path
}

/// The rows of a tenant's chain are copied a batch at a time, and the deferred checks of its
/// head run after each batch, not at the commit. A batch ends at its number of rows or at 8 MiB
/// of values, whichever comes first.
#[test]
fn a_chain_copy_checks_the_head_after_each_batch() {
    let Some((config, _, dir)) = setup("a_chain_copy_checks_the_head_after_each_batch") else {
        return;
    };
    let k = Keys::new();
    // `acme` keeps the rows 7 to 13; 14 to 25 are small, and 26 to 31 hold a text of a mebibyte
    // each, twice: in the record and in its column.
    let records = (0..18)
        .map(|i| {
            let mut r = record(800 + i);
            if i >= 12 {
                r.policy_ids = vec!["p".repeat(1024 * 1024)];
            }
            r
        })
        .collect();
    let path = enabled_store_with(dir.path(), &k, records);
    let target = Target::new(&config);
    let checks = HeadChecks::watch(&target);
    import_sqlite(
        &path,
        &target.config,
        &keys(&k.default),
        options(&k.dir(dir.path())).unwrap().batch_rows(10),
    )
    .expect("the store imports");
    assert_eq!(
        checks.batches("acme"),
        "10 to 16, 10 to 26, 4 to 30, 1 to 31"
    );
    assert_eq!(checks.late("acme"), 0, "a check left to the commit");
}

/// Each batch of a chain's rows has its own time: a copy whose batches together last longer than
/// one of them may goes through.
#[test]
fn each_batch_of_a_chain_copy_has_its_own_time() {
    let Some((config, _, dir)) = setup("each_batch_of_a_chain_copy_has_its_own_time") else {
        return;
    };
    let k = Keys::new();
    // Rows 7 to 28, no checkpoint between 14 and 27.
    let path = enabled_store_with(dir.path(), &k, (0..15).map(|i| record(800 + i)).collect());
    let target = Target::new(&config);
    let checks = HeadChecks::paced(&target);
    let started = std::time::Instant::now();
    import_sqlite(
        &path,
        &target.config,
        &keys(&k.default),
        options(&k.dir(dir.path()))
            .unwrap()
            .batch_rows(10)
            .budget_for_tests(BATCH_BUDGET),
    )
    .expect("each batch is within its time");
    assert!(started.elapsed() > BATCH_BUDGET, "the copy was not paced");
    assert_eq!(checks.batches("acme"), "10 to 16, 10 to 26, 2 to 28");
}
