//! `attenuo store import` of a store with customer-held encryption keys (ADR-0040, plan PR 8):
//! what the copy does with the three tables of the keys and with a tenant's keys. The keys are
//! the test sealer's and the check of the KEK is a list of what it was asked; the import with
//! real key rings and a real key file is in the server crate (`encryption/import_tests.rs`).

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use attenuo_audit::postgres::{
    import_sqlite, lead_for_tests, ChainKeys, ImportError, ImportOptions, ImportReport, ImportStep,
};
use attenuo_audit::record_seal::testing::TestRecordSealing;
use attenuo_audit::record_seal::ChainKeyRecords;
use attenuo_audit::seal::{Cell, KeyPart, SealingDek};
use attenuo_audit::sealed_log::{
    key_record, DEK_CREATED_TOOL, KEY_RESTORED_TOOL, KEY_UNREACHABLE_TOOL,
};
use attenuo_audit::{
    enable_encryption_record, AuditChainsIn, AuditEntry, AuditLog, AuditSink, ChainOptions,
    EncryptionState, KeyCheck, KeyHistoryIn, KeyRefusal, KeyRow, KeyRowsIn, PostgresAudit,
    PostgresConfig, PostgresLeaseStore, SealingFault, SetValuesSealed, SqliteAudit,
    SqliteLeaseStore, SEALED_READER_VERSION,
};
use attenuo_core::{Decision, DecisionRecord, EncryptionInfo, RecordKind, TenantId};

use crate::audit::{keys, now};
use crate::common::connections::{insert_sql, refused as refused_forms};
use crate::common::enabling::HMAC_KEYS;
use crate::common::record;
use crate::common::sealed::revocation;
use crate::import::{history_rows, populated, refused, setup, Target};
use crate::import_chains::{changed, enabled_store, unconstrained, Keys};
use crate::tenant_import::checkpoint_wal;

/// Asked for every key row, it notes the tenant and the key, and refuses the one named.
#[derive(Default)]
struct Asked {
    of: Mutex<Vec<String>>,
    deadlines: Mutex<Vec<Instant>>,
    refuse: Option<&'static str>,
}

impl KeyCheck for Asked {
    fn check(&self, tenant: &TenantId, row: &KeyRow, deadline: Instant) -> Result<(), KeyRefusal> {
        self.deadlines.lock().unwrap().push(deadline);
        let key = format!("{tenant}/{}", row.id);
        let refuse = self.refuse == Some(key.as_str());
        self.of.lock().unwrap().push(key);
        if refuse {
            Err(KeyRefusal::NotUnwrapped {
                cause: "key_disabled",
            })
        } else {
            Ok(())
        }
    }
}

fn acme() -> TenantId {
    TenantId::parse("acme").unwrap()
}

/// The store of [`enabled_store`], whose default chain and whose tenant `acme`'s go on with
/// sealed records, and which holds a row in each table of the keys.
struct Sealed {
    path: PathBuf,
    k: Keys,
    sealing: Arc<TestRecordSealing>,
    _dir: tempfile::TempDir,
}

fn sealed_store(dir: tempfile::TempDir) -> Sealed {
    sealed_store_after(dir, |_| ())
}

/// [`sealed_store`], with what `before` does to the log while it is clear.
fn sealed_store_after(dir: tempfile::TempDir, before: impl Fn(&SqliteAudit)) -> Sealed {
    let k = Keys::new();
    let clear = enabled_store(dir.path(), &k);
    // Without the triggers a file keeps to: a forget marker past 1 is what a second shred
    // leaves.
    let path = changed(
        &clear,
        "sealed.db",
        "UPDATE audit_meta SET value = '3' WHERE key = 'min_reader_version'; \
         INSERT INTO encryption_forget (tenant, generation) VALUES ('beta', 1), ('gone', 3)",
    );
    attenuo_audit::read_as_sealed_build_for_tests(&path.to_string_lossy());
    let log = SqliteAudit::open(&path)
        .unwrap()
        .with_checkpointing(k.default.detached_signer(), 0);
    before(&log);
    let turned_on = enable_encryption_record("ops", "file", "kek", record(799).id, now());
    log.append(turned_on.unwrap()).unwrap();
    let log = Arc::new(log);
    log.chain_set_signer(&acme(), Some(k.acme.detached_signer()))
        .unwrap();
    let rows = SqliteLeaseStore::open(&path).unwrap();
    let of: Arc<dyn ChainKeyRecords> = log.clone();
    let tenants = [TenantId::default_tenant(), acme()];
    let sealing = TestRecordSealing::new(&tenants, &rows, Arc::downgrade(&of));
    log.set_record_sealing(sealing.clone()).unwrap();
    let plain = ChainOptions {
        slack: false,
        synced: false,
    };
    let append = |t: &TenantId, r: DecisionRecord| {
        if t.is_default() {
            log.append(r).unwrap()
        } else {
            log.chain_append(t, r, plain).unwrap()
        }
    };
    for (t, n) in tenants.iter().zip([800, 900]) {
        assert!(append(t, record(n)).is_sealed());
        // While no key can be had, a denial and an operator's revocation go in with their
        // header only, in the clear after a sealed entry. The records of the outage itself are in
        // the clear too, and name the data key.
        let entries = match t.is_default() {
            true => log.range(1, 10_000).unwrap(),
            false => log.chain_range(t, 1, 10_000).unwrap(),
        };
        let mut of_a_key = entries.iter().filter_map(|e| e.record.encryption.clone());
        let info = of_a_key.find(|i| i.key_id == "dek-1").unwrap();
        let about = |tool, n| {
            let subject = "urn:attenuo:admin:key-ring";
            let made = record(n);
            append(t, key_record(tool, info.clone(), subject, made.id, made.at))
        };
        sealing.sealer(t).go_down(Some(SealingFault::Unavailable));
        assert!(!about(KEY_UNREACHABLE_TOOL, n + 10).is_sealed());
        for r in [record(n + 1), revocation(n + 2)] {
            assert!(append(t, r).is_header_only());
        }
        sealing.sealer(t).go_down(None);
        assert!(!about(KEY_RESTORED_TOOL, n + 11).is_sealed());
        for i in 3..5 {
            assert!(append(t, record(n + i)).is_sealed());
        }
    }
    rows.set_values_sealed_at_for_tests(&acme(), None).unwrap();
    log.checkpoint_signed(now()).unwrap();
    log.chain_checkpoint_signed(&acme(), now()).unwrap();
    log.settle_checkpoints().unwrap();
    drop((log, rows));
    seal_run_limit_keys(
        &path,
        &sealing.sealer(&TenantId::default_tenant()).keys().dek,
    );
    checkpoint_wal(&path);
    Sealed {
        path,
        k,
        sealing,
        _dir: dir,
    }
}

/// The id of the connection `n` of a test.
fn connection_id(n: u32) -> String {
    format!("{n:032x}")
}

/// Seal the three run-limit keys of the file under `dek`, as the end of the step that turns
/// encryption on does.
fn seal_run_limit_keys(path: &Path, dek: &SealingDek) {
    let c = rusqlite::Connection::open(path).unwrap();
    for name in HMAC_KEYS {
        let row_key = [KeyPart::Text(name)];
        let cell = Cell {
            tenant: "default",
            table: "budget_meta",
            column: "value",
            row_key: &row_key,
        };
        let read = "SELECT value FROM budget_meta WHERE key = ?1";
        let clear: String = c.query_row(read, [name], |r| r.get(0)).unwrap();
        let sealed = dek.seal_value(&cell, clear.as_bytes()).unwrap().to_json();
        c.execute(
            "UPDATE budget_meta SET value = ?1 WHERE key = ?2",
            [sealed.as_str(), name],
        )
        .unwrap();
    }
}

impl Sealed {
    /// The insert of the connection `n` of `tenant` at `position`, at version 1, with sealed
    /// values under the tenant's data key and `changes` in place of its own.
    fn connection(
        &self,
        tenant: &TenantId,
        n: u32,
        position: i64,
        changes: &[(&str, &str)],
    ) -> String {
        let id = connection_id(n);
        let row_key = [KeyPart::Text(&id)];
        let sealed = |column| {
            let cell = Cell {
                tenant: tenant.as_str(),
                table: "user_connections",
                column,
                row_key: &row_key,
            };
            let dek = &self.sealing.sealer(tenant).keys().dek;
            format!("'{}'", dek.seal_value(&cell, b"{}").unwrap().to_json())
        };
        let (user, token) = (sealed("user_info"), sealed("credential"));
        let (of, tag) = (format!("'{tenant}'"), format!("'t1:{id}'"));
        let id = format!("'{id}'");
        let mut row = changes.to_vec();
        for own in [
            ("tenant", of.as_str()),
            ("id", &id),
            ("user_tag", &tag),
            ("user_info", &user),
            ("credential", &token),
        ] {
            if !row.iter().any(|(column, _)| *column == own.0) {
                row.push(own);
            }
        }
        let insert = insert_sql(&row)
            .replace("(tenant,", "(position, tenant,")
            .replace("VALUES (", &format!("VALUES ({position}, "));
        format!("{insert};")
    }

    fn import(
        &self,
        from: &Path,
        target: &PostgresConfig,
        kek: Arc<Asked>,
        options: ImportOptions,
    ) -> Result<ImportReport, ImportError> {
        let dir = from.parent().unwrap();
        let options = options
            .reading_for_tests(SEALED_READER_VERSION)
            .chain_keys(ChainKeys::from_dir(&self.k.dir(dir)).unwrap())
            .key_check(kek);
        import_sqlite(from, target, &keys(&self.k.default), options)
    }
}

/// A tenant with keys of its own goes over with the default tenant's: each key is asked for
/// under its tenant, the entries are the source's and open under the same keys, and the forget
/// markers keep their numbers, with their trigger on again. The key history of each tenant and
/// of the platform goes over too, in the clear as it is.
#[test]
fn the_keys_of_every_tenant_go_over_with_the_chains() {
    copy_every_tenant("the_keys_of_every_tenant_go_over_with_the_chains", None);
}

/// The same by a login that row-level security holds, as it does the migration login: a key
/// row, and the lock the chain triggers take on it, are in the scope of the key's tenant only.
#[test]
fn the_keys_go_over_under_row_level_security() {
    let test = "the_keys_go_over_under_row_level_security";
    let Some((config, _, _dir)) = setup(test) else {
        return;
    };
    if std::env::var("ATTENUO_TEST_POSTGRES_THROWAWAY").as_deref() != Ok("1") {
        eprintln!("{test}: skipped, it makes a role; set ATTENUO_TEST_POSTGRES_THROWAWAY=1");
        return;
    }
    let probe = Target::new(&config);
    copy_every_tenant(
        test,
        Some(crate::row_security::owner_member_role(&probe.dropper)),
    );
}

fn copy_every_tenant(test: &str, role: Option<&str>) {
    let Some((config, _, dir)) = setup(test) else {
        return;
    };
    // The store of the other import tests has rows of the default tenant and of the platform.
    let source = sealed_store_after(dir, |log| {
        history_rows(log, &acme());
    });
    // Connections of two tenants between each other: one as a sign-in left it, one with a newer
    // credential and one that needs a sign-in. SQLite gave numbers after the last of them.
    let default = TenantId::default_tenant();
    let needed = [
        ("state", "'sign_in_needed'"),
        ("credential", "NULL"),
        ("version", "3"),
    ];
    let connected = [
        source.connection(&acme(), 1, 5, &needed),
        source.connection(&default, 2, 3, &[("version", "2")]),
        source.connection(&acme(), 3, 2, &[]),
        "UPDATE sqlite_sequence SET seq = 9 WHERE name = 'user_connections'".into(),
    ];
    let from_path = changed(&source.path, "connected.db", &connected.concat());
    let target = Target::new(&config);
    let mut login = target.config.clone();
    login.session_role = role.map(str::to_owned);
    let kek = Arc::new(Asked::default());
    let (told, asked) = (Arc::new(Mutex::new(Vec::new())), kek.clone());
    let lines = told.clone();
    let options = ImportOptions::default()
        .batch_rows(4)
        .on_notice(move |line| {
            assert!(asked.of.lock().unwrap().is_empty(), "told after a call");
            lines.lock().unwrap().push(line.to_owned());
        });
    let start = Instant::now();
    let report = source
        .import(&from_path, &login, kek.clone(), options)
        .expect("the import");
    let told = told.lock().unwrap();
    assert_eq!(told.len(), 1, "{told:?}");
    assert!(told[0].contains("keys: 4, at most 11 minutes"), "{told:?}");
    // One deadline for all calls: ten minutes, and little more for so few keys.
    let deadlines = kek.deadlines.lock().unwrap();
    assert!(deadlines.iter().all(|d| *d == deadlines[0]));
    let within = deadlines[0] - start;
    assert!((600..660).contains(&within.as_secs()), "{within:?}");
    assert_eq!(
        *kek.of.lock().unwrap(),
        ["acme/dek-1", "acme/ix-1", "default/dek-1", "default/ix-1"]
    );
    let last: Vec<(&str, u64)> = report
        .tables
        .iter()
        .rev()
        .take(3)
        .map(|t| (t.table.as_str(), t.rows))
        .collect();
    let want = [
        ("encryption_forget", 2),
        ("encryption_state", 1),
        ("encryption_keys", 4),
    ];
    assert_eq!(last, want);
    assert_eq!(
        target.text(
            "SELECT string_agg(tenant || ' ' || generation, ',' ORDER BY tenant) \
             FROM encryption_forget"
        ),
        "beta 1,gone 3"
    );
    assert_eq!(target.triggers_off(), 0, "a trigger is off");
    connections_went_over(&target, &report);
    let past_one = target.batch(
        "SELECT set_config('attenuo.tenant', 'other', true); \
         INSERT INTO encryption_forget (tenant, generation) VALUES ('other', 2)",
    );
    let past_one = past_one
        .expect_err("a marker that starts past 1")
        .to_string();
    assert!(past_one.contains("starts at 1"), "{past_one}");

    attenuo_audit::read_as_sealed_build_for_tests(&target.config.schema);
    let fence = lead_for_tests(&login).unwrap();
    let pg = PostgresAudit::open(&login, &fence).unwrap();
    let rows = PostgresLeaseStore::open_for_key_rows(&login, &fence).unwrap();
    let sqlite = SqliteAudit::open(&source.path).unwrap();
    let from = SqliteLeaseStore::open_for_key_rows(&source.path, Default::default()).unwrap();
    assert_eq!(sqlite.encryption_state().unwrap(), EncryptionState::Enabled);
    assert_eq!(pg.encryption_state().unwrap(), EncryptionState::Enabled);
    let names = "SELECT string_agg(key || value, ',' ORDER BY key COLLATE \"C\") FROM budget_meta";
    let copied = target.text(names);
    let c = rusqlite::Connection::open(&source.path).unwrap();
    let names = "SELECT group_concat(key || value) FROM (SELECT * FROM budget_meta ORDER BY key)";
    let stored: String = c.query_row(names, [], |r| r.get(0)).unwrap();
    assert_eq!(copied, stored, "the sealed run-limit keys, as stored");
    assert_eq!(rows.run_limit_keys().sealed_under(), ["dek-1"]);
    let mut history = report.tables.iter().filter(|t| t.table == "key_history");
    assert_eq!(history.next().map(|t| t.rows), Some(9));
    for t in [TenantId::default_tenant(), acme(), TenantId::platform()] {
        let copied = pg.key_history(&t).unwrap();
        assert_eq!(copied, sqlite.key_history(&t).unwrap(), "{t}");
        assert_eq!(copied.len(), 3, "{t}");
    }
    for t in [TenantId::default_tenant(), acme()] {
        let read = |log: &dyn AuditLog, chains: &dyn AuditChainsIn| -> Vec<AuditEntry> {
            if t.is_default() {
                log.range(1, 10_000).unwrap()
            } else {
                chains.chain_range(&t, 1, 10_000).unwrap()
            }
        };
        let copied = read(&pg, &pg);
        assert_eq!(copied, read(&sqlite, &sqlite), "{t}");
        let keys = source.sealing.sealer(&t).keys();
        let sealed: Vec<_> = copied.iter().filter_map(AuditEntry::envelope).collect();
        assert_eq!(sealed.len(), 3, "{t}");
        let of_the_outage: Vec<_> = copied
            .iter()
            .filter(|e| e.is_header_only())
            .map(|e| (e.record.kind, e.record.originating_subject.as_str()))
            .collect();
        let want = [
            (RecordKind::Decision, ""),
            (RecordKind::LeaseRevoke, "urn:attenuo:admin:ops"),
        ];
        assert_eq!(of_the_outage, want, "{t}");
        let about: Vec<_> = copied
            .iter()
            .filter(|e| [KEY_UNREACHABLE_TOOL, KEY_RESTORED_TOOL].contains(&e.record.tool.as_str()))
            .map(|e| e.record.encryption.as_ref().unwrap().key_id.as_str())
            .collect();
        assert_eq!(about, ["dek-1", "dek-1"], "{t}");
        for envelope in sealed {
            keys.dek.open_record(&keys.index, envelope).unwrap();
        }
        assert_eq!(rows.key_rows(&t).unwrap(), from.key_rows(&t).unwrap());
    }
}

/// The connections of the source of [`copy_every_tenant`] are there as they were, with their
/// numbers, and the place they are in is marked, so the first server keeps them. A later sign-in
/// has a higher number than any the source ever gave, and begins at version 1 as before.
fn connections_went_over(target: &Target, report: &ImportReport) {
    let counted = report.tables.iter().find(|t| t.table == "user_connections");
    assert_eq!(counted.expect("in the report").rows, 3);
    let rows =
        "SELECT string_agg(concat_ws(' ', position, tenant, ltrim(id, '0'), state, version, \
                (credential IS NULL)::text), ', ' ORDER BY position) FROM user_connections";
    assert_eq!(
        target.text(rows),
        "2 acme 3 connected 1 false, 3 default 2 connected 2 false, \
         5 acme 1 sign_in_needed 3 true"
    );
    let marked =
        "SELECT (value::jsonb ->> 'table' = 'user_connections'::regclass::oid::text)::text \
                  FROM audit_meta WHERE key = 'user_connections_place'";
    assert_eq!(target.text(marked), "true");
    let insert = |version: &str| {
        let row = insert_sql(&[("version", version)]);
        target.batch(&format!(
            "SELECT set_config('attenuo.tenant', 'acme', true); {row}"
        ))
    };
    insert("1").expect_err("the id of the first is taken");
    let late = insert("2").expect_err("a new one past version 1");
    assert!(late.to_string().contains("at version 1"), "{late}");
    target
        .batch(&format!(
            "SELECT set_config('attenuo.tenant', 'acme', true); {}",
            insert_sql(&[
                ("id", "repeat('a', 32)"),
                ("user_tag", "'t1:' || repeat('a', 32)")
            ])
        ))
        .unwrap();
    let last = "SELECT max(position)::text FROM user_connections WHERE id = repeat('a', 32)";
    assert!(target.text(last).parse::<i64>().unwrap() > 9);
}

/// Sign-ins that are copied without a mark end at the first takeover. So a login that may not read
/// the system identifier imports none: refused before a write, in a dry run too, with the grant it
/// needs. One that may not read the timeline is told what it costs. A source without sign-ins needs
/// neither.
#[test]
fn sign_ins_are_imported_only_with_their_place() {
    let Some((config, _, dir)) = setup("sign_ins_are_imported_only_with_their_place") else {
        return;
    };
    let source = sealed_store(dir);
    let with = source.connection(&acme(), 1, 1, &[]);
    let with = changed(&source.path, "connected.db", &with);
    let told = Arc::new(Mutex::new(Vec::new()));
    let import = |from: &Path, target: &Target, options: ImportOptions| {
        let lines = told.clone();
        told.lock().unwrap().clear();
        let options = options.on_notice(move |line| lines.lock().unwrap().push(line.to_owned()));
        source.import(from, &target.config, Arc::default(), options)
    };
    let about_the_timeline = || {
        let told = told.lock().unwrap();
        told.iter().filter(|l| l.contains("timeline")).count()
    };
    let withheld =
        |cluster, timeline| ImportOptions::default().withhold_place_for_tests(cluster, timeline);
    let target = Target::new(&config);
    let login = target.text("SELECT quote_ident(current_user)");
    for dry in [true, false] {
        let r = import(&with, &target, withheld(true, false).dry_run(dry));
        let why = refused(r, "place_unreadable");
        let grant = format!("pg_control_system() TO {login}, attenuo_runtime");
        assert!(why.contains(&grant), "{why}");
        assert_eq!((target.marker().as_str(), target.rows()), ("none", 0));
    }
    import(&with, &target, withheld(false, true).dry_run(true)).expect("a dry run");
    assert_eq!(about_the_timeline(), 1);
    import(&with, &target, withheld(false, true)).expect("without the timeline");
    assert_eq!(about_the_timeline(), 1);
    let timeline = "SELECT (value::jsonb -> 'timeline')::text FROM audit_meta \
                    WHERE key = 'user_connections_place'";
    assert_eq!(target.text(timeline), "null");

    let other = Target::new(&config);
    import(&source.path, &other, withheld(true, true)).expect("a source without sign-ins");
    assert_eq!(about_the_timeline(), 0);
    let marks = "SELECT count(*) FROM audit_meta WHERE key = 'user_connections_place'";
    assert_eq!(other.int(marks), 0);
}

/// A connection of a user is looked at as every sealed value is, and in every form that the
/// Postgres table asks for, before a write: a key without a row, a clear value or one without its
/// tag, a form that is not the table's, and two rows of one key.
#[test]
fn the_connections_of_users_are_checked_before_a_write() {
    let Some((config, _, dir)) = setup("the_connections_of_users_are_checked_before_a_write")
    else {
        return;
    };
    let source = sealed_store(dir);
    let target = Target::new(&config);
    // Of a file made by hand, whose table holds what SQLite would have refused.
    let try_copy = |sql: &str| {
        let sql = format!("{} {sql}", unconstrained("user_connections"));
        let path = changed(&source.path, "connections.db", &sql);
        let kek = Arc::new(Asked::default());
        let dry = ImportOptions::default().dry_run(true);
        let r = source.import(&path, &target.config, kek.clone(), dry);
        assert_eq!((target.marker().as_str(), target.rows()), ("none", 0));
        // Neither a row nor a number is taken: a sequence does not go back with a transaction.
        let left = "SELECT is_called::text || (SELECT count(*) FROM user_connections) \
                    FROM user_connections_position_seq";
        assert_eq!(target.text(left), "false0");
        assert!(r.is_ok() || kek.of.lock().unwrap().is_empty(), "{r:?}");
        r
    };
    let row = |changes: &[(&str, &str)]| source.connection(&acme(), 1, 1, changes);
    let good = try_copy(&row(&[])).expect("a good one");
    let counted = good.tables.iter().find(|t| t.table == "user_connections");
    assert_eq!(counted.unwrap().rows, 1);
    for (column, value) in [
        ("version", "2"),
        ("updated_at", "'2026-12-10T00:00:00+15:59'"),
    ] {
        try_copy(&row(&[(column, value)])).unwrap_or_else(|e| panic!("{column} {value}: {e}"));
    }

    let of_no_row = row(&[]).replace("dek-1", "dek-9");
    let why = refused(try_copy(&of_no_row), "key_row_missing");
    assert!(why.contains("user_connections.user_info"), "{why}");
    assert!(why.contains("`dek-9` of tenant acme"), "{why}");
    // `acme` has clear rows that are still read, and none of them is here.
    let clear = refused(try_copy(&row(&[("credential", "'a-token'")])), "bad_value");
    assert!(clear.contains("user_connections.credential"), "{clear}");
    assert!(!clear.contains("a-token"), "{clear}");
    for (column, value) in refused_forms() {
        // One past version 1 is a connection that changed.
        if (column, value.as_str()) == ("version", "2") {
            continue;
        }
        let why = refused(try_copy(&row(&[(column, &value)])), "bad_value");
        assert!(why.contains("user_connections"), "{column} {value}: {why}");
    }
    let [long, longer] = [8193, 65537].map(|n| format!("'{}'", "x".repeat(n)));
    for (changes, says) in [
        (vec![("credential", "NULL")], "does not fit its state"),
        (
            vec![("state", "'sign_in_needed'")],
            "does not fit its state",
        ),
        (vec![("state", "'gone'")], "an unknown state"),
        (vec![("version", "0")], "a version below 1"),
        (vec![("provider", "'a b'")], "a provider"),
        (vec![("id", "'A'")], "an id"),
        (
            vec![("created_at", "'2026-02-30T00:00:00Z'")],
            "in created_at",
        ),
        (vec![("updated_at", "'2026-12-10'")], "in updated_at"),
        (vec![("user_info", &long)], "a user_info of more than 8192"),
        (
            vec![("credential", &longer)],
            "a credential of more than 65536",
        ),
    ] {
        let why = refused(try_copy(&row(&changes)), "bad_value");
        assert!(why.contains(says), "{changes:?}: {why}");
        assert!(why.contains("\"acme\""), "{why}");
    }
    let before_the_first = source.connection(&acme(), 1, 0, &[]);
    let why = refused(try_copy(&before_the_first), "bad_value");
    assert!(why.contains("a position below 1"), "{why}");

    // Another one of the user at the provider, of the id, and at the place.
    let first = row(&[]);
    let tag = format!("'t1:{}'", connection_id(1));
    let id = format!("'{}'", connection_id(1));
    for (second, key) in [
        (
            source.connection(&acme(), 2, 2, &[("user_tag", &tag)]),
            "(tenant, user_tag, provider)",
        ),
        (
            source.connection(&acme(), 2, 2, &[("id", &id)]),
            "(tenant, id)",
        ),
        (source.connection(&acme(), 2, 1, &[]), "(tenant, position)"),
    ] {
        let why = refused(try_copy(&format!("{first} {second}")), "bad_value");
        assert!(why.contains(key), "{why}");
        // In two tenants they are two.
        let default = TenantId::default_tenant();
        let theirs = second.replace("'acme'", &format!("'{default}'"));
        let r = try_copy(&format!("{first} {theirs}"));
        assert!(r.is_ok(), "{key}: {r:?}");
    }
}

/// A file with a connection of a user and no row of a key is one with sealed content: without a
/// key service it is refused as such, and with one for the key that is not there.
#[test]
fn a_connection_alone_is_sealed_content() {
    let Some((config, issuer, dir)) = setup("a_connection_alone_is_sealed_content") else {
        return;
    };
    let clear = populated(dir.path(), &issuer, 30, 0);
    let source = sealed_store(tempfile::tempdir().unwrap());
    let target = Target::new(&config);
    let connection = source.connection(&TenantId::default_tenant(), 1, 1, &[]);
    let path = changed(&clear, "alone.db", &connection);
    let import = |options: ImportOptions| {
        let options = options.reading_for_tests(SEALED_READER_VERSION);
        import_sqlite(&path, &target.config, &keys(&issuer), options)
    };
    refused(
        import(ImportOptions::default()),
        "encryption_not_configured",
    );
    let kek = Arc::new(Asked::default());
    let r = import(ImportOptions::default().key_check(kek.clone()));
    let why = refused(r, "key_row_missing");
    assert!(why.contains("user_connections"), "{why}");
    assert!(kek.of.lock().unwrap().is_empty());
    assert_eq!((target.marker().as_str(), target.rows()), ("none", 0));
}

/// A file where turning encryption on began and did not end is refused, before a key is asked
/// for, whichever write came last; and so is one no order of the writes leaves.
#[test]
fn a_store_that_was_not_enabled_to_the_end_is_refused() {
    let test = "a_store_that_was_not_enabled_to_the_end_is_refused";
    let Some((config, _, dir)) = setup(test) else {
        return;
    };
    let k = Keys::new();
    let clear = enabled_store(dir.path(), &k);
    let target = Target::new(&config);
    let from = |path: &Path| {
        let kek = Arc::new(Asked::default());
        let options = ImportOptions::default()
            .reading_for_tests(SEALED_READER_VERSION)
            .chain_keys(ChainKeys::from_dir(&k.dir(dir.path())).unwrap())
            .key_check(kek.clone());
        let r = import_sqlite(path, &target.config, &keys(&k.default), options);
        assert_eq!((target.marker().as_str(), target.rows()), ("none", 0));
        assert!(
            kek.of.lock().unwrap().is_empty(),
            "the key service is asked"
        );
        r
    };
    let gate = "UPDATE audit_meta SET value = '3' WHERE key = 'min_reader_version'";
    let path = changed(&clear, "step.db", gate);
    attenuo_audit::read_as_sealed_build_for_tests(&path.to_string_lossy());
    let log = SqliteAudit::open(&path)
        .unwrap()
        .with_checkpointing(k.default.detached_signer(), 0);
    let turned_on = enable_encryption_record("ops", "file", "kek", record(799).id, now());
    log.append(turned_on.unwrap()).unwrap();
    log.checkpoint_signed(now()).unwrap();
    log.settle_checkpoints().unwrap();
    drop(log);
    checkpoint_wal(&path);
    let unfinished = |path: &Path| {
        let why = refused(from(path), "encryption_unfinished");
        assert!(why.contains("store enable-encryption"), "{why}");
    };
    // The record alone, and then the first keys: the run-limit keys are still clear.
    unfinished(&path);
    let log = SqliteAudit::open(&path).unwrap();
    let rows = SqliteLeaseStore::open(&path).unwrap();
    let of: Arc<dyn ChainKeyRecords> = Arc::new(log);
    let tenants = [TenantId::default_tenant()];
    let sealing = TestRecordSealing::new(&tenants, &rows, Arc::downgrade(&of));
    drop((of, rows));
    checkpoint_wal(&path);
    unfinished(&path);
    // The run-limit keys sealed and no row of a key: nothing could open them, and the file says
    // nowhere else that it is encrypted.
    let lone = changed(&clear, "lone.db", "");
    seal_run_limit_keys(&lone, &sealing.sealer(&tenants[0]).keys().dek);
    checkpoint_wal(&lone);
    let why = refused(from(&lone), "bad_value");
    assert!(why.contains("is not 32 bytes in lower-case hex"), "{why}");
    // A clear key that is none, in a file that has only a forget marker of the encryption.
    let sql = "INSERT INTO encryption_forget (tenant, generation) VALUES ('gone', 1);
               UPDATE budget_meta SET value = 'x' WHERE key = 'user_key'";
    let why = refused(from(&changed(&clear, "no-key.db", sql)), "bad_value");
    assert!(why.contains("\"user_key\" is not 32 bytes"), "{why}");
    // A file with the keys, first below the version of sealed records, then at it with no record
    // of the step.
    let sql = "INSERT INTO encryption_forget (tenant, generation) VALUES ('gone', 1)";
    let marked = changed(&clear, "marked.db", sql);
    let c = rusqlite::Connection::open(&marked).unwrap();
    c.execute("ATTACH ?1 AS step", [path.to_str().unwrap()])
        .unwrap();
    c.execute_batch("INSERT INTO encryption_keys SELECT * FROM step.encryption_keys")
        .unwrap();
    drop(c);
    checkpoint_wal(&marked);
    let why = refused(from(&marked), "bad_value");
    assert!(why.contains("min_reader_version is not 3"), "{why}");
    rusqlite::Connection::open(&marked)
        .unwrap()
        .execute_batch(gate)
        .unwrap();
    checkpoint_wal(&marked);
    let why = refused(from(&marked), "bad_value");
    let no_record = "has no record that encryption was turned on";
    assert!(why.contains(no_record), "{why}");
    // The last write ends the step, and this check passes. No record of a key is in
    // the chain here, so the import has a reason of its own.
    seal_run_limit_keys(&path, &sealing.sealer(&tenants[0]).keys().dek);
    checkpoint_wal(&path);
    let why = refused(from(&path), "key_record_missing");
    assert!(why.contains("run-limit key"), "{why}");
}

/// What is wrong with a tenant's keys is refused with the tenant's name, before a write.
#[test]
fn a_tenants_keys_are_checked_against_its_own_chain() {
    let Some((config, _, dir)) = setup("a_tenants_keys_are_checked_against_its_own_chain") else {
        return;
    };
    let source = sealed_store(dir);
    let target = Target::new(&config);
    let good = || Arc::new(Asked::default());
    let try_copy = |sql: &str, code: &str| -> String {
        let path = changed(&source.path, "changed.db", sql);
        let kek = good();
        let r = source.import(&path, &target.config, kek.clone(), ImportOptions::default());
        let why = refused(r, code);
        assert_eq!((target.marker().as_str(), target.rows()), ("none", 0));
        // A file refused for what it holds costs the key service nothing.
        assert!(kek.of.lock().unwrap().is_empty(), "{why}");
        why
    };
    // The rows of `acme` are gone, and the default tenant's, under the same ids, are there.
    let why = try_copy(
        "DELETE FROM encryption_keys WHERE tenant = 'acme' AND purpose = 'dek'",
        "key_row_missing",
    );
    assert!(why.contains("audit chain of tenant acme"), "{why}");
    assert!(why.contains("a record of the data key `dek-1`"), "{why}");
    // The default tenant's rows stand in for them: each is a key of its id, and not of its chain.
    let why = try_copy(
        "DELETE FROM encryption_keys WHERE tenant = 'acme'; \
         CREATE TEMP TABLE k AS SELECT * FROM encryption_keys; UPDATE k SET tenant = 'acme'; \
         INSERT INTO encryption_keys SELECT * FROM k",
        "key_commitment_mismatch",
    );
    assert!(why.contains("of tenant acme"), "{why}");
    // Files made by hand, whose tables hold what SQLite would have refused.
    let loose = |table: &str, then: &str| format!("{} {then}", unconstrained(table));
    for (table, then, says) in [
        (
            "encryption_forget",
            "UPDATE encryption_forget SET generation = 0",
            "a generation below 1",
        ),
        (
            "encryption_state",
            "UPDATE encryption_state SET values_sealed_at = 'today'",
            "values_sealed_at",
        ),
        (
            "encryption_keys",
            "INSERT INTO encryption_keys SELECT * FROM encryption_keys WHERE purpose = 'dek'",
            "encryption_keys",
        ),
        (
            "encryption_keys",
            "UPDATE encryption_keys SET state = 'destroyed'",
            "encryption_keys",
        ),
    ] {
        let why = try_copy(&loose(table, then), "bad_value");
        assert!(why.contains(table) && why.contains(says), "{why}");
    }
    // Key records that no row, or not the first record of the key, agrees with. Each is a clear
    // record of the chain, and what it names is under no sealed record.
    let try_record = |change: &dyn Fn(&mut EncryptionInfo), code: &str| -> String {
        let at = time::OffsetDateTime::now_utc();
        let path = changed(&source.path, "recorded.db", "");
        attenuo_audit::read_as_sealed_build_for_tests(&path.to_string_lossy());
        let log = SqliteAudit::open(&path).unwrap();
        let [first, _] = source.sealing.sealer(&acme()).key_records(at);
        let mut info = first.encryption.unwrap();
        change(&mut info);
        let subject = &first.originating_subject;
        let record = key_record(&first.tool, info, subject, uuid::Uuid::new_v4(), at);
        log.append_key_record(&acme(), record).unwrap();
        drop(log);
        let r = source.import(&path, &target.config, good(), ImportOptions::default());
        let why = refused(r, code);
        assert_eq!((target.marker().as_str(), target.rows()), ("none", 0));
        why
    };
    let why = try_record(&|i| i.key_id = "ix-9".into(), "key_row_missing");
    assert!(why.contains("index key `ix-9`"), "{why}");
    assert!(why.contains("tenant acme has a record"), "{why}");
    let why = try_record(&|i| i.commitment = "0".repeat(64), "key_record_mismatch");
    assert!(why.contains("`ix-1` of tenant acme has two"), "{why}");
    let refusing = Asked {
        refuse: Some("acme/ix-1"),
        ..Asked::default()
    };
    let r = source.import(
        &source.path,
        &target.config,
        Arc::new(refusing),
        ImportOptions::default(),
    );
    let why = refused(r, "key_not_unwrapped");
    assert!(why.contains("index key `ix-1` of tenant acme"), "{why}");
    assert!(why.contains("(`key_disabled`)"), "{why}");
    assert_eq!(target.marker(), "none");
}

/// The sealed values of a tenant other than the default are looked at, under its own keys and
/// its own `values_sealed_at`; and arguments that a caller made look like an envelope, beside a
/// call hash in the clear, are content that names no key.
#[test]
fn the_values_of_every_tenant_are_looked_at() {
    let Some((config, _, dir)) = setup("the_values_of_every_tenant_are_looked_at") else {
        return;
    };
    let source = sealed_store(dir);
    let target = Target::new(&config);
    let row_key = [KeyPart::Text("lease-a")];
    let cell = Cell {
        tenant: "acme",
        table: "hop_limits",
        column: "limits",
        row_key: &row_key,
    };
    let keys = source.sealing.sealer(&acme()).keys();
    let envelope = keys.dek.seal_value(&cell, b"[]").unwrap().to_json();
    let of_no_row = envelope.replace("dek-1", "dek-9");
    assert_ne!(envelope, of_no_row);
    let try_copy = |sql: &str| {
        let path = changed(&source.path, "values.db", sql);
        let kek = Arc::new(Asked::default());
        let dry = ImportOptions::default().dry_run(true);
        let r = source.import(&path, &target.config, kek, dry);
        assert_eq!((target.marker().as_str(), target.rows()), ("none", 0));
        r
    };
    let limits = |text: &str| {
        format!(
            "INSERT INTO hop_limits (lease, limits, tenant) VALUES ('lease-a', '{text}', 'acme');"
        )
    };
    try_copy(&limits(&envelope)).expect("a value under a key of its tenant");
    let why = refused(try_copy(&limits(&of_no_row)), "key_row_missing");
    assert!(why.contains("hop_limits.limits"), "{why}");
    assert!(why.contains("`dek-9` of tenant acme"), "{why}");
    try_copy(&limits("[]")).expect("clear rows are still read");
    let all_sealed = "UPDATE encryption_state SET values_sealed_at = '2026-01-01T00:00:00Z' \
                      WHERE tenant = 'acme';";
    let why = refused(
        try_copy(&format!("{all_sealed} {}", limits("[]"))),
        "bad_value",
    );
    assert!(
        why.contains("hop_limits") && why.contains("\"acme\""),
        "{why}"
    );
    assert!(
        why.contains("a clear value where every value is sealed"),
        "{why}"
    );
    try_copy(&format!("{all_sealed} {}", limits(&envelope))).expect("every value is sealed");

    let arguments = format!("UPDATE approvals SET arguments = '{of_no_row}'");
    let report = try_copy(&arguments).expect("a caller's arguments");
    let approvals = report.tables.iter().find(|t| t.table == "approvals");
    assert!(approvals.unwrap().rows > 0, "there is an approval");
    let tag = format!("t1:{}", "0".repeat(32));
    let why = refused(
        try_copy(&format!("{arguments}, call_hash = '{tag}'")),
        "key_row_missing",
    );
    assert!(why.contains("approvals.arguments"), "{why}");
}

/// A server finds no key at all in a chain with a clear admin entry that has a key record's tool
/// and is no key record, so a store with such a chain is refused.
#[test]
fn an_entry_that_only_looks_like_a_key_record_is_refused() {
    let test = "an_entry_that_only_looks_like_a_key_record_is_refused";
    let Some((config, _, dir)) = setup(test) else {
        return;
    };
    let source = sealed_store_after(dir, |log| {
        let mut r = record(700);
        r.kind = RecordKind::Admin;
        r.decision = Decision::Allow;
        r.tool = DEK_CREATED_TOOL.into();
        r.chain_id = None;
        let plain = ChainOptions {
            slack: false,
            synced: false,
        };
        log.chain_append(&acme(), r, plain).unwrap();
    });
    let rows = SqliteAudit::open(&source.path).unwrap();
    let server = ChainKeyRecords::key_records(&rows, &acme(), DEK_CREATED_TOOL);
    assert!(server.is_err(), "a server finds its keys");
    drop(rows);
    let target = Target::new(&config);
    let kek = Arc::new(Asked::default());
    let r = source.import(
        &source.path,
        &target.config,
        kek.clone(),
        ImportOptions::default(),
    );
    let why = refused(r, "bad_value");
    assert!(why.contains("the audit chain of tenant acme"), "{why}");
    assert!(why.contains("is no key record"), "{why}");
    assert_eq!((target.marker().as_str(), target.rows()), ("none", 0));
    assert!(kek.of.lock().unwrap().is_empty());
}

/// A name of a key without a row ends the import where it is met, and not after the rest was
/// read: here before the values, one of which is broken. So nothing is gathered for keys that do
/// not exist, however many the file names.
#[test]
fn a_key_without_a_row_is_refused_where_it_is_met() {
    let test = "a_key_without_a_row_is_refused_where_it_is_met";
    let Some((config, _, dir)) = setup(test) else {
        return;
    };
    let source = sealed_store(dir);
    let target = Target::new(&config);
    let broken = "INSERT INTO hop_limits (lease, limits, tenant) \
                  VALUES ('lease-a', '{\"ct\":\"AAAA', 'acme');";
    let import = |sql: &str, code: &str| {
        let path = changed(&source.path, "unknown.db", &format!("{broken} {sql}"));
        let kek = Arc::new(Asked::default());
        let r = source.import(&path, &target.config, kek, ImportOptions::default());
        refused(r, code)
    };
    let why = import("", "bad_value");
    assert!(why.contains("hop_limits"), "{why}");
    for purpose in ["dek", "index"] {
        let sql = format!("DELETE FROM encryption_keys WHERE purpose = '{purpose}'");
        import(&sql, "key_row_missing");
    }
}

/// Each table of the keys is digested on both sides: a row another connection commits into it
/// during the copy is `copy_differs`, and nothing of the copy is kept.
#[test]
fn a_row_more_in_a_table_of_the_keys_fails_the_copy() {
    let Some((config, _, dir)) = setup("a_row_more_in_a_table_of_the_keys_fails_the_copy") else {
        return;
    };
    let source = sealed_store(dir);
    let target = Arc::new(Target::new(&config));
    let connection = insert_sql(&[("tenant", "'planted'")]);
    let connection = connection.replace("INSERT INTO user_connections ", "");
    for (table, row) in [
        ("user_connections", connection.as_str()),
        (
            "encryption_keys",
            "(tenant, dek_id, purpose, kek_backend, kek_ref, kek_version, wrapped, commitment, \
             state, created_at) VALUES ('planted', 'd', 'dek', 'file', 'r', 1, '\\x00', \
             repeat('0', 64), 'active', '2026-01-01T00:00:00Z')",
        ),
        ("encryption_state", "(tenant) VALUES ('planted')"),
        (
            "encryption_forget",
            "(tenant, generation) VALUES ('planted', 1)",
        ),
    ] {
        let t = Arc::clone(&target);
        let sql = format!(
            "SELECT set_config('attenuo.tenant', 'planted', true); INSERT INTO {table} {row}"
        );
        // The trigger of `encryption_forget` was off for a moment, so the copy holds that
        // table until it ends: its row is planted before the copy reaches it.
        let at = if table == "encryption_forget" {
            ImportStep::BudgetKeys
        } else {
            ImportStep::LeaseTables
        };
        let options = ImportOptions::default().on_step(move |step, _| {
            if step == at {
                t.batch(&sql).map_err(|e| e.to_string())?;
            }
            Ok(())
        });
        let err = source
            .import(
                &source.path,
                &target.config,
                Arc::new(Asked::default()),
                options,
            )
            .unwrap_err();
        assert!(matches!(err, ImportError::Unfinished(_)), "{err:?}");
        assert_eq!(err.code(), Some("copy_differs"), "{err}");
        assert!(err.to_string().contains(table), "{err}");
        assert_eq!((target.marker().as_str(), target.rows()), ("pending", 0));
        // The planted row is the other connection's: it is taken away by hand.
        target
            .batch(&format!(
                "ALTER TABLE {table} DISABLE TRIGGER USER; \
                 SELECT set_config('attenuo.tenant', 'planted', true); DELETE FROM {table}; \
                 ALTER TABLE {table} ENABLE TRIGGER USER"
            ))
            .unwrap();
    }
    source
        .import(
            &source.path,
            &target.config,
            Arc::new(Asked::default()),
            ImportOptions::default(),
        )
        .expect("a run again finishes");
    assert_eq!(target.marker(), "done");
}

/// A store without keys is copied by a build that reads sealed records as by one that does
/// not: the same report, but for the time it took, and no word of the tables of the keys.
#[test]
fn a_store_without_keys_is_copied_as_before() {
    let Some((config, issuer, dir)) = setup("a_store_without_keys_is_copied_as_before") else {
        return;
    };
    let path = populated(dir.path(), &issuer, 40, 20);
    let copy = |options: ImportOptions| {
        let target = Target::new(&config);
        let options = options.on_notice(|line| panic!("told: {line}"));
        let report = import_sqlite(&path, &target.config, &keys(&issuer), options).unwrap();
        let mut report = serde_json::to_value(&report).unwrap();
        report["schema"] = "".into();
        report["copy_millis"] = 0.into();
        report["leases"]["expire_within_estimate"] = 0.into();
        let marker = target.text(
            "SELECT value::json ->> 'tables_sha256' FROM audit_meta \
             WHERE key = 'import_from_sqlite'",
        );
        assert_eq!(
            target.text("SELECT value FROM audit_meta WHERE key = 'min_reader_version'"),
            "1"
        );
        (report, marker)
    };
    let shipped = copy(ImportOptions::default());
    let sealed = copy(ImportOptions::default().reading_for_tests(SEALED_READER_VERSION));
    assert_eq!(shipped, sealed);
    // Sorted: the order in the report is that of the build's `serde_json`.
    let mut members: Vec<&String> = shipped.0.as_object().unwrap().keys().collect();
    members.sort();
    assert_eq!(
        members,
        [
            "bytes_copied",
            "chains",
            "copy_millis",
            "dpop_max_iat",
            "dry_run",
            "head",
            "import_markers",
            "leases",
            "markers",
            "not_copied",
            "pruned_through",
            "schema",
            "schema_version",
            "source",
            "source_bytes",
            "tables",
            "tenancy",
            "verify"
        ]
    );
    let text = shipped.0.to_string();
    assert!(!text.contains("encryption"), "{text}");
}
