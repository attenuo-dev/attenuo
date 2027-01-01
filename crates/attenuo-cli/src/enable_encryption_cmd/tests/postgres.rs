//! The command on a Postgres schema. Needs `ATTENUO_TEST_POSTGRES_URL` (and `PGPASSWORD`), as
//! `tests/store.rs`; without it each test says why and passes, unless
//! `ATTENUO_REQUIRE_POSTGRES=1`.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use attenuo_audit::postgres::lead_for_tests;
use attenuo_audit::{Fence, PostgresAudit, PostgresLeaseStore};
use attenuo_server::encryption::offline;

use super::*;
use crate::enable_cmd::tests::postgres::{named, stopped, stopped_of_an_owner, Owner, Schema};

const CHECKS: [&str; 15] = [
    "encryption_section",
    "tenancy_config",
    "console_scim_config",
    "not_owner",
    "in_use",
    "schema_not_current",
    "import_pending",
    "tenancy",
    "console_accounts",
    "run_limit_keys",
    "pending_records",
    "prune_unfinished",
    "chain_broken",
    "key_service",
    "other_key",
];

/// A schema whose node stepped down, with 3 records and run limits in use, and a key.
pub(crate) struct Db {
    pub(crate) keys: Keys,
    pub(crate) s: Schema,
}

impl Db {
    pub(crate) fn new(test: &str) -> Option<Self> {
        Some(Self::in_use(stopped(test, 3, false)?))
    }

    /// The same in a schema of a login that only owns it.
    pub(crate) fn of_an_owner(test: &str) -> Option<(Owner, Self)> {
        let (owner, s) = stopped_of_an_owner(test, 3)?;
        Some((owner, Self::in_use(s)))
    }

    fn in_use(s: Schema) -> Self {
        let mut lease =
            attenuo_audit::LeaderLease::new(&s.config, attenuo_audit::LeaderConfig::new("n1"))
                .unwrap();
        lease.try_take_over().unwrap();
        count_two(&PostgresLeaseStore::open(&s.config, &lease.fence()).unwrap());
        lease.step_down().unwrap();
        attenuo_audit::read_as_sealed_build_for_tests(&s.config.schema);
        let keys = Keys::new();
        Self { keys, s }
    }

    pub(crate) fn try_run(&self, more: &[&str]) -> Result<Answer> {
        answer(&self.keys.args(&connect(&self.s), more), NOW)
    }

    #[track_caller]
    pub(crate) fn run(&self, more: &[&str]) -> Answer {
        self.try_run(more).unwrap_or_else(|e| panic!("{e:#}"))
    }

    pub(crate) fn text(&self, sql: &str) -> String {
        let handle = self.s.handle.as_ref().unwrap();
        handle
            .with_raw_tx(|tx| {
                tx.batch("SET LOCAL attenuo.scope = 'platform'")?;
                tx.value_text(&format!("SELECT COALESCE(({sql})::text, '')"))
            })
            .unwrap()
    }

    /// All that the command may write, as text.
    fn all(&self) -> String {
        let rows = |table: &str, order: &str| {
            self.text(&format!(
                "SELECT string_agg(t::text, ';' ORDER BY {order}) FROM {table} t"
            ))
        };
        [
            rows("audit_meta", "key"),
            rows("audit", "seq"),
            rows("budget_meta", "key"),
            rows("encryption_keys", "dek_id"),
            rows("cluster_epoch", "epoch"),
        ]
        .join("|")
    }

    pub(crate) fn tools(&self) -> String {
        self.text("SELECT string_agg(tool, ',' ORDER BY seq) FROM audit WHERE seq > 3")
    }

    /// Fail every write of a row into `table` that is not `ok`, until [`Self::go`].
    pub(crate) fn stop(&self, table: &str, ok: &str) {
        self.s.sql(&format!(
            "ALTER TABLE {{schema}}.{table} ADD CONSTRAINT stopped_here CHECK ({ok}) NOT VALID"
        ));
    }

    pub(crate) fn go(&self, table: &str) {
        self.s.sql(&format!(
            "ALTER TABLE {{schema}}.{table} DROP CONSTRAINT stopped_here"
        ));
    }

    /// A node with the key takes the lease and goes on.
    pub(crate) fn a_server_goes_on(&self) {
        self.goes_on(|section| open_key(section).unwrap());
    }

    /// The same with the key service `kek`.
    pub(crate) fn a_server_with_goes_on(&self, kek: Arc<dyn KeyWrapper>) {
        self.goes_on(|_| kek);
    }

    fn goes_on(&self, open: impl FnOnce(&EncryptionSection) -> Arc<dyn KeyWrapper>) {
        let config = &self.s.config;
        let fence = lead_for_tests(config).unwrap();
        let log = Arc::new(PostgresAudit::open(config, &fence).unwrap());
        assert_eq!(log.encryption_state().unwrap(), EncryptionState::Enabled);
        let rows = PostgresLeaseStore::open_for_key_rows(config, &fence).unwrap();
        let epoch = fence.held_epoch().unwrap();
        let rings = self
            .keys
            .ring_with(log.clone(), Arc::new(rows), epoch, open);
        log.set_record_sealing(rings.clone()).unwrap();
        counts_go_on(&PostgresLeaseStore::open_sealed(config, &fence, rings).unwrap());
        let added = log.append(record(9)).unwrap();
        assert!(added.is_sealed(), "{added:?}");
        assert!(log.verify_chain().unwrap().ok);
        assert_eq!(tools(&*log)[3..6], STEP);
        let shows = format!(
            "SELECT string_agg(seq::text, ',' ORDER BY seq) FROM audit \
             WHERE record_json LIKE '%{USER}%'"
        );
        assert_eq!(self.text(&shows), "1,2,3");
    }
}

/// The connection flags of `s`, without its operator.
pub(crate) fn connect(s: &Schema) -> Vec<&str> {
    let n = s.argv.len() - 2;
    s.argv[..n].iter().map(String::as_str).collect()
}

/// A dry run, a real run and a second run on a schema: each report, and its rows. A node given
/// the key goes on from there.
#[test]
fn a_schema_is_checked_encrypted_once_and_reported() {
    let Some(db) = Db::new("a_schema_is_checked_encrypted_once_and_reported") else {
        return;
    };
    let before = db.all();
    let dry = db.run(DRY);
    report_shape(&dry, "not_enabled", false);
    assert_eq!(codes(&dry, "checks_passed"), CHECKS);
    let schema = json!({"kind": "postgres", "schema": db.s.config.schema});
    assert_eq!(dry.json["store"], schema);
    refusal(&db.run(&[]), "not_acknowledged");
    assert_eq!(db.all(), before, "a dry run writes nothing");

    let real = db.run(REAL);
    report_shape(&real, "enabled", true);
    assert_eq!(codes(&real, "checks_passed"), CHECKS);
    let steps = real.json["next_steps"].as_array().unwrap();
    let vacuum = format!(
        "run `VACUUM (FULL, VERBOSE, ANALYZE) \"{}\".budget_meta` in the database as the owner ",
        db.s.config.schema
    );
    let order = [
        vacuum.as_str(),
        "the write-ahead log, its archive and ",
        "keep a copy of the key file",
        "have the [encryption] section in the config of every server",
        "start one node, wait until it leads",
        "what was stored before stays readable without the key",
    ];
    assert_eq!(steps.len(), order.len(), "{steps:#?}");
    for (step, part) in steps.iter().zip(order) {
        assert!(step.as_str().unwrap().starts_with(part), "{steps:#?}");
    }
    no_code_is_told(&dry);
    no_code_is_told(&real);
    let left = "SELECT string_agg(purpose || ' ' || state, ',' ORDER BY purpose) \
                FROM encryption_keys";
    assert_eq!(db.text(left), "dek retired,index active");
    // The keys were made at the epoch the command led at.
    let at = "SELECT string_agg(DISTINCT record_json::json->'encryption'->>'epoch', ',') \
              FROM audit WHERE seq > 4";
    let epoch = db.text("SELECT epoch FROM cluster_epoch");
    assert!(epoch != "0" && db.text(at) == epoch, "{epoch}");
    let enabled = db.all();
    for more in [REAL, DRY] {
        let again = db.run(more);
        report_shape(&again, "enabled", false);
        assert_eq!(codes(&again, "checks_passed"), ["not_owner", "in_use"]);
        assert!(text(&again).contains(&vacuum));
    }
    assert_eq!(db.all(), enabled);
    db.a_server_goes_on();
}

#[test]
fn an_export_of_a_schema_just_encrypted_verifies() {
    let Some(db) = Db::new("an_export_of_a_schema_just_encrypted_verifies") else {
        return;
    };
    db.run(REAL);
    let config = &db.s.config;
    let fence = lead_for_tests(config).unwrap();
    let log = PostgresAudit::open(config, &fence).unwrap();
    let log = Arc::new(log.with_checkpointing(shared_signer(), 0));
    let rows = PostgresLeaseStore::open_for_key_rows(config, &fence).unwrap();
    let epoch = fence.held_epoch().unwrap();
    let rings = db.keys.ring(log.clone(), Arc::new(rows), epoch);
    log.set_record_sealing(rings).unwrap();
    the_export_verifies(&export(&*log));
}

/// A run stopped at each of its writes, and the next one, which finishes it.
#[test]
fn a_run_on_a_schema_that_stopped_anywhere_is_finished_by_the_next() {
    let test = "a_run_on_a_schema_that_stopped_anywhere_is_finished_by_the_next";
    for (table, ok) in [
        ("encryption_keys", "purpose <> 'index'"),
        ("audit", "tool <> 'encryption.index_key_created'"),
        ("encryption_keys", "purpose <> 'dek'"),
        ("audit", "tool <> 'encryption.dek_created'"),
        ("budget_meta", "key <> 'user_key' OR length(value) = 64"),
    ] {
        let Some(db) = Db::new(test) else { return };
        db.stop(table, ok);
        let e = format!("{:#}", db.try_run(REAL).unwrap_err());
        assert!(
            e.starts_with("turning encryption on for the schema "),
            "{ok}: {e}"
        );
        assert!(
            e.contains("no server starts on the store until this command"),
            "{ok}: {e}"
        );
        assert!(e.contains("stopped_here"), "{ok}: {e}");
        let clear = "SELECT count(*) FROM budget_meta WHERE length(value) = 64";
        assert_eq!(db.text(clear), "3", "{ok}");
        db.go(table);
        report_shape(&db.run(DRY), "unfinished", false);
        report_shape(&db.run(REAL), "enabled", true);
        let tools = db.tools();
        assert_eq!(tools.matches(STEP[0]).count(), 1, "{ok}: {tools}");
        assert!(tools.ends_with(STEP[2]), "{ok}: {tools}");
        db.a_server_goes_on();
    }
}

/// A schema that the store's own handles refuse is refused before the first write.
#[test]
fn a_schema_that_does_not_open_is_left_as_it_was() {
    let Some(db) = Db::new("a_schema_that_does_not_open_is_left_as_it_was") else {
        return;
    };
    db.s.sql(
        "CREATE FUNCTION {schema}.other() RETURNS trigger LANGUAGE plpgsql AS \
         $$ BEGIN RETURN NEW; END $$; \
         CREATE TRIGGER other BEFORE INSERT ON {schema}.encryption_keys \
         FOR EACH ROW EXECUTE FUNCTION {schema}.other()",
    );
    let e = format!("{:#}", db.try_run(REAL).unwrap_err());
    assert!(e.contains("triggers this build did not make"), "{e}");
    assert!(!e.contains("it began"), "{e}");
    assert_eq!(db.tools(), "");
    db.s.sql("DROP TRIGGER other ON {schema}.encryption_keys");
    report_shape(&db.run(DRY), "not_enabled", false);
}

/// The second run with another key file is refused, and with the first one finishes.
#[test]
fn a_second_run_on_a_schema_needs_the_key_of_the_first() {
    let Some(db) = Db::new("a_second_run_on_a_schema_needs_the_key_of_the_first") else {
        return;
    };
    let key = std::fs::read_to_string(db.keys.key()).unwrap();
    db.stop("budget_meta", "length(value) = 64");
    let e = format!("{:#}", db.try_run(REAL).unwrap_err());
    assert!(e.contains("stopped_here"), "{e}");
    db.go("budget_meta");
    db.keys.new_key();
    let left = db.all();
    for more in [DRY, REAL] {
        refusal(&db.run(more), "other_key");
    }
    assert_eq!(db.all(), left);
    write_key(&db.keys.key(), &key);
    db.run(REAL);
    db.a_server_goes_on();
}

/// Each refusal of the checks on a schema: exit status 2, its code, nothing written.
#[test]
fn a_schema_the_checks_refuse_to_encrypt_is_left_as_it_was() {
    let test = "a_schema_the_checks_refuse_to_encrypt_is_left_as_it_was";
    let Some(none) = named(test) else { return };
    let keys = Keys::new();
    for more in [DRY, REAL] {
        let a = answer(&keys.args(&connect(&none), more), NOW).unwrap();
        refusal(&a, "schema_not_current");
    }
    let cases = [
        (
            "import_pending",
            "INSERT INTO {schema}.audit_meta (key, value) VALUES ('import_from_sqlite', 'x')",
        ),
        (
            "tenancy",
            "INSERT INTO {schema}.audit_meta (key, value) VALUES ('tenancy', 'x')",
        ),
        (
            "pending_records",
            "INSERT INTO {schema}.audit_pending (record_id, record_json, slack, created_at) \
             VALUES ('x', '{}', false, 'now')",
        ),
        (
            "run_limit_keys",
            "UPDATE {schema}.budget_meta SET value = 'x' WHERE key = 'span_key'",
        ),
        (
            "chain_broken",
            "UPDATE {schema}.audit SET prev_hash = entry_hash WHERE seq = 2",
        ),
    ];
    for (code, sql) in cases {
        let db = Db::new(test).unwrap();
        db.s.sql(&format!(
            "SET attenuo.tenant = 'default'; SET session_replication_role = replica; {sql}; \
             RESET session_replication_role; RESET attenuo.tenant"
        ));
        let before = db.all();
        for more in [DRY, REAL] {
            let a = db.run(more);
            refusal(&a, code);
            assert_eq!(codes(&a, "checks_refused"), [code]);
        }
        assert_eq!(db.all(), before, "{code}");
    }
    let db = Db::new(test).unwrap();
    let _leads = lead_for_tests(&db.s.config).unwrap();
    let before = db.all();
    for more in [DRY, REAL] {
        refusal(&db.run(more), "in_use");
    }
    assert_eq!(db.all(), before);
}

/// The keys of the run limits put back in the clear in a schema where a server ran are refused.
#[test]
fn clear_run_limit_keys_in_an_encrypted_schema_are_refused() {
    let test = "clear_run_limit_keys_in_an_encrypted_schema_are_refused";
    let Some(db) = Db::new(test) else { return };
    let clear = "SELECT string_agg('UPDATE {schema}.budget_meta SET value = ''' || value || \
                 ''' WHERE key = ''' || key || ''';', ' ') FROM budget_meta";
    let put_back = db.text(clear);
    db.run(REAL);
    db.a_server_goes_on();
    // The server that ran stops, and gives up its lease.
    db.s.sql("UPDATE {schema}.cluster_lease SET lease_until = '-infinity'");
    db.s.sql(&put_back);
    let left = db.all();
    for more in [DRY, REAL] {
        let e = format!("{:#}", db.try_run(more).unwrap_err());
        assert!(e.contains("changed outside attenuo"), "{e}");
        assert!(e.contains("run limits are in the clear"), "{e}");
    }
    assert_eq!(db.all(), left);
}

/// A node that takes the lease after the checks is a refusal with its code, before any write.
#[test]
fn a_node_that_leads_after_the_checks_refuses_the_step() {
    let Some(db) = Db::new("a_node_that_leads_after_the_checks_refuses_the_step") else {
        return;
    };
    let store = db.keys.args(&connect(&db.s), REAL).store.store().unwrap();
    let step = Step::begin(&store, offline::Command::EnableEncryption).unwrap();
    let _leads = lead_for_tests(&db.s.config).unwrap();
    let config = Config::load_with_env(&db.keys.config(), Vec::<(String, String)>::new());
    let section = config.unwrap().0.encryption.unwrap();
    let key = open_key(&section).unwrap();
    let (backend, key_ref) = (key.backend(), key.key_ref());
    let id = uuid::Uuid::new_v4();
    let record = enable_encryption_record("ops", backend, key_ref, id, NOW).unwrap();
    match super::super::write(&step, &section, &key, record) {
        Err(EnableCommandError::Refused { code, .. }) => assert_eq!(code, "in_use"),
        other => panic!("{other:?}"),
    }
    assert_eq!(db.tools(), "");
}

/// A commit whose answer was not had is exit status 4, and the next run finishes the step.
#[test]
fn a_commit_not_confirmed_is_run_again() {
    let Some(db) = Db::new("a_commit_not_confirmed_is_run_again") else {
        return;
    };
    // A deferred constraint is checked at the commit, after every statement passed.
    db.s.sql(
        "CREATE TABLE {schema}.known (tool TEXT PRIMARY KEY); \
         ALTER TABLE {schema}.audit ADD CONSTRAINT late FOREIGN KEY (tool) \
         REFERENCES {schema}.known DEFERRABLE INITIALLY DEFERRED NOT VALID",
    );
    let a = db.run(REAL);
    assert_eq!(a.outcome, Outcome::Exit(4), "{a:?}");
    assert!(text(&a).contains("run this command again"), "{a:?}");
    db.s.sql("ALTER TABLE {schema}.audit DROP CONSTRAINT late; DROP TABLE {schema}.known");
    report_shape(&db.run(REAL), "enabled", true);
    db.a_server_goes_on();
}

/// A database that does not answer is exit status 1, and names the schema.
#[test]
fn a_database_that_does_not_answer_is_an_error() {
    let url = [
        "--url",
        "postgres://attenuo@127.0.0.1:1/none",
        "--schema",
        "s1",
    ];
    let e = answer(&Keys::new().args(&url, DRY), NOW).unwrap_err();
    let e = format!("{e:#}");
    assert!(
        e.starts_with("turning encryption on for the schema s1: "),
        "{e}"
    );
}

/// The statement names the schema as an identifier, so it is that schema's table whatever the
/// name has in it.
#[test]
fn the_vacuum_names_one_table_whatever_the_schema_is_called() {
    let Some(s) = stopped("the_vacuum_names_one_table", 0, false) else {
        return;
    };
    let own = &s.config.schema;
    for (schema, quoted) in [
        (format!("{own}Order"), format!("\"{own}Order\"")),
        (format!("{own}a.b"), format!("\"{own}a.b\"")),
        (format!("{own}a\"b"), format!("\"{own}a\"\"b\"")),
    ] {
        let _dropped = Extra(&s, quoted.clone());
        s.sql(&format!(
            "CREATE SCHEMA {quoted}; CREATE TABLE {quoted}.budget_meta (a int)"
        ));
        assert_eq!(
            vacuum_of(&schema),
            format!("VACUUM (FULL, VERBOSE, ANALYZE) {quoted}.budget_meta")
        );
        s.sql(&vacuum_of(&schema));
    }
}

/// A schema beside that of a test, dropped with it.
struct Extra<'a>(&'a Schema, String);

impl Drop for Extra<'_> {
    fn drop(&mut self) {
        if let Some(h) = &self.0.handle {
            let _ = h.execute_batch(&format!("DROP SCHEMA IF EXISTS {} CASCADE", self.1));
        }
    }
}

/// Set when it is dropped, so that a thread that waits for it ends with a test that fails too.
struct Done<'a>(&'a AtomicBool);

impl Drop for Done<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// Right after the step the file of `budget_meta` still holds the old rows, with the keys of the
/// run limits in the clear, and so do the statistics on it once someone ran `ANALYZE`. The report
/// says which statement takes them away. It does so for a login with no other right, while tables
/// that are not attenuo's are dropped beside it, and with more old rows in the file than the live
/// ones can lie on, as after an import that was rolled back.
#[test]
fn the_vacuum_of_the_report_takes_the_clear_keys_away() {
    let test = "the_vacuum_of_the_report_takes_the_clear_keys_away";
    let Some((owner, db)) = Db::of_an_owner(test) else {
        return;
    };
    let clear = db.text("SELECT string_agg(value, ',') FROM budget_meta");
    let clear: Vec<&str> = clear.split(',').collect();
    assert_eq!(clear.len(), 3);
    for _ in 0..3 {
        db.s.sql("BEGIN; UPDATE {schema}.budget_meta SET value = value; ROLLBACK");
    }
    db.s.sql("ANALYZE {schema}.budget_meta");
    let admin = owner.admin.handle.as_ref().unwrap();
    let in_text = |sql: &str| {
        let text = admin.with_raw_tx(|tx| tx.value_text(sql)).unwrap();
        clear.iter().filter(|key| text.contains(**key)).count()
    };
    let statistics = format!(
        "SELECT coalesce(string_agg(concat(most_common_vals, histogram_bounds), ','), '') \
         FROM pg_stats WHERE schemaname = '{}' AND tablename = 'budget_meta'",
        db.s.config.schema
    );
    // Only a superuser reads a table's file.
    let held = || {
        owner.admin.sql("CHECKPOINT");
        let file = format!(
            "SELECT encode(pg_read_binary_file(pg_relation_filepath('{}.budget_meta')), 'escape')",
            db.s.config.schema
        );
        (in_text(&file), in_text(&statistics))
    };
    // A transaction that is older than the step keeps the old rows, and the statement ends as
    // usual. So the report says what to look for, and to run it again.
    // It waits for the step, so it has more time than a transaction of a server.
    let mut slow = owner.admin.config.clone();
    slow.io_timeout = Duration::from_secs(60);
    slow.idle_in_transaction_timeout = Duration::from_secs(60);
    slow.transaction_timeout = Duration::from_secs(60);
    let slow = PostgresLeaseStore::open(&slow, &Fence::new()).unwrap();
    let older = slow.with_raw_tx(|tx| {
        tx.value_text("SELECT pg_current_xact_id()::text")?;
        let real = db.run(REAL);
        assert_eq!(held(), (3, 3), "the step leaves them");
        let step = real.json["next_steps"][0].as_str().unwrap().to_owned();
        db.s.sql(step.split('`').nth(1).unwrap());
        assert_eq!(held(), (3, 0), "an older transaction keeps the rows");
        Ok(step)
    });
    let step = older.unwrap();
    assert!(step.contains("again until it says `0 dead row versions cannot be removed yet`"));
    let statement = step.split('`').nth(1).unwrap();
    let until = Instant::now() + Duration::from_secs(60);
    let (done, drops) = (AtomicBool::new(false), AtomicUsize::new(0));
    std::thread::scope(|s| {
        let other = format!("{}_other", owner.admin.config.schema);
        let (admin, done, drops) = (&owner.admin, &done, &drops);
        s.spawn(move || {
            let _dropped = Extra(admin, other.clone());
            while !done.load(Ordering::SeqCst) {
                admin.sql(&format!(
                    "CREATE SCHEMA {other}; CREATE TABLE {other}.t (a int)"
                ));
                admin.sql(&format!("DROP SCHEMA {other} CASCADE"));
                drops.fetch_add(1, Ordering::SeqCst);
            }
        });
        let _done = Done(done);
        while drops.load(Ordering::SeqCst) < 50 {
            assert!(Instant::now() < until, "no drops beside it");
            db.s.sql(statement);
        }
    });
    // A transaction of another test that is older than the step keeps the old rows until it ends.
    let until = Instant::now() + Duration::from_secs(60);
    while held() != (0, 0) {
        assert!(Instant::now() < until, "after {statement}");
        std::thread::sleep(Duration::from_millis(100));
        db.s.sql(statement);
    }
    db.a_server_goes_on();
}
