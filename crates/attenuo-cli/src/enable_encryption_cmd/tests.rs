//! `store enable-encryption` from its command line on: the flags parsed as the shipped command
//! parses them, then the command's own function, which `store_cmd` keeps shut in this release.
//! On a SQLite file, and with the `postgres` feature and `ATTENUO_TEST_POSTGRES_URL` on a
//! schema. The key is a file of the test's own.

use std::path::{Path, PathBuf};

use attenuo_audit::record_seal::{RecordSealer, RecordSealing};
use attenuo_audit::value_seal::ValueSealing;
use attenuo_audit::{AuditSink, RunLimits};
use attenuo_core::{
    AgentId, Capability, CapabilitySet, Charge, Decision, DelegationChain, LeaseId, LimitKind,
    OriginatingUser, TenantId, ToolCall,
};
use attenuo_server::encryption::offline;
use base64::Engine as _;
use clap::Parser as _;

use super::*;
use crate::cli::{Cli, Command, StoreCmd};

/// The part of a config with which an identity provider sends the console's accounts.
fn console_scim() -> String {
    format!(
        "[admin]\ntoken = \"{}\"\n[admin_ui]\nenabled = true\n[admin_ui.oidc]\n\
         issuer = \"https://idp.example\"\nclient_id = \"console\"\n\
         redirect_uri = \"https://console.example/admin/ui/callback\"\n[admin_ui.scim]\n\
         listen = \"127.0.0.1:9104\"\nname = \"corp-idp\"\njoin_claim = \"sub\"\n\
         unknown_accounts = \"refuse\"\ntokens = [{{ token_sha256 = \"{}\" }}]\n",
        "a".repeat(40),
        "0".repeat(64)
    )
}

pub(crate) const NOW: OffsetDateTime = time::macros::datetime!(2026-12-01 10:00 UTC);

/// A real run.
pub(crate) const REAL: &[&str] = &["--acknowledge-no-way-back"];
pub(crate) const DRY: &[&str] = &["--dry-run"];

/// The user of every record here, which no sealed record shows.
const USER: &str = "user:alice";

fn args(argv: &[&str]) -> EnableEncryptionArgs {
    let command = ["attenuo", "store", "enable-encryption"];
    let cli =
        Cli::try_parse_from(command.iter().chain(argv)).unwrap_or_else(|e| panic!("{argv:?}: {e}"));
    let Command::Store(StoreCmd::EnableEncryption(args)) = cli.command else {
        panic!("another command");
    };
    args
}

fn record(i: usize) -> DecisionRecord {
    let user = OriginatingUser {
        subject: USER.into(),
        issuer: "https://idp.example".into(),
        authenticated_at: NOW,
        attributes: Default::default(),
    };
    let chain = DelegationChain::root(
        user,
        AgentId::new("agent:coder"),
        CapabilitySet::from_iter(vec![Capability::new("github", "*")]),
        NOW,
        time::Duration::hours(1),
        LeaseId::new("l1"),
    )
    .unwrap();
    let call = ToolCall::new("github", "create_issue", json!({"title": i.to_string()}));
    DecisionRecord::new(NOW, Decision::Allow, "policy_allow", &chain, &call, vec![])
}

/// The key file and the config that names it, in a directory of their own.
pub(crate) struct Keys {
    dir: tempfile::TempDir,
}

impl Keys {
    fn new() -> Self {
        let keys = Self {
            dir: tempfile::tempdir().unwrap(),
        };
        keys.new_key();
        keys.write_config(&keys.section(&keys.key()));
        keys
    }

    fn key(&self) -> PathBuf {
        self.dir.path().join("kek.b64")
    }

    pub(crate) fn config(&self) -> PathBuf {
        self.dir.path().join("attenuo.toml")
    }

    /// Put another random key in the file.
    fn new_key(&self) {
        use aws_lc_rs::rand::SecureRandom as _;
        let mut key = [0u8; 32];
        aws_lc_rs::rand::SystemRandom::new().fill(&mut key).unwrap();
        let text = base64::engine::general_purpose::STANDARD.encode(key);
        write_key(&self.key(), &text);
    }

    fn section(&self, key: &Path) -> String {
        format!("[encryption]\nbackend = \"file\"\nkey_path = {key:?}\n")
    }

    fn write_config(&self, text: &str) {
        std::fs::write(self.config(), text).unwrap();
    }

    pub(crate) fn args(&self, store: &[&str], more: &[&str]) -> EnableEncryptionArgs {
        let config = self.config();
        let mut argv = vec!["--config", config.to_str().unwrap(), "--operator", "ops"];
        argv.extend(store);
        argv.extend(more);
        args(&argv)
    }

    /// A key ring of a server of its own, over a store the step is finished on.
    fn ring(
        &self,
        log: Arc<dyn ChainKeyRecords>,
        rows: Arc<dyn attenuo_audit::KeyRowsIn>,
        epoch: u64,
    ) -> Arc<Rings> {
        self.ring_with(log, rows, epoch, |section| open_key(section).unwrap())
    }

    /// The same with the key that `open` opens.
    pub(crate) fn ring_with(
        &self,
        log: Arc<dyn ChainKeyRecords>,
        rows: Arc<dyn attenuo_audit::KeyRowsIn>,
        epoch: u64,
        open: impl FnOnce(&EncryptionSection) -> Arc<dyn KeyWrapper>,
    ) -> Arc<Rings> {
        let config = Config::load_with_env(&self.config(), Vec::<(String, String)>::new());
        let section = config.unwrap().0.encryption.unwrap();
        let wrapper = open(&section);
        let may_write = Arc::new(|| Ok(()));
        let command = offline::Command::EnableEncryption;
        let ring = OfflineRing::new(command, &section, wrapper, log, rows, epoch, may_write);
        Arc::new(Rings(ring.unwrap()))
    }
}

/// Write `text` to `path` as a key file, with a rename.
fn write_key(path: &Path, text: &str) {
    let new = path.with_extension("new");
    std::fs::write(&new, text).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    std::fs::rename(&new, path).unwrap();
}

/// What a server seals with: the default tenant's keys, for its records and values and for the
/// platform's.
pub(crate) struct Rings(OfflineRing);

impl ValueSealing for Rings {
    fn tenant(&self, tenant: &TenantId) -> Option<Arc<dyn TenantSealer>> {
        tenant.is_default().then(|| self.0.sealer().clone() as _)
    }
    fn platform(&self) -> Option<Arc<dyn TenantSealer>> {
        Some(self.0.sealer().clone())
    }
}

impl RecordSealing for Rings {
    fn tenant(&self, tenant: &TenantId) -> Option<Arc<dyn RecordSealer>> {
        tenant.is_default().then(|| self.0.sealer().clone() as _)
    }
}

/// A `distinct` charge of `value`, whose counter is found by the run limits' value key.
fn distinct(value: &str) -> Charge {
    Charge {
        value: Some(format!("\"{value}\"").into_bytes()),
        amount: 1,
        ..used("to")
    }
}

/// A probe of what the run's limit on `arg` holds.
fn used(arg: &str) -> Charge {
    let kind = LimitKind::Distinct;
    Charge::probe(LeaseId::new("run"), 0, kind, Some(arg.into()), 9)
}

/// Before the step: two values are counted in the run.
fn count_two(store: &dyn RunLimits) {
    store.charge("d1", &[distinct("a")], NOW).unwrap();
    store.charge("d2", &[distinct("b")], NOW).unwrap();
}

/// After it: a value counted before is the same one, and a new one is new.
pub(crate) fn counts_go_on(store: &dyn RunLimits) {
    assert_eq!(store.budget_used(&[used("to")]).unwrap(), [2]);
    store.charge("d3", &[distinct("a")], NOW).unwrap();
    assert_eq!(store.budget_used(&[used("to")]).unwrap(), [2]);
    store.charge("d4", &[distinct("c")], NOW).unwrap();
    assert_eq!(store.budget_used(&[used("to")]).unwrap(), [3]);
}

/// The tools of the records of `log`, in order.
pub(crate) fn tools(log: &dyn AuditSink) -> Vec<String> {
    let entries = log.range(1, 100).unwrap();
    entries.into_iter().map(|e| e.record.tool).collect()
}

/// The clear records the step adds to a log, in order.
const STEP: [&str; 3] = [
    "encryption.enable",
    "encryption.index_key_created",
    "encryption.dek_created",
];

pub(crate) fn text(a: &Answer) -> String {
    a.lines.join("\n")
}

#[track_caller]
fn refusal(a: &Answer, code: &str) {
    assert_eq!(a.outcome, Outcome::No, "{a:?}");
    assert_eq!(a.json["ok"], false);
    assert_eq!(a.json["refused"]["code"], code, "{a:?}");
    assert!(a.json["refused"]["detail"].is_string());
    let t = text(a);
    let start = format!("store enable-encryption refused ({code}): ");
    assert!(t.starts_with(&start), "{t}");
    assert!(t.contains("nothing was written to"), "{t}");
}

/// The codes of `a.json[list]`.
pub(crate) fn codes(a: &Answer, list: &str) -> Vec<String> {
    let list = a.json[list].as_array().unwrap().iter();
    list.map(|c| c["code"].as_str().or(c.as_str()).unwrap().to_owned())
        .collect()
}

/// Each check that passed is told in words: no code stands in the line as it is.
#[track_caller]
fn no_code_is_told(a: &Answer) {
    let line = a.lines.iter().find(|l| l.starts_with("checked: ")).unwrap();
    let told: Vec<&str> = line["checked:".len()..].split(';').map(str::trim).collect();
    let codes = codes(a, "checks_passed");
    assert_eq!(told.len(), codes.len(), "{line}");
    for code in codes {
        assert!(!told.contains(&&*code), "{code} is told as it is: {line}");
    }
}

/// The members of a report, as `docs/reference/cli.md` gives them.
#[track_caller]
fn report_shape(a: &Answer, state: &str, written: bool) {
    assert_eq!(a.outcome, Outcome::Ok, "{a:?}");
    let mut members: Vec<&str> = a.json.as_object().unwrap().keys().map(|k| &**k).collect();
    members.sort_unstable();
    assert_eq!(
        members,
        [
            "checks_passed",
            "dry_run",
            "key",
            "next_steps",
            "ok",
            "state",
            "store",
            "written"
        ]
    );
    assert_eq!(a.json["ok"], true);
    assert_eq!(a.json["state"], state, "{a:?}");
    assert_eq!(a.json["written"], written);
}

/// A stopped server's file with 3 records and run limits in use, and the key beside it in
/// another directory.
pub(crate) struct File {
    pub(crate) keys: Keys,
    dir: tempfile::TempDir,
}

impl File {
    pub(crate) fn new() -> Self {
        let f = Self {
            keys: Keys::new(),
            dir: tempfile::tempdir().unwrap(),
        };
        let log = SqliteAudit::open(f.db()).unwrap();
        for i in 0..3 {
            log.append(record(i)).unwrap();
        }
        count_two(&SqliteLeaseStore::open(f.db()).unwrap());
        attenuo_audit::read_as_sealed_build_for_tests(f.db().to_str().unwrap());
        f
    }

    pub(crate) fn db(&self) -> PathBuf {
        self.dir.path().join("audit.sqlite")
    }

    pub(crate) fn bytes(&self) -> Vec<u8> {
        std::fs::read(self.db()).unwrap()
    }

    pub(crate) fn try_run(&self, more: &[&str]) -> Result<Answer> {
        let db = self.db();
        answer(&self.keys.args(&["--db", db.to_str().unwrap()], more), NOW)
    }

    #[track_caller]
    fn run(&self, more: &[&str]) -> Answer {
        self.try_run(more).unwrap_or_else(|e| panic!("{e:#}"))
    }

    pub(crate) fn sql(&self, sql: &str) {
        let conn = rusqlite::Connection::open(self.db()).unwrap();
        conn.execute_batch(sql).unwrap();
    }

    pub(crate) fn rows(&self, sql: &str) -> Vec<String> {
        let conn = rusqlite::Connection::open(self.db()).unwrap();
        let mut read = conn.prepare(sql).unwrap();
        let rows = read.query_map([], |r| r.get(0)).unwrap();
        rows.collect::<Result<_, _>>().unwrap()
    }

    fn state(&self) -> EncryptionState {
        let log = SqliteAudit::open(self.db()).unwrap();
        log.encryption_state().unwrap()
    }

    /// A server with the key goes on: the counts, sealed records, and a chain that verifies.
    fn a_server_goes_on(&self) {
        assert_eq!(self.state(), EncryptionState::Enabled);
        let log = Arc::new(SqliteAudit::open(self.db()).unwrap());
        let rows = SqliteLeaseStore::open_for_key_rows(self.db(), Default::default()).unwrap();
        let rings = self.keys.ring(log.clone(), Arc::new(rows), 0);
        log.set_record_sealing(rings.clone()).unwrap();
        let store = SqliteLeaseStore::open_sealed(self.db(), Default::default(), rings).unwrap();
        counts_go_on(&store);
        let added = log.append(record(9)).unwrap();
        assert!(added.is_sealed(), "{added:?}");
        assert!(log.verify_chain().unwrap().ok);
        assert_eq!(tools(&*log)[..3], ["create_issue"; 3]);
        assert_eq!(tools(&*log)[3..6], STEP);
        let shows =
            format!("SELECT CAST(seq AS TEXT) FROM audit WHERE record_json LIKE '%{USER}%'");
        assert_eq!(self.rows(&shows), ["1", "2", "3"]);
    }
}

const SQLITE_CHECKS: [&str; 15] = [
    "encryption_section",
    "tenancy_config",
    "console_scim_config",
    "key_beside_store",
    "network_filesystem",
    "in_use",
    "schema_not_current",
    "latched",
    "prune_unfinished",
    "tenancy",
    "console_accounts",
    "run_limit_keys",
    "chain_broken",
    "key_service",
    "other_key",
];

/// A dry run, a real run and a second run on a file: each report, and the file's bytes, which
/// only the real run changes. A server given the key goes on from there.
#[test]
fn a_file_is_checked_encrypted_once_and_reported() {
    let f = File::new();
    let before = f.bytes();
    let dry = f.run(DRY);
    report_shape(&dry, "not_enabled", false);
    assert_eq!(dry.json["dry_run"], true);
    assert_eq!(codes(&dry, "checks_passed"), SQLITE_CHECKS);
    let kind = json!({"kind": "sqlite", "path": f.db().to_str().unwrap()});
    assert_eq!(dry.json["store"], kind);
    let key = json!({"backend": "file", "key_ref": f.keys.key().to_str().unwrap()});
    assert_eq!(dry.json["key"], key);
    let t = text(&dry);
    assert!(
        t.starts_with("dry run: every check passed; nothing was written"),
        "{t}"
    );
    for part in [
        "back the store up",
        "--acknowledge-no-way-back",
        "run `attenuo audit compact --db ",
        "the key service wraps a key and gives it back",
        "the three keys of its run limits are whole",
        "its audit log verifies by hash from the last prune on",
    ] {
        assert!(t.contains(part), "{part}: {t}");
    }
    assert!(f.bytes() == before, "a dry run writes nothing");
    refusal(&f.run(&[]), "not_acknowledged");
    assert!(f.bytes() == before);

    let real = f.run(REAL);
    report_shape(&real, "enabled", true);
    assert_eq!(real.json["dry_run"], false);
    assert_eq!(real.json["key"], key);
    assert_eq!(codes(&real, "checks_passed"), SQLITE_CHECKS);
    let t = text(&real);
    assert!(t.starts_with("encryption is on for "), "{t}");
    no_code_is_told(&dry);
    no_code_is_told(&real);
    let steps = real.json["next_steps"].as_array().unwrap();
    let order = [
        "if you did not run `attenuo audit compact --db ",
        "keep a copy of the key file",
        "have the [encryption] section in the config of every server",
        "start the server",
        "what was stored before stays readable without the key",
    ];
    assert_eq!(steps.len(), order.len(), "{steps:#?}");
    for (step, part) in steps.iter().zip(order) {
        assert!(step.as_str().unwrap().starts_with(part), "{steps:#?}");
    }
    // No other process seals under the data key the command made.
    let left = "SELECT purpose || ' ' || state FROM encryption_keys ORDER BY purpose";
    assert_eq!(f.rows(left), ["dek retired", "index active"]);

    let enabled = f.bytes();
    for more in [REAL, DRY] {
        let again = f.run(more);
        report_shape(&again, "enabled", false);
        assert_eq!(again.json["dry_run"], more == DRY);
        assert!(again.json["key"].is_null());
        let held = ["network_filesystem", "in_use"];
        assert_eq!(codes(&again, "checks_passed"), held);
        let t = text(&again);
        assert!(
            t.contains("already") && t.contains("nothing was written"),
            "{t}"
        );
    }
    assert!(f.bytes() == enabled);
    f.a_server_goes_on();
}

/// A run stopped at each of its writes, and the next one, which finishes it. The stop is an
/// error of the store, so the command says where the store is left.
#[test]
fn a_run_that_stopped_anywhere_is_finished_by_the_next() {
    for (at, stop) in [
        (
            "the index key",
            "INSERT ON encryption_keys WHEN NEW.purpose = 'index'",
        ),
        (
            "its record",
            "INSERT ON audit WHEN NEW.tool = 'encryption.index_key_created'",
        ),
        (
            "the data key",
            "INSERT ON encryption_keys WHEN NEW.purpose = 'dek'",
        ),
        (
            "its record",
            "INSERT ON audit WHEN NEW.tool = 'encryption.dek_created'",
        ),
        (
            "the run-limit keys",
            "UPDATE ON budget_meta WHEN NEW.key = 'user_key'",
        ),
    ] {
        let f = File::new();
        f.sql(&format!(
            "CREATE TRIGGER stop BEFORE {stop} BEGIN SELECT RAISE(ABORT, 'stopped here'); END"
        ));
        let e = format!("{:#}", f.try_run(REAL).unwrap_err());
        assert!(e.starts_with("turning encryption on for "), "{at}: {e}");
        assert!(e.contains("stopped here"), "{at}: {e}");
        assert!(
            e.contains("no server starts on the store until this command"),
            "{at}: {e}"
        );
        assert_eq!(f.state(), EncryptionState::Unfinished, "{at}");
        // No server without the key's section starts there, and the counts are untouched.
        let clear = f.rows("SELECT value FROM budget_meta WHERE length(value) = 64");
        assert_eq!(clear.len(), 3, "{at}: the three keys go together");
        f.sql("DROP TRIGGER stop");
        let left = f.bytes();
        let dry = f.run(DRY);
        report_shape(&dry, "unfinished", false);
        assert!(text(&dry).contains("stopped halfway"), "{dry:?}");
        assert!(f.bytes() == left, "{at}");
        report_shape(&f.run(REAL), "enabled", true);
        let log = SqliteAudit::open(f.db()).unwrap();
        let on = tools(&log).iter().filter(|t| *t == STEP[0]).count();
        assert_eq!(on, 1, "{at}: one record says it was turned on");
        drop(log);
        // A key row whose record was never written is not used, so the ring makes another.
        let mut order = f.rows("SELECT tool FROM audit WHERE seq > 3 ORDER BY seq");
        order.dedup();
        assert_eq!(order.last().map(String::as_str), Some(STEP[2]), "{at}");
        f.a_server_goes_on();
    }
}

/// A program that reads the file while the step ends keeps the write-ahead log, which holds the
/// old keys: the report says so, a dry run does not touch it, and the next run empties it.
#[test]
fn a_reader_of_the_file_leaves_a_step_for_the_operator() {
    let f = File::new();
    let clear = f.rows("SELECT value FROM budget_meta ORDER BY key");
    let holds = || {
        let files = ["", "-wal"].map(|end| {
            let mut path = f.db().into_os_string();
            path.push(end);
            std::fs::read(path).unwrap_or_default()
        });
        clear.iter().any(|key| {
            let mut all = files.iter().flat_map(|b| b.windows(key.len()));
            all.any(|w| w == key.as_bytes())
        })
    };
    let asks = |a: &Answer| a.json["next_steps"][0].as_str().unwrap().contains("`-wal`");
    let reader = rusqlite::Connection::open(f.db()).unwrap();
    reader.execute_batch("BEGIN").unwrap();
    let read = "SELECT count(*) FROM budget_meta";
    reader.query_row(read, [], |r| r.get::<_, i64>(0)).unwrap();
    let real = f.run(REAL);
    report_shape(&real, "enabled", true);
    assert!(asks(&real), "{real:?}");
    assert!(holds());
    let again = f.run(REAL);
    report_shape(&again, "enabled", false);
    assert!(asks(&again), "{again:?}");
    reader.execute_batch("COMMIT").unwrap();
    assert!(!asks(&f.run(DRY)));
    assert!(holds(), "a dry run writes nothing");
    let last = f.run(REAL);
    report_shape(&last, "enabled", false);
    assert!(!asks(&last), "{last:?}");
    assert!(!holds());
    drop(reader);
    f.a_server_goes_on();
}

/// Rows that were deleted before the step are in the free pages of the file, in the clear, and the
/// step takes only a few of those pages for its own rows. The command that the report names takes them away, before the step
/// (a dry run names it) and after it.
#[test]
fn the_compact_of_the_report_takes_deleted_rows_away() {
    for before in [true, false] {
        let f = File::new();
        let deleted = "deleted-before-the-step";
        f.sql(&format!(
            "PRAGMA secure_delete = OFF; CREATE TABLE gone (t TEXT); \
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 500) \
             INSERT INTO gone SELECT '{deleted}' || hex(randomblob(1000)) FROM n; \
             DROP TABLE gone; \
             PRAGMA wal_checkpoint(TRUNCATE)"
        ));
        let held = || {
            let held = f.bytes();
            held.windows(deleted.len()).any(|w| w == deleted.as_bytes())
        };
        assert!(held());
        let a = f.run(if before { DRY } else { REAL });
        assert!(held(), "the step leaves them");
        let steps = a.json["next_steps"].as_array().unwrap().iter();
        let step = steps
            .map(|s| s.as_str().unwrap())
            .find(|s| s.contains("attenuo audit compact"))
            .unwrap();
        let said = step.split('`').nth(1).unwrap();
        let cli = Cli::try_parse_from(said.split(' ')).unwrap_or_else(|e| panic!("{said}: {e}"));
        let Command::Audit(crate::cli::AuditCmd::Compact { db, .. }) = cli.command else {
            panic!("another command: {said}");
        };
        attenuo_audit::compact(&db, Default::default()).unwrap();
        assert!(!held(), "after {said}");
        if before {
            f.run(REAL);
        }
        f.a_server_goes_on();
    }
}

/// The guide quotes what the command says when it stopped in the middle.
#[test]
fn the_guide_quotes_the_error_of_a_step_that_began() {
    let f = File::new();
    f.sql(
        "CREATE TRIGGER stop BEFORE UPDATE ON budget_meta \
         BEGIN SELECT RAISE(ABORT, 'stopped here'); END",
    );
    let e = format!("{:#}", f.try_run(REAL).unwrap_err());
    let quote = "it began and is not finished";
    assert!(e.contains(quote), "{e}");
    for page in ["guides/encrypting-stored-data.md", "reference/cli.md"] {
        let text = docs(page);
        assert!(text.contains(&format!("\"{quote}\"")), "{page}");
    }
}

/// The text of the page `docs/{page}`.
fn docs(page: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs");
    std::fs::read_to_string(path.join(page)).unwrap()
}

/// The keys of the run limits put back in the clear in a store where a server ran: neither the
/// command nor a server takes them.
#[test]
fn clear_run_limit_keys_in_an_encrypted_file_are_refused() {
    let f = File::new();
    let clear = "SELECT 'UPDATE budget_meta SET value = ''' || value || ''' WHERE key = ''' \
                 || key || ''';' FROM budget_meta";
    let put_back = f.rows(clear).concat();
    f.run(REAL);
    f.a_server_goes_on();
    f.sql(&put_back);
    let left = f.bytes();
    for more in [DRY, REAL] {
        let e = format!("{:#}", f.try_run(more).unwrap_err());
        assert!(e.contains("changed outside attenuo"), "{e}");
        assert!(e.contains("run limits are in the clear"), "{e}");
    }
    let log = SqliteAudit::open(f.db()).unwrap();
    assert!(log.encryption_state().is_err());
    drop(log);
    assert!(f.bytes() == left);
}

/// A key service that is out while the keys of an earlier run are checked is no other key.
#[test]
fn keys_that_cannot_be_checked_are_the_key_services_refusal() {
    use attenuo_server::encryption::offline::{WrapError, WrapErrorKind};
    let out = WrapError::new(WrapErrorKind::Unavailable, "it does not answer");
    let check = rows_answer(Err(RowsNotOpened::Unavailable(out)));
    assert_eq!(check.code, KEY_SERVICE);
    let text = check.refused.unwrap();
    assert!(text.contains("could not be checked") && text.contains("it does not answer"));
    let other = RowsNotOpened::Refused {
        id: "dek-1".into(),
        kek_ref: "file:a".into(),
    };
    let check = rows_answer(Err(other));
    assert_eq!(check.code, OTHER_KEY);
    assert!(check.refused.unwrap().contains("dek-1"));
    assert!(rows_answer(Ok(())).refused.is_none());
}

/// The first write is not made: nothing is, and the store is as it was.
#[test]
fn a_run_stopped_at_its_first_write_leaves_the_store_as_it_was() {
    let f = File::new();
    f.sql(
        "CREATE TRIGGER stop BEFORE INSERT ON audit \
         BEGIN SELECT RAISE(ABORT, 'stopped here'); END",
    );
    let e = format!("{:#}", f.try_run(REAL).unwrap_err());
    assert!(!e.contains("it began"), "{e}");
    f.sql("DROP TRIGGER stop");
    assert_eq!(f.state(), EncryptionState::NotEnabled);
    let gate = "SELECT value FROM audit_meta WHERE key = 'min_reader_version' AND value > '2'";
    assert!(f.rows(gate).is_empty());
    f.run(REAL);
    f.a_server_goes_on();
}

/// The second run with another key file is refused, and with the first one finishes.
#[test]
fn a_second_run_needs_the_key_of_the_first() {
    let f = File::new();
    let key = std::fs::read_to_string(f.keys.key()).unwrap();
    f.sql(
        "CREATE TRIGGER stop BEFORE UPDATE ON budget_meta \
         BEGIN SELECT RAISE(ABORT, 'stopped here'); END",
    );
    f.try_run(REAL).unwrap_err();
    f.sql("DROP TRIGGER stop");
    f.keys.new_key();
    let left = f.bytes();
    for more in [DRY, REAL] {
        let a = f.run(more);
        refusal(&a, "other_key");
        assert!(codes(&a, "checks_passed").contains(&"key_service".into()));
        assert!(text(&a).contains("run it with the key of that run"));
    }
    assert!(f.bytes() == left);
    write_key(&f.keys.key(), &key);
    f.run(REAL);
    f.a_server_goes_on();
}

/// Each refusal of the config and the key: exit status 2, its code, and the file as it was.
#[test]
fn a_config_or_a_key_that_does_not_do_is_refused() {
    let f = File::new();
    let before = f.bytes();
    let refused = |code: &str| {
        for more in [DRY, REAL] {
            let a = f.run(more);
            refusal(&a, code);
            assert_eq!(codes(&a, "checks_refused"), [code]);
        }
        assert!(f.bytes() == before, "{code}");
    };
    let section = f.keys.section(&f.keys.key());
    f.keys.write_config("");
    refused("encryption_section");
    f.keys.write_config("[encryption]\nbackend = \"file\"\n");
    refused("encryption_section");
    f.keys
        .write_config(&format!("{section}cache_seconds = 1\n"));
    refused("encryption_section");
    f.keys
        .write_config(&format!("{section}[tenancy]\nenabled = true\n"));
    refused("tenancy_config");
    f.keys.write_config(&format!("{section}{}", console_scim()));
    refused("console_scim_config");
    let beside = f.dir.path().join("kek.b64");
    write_key(&beside, &std::fs::read_to_string(f.keys.key()).unwrap());
    f.keys.write_config(&f.keys.section(&beside));
    refused("key_beside_store");
    f.keys
        .write_config(&f.keys.section(Path::new("/nonexistent/kek.b64")));
    refused("key_service");
    f.keys.write_config(&section);
    write_key(&f.keys.key(), "not a key");
    refused("key_service");
    f.keys.new_key();
    report_shape(&f.run(DRY), "not_enabled", false);
}

/// Each refusal of the store, and all of them together in one answer.
#[test]
fn a_file_the_checks_refuse_is_left_as_it_was() {
    let cases = [
        (
            "latched",
            "INSERT INTO audit_meta (key, value) VALUES ('single_writer_latch', '{}')",
        ),
        (
            "tenancy",
            "INSERT INTO audit_meta (key, value) VALUES ('tenancy', 'x')",
        ),
        (
            "console_accounts",
            "PRAGMA foreign_keys = OFF; \
             INSERT INTO console_group_members (group_id, account_id) VALUES ('g', 'a')",
        ),
        (
            "run_limit_keys",
            "UPDATE budget_meta SET value = 'x' WHERE key = 'span_key'",
        ),
        (
            "chain_broken",
            "UPDATE audit SET prev_hash = entry_hash WHERE seq = 2",
        ),
    ];
    let all = File::new();
    for (code, sql) in cases {
        let f = File::new();
        f.sql(sql);
        all.sql(sql);
        let before = f.bytes();
        for more in [DRY, REAL] {
            let a = f.run(more);
            refusal(&a, code);
            assert_eq!(codes(&a, "checks_refused"), [code]);
        }
        assert!(f.bytes() == before, "{code}");
    }
    all.keys.write_config("");
    let a = all.run(DRY);
    refusal(&a, "encryption_section");
    let mut want = vec!["encryption_section"];
    want.extend(cases.map(|(code, _)| code));
    assert_eq!(codes(&a, "checks_refused"), want);
    for code in &want[1..] {
        assert!(
            text(&a).contains(&format!("also refused ({code}): ")),
            "{a:?}"
        );
    }

    let f = File::new();
    f.sql("PRAGMA user_version = 3");
    refusal(&f.run(REAL), "schema_not_current");
    let f = File::new();
    let held = attenuo_audit::WriterFence::acquire(&f.db()).unwrap();
    for more in [DRY, REAL] {
        let a = f.run(more);
        refusal(&a, "in_use");
        assert!(codes(&a, "checks_passed").contains(&"key_service".into()));
    }
    drop(held);
    let mut bad = f.keys.args(&["--db", f.db().to_str().unwrap()], REAL);
    bad.operator = "Not Allowed".into();
    refusal(&answer(&bad, NOW).unwrap(), "operator_invalid");
    assert_eq!(f.state(), EncryptionState::NotEnabled);
}

/// Any other error is exit status 1 and names the store.
#[test]
fn another_error_names_the_store_and_is_no_refusal() {
    let keys = Keys::new();
    let dir = tempfile::tempdir().unwrap();
    for path in [dir.path().join("missing.sqlite"), dir.path().into()] {
        let args = keys.args(&["--db", path.to_str().unwrap()], REAL);
        let t = format!("{:#}", answer(&args, NOW).unwrap_err());
        assert!(t.starts_with("turning encryption on for "), "{t}");
        assert!(t.contains(path.to_str().unwrap()), "{t}");
    }
    let f = File::new();
    f.keys.write_config("not toml");
    let t = format!("{:#}", f.try_run(REAL).unwrap_err());
    assert!(t.contains("attenuo.toml"), "{t}");
}

/// A build that reads no sealed record refuses the file from the step on, and so does a server
/// given no key. A record appended without the key breaks the chain, whoever verifies it.
#[test]
fn the_store_is_closed_to_who_has_no_key() {
    let f = File::new();
    f.run(REAL);
    let old = f.dir.path().join("old.sqlite");
    std::fs::copy(f.db(), &old).unwrap();
    assert!(SqliteAudit::open(&old).is_err(), "an older reader");
    assert!(SqliteLeaseStore::open(f.db()).is_err(), "no sealing given");
    let log = SqliteAudit::open(f.db()).unwrap();
    assert!(log.verify_chain().unwrap().ok);
    log.append(record(9)).unwrap();
    assert!(!log.verify_chain().unwrap().ok);
}

/// A server's signer goes on from the step, and signs no record that another process appended
/// without the key, also when none was sealed yet.
#[test]
fn the_signer_takes_no_clear_record_after_the_step() {
    use attenuo_audit::AuditLog as _;
    let f = File::new();
    f.run(REAL);
    let issuer = attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
        issuer: "https://attenuo.test".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: time::Duration::minutes(5),
    });
    let server = || {
        let log = SqliteAudit::open(f.db()).unwrap();
        let log = Arc::new(log.with_checkpointing(issuer.detached_signer(), 0));
        let rows = SqliteLeaseStore::open_for_key_rows(f.db(), Default::default()).unwrap();
        let rings = f.keys.ring(log.clone(), Arc::new(rows), 0);
        log.set_record_sealing(rings).unwrap();
        log
    };
    let log = server();
    assert_eq!(log.checkpoint_signed(NOW).unwrap().seq, 6);
    let other = SqliteAudit::open(f.db()).unwrap();
    other.append(record(9)).unwrap();
    // The process that signed the step, and one that starts from its checkpoint.
    for log in [log, server()] {
        let e = log.checkpoint_signed(NOW).unwrap_err().to_string();
        assert!(e.contains('7'), "{e}");
    }
}

/// The key that signs the checkpoints of `testdata/sealed-logs/`, from the seed the test
/// `sealed_logs` of `attenuo-audit` has. It signs nothing outside those files.
fn shared_signer() -> attenuo_token::detached::DetachedSigner {
    let mut der = hex::decode("302e020100300506032b657004220420").unwrap();
    der.extend([31; 32]);
    let body = base64::engine::general_purpose::STANDARD.encode(der);
    let kind = "PRIVATE KEY";
    let pem = format!("-----BEGIN {kind}-----\n{body}\n-----END {kind}-----\n");
    let config = attenuo_token::IssuerConfig {
        issuer: "https://attenuo.test".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: time::Duration::minutes(5),
    };
    attenuo_token::Issuer::from_pem(config, &pem)
        .unwrap()
        .detached_signer()
}

fn shared(file: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/sealed-logs");
    dir.join(file)
}

/// The export of `log` as a server that has just started on the encrypted store makes it: every
/// entry, and the checkpoint its signer makes first. No key is needed to read it.
fn export(log: &impl attenuo_audit::AuditLog) -> String {
    use attenuo_audit::{checkpoint_line, entry_line, header_line, ChainRef, ExportHeader};
    let checkpoint = log.checkpoint_signed(NOW).unwrap();
    let entries = log.range(1, 100).unwrap();
    assert_eq!(checkpoint.seq, entries.len() as u64);
    let chain = ChainRef::default_chain();
    let header = ExportHeader::new_in(&chain, 1, checkpoint.seq, "2026-12-02T00:00:00Z".into());
    let entries: String = entries.iter().map(entry_line).collect();
    header_line(&header) + &entries + &checkpoint_line(&checkpoint)
}

/// What the step wrote, from an export: its records, with every value that is another one in
/// each store or run left out.
fn step_records(export: &str) -> Vec<serde_json::Value> {
    let lines = export.lines().skip(1).map(serde_json::from_str);
    let entries = lines.map(Result::unwrap);
    let mut records: Vec<serde_json::Value> = entries
        .filter(|e: &serde_json::Value| e["type"] == "entry" && e["seq"].as_u64() > Some(3))
        .map(|mut e| e["record"].take())
        .collect();
    for r in &mut records {
        for path in [
            "/id",
            "/at",
            "/arguments_digest",
            "/encryption/commitment",
            "/encryption/epoch",
            "/encryption/kek_ref",
            "/encryption/key_id",
            "/encryption/made_at",
            "/encryption/node",
        ] {
            if let Some(v) = r.pointer_mut(path) {
                *v = json!("another one each time");
            }
        }
    }
    records
}

/// The export of a store right after the step, without any key: it verifies, and nothing but
/// what an encrypted log may have in the clear can stand after `encryption.enable`. The records
/// of the step are those of `testdata/sealed-logs/just-enabled.jsonl`, which the Python and
/// TypeScript verifiers read.
fn the_export_verifies(export: &str) {
    use attenuo_audit::{
        parse_export, verify_export, verify_export_with, AuditEntry, CheckpointKeys, VerifyOptions,
    };
    let keys = std::fs::read_to_string(shared("jwks.json")).unwrap();
    let keys = CheckpointKeys::from_jwks(&serde_json::from_str(&keys).unwrap()).unwrap();
    let whole = parse_export(export).unwrap();
    let report = verify_export(&whole, &keys).unwrap().report;
    assert!(report.ok, "{report:?}");
    let tools: Vec<&str> = whole.entries.iter().map(|e| &*e.record.tool).collect();
    assert_eq!(tools[3..], STEP);
    // An ordinary record after each entry of the log, linked as it should be.
    for n in 1..=whole.entries.len() {
        let mut cut = whole.clone();
        cut.entries.truncate(n);
        cut.checkpoints.clear();
        let next = AuditEntry::next(cut.entries.last(), record(9));
        cut.entries.push(next);
        cut.header.as_mut().unwrap().to = n as u64 + 1;
        let options = VerifyOptions {
            allow_unsigned_tail: true,
            ..Default::default()
        };
        let report = verify_export_with(&cut, &keys, options).unwrap().report;
        // The first three were there before the step.
        let bad = (n > 3).then_some(n as u64 + 1);
        assert_eq!(report.first_bad_seq, bad, "after {}", tools[n - 1]);
    }
    let file = std::fs::read_to_string(shared("just-enabled.jsonl")).unwrap();
    assert_eq!(step_records(export), step_records(&file));
}

/// The export of a file that was just encrypted.
fn just_enabled() -> String {
    let f = File::new();
    f.run(REAL);
    let log = SqliteAudit::open(f.db()).unwrap();
    let log = Arc::new(log.with_checkpointing(shared_signer(), 0));
    let rows = SqliteLeaseStore::open_for_key_rows(f.db(), Default::default()).unwrap();
    let rings = f.keys.ring(log.clone(), Arc::new(rows), 0);
    log.set_record_sealing(rings).unwrap();
    export(&*log)
}

#[test]
fn an_export_of_a_file_just_encrypted_verifies() {
    the_export_verifies(&just_enabled());
}

/// Writes `testdata/sealed-logs/just-enabled.jsonl`. Its ids, times and keys are other ones each
/// time, so run it only after a change of the step's records, then the writer of the other files
/// (`crates/attenuo-audit/tests/sealed_logs.rs`), whose verdicts are of this one too.
#[test]
#[ignore = "writes a golden file; run by hand"]
fn write_the_export_of_a_file_just_encrypted() {
    std::fs::write(shared("just-enabled.jsonl"), just_enabled()).unwrap();
}

/// The clear run-limit keys are in neither the file nor its log, and no key is in the records.
#[test]
fn no_clear_key_is_left_and_none_is_told() {
    let f = File::new();
    let clear = f.rows("SELECT value FROM budget_meta");
    assert_eq!(clear.len(), 3);
    let kek = std::fs::read_to_string(f.keys.key()).unwrap();
    let a = f.run(REAL);
    let told = format!("{} {}", text(&a), a.json);
    let mut files = vec![told.into_bytes(), f.bytes()];
    files.extend(std::fs::read(f.dir.path().join("audit.sqlite-wal")));
    for held in &files {
        for key in clear.iter().chain([&kek]) {
            assert!(!held.windows(key.len()).any(|w| w == key.as_bytes()));
        }
    }
    let wrapped = f.rows("SELECT hex(wrapped) FROM encryption_keys");
    let records = f
        .rows("SELECT record_json FROM audit")
        .join("\n")
        .to_uppercase();
    assert!(wrapped.iter().all(|w| !records.contains(w)));
}

/// What the store and the key service say is escaped and cut wherever it is printed.
#[test]
fn text_of_the_store_is_printed_escaped_and_cut() {
    let store = AnyStore::Sqlite("x\u{1b}[2Ky.sqlite".into());
    let hostile = format!("x\u{1b}[2K\u{7}\u{202e}y{}", "é".repeat(5000));
    let raw = ['\u{1b}', '\u{7}', '\u{202e}'];
    let check = |t: &str| {
        assert!(!t.contains(raw), "{t:?}");
        assert!(t.chars().count() < 5000, "{} characters", t.chars().count());
        assert!(t.contains("x\\u{1b}[2K"), "{t}");
    };
    let checks = [
        refusal_of("in_use", &hostile),
        refusal_of("chain_broken", &hostile),
    ];
    let a = refused(&store, &checks, "in_use", &hostile);
    check(&text(&a));
    check(a.json["refused"]["detail"].as_str().unwrap());
    check(a.json["checks_refused"][1]["detail"].as_str().unwrap());
    let e = EnableCommandError::NotConfirmed(hostile.clone());
    let a = not_confirmed(&store, &e, e.exit_code());
    assert_eq!(a.outcome, Outcome::Exit(4));
    check(&text(&a));
    check(a.json["not_confirmed"].as_str().unwrap());
    assert!(text(&a).contains("run this command again"));
    let key = Key {
        backend: "file".into(),
        key_ref: hostile,
    };
    check(&text(&report(
        &store,
        &Report::Enabled { wal_left: false },
        &[],
        Some(&key),
    )));
}

fn refusal_of(code: &'static str, detail: &str) -> EncryptionCheck {
    super::refusal(code, detail.to_owned())
}

/// Flags that say two different things are a usage error, and the config is required.
#[test]
fn flags_that_disagree_are_refused() {
    let parses = |more: &[&str]| {
        let base = ["attenuo", "store", "enable-encryption", "--db", "a"];
        Cli::try_parse_from(base.iter().chain(more)).is_ok()
    };
    let who = ["--operator", "ops", "--config", "c"];
    assert!(parses(&who));
    assert!(parses(&[&who[..], DRY].concat()));
    assert!(!parses(&[&who[..], DRY, REAL].concat()));
    assert!(!parses(&who[..2]));
    assert!(!parses(&who[2..]));
}

/// A build without Postgres support says so for `--url`, as an error: exit status 1.
#[cfg(not(feature = "postgres"))]
#[test]
fn a_url_needs_a_build_with_postgres() {
    let keys = Keys::new();
    let args = keys.args(&["--url", "postgres://u@h/d"], DRY);
    let e = format!("{:#}", answer(&args, NOW).unwrap_err());
    assert!(e.contains("built without Postgres support"), "{e}");
}

#[cfg(feature = "postgres")]
mod import;
mod killed;
#[cfg(feature = "postgres")]
pub(crate) mod postgres;
mod runbook;
