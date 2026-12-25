//! `store rewrap-keys` from its command line on, over a store that `store enable-encryption`
//! encrypted with a key service of the test, whose key has versions. `store_cmd` keeps the command
//! shut in this release.

use attenuo_audit::{AuditSink as _, SqliteAudit, SqliteLeaseStore};
use attenuo_kms::testing::FakeWrapper;
use attenuo_kms::WrapErrorKind;
use clap::Parser as _;

use super::*;
use crate::cli::{Cli, Command as Cmd, StoreCmd};
use crate::enable_encryption_cmd::answer_with;
use crate::enable_encryption_cmd::tests::{codes, text as told, tools, File, NOW, REAL};

/// `store rewrap-keys` as a user types it, over `store` with the config `config`.
pub(crate) fn args(config: &std::path::Path, store: &[&str], more: &[&str]) -> RewrapKeysArgs {
    let config = config.to_str().unwrap();
    let mut argv = vec!["attenuo", "store", "rewrap-keys", "--config", config];
    argv.extend(["--operator", "ops"]);
    argv.extend(store);
    argv.extend(more);
    let cli = Cli::try_parse_from(&argv).unwrap_or_else(|e| panic!("{argv:?}: {e}"));
    let Cmd::Store(StoreCmd::RewrapKeys(args)) = cli.command else {
        panic!("another command");
    };
    args
}

/// What opens `kek`, whatever the config names.
pub(crate) fn opens(
    kek: &Arc<FakeWrapper>,
) -> impl FnOnce(&EncryptionSection) -> Result<Arc<dyn KeyWrapper>> {
    let kek = kek.clone();
    move |_| Ok(kek)
}

/// A file that is encrypted with `kek`.
fn encrypted(kek: &Arc<FakeWrapper>) -> File {
    let f = File::new();
    let db = f.db();
    let args = f.keys.args(&["--db", db.to_str().unwrap()], REAL);
    let a = answer_with(&args, NOW, opens(kek)).unwrap();
    assert_eq!(a.outcome, Outcome::Ok, "{a:?}");
    f
}

fn try_run(f: &File, kek: &Arc<FakeWrapper>, more: &[&str]) -> Result<Answer> {
    let db = f.db();
    let args = args(&f.keys.config(), &["--db", db.to_str().unwrap()], more);
    answer(&args, opens(kek))
}

#[track_caller]
fn run(f: &File, kek: &Arc<FakeWrapper>, more: &[&str]) -> Answer {
    try_run(f, kek, more).unwrap_or_else(|e| panic!("{e:#}"))
}

fn versions(f: &File) -> Vec<String> {
    f.rows("SELECT CAST(kek_version AS TEXT) FROM encryption_keys ORDER BY kek_version")
}

fn log_tools(f: &File) -> Vec<String> {
    tools(&SqliteAudit::open(f.db()).unwrap())
}

/// A dry run, a run, and another one that finds nothing to do. Afterwards the store opens with the
/// old version disabled, and the record names the operator and the version.
#[test]
fn a_file_is_wrapped_again_and_needs_no_older_version() {
    let kek = Arc::new(FakeWrapper::default());
    let f = encrypted(&kek);
    // One version: nothing to do, and nothing is recorded.
    let one = run(&f, &kek, &[]);
    assert_eq!(one.outcome, Outcome::Ok);
    assert_eq!(one.json["state"], "finished");
    assert_eq!(one.json["rewrapped"], 0);
    assert_eq!(one.json["next_steps"], json!([]));
    assert!(!told(&one).contains("in the log"), "{one:?}");
    assert!(!log_tools(&f).contains(&"encryption.rewrap".to_owned()));

    kek.wrap_with(2);
    let before = f.bytes();
    let dry = run(&f, &kek, &["--dry-run"]);
    assert!(f.bytes() == before, "a dry run writes nothing");
    assert_eq!(dry.outcome, Outcome::Ok);
    assert_eq!(dry.json["state"], "keys_left");
    assert_eq!(dry.json["kek_version"], 2);
    assert_eq!(dry.json["left"], 2);
    assert_eq!(dry.json["dry_run"], true);
    assert!(told(&dry).contains("2 with version 1"), "{dry:?}");
    let line = dry
        .lines
        .iter()
        .find(|l| l.starts_with("checked:"))
        .unwrap();
    for code in codes(&dry, "checks_passed") {
        let told = line["checked:".len()..].split("; ").map(str::trim);
        assert!(
            told.into_iter().all(|t| t != code),
            "{code} is told as it is: {line}"
        );
    }

    let real = run(&f, &kek, &[]);
    assert_eq!(real.outcome, Outcome::Ok, "{real:?}");
    assert_eq!(real.json["ok"], true);
    assert_eq!(real.json["state"], "finished");
    assert_eq!(real.json["rewrapped"], 2);
    assert_eq!(real.json["left"], 0);
    assert_eq!(real.json["not_rewrapped"], json!([]));
    let next = real.json["next_steps"].as_array().unwrap();
    assert_eq!(next.len(), 4, "{next:?}");
    let step = |n: usize| next[n].as_str().unwrap();
    assert!(step(0).contains("run this once more"), "{next:?}");
    assert!(step(1).starts_with("disable the versions"), "{next:?}");
    let t = told(&real);
    assert!(t.contains("still left:      0"), "{t}");
    assert!(t.contains("encryption.rewrap, version 2"), "{t}");
    // The run seals the keys of the run limits under a data key of its own.
    assert_eq!(versions(&f), ["2", "2", "2"]);
    let states = "SELECT purpose || ' ' || state FROM encryption_keys ORDER BY purpose";
    assert_eq!(
        f.rows(states),
        ["dek retired", "dek retired", "index active"]
    );
    assert_eq!(log_tools(&f).last().unwrap(), "encryption.rewrap");
    let log = SqliteAudit::open(f.db()).unwrap().range(1, 100).unwrap();
    let record = &log.last().unwrap().record;
    assert_eq!(record.originating_subject, "urn:attenuo:admin:ops");

    kek.allow_from(2);
    let bytes = f.rows("SELECT value FROM budget_meta ORDER BY key");
    let again = run(&f, &kek, &[]);
    assert_eq!(again.json["state"], "finished");
    assert_eq!(again.json["rewrapped"], 0);
    let count = log_tools(&f);
    let of_rewraps = count.iter().filter(|t| *t == "encryption.rewrap").count();
    assert_eq!(of_rewraps, 1, "{count:?}");
    assert_eq!(f.rows("SELECT value FROM budget_meta ORDER BY key"), bytes);
    let dry = run(&f, &kek, &["--dry-run"]);
    assert_eq!(dry.json["state"], "nothing_to_do");
}

/// A key that does not come back is named, the exit status says that the run is not finished, and
/// nothing says that the old versions can go.
#[test]
fn a_key_that_is_left_is_named() {
    let kek = Arc::new(FakeWrapper::default());
    let f = encrypted(&kek);
    kek.wrap_with(2);
    run(&f, &kek, &[]);
    kek.wrap_with(3);
    // The one that the enable step made: a newer one is there, so the KEK is still held to be the
    // store's.
    f.sql(
        "UPDATE encryption_keys SET wrapped = x'00' WHERE purpose = 'dek' \
         AND created_at = (SELECT min(created_at) FROM encryption_keys WHERE purpose = 'dek')",
    );
    let bad = &f.rows("SELECT dek_id FROM encryption_keys WHERE wrapped = x'00'")[0];
    let a = run(&f, &kek, &[]);
    assert_eq!(a.outcome, Outcome::Exit(1), "{a:?}");
    assert_eq!(a.json["ok"], false);
    assert_eq!(a.json["state"], "keys_left");
    assert_eq!(a.json["left"], 1);
    assert_eq!(a.json["rewrapped"], 2);
    let left = &a.json["not_rewrapped"][0];
    assert_eq!(left["key_id"], **bad);
    assert_eq!(left["kek_version"], 2);
    assert_eq!(left["reason"], "key_service");
    let t = told(&a);
    assert!(t.contains(&**bad), "{t}");
    assert!(
        t.contains("keep every older version of the key enabled"),
        "{t}"
    );
    assert!(!t.contains("destroy"), "{t}");
    assert!(!t.contains("restore-keys"), "a file has no kept keys: {t}");
    let rewraps = log_tools(&f);
    assert_eq!(
        rewraps.iter().filter(|t| *t == "encryption.rewrap").count(),
        1
    );
}

/// The key service goes away in the middle: the error says how far the run came.
#[test]
fn a_run_that_stops_says_how_far_it_came() {
    let kek = Arc::new(FakeWrapper::default());
    let f = encrypted(&kek);
    kek.wrap_with(2);
    // The run asks for some keys before it comes to the rows. An outage before the first row leaves
    // them all, and one after it says so.
    let mut asked = 0;
    let e = loop {
        let (out, calls) = (kek.clone(), std::sync::atomic::AtomicU32::new(0));
        kek.on_unwrap(Some(Box::new(move || {
            if calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) >= asked {
                out.fail_all(Some(WrapErrorKind::Unavailable));
            }
        })));
        let ended = try_run(&f, &kek, &[]);
        kek.on_unwrap(None);
        kek.fail_all(None);
        let e = match ended {
            Ok(a) => {
                assert_eq!(a.json["refused"]["code"], KEY_SERVICE, "{a:?}");
                String::new()
            }
            Err(e) => format!("{e:#}"),
        };
        if versions(&f).iter().any(|v| v == "2") {
            break e;
        }
        asked += 1;
        assert!(asked < 20, "{e}");
    };
    assert!(
        e.contains("1 keys were wrapped again and 1 are left"),
        "{e}"
    );
    assert!(e.contains("run it again"), "{e}");
    let a = run(&f, &kek, &[]);
    assert_eq!(a.json["state"], "finished", "{a:?}");
    assert_eq!(a.json["rewrapped"], 1);
}

#[track_caller]
fn refusal(a: &Answer, code: &str) {
    assert_eq!(a.outcome, Outcome::No, "{a:?}");
    assert_eq!(a.json["refused"]["code"], code, "{a:?}");
    let t = told(a);
    let start = format!("store rewrap-keys refused ({code}): ");
    assert!(t.starts_with(&start), "{t}");
}

/// A store that is not encrypted, or only halfway, a key service that is away, a config without
/// the section, and a store that a server holds: refused, with nothing written.
#[test]
fn a_store_it_cannot_work_on_is_refused() {
    let kek = Arc::new(FakeWrapper::default());
    let clear = File::new();
    let before = clear.bytes();
    refusal(&run(&clear, &kek, &[]), ENCRYPTION_NOT_ON);
    assert!(clear.bytes() == before);

    // `store enable-encryption` stopped at its last step.
    let halfway = File::new();
    halfway.sql(
        "CREATE TRIGGER stop BEFORE UPDATE ON budget_meta WHEN NEW.key = 'user_key' \
         BEGIN SELECT RAISE(ABORT, 'stopped here'); END",
    );
    halfway.try_run(REAL).unwrap_err();
    halfway.sql("DROP TRIGGER stop");
    let before = halfway.bytes();
    let a = run(&halfway, &kek, &[]);
    refusal(&a, ENCRYPTION_NOT_ON);
    assert!(told(&a).contains("stopped halfway"), "{a:?}");
    assert!(halfway.bytes() == before);

    let f = encrypted(&kek);
    kek.wrap_with(2);
    let before = f.bytes();
    kek.fail_all(Some(WrapErrorKind::Unavailable));
    refusal(&run(&f, &kek, &[]), KEY_SERVICE);
    kek.fail_all(None);
    let config = std::fs::read_to_string(f.keys.config()).unwrap();
    std::fs::write(f.keys.config(), "").unwrap();
    refusal(
        &run(&f, &kek, &[]),
        crate::enable_encryption_cmd::ENCRYPTION_SECTION,
    );
    std::fs::write(f.keys.config(), config).unwrap();
    let held = attenuo_audit::sqlite::SqliteEncryptionStep::begin(&f.db()).unwrap();
    refusal(&run(&f, &kek, &[]), attenuo_audit::enable::REFUSED_IN_USE);
    drop(held);
    assert!(f.bytes() == before);
    drop(SqliteLeaseStore::open_for_key_rows(f.db(), Default::default()).unwrap());
    assert_eq!(versions(&f), ["1", "1"]);
}
