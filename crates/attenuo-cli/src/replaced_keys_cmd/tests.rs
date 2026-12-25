//! `store restore-keys` and `store purge-replaced-keys` on a Postgres schema that `store
//! enable-encryption` encrypted, with a key service of the test. Needs `ATTENUO_TEST_POSTGRES_URL`,
//! as `tests/store.rs`.

use std::path::Path;

use attenuo_audit::postgres::lead_for_tests;
use attenuo_audit::{
    KeyRowsIn as _, LeaderConfig, LeaderLease, PostgresLeaseStore, Rewrapped, RunLimitKeysIn as _,
};
use attenuo_core::TenantId;
use attenuo_kms::testing::FakeWrapper;
use attenuo_kms::WrapErrorKind;
use clap::Parser as _;

use super::*;
use crate::cli::{Cli, Command, StoreCmd};
use crate::enable_encryption_cmd::answer_with;
use crate::enable_encryption_cmd::tests::postgres::{connect, Db};
use crate::enable_encryption_cmd::tests::{text as told, NOW, REAL};
use crate::rewrap_cmd::tests as rewrap;

fn parsed(argv: &[&str]) -> StoreCmd {
    let argv: Vec<&str> = ["attenuo", "store"].iter().chain(argv).copied().collect();
    let cli = Cli::try_parse_from(&argv).unwrap_or_else(|e| panic!("{argv:?}: {e}"));
    let Command::Store(cmd) = cli.command else {
        panic!("another command");
    };
    cmd
}

/// A schema that is encrypted with `kek`, whose keys are wrapped again with version 2.
fn rotated(test: &str, kek: &Arc<FakeWrapper>) -> Option<Db> {
    Some(rotate(Db::new(test)?, kek))
}

fn rotate(db: Db, kek: &Arc<FakeWrapper>) -> Db {
    let args = db.keys.args(&connect(&db.s), REAL);
    let a = answer_with(&args, NOW, rewrap::opens(kek)).unwrap();
    assert_eq!(a.outcome, Outcome::Ok, "{a:?}");
    kek.wrap_with(2);
    assert_eq!(rewrapped(&db, kek).json["state"], "finished");
    db
}

fn rewrapped(db: &Db, kek: &Arc<FakeWrapper>) -> Answer {
    let args = rewrap::args(&db.keys.config(), &connect(&db.s), &[]);
    crate::rewrap_cmd::answer(&args, rewrap::opens(kek)).unwrap()
}

fn try_restore(db: &Db, config: &Path, kek: &Arc<FakeWrapper>, more: &[&str]) -> Result<Answer> {
    let mut argv = vec![RESTORE, "--config", config.to_str().unwrap()];
    argv.extend(connect(&db.s));
    argv.extend(more);
    let StoreCmd::RestoreKeys(args) = parsed(&argv) else {
        panic!("another command");
    };
    restored(args, rewrap::opens(kek))
}

#[track_caller]
fn restore_with(db: &Db, kek: &Arc<FakeWrapper>, more: &[&str]) -> Answer {
    try_restore(db, &db.keys.config(), kek, more).unwrap_or_else(|e| panic!("{e:#}"))
}

fn purge_with(db: &Db, more: &[&str]) -> Answer {
    let mut argv = vec![PURGE];
    argv.extend(connect(&db.s));
    argv.extend(more);
    let StoreCmd::PurgeReplacedKeys(args) = parsed(&argv) else {
        panic!("another command");
    };
    purged(args).unwrap()
}

/// What a login of the server can do: put bytes that open nothing in the place of every wrapped
/// key and of the keys of the run limits, through the two functions of the schema.
fn garbage(db: &Db) {
    let config = LeaderConfig::new("node");
    let mut lease = LeaderLease::new(&db.s.config, config).unwrap();
    lease.try_take_over().unwrap();
    let store = PostgresLeaseStore::open_for_key_rows(&db.s.config, &lease.fence()).unwrap();
    let us = TenantId::default_tenant();
    for row in store.key_rows(&us).unwrap() {
        let bad = Rewrapped {
            kek_backend: "other".into(),
            kek_ref: "nothing".into(),
            kek_version: 99,
            wrapped: b"garbage".to_vec(),
        };
        assert!(store
            .replace_wrapped_key(&us, &row.id, &row.wrapped, &bad)
            .unwrap());
    }
    let held = store.sealed_run_limit_keys().unwrap().unwrap();
    // The form the function asks for, and no envelope.
    let bad = [r#"'{"sealed":"attenuo-sealed-value-v1"}'"#; 3].join(",");
    let held = held.join("','");
    let call = format!("encryption_replace_run_limit_keys(ARRAY['{held}'], ARRAY[{bad}])");
    as_default(db, &format!("DO $do$ BEGIN ASSERT {call}; END $do$"));
    lease.step_down().unwrap();
}

/// `sql` in a transaction of the default tenant.
fn as_default(db: &Db, sql: &str) {
    let handle = db.s.handle.as_ref().unwrap();
    let ran =
        handle.with_raw_tx(|tx| tx.batch(&format!("SET LOCAL attenuo.tenant = 'default'; {sql}")));
    ran.unwrap();
}

fn keys(db: &Db) -> String {
    db.text("SELECT string_agg(k::text, ';' ORDER BY dek_id) FROM encryption_keys k")
        + &db.text("SELECT string_agg(value, ';' ORDER BY key) FROM budget_meta")
}

fn kept(db: &Db) -> String {
    db.text("SELECT count(*) FROM encryption_replaced")
}

/// Every wrapped key and the keys of the run limits are replaced by bytes that open nothing, with
/// what the server's login can do. The owner puts them back, and a server opens what they sealed.
#[test]
fn what_was_replaced_by_garbage_is_put_back_and_opens() {
    let kek = Arc::new(FakeWrapper::default());
    let test = "what_was_replaced_by_garbage_is_put_back_and_opens";
    // A login that owns the schema and is held to row-level security.
    let Some((_owner, db)) = Db::of_an_owner(test) else {
        return;
    };
    let db = rotate(db, &kek);
    // Two keys and three texts of the rewrap.
    assert_eq!(kept(&db), "5");
    let good = keys(&db);
    let a = restore_with(&db, &kek, &[]);
    assert_eq!(a.json["state"], "all_open", "{a:?}");
    assert_eq!((a.outcome, &a.json["open"]), (Outcome::Ok, &json!(3)));
    assert_eq!((keys(&db), kept(&db)), (good.clone(), "5".into()));

    garbage(&db);
    let bad = keys(&db);
    assert_ne!(bad, good);
    assert_eq!(kept(&db), "11");
    // No server and no other command goes on with it.
    let args = rewrap::args(&db.keys.config(), &connect(&db.s), &[]);
    crate::rewrap_cmd::answer(&args, rewrap::opens(&kek)).unwrap_err();

    let dry = restore_with(&db, &kek, &["--dry-run"]);
    assert_eq!(dry.json["state"], "can_be_restored", "{dry:?}");
    assert_eq!(dry.json["put_back"].as_array().unwrap().len(), 3);
    assert_eq!(dry.json["run_limit_keys"], "put_back");
    assert!(told(&dry).contains("can be put back"), "{dry:?}");
    assert_eq!((keys(&db), kept(&db)), (bad, "11".into()));

    let a = restore_with(&db, &kek, &[]);
    assert_eq!(a.outcome, Outcome::Ok, "{a:?}");
    assert_eq!(a.json["state"], "restored");
    assert_eq!(
        a.json["put_back"][0]["kek_version"], 2,
        "the newest that opens"
    );
    assert_eq!(keys(&db), good);
    // What it took away is kept too.
    assert_eq!(kept(&db), "17");

    // With the older version disabled the newer kept one is found all the same.
    garbage(&db);
    kek.allow_from(2);
    let a = restore_with(&db, &kek, &[]);
    assert_eq!(a.json["state"], "restored", "{a:?}");
    assert_eq!(a.json["oldest_version_needed"], json!(null));
    assert_eq!(keys(&db), good);
    kek.wrap_with(3);
    let a = rewrapped(&db, &kek);
    assert_eq!(a.json["state"], "finished", "{a:?}");
    db.a_server_with_goes_on(kek.clone());
}

/// With what was kept deleted nothing can be put back: each key is named, and the others are put
/// back all the same.
#[test]
fn a_key_that_nothing_opens_for_is_lost_and_named() {
    let kek = Arc::new(FakeWrapper::default());
    let test = "a_key_that_nothing_opens_for_is_lost_and_named";
    let Some(db) = rotated(test, &kek) else {
        return;
    };
    garbage(&db);
    let newest = db.text(
        "SELECT dek_id FROM encryption_keys WHERE purpose = 'dek' \
         ORDER BY created_at DESC LIMIT 1",
    );
    as_default(
        &db,
        &format!("DELETE FROM encryption_replaced WHERE id = '{newest}'"),
    );
    let a = restore_with(&db, &kek, &[]);
    assert_eq!(a.outcome, Outcome::Exit(1), "{a:?}");
    assert_eq!(a.json["ok"], false);
    assert_eq!(a.json["state"], "keys_lost");
    assert_eq!(a.json["lost"], json!([newest]));
    assert_eq!(a.json["put_back"].as_array().unwrap().len(), 2);
    assert_eq!(a.json["not_keys"], json!([]));
    assert!(told(&a).contains(&format!("lost: {newest}")), "{a:?}");
    // The set of before the rewrap is under the first data key, which was put back.
    assert_eq!(a.json["run_limit_keys"], "put_back");
}

/// Rows that the server's login wrote and that are no keys: one with a version that none can have,
/// and one that the log does not name. The first is put back like any other, the second is told
/// apart from a lost key. A key that goes back with an older version says so. The second keeps a
/// rewrap from its end until the owner deletes it as the guide says, unless its version is one that
/// none can have.
#[test]
fn rows_that_are_no_keys_hold_up_nothing() {
    let kek = Arc::new(FakeWrapper::default());
    let test = "rows_that_are_no_keys_hold_up_nothing";
    let Some((_owner, db)) = Db::of_an_owner(test) else {
        return;
    };
    let db = rotate(db, &kek);
    let index = db.text("SELECT dek_id FROM encryption_keys WHERE purpose = 'index'");
    as_default(
        &db,
        &format!(
            "DO $do$ BEGIN ASSERT encryption_replace_wrapped('{index}', (SELECT wrapped FROM \
             encryption_keys WHERE dek_id = '{index}'), 'other', 'nothing', 4294967296, \
             'garbage'); END $do$; \
             DELETE FROM encryption_replaced WHERE id = '{index}' AND kek_version = 2; \
             INSERT INTO encryption_keys (tenant, dek_id, purpose, kek_backend, kek_ref, \
             kek_version, wrapped, commitment, state, created_at, retired_at) \
             SELECT tenant, made.id, 'dek', kek_backend, kek_ref, made.version, 'garbage', \
             commitment, 'retired', created_at, created_at FROM encryption_keys, \
             (VALUES ('dek-far', 4294967296), ('dek-made-up', 1)) made (id, version) \
             WHERE dek_id = '{index}'"
        ),
    );
    let a = restore_with(&db, &kek, &[]);
    assert_eq!(a.outcome, Outcome::Ok, "{a:?}");
    assert_eq!(a.json["state"], "restored");
    assert_eq!(a.json["put_back"][0]["key_id"], *index);
    assert_eq!(a.json["put_back"][0]["kek_version"], 1);
    assert_eq!(a.json["not_keys"], json!(["dek-far", "dek-made-up"]));
    assert_eq!(
        (&a.json["lost"], &a.json["oldest_version_needed"]),
        (&json!([]), &json!(1))
    );
    let t = told(&a);
    assert!(t.contains("version 1 of the key is needed"), "{t}");
    assert!(!t.contains("backup"), "{t}");

    let a = rewrapped(&db, &kek);
    assert_eq!(a.json["state"], "keys_left", "{a:?}");
    assert_eq!(a.json["not_rewrapped"][0]["key_id"], "dek-made-up");
    assert_eq!(a.json["left"], 1);
    let guide = include_str!("../../../../docs/guides/encrypting-stored-data.md");
    let sql = "DELETE FROM attenuo.encryption_keys WHERE tenant = 'default' \
               AND dek_id = 'dek-made-up';";
    assert!(guide.contains(sql));
    // The schema of the test has another name.
    as_default(&db, &sql.replace("attenuo.enc", "enc"));
    let a = rewrapped(&db, &kek);
    assert_eq!(a.json["state"], "finished", "{a:?}");
    db.a_server_with_goes_on(kek.clone());
    // The owner's login is held to row-level security, and deletes what was kept all the same.
    let rows = kept(&db);
    let a = purge_with(&db, &["--older-than-days", "0"]);
    assert_eq!(a.json["rows"].to_string(), rows, "{a:?}");
    assert_eq!(kept(&db), "0");
}

/// Another key than the store's, a key service that is away, a clear store and a node that leads:
/// refused, with nothing written.
#[test]
fn a_restore_that_cannot_judge_writes_nothing() {
    let kek = Arc::new(FakeWrapper::default());
    let test = "a_restore_that_cannot_judge_writes_nothing";
    let Some(db) = rotated(test, &kek) else {
        return;
    };
    garbage(&db);
    let before = (keys(&db), kept(&db));
    let refused = |a: Answer, code: &str| {
        assert_eq!(a.outcome, Outcome::No, "{a:?}");
        assert_eq!(a.json["refused"]["code"], code, "{a:?}");
        assert!(told(&a).starts_with(&format!("store restore-keys refused ({code}): ")));
    };
    refused(
        restore_with(&db, &Arc::new(FakeWrapper::default()), &[]),
        OTHER_KEY,
    );
    kek.fail_all(Some(WrapErrorKind::Unavailable));
    refused(restore_with(&db, &kek, &[]), KEY_SERVICE);
    kek.fail_all(None);
    {
        let _leads = lead_for_tests(&db.s.config).unwrap();
        refused(
            restore_with(&db, &kek, &[]),
            attenuo_audit::enable::REFUSED_IN_USE,
        );
    }
    assert_eq!((keys(&db), kept(&db)), before);

    let Some(clear) = Db::new("a_restore_that_cannot_judge_clear") else {
        return;
    };
    refused(restore_with(&clear, &kek, &[]), ENCRYPTION_NOT_ON);
}

/// A store on which `store enable-encryption` stopped before its last step is refused, and the
/// answer says what to run.
#[test]
fn a_store_that_is_encrypted_halfway_is_refused() {
    let Some(db) = Db::new("a_store_that_is_encrypted_halfway_is_refused") else {
        return;
    };
    db.stop("budget_meta", "key <> 'user_key' OR length(value) = 64");
    db.try_run(REAL).unwrap_err();
    db.go("budget_meta");
    let before = (keys(&db), kept(&db));
    let a = restore_with(&db, &Arc::new(FakeWrapper::default()), &[]);
    assert_eq!(a.outcome, Outcome::No, "{a:?}");
    assert_eq!(a.json["refused"]["code"], ENCRYPTION_NOT_ON, "{a:?}");
    assert!(told(&a).contains("stopped halfway"), "{a:?}");
    assert_eq!((keys(&db), kept(&db)), before);
}

/// Only what is older than the age goes, a dry run deletes none, and a node may lead meanwhile.
#[test]
fn a_purge_takes_what_is_older_than_the_age() {
    let kek = Arc::new(FakeWrapper::default());
    let test = "a_purge_takes_what_is_older_than_the_age";
    let Some(db) = rotated(test, &kek) else {
        return;
    };
    as_default(
        &db,
        "UPDATE encryption_replaced SET replaced_at = now() - interval '31 days' \
         WHERE kind = 'key'",
    );
    let _leads = lead_for_tests(&db.s.config).unwrap();
    let a = purge_with(&db, &["--older-than-days", "30", "--dry-run"]);
    assert_eq!((a.outcome, &a.json["rows"]), (Outcome::Ok, &json!(2)));
    assert_eq!(kept(&db), "5");
    let a = purge_with(&db, &["--older-than-days", "32"]);
    assert_eq!(a.json["rows"], 0, "{a:?}");
    let a = purge_with(&db, &["--older-than-days", "30"]);
    assert_eq!(a.json["rows"], 2, "{a:?}");
    assert_eq!(kept(&db), "3");
    let a = purge_with(&db, &["--older-than-days", "0"]);
    assert_eq!(a.json["rows"], 3, "{a:?}");
    assert_eq!(kept(&db), "0");
}
