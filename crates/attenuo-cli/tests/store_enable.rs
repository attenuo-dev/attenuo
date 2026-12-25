//! `attenuo store enable-tenancy`, `attenuo store enable-encryption` and the commands on the keys of
//! an encrypted store are not available yet, in every build: each answers the refusal `not_available` and exits 2, and checks and writes
//! nothing, on a SQLite file and on a Postgres URL alike.

#[path = "../../attenuo-audit/tests/common/mod.rs"]
mod audit_common;
mod common;

use attenuo_audit::AuditSink as _;
use serde_json::Value;

use common::attenuo;

/// A SQLite store with records.
fn store(dir: &std::path::Path) -> std::path::PathBuf {
    let path = dir.join("audit.sqlite");
    let log = attenuo_audit::SqliteAudit::open(&path).unwrap();
    for i in 0..3 {
        log.append(audit_common::record(i)).unwrap();
    }
    drop(log);
    path
}

/// The runs a user may ask for: with nothing said about the way back, a dry run, and the one
/// that would write.
const RUNS: [&[&str]; 3] = [&[], &["--dry-run"], &["--acknowledge-no-way-back"]];

/// The whole answer of `store enable-<what>`, byte for byte, as text and as JSON.
#[track_caller]
fn not_available(what: &str, text: &std::process::Output, json: &std::process::Output) {
    let detail = format!(
        "turning {what} on is not available in this release: nothing was checked or written"
    );
    refusal(&format!("store enable-{what}"), &detail, text, json);
}

#[track_caller]
fn refusal(command: &str, detail: &str, text: &std::process::Output, json: &std::process::Output) {
    assert_eq!(text.status.code(), Some(2), "{text:?}");
    assert_eq!(
        String::from_utf8_lossy(&text.stderr),
        format!("{command} refused (not_available): {detail}\n")
    );
    assert!(text.stdout.is_empty(), "{text:?}");
    assert_eq!(json.status.code(), Some(2), "{json:?}");
    assert_eq!(
        serde_json::from_slice::<Value>(&json.stdout).unwrap(),
        serde_json::json!({
            "ok": false,
            "refused": {"code": "not_available", "detail": detail},
        })
    );
    assert!(json.stderr.is_empty(), "{json:?}");
}

#[test]
fn enable_tenancy_is_not_available_and_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let db = store(dir.path());
    let before = std::fs::read(&db).unwrap();
    for more in RUNS {
        let run = |json: bool| {
            let mut cmd = attenuo();
            if json {
                cmd.arg("--json");
            }
            cmd.args(["store", "enable-tenancy", "--db"])
                .arg(&db)
                .args(["--operator", "ops"])
                .args(more);
            cmd.output().unwrap()
        };
        not_available("tenancy", &run(false), &run(true));
    }
    assert_eq!(
        std::fs::read(&db).unwrap(),
        before,
        "the file is not changed"
    );
    let log = attenuo_audit::SqliteAudit::open(&db).unwrap();
    assert_eq!(
        attenuo_audit::AuditTenancy::tenancy_state(&log)
            .unwrap()
            .as_str(),
        "not_enabled"
    );
    assert_eq!(log.head().unwrap().unwrap().seq, 3);
}

/// On Postgres too, in a build with the backend or without it: no connection is made.
#[test]
fn enable_tenancy_on_a_url_is_not_available() {
    for more in RUNS {
        let run = |json: bool| {
            let mut cmd = attenuo();
            if json {
                cmd.arg("--json");
            }
            cmd.args([
                "store",
                "enable-tenancy",
                "--url",
                "postgres://attenuo@127.0.0.1:1/none",
                "--schema",
                "attenuo",
                "--operator",
                "ops",
            ])
            .args(more);
            cmd.output().unwrap()
        };
        not_available("tenancy", &run(false), &run(true));
    }
}

/// The flags it will take are checked as usage: a store and an operator are required.
#[test]
fn enable_tenancy_needs_a_store_and_an_operator() {
    for args in [
        &["store", "enable-tenancy", "--operator", "ops"][..],
        &["store", "enable-tenancy", "--db", "x.sqlite"][..],
        &[
            "store",
            "enable-tenancy",
            "--db",
            "x.sqlite",
            "--url",
            "postgres://u@h/d",
            "--operator",
            "ops",
        ][..],
    ] {
        let out = attenuo().args(args).output().unwrap();
        assert_ne!(out.status.code(), Some(0), "{args:?}");
        assert_ne!(
            out.status.code(),
            Some(2),
            "{args:?}: a usage error is not a refusal"
        );
    }
}

/// Neither the store nor the config is opened: with a config that has the section, one that is
/// not there, and a store that is not there.
#[test]
fn enable_encryption_is_not_available_and_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let db = store(dir.path());
    let config = dir.path().join("attenuo.toml");
    let section = "[encryption]\nbackend = \"file\"\nkey_path = \"/nonexistent/kek.b64\"\n";
    std::fs::write(&config, section).unwrap();
    let before = std::fs::read(&db).unwrap();
    let (db, config) = (db.to_str().unwrap(), config.to_str().unwrap());
    let url = "postgres://attenuo@127.0.0.1:1/none";
    for (at, config) in [
        (["--db", db], config),
        (["--db", db], "/nonexistent/attenuo.toml"),
        (["--db", "/nonexistent/audit.sqlite"], config),
        (["--url", url], config),
    ] {
        for more in RUNS {
            let run = |json: bool| {
                let mut cmd = attenuo();
                if json {
                    cmd.arg("--json");
                }
                cmd.args(["store", "enable-encryption", "--operator", "ops"])
                    .args(["--config", config])
                    .args(at)
                    .args(more);
                cmd.output().unwrap()
            };
            not_available("encryption", &run(false), &run(true));
        }
    }
    assert!(
        std::fs::read(db).unwrap() == before,
        "the file is not changed"
    );
    let log = attenuo_audit::SqliteAudit::open(db).unwrap();
    assert_eq!(log.encryption_state().unwrap().as_str(), "not_enabled");
}

/// The commands on the keys of an encrypted store: no such store is made yet. Neither the config
/// nor the store is opened, in a build with the backend or without it.
#[test]
fn the_commands_on_the_keys_are_not_available() {
    let dir = tempfile::tempdir().unwrap();
    let db = store(dir.path());
    let before = std::fs::read(&db).unwrap();
    let url = ["--url", "postgres://attenuo@127.0.0.1:1/none"];
    let config = ["--config", "/nowhere/attenuo.toml"];
    let file = ["--db", db.to_str().unwrap()];
    let (rewrap, restore, purge) = (
        "wrapping the keys of a store again",
        "putting replaced keys back",
        "deleting replaced keys",
    );
    for (command, what, args) in [
        (
            "rewrap-keys",
            rewrap,
            [&config[..], &file, &["--operator", "ops"]].concat(),
        ),
        (
            "rewrap-keys",
            rewrap,
            [&config[..], &url, &["--operator", "ops"]].concat(),
        ),
        ("restore-keys", restore, [&config[..], &url].concat()),
        (
            "purge-replaced-keys",
            purge,
            [&url[..], &["--older-than-days", "0"]].concat(),
        ),
    ] {
        for more in [&[][..], &["--dry-run"]] {
            let run = |json: &[&str]| {
                let mut cmd = attenuo();
                cmd.args(json)
                    .args(["store", command])
                    .args(&args)
                    .args(more);
                cmd.output().unwrap()
            };
            let detail =
                format!("{what} is not available in this release: nothing was checked or written");
            refusal(
                &format!("store {command}"),
                &detail,
                &run(&[]),
                &run(&["--json"]),
            );
        }
    }
    assert_eq!(std::fs::read(&db).unwrap(), before);
}
