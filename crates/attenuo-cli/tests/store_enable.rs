//! `attenuo store enable-tenancy` is not available yet, in every build: it answers the refusal
//! `not_available` and exits 2, and checks and writes nothing, on a SQLite file and on a
//! Postgres URL alike.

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

#[test]
fn enable_tenancy_is_not_available_and_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let db = store(dir.path());
    let before = std::fs::read(&db).unwrap();
    for dry in [false, true] {
        let mut cmd = attenuo();
        cmd.args(["store", "enable-tenancy", "--db"])
            .arg(&db)
            .args(["--operator", "ops"]);
        if dry {
            cmd.arg("--dry-run");
        }
        let out = cmd.output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{out:?}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("not_available"), "{err}");
        assert!(out.stdout.is_empty());
    }
    let out = attenuo()
        .args(["--json", "store", "enable-tenancy", "--db"])
        .arg(&db)
        .args(["--operator", "ops"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["ok"], false);
    assert_eq!(v["refused"]["code"], "not_available");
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
    let out = attenuo()
        .args([
            "--json",
            "store",
            "enable-tenancy",
            "--url",
            "postgres://attenuo@127.0.0.1:1/none",
            "--schema",
            "attenuo",
            "--operator",
            "ops",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["refused"]["code"], "not_available");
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
