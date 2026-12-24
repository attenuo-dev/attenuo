//! `attenuo tenant import` is not available yet, in every build: it answers the refusal
//! `not_available` and exits 2, and reads and writes nothing, with a SQLite target and with a
//! Postgres URL alike.

#[path = "../../attenuo-audit/tests/common/mod.rs"]
mod audit_common;
mod common;

use attenuo_audit::AuditSink as _;
use serde_json::Value;

use common::attenuo;

/// A SQLite store with records.
fn store(dir: &std::path::Path, name: &str) -> std::path::PathBuf {
    let path = dir.join(name);
    let log = attenuo_audit::SqliteAudit::open(&path).unwrap();
    for i in 0..3 {
        log.append(audit_common::record(i)).unwrap();
    }
    drop(log);
    path
}

fn import_args(cmd: &mut std::process::Command, dir: &std::path::Path, from: &std::path::Path) {
    cmd.args(["tenant", "import", "--from"])
        .arg(from)
        .args(["--as", "gamma", "--jwks"])
        .arg(dir.join("source.jwks.json"))
        .arg("--config")
        .arg(dir.join("attenuo.toml"))
        .args(["--operator", "ops"]);
}

#[test]
fn tenant_import_is_not_available_and_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let source = store(dir.path(), "source.sqlite");
    let target = store(dir.path(), "target.sqlite");
    let (source_before, target_before) = (
        std::fs::read(&source).unwrap(),
        std::fs::read(&target).unwrap(),
    );
    for dry in [false, true] {
        let mut cmd = attenuo();
        import_args(&mut cmd, dir.path(), &source);
        cmd.arg("--db").arg(&target);
        if dry {
            cmd.arg("--dry-run");
        }
        let out = cmd.output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{out:?}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("tenant import refused (not_available)"),
            "{err}"
        );
        assert!(out.stdout.is_empty());
    }
    let mut cmd = attenuo();
    cmd.arg("--json");
    import_args(&mut cmd, dir.path(), &source);
    let out = cmd.arg("--db").arg(&target).output().unwrap();
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["ok"], false);
    assert_eq!(v["refused"]["code"], "not_available");
    assert_eq!(std::fs::read(&source).unwrap(), source_before);
    assert_eq!(
        std::fs::read(&target).unwrap(),
        target_before,
        "the target is not changed"
    );
    let log = attenuo_audit::SqliteAudit::open(&target).unwrap();
    assert_eq!(log.head().unwrap().unwrap().seq, 3);
}

/// On Postgres too, in a build with the backend or without it: no connection is made.
#[test]
fn tenant_import_into_a_url_is_not_available() {
    let dir = tempfile::tempdir().unwrap();
    let mut cmd = attenuo();
    cmd.arg("--json");
    import_args(&mut cmd, dir.path(), &dir.path().join("source.sqlite"));
    let out = cmd
        .args([
            "--url",
            "postgres://attenuo@127.0.0.1:1/none",
            "--schema",
            "attenuo",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["refused"]["code"], "not_available");
}

/// The flags it will take are checked as usage: a source, a name, keys, a config, one
/// target and an operator are required.
#[test]
fn tenant_import_needs_its_source_name_keys_config_and_one_target() {
    let full = [
        "tenant",
        "import",
        "--from",
        "s.sqlite",
        "--as",
        "gamma",
        "--jwks",
        "k.json",
        "--config",
        "a.toml",
        "--db",
        "t.sqlite",
        "--operator",
        "ops",
    ];
    let mut cases: Vec<Vec<&str>> = Vec::new();
    // Each required flag left out, with its value.
    for at in [2, 4, 6, 8, 10, 12] {
        let mut v = full.to_vec();
        v.drain(at..at + 2);
        cases.push(v);
    }
    let mut both = full.to_vec();
    both.extend(["--url", "postgres://u@h/d"]);
    cases.push(both);
    for args in cases {
        let out = attenuo().args(&args).output().unwrap();
        assert_ne!(out.status.code(), Some(0), "{args:?}");
        assert_ne!(
            out.status.code(),
            Some(2),
            "{args:?}: a usage error is not a refusal"
        );
    }
    let out = attenuo().args(full).output().unwrap();
    assert_eq!(out.status.code(), Some(2), "{out:?}");
}
