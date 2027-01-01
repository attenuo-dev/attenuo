//! `attenuo audit verify` on a log with records that a later version wrote: it says so, it does
//! not pass, and it has an exit code of its own, for export files and for a server's log.

// Configs are built field by field from `Config::default()`, as in the server tests.
#![allow(clippy::field_reassign_with_default)]

#[path = "."]
mod audit_common {
    #[path = "../../attenuo-audit/tests/common/mod.rs"]
    pub mod common;
    #[path = "../../attenuo-audit/tests/common/newer.rs"]
    pub mod newer;
}
mod common;

use std::path::Path;
use std::process::Output;

use attenuo_proxy::testing::spawn_router;
use attenuo_server::Config;
use audit_common::common::rows;
use audit_common::newer::{issuer, jwks, Log};
use serde_json::{json, Value};

use common::attenuo;

const ADMIN: &str = "audit-verify-newer-test-admin";

/// A member whose name would move the cursor of a terminal, and one in an object.
fn add_members(record: &mut Value) {
    record["of_\u{1b}[2Jlater"] = json!(1);
    record["labels"] = json!({ "tainted_by": [1], "example": true });
}

fn log_of(signed: &[u64], i: &attenuo_token::Issuer) -> Log {
    Log::new(8, signed, i, |seq, r| {
        if seq == 3 || seq == 6 {
            add_members(r);
        }
    })
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn verify(dir: &Path, files: &[&str], extra: &[&str]) -> Output {
    let mut c = attenuo();
    c.current_dir(dir)
        .args(["audit", "verify", "--jwks", "keys.json"]);
    for f in files {
        c.args(["--file", f]);
    }
    c.args(extra).output().unwrap()
}

#[test]
fn a_newer_export_exits_3_and_says_what_it_is() {
    let dir = tempfile::tempdir().unwrap();
    let write = |name: &str, text: String| std::fs::write(dir.path().join(name), text).unwrap();
    let i = issuer();
    write("keys.json", jwks(&i).to_string());
    let log = log_of(&[4, 8], &i);
    write("newer.jsonl", log.export());

    let out = verify(dir.path(), &["newer.jsonl"], &[]);
    let t = text(&out);
    assert_eq!(out.status.code(), Some(3), "{t}");
    assert!(
        t.contains("audit chain links: 8 entries verified\n") && !t.contains("audit chain OK"),
        "{t}"
    );
    assert!(
        t.contains("records NEWER than this version: 2, the first at seq 3, with members"),
        "{t}"
    );
    assert!(
        t.contains("\"labels.example\"") && t.contains("not a pass"),
        "{t}"
    );
    assert!(!t.contains('\u{1b}'), "{t:?}");

    let out = verify(dir.path(), &["newer.jsonl"], &["--json"]);
    assert_eq!(out.status.code(), Some(3));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        (&v["ok"], &v["first_bad_seq"]),
        (&json!(false), &Value::Null)
    );
    assert_eq!(
        (
            &v["newer_records"]["entries"],
            &v["newer_records"]["first_seq"]
        ),
        (&json!(2), &json!(3))
    );

    // No checkpoint after the second one: a break, whatever the flags.
    write("tail.jsonl", log_of(&[4], &i).export());
    for extra in [&[][..], &["--allow-unsigned-tail"][..]] {
        let out = verify(dir.path(), &["tail.jsonl"], extra);
        let t = text(&out);
        assert_eq!(out.status.code(), Some(2), "{t}");
        assert!(t.contains("audit chain BROKEN at seq 6"), "{t}");
        assert!(t.contains("the record at seq 6 has members"), "{t}");
    }

    // A checkpoint that does not verify beside them: nothing is said of what covers them.
    let mut bad = log.clone();
    bad.checkpoints[0]["signature"] = bad.checkpoints[1]["signature"].clone();
    write("bad.jsonl", bad.export());
    let out = verify(dir.path(), &["bad.jsonl"], &[]);
    let t = text(&out);
    assert_eq!(out.status.code(), Some(2), "{t}");
    assert!(t.contains("records NEWER than this version: 2"), "{t}");
    assert!(!t.contains("covers each of them"), "{t}");

    // A changed record beside them, hashed again with all that follows it.
    let mut changed = log.clone();
    changed.entries[4]["record"]["tool"] = json!("delete_repo");
    changed.rehash(5);
    write("changed.jsonl", changed.export());
    let out = verify(dir.path(), &["changed.jsonl"], &[]);
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
}

/// Several files read as one log, and the flags that ask for more or less of it.
#[test]
fn files_that_link_and_the_flags_keep_the_exit_status() {
    let dir = tempfile::tempdir().unwrap();
    let write = |name: &str, text: String| std::fs::write(dir.path().join(name), text).unwrap();
    let i = issuer();
    write("keys.json", jwks(&i).to_string());
    let log = log_of(&[4, 8], &i);
    write("newer.jsonl", log.export());
    // One log as two files: newer records in both, and in the second only.
    let part = |log: &Log, from: u64, to: u64| -> String {
        let mut lines = Vec::new();
        for line in log.export().lines() {
            let mut v: Value = serde_json::from_str(line).unwrap();
            if v["type"] == "header" {
                v["from"] = json!(from);
                v["to"] = json!(to);
            } else if !(from..=to).contains(&v["seq"].as_u64().unwrap()) {
                continue;
            }
            lines.push(v.to_string());
        }
        lines.join("\n")
    };
    let second_only = Log::new(8, &[4, 8], &i, |seq, r| {
        if seq == 6 {
            add_members(r);
        }
    });
    let files = ["a.jsonl", "b.jsonl"];
    for log in [&log, &second_only] {
        write("a.jsonl", part(log, 1, 4));
        write("b.jsonl", part(log, 5, 8));
        let out = verify(dir.path(), &files, &[]);
        let t = text(&out);
        assert_eq!(out.status.code(), Some(3), "{t}");
        assert!(
            t.contains("all files: NOT A PASS: they hold records newer than this version"),
            "{t}"
        );
        // And one of them changed.
        let mut changed = log.clone();
        changed.entries[6]["record"]["tool"] = json!("delete_repo");
        write("b.jsonl", part(&changed, 5, 8));
        let out = verify(dir.path(), &files, &[]);
        assert_eq!(out.status.code(), Some(2), "{}", text(&out));
    }

    let shipped: String = log.checkpoints.iter().map(|c| format!("{c}\n")).collect();
    write("shipped.jsonl", shipped);
    for extra in [
        &["--allow-unsigned-tail"][..],
        &["--checkpoints", "shipped.jsonl", "--expect-head"],
    ] {
        let out = verify(dir.path(), &["newer.jsonl"], extra);
        assert_eq!(out.status.code(), Some(3), "{extra:?}: {}", text(&out));
    }
}

/// What is checked beside each file still fails the command as it did.
#[test]
fn another_fault_of_the_files_exits_2() {
    let dir = tempfile::tempdir().unwrap();
    let write = |name: &str, text: String| std::fs::write(dir.path().join(name), text).unwrap();
    let i = issuer();
    write("keys.json", jwks(&i).to_string());
    let log = log_of(&[4, 8], &i);
    write("newer.jsonl", log.export());
    let shipped = |log: &Log| {
        log.checkpoints
            .iter()
            .map(|c| format!("{c}\n"))
            .collect::<String>()
    };
    write("shipped.jsonl", shipped(&log));
    let with = ["--checkpoints", "shipped.jsonl"];
    let out = verify(dir.path(), &["newer.jsonl"], &with);
    assert_eq!(out.status.code(), Some(3), "{}", text(&out));
    // Shipped checkpoints of another log.
    write(
        "shipped.jsonl",
        shipped(&Log::new(8, &[4, 8], &i, |_, _| {})),
    );
    let out = verify(dir.path(), &["newer.jsonl"], &with);
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
    // Two files that are not one log.
    let out = verify(dir.path(), &["newer.jsonl", "newer.jsonl"], &[]);
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
    assert!(text(&out).contains("all files: FAILED"), "{}", text(&out));
}

/// A server whose file holds such records answers the same, and the command does too.
#[tokio::test(flavor = "multi_thread")]
async fn a_servers_log_with_newer_records_exits_3() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("audit.sqlite");
    let pem = dir.path().join("issuer.pem");
    let i = issuer();
    std::fs::write(&pem, i.private_key_pem()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pem, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let log = log_of(&[4, 8], &i);
    drop(attenuo_audit::SqliteAudit::open(&db).unwrap());
    {
        let c = rusqlite::Connection::open(&db).unwrap();
        for e in &log.entries {
            rows::insert(&c, None, &serde_json::from_value(e.clone()).unwrap()).unwrap();
        }
        for cp in &log.checkpoints {
            let text = |m: &str| cp[m].as_str().unwrap().to_string();
            c.execute(
                "INSERT INTO checkpoints (seq, head_hash, at, kid, signature) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![
                    cp["seq"].as_i64(),
                    text("head_hash"),
                    text("at"),
                    text("kid"),
                    text("signature")
                ],
            )
            .unwrap();
        }
    }
    let mut cfg = Config::default();
    cfg.audit.sqlite_path = db.to_string_lossy().into_owned();
    cfg.admin.token = Some(ADMIN.into());
    cfg.issuer.private_key_pem_path = Some(pem);
    let (router, _state) = attenuo_server::build(&cfg).unwrap();
    let server = spawn_router(router).await.unwrap();
    let url = server.url("");
    let run = |args: &[&str]| {
        let mut c = attenuo();
        c.env("ATTENUO_ADMIN_TOKEN", ADMIN)
            .args(["--server", &url, "audit"])
            .args(args);
        tokio::task::spawn_blocking(move || c.output().unwrap())
    };
    let out = run(&["verify"]).await.unwrap();
    let t = text(&out);
    assert_eq!(out.status.code(), Some(3), "{t}");
    assert!(
        t.contains("records NEWER than this version: 2, the first at seq 3"),
        "{t}"
    );

    // No export is made of such a log, and a prune needs one as its archive.
    let file = dir.path().join("export.jsonl");
    let out = run(&["export", "--out", file.to_str().unwrap()])
        .await
        .unwrap();
    assert!(!out.status.success(), "{}", text(&out));
    assert!(!file.exists());
}
