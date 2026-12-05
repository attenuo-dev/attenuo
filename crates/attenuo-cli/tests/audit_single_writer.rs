//! `attenuo audit single-writer` on a real server's file (ADR-0038): a server latches on
//! another process's append and leaves a marker; the command refuses while the server runs,
//! shows the marker with the server stopped, refuses an acknowledgement with the wrong seq and
//! clears it with the found seq, after which a server starts clean on the file. The library
//! side is tested in `crates/attenuo-audit/src/sqlite/single_writer_tests.rs`.

// Configs are built field by field from `Config::default()`, as in the server tests.
#![allow(clippy::field_reassign_with_default)]

#[path = "../../attenuo-audit/tests/common/mod.rs"]
mod audit_common;
mod common;

use std::path::Path;
use std::process::Output;
use std::sync::Arc;

use attenuo_audit::AuditSink;
use attenuo_proxy::testing::{spawn_router, Spawned};
use attenuo_server::{AppState, Config};
use serde_json::Value;

use common::attenuo;

fn config(dir: &Path) -> Config {
    let mut cfg = Config::default();
    cfg.audit.sqlite_path = dir.join("audit.sqlite").to_string_lossy().into_owned();
    cfg.issuer.private_key_pem_path = Some(dir.join("issuer.pem"));
    cfg
}

async fn start(dir: &Path) -> (Spawned, Arc<AppState>) {
    let (router, state) = attenuo_server::build(&config(dir)).unwrap();
    (spawn_router(router).await.unwrap(), state)
}

/// Stop the server and wait until it has let go of the file.
async fn stop(server: Spawned, state: Arc<AppState>) {
    drop(server);
    let released = state.released();
    drop(state);
    tokio::time::timeout(std::time::Duration::from_secs(30), released)
        .await
        .expect("the server let go of its state");
}

/// `attenuo [--json] audit single-writer --db <file> [extra]`, with no server and no token.
async fn single_writer(db: &Path, json: bool, extra: &[&str]) -> Output {
    let mut c = attenuo();
    if json {
        c.arg("--json");
    }
    c.args(["audit", "single-writer", "--db"])
        .arg(db)
        .args(extra);
    tokio::task::spawn_blocking(move || c.output().unwrap())
        .await
        .unwrap()
}

fn assert_exit(out: &Output, code: i32) -> String {
    let t = format!(
        "status {:?}\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(code), "{t}");
    t
}

#[tokio::test]
async fn a_latched_file_is_shown_and_acknowledged_only_with_the_head_seq() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("audit.sqlite");
    let (server, state) = start(dir.path()).await;
    let mine = state
        .unscoped_audit()
        .append(audit_common::record(0))
        .unwrap();
    let other = attenuo_audit::SqliteAudit::open(&db).unwrap();
    let foreign = other.append(audit_common::record(1)).unwrap();
    assert!(matches!(
        state.unscoped_audit().append(audit_common::record(2)),
        Err(attenuo_audit::AuditError::SingleWriterLatched { .. })
    ));
    // The other writer goes on after the latch: the head moves past the marker's found seq.
    let later = other.append(audit_common::record(3)).unwrap();
    drop(other);
    let head = later.seq.to_string();

    // Refused while the server runs: the file is not changed.
    let t = assert_exit(
        &single_writer(&db, false, &["--acknowledge-head-seq", &head]).await,
        2,
    );
    assert!(t.contains("refused: in_use: "), "{t}");
    stop(server, state).await;

    // Shown: both heads, the head now and every row after the server's.
    let out = single_writer(&db, true, &[]).await;
    assert_exit(&out, 2);
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["latched"], true, "{v}");
    assert_eq!(v["marker"]["expected_seq"], mine.seq, "{v}");
    assert_eq!(
        v["marker"]["expected_hash"],
        mine.entry_hash.as_str(),
        "{v}"
    );
    assert_eq!(v["marker"]["found_seq"], foreign.seq, "{v}");
    assert_eq!(
        v["marker"]["found_hash"],
        foreign.entry_hash.as_str(),
        "{v}"
    );
    assert_eq!(v["head_seq"], later.seq, "{v}");
    assert_eq!(v["rows_after_expected"], 2, "{v}");
    assert_eq!(v["foreign_rows"][0]["seq"], foreign.seq, "{v}");
    assert_eq!(v["foreign_rows"][1]["seq"], later.seq, "{v}");
    assert_eq!(v["expected_row_intact"], true, "{v}");
    assert_eq!(v["acknowledgement"], "not_asked", "{v}");
    let t = assert_exit(&single_writer(&db, false, &[]).await, 2);
    assert!(t.contains("LATCHED (single writer)"), "{t}");
    assert!(t.contains(&format!("  seq {} ", later.seq)), "{t}");
    assert!(t.contains(&format!("--acknowledge-head-seq {head}")), "{t}");

    // The marker's found seq is not the head now: refused, nothing changes.
    let found = foreign.seq.to_string();
    let t = assert_exit(
        &single_writer(&db, false, &["--acknowledge-head-seq", &found]).await,
        2,
    );
    assert!(t.contains("refused: --acknowledge-head-seq must be"), "{t}");
    let t = assert_exit(
        &single_writer(&db, false, &["--acknowledge-head-seq", &head]).await,
        0,
    );
    assert!(t.contains("acknowledged: the marker is replaced"), "{t}");
    let t = assert_exit(&single_writer(&db, false, &[]).await, 0);
    assert!(t.contains("no single-writer latch marker"), "{t}");
    assert!(t.contains("1 acknowledgement(s) not yet written"), "{t}");

    // The next server writes the acknowledgement first, then goes on.
    let (server, state) = start(dir.path()).await;
    let ack = state.unscoped_audit().head().unwrap().unwrap();
    assert_eq!(ack.seq, later.seq + 1);
    assert_eq!(ack.record.tool, attenuo_audit::ACKNOWLEDGE_TOOL);
    let next = state
        .unscoped_audit()
        .append(audit_common::record(4))
        .unwrap();
    assert_eq!(next.seq, ack.seq + 1);
    stop(server, state).await;
    let t = assert_exit(&single_writer(&db, false, &[]).await, 0);
    assert!(!t.contains("not yet written"), "{t}");
}

/// What the file holds is printed with its control characters escaped: a planted marker
/// cannot send terminal escapes or forge lines. An unreadable one is removed only when named.
#[tokio::test]
async fn a_planted_marker_is_printed_escaped_and_removed_only_when_named() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("audit.sqlite");
    let (server, state) = start(dir.path()).await;
    state
        .unscoped_audit()
        .append(audit_common::record(0))
        .unwrap();
    stop(server, state).await;
    let c = rusqlite::Connection::open(&db).unwrap();
    let marker = serde_json::json!({
        "expected_seq": 1, "expected_hash": "\u{1b}[31mred\nforged line",
        "found_seq": 2, "found_hash": "x\u{7}", "at": "now"
    });
    c.execute(
        "INSERT INTO audit_meta (key, value) VALUES ('single_writer_latch', ?1)",
        [marker.to_string()],
    )
    .unwrap();
    drop(c);
    let out = single_writer(&db, false, &[]).await;
    let t = assert_exit(&out, 2);
    assert!(!out.stdout.contains(&0x1b), "{t}");
    assert!(!out.stdout.contains(&0x07), "{t}");
    assert!(!t.contains("\nforged line"), "{t}");
    let out = single_writer(&db, true, &[]).await;
    assert!(!out.stdout.contains(&0x1b));

    // Not a marker at all: shown escaped, refused without the flag, removed with it.
    let c = rusqlite::Connection::open(&db).unwrap();
    c.execute(
        "UPDATE audit_meta SET value = 'not json \u{1b}[2J' WHERE key = 'single_writer_latch'",
        [],
    )
    .unwrap();
    drop(c);
    let out = single_writer(&db, false, &[]).await;
    let t = assert_exit(&out, 2);
    assert!(t.contains("marker unreadable"), "{t}");
    assert!(!out.stdout.contains(&0x1b), "{t}");
    let t = assert_exit(
        &single_writer(&db, false, &["--acknowledge-head-seq", "1"]).await,
        2,
    );
    assert!(t.contains("add --acknowledge-unreadable"), "{t}");
    assert_exit(
        &single_writer(
            &db,
            false,
            &["--acknowledge-head-seq", "1", "--acknowledge-unreadable"],
        )
        .await,
        0,
    );
    // The next server starts, and writes the acknowledgement first.
    let (server, state) = start(dir.path()).await;
    let ack = state.unscoped_audit().head().unwrap().unwrap();
    assert_eq!(ack.record.tool, attenuo_audit::ACKNOWLEDGE_TOOL);
    assert!(ack
        .record
        .single_writer
        .unwrap()
        .unreadable_marker_sha256
        .is_some());
    stop(server, state).await;
}

/// A missing file is an error (exit 1) and is not created.
#[tokio::test]
async fn a_missing_file_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("none.sqlite");
    assert_exit(&single_writer(&db, false, &[]).await, 1);
    assert!(!db.exists());
}
