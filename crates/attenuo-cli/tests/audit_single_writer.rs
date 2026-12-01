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
async fn a_latched_file_is_shown_and_cleared_only_with_the_found_seq() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("audit.sqlite");
    let (server, state) = start(dir.path()).await;
    let mine = state.audit.append(audit_common::record(0)).unwrap();
    let foreign = attenuo_audit::SqliteAudit::open(&db)
        .unwrap()
        .append(audit_common::record(1))
        .unwrap();
    assert!(matches!(
        state.audit.append(audit_common::record(2)),
        Err(attenuo_audit::AuditError::SingleWriterLatched { .. })
    ));
    let found = foreign.seq.to_string();

    // Refused while the server runs: the file is not changed.
    let t = assert_exit(
        &single_writer(&db, false, &["--acknowledge-found-seq", &found]).await,
        2,
    );
    assert!(t.contains("refused: in_use: "), "{t}");
    stop(server, state).await;

    // Shown: both heads and the rows after the server's.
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
    assert_eq!(v["rows_after_expected"], 1, "{v}");
    assert_eq!(v["expected_row_intact"], true, "{v}");
    assert_eq!(v["acknowledgement"], "not_asked", "{v}");
    let t = assert_exit(&single_writer(&db, false, &[]).await, 2);
    assert!(t.contains("LATCHED (single writer)"), "{t}");
    assert!(
        t.contains(&format!("--acknowledge-found-seq {found}")),
        "{t}"
    );

    // The wrong seq changes nothing; the found seq clears it.
    let wrong = (foreign.seq + 1).to_string();
    let t = assert_exit(
        &single_writer(&db, false, &["--acknowledge-found-seq", &wrong]).await,
        2,
    );
    assert!(
        t.contains("refused: --acknowledge-found-seq must be"),
        "{t}"
    );
    let t = assert_exit(
        &single_writer(&db, false, &["--acknowledge-found-seq", &found]).await,
        0,
    );
    assert!(t.contains("cleared: the marker is removed"), "{t}");
    let t = assert_exit(&single_writer(&db, false, &[]).await, 0);
    assert!(t.contains("no single-writer latch marker"), "{t}");

    // The next server starts clean and goes on from the other writer's record.
    let (server, state) = start(dir.path()).await;
    let next = state.audit.append(audit_common::record(3)).unwrap();
    assert_eq!(next.seq, foreign.seq + 1);
    assert_eq!(next.prev_hash, foreign.entry_hash);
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
