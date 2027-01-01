//! `attenuo audit backup` on a real server's file: a copy taken while the server runs and
//! another thread keeps appending, which is one file, owner only, and matches the snapshot; a
//! second backup to the same path refused; a server started on the restored copy that has the
//! backup's head, passes `audit verify`, and has revoked every lease of the backup, once (a
//! revocation made after it is not in it). `attenuo audit restore-mark`: a copy without a mark
//! gets one, and a copy that lost nothing keeps its leases. Then the refusals: a file from a
//! newer schema, and a missing file.

// Configs are built field by field from `Config::default()`, as in the server tests.
#![allow(clippy::field_reassign_with_default)]

#[path = "../../attenuo-audit/tests/common/mod.rs"]
mod audit_common;
mod common;

use attenuo_audit::LeaseRegistry;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use attenuo_core::LeaseId;
use attenuo_proxy::testing::{spawn_router, Spawned};
use attenuo_server::config::{SinkKind, SinkSection};
use attenuo_server::{AppState, Config};
use serde_json::Value;
use time::{Duration, OffsetDateTime};

use common::attenuo;

const ADMIN: &str = "audit-backup-test-admin";

fn config(dir: &Path) -> Config {
    let mut cfg = Config::default();
    cfg.audit.sqlite_path = dir.join("audit.sqlite").to_string_lossy().into_owned();
    cfg.audit.checkpoint_every = 10;
    let mut sink = SinkSection::new(SinkKind::File);
    sink.path = Some(dir.join("shipped.jsonl"));
    sink.initial_backoff_ms = 5;
    sink.max_backoff_seconds = 1;
    cfg.audit.sink = Some(sink);
    cfg.admin.token = Some(ADMIN.into());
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
    tokio::time::timeout(std::time::Duration::from_secs(10), released)
        .await
        .expect("the server let go of its state");
}

async fn run(cmd: Command) -> Output {
    let mut cmd = cmd;
    tokio::task::spawn_blocking(move || cmd.output().unwrap())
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

/// `attenuo [--json] audit backup --db <db> --out <out>`, with no server and no token.
async fn backup(db: &Path, out: &Path, json: bool) -> Output {
    let mut c = attenuo();
    if json {
        c.arg("--json");
    }
    c.args(["audit", "backup", "--db"])
        .arg(db)
        .arg("--out")
        .arg(out);
    run(c).await
}

fn json_of(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).unwrap()
}

fn with_suffix(p: &Path, suffix: &str) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

#[tokio::test]
async fn a_backup_of_a_running_server_restores_into_a_server_that_verifies() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("audit.sqlite");
    let (server, state) = start(dir.path()).await;
    let now = OffsetDateTime::now_utc();
    let (root, child) = (LeaseId::new("l1"), LeaseId::new("l2"));
    state
        .tenants()
        .default_tenant()
        .stores
        .leases
        .register(&root, None, now + Duration::hours(1))
        .unwrap();
    state
        .tenants()
        .default_tenant()
        .stores
        .leases
        .register(&child, Some(&root), now + Duration::hours(1))
        .unwrap();
    for i in 0..300 {
        state
            .unscoped_audit()
            .append(audit_common::record(i))
            .unwrap();
    }
    // Checkpoints are signed after the commit: wait for the one at 300 before the copy.
    state.unscoped_audit().settle_checkpoints().unwrap();

    // A writer keeps appending while the copy is taken.
    let stop_writing = Arc::new(AtomicBool::new(false));
    let writer = {
        let (state, stop_writing) = (state.clone(), stop_writing.clone());
        std::thread::spawn(move || {
            let mut i = 300;
            while !stop_writing.load(Ordering::Relaxed) {
                state
                    .unscoped_audit()
                    .append(audit_common::record(i))
                    .unwrap();
                i += 1;
            }
            i
        })
    };
    let backups = tempfile::tempdir().unwrap();
    let copy = backups.path().join("attenuo.sqlite");
    let out = backup(&db, &copy, true).await;
    assert_exit(&out, 0);
    stop_writing.store(true, Ordering::Relaxed);
    let written = writer.join().unwrap();
    let report = json_of(&out);
    assert_eq!(report["ok"], true, "{report}");
    assert_eq!(report["schema_version"], attenuo_audit::SCHEMA_VERSION);
    let entries = report["entries"].as_u64().unwrap();
    assert!(entries >= 300, "{report}");
    assert_eq!(report["head_seq"].as_u64(), Some(entries), "{report}");
    assert!(report["newest_checkpoint"]["seq"].as_u64().unwrap() >= 300);
    assert_eq!(report["chain"]["ok"], true);

    // One file, owner only, with the digest the report gives.
    assert!(!with_suffix(&copy, "-wal").exists());
    assert!(!with_suffix(&copy, "-shm").exists());
    assert_eq!(
        std::fs::read_dir(backups.path()).unwrap().count(),
        1,
        "no partial file is left"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&copy).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    let bytes = std::fs::read(&copy).unwrap();
    assert_eq!(report["bytes"].as_u64(), Some(bytes.len() as u64));
    {
        use sha2::Digest;
        assert_eq!(
            report["sha256"].as_str(),
            Some(hex::encode(sha2::Sha256::digest(&bytes)).as_str())
        );
    }

    // Never over an existing file.
    let out = backup(&db, &copy, true).await;
    assert_exit(&out, 2);
    assert_eq!(json_of(&out)["refused"]["code"], "out_exists");
    assert_eq!(std::fs::read(&copy).unwrap(), bytes);

    // After the backup: a revocation, and the head moves on.
    state
        .tenants()
        .default_tenant()
        .stores
        .leases
        .revoke(&root, "after the backup", now)
        .unwrap();
    assert!(!state
        .tenants()
        .default_tenant()
        .stores
        .leases
        .is_active(&child, now)
        .unwrap());
    let head_before_stop = state.unscoped_audit().head().unwrap().unwrap().seq;
    assert!(head_before_stop > entries);
    assert!(written as u64 >= entries);
    stop(server, state).await;

    // Restore into a new directory with the same issuer key, and start a server there.
    let restored = tempfile::tempdir().unwrap();
    std::fs::copy(&copy, restored.path().join("audit.sqlite")).unwrap();
    std::fs::copy(
        dir.path().join("issuer.pem"),
        restored.path().join("issuer.pem"),
    )
    .unwrap();
    sign_in_at_a_tool(&restored.path().join("audit.sqlite"));
    let (server, state) = start(restored.path()).await;
    assert_eq!(tool_sign_ins(&restored.path().join("audit.sqlite")), 0);
    // The backup's head, then one record of the restore.
    let log = state.unscoped_audit().range(entries, 10).unwrap();
    assert_eq!(log.len(), 2, "{log:?}");
    assert_eq!(
        Some(log[0].entry_hash.as_str()),
        report["head_hash"].as_str()
    );
    assert_eq!(log[1].record.tool, "admin.store.restored");
    assert_eq!(log[1].record.reason, "restored_access_ended");
    assert_eq!(log[1].record.originating_subject, "urn:attenuo:restore");
    let mut c = attenuo();
    c.env("ATTENUO_ADMIN_TOKEN", ADMIN)
        .args(["--server", &server.url(""), "audit", "verify"]);
    let t = assert_exit(&run(c).await, 0);
    let now_entries = entries + 1;
    assert!(
        t.contains(&format!("audit chain OK: {now_entries} entries verified")),
        "{t}"
    );
    // The revocation made after the backup is not in it, so the server revoked both leases.
    assert_eq!(live(&state, &[&root, &child]), [false, false]);
    // A lease made since stays: the next start ends nothing and records nothing.
    let new = LeaseId::new("l3");
    register(&state, &new);
    stop(server, state).await;
    let (server, state) = start(restored.path()).await;
    assert_eq!(live(&state, &[&root, &child, &new]), [false, false, true]);
    assert_eq!(
        state.unscoped_audit().head().unwrap().unwrap().seq,
        now_entries
    );
    stop(server, state).await;
}

fn register(state: &AppState, lease: &LeaseId) {
    let until = OffsetDateTime::now_utc() + Duration::hours(1);
    let leases = &state.tenants().default_tenant().stores.leases;
    leases.register(lease, None, until).unwrap();
}

fn live(state: &AppState, leases: &[&LeaseId]) -> Vec<bool> {
    let now = OffsetDateTime::now_utc();
    let store = &state.tenants().default_tenant().stores.leases;
    leases
        .iter()
        .map(|l| store.is_active(l, now).unwrap())
        .collect()
}

/// `attenuo [--json] audit restore-mark --db <db> <args>`.
async fn restore_mark(db: &Path, args: &[&str], json: bool) -> Output {
    let mut c = attenuo();
    if json {
        c.arg("--json");
    }
    c.args(["audit", "restore-mark", "--db"]).arg(db).args(args);
    run(c).await
}

/// Put the sign-ins of two users at a tool into the file, one of them of the tenant `acme`. No
/// server stores one yet, and their sealed values open under no key.
fn sign_in_at_a_tool(db: &Path) {
    let c = rusqlite::Connection::open(db).unwrap();
    for (n, tenant) in [(1, "default"), (2, "acme")] {
        c.execute(
            "INSERT INTO user_connections (tenant, id, provider, user_tag, user_info, credential, \
             state, version, created_at, updated_at) VALUES (?1, printf('%032x', ?2), 'github', \
             't1:' || printf('%032x', ?2), '{\"ct\":\"AA\"}', '{\"ct\":\"AB\"}', 'connected', 1, \
             '2026-12-10T00:00:00Z', '2026-12-10T00:00:00Z')",
            rusqlite::params![tenant, n],
        )
        .unwrap();
    }
}

/// How many sign-ins of users at tools the file has.
fn tool_sign_ins(db: &Path) -> i64 {
    let c = rusqlite::Connection::open(db).unwrap();
    c.query_row("SELECT count(*) FROM user_connections", [], |r| r.get(0))
        .unwrap()
}

/// The reasons of the restore records in the log, oldest first.
fn restores(state: &AppState) -> Vec<String> {
    let log = state.unscoped_audit().range(1, 1000).unwrap();
    log.into_iter()
        .filter(|e| e.record.tool == "admin.store.restored")
        .map(|e| e.record.reason)
        .collect()
}

/// A server whose file was copied by hand: no mark, so the leases stay, until an operator sets
/// the mark. The command refuses while the server runs.
#[tokio::test]
async fn an_operator_marks_a_copy_made_by_another_tool() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("audit.sqlite");
    let lease = LeaseId::new("l1");
    let (server, state) = start(dir.path()).await;
    register(&state, &lease);
    let t = assert_exit(&restore_mark(&db, &["--end-access"], false).await, 2);
    assert!(t.contains("refused: in_use: "), "{t}");
    stop(server, state).await;
    sign_in_at_a_tool(&db);

    let out = restore_mark(&db, &[], true).await;
    assert_exit(&out, 0);
    assert_eq!(json_of(&out)["access"], "no_mark");
    assert_eq!(json_of(&out)["changed"], false);
    let (server, state) = start(dir.path()).await;
    assert_eq!(live(&state, &[&lease]), [true]);
    assert_eq!(tool_sign_ins(&db), 2);
    assert!(restores(&state).is_empty());
    stop(server, state).await;

    let out = restore_mark(&db, &["--end-access"], true).await;
    assert_exit(&out, 0);
    assert_eq!(json_of(&out)["access"], "end");
    assert_eq!(json_of(&out)["changed"], true);
    let (server, state) = start(dir.path()).await;
    assert_eq!(live(&state, &[&lease]), [false]);
    assert_eq!(tool_sign_ins(&db), 0);
    assert_eq!(restores(&state), ["restored_access_ended"]);
    stop(server, state).await;
    let out = restore_mark(&db, &[], true).await;
    assert_eq!(json_of(&out)["access"], "no_mark", "the mark is used up");
}

/// A backup of a stopped server, moved to another place: the operator keeps its leases, and the
/// server records that. With nothing to keep, the command refuses.
#[tokio::test]
async fn an_operator_keeps_the_access_of_a_copy_that_lost_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("audit.sqlite");
    let lease = LeaseId::new("l1");
    let (server, state) = start(dir.path()).await;
    register(&state, &lease);
    stop(server, state).await;
    sign_in_at_a_tool(&db);
    let t = assert_exit(&restore_mark(&db, &["--keep-access"], false).await, 2);
    assert!(t.contains("refused: nothing_to_keep: "), "{t}");

    let moved = tempfile::tempdir().unwrap();
    let copy = moved.path().join("audit.sqlite");
    assert_exit(&backup(&db, &copy, false).await, 0);
    let t = assert_exit(&restore_mark(&copy, &[], false).await, 0);
    assert!(t.contains("RESTORED BACKUP"), "{t}");
    assert!(t.contains("the next server revokes every lease"), "{t}");
    assert!(t.contains("deletes every user's sign-in at a tool"), "{t}");
    let t = assert_exit(&restore_mark(&copy, &["--keep-access"], false).await, 0);
    assert!(t.contains("the next server keeps the leases"), "{t}");
    let (server, state) = start(moved.path()).await;
    assert_eq!(live(&state, &[&lease]), [true]);
    assert_eq!(tool_sign_ins(&copy), 2);
    assert_eq!(restores(&state), ["restored_access_kept"]);
    stop(server, state).await;
    let (server, state) = start(moved.path()).await;
    assert_eq!(restores(&state).len(), 1, "recorded once");
    stop(server, state).await;
}

/// A backup of a latched file: its log takes no record, so the server starts with the access
/// ended and the record owed. It is written, and nothing ended again, once the latch is
/// acknowledged.
#[tokio::test]
async fn a_restore_the_log_cannot_record_yet_ends_the_access_all_the_same() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("audit.sqlite");
    let lease = LeaseId::new("l1");
    let (server, state) = start(dir.path()).await;
    register(&state, &lease);
    state
        .unscoped_audit()
        .append(audit_common::record(0))
        .unwrap();
    stop(server, state).await;
    let marker = serde_json::json!({
        "expected_seq": 0, "expected_hash": "0", "found_seq": 1, "found_hash": "1", "at": "now"
    });
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute(
            "INSERT INTO audit_meta (key, value) VALUES ('single_writer_latch', ?1)",
            [marker.to_string()],
        )
        .unwrap();
    sign_in_at_a_tool(&db);
    assert_exit(&restore_mark(&db, &["--end-access"], false).await, 0);

    let (server, state) = start(dir.path()).await;
    assert_eq!(live(&state, &[&lease]), [false]);
    assert_eq!(tool_sign_ins(&db), 0);
    assert!(restores(&state).is_empty());
    let new = LeaseId::new("l2");
    register(&state, &new);
    stop(server, state).await;
    let out = restore_mark(&db, &[], true).await;
    assert_eq!(json_of(&out)["access"], "ended");
    assert_eq!(json_of(&out)["ended"]["leases"], 1);
    assert_eq!(json_of(&out)["ended"]["user_connections"], 2);
    let t = assert_exit(&restore_mark(&db, &[], false).await, 0);
    assert!(t.contains("deleted 2 sign-in(s) of users at tools"), "{t}");
    // A sign-in made since stays, as the lease does.
    sign_in_at_a_tool(&db);
    let t = assert_exit(&restore_mark(&db, &["--keep-access"], false).await, 2);
    assert!(
        t.contains("has ended the access in this file already"),
        "{t}"
    );

    let mut c = attenuo();
    c.args(["audit", "single-writer", "--db"]).arg(&db);
    c.args(["--acknowledge-head-seq", "1"]);
    assert_exit(&run(c).await, 0);
    let (server, state) = start(dir.path()).await;
    assert_eq!(restores(&state), ["restored_access_ended"]);
    assert_eq!(live(&state, &[&lease, &new]), [false, true]);
    assert_eq!(tool_sign_ins(&db), 2);
    stop(server, state).await;
}

/// A file a newer attenuo wrote is refused, and nothing is written.
#[tokio::test]
async fn a_file_from_a_newer_schema_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("audit.sqlite");
    let (server, state) = start(dir.path()).await;
    state
        .unscoped_audit()
        .append(audit_common::record(0))
        .unwrap();
    stop(server, state).await;
    rusqlite::Connection::open(&db)
        .unwrap()
        .pragma_update(None, "user_version", attenuo_audit::SCHEMA_VERSION + 1)
        .unwrap();
    let copy = dir.path().join("copy.sqlite");
    let t = assert_exit(&backup(&db, &copy, false).await, 2);
    assert!(t.contains("backup refused: schema_version: "), "{t}");
    assert!(t.contains("nothing was written"), "{t}");
    assert!(!copy.exists());
}

/// A missing file is an error (exit 1), and neither it nor the copy is created.
#[tokio::test]
async fn a_missing_file_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("none.sqlite");
    let copy = dir.path().join("copy.sqlite");
    let t = assert_exit(&backup(&db, &copy, false).await, 1);
    assert!(t.contains("error: backing up "), "{t}");
    assert!(!db.exists());
    assert!(!copy.exists());
}

/// `--out` on the database's rollback journal (or any of its own files) is refused with exit
/// 2 and nothing is created: SQLite would treat that file as a hot journal of the database.
#[tokio::test]
async fn the_databases_own_files_are_refused_as_out() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("audit.sqlite");
    let (server, state) = start(dir.path()).await;
    state
        .unscoped_audit()
        .append(audit_common::record(0))
        .unwrap();
    stop(server, state).await;
    for suffix in ["-journal", "-wal", "-shm", ".lock"] {
        let out = with_suffix(&db, suffix);
        let existed = out.exists();
        let t = assert_exit(&backup(&db, &out, false).await, 2);
        assert!(t.contains("backup refused: same_file: "), "{t}");
        assert_eq!(out.exists(), existed, "{suffix}");
    }
}

/// A stored checkpoint past the head: the copy is written and kept, the report says which
/// checkpoint does not fit, and the exit status is 2.
#[tokio::test]
async fn a_checkpoint_past_the_head_exits_2_and_keeps_the_copy() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("audit.sqlite");
    let (server, state) = start(dir.path()).await;
    for i in 0..7 {
        state
            .unscoped_audit()
            .append(audit_common::record(i))
            .unwrap();
    }
    stop(server, state).await;
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute(
            "INSERT INTO checkpoints (seq, head_hash, at, kid, signature) \
             VALUES (10, ?1, '2026-11-30T00:00:00Z', 'k', 's')",
            [&"ab".repeat(32)],
        )
        .unwrap();
    let copy = dir.path().join("copy.sqlite");
    let t = assert_exit(&backup(&db, &copy, false).await, 2);
    assert!(t.contains("CHECKPOINT DOES NOT FIT: "), "{t}");
    assert!(t.contains("seq 10 is past the head 7"), "{t}");
    assert!(t.contains("audit export cursors: 0"), "{t}");
    assert!(copy.is_file());
    let copy2 = dir.path().join("copy2.sqlite");
    let out = backup(&db, &copy2, true).await;
    assert_exit(&out, 2);
    let report = json_of(&out);
    assert_eq!(report["ok"], false, "{report}");
    assert_eq!(report["chain"]["ok"], true, "{report}");
    assert_eq!(report["checkpoint_problems"].as_array().unwrap().len(), 1);
    let tables = report["tables"].as_array().unwrap();
    assert!(
        tables.iter().any(|t| t["name"] == "audit_export_cursors"),
        "{report}"
    );

    // The newest checkpoint is there and does not read: not the answer of a log without one.
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute(
            "UPDATE checkpoints SET head_hash = x'00ff' WHERE seq = 10",
            [],
        )
        .unwrap();
    let copy3 = dir.path().join("copy3.sqlite");
    let t = assert_exit(&backup(&db, &copy3, false).await, 2);
    assert!(t.contains("newest checkpoint: none that reads"), "{t}");
    assert!(
        t.contains(
            "CHECKPOINT DOES NOT FIT: the hash of the stored checkpoint at seq 10 is no text"
        ),
        "{t}"
    );
    assert!(copy3.is_file());
}

/// A chain other than the default one that does not verify: exit 2, the text and the JSON name
/// the chain, and the advice is not that of a copy that can be used. The platform chain is
/// one of the chains, and a file whose chains all verify exits 0.
#[tokio::test]
async fn a_broken_chain_of_a_tenant_or_the_platform_is_named() {
    use attenuo_audit::{AuditChainsIn as _, ChainOptions, SqliteAudit};
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("audit.sqlite");
    let log = SqliteAudit::open(&db).unwrap();
    for tenant in [
        attenuo_core::TenantId::platform(),
        attenuo_core::TenantId::parse("acme").unwrap(),
    ] {
        for i in 0..3 {
            let plain = ChainOptions {
                slack: false,
                synced: false,
            };
            log.chain_append(&tenant, audit_common::record(i), plain)
                .unwrap();
        }
    }
    drop(log);
    let out = backup(&db, &dir.path().join("whole.sqlite"), false).await;
    let t = assert_exit(&out, 0);
    assert!(
        t.contains("other chains:      2 (the platform's and the tenants'): each verifies"),
        "{t}"
    );

    for (tenant, named) in [("acme", "TENANT `acme`"), ("platform", "THE PLATFORM")] {
        let bad = dir.path().join(format!("{tenant}.sqlite"));
        std::fs::copy(dir.path().join("whole.sqlite"), &bad).unwrap();
        rusqlite::Connection::open(&bad)
            .unwrap()
            .execute_batch(&format!(
                "DROP TRIGGER tenant_audit_no_update; \
                 UPDATE tenant_audit SET record_json = replace(record_json, 'policy_', 'policy-') \
                 WHERE tenant = '{tenant}' AND seq = 2"
            ))
            .unwrap();
        let out = backup(&bad, &dir.path().join(format!("{tenant}-1.sqlite")), false).await;
        let t = assert_exit(&out, 2);
        assert!(
            t.contains(&format!(
                "THE HASH CHAIN OF {named} IN THIS SNAPSHOT DOES NOT VERIFY (first bad seq 2)."
            )),
            "{t}"
        );
        assert!(t.contains("1 DO NOT VERIFY"), "{t}");
        assert!(t.contains("kept as evidence"), "{t}");
        assert!(!t.contains("the copy is usable"), "{t}");
        let out = backup(&bad, &dir.path().join(format!("{tenant}-2.sqlite")), true).await;
        assert_exit(&out, 2);
        let report = json_of(&out);
        assert_eq!(report["ok"], false, "{report}");
        assert_eq!(report["chain"]["ok"], true, "{report}");
        let chains: Vec<(&str, bool)> = report["tenant_chains"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| {
                (
                    c["tenant"].as_str().unwrap(),
                    c["chain"]["ok"].as_bool().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            chains,
            [
                ("acme", tenant != "acme"),
                ("platform", tenant != "platform")
            ]
        );
    }
}

/// Only a span count differs in the file: exit 2 and the report names the run, as documented,
/// but the advice is the truth for that case: the copy is usable, and a server that opens it
/// recounts. A server started on the copy then passes `audit verify` with right counts.
#[tokio::test]
async fn a_span_count_only_mismatch_says_the_copy_is_usable() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("audit.sqlite");
    let (server, state) = start(dir.path()).await;
    for i in 0..7 {
        state
            .unscoped_audit()
            .append(audit_common::record(i))
            .unwrap();
    }
    stop(server, state).await;
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute(
            "INSERT INTO run_span_counts (chain_id, spans) VALUES ('run-ghost', 5)",
            [],
        )
        .unwrap();
    let copy = dir.path().join("copy.sqlite");
    let t = assert_exit(&backup(&db, &copy, false).await, 2);
    assert!(
        t.contains("SPAN COUNT DOES NOT FIT: run run-ghost records 5, its span index holds 0"),
        "{t}"
    );
    assert!(t.contains("the copy is usable"), "{t}");
    assert!(!t.contains("kept as evidence"), "{t}");
    assert!(copy.is_file());
    let copy2 = dir.path().join("copy2.sqlite");
    let out = backup(&db, &copy2, true).await;
    assert_exit(&out, 2);
    let report = json_of(&out);
    assert_eq!(report["ok"], false, "{report}");
    assert_eq!(report["chain"]["ok"], true, "{report}");
    assert_eq!(
        report["span_count_problems"],
        serde_json::json!([{"chain_id": "run-ghost", "counted": 0, "recorded": 5,
                            "recorded_unreadable": false}])
    );

    // A server on the copy recounts at open: verify finds the chain and the counts right.
    let restored = tempfile::tempdir().unwrap();
    std::fs::copy(&copy, restored.path().join("audit.sqlite")).unwrap();
    std::fs::copy(
        dir.path().join("issuer.pem"),
        restored.path().join("issuer.pem"),
    )
    .unwrap();
    let (server, state) = start(restored.path()).await;
    let v: Value = reqwest::Client::new()
        .get(server.url("/admin/audit/verify"))
        .bearer_auth(ADMIN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["span_counts_ok"], true, "{v}");
    assert_eq!(v["span_count_mismatches"], serde_json::json!([]), "{v}");
    stop(server, state).await;
}
