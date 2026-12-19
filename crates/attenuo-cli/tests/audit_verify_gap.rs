//! `attenuo audit verify` and the widest stretch of entries between two neighbouring signed
//! checkpoints: a warning line when it is wider than the expected interval (the server's
//! `[audit] checkpoint_every`, or `--expect-checkpoint-every`), plain information otherwise,
//! the same facts in `--json`, and the exit code and result unchanged either way.
//!
//! The log is written first by a server with count checkpoints off, which signs only the
//! checkpoints the test asks for, so the stretches are known; then a server with count
//! checkpoints on opens the same file and answers the verify.

// Configs are built field by field from `Config::default()`, as in the server tests.
#![allow(clippy::field_reassign_with_default)]

#[path = "../../attenuo-audit/tests/common/mod.rs"]
mod audit_common;
mod common;

use std::path::Path;
use std::process::{Command, Output};
use std::sync::Arc;

use attenuo_proxy::testing::{spawn_router, Spawned};
use attenuo_server::{AppState, Config};
use serde_json::Value;
use time::OffsetDateTime;

use common::attenuo;

const ADMIN: &str = "audit-verify-gap-test-admin";

fn config(dir: &Path, every: u64) -> Config {
    let mut cfg = Config::default();
    cfg.audit.sqlite_path = dir.join("audit.sqlite").to_string_lossy().into_owned();
    cfg.audit.checkpoint_every = every;
    cfg.admin.token = Some(ADMIN.into());
    cfg.issuer.private_key_pem_path = Some(dir.join("issuer.pem"));
    cfg
}

async fn start(dir: &Path, every: u64) -> (Spawned, Arc<AppState>) {
    let (router, state) = attenuo_server::build(&config(dir, every)).unwrap();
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

fn cli(server: &Spawned) -> Command {
    let mut c = attenuo();
    c.env("ATTENUO_ADMIN_TOKEN", ADMIN)
        .args(["--server", &server.url("")]);
    c
}

async fn run(mut cmd: Command) -> Output {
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

fn json_of(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).unwrap()
}

fn warnings(t: &str) -> usize {
    t.lines().filter(|l| l.starts_with("WARNING:")).count()
}

/// Append `n` records, then sign a checkpoint of the head; its seq.
fn append_and_sign(state: &AppState, n: usize) -> u64 {
    let audit = state.unscoped_audit();
    for i in 0..n {
        audit.append(audit_common::record(i)).unwrap();
    }
    audit
        .checkpoint_if_new(OffsetDateTime::now_utc())
        .unwrap()
        .expect("the head has no checkpoint yet")
        .seq
}

#[tokio::test]
async fn a_stretch_wider_than_checkpoint_every_warns_and_changes_nothing_else() {
    let dir = tempfile::tempdir().unwrap();

    // Count checkpoints off: the only checkpoints are the two the test signs, `a` and `b`,
    // and `b - a` is 12.
    let (server, state) = start(dir.path(), 0).await;
    let a = append_and_sign(&state, 2);
    let b = append_and_sign(&state, 12);
    assert_eq!(b - a, 12);

    // Off on the server too: the stretch is shown, and there is no warning.
    let mut c = cli(&server);
    c.args(["audit", "verify"]);
    let t = assert_exit(&run(c).await, 0);
    assert_eq!(warnings(&t), 0, "{t}");
    assert!(
        t.contains(&format!(
            "widest stretch between checkpoints: 12 entries, after seq {a} through seq {b}; \
             count checkpoints are off (checkpoint_every = 0)"
        )),
        "{t}"
    );
    // Asked for an interval of 4 instead: the flag wins, and warns.
    let mut c = cli(&server);
    c.args(["audit", "verify", "--expect-checkpoint-every", "4"]);
    let t = assert_exit(&run(c).await, 0);
    assert_eq!(warnings(&t), 1, "{t}");

    // An export of the whole log, verified offline: no interval is known without the flag.
    let file = dir.path().join("export.jsonl");
    let mut c = cli(&server);
    c.args(["audit", "export", "--out"]).arg(&file);
    assert_exit(&run(c).await, 0);
    // The keys come from the server's JWKS, which the CLI fetches for `--file`.
    let offline = |extra: &[&str], json: bool| {
        let mut c = cli(&server);
        if json {
            c.arg("--json");
        }
        c.args(["audit", "verify", "--file"]).arg(&file).args(extra);
        c
    };
    let t = assert_exit(&run(offline(&[], false)).await, 0);
    assert_eq!(warnings(&t), 0, "{t}");
    assert!(
        t.contains(&format!(
            "widest stretch between checkpoints: 12 entries, after seq {a} through seq {b}\n"
        )),
        "{t}"
    );
    let v = json_of(&run(offline(&[], true)).await);
    assert_eq!(
        v["checkpoint_spacing"],
        serde_json::json!({"expected_every": null, "expected_from": null,
                           "wider_than_expected": false})
    );
    // With the flag: 12 is the limit, 11 is not.
    let t = assert_exit(
        &run(offline(&["--expect-checkpoint-every", "12"], false)).await,
        0,
    );
    assert_eq!(warnings(&t), 0, "{t}");
    let t = assert_exit(
        &run(offline(&["--expect-checkpoint-every", "11"], false)).await,
        0,
    );
    assert_eq!(warnings(&t), 1, "{t}");
    let v = json_of(&run(offline(&["--expect-checkpoint-every", "11"], true)).await);
    assert_eq!(v["ok"], true);
    assert_eq!(v["checkpoint_spacing"]["expected_from"], "flag");
    assert_eq!(v["checkpoint_spacing"]["wider_than_expected"], true);
    stop(server, state).await;

    // The same file under a server that signs every 4 entries: the stretch of 12 is wider
    // than the server's own interval. The result and the exit code stay those of a log that
    // verifies.
    let (server, state) = start(dir.path(), 4).await;
    let mut c = cli(&server);
    c.args(["audit", "verify"]);
    let t = assert_exit(&run(c).await, 0);
    assert!(t.contains("audit chain OK"), "{t}");
    assert_eq!(warnings(&t), 1, "{t}");
    let want = format!(
        "WARNING: no checkpoint between seq {a} and seq {b}: the checkpoint at seq {b} alone \
         covers the 12 entries after seq {a}, more than checkpoint_every (4). They are still \
         covered by that checkpoint."
    );
    assert!(t.lines().any(|l| l == want), "{want} not in {t}");

    let mut c = cli(&server);
    c.args(["--json", "audit", "verify"]);
    let out = run(c).await;
    assert_exit(&out, 0);
    let v = json_of(&out);
    assert_eq!(v["ok"], true);
    assert_eq!(v["checkpoint_every"], 4);
    assert_eq!(
        v["widest_checkpoint_gap"],
        serde_json::json!({"after_seq": a, "through_seq": b, "entries": 12})
    );
    assert_eq!(
        v["checkpoint_spacing"],
        serde_json::json!({"expected_every": 4, "expected_from": "server",
                           "wider_than_expected": true})
    );
    // The operator's own interval replaces the server's.
    let mut c = cli(&server);
    c.args([
        "--json",
        "audit",
        "verify",
        "--expect-checkpoint-every",
        "12",
    ]);
    let v = json_of(&run(c).await);
    assert_eq!(
        v["checkpoint_spacing"],
        serde_json::json!({"expected_every": 12, "expected_from": "flag",
                           "wider_than_expected": false})
    );
    stop(server, state).await;
}
