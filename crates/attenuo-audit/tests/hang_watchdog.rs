//! The watchdog of the test binaries that start nodes and schemas: a run that is stuck ends, and
//! says why; a run that goes on is left alone, however long it takes.

#[allow(dead_code)]
#[path = "common/hang_watchdog.rs"]
mod hang_watchdog;

use std::process::{Command, Output};
use std::time::{Duration, Instant};

use hang_watchdog::abort_after;

/// Run one of the ignored tests below in a process of its own, as `cargo test` runs it.
fn run(test: &str) -> Output {
    Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--ignored"])
        .output()
        .unwrap()
}

#[test]
fn a_run_that_hangs_is_aborted_and_says_why() {
    let out = run("hangs");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("hang-watchdog: no test started"),
        "{stderr}"
    );
}

#[test]
fn a_run_that_goes_on_is_not_aborted() {
    let out = run("goes_on_for_longer_than_the_limit");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
}

#[test]
#[ignore = "run by a_run_that_hangs_is_aborted_and_says_why"]
fn hangs() {
    abort_after(Duration::from_millis(200));
    // Not for ever: without the watchdog this test ends too, and the one above fails.
    std::thread::sleep(Duration::from_secs(30));
}

#[test]
#[ignore = "run by a_run_that_goes_on_is_not_aborted"]
fn goes_on_for_longer_than_the_limit() {
    let limit = Duration::from_secs(5);
    let start = Instant::now();
    while start.elapsed() < limit * 3 / 2 {
        abort_after(limit);
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// A test binary that opens a store of this process has `without_bounds.rs`, by its own `mod` or
/// with the `common` of this crate or of the server: without it a disk that stands still for some seconds fails its
/// tests.
#[test]
fn every_test_binary_that_opens_a_store_waits_without_bounds() {
    const OPENS: [&str; 7] = [
        "SqliteAudit::",
        "PostgresAudit::",
        "LeaseStore::open",
        "AppState::",
        "attenuo_server::app(",
        "attenuo_server::serve",
        "attenuo_server::run",
    ];
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let (mut seen, mut without) = (0, Vec::new());
    for name in ["attenuo-audit", "attenuo-server", "attenuo-cli"] {
        for entry in std::fs::read_dir(crates.join(name).join("tests")).unwrap() {
            let mut path = entry.unwrap().path();
            if path.is_dir() {
                path = path.join("main.rs");
            }
            if path.extension().is_none_or(|e| e != "rs") || !path.exists() {
                continue;
            }
            // This file names them.
            if path.ends_with("attenuo-audit/tests/hang_watchdog.rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            // The command line's `common` is about the binary it starts, which keeps its bounds.
            let waits = text.contains("attenuo-audit/tests/common/mod.rs\"]")
                || text.lines().any(|l| match l.trim() {
                    "mod without_bounds;" => true,
                    "mod common;" | "pub mod common;" => name != "attenuo-cli",
                    _ => false,
                });
            seen += usize::from(waits);
            if !waits && OPENS.iter().any(|o| text.contains(o)) {
                without.push(path);
            }
        }
    }
    assert!(without.is_empty(), "{without:#?}");
    assert!(seen > 100, "{seen} test binaries found");
}
