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
