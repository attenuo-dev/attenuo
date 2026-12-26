//! `SIGTERM` in the first moments of a server: it stops as cleanly as it does later.
#![cfg(unix)]

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::time::Duration;

use rustix::process::{getpid, kill_process, Pid, Signal};

/// The handlers are there when the call returns, so a signal before the first poll is kept.
/// Without them it would end this process.
#[tokio::test]
async fn a_signal_before_the_first_poll_is_kept() {
    for signal in [Signal::TERM, Signal::INT] {
        let stopped = attenuo_server::shutdown_signal();
        kill_process(getpid(), signal).unwrap();
        tokio::time::timeout(Duration::from_secs(10), stopped)
            .await
            .unwrap_or_else(|_| panic!("{signal:?} was lost"));
    }
}

/// `SIGTERM` as soon as the log says that the server listens. Many starts, since a server that
/// installs its handlers later is too slow for the signal only now and then.
#[test]
fn a_server_stopped_as_soon_as_it_listens_ends_cleanly() {
    for round in 0..20 {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.toml");
        std::fs::write(&config, "[server]\nlisten = \"127.0.0.1:0\"\n").unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_attenuo-server"))
            .arg("--config")
            .arg(&config)
            .env("RUST_LOG", "info")
            .env("NO_COLOR", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut log = BufReader::new(child.stdout.take().unwrap()).lines();
        let listens = log
            .by_ref()
            .map(Result::unwrap)
            .any(|line| line.contains("attenuo server listening"));
        if listens {
            kill_process(Pid::from_child(&child), Signal::TERM).unwrap();
        }
        // Read to the end, so that the server is not held up by a full pipe.
        let rest: Vec<String> = log.map(Result::unwrap).collect();
        let status = child.wait().unwrap();
        assert!(listens, "round {round}: the server did not start: {status}");
        assert!(
            status.success(),
            "round {round}: {status}\n{}",
            rest.join("\n")
        );
    }
}
