//! Waiting for a started process to come up, and saying why it did not.
//!
//! A start waits on a probe (an HTTP health check or a TCP connect) and watches the child at
//! the same time: when the child exits, the wait stops at once instead of running out the
//! budget. A failed start is a [`StartError`] that says whether the child had exited (and
//! how) or was still running, the last probe error, the ports it was given and its log.
//! `fake_mcp` writes a stderr line for every `tools/call`, so its stderr stays in /dev/null
//! (no file write in the measured path); when it exits during a start, the error says instead
//! whether its port is held by another process.
//!
//! The ports come from [`super::free_port`], which closes its listener before the child
//! binds the port, so another process can take the port in between (and two calls in a row
//! can even return the same port). A start that fails because a port was taken is tried
//! again with fresh ports by [`with_fresh_ports`], a few times at most, and says so on stderr.

use std::fmt;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use std::time::Duration;

use anyhow::Result;
use tokio::process::Child;
use tokio::time::Instant;

/// How long a server or upstream gets to come up. Generous because the smoke tests start
/// several debug-build servers at once, and a loaded CI runner (macOS most of all) can take
/// well over ten seconds to get one listening.
pub(crate) const START_BUDGET: Duration = Duration::from_secs(60);
const START_POLL: Duration = Duration::from_millis(50);
/// The longest one probe may take. A probe that hangs must not use up the whole budget, or
/// the wait could not notice that the child has exited.
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
/// How many times a start is tried when a port it was given turns out to be taken.
pub(crate) const START_ATTEMPTS: u32 = 3;

/// What tells a start that a process is up.
pub(crate) enum Probe<'a> {
    /// `GET` of this URL answers with a 2xx status.
    Http(&'a reqwest::Client, &'a str),
    /// A TCP connect to this loopback port succeeds.
    Tcp(u16),
}

impl Probe<'_> {
    fn target(&self) -> String {
        match self {
            Probe::Http(_, url) => (*url).to_string(),
            Probe::Tcp(port) => format!("tcp 127.0.0.1:{port}"),
        }
    }

    /// `Ok` when the process answers, or a short reason why it did not.
    async fn check(&self) -> std::result::Result<(), String> {
        match self {
            Probe::Http(client, url) => {
                match client.get(*url).timeout(PROBE_TIMEOUT).send().await {
                    Ok(r) if r.status().is_success() => Ok(()),
                    Ok(r) => Err(format!("HTTP status {}", r.status())),
                    Err(e) if e.is_timeout() => {
                        Err(format!("no answer within {PROBE_TIMEOUT:?} (timeout)"))
                    }
                    Err(e) => Err(error_chain(&e)),
                }
            }
            Probe::Tcp(port) => {
                let connect = tokio::net::TcpStream::connect(("127.0.0.1", *port));
                match tokio::time::timeout(PROBE_TIMEOUT, connect).await {
                    Ok(Ok(_)) => Ok(()),
                    Ok(Err(e)) => Err(e.to_string()),
                    Err(_) => Err(format!("connect took over {PROBE_TIMEOUT:?} (timeout)")),
                }
            }
        }
    }
}

/// An error and its causes on one line, so "error sending request" also shows the
/// "Connection refused" under it.
fn error_chain(e: &(dyn std::error::Error + 'static)) -> String {
    let mut s = e.to_string();
    let mut cause = e.source();
    while let Some(c) = cause {
        let text = c.to_string();
        if !s.contains(&text) {
            s.push_str(": ");
            s.push_str(&text);
        }
        cause = c.source();
    }
    s
}

/// Why a wait ended without the process coming up.
#[derive(Debug)]
pub(crate) struct NotUp {
    /// The child's exit status when it had exited; `None` when it was still running or no
    /// child was watched.
    pub(crate) exited: Option<ExitStatus>,
    /// Whether a child was watched at all.
    pub(crate) watched: bool,
    /// The last probe error, if a probe ran.
    pub(crate) last_error: Option<String>,
    /// How long the wait took.
    pub(crate) waited: Duration,
    /// The budget it had.
    pub(crate) budget: Duration,
}

impl NotUp {
    fn state(&self) -> String {
        match (self.exited, self.watched) {
            (Some(status), _) => format!("the process exited ({status}) after {:?}", self.waited),
            (None, true) => format!("the process was still running after {:?}", self.budget),
            (None, false) => format!("no answer within {:?}", self.budget),
        }
    }
}

/// Wait until `probe` answers, for at most `budget`. With a `child`, stop as soon as it has
/// exited.
pub(crate) async fn wait_up(
    probe: &Probe<'_>,
    mut child: Option<&mut Child>,
    budget: Duration,
) -> std::result::Result<(), NotUp> {
    let start = Instant::now();
    let deadline = start + budget;
    let watched = child.is_some();
    let mut last_error = None;
    loop {
        if let Some(c) = child.as_deref_mut() {
            if let Ok(Some(status)) = c.try_wait() {
                return Err(NotUp {
                    exited: Some(status),
                    watched,
                    last_error,
                    waited: start.elapsed(),
                    budget,
                });
            }
        }
        match probe.check().await {
            Ok(()) => return Ok(()),
            Err(e) => last_error = Some(e),
        }
        if Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(START_POLL).await;
    }
    let exited = child.and_then(|c| c.try_wait().ok().flatten());
    Err(NotUp {
        exited,
        watched,
        last_error,
        waited: start.elapsed(),
        budget,
    })
}

/// Where a started process's stderr goes.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Log<'a> {
    /// A file the start error quotes.
    File(&'a Path),
    /// `/dev/null`; the start error says instead whether this port is taken.
    Dropped(u16),
}

/// `true` when `port` cannot be bound now because another socket holds it.
fn port_in_use(port: u16) -> bool {
    matches!(
        std::net::TcpListener::bind(("127.0.0.1", port)),
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse
    )
}

/// A process the bench started did not come up.
#[derive(Debug)]
pub(crate) struct StartError {
    /// `attenuo-server` or `fake_mcp`.
    pub(crate) name: &'static str,
    /// What the wait probed.
    pub(crate) target: String,
    /// The ports this start was given, for the message.
    pub(crate) ports: String,
    /// How the wait ended.
    pub(crate) not_up: NotUp,
    /// Where the process wrote its stderr; `None` when it went to /dev/null.
    pub(crate) log_path: Option<PathBuf>,
    /// What it wrote there, or a note on why there is no log.
    pub(crate) log: String,
    /// The process exited and its port (with no log to read) is held by another socket.
    pub(crate) port_taken: bool,
}

impl StartError {
    fn new(name: &'static str, target: String, ports: &str, not_up: NotUp, log: Log<'_>) -> Self {
        Self::with_port_check(name, target, ports, not_up, log, port_in_use)
    }

    /// [`StartError::new`] with the check that tells whether a port is held passed in, so a
    /// test can give the answer without touching a real port.
    fn with_port_check(
        name: &'static str,
        target: String,
        ports: &str,
        not_up: NotUp,
        log: Log<'_>,
        in_use: impl Fn(u16) -> bool,
    ) -> Self {
        let failed = not_up.exited.is_some_and(|s| !s.success());
        let (log_path, text, port_taken) = match log {
            Log::File(path) => {
                let text = match std::fs::read_to_string(path) {
                    Ok(t) => t,
                    Err(e) => format!("(could not read the log: {e})"),
                };
                (Some(path.to_path_buf()), text, false)
            }
            Log::Dropped(port) => {
                let taken = failed && in_use(port);
                let note = if !failed {
                    "(stderr not kept: it writes a line per call)".to_string()
                } else if taken {
                    format!(
                        "(stderr not kept: it writes a line per call; port {port} is held by \
                         another socket now)"
                    )
                } else {
                    format!("(stderr not kept: it writes a line per call; port {port} is free now)")
                };
                (None, note, taken)
            }
        };
        Self {
            name,
            target,
            ports: ports.to_string(),
            not_up,
            log_path,
            log: text,
            port_taken,
        }
    }

    /// The process exited because a port it was given was already taken. The server stops
    /// with `Error: Address already in use (os error N)` then; for `fake_mcp`, whose stderr
    /// is not kept, its port is found held by another socket.
    pub(crate) fn port_clash(&self) -> bool {
        self.not_up.exited.is_some_and(|s| !s.success())
            && (self.port_taken || self.log.contains("Address already in use"))
    }
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let last = self.not_up.last_error.as_deref().unwrap_or("none ran");
        let log = if self.log.trim().is_empty() {
            "(empty)"
        } else {
            self.log.trim_end()
        };
        let path = match &self.log_path {
            Some(p) => format!("log {}", p.display()),
            None => "log".to_string(),
        };
        write!(
            f,
            "{} did not come up ({}): {}; last check: {last}; ports: {}; {path}:\n{log}",
            self.name,
            self.target,
            self.not_up.state(),
            self.ports,
        )
    }
}

impl std::error::Error for StartError {}

/// Wait for a started `child` to answer `probe`; on failure, a [`StartError`] with its log.
pub(crate) async fn wait_started(
    name: &'static str,
    child: &mut Child,
    probe: Probe<'_>,
    ports: &str,
    log: Log<'_>,
    budget: Duration,
) -> Result<()> {
    wait_up(&probe, Some(child), budget)
        .await
        .map_err(|n| StartError::new(name, probe.target(), ports, n, log).into())
}

/// Fail when `child` has exited although its `port` answered: another process holds the
/// port. Checked once the server is up too, since the child may exit just after the first
/// connect to the other process went through.
pub(crate) fn still_running(
    name: &'static str,
    child: &mut Child,
    port: u16,
    ports: &str,
    log: Log<'_>,
) -> Result<()> {
    match child.try_wait() {
        Ok(Some(status)) => Err(StartError::new(
            name,
            Probe::Tcp(port).target(),
            ports,
            NotUp {
                exited: Some(status),
                watched: true,
                last_error: Some("the port answered, but not from this process".into()),
                waited: Duration::ZERO,
                budget: Duration::ZERO,
            },
            log,
        )
        .into()),
        _ => Ok(()),
    }
}

/// The ports of one start, for a [`StartError`].
pub(crate) fn ports_text(server: u16, metrics: u16, upstream: u16) -> String {
    format!("server {server}, metrics {metrics}, upstream {upstream}")
}

/// `true` when `e` is a [`StartError`] for a port that was already taken.
pub(crate) fn is_port_clash(e: &anyhow::Error) -> bool {
    e.downcast_ref::<StartError>()
        .is_some_and(StartError::port_clash)
}

/// The directory for the files of start attempt `attempt`: `base` itself for the first, so a
/// start that works at once writes what it always did, and `base/attempt-N` after that, so a
/// retry never reuses the database or log of the attempt that failed.
pub(crate) fn attempt_dir(base: &Path, attempt: u32) -> Result<PathBuf> {
    if attempt <= 1 {
        return Ok(base.to_path_buf());
    }
    let d = base.join(format!("attempt-{attempt}"));
    std::fs::create_dir_all(&d)?;
    Ok(d)
}

/// Run `attempt(1)`, `attempt(2)`, ... until one works, a failure is not a port clash, or
/// [`START_ATTEMPTS`] have run. Each attempt picks its own ports. A retry is reported on
/// stderr.
pub(crate) async fn with_fresh_ports<T, F, Fut>(what: &str, mut attempt: F) -> Result<T>
where
    F: FnMut(u32) -> Fut,
    Fut: Future<Output = Result<T>>,
{
    let mut n = 1;
    loop {
        match attempt(n).await {
            Ok(v) => {
                if n > 1 {
                    eprintln!("[{what}] started on attempt {n} of {START_ATTEMPTS}");
                }
                return Ok(v);
            }
            Err(e) if n < START_ATTEMPTS && is_port_clash(&e) => {
                eprintln!(
                    "[{what}] start attempt {n} of {START_ATTEMPTS} hit a port that was \
                     already taken; trying again with fresh ports. {e:#}"
                );
                n += 1;
            }
            Err(e) => {
                if n > 1 {
                    return Err(
                        e.context(format!("[{what}] start attempt {n} of {START_ATTEMPTS}"))
                    );
                }
                return Err(e);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::process::Stdio;

    use tokio::process::Command;

    use super::*;
    use crate::Proc;

    /// Set in a child this test binary starts of itself: the port that child listens on.
    const LISTEN_ENV: &str = "ATTENUO_BENCH_TEST_LISTEN";

    /// Not a test of its own: the child process of `a_taken_port_is_tried_again_*`. With
    /// [`LISTEN_ENV`] set, it binds that port as the server does, and when the bind fails
    /// it stops the way the server's `main` does, with `Error: ...` on stderr and status 1.
    #[test]
    fn child_listener() {
        let Ok(port) = std::env::var(LISTEN_ENV) else {
            return;
        };
        let bound: Result<std::net::TcpListener> =
            std::net::TcpListener::bind(("127.0.0.1", port.parse::<u16>().unwrap()))
                .map_err(Into::into);
        match bound {
            Ok(_listener) => std::thread::sleep(Duration::from_secs(120)),
            Err(e) => {
                eprintln!("Error: {e:?}");
                std::process::exit(1);
            }
        }
    }

    fn work_dir(name: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("attenuo-bench-start-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn sh(script: &str, log: &Path) -> Child {
        Command::new("sh")
            .args(["-c", script])
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(log).unwrap())
            .kill_on_drop(true)
            .spawn()
            .unwrap()
    }

    fn start_error(e: anyhow::Error) -> StartError {
        e.downcast::<StartError>().expect("a StartError")
    }

    #[tokio::test]
    async fn a_child_that_exits_at_once_ends_the_wait_with_its_status_and_log() {
        let dir = work_dir("exits");
        let log = dir.join("child.log");
        let mut child = sh("echo 'it broke' >&2; exit 3", &log);
        let (_held, port) = taken_port();
        // A budget far longer than the test may take: the wait must end on the exit.
        let budget = Duration::from_secs(600);
        let e = wait_started(
            "attenuo-server",
            &mut child,
            Probe::Tcp(port),
            "server 1, metrics 2, upstream 3",
            Log::File(&log),
            budget,
        )
        .await
        .unwrap_err();
        let e = start_error(e);
        assert_eq!(e.not_up.exited.and_then(|s| s.code()), Some(3));
        assert!(e.not_up.waited < budget, "{e}");
        assert!(!e.port_clash(), "{e}");
        let text = e.to_string();
        for part in [
            "attenuo-server did not come up",
            "the process exited (exit status: 3)",
            "ports: server 1, metrics 2, upstream 3",
            "it broke",
            &format!("127.0.0.1:{port}"),
        ] {
            assert!(text.contains(part), "{part:?} missing from: {text}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_child_that_never_listens_is_reported_as_still_running() {
        let dir = work_dir("silent");
        let log = dir.join("child.log");
        let mut child = sh("sleep 60", &log);
        let (_held, port) = refusing_port();
        let e = wait_started(
            "fake_mcp",
            &mut child,
            Probe::Tcp(port),
            "server 1, metrics 2, upstream 3",
            Log::File(&log),
            Duration::from_millis(300),
        )
        .await
        .unwrap_err();
        let e = start_error(e);
        assert!(e.not_up.exited.is_none(), "{e}");
        let last = e.not_up.last_error.clone().unwrap_or_default();
        assert!(last.contains("refused"), "connection refused expected: {e}");
        let text = e.to_string();
        assert!(
            text.contains("the process was still running after 300ms"),
            "{text}"
        );
        assert!(
            text.contains("(empty)"),
            "an empty log is said to be empty: {text}"
        );
        let _ = child.start_kill();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn an_http_error_status_is_the_last_check() {
        // Answers every request with 503 and closes the connection.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            while let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(
                        b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\n\
                          connection: close\r\n\r\n",
                    )
                    .await;
            }
        });
        let dir = work_dir("status");
        let log = dir.join("child.log");
        let mut child = sh("sleep 60", &log);
        let http = attenuo_tls::http_client_builder(attenuo_tls::Peer::Other)
            .build()
            .unwrap();
        let url = format!("http://127.0.0.1:{port}/healthz");
        let e = wait_started(
            "attenuo-server",
            &mut child,
            Probe::Http(&http, &url),
            "server 1, metrics 2, upstream 3",
            Log::File(&log),
            Duration::from_millis(300),
        )
        .await
        .unwrap_err();
        let e = start_error(e);
        assert_eq!(
            e.not_up.last_error.as_deref(),
            Some("HTTP status 503 Service Unavailable"),
            "{e}"
        );
        let _ = child.start_kill();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn without_a_child_the_wait_reports_the_last_error() {
        let (_held, port) = refusing_port();
        let n = wait_up(&Probe::Tcp(port), None, Duration::from_millis(200))
            .await
            .unwrap_err();
        assert!(!n.watched);
        assert!(n.exited.is_none());
        assert!(n.last_error.unwrap_or_default().contains("refused"));
    }

    /// A port bound by this process but not listening: while the socket is held, a bind of
    /// the port fails, so no other test can answer a probe of it. (A port from `free_port`
    /// could be handed to a test running in parallel.) A connect to it is refused on Linux
    /// only: macOS drops the SYN without an answer, so the connect runs into its timeout.
    /// A test that needs a refused connect takes [`refusing_port`].
    fn taken_port() -> (tokio::net::TcpSocket, u16) {
        let s = tokio::net::TcpSocket::new_v4().unwrap();
        s.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let port = s.local_addr().unwrap().port();
        (s, port)
    }

    /// A port where a connect is refused at once, for as long as the first value is held. On
    /// Linux that is a [`taken_port`]. The same rule as `attenuo_proxy::testing::refused_addr`,
    /// which says why; this crate does not depend on that one.
    #[cfg(target_os = "linux")]
    fn refusing_port() -> (tokio::net::TcpSocket, u16) {
        taken_port()
    }

    /// Elsewhere: the local port of the client end of a connection this process holds open.
    /// Nothing listens on it, so a SYN to it is answered with a reset, and while the
    /// connection lasts the system does not hand the port out to another socket that binds
    /// port 0, as `free_port` does.
    #[cfg(not(target_os = "linux"))]
    fn refusing_port() -> ((std::net::TcpStream, std::net::TcpStream), u16) {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        // Accepted and kept, so the connection stays established and keeps the port.
        let (server, _) = listener.accept().unwrap();
        let port = client.local_addr().unwrap().port();
        ((client, server), port)
    }

    /// A child whose stderr goes to /dev/null, as `fake_mcp`'s does.
    fn sh_quiet(script: &str) -> Child {
        Command::new("sh")
            .args(["-c", script])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap()
    }

    #[tokio::test]
    async fn a_child_that_exits_while_another_process_holds_its_port_is_caught() {
        // Another process's listener answers on the port, so the connect works anyway.
        let holder = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = holder.local_addr().unwrap().port();
        let mut child = sh_quiet("exit 1");
        wait_up(&Probe::Tcp(port), None, START_BUDGET)
            .await
            .unwrap();
        child.wait().await.unwrap();
        let e = still_running("fake_mcp", &mut child, port, "upstream", Log::Dropped(port))
            .unwrap_err();
        assert!(is_port_clash(&e), "{e:#}");
        let text = format!("{e:#}");
        assert!(text.contains("not from this process"), "{text}");
        assert!(text.contains("is held by another socket now"), "{text}");
        drop(holder);
    }

    #[tokio::test]
    async fn without_a_log_a_held_port_is_a_clash() {
        // A socket this test holds cannot be taken away, so the real check sees it held.
        let (_held, port) = taken_port();
        let mut child = sh_quiet("exit 1");
        let e = wait_started(
            "fake_mcp",
            &mut child,
            Probe::Tcp(port),
            "upstream",
            Log::Dropped(port),
            START_BUDGET,
        )
        .await
        .unwrap_err();
        assert!(is_port_clash(&e), "{e:#}");
    }

    async fn exited_with_failure() -> NotUp {
        let status = sh_quiet("exit 1").wait().await.unwrap();
        NotUp {
            exited: Some(status),
            watched: true,
            last_error: None,
            waited: Duration::ZERO,
            budget: START_BUDGET,
        }
    }

    #[tokio::test]
    async fn without_a_log_a_free_port_is_not_a_clash() {
        // The answer of the port check is given, so no real port is involved.
        let e = StartError::with_port_check(
            "fake_mcp",
            "tcp 127.0.0.1:1".into(),
            "upstream 1",
            exited_with_failure().await,
            Log::Dropped(1),
            |_| false,
        );
        assert!(!e.port_clash(), "{e}");
        let text = e.to_string();
        assert!(
            text.contains("the process exited (exit status: 1)"),
            "{text}"
        );
        assert!(text.contains("port 1 is free now"), "{text}");

        let e = StartError::with_port_check(
            "fake_mcp",
            "tcp 127.0.0.1:1".into(),
            "upstream 1",
            exited_with_failure().await,
            Log::Dropped(1),
            |p| p == 1,
        );
        assert!(e.port_clash(), "{e}");
        assert!(e
            .to_string()
            .contains("port 1 is held by another socket now"));
    }

    /// Start this test binary as a child listening on `port`, and wait for it.
    async fn start_listener(dir: &Path, attempt: u32, port: u16) -> Result<Proc> {
        let dir = attempt_dir(dir, attempt)?;
        let log = dir.join("child.log");
        let mut p = Proc {
            child: Command::new(std::env::current_exe()?)
                .args(["--exact", "start::tests::child_listener", "--nocapture"])
                .env(LISTEN_ENV, port.to_string())
                .stdout(Stdio::null())
                .stderr(std::fs::File::create(&log)?)
                .kill_on_drop(true)
                .spawn()?,
        };
        let ports = format!("listen {port}");
        wait_started(
            "child",
            &mut p.child,
            Probe::Tcp(port),
            &ports,
            Log::File(&log),
            START_BUDGET,
        )
        .await?;
        Ok(p)
    }
    #[tokio::test]
    async fn a_taken_port_is_tried_again_with_a_fresh_one() {
        let dir = work_dir("taken");
        // Held for the whole test, so the first attempt's bind fails.
        let (taken, taken_port) = taken_port();
        let errors = RefCell::new(Vec::new());
        let ports = RefCell::new(Vec::new());
        let started = with_fresh_ports("test", |attempt| {
            let port = if attempt == 1 {
                taken_port
            } else {
                crate::free_port().unwrap()
            };
            ports.borrow_mut().push(port);
            let (dir, errors) = (&dir, &errors);
            async move {
                let r = start_listener(dir, attempt, port).await;
                if let Err(e) = &r {
                    errors.borrow_mut().push(format!("{e:#}"));
                }
                r
            }
        })
        .await;
        let errors = errors.into_inner();
        assert!(started.is_ok(), "{errors:?}");
        assert_eq!(ports.borrow().len(), 2, "one retry: {errors:?}");
        assert_eq!(errors.len(), 1);
        assert!(errors[0].contains("Address already in use"), "{errors:?}");
        assert!(errors[0].contains("the process exited (exit status: 1)"));
        assert!(
            dir.join("attempt-2").join("child.log").is_file(),
            "the retry writes its files apart"
        );
        drop(started);
        drop(taken);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_port_that_stays_taken_gives_up_after_the_last_attempt() {
        let dir = work_dir("stays");
        let (taken, port) = taken_port();
        let tries = RefCell::new(0);
        let e = with_fresh_ports("test", |attempt| {
            *tries.borrow_mut() += 1;
            start_listener(&dir, attempt, port)
        })
        .await
        .map(|_| ())
        .unwrap_err();
        assert_eq!(*tries.borrow(), START_ATTEMPTS);
        let text = format!("{e:#}");
        assert!(text.contains("start attempt 3 of 3"), "{text}");
        assert!(text.contains("Address already in use"), "{text}");
        drop(taken);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_failure_that_is_not_a_port_clash_is_not_tried_again() {
        let dir = work_dir("other");
        let tries = RefCell::new(0);
        let e = with_fresh_ports("test", |attempt| {
            *tries.borrow_mut() += 1;
            let dir = &dir;
            async move {
                let dir = attempt_dir(dir, attempt)?;
                let log = dir.join("child.log");
                let mut child = sh("echo 'bad config' >&2; exit 2", &log);
                let (_held, port) = taken_port();
                wait_started(
                    "attenuo-server",
                    &mut child,
                    Probe::Tcp(port),
                    "-",
                    Log::File(&log),
                    START_BUDGET,
                )
                .await
            }
        })
        .await
        .unwrap_err();
        assert_eq!(*tries.borrow(), 1);
        assert!(!is_port_clash(&e));
        assert!(format!("{e:#}").contains("bad config"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_bind_failure_reads_as_the_server_prints_it() {
        // The server's `main` returns the bind error; Rust prints it as `Error: {err:?}`,
        // which for this error is its message. `port_clash` looks for that message.
        let held = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = held.local_addr().unwrap().port();
        let err: anyhow::Error = std::net::TcpListener::bind(("127.0.0.1", port))
            .unwrap_err()
            .into();
        assert!(
            format!("Error: {err:?}").contains("Address already in use"),
            "{err:?}"
        );
    }
}
