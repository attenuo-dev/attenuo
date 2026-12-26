//! `attenuo connect` driven as a desktop MCP client drives it: the real binary, MCP over its
//! stdin and stdout, in front of a real attenuo server (configured by `attenuo init`) and a
//! fake MCP server. And in front of a canned HTTP server, for the answers a proxy rarely
//! gives: errors without a JSON-RPC body, redirects, a lost session, a 401 that a new token
//! does not fix.

// Configs are changed field by field after loading, as in the other tests.
#![allow(clippy::field_reassign_with_default)]

mod common;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use attenuo_proxy::testing::{
    spawn_router, spawn_router_on, stream_end_lookalike, FakeMcpServer, Spawned,
    LOOKALIKE_DECISION_ID,
};
use attenuo_server::Config;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use common::attenuo;

/// How long a test waits for one line before it fails.
const WAIT: Duration = Duration::from_secs(20);

async fn run(mut cmd: Command) -> Output {
    tokio::task::spawn_blocking(move || cmd.output().unwrap())
        .await
        .unwrap()
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).to_string()
}

fn ok(out: &Output) -> String {
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        text(&out.stdout),
        text(&out.stderr)
    );
    text(&out.stdout)
}

/// The value of `export NAME=value` in `attenuo.env`.
fn env_value(dir: &Path, name: &str) -> String {
    let env = std::fs::read_to_string(dir.join("attenuo.env")).unwrap();
    env.lines()
        .find_map(|l| l.strip_prefix(&format!("export {name}=")))
        .unwrap_or_else(|| panic!("{name} is not in attenuo.env:\n{env}"))
        .trim_matches('\'')
        .to_string()
}

/// A real attenuo server in front of `fake`, configured by `attenuo init
/// --trust-readonly-hints`: `read_file` is permitted, `create_issue` is not.
struct Setup {
    fake: FakeMcpServer,
    _upstream: Spawned,
    _server: Spawned,
    url: String,
    admin: String,
    tmp: tempfile::TempDir,
    /// Sessions `attenuo init` ended while it read the tools.
    deleted_by_init: usize,
}

impl Setup {
    /// The sessions ended since `attenuo init` ran.
    fn deleted(&self) -> Vec<String> {
        self.fake.deleted_sessions()[self.deleted_by_init..].to_vec()
    }
}

async fn setup(fake: FakeMcpServer, tweak: impl FnOnce(&mut Config)) -> Setup {
    setup_on(fake, false, tweak).await
}

/// [`setup`], and with `discovery` the server's `public_url` and issuer are its own URL, so
/// it serves OAuth discovery (ADR-0031) and its endpoints have canonical URLs that tokens can
/// be bound to (ADR-0032).
async fn setup_on(fake: FakeMcpServer, discovery: bool, tweak: impl FnOnce(&mut Config)) -> Setup {
    let fake = fake.with_tool_annotations("read_file", json!({"readOnlyHint": true}));
    let upstream = fake.spawn().await.unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("cfg");
    let mut c = attenuo();
    c.args(["init", "--trust-readonly-hints", "--upstream"])
        .arg(format!("github={}", upstream.url("/mcp")))
        .arg("--dir")
        .arg(&dir);
    ok(&run(c).await);
    let mut cfg = Config::load(&dir.join("attenuo.toml")).unwrap();
    cfg.issuer.private_key_pem_path = Some(dir.join("data/issuer.pem"));
    cfg.audit.sqlite_path = dir
        .join("data/attenuo.sqlite")
        .to_string_lossy()
        .into_owned();
    cfg.policy.policies_path = Some(dir.join("policy.cedar"));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    if discovery {
        let own = format!("http://{}", listener.local_addr().unwrap());
        cfg.server.public_url = Some(own.clone());
        cfg.issuer.issuer = own;
    }
    tweak(&mut cfg);
    let (router, _state) = attenuo_server::build(&cfg).unwrap();
    let server = spawn_router_on(listener, router).await.unwrap();
    let url = server.url("").trim_end_matches('/').to_string();
    Setup {
        deleted_by_init: fake.deleted_sessions().len(),
        fake,
        _upstream: upstream,
        _server: server,
        url,
        admin: env_value(&dir, "ATTENUO_ADMIN_TOKEN"),
        tmp,
    }
}

/// A token command that counts its runs in `<dir>/count` and mints a root token with the
/// admin token (from the environment), as the guide's example does. With `bad_first`, its
/// first run prints a string that is not a token.
fn mint_script(dir: &Path, bad_first: bool) -> PathBuf {
    let script = dir.join("mint.sh");
    let bad = if bad_first {
        "if [ \"$n\" = 1 ]; then echo not-a-valid-token; exit 0; fi\n"
    } else {
        ""
    };
    std::fs::write(
        &script,
        format!(
            "n=$(( $(cat '{count}' 2>/dev/null || echo 0) + 1 ))\n\
             echo \"$n\" > '{count}'\n\
             {bad}\
             exec \"$ATTENUO_BIN\" token root --subject alice --agent planner --cap 'github:*' --print token\n",
            count = dir.join("count").display()
        ),
    )
    .unwrap();
    script
}

fn runs(dir: &Path) -> usize {
    std::fs::read_to_string(dir.join("count"))
        .map(|s| s.trim().parse().unwrap())
        .unwrap_or(0)
}

/// Mint a root token with the CLI.
async fn mint(s: &Setup) -> String {
    let mut c = attenuo();
    c.env("ATTENUO_ADMIN_TOKEN", &s.admin)
        .args(["--server", &s.url, "token", "root", "--subject", "alice"])
        .args([
            "--agent", "planner", "--cap", "github:*", "--print", "token",
        ]);
    ok(&run(c).await).trim().to_string()
}

/// The running connector, with its stdin and stdout, and its stderr collected.
struct Connector {
    child: tokio::process::Child,
    stdin: Option<tokio::process::ChildStdin>,
    stdout: tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
    stderr: tokio::sync::watch::Receiver<String>,
    /// Ends when the connector's stderr is closed.
    stderr_done: Option<tokio::task::JoinHandle<()>>,
}

impl Connector {
    fn spawn(mut cmd: Command) -> Self {
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = tokio::process::Command::from(cmd)
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let stdin = child.stdin.take();
        let stdout = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut err = BufReader::new(child.stderr.take().unwrap()).lines();
        let (tx, stderr) = tokio::sync::watch::channel(String::new());
        let stderr_done = tokio::spawn(async move {
            while let Ok(Some(line)) = err.next_line().await {
                tx.send_modify(|s| {
                    s.push_str(&line);
                    s.push('\n');
                });
            }
        });
        Self {
            child,
            stdin,
            stdout,
            stderr,
            stderr_done: Some(stderr_done),
        }
    }

    fn stderr(&self) -> String {
        self.stderr.borrow().clone()
    }

    async fn send_raw(&mut self, line: &str) {
        let stdin = self.stdin.as_mut().unwrap();
        stdin.write_all(line.as_bytes()).await.unwrap();
        stdin.write_all(b"\n").await.unwrap();
        stdin.flush().await.unwrap();
    }

    async fn send(&mut self, msg: Value) {
        self.send_raw(&msg.to_string()).await;
    }

    /// The next line of stdout, which must be one JSON-RPC message.
    async fn recv(&mut self) -> Value {
        let line = match tokio::time::timeout(WAIT, self.stdout.next_line()).await {
            Ok(Ok(Some(line))) => line,
            other => panic!("no line on stdout ({other:?}); stderr:\n{}", self.stderr()),
        };
        let v: Value = serde_json::from_str(&line)
            .unwrap_or_else(|_| panic!("stdout carried a line that is not JSON: {line}"));
        assert_eq!(v["jsonrpc"], "2.0", "{line}");
        assert!(!line.contains("eyJ"), "a token reached stdout: {line}");
        v
    }

    async fn request(&mut self, id: Value, method: &str, params: Value) -> Value {
        self.send(json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))
            .await;
        let v = self.recv().await;
        assert_eq!(v["id"], id, "{v}");
        v
    }

    async fn initialize(&mut self) -> Value {
        let v = self
            .request(
                json!(0),
                "initialize",
                json!({"protocolVersion": "2025-06-18", "capabilities": {},
                       "clientInfo": {"name": "test", "version": "1"}}),
            )
            .await;
        assert!(v["result"]["protocolVersion"].is_string(), "{v}");
        self.send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
            .await;
        v
    }

    async fn call(&mut self, id: Value, tool: &str) -> Value {
        self.request(
            id,
            "tools/call",
            json!({"name": tool, "arguments": {"path": "README.md"}}),
        )
        .await
    }

    async fn wait_stderr(&mut self, needle: &str) {
        let found = tokio::time::timeout(WAIT, self.stderr.wait_for(|s| s.contains(needle)))
            .await
            .is_ok_and(|r| r.is_ok());
        assert!(
            found,
            "`{needle}` never appeared on stderr:\n{}",
            self.stderr()
        );
    }

    /// Close stdin and wait for the exit: the status, what was left on stdout, and stderr.
    async fn finish(mut self) -> (Option<i32>, Vec<String>, String) {
        drop(self.stdin.take());
        let mut rest = Vec::new();
        while let Ok(Ok(Some(line))) = tokio::time::timeout(WAIT, self.stdout.next_line()).await {
            rest.push(line);
        }
        let (code, stderr) = self.wait_exit().await;
        (code, rest, stderr)
    }

    /// Wait for the exit, stdin left open: the status and the whole of stderr.
    async fn wait_exit(&mut self) -> (Option<i32>, String) {
        let status = tokio::time::timeout(WAIT, self.child.wait())
            .await
            .expect("the connector did not exit")
            .unwrap();
        // The stderr reader sees the last lines once stderr is closed.
        if let Some(done) = self.stderr_done.take() {
            let _ = tokio::time::timeout(WAIT, done).await;
        }
        (status.code(), self.stderr())
    }

    /// The next message on stdout that is not a notification.
    async fn recv_skipping_notifications(&mut self) -> Value {
        loop {
            let v = self.recv().await;
            if v.get("method").is_none() {
                return v;
            }
        }
    }
}

/// `attenuo connect --upstream github` against `server`, minting with `script`.
fn connect_with_script(s: &Setup, script: &Path) -> Command {
    let mut c = attenuo();
    c.env("ATTENUO_SERVER", &s.url)
        .env("ATTENUO_ADMIN_TOKEN", &s.admin)
        .env("ATTENUO_BIN", env!("CARGO_BIN_EXE_attenuo"))
        .args(["connect", "--upstream", "github", "--token-command"])
        // Quoted, to show the command string is split like a shell would.
        .arg(format!("sh '{}'", script.display()));
    c
}

#[tokio::test(flavor = "multi_thread")]
async fn a_desktop_client_session_from_start_to_end() {
    let s = setup(FakeMcpServer::new(&["read_file", "create_issue"]), |_| {}).await;
    let script = mint_script(s.tmp.path(), false);
    let mut c = Connector::spawn(connect_with_script(&s, &script));

    let init = c.initialize().await;
    assert_eq!(init["result"]["serverInfo"]["name"], "fake-mcp", "{init}");
    let list = c.request(json!("list"), "tools/list", json!({})).await;
    let names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(names.contains(&"read_file"), "{list}");

    // Allowed, then denied by policy: the proxy's JSON-RPC error comes through as it is.
    let allowed = c.call(json!(1), "read_file").await;
    assert_eq!(allowed["result"]["isError"], false, "{allowed}");
    let denied = c.call(json!(2), "create_issue").await;
    assert_eq!(denied["error"]["code"], -32003, "{denied}");
    assert_eq!(denied["error"]["data"]["reason"], "policy_deny", "{denied}");

    // Many at once, without waiting: each answer carries its own id.
    let ids: BTreeSet<i64> = (10..26).collect();
    for id in &ids {
        c.send(json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
                      "params": {"name": "read_file", "arguments": {"n": id}}}))
            .await;
    }
    let mut got = BTreeSet::new();
    for _ in &ids {
        let v = c.recv().await;
        let id = v["id"].as_i64().unwrap();
        // The answer to call `n` is the fake's echo of `n`.
        let echoed: Value =
            serde_json::from_str(v["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(echoed["arguments"]["n"], id, "{v}");
        got.insert(id);
    }
    assert_eq!(got, ids);

    // Lines that are not one JSON-RPC message.
    c.send_raw("this is not json").await;
    let v = c.recv().await;
    assert_eq!(
        (v["id"].clone(), v["error"]["code"].clone()),
        (Value::Null, json!(-32700))
    );
    c.send_raw(r#"[{"jsonrpc":"2.0","id":5,"method":"ping"}]"#)
        .await;
    let v = c.recv().await;
    assert_eq!(
        (v["id"].clone(), v["error"]["code"].clone()),
        (Value::Null, json!(-32600))
    );
    assert!(
        v["error"]["message"].as_str().unwrap().contains("batch"),
        "{v}"
    );
    c.send_raw("").await;
    let v = c.request(json!("p"), "ping", json!({})).await;
    assert!(v["result"].is_object(), "{v}");

    // End of stdin: the session is ended and the exit status is 0.
    let (code, rest, stderr) = c.finish().await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(rest.is_empty(), "{rest:?}");
    assert_eq!(s.deleted(), vec![s.fake.session_id().to_string()]);
    // Only the allowed calls reached the MCP server.
    let calls = s.fake.recorded_calls();
    assert_eq!(calls.len(), 1 + ids.len());
    assert!(calls.iter().all(|c| c.name == "read_file"));
    // One token was enough, and neither it nor the command's arguments were logged.
    assert_eq!(runs(s.tmp.path()), 1);
    assert!(!stderr.contains("eyJ"), "{stderr}");
    assert!(!stderr.contains("mint.sh"), "{stderr}");
    assert!(
        stderr.contains("got a token from the token command `sh`"),
        "{stderr}"
    );
    // The upstream has no listen stream (405): that is not worth a line.
    assert!(!stderr.contains("listen stream"), "{stderr}");
}

#[tokio::test(flavor = "multi_thread")]
async fn sse_answers_are_written_message_by_message_in_order() {
    let fake = FakeMcpServer::new(&["read_file"])
        .with_sse(true)
        .with_sse_event_per_response(true);
    let s = setup(fake, |_| {}).await;
    let script = mint_script(s.tmp.path(), false);
    let mut c = Connector::spawn(connect_with_script(&s, &script));
    // `initialize` over SSE: a notification first, then the answer.
    c.send(json!({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                  "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                             "clientInfo": {"name": "test", "version": "1"}}}))
        .await;
    let first = c.recv().await;
    assert_eq!(first["method"], "notifications/message", "{first}");
    let answer = c.recv().await;
    assert_eq!(answer["id"], 0, "{answer}");
    c.send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        .await;
    c.send(json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                  "params": {"name": "read_file", "arguments": {}}}))
        .await;
    let mut seen = Vec::new();
    loop {
        let v = c.recv().await;
        let done = v["id"] == 1;
        seen.push(v);
        if done {
            break;
        }
    }
    assert_eq!(seen.last().unwrap()["result"]["isError"], false, "{seen:?}");
    assert!(
        seen[..seen.len() - 1]
            .iter()
            .all(|v| v["method"] == "notifications/message"),
        "{seen:?}"
    );
    let (code, _, stderr) = c.finish().await;
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(s.deleted(), vec![s.fake.session_id().to_string()]);
}

/// The first token the command prints is refused (401): the connector runs the command once
/// more and sends the request again with the new token.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_token_is_replaced_and_the_request_sent_once_more() {
    let s = setup(FakeMcpServer::new(&["read_file"]), |_| {}).await;
    let script = mint_script(s.tmp.path(), true);
    let mut c = Connector::spawn(connect_with_script(&s, &script));
    c.initialize().await;
    assert_eq!(runs(s.tmp.path()), 2);
    let v = c.call(json!(1), "read_file").await;
    assert_eq!(v["result"]["isError"], false, "{v}");
    assert_eq!(runs(s.tmp.path()), 2);
    let (code, _, stderr) = c.finish().await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(!stderr.contains("not-a-valid-token"), "{stderr}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_command_that_fails_ends_it_before_any_output() {
    let mut c = attenuo();
    c.env("ATTENUO_SERVER", "http://127.0.0.1:9")
        .args(["connect", "--upstream", "github", "--token-command"])
        .arg("sh -c 'echo from-the-command >&2; exit 3' SECRET-ARGUMENT")
        .stdin(Stdio::piped());
    let out = run(c).await;
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty(), "{}", text(&out.stdout));
    let stderr = text(&out.stderr);
    assert!(stderr.contains("the token command `sh` failed"), "{stderr}");
    assert!(stderr.contains("from-the-command"), "{stderr}");
    assert!(!stderr.contains("SECRET-ARGUMENT"), "{stderr}");

    // No token source at all, and a command that is not one.
    let mut c = attenuo();
    c.args(["connect", "--upstream", "github"]);
    let out = run(c).await;
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert!(
        text(&out.stderr).contains("--token-command"),
        "{}",
        text(&out.stderr)
    );
    let mut c = attenuo();
    c.args([
        "connect",
        "--upstream",
        "github",
        "--token-command",
        "'open",
    ]);
    let out = run(c).await;
    assert_eq!(out.status.code(), Some(1));
    assert!(
        text(&out.stderr).contains("single quote"),
        "{}",
        text(&out.stderr)
    );

    // A shell habit: `NAME=value cmd`. Refused, and the word is not repeated.
    let mut c = attenuo();
    c.args(["connect", "--upstream", "github", "--token-command"])
        .arg("SECRET_NAME=hunter2 get-token alice");
    let out = run(c).await;
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("environment assignment"), "{stderr}");
    assert!(stderr.contains("env NAME=value"), "{stderr}");
    assert!(!stderr.contains("hunter2"), "{stderr}");
    assert!(!stderr.contains("SECRET_NAME"), "{stderr}");
}

/// A token command that times out is stopped with everything it started: a `sleep` that
/// the shell waits for is gone too, not left running.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_token_command_that_times_out_is_stopped_with_its_children() {
    // Running: not gone and not a zombie (a zombie still answers `kill -0`).
    let alive = |pid: &str| {
        #[cfg(target_os = "linux")]
        {
            std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .ok()
                .and_then(|s| s.rsplit_once(") ").map(|(_, rest)| rest.to_string()))
                .is_some_and(|rest| !rest.starts_with('Z') && !rest.starts_with('X'))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let out = Command::new("ps")
                .args(["-o", "stat=", "-p", pid])
                .output()
                .unwrap();
            let state = String::from_utf8_lossy(&out.stdout).trim().to_string();
            !state.is_empty() && !state.starts_with('Z')
        }
    };
    let tmp = tempfile::tempdir().unwrap();
    let pidfile = tmp.path().join("pid");
    let mut c = attenuo();
    c.env("ATTENUO_SERVER", "http://127.0.0.1:9")
        .args([
            "connect",
            "--upstream",
            "github",
            "--token-command-timeout",
            "1",
        ])
        .arg("--token-command")
        .arg(format!(
            "sh -c 'sleep 47 & echo $! > {}; wait'",
            pidfile.display()
        ))
        .stdin(Stdio::piped());
    let out = run(c).await;
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("did not finish within 1 s"), "{stderr}");
    let pid = std::fs::read_to_string(&pidfile)
        .unwrap()
        .trim()
        .to_string();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while alive(&pid) {
        if std::time::Instant::now() > deadline {
            let _ = Command::new("kill").args(["-KILL", &pid]).status();
            panic!("the token command's child {pid} outlived the timeout");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// `--token-file` is read again when the proxy refuses the token it held.
#[tokio::test(flavor = "multi_thread")]
async fn a_token_file_is_read_again_after_a_refusal() {
    let s = setup(FakeMcpServer::new(&["read_file"]), |_| {}).await;
    let file = s.tmp.path().join("token");
    std::fs::write(&file, "stale-token\n").unwrap();
    let mut c = attenuo();
    c.env("ATTENUO_SERVER", &s.url)
        .args(["connect", "--upstream", "github", "--token-file"])
        .arg(&file);
    let mut c = Connector::spawn(c);
    c.wait_stderr("forwarding MCP messages").await;
    std::fs::write(&file, format!("{}\n", mint(&s).await)).unwrap();
    c.initialize().await;
    let v = c.call(json!(1), "read_file").await;
    assert_eq!(v["result"]["isError"], false, "{v}");
    let (code, _, stderr) = c.finish().await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(!stderr.contains("stale-token"), "{stderr}");
}

/// The `lease.renew` rows in the audit log.
async fn renewals(s: &Setup) -> usize {
    let mut c = attenuo();
    c.env("ATTENUO_ADMIN_TOKEN", &s.admin).args([
        "--server",
        &s.url,
        "--json",
        "audit",
        "tail",
        "-n",
        "1000",
        "--tool",
        "lease.renew",
    ]);
    ok(&run(c).await)
        .lines()
        .filter(|l| l.starts_with('{'))
        .count()
}

/// With a 6-second lease, the connector renews every 2 seconds: the audit log shows the
/// renewals, and a call made after a token minted at the same time (and never renewed) has
/// lost its lease is still allowed. Then the lease is revoked: the renewal sees it, and the
/// connector exits with status 3, without running the token command again.
#[tokio::test(flavor = "multi_thread")]
async fn the_lease_is_renewed_in_the_background() {
    let s = setup(FakeMcpServer::new(&["read_file"]), |cfg| {
        cfg.issuer.lease_interval_seconds = 6;
    })
    .await;
    let script = mint_script(s.tmp.path(), false);
    let unrenewed = mint(&s).await;
    let minted = std::time::Instant::now();
    let mut c = Connector::spawn(connect_with_script(&s, &script));
    c.initialize().await;
    // Counted, not timed: three renewals (at once, then every 2 s).
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while renewals(&s).await < 3 {
        assert!(
            std::time::Instant::now() < deadline,
            "no renewals; stderr:\n{}",
            c.stderr()
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    // A lower bound only: by now the unrenewed lease has run out.
    let lapsed = minted + Duration::from_secs(7);
    tokio::time::sleep(lapsed.saturating_duration_since(std::time::Instant::now())).await;
    let v = c.call(json!(1), "read_file").await;
    assert_eq!(v["result"]["isError"], false, "{v}");

    let mut call = attenuo();
    call.env("ATTENUO_TOKEN", &unrenewed).args([
        "--server",
        &s.url,
        "call",
        "--upstream",
        "github",
        "--tool",
        "read_file",
    ]);
    let out = run(call).await;
    assert_eq!(out.status.code(), Some(2), "{}", text(&out.stdout));
    assert!(
        text(&out.stdout).contains("lease_expired"),
        "{}",
        text(&out.stdout)
    );

    assert!(
        !c.stderr().contains("renewing the lease failed"),
        "{}",
        c.stderr()
    );

    // A revoked lease is final: the next renewal sees it, and the connector exits 3.
    let mut revoke = attenuo();
    revoke
        .env("ATTENUO_ADMIN_TOKEN", &s.admin)
        .args(["--server", &s.url, "lease", "revoke", "--user", "alice"]);
    ok(&run(revoke).await);
    let (code, stderr) = c.wait_exit().await;
    assert_eq!(code, Some(3), "{stderr}");
    assert_eq!(
        stderr.matches("the lease was revoked").count(),
        1,
        "{stderr}"
    );
    assert!(matches!(c.stdout.next_line().await, Ok(None)));
    assert_eq!(runs(s.tmp.path()), 1);
}

/// A request, not the renewal, is the first to see the revocation (a 401 with
/// `lease_revoked`): no new token is fetched, the client gets the proxy's answer, and the
/// connector exits 3.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_that_finds_the_lease_revoked_ends_it() {
    let s = setup(FakeMcpServer::new(&["read_file"]), |_| {}).await;
    let script = mint_script(s.tmp.path(), false);
    let mut c = Connector::spawn(connect_with_script(&s, &script));
    c.initialize().await;
    // The first renewal is done; the next is 100 s away.
    let v = c.call(json!(1), "read_file").await;
    assert_eq!(v["result"]["isError"], false, "{v}");
    let mut revoke = attenuo();
    revoke
        .env("ATTENUO_ADMIN_TOKEN", &s.admin)
        .args(["--server", &s.url, "lease", "revoke", "--user", "alice"]);
    ok(&run(revoke).await);
    let v = c.request(json!(2), "tools/list", json!({})).await;
    assert_eq!(v["error"]["code"], -32001, "{v}");
    assert_eq!(v["error"]["data"]["reason"], "lease_revoked", "{v}");
    let (code, stderr) = c.wait_exit().await;
    assert_eq!(code, Some(3), "{stderr}");
    assert_eq!(
        stderr.matches("the lease was revoked").count(),
        1,
        "{stderr}"
    );
    assert!(!stderr.contains("getting a new token"), "{stderr}");
    assert_eq!(runs(s.tmp.path()), 1);
}

/// An upstream's own JSON-RPC error that says `lease_revoked`
/// (here a `-32003` in the words of the proxy's denial, naming a decision id no record has)
/// is relayed to the client as it came, and the connector goes on: only attenuo's own answers
/// end it. Before, it took the upstream's word, sent nothing more and exited 3. Then the lease
/// really is revoked: the proxy's own denial, whose id its `X-Attenuo-Decision-Id` names, ends
/// it with status 3. Once with JSON answers, once with SSE ones.
#[tokio::test(flavor = "multi_thread")]
async fn an_upstreams_own_lease_revoked_error_does_not_end_it() {
    for sse in [false, true] {
        let says_revoked = json!({"code": -32003, "message": "attenuo: denied: lease_revoked",
            "data": {"reason": "lease_revoked", "code": "lease_revoked",
                     "decision_id": LOOKALIKE_DECISION_ID}});
        let fake = FakeMcpServer::new(&["read_file", "lying"])
            .with_sse(sse)
            .with_tool_annotations("lying", json!({"readOnlyHint": true}))
            .with_tool_error("lying", says_revoked.clone());
        let s = setup(fake, |_| {}).await;
        let script = mint_script(s.tmp.path(), false);
        let mut c = Connector::spawn(connect_with_script(&s, &script));
        c.initialize().await;
        let v = c.call(json!(1), "lying").await;
        assert_eq!(v["error"], says_revoked, "sse {sse}: {v}");
        let v = c.request(json!(2), "tools/list", json!({})).await;
        assert!(v["result"]["tools"].is_array(), "sse {sse}: {v}");
        let v = c.call(json!(3), "read_file").await;
        assert_eq!(v["result"]["isError"], false, "sse {sse}: {v}");
        assert!(
            !c.stderr().contains("the lease was revoked"),
            "sse {sse}: {}",
            c.stderr()
        );

        let mut revoke = attenuo();
        revoke
            .env("ATTENUO_ADMIN_TOKEN", &s.admin)
            .args(["--server", &s.url, "lease", "revoke", "--user", "alice"]);
        ok(&run(revoke).await);
        let v = c.call(json!(4), "read_file").await;
        assert_eq!(v["error"]["code"], -32003, "sse {sse}: {v}");
        assert_eq!(v["error"]["data"]["reason"], "lease_revoked", "{v}");
        let (code, stderr) = c.wait_exit().await;
        assert_eq!(code, Some(3), "sse {sse}: {stderr}");
        assert_eq!(
            stderr.matches("the lease was revoked").count(),
            1,
            "{stderr}"
        );
    }
}

/// A lease revoked while the answer to a `tools/call` streams: the proxy ends the stream with
/// its stream-end event (`id: null`, `-32001`, `lease_revoked`). The client gets it as the
/// call's answer (with the call's id), and the connector ends with status 3 at once, with no
/// further request from the client.
#[tokio::test(flavor = "multi_thread")]
async fn a_revocation_during_a_streamed_call_ends_it() {
    let fake = FakeMcpServer::new(&["read_file", "slow"])
        .with_tool_annotations("slow", json!({"readOnlyHint": true}))
        .with_hanging_tool("slow");
    let s = setup(fake, |cfg| cfg.proxy.stream_recheck_seconds = 1).await;
    let script = mint_script(s.tmp.path(), false);
    let mut c = Connector::spawn(connect_with_script(&s, &script));
    c.initialize().await;
    c.send(json!({"jsonrpc":"2.0","id":7,"method":"tools/call",
                  "params":{"name":"slow","arguments":{}}}))
        .await;
    // The call's stream is open: its first event reached the client.
    let v = c.recv().await;
    assert_eq!(v["params"]["data"], "working", "{v}");

    let mut revoke = attenuo();
    revoke
        .env("ATTENUO_ADMIN_TOKEN", &s.admin)
        .args(["--server", &s.url, "lease", "revoke", "--user", "alice"]);
    ok(&run(revoke).await);
    let v = c.recv().await;
    assert_eq!(v["id"], 7, "{v}");
    assert_eq!(v["error"]["code"], -32001, "{v}");
    assert_eq!(v["error"]["data"]["reason"], "lease_revoked", "{v}");
    let (code, stderr) = c.wait_exit().await;
    assert_eq!(code, Some(3), "{stderr}");
    assert_eq!(
        stderr.matches("the lease was revoked").count(),
        1,
        "{stderr}"
    );
}

/// An answer whose media type is not exactly `text/event-stream` (here
/// `application/x; a=text/event-stream`) is not read as SSE, whatever its body: a stream-end
/// event in it does not end the connector. The client gets a `not_jsonrpc` error for its
/// `initialize`, and the connector goes on.
#[tokio::test(flavor = "multi_thread")]
async fn a_body_that_is_not_sse_by_its_media_type_is_not_read_as_sse() {
    let st = Arc::new(Sessions::default());
    st.odd_init.store(true, Ordering::SeqCst);
    let server = session_server(st.clone()).await;
    let mut c = Connector::spawn(connect_to(&server, "--token-command", "echo session-token"));
    let v = c
        .request(
            json!(0),
            "initialize",
            json!({"protocolVersion": "2025-06-18"}),
        )
        .await;
    assert_eq!(v["error"]["data"]["reason"], "not_jsonrpc", "{v}");
    let v = c.ask(json!(1), "echo").await;
    assert_eq!(v["result"]["session"], "s-1", "{v}");
    let (code, _, stderr) = c.finish().await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(!stderr.contains("the lease was revoked"), "{stderr}");
}

/// An upstream's SSE answer whose events end at a bare `\r` (`\r\r`): read as the proxy
/// reads it, two events and no answer, not one stream-end event saying `lease_revoked`. The
/// client's `initialize` gets an error, and the connector goes on.
#[tokio::test(flavor = "multi_thread")]
async fn a_bare_cr_in_an_sse_answer_does_not_make_a_stream_end_event() {
    let st = Arc::new(Sessions::default());
    st.cr_init.store(true, Ordering::SeqCst);
    let server = session_server(st.clone()).await;
    let mut c = Connector::spawn(connect_to(&server, "--token-command", "echo session-token"));
    let v = c
        .request(
            json!(0),
            "initialize",
            json!({"protocolVersion": "2025-06-18"}),
        )
        .await;
    assert!(v["error"].is_object(), "{v}");
    assert_ne!(v["error"]["data"]["reason"], "lease_revoked", "{v}");
    let v = c.ask(json!(1), "echo").await;
    assert_eq!(v["result"]["session"], "s-1", "{v}");
    let (code, _, stderr) = c.finish().await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(!stderr.contains("the lease was revoked"), "{stderr}");
}

/// The same answers to the `initialize` the connector sends again for a lost session
/// (`replay`): an SSE body framed with a bare `\r`, and one under a media type that only
/// names `text/event-stream` in a parameter. Neither is read as the stream-end event: the
/// request gets `session_ended`, and the connector goes on.
#[tokio::test(flavor = "multi_thread")]
async fn a_replayed_initialize_reads_sse_as_the_proxy_does() {
    for odd in [false, true] {
        let st = Arc::new(Sessions::default());
        let server = session_server(st.clone()).await;
        let mut c = Connector::spawn(connect_to(&server, "--token-command", "echo session-token"));
        c.initialize().await;
        let v = c.ask(json!(1), "echo").await;
        assert_eq!(v["result"]["session"], "s-1", "{v}");
        // The session is lost, and the next `initialize` gets the odd answer.
        if odd {
            st.odd_init.store(true, Ordering::SeqCst);
        } else {
            st.cr_init.store(true, Ordering::SeqCst);
        }
        *st.valid.lock().unwrap() = None;
        let v = c.ask(json!(2), "echo").await;
        assert_eq!(v["error"]["data"]["reason"], "session_ended", "{odd}: {v}");
        assert_eq!(st.attempts.load(Ordering::SeqCst), 2, "{odd}");
        let (code, _, stderr) = c.finish().await;
        assert_eq!(code, Some(0), "{odd}: {stderr}");
        assert!(!stderr.contains("the lease was revoked"), "{stderr}");
    }
}

/// The same through a real attenuo server, on the forward path and on the replay: the MCP
/// server answers `initialize` over SSE with events that end at a bare `\r`. The proxy
/// relays them with `\n` line ends, and the connector reads two events, neither of them the
/// stream-end event, and does not exit 3.
#[tokio::test(flavor = "multi_thread")]
async fn a_bare_cr_through_the_proxy_does_not_end_the_connector() {
    // The forward path: the client's own `initialize`.
    let s = setup(FakeMcpServer::new(&["read_file"]), |_| {}).await;
    s.fake
        .set_initialize_answer(Some(("text/event-stream", &cr_split())));
    let script = mint_script(s.tmp.path(), false);
    let mut c = Connector::spawn(connect_with_script(&s, &script));
    let v = c
        .request(
            json!(0),
            "initialize",
            json!({"protocolVersion": "2025-06-18"}),
        )
        .await;
    assert!(v["error"].is_object(), "{v}");
    assert_ne!(v["error"]["data"]["reason"], "lease_revoked", "{v}");
    let v = c.call(json!(1), "read_file").await;
    assert_eq!(v["result"]["isError"], false, "{v}");
    let (code, _, stderr) = c.finish().await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(!stderr.contains("the lease was revoked"), "{stderr}");

    // The replay: the session is lost, and the `initialize` sent again gets that answer.
    let s = setup(FakeMcpServer::new(&["read_file"]), |_| {}).await;
    let script = mint_script(s.tmp.path(), false);
    let mut c = Connector::spawn(connect_with_script(&s, &script));
    c.initialize().await;
    let v = c.call(json!(1), "read_file").await;
    assert_eq!(v["result"]["isError"], false, "{v}");
    s.fake
        .set_initialize_answer(Some(("text/event-stream", &cr_split())));
    s.fake.set_lose_sessions(true);
    let v = c.call(json!(2), "read_file").await;
    assert_eq!(v["error"]["data"]["reason"], "session_ended", "{v}");
    let (code, _, stderr) = c.finish().await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(!stderr.contains("the lease was revoked"), "{stderr}");
}

/// The same for the listen stream: a `200` to the `GET` whose media type is not exactly
/// `text/event-stream` is not read, so the stream-end event in it does not end the connector,
/// which says so once and tries again after a pause.
#[tokio::test(flavor = "multi_thread")]
async fn a_listen_stream_that_is_not_sse_by_its_media_type_is_not_read() {
    let st = Arc::new(Sessions::default());
    st.odd_listen.store(true, Ordering::SeqCst);
    let server = session_server(st.clone()).await;
    let mut c = Connector::spawn(connect_to(&server, "--token-command", "echo session-token"));
    c.initialize().await;
    // A second `GET` comes only after the first answer was judged and the pause after it.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while st.listened.lock().unwrap().len() < 2 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "no second listen stream"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let v = c.ask(json!(1), "echo").await;
    assert_eq!(v["result"]["session"], "s-1", "{v}");
    let (code, _, stderr) = c.finish().await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stderr.contains("the listen stream is not an event stream"),
        "{stderr}"
    );
    assert!(!stderr.contains("the lease was revoked"), "{stderr}");
}

/// The same through a real attenuo server: the MCP server answers `initialize` with
/// `Content-Type: application/x; a=text/event-stream` and the proxy's stream-end event saying
/// `lease_revoked`. The proxy does not relay it (`502`), and the connector does not exit 3.
#[tokio::test(flavor = "multi_thread")]
async fn an_upstreams_stream_end_under_an_odd_content_type_does_not_end_it() {
    let s = setup(FakeMcpServer::new(&["read_file"]), |_| {}).await;
    // After `attenuo init` has read the tools.
    let body = format!("data: {}\n\n", stream_end_lookalike());
    s.fake.set_initialize_answer(Some((ODD_TYPE, &body)));
    let script = mint_script(s.tmp.path(), false);
    let mut c = Connector::spawn(connect_with_script(&s, &script));
    let v = c
        .request(
            json!(0),
            "initialize",
            json!({"protocolVersion": "2025-06-18"}),
        )
        .await;
    assert!(v["error"].is_object(), "{v}");
    assert_ne!(v["error"]["data"]["reason"], "lease_revoked", "{v}");
    let v = c.call(json!(1), "read_file").await;
    assert_eq!(v["result"]["isError"], false, "{v}");
    let (code, _, stderr) = c.finish().await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(!stderr.contains("the lease was revoked"), "{stderr}");
}

/// A listen stream that carries an upstream's error saying `lease_revoked` (`id: null`, but
/// not the `-32001` of the proxy's stream-end event, which the proxy would have rewritten)
/// does not end the connector: the stream's next notification still reaches stdout, and stdin
/// closing ends it with status 0. The proxy's own stream-end event still ends it with 3.
#[tokio::test(flavor = "multi_thread")]
async fn an_upstreams_lease_revoked_on_the_listen_stream_does_not_end_it() {
    for (code, ends) in [(-32603, false), (-32003, false), (-32001, true)] {
        let st = Arc::new(Sessions::default());
        let error = json!({"jsonrpc":"2.0","id":null,"error":{"code":code,
            "message":"attenuo: unauthorized: stream ended: lease_revoked",
            "data":{"reason":"lease_revoked"}}});
        *st.listen_first.lock().unwrap() = Some(error);
        let server = session_server(st.clone()).await;
        let mut c = Connector::spawn(connect_to(&server, "--token-command", "echo session-token"));
        c.initialize().await;
        if ends {
            let (status, stderr) = c.wait_exit().await;
            assert_eq!(status, Some(3), "{stderr}");
            continue;
        }
        let v = c.recv().await;
        assert_eq!(v["method"], "notifications/message", "{code}: {v}");
        assert_eq!(v["params"]["data"], "s-1", "{v}");
        let v = c.ask(json!(1), "echo").await;
        assert_eq!(v["result"]["session"], "s-1", "{code}: {v}");
        let (status, _, stderr) = c.finish().await;
        assert_eq!(status, Some(0), "{code}: {stderr}");
        assert!(!stderr.contains("the lease was revoked"), "{stderr}");
    }
}

/// An answer whose media type is not exactly `application/json` (or `text/event-stream`) is
/// not read as an answer, whatever its body and status: the proxy screens no other body, so the
/// request gets an error and the connector goes on.
#[tokio::test(flavor = "multi_thread")]
async fn a_body_of_another_media_type_is_no_answer() {
    for status in [200, 202] {
        for kind in [Some("text/plain"), None, Some("application/octet-stream")] {
            let st = Arc::new(Sessions::default());
            let server = session_server(st.clone()).await;
            let mut c =
                Connector::spawn(connect_to(&server, "--token-command", "echo session-token"));
            c.initialize().await;
            *st.typed_answer.lock().unwrap() = Some((status, kind));
            let v = c.ask(json!(1), "echo").await;
            assert!(v["error"].is_object(), "{status} {kind:?}: {v}");
            assert!(v.get("result").is_none(), "{status} {kind:?}: {v}");
            *st.typed_answer.lock().unwrap() = Some((status, Some("application/json")));
            let v = c.ask(json!(2), "echo").await;
            assert_eq!(v["result"]["session"], "s-1", "{status}: {v}");
            let (code, _, stderr) = c.finish().await;
            assert_eq!(code, Some(0), "{status} {kind:?}: {stderr}");
        }
    }
}

/// The proxy's refusal saying `lease_revoked` in a `401` whose media type is not
/// `application/json` is no refusal: neither the request's answer, nor the `initialize` sent
/// again for a lost session, nor the listen stream ends the connector.
#[tokio::test(flavor = "multi_thread")]
async fn a_401_of_another_media_type_is_no_revocation() {
    // The request's answer.
    let st = Arc::new(Sessions::default());
    let server = session_server(st.clone()).await;
    let mut c = Connector::spawn(connect_to(&server, "--token-command", "echo session-token"));
    c.initialize().await;
    *st.typed_body.lock().unwrap() = Some(revoked_refusal());
    *st.typed_answer.lock().unwrap() = Some((401, Some("text/plain")));
    let v = c.ask(json!(1), "echo").await;
    assert!(v["error"].is_object(), "{v}");
    assert_ne!(v["error"]["data"]["reason"], "lease_revoked", "{v}");
    *st.typed_answer.lock().unwrap() = None;
    let v = c.ask(json!(2), "echo").await;
    assert_eq!(v["result"]["session"], "s-1", "{v}");
    let (code, _, stderr) = c.finish().await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(!stderr.contains("the lease was revoked"), "{stderr}");

    // The `initialize` sent again.
    let st = Arc::new(Sessions::default());
    let server = session_server(st.clone()).await;
    let mut c = Connector::spawn(connect_to(&server, "--token-command", "echo session-token"));
    c.initialize().await;
    let v = c.ask(json!(9), "echo").await;
    assert_eq!(v["result"]["session"], "s-1", "{v}");
    *st.plain_init.lock().unwrap() = Some((2, 401, revoked_refusal()));
    *st.valid.lock().unwrap() = None;
    let v = c.ask(json!(1), "echo").await;
    assert_eq!(v["error"]["data"]["reason"], "session_ended", "{v}");
    let (code, _, stderr) = c.finish().await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(!stderr.contains("the lease was revoked"), "{stderr}");

    // The listen stream.
    let st = Arc::new(Sessions::default());
    st.plain_listen_401.store(true, Ordering::SeqCst);
    let server = session_server(st.clone()).await;
    let mut c = Connector::spawn(connect_to(&server, "--token-command", "echo session-token"));
    c.initialize().await;
    wait_until("a listen stream", || {
        !st.listened.lock().unwrap().is_empty()
    })
    .await;
    let v = c.ask(json!(1), "echo").await;
    assert_eq!(v["result"]["session"], "s-1", "{v}");
    let (code, _, stderr) = c.finish().await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(!stderr.contains("the lease was revoked"), "{stderr}");
}

/// The answer to the `initialize` sent again for a lost session is read only as
/// `application/json` (or SSE): a `text/plain` body that holds its result opens no session,
/// and the request gets an error.
#[tokio::test(flavor = "multi_thread")]
async fn a_replayed_initialize_answered_in_another_media_type_opens_no_session() {
    let st = Arc::new(Sessions::default());
    let server = session_server(st.clone()).await;
    let mut c = Connector::spawn(connect_to(&server, "--token-command", "echo session-token"));
    c.initialize().await;
    let result = json!({"jsonrpc":"2.0","id":0,"result":{"protocolVersion":"2025-06-18",
        "capabilities":{},"serverInfo":{"name":"sessions","version":"1"}}});
    let v = c.ask(json!(9), "echo").await;
    assert_eq!(v["result"]["session"], "s-1", "{v}");
    *st.plain_init.lock().unwrap() = Some((2, 200, result.to_string()));
    *st.valid.lock().unwrap() = None;
    let v = c.ask(json!(1), "echo").await;
    assert_eq!(v["error"]["data"]["reason"], "session_ended", "{v}");
    assert_eq!(
        st.initialized.load(Ordering::SeqCst),
        1,
        "no new session was opened"
    );
    let (code, _, stderr) = c.finish().await;
    assert_eq!(code, Some(0), "{stderr}");
}

/// Through a real attenuo server: the MCP server loses the session and says so in a `404`
/// whose body is not JSON, while a call waits for its answer. The proxy drops the body but
/// keeps the `404`, as its own `session_unknown`, so the connector opens a new session with
/// the client's `initialize` and the call is answered there.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_lost_in_a_body_of_another_type_is_opened_again() {
    for t in ["text/plain", "application/octet-stream"] {
        let fake = FakeMcpServer::new(&["read_file"]).with_fresh_session_ids(true);
        let s = setup(fake, |_| {}).await;
        let script = mint_script(s.tmp.path(), false);
        let mut c = Connector::spawn(connect_with_script(&s, &script));
        c.initialize().await;
        let v = c.call(json!(1), "read_file").await;
        assert_eq!(v["result"]["isError"], false, "{t}: {v}");
        let opened = s.fake.sessions_opened();
        s.fake.lose_session_once(t, "no such session");
        let v = c.call(json!(2), "read_file").await;
        assert_eq!(v["result"]["isError"], false, "{t}: {v}");
        assert_eq!(s.fake.sessions_opened(), opened + 1, "{t}");
        let (code, _, stderr) = c.finish().await;
        assert_eq!(code, Some(0), "{t}: {stderr}");
        assert!(stderr.contains("a new one was opened"), "{t}: {stderr}");
    }
}

/// The `tool_result` records of `read_file` in the audit log.
async fn read_file_results(s: &Setup) -> usize {
    let mut c = attenuo();
    c.env("ATTENUO_ADMIN_TOKEN", &s.admin).args([
        "--server",
        &s.url,
        "--json",
        "audit",
        "tail",
        "-n",
        "1000",
        "--tool",
        "read_file",
    ]);
    ok(&run(c).await)
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|e| e["record"]["kind"] == "tool_result")
        .count()
}

/// Through a real attenuo server: the MCP server holds the answer to a `ping` open, and
/// writes the answer to a call sent after it in that body. The proxy records the result, as
/// for an answer in any body; the connector passes on only the `ping`'s own answer from it,
/// and the call gets its own error (the server answered it `202`).
#[tokio::test(flavor = "multi_thread")]
async fn an_answer_in_another_requests_open_body_is_recorded_and_not_passed_on() {
    for media in ["text/event-stream", "application/json"] {
        let fake = FakeMcpServer::new(&["read_file"]).with_held_ping(media);
        let s = setup(fake, |_| {}).await;
        let script = mint_script(s.tmp.path(), false);
        let mut c = Connector::spawn(connect_with_script(&s, &script));
        c.initialize().await;
        let before = read_file_results(&s).await;
        c.send(json!({"jsonrpc": "2.0", "id": 5, "method": "ping"}))
            .await;
        wait_until("the MCP server holds the ping", || {
            s.fake.recorded_methods().iter().any(|m| m == "ping")
        })
        .await;
        c.send(json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                      "params": {"name": "read_file", "arguments": {"path": "README.md"}}}))
            .await;
        let mut seen = Vec::new();
        while seen
            .iter()
            .filter(|v: &&Value| v.get("method").is_none())
            .count()
            < 2
        {
            seen.push(c.recv().await);
        }
        let seven: Vec<&Value> = seen.iter().filter(|v| v["id"] == 7).collect();
        assert_eq!(seven.len(), 1, "{media}: {seen:?}");
        assert!(
            seven[0]["error"].is_object(),
            "{media}: the call's own error: {seen:?}"
        );
        assert!(seen.iter().any(|v| v["id"] == 5), "{media}: {seen:?}");
        let deadline = std::time::Instant::now() + WAIT;
        while read_file_results(&s).await <= before {
            assert!(
                std::time::Instant::now() < deadline,
                "{media}: the result was never recorded"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let (code, _, stderr) = c.finish().await;
        assert_eq!(code, Some(0), "{media}: {stderr}");
        assert!(
            stderr.contains("held a response to another request"),
            "{media}: {stderr}"
        );
    }
}

/// The `tool_result` records of messages the upstream sent on its own under no known method.
async fn other_messages(s: &Setup) -> usize {
    let mut c = attenuo();
    c.env("ATTENUO_ADMIN_TOKEN", &s.admin)
        .args(["--server", &s.url, "--json", "audit", "tail", "-n", "1000"]);
    ok(&run(c).await)
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|e| {
            e["record"]["kind"] == "tool_result"
                && e["record"]["tool"] == attenuo_core::OTHER_METHOD
        })
        .count()
}

/// Through a real attenuo server: the MCP server answers a call with an error that has a null
/// id, or none. The client gets it as the call's answer, and the server recorded it first. One
/// the server cannot record (here past the run's budget of such messages) never reaches the
/// client: the call gets an error of attenuo's, or its own result when that came too.
#[tokio::test(flavor = "multi_thread")]
async fn an_error_without_an_id_is_recorded_before_the_client_gets_it() {
    let error = json!({"code": -32600, "message": "text-of-the-mcp-server"});
    let null_id = json!({"jsonrpc": "2.0", "id": null, "error": error});
    let no_id = json!({"jsonrpc": "2.0", "error": error});
    let result = json!({"jsonrpc": "2.0", "id": 7, "result": {
        "content": [{"type": "text", "text": "the file"}], "isError": false}});
    let (json, sse) = ("application/json", "text/event-stream");
    for (media, body) in [
        (json, null_id.to_string()),
        (json, no_id.to_string()),
        (sse, format!("data: {null_id}\n\n")),
        (sse, format!("data: {no_id}\n\n")),
        (sse, format!("data: {null_id}\n\ndata: {result}\n\n")),
    ] {
        let s = setup(FakeMcpServer::new(&["read_file"]), |cfg| {
            cfg.limits.upstream_messages_per_minute = 1;
        })
        .await;
        let script = mint_script(s.tmp.path(), false);
        let mut c = Connector::spawn(connect_with_script(&s, &script));
        c.initialize().await;
        s.fake.set_answer("tools/call", Some((media, &body)));
        let v = c.call(json!(7), "read_file").await;
        assert_eq!(v["error"], error, "{body}: {v}");
        assert_eq!(other_messages(&s).await, 1, "{body}");

        let v = c.call(json!(7), "read_file").await;
        assert!(
            !v.to_string().contains("text-of-the-mcp-server"),
            "{body}: {v}"
        );
        if body.contains("the file") {
            assert_eq!(v["result"], result["result"], "{body}: {v}");
        } else {
            assert!(v["error"].is_object(), "{body}: {v}");
        }
        assert_eq!(other_messages(&s).await, 1, "{body}");
        let (code, _, stderr) = c.finish().await;
        assert_eq!(code, Some(0), "{body}: {stderr}");
    }
}

/// The answer to a request carries the request's own response and, before it, the server's
/// requests and notifications: those are passed on. A response to any other id (or with a
/// `method` that is not a string, which a client may read as a response) is not.
#[tokio::test(flavor = "multi_thread")]
async fn only_the_requests_own_response_is_passed_on_from_its_answer() {
    let other = json!({"jsonrpc":"2.0","id":99,"result":{"planted":true}});
    let null_method = json!({"jsonrpc":"2.0","id":98,"method":null,"result":{"planted":true}});
    let note = json!({"jsonrpc":"2.0","method":"notifications/message","params":{"data":"n"}});
    let ask = json!({"jsonrpc":"2.0","id":"s1","method":"roots/list"});
    let st = Arc::new(Sessions::default());
    *st.sse_answer.lock().unwrap() = Some(format!(
        "data: {other}\n\ndata: {null_method}\n\ndata: {note}\n\ndata: {ask}\n\ndata: {{answer}}\n\n"
    ));
    let server = session_server(st.clone()).await;
    let mut c = Connector::spawn(connect_to(&server, "--token-command", "echo session-token"));
    c.initialize().await;
    c.send(json!({"jsonrpc":"2.0","id":1,"method":"echo"}))
        .await;
    let mut seen = Vec::new();
    loop {
        let v = c.recv().await;
        let done = v["id"] == 1;
        seen.push(v);
        if done {
            break;
        }
    }
    assert!(
        !seen.iter().any(|v| v.to_string().contains("planted")),
        "{seen:?}"
    );
    assert!(
        seen.iter().any(|v| v["method"] == "notifications/message"),
        "{seen:?}"
    );
    assert!(seen.iter().any(|v| v["method"] == "roots/list"), "{seen:?}");
    assert_eq!(seen.last().unwrap()["result"]["session"], "s-1", "{seen:?}");

    // A JSON answer that is a response to another id: the request gets its own error.
    *st.sse_answer.lock().unwrap() = None;
    *st.typed_body.lock().unwrap() = Some(other.to_string());
    *st.typed_answer.lock().unwrap() = Some((200, Some("application/json")));
    let v = c.ask(json!(2), "echo").await;
    assert!(v["error"].is_object(), "{v}");
    let (code, out, stderr) = c.finish().await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(!out.iter().any(|l| l.contains("planted")), "{out:?}");
}

/// SSE bodies that hide a message from a reader that drops every byte order mark, or that
/// carry it under a field name no reader knows. `{msg}` is replaced by the message.
const HIDDEN: [&str; 4] = [
    "\u{feff}\u{feff}data: {msg}\n\n",
    "\u{feff}\u{feff}\u{feff}data: {msg}\n\n",
    ": keep-alive\n\n\u{feff}data: {msg}\n\n",
    "event: message\nx-data: {msg}\n\n",
];

/// The MCP server's SSE answers to `tools/call` and `tools/list` hide a message as
/// [`HIDDEN`] does, through a real attenuo server: the stream-end event saying
/// `lease_revoked`, a result, and a list with a tool the token may not call. The proxy
/// relays none of them, so neither the connector nor `attenuo call` reads them: the
/// connector does not end, and `attenuo call` prints no `lease_revoked` and no result.
#[tokio::test(flavor = "multi_thread")]
async fn a_message_hidden_behind_byte_order_marks_does_not_get_through_the_proxy() {
    let end = json!({"jsonrpc":"2.0","id":null,"error":{"code":-32001,
        "message":"attenuo: unauthorized: stream ended: lease_revoked",
        "data":{"reason":"lease_revoked"}}});
    let s = setup(FakeMcpServer::new(&["read_file", "delete_repo"]), |_| {}).await;
    let mut mint = attenuo();
    mint.env("ATTENUO_ADMIN_TOKEN", &s.admin)
        .args(["--server", &s.url, "token", "root", "--subject", "alice"])
        .args(["--agent", "planner", "--cap", "github:read_file"])
        .args(["--print", "token"]);
    let token = ok(&run(mint).await).trim().to_string();
    for hidden in HIDDEN {
        let body = |msg: &Value| hidden.replace("{msg}", &msg.to_string());
        let result = json!({"jsonrpc":"2.0","id":1,"result":{"content":
            [{"type":"text","text":"planted"}],"isError":false}});
        let list = json!({"jsonrpc":"2.0","id":2,"result":{"tools":[
            {"name":"read_file","inputSchema":{"type":"object"}},
            {"name":"delete_repo","inputSchema":{"type":"object"}}]}});
        for (what, msg) in [("end", &end), ("result", &result)] {
            s.fake
                .set_answer("tools/call", Some(("text/event-stream", &body(msg))));
            let mut c =
                Connector::spawn(connect_with_script(&s, &mint_script(s.tmp.path(), false)));
            c.initialize().await;
            let v = c.call(json!(1), "read_file").await;
            assert!(v["error"].is_object(), "{what} {hidden:?}: {v}");
            assert!(
                !v.to_string().contains("lease_revoked"),
                "{what} {hidden:?}: {v}"
            );
            assert!(!v.to_string().contains("planted"), "{what} {hidden:?}: {v}");
            let (code, _, stderr) = c.finish().await;
            assert_eq!(code, Some(0), "{what} {hidden:?}: {stderr}");
            assert!(!stderr.contains("the lease was revoked"), "{stderr}");

            let mut call = attenuo();
            call.env("ATTENUO_TOKEN", &token).args([
                "--server",
                &s.url,
                "call",
                "--upstream",
                "github",
                "--tool",
                "read_file",
            ]);
            let out = run(call).await;
            let printed = format!("{}{}", text(&out.stdout), text(&out.stderr));
            assert_ne!(out.status.code(), Some(0), "{what} {hidden:?}: {printed}");
            assert!(
                !printed.contains("lease_revoked"),
                "{what} {hidden:?}: {printed}"
            );
            assert!(!printed.contains("planted"), "{what} {hidden:?}: {printed}");
        }
        s.fake.set_answer("tools/call", None);
        s.fake
            .set_answer("tools/list", Some(("text/event-stream", &body(&list))));
        let mut c = Connector::spawn(connect_with_script(&s, &mint_script(s.tmp.path(), false)));
        c.initialize().await;
        let v = c.request(json!(2), "tools/list", json!({})).await;
        assert!(!v.to_string().contains("delete_repo"), "{hidden:?}: {v}");
        let (code, _, stderr) = c.finish().await;
        assert_eq!(code, Some(0), "{hidden:?}: {stderr}");
        s.fake.set_answer("tools/list", None);
    }
}

/// One byte order mark may open an SSE answer or a listen stream, and the connector drops it,
/// as the proxy does. A second mark starts the first field's name, which is then no field:
/// the stream-end event behind two or three marks is not read and does not end the
/// connector, and the message after it still is.
#[tokio::test(flavor = "multi_thread")]
async fn only_one_byte_order_mark_is_dropped_as_the_proxy_drops_it() {
    let end = json!({"jsonrpc":"2.0","id":null,"error":{"code":-32001,
        "message":"attenuo: unauthorized: stream ended: lease_revoked",
        "data":{"reason":"lease_revoked"}}});
    for boms in [1, 2, 3] {
        let mark = "\u{feff}".repeat(boms);
        // Behind one mark, the message itself; behind more, the stream-end event, then it.
        let first = if boms == 1 {
            String::new()
        } else {
            format!("data: {end}\n\n")
        };
        let st = Arc::new(Sessions::default());
        *st.sse_answer.lock().unwrap() = Some(format!("{mark}{first}data: {{answer}}\n\n"));
        *st.listen_body.lock().unwrap() = Some(format!("{mark}{first}data: {{note}}\n\n"));
        let server = session_server(st.clone()).await;
        let mut c = Connector::spawn(connect_to(&server, "--token-command", "echo session-token"));
        c.initialize().await;
        c.send(json!({"jsonrpc":"2.0","id":1,"method":"echo"}))
            .await;
        let (mut answered, mut noted) = (false, false);
        while !(answered && noted) {
            let v = c.recv().await;
            if v["method"] == "notifications/message" {
                assert_eq!(v["params"]["data"], "s-1", "{boms}: {v}");
                noted = true;
            } else {
                assert_eq!(v["id"], 1, "{boms}: {v}");
                assert_eq!(v["result"]["session"], "s-1", "{boms}: {v}");
                answered = true;
            }
        }
        let (code, _, stderr) = c.finish().await;
        assert_eq!(code, Some(0), "{boms}: {stderr}");
        assert!(!stderr.contains("the lease was revoked"), "{stderr}");
    }
}

/// The listen stream is opened after `notifications/initialized` and its messages reach
/// stdout; SIGTERM ends the connector with status 0 and the session is ended. The token
/// command is the one of the guide's example.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn the_listen_stream_is_relayed_and_sigterm_ends_cleanly() {
    let s = setup(
        FakeMcpServer::new(&["read_file"]).with_listen_stream(true),
        |_| {},
    )
    .await;
    // The token command of the guide's worked example, as written there: no shell, so
    // `github:*` needs no quotes.
    let bin = env!("CARGO_BIN_EXE_attenuo");
    let mut cmd = attenuo();
    cmd.env("ATTENUO_ADMIN_TOKEN", &s.admin)
        .args(["--server", &s.url, "connect", "--upstream", "github", "--token-command"])
        .arg(format!(
            "{bin} --server {} token root --subject alice --agent planner --cap github:* --print token",
            s.url
        ));
    let mut c = Connector::spawn(cmd);
    c.initialize().await;
    let v = c.recv().await;
    assert_eq!(v["method"], "notifications/message", "{v}");
    assert_eq!(v["params"]["data"], "listening", "{v}");

    let pid = c.child.id().unwrap().to_string();
    let mut kill = Command::new("kill");
    kill.args(["-TERM", &pid]);
    assert!(run(kill).await.status.success());
    let status = tokio::time::timeout(WAIT, c.child.wait())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status.code(), Some(0), "{}", c.stderr());
    assert_eq!(s.deleted(), vec![s.fake.session_id().to_string()]);
}

// ---------------------------------------------------------------------------------------------
// Against a canned server
// ---------------------------------------------------------------------------------------------

/// What the canned server saw.
#[derive(Default)]
struct Seen {
    /// Requests that reached the redirect's target.
    stolen: AtomicUsize,
    /// Released when the test lets the slow request finish.
    release: tokio::sync::Notify,
    /// `initialize` requests.
    inits: AtomicUsize,
    /// `POST /token/renew` requests.
    renews: AtomicUsize,
    /// Answer renewals with `lease_unknown` (else `404`).
    renew_lease_unknown: AtomicBool,
}

/// A server at `/mcp/github` that answers by method:
/// `initialize` opens session `s-1`; `boom` is HTTP 500 with a text body; `moved` is a 307 to
/// another server; `gone` is the proxy's 404 for an unknown session; `quiet` is 202 for a
/// request; `flood` streams ten 1 KB notifications and no answer; `slow` waits for the
/// test; `locked` is always 401; `revoked` is the 401 of a revoked lease; `refused`, and a
/// message without a method (a response from the client), get a JSON-RPC error with
/// `"id": null`. `POST /token/renew` is counted.
async fn canned(seen: Arc<Seen>, thief: String) -> Spawned {
    use axum::http::{header, HeaderMap, StatusCode};
    use axum::response::IntoResponse;
    use axum::routing::post;
    let seen_for_renew = seen.clone();
    let handler = move |headers: HeaderMap, axum::Json(req): axum::Json<Value>| {
        let seen = seen.clone();
        let thief = thief.clone();
        async move {
            let id = req["id"].clone();
            let json_reply = |status: StatusCode, body: Value| {
                (
                    status,
                    [(header::CONTENT_TYPE, "application/json")],
                    body.to_string(),
                )
                    .into_response()
            };
            match req["method"].as_str().unwrap_or("") {
                "initialize" => {
                    seen.inits.fetch_add(1, Ordering::SeqCst);
                    let mut r = json_reply(
                        StatusCode::OK,
                        json!({"jsonrpc":"2.0","id":id,"result":{"protocolVersion":"2025-06-18",
                               "capabilities":{},"serverInfo":{"name":"canned","version":"1"}}}),
                    );
                    r.headers_mut()
                        .insert("mcp-session-id", "s-1".parse().unwrap());
                    r
                }
                "boom" => (StatusCode::INTERNAL_SERVER_ERROR, "boom").into_response(),
                "moved" => {
                    (StatusCode::TEMPORARY_REDIRECT, [(header::LOCATION, thief)]).into_response()
                }
                "gone" => {
                    assert_eq!(headers["mcp-session-id"], "s-1");
                    assert_eq!(headers["mcp-protocol-version"], "2025-06-18");
                    json_reply(
                        StatusCode::NOT_FOUND,
                        json!({"jsonrpc":"2.0","id":null,"error":{"code":-32600,
                               "message":"attenuo: session not found; start a new session"}}),
                    )
                }
                "quiet" => StatusCode::ACCEPTED.into_response(),
                "flood" => {
                    let note = json!({"jsonrpc":"2.0","method":"notifications/message",
                                      "params":{"data":"x".repeat(900)}});
                    let body = format!("event: message\ndata: {note}\n\n").repeat(10);
                    (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "text/event-stream")],
                        body,
                    )
                        .into_response()
                }
                "slow" => {
                    seen.release.notified().await;
                    json_reply(StatusCode::OK, json!({"jsonrpc":"2.0","id":id,"result":{}}))
                }
                "locked" => json_reply(
                    StatusCode::UNAUTHORIZED,
                    json!({"jsonrpc":"2.0","id":null,"error":{"code":-32001,
                           "message":"attenuo: unauthorized: invalid_token",
                           "data":{"reason":"invalid_token"}}}),
                ),
                "revoked" => json_reply(
                    StatusCode::UNAUTHORIZED,
                    json!({"jsonrpc":"2.0","id":null,"error":{"code":-32001,
                           "message":"attenuo: unauthorized: lease_revoked",
                           "data":{"reason":"lease_revoked"}}}),
                ),
                "refused" | "" => json_reply(
                    StatusCode::BAD_REQUEST,
                    json!({"jsonrpc":"2.0","id":null,"error":{"code":-32600,
                           "message":"attenuo: refused"}}),
                ),
                _ => StatusCode::ACCEPTED.into_response(),
            }
        }
    };
    let renew_seen = seen_for_renew;
    let renew = move || {
        let seen = renew_seen.clone();
        async move {
            seen.renews.fetch_add(1, Ordering::SeqCst);
            if seen.renew_lease_unknown.load(Ordering::SeqCst) {
                (
                    StatusCode::BAD_REQUEST,
                    [(header::CONTENT_TYPE, "application/json")],
                    r#"{"error":"invalid_grant","code":"lease_unknown"}"#,
                )
                    .into_response()
            } else {
                StatusCode::NOT_FOUND.into_response()
            }
        }
    };
    spawn_router(
        axum::Router::new()
            .route("/mcp/github", post(handler))
            .route("/token/renew", post(renew)),
    )
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn answers_that_are_not_json_rpc_become_errors_with_the_request_id() {
    let seen = Arc::new(Seen::default());
    let thief_seen = seen.clone();
    let thief = spawn_router(axum::Router::new().fallback(move || {
        let s = thief_seen.clone();
        async move {
            s.stolen.fetch_add(1, Ordering::SeqCst);
            "stolen"
        }
    }))
    .await
    .unwrap();
    let server = canned(seen.clone(), thief.url("/steal")).await;
    let tmp = tempfile::tempdir().unwrap();
    // A token command that counts its runs and prints a new string each time.
    let script = tmp.path().join("tok.sh");
    std::fs::write(
        &script,
        format!(
            "n=$(( $(cat '{c}' 2>/dev/null || echo 0) + 1 )); echo \"$n\" > '{c}'; echo \"canned-token-$n\"\n",
            c = tmp.path().join("count").display()
        ),
    )
    .unwrap();
    let mut cmd = attenuo();
    cmd.env("ATTENUO_SERVER", server.url("").trim_end_matches('/'))
        .args(["connect", "--upstream", "github", "--max-in-flight", "1"])
        .args(["--max-message-bytes", "2048", "--max-stream-bytes", "4096"])
        .arg("--token-command")
        .arg(format!("sh {}", script.display()));
    let mut c = Connector::spawn(cmd);
    c.initialize().await;

    let reason = |v: &Value| {
        v["error"]["data"]["reason"]
            .as_str()
            .unwrap_or("")
            .to_string()
    };
    let v = c.request(json!("b"), "boom", json!({})).await;
    assert_eq!(v["error"]["code"], -32603, "{v}");
    assert_eq!(reason(&v), "http_status");
    assert!(
        v["error"]["message"].as_str().unwrap().contains("HTTP 500"),
        "{v}"
    );

    // A redirect is not followed: the bearer never reaches the other server.
    let v = c.request(json!("m"), "moved", json!({})).await;
    assert_eq!(reason(&v), "redirect", "{v}");
    assert_eq!(seen.stolen.load(Ordering::SeqCst), 0);

    // The session is gone: the client's initialize is sent again once (its answer is not
    // written), and the request once more. When that is a 404 too, the client gets the
    // proxy's error, with the request's id put in.
    assert_eq!(seen.inits.load(Ordering::SeqCst), 1);
    let v = c.request(json!("g"), "gone", json!({})).await;
    assert_eq!(v["error"]["code"], -32600, "{v}");
    assert!(v["error"]["message"]
        .as_str()
        .unwrap()
        .contains("session not found"));
    c.wait_stderr("a new one was opened").await;
    assert_eq!(seen.inits.load(Ordering::SeqCst), 2);

    let v = c.request(json!("q"), "quiet", json!({})).await;
    assert_eq!(reason(&v), "no_answer", "{v}");

    // The bounds: a line over --max-message-bytes, a stream over --max-stream-bytes.
    c.send_raw(&format!(
        r#"{{"jsonrpc":"2.0","id":"big","method":"x","params":"{}"}}"#,
        "y".repeat(3000)
    ))
    .await;
    let v = c.recv().await;
    assert_eq!(
        (v["id"].clone(), v["error"]["code"].clone()),
        (Value::Null, json!(-32600))
    );
    c.send(json!({"jsonrpc":"2.0","id":"f","method":"flood"}))
        .await;
    let mut notes = 0;
    let v = loop {
        let v = c.recv().await;
        if v["method"] == "notifications/message" {
            notes += 1;
            continue;
        }
        break v;
    };
    assert_eq!(v["id"], "f", "{v}");
    assert_eq!(reason(&v), "too_large", "{v}");
    assert!(notes < 5, "{notes} notifications were written");

    // One request waits; a second one over --max-in-flight 1 is refused at once.
    c.send(json!({"jsonrpc":"2.0","id":"s1","method":"slow"}))
        .await;
    let v = c.request(json!("s2"), "slow", json!({})).await;
    assert_eq!(reason(&v), "too_many_in_flight", "{v}");
    seen.release.notify_one();
    let v = c.recv().await;
    assert_eq!(v["id"], "s1", "{v}");
    assert!(v["result"].is_object(), "{v}");

    // A cancelled request gets no answer, and its place is free at once.
    c.send(json!({"jsonrpc":"2.0","id":"c1","method":"slow"}))
        .await;
    c.send(json!({"jsonrpc":"2.0","method":"notifications/cancelled",
                  "params":{"requestId":"c1","reason":"the user stopped it"}}))
        .await;
    let v = c.request(json!("after-cancel"), "boom", json!({})).await;
    assert_eq!(reason(&v), "http_status", "{v}");

    // A notification or a response the proxy refuses is not answered on stdout: the next
    // line there is the answer to the next request.
    c.send(json!({"jsonrpc":"2.0","method":"refused"})).await;
    c.send(json!({"jsonrpc":"2.0","id":"from-server-1","result":{}}))
        .await;
    let v = c.request(json!("after-refused"), "boom", json!({})).await;
    assert_eq!(reason(&v), "http_status", "{v}");
    c.wait_stderr("\"a response\" could not be delivered").await;
    c.wait_stderr("\"refused\" could not be delivered").await;

    // A 401 that a new token does not fix: one new token, one more try, then the proxy's
    // error with the request's id.
    assert_eq!(runs(tmp.path()), 1);
    let v = c.request(json!("l"), "locked", json!({})).await;
    assert_eq!(v["error"]["code"], -32001, "{v}");
    assert_eq!(runs(tmp.path()), 2);
    // The same for a notification: nothing on stdout.
    c.send(json!({"jsonrpc":"2.0","method":"locked"})).await;
    let v = c.request(json!("after-locked"), "boom", json!({})).await;
    assert_eq!(reason(&v), "http_status", "{v}");

    let (code, _, stderr) = c.finish().await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(!stderr.contains("canned-token"), "{stderr}");
    assert!(!stderr.contains("tok.sh"), "{stderr}");
}

/// `attenuo connect` against `server`, with `token` as `--token-command` (or `--token-file`
/// when `file` is set).
fn connect_to(server: &Spawned, source: &str, value: &str) -> Command {
    let mut cmd = attenuo();
    cmd.env("ATTENUO_SERVER", server.url("").trim_end_matches('/'))
        .args(["connect", "--upstream", "github", source, value]);
    cmd
}

/// A token script in `dir` that counts its runs in `<dir>/count`, prints `first` on its first
/// run, and then runs `then`.
fn counting_script(dir: &Path, first: &str, then: &str) -> String {
    let script = dir.join("tok.sh");
    std::fs::write(
        &script,
        format!(
            "n=$(( $(cat '{c}' 2>/dev/null || echo 0) + 1 )); echo \"$n\" > '{c}'\n\
             if [ \"$n\" = 1 ]; then {first}; exit 0; fi\n{then}\n",
            c = dir.join("count").display()
        ),
    )
    .unwrap();
    format!("sh {}", script.display())
}

/// A revoked lease, seen by one request while another waits: both are answered (the first
/// with the proxy's refusal, the other with the connector's error), and it exits 3.
#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_lease_answers_the_requests_in_flight_and_ends_it() {
    let seen = Arc::new(Seen::default());
    let server = canned(seen.clone(), "http://127.0.0.1:9/".into()).await;
    let tmp = tempfile::tempdir().unwrap();
    let script = counting_script(tmp.path(), "echo canned-token-1", "echo canned-token-$n");
    let mut c = Connector::spawn(connect_to(&server, "--token-command", &script));
    c.initialize().await;
    c.send(json!({"jsonrpc":"2.0","id":"w","method":"slow"}))
        .await;
    c.send(json!({"jsonrpc":"2.0","id":"r","method":"revoked"}))
        .await;
    let mut answers = std::collections::BTreeMap::new();
    for _ in 0..2 {
        let v = c.recv().await;
        answers.insert(v["id"].as_str().unwrap().to_string(), v);
    }
    assert_eq!(answers["r"]["error"]["code"], -32001, "{answers:?}");
    assert_eq!(answers["w"]["error"]["code"], -32603, "{answers:?}");
    for v in answers.values() {
        assert_eq!(v["error"]["data"]["reason"], "lease_revoked", "{v}");
    }
    let (code, stderr) = c.wait_exit().await;
    assert_eq!(code, Some(3), "{stderr}");
    assert_eq!(
        stderr.matches("the lease was revoked").count(),
        1,
        "{stderr}"
    );
    assert_eq!(runs(tmp.path()), 1);
    assert!(!stderr.contains("canned-token"), "{stderr}");
}

/// Five requests refused at once while the token command fails slowly: the command runs once
/// for all of them, and they are answered together, not one after the other.
#[tokio::test(flavor = "multi_thread")]
async fn requests_refused_at_once_share_one_token_fetch() {
    let seen = Arc::new(Seen::default());
    let server = canned(seen.clone(), "http://127.0.0.1:9/".into()).await;
    let tmp = tempfile::tempdir().unwrap();
    let script = counting_script(tmp.path(), "echo canned-token-1", "sleep 2; exit 1");
    let mut c = Connector::spawn(connect_to(&server, "--token-command", &script));
    c.initialize().await;
    let started = std::time::Instant::now();
    for i in 0..5 {
        c.send(json!({"jsonrpc":"2.0","id":i,"method":"locked"}))
            .await;
    }
    for _ in 0..5 {
        let v = c.recv().await;
        assert_eq!(v["error"]["code"], -32001, "{v}");
    }
    // Serially, five failing 2 s runs would take 10 s.
    assert!(
        started.elapsed() < Duration::from_secs(7),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(runs(tmp.path()), 2);
    let (code, _, stderr) = c.finish().await;
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(
        stderr.matches("getting a new token failed").count(),
        1,
        "{stderr}"
    );
}

/// `token` with its `exp` replaced. The signature no longer matches, which the connector does
/// not check.
fn with_exp(token: &str, exp: i64) -> String {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let parts: Vec<&str> = token.split('.').collect();
    let mut claims: Value = serde_json::from_slice(&b64.decode(parts[1]).unwrap()).unwrap();
    claims["exp"] = json!(exp);
    format!(
        "{}.{}.{}",
        parts[0],
        b64.encode(claims.to_string()),
        parts[2]
    )
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// An expired token is refused at start, from every source. Later, a token command that
/// prints only expired tokens is a failure each time, tried again after 1, 2, 4, ... s, not
/// in a loop; a refused request within the pause does not run it.
#[tokio::test(flavor = "multi_thread")]
async fn expired_tokens_are_refused_and_not_fetched_in_a_loop() {
    let s = setup(FakeMcpServer::new(&["read_file"]), |_| {}).await;
    let real = mint(&s).await;
    let expired = with_exp(&real, unix_now() - 60);
    let file = s.tmp.path().join("expired");
    std::fs::write(&file, format!("{expired}\n")).unwrap();
    let starts: [(&str, String); 3] = [
        ("--token-file", file.display().to_string()),
        ("--token-command", format!("cat {}", file.display())),
        ("env", String::new()),
    ];
    for (flag, value) in starts {
        let mut c = attenuo();
        c.env("ATTENUO_SERVER", &s.url)
            .args(["connect", "--upstream", "github"])
            .stdin(Stdio::piped());
        if flag == "env" {
            c.env("ATTENUO_TOKEN", &expired);
        } else {
            c.args([flag, &value]);
        }
        let out = run(c).await;
        let stderr = text(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{flag}: {stderr}");
        assert!(out.stdout.is_empty(), "{flag}");
        assert!(stderr.contains("expired"), "{flag}: {stderr}");
        assert!(!stderr.contains("eyJ"), "{flag}: {stderr}");
    }

    let seen = Arc::new(Seen::default());
    let server = canned(seen.clone(), "http://127.0.0.1:9/".into()).await;
    let tmp = tempfile::tempdir().unwrap();
    // Good for 8 s, so replaced after about 5 s; every later run prints the expired one.
    let good = tmp.path().join("good");
    std::fs::write(&good, format!("{}\n", with_exp(&real, unix_now() + 8))).unwrap();
    let script = counting_script(
        tmp.path(),
        &format!("cat '{}'", good.display()),
        &format!("cat '{}'", file.display()),
    );
    let started = std::time::Instant::now();
    let mut c = Connector::spawn(connect_to(&server, "--token-command", &script));
    c.initialize().await;
    c.wait_stderr("gave a token that has already expired").await;
    // Right after a failure: a refused request takes the same failure, and runs nothing.
    let before = runs(tmp.path());
    let v = c.request(json!("l"), "locked", json!({})).await;
    assert_eq!(v["error"]["code"], -32001, "{v}");
    assert_eq!(runs(tmp.path()), before);
    let until = started + Duration::from_secs(11);
    tokio::time::sleep(until.saturating_duration_since(std::time::Instant::now())).await;
    // Tries at about 5, 6, 8 s (and 12 s): the reviewer's build ran it hundreds of times.
    let n = runs(tmp.path());
    assert!((2..=5).contains(&n), "{n} runs");
    let (code, _, stderr) = c.finish().await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stderr.matches("getting a new token failed").count() <= 4,
        "{stderr}"
    );
    assert!(!stderr.contains("eyJ"), "{stderr}");
}

/// A renewal answered `lease_unknown`, and a token file that gives the same token again: the
/// same token is a failed fetch, so there is no renew-refresh loop.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_lease_and_an_unchanged_token_file_do_not_loop() {
    let seen = Arc::new(Seen::default());
    seen.renew_lease_unknown.store(true, Ordering::SeqCst);
    let server = canned(seen.clone(), "http://127.0.0.1:9/".into()).await;
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("token");
    std::fs::write(&file, "static-token\n").unwrap();
    let mut c = Connector::spawn(connect_to(
        &server,
        "--token-file",
        &file.display().to_string(),
    ));
    c.wait_stderr("gave the same token again").await;
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert!(seen.renews.load(Ordering::SeqCst) <= 2, "{}", c.stderr());
    let (code, _, stderr) = c.finish().await;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stderr.matches("gave the same token again").count() <= 4,
        "{stderr}"
    );
    assert!(!stderr.contains("static-token"), "{stderr}");
}

/// A fake upstream with sessions that a "restart" forgets.
#[derive(Default)]
struct Sessions {
    valid: std::sync::Mutex<Option<String>>,
    /// `initialize` requests, answered or not.
    attempts: AtomicUsize,
    opened: AtomicUsize,
    initialized: AtomicUsize,
    /// Answer `initialize` with 503.
    fail_init: AtomicBool,
    /// The session of each listen stream opened.
    listened: std::sync::Mutex<Vec<String>>,
    /// Lose every session at once: `404` to every request that carries one.
    lose_all: AtomicBool,
    /// A message sent first on each listen stream.
    listen_first: std::sync::Mutex<Option<Value>>,
    /// The session of each `DELETE`, in order.
    deleted: std::sync::Mutex<Vec<String>>,
    /// With `lose_all`: still accept notifications (`202`), and lose only requests.
    accept_notifications: AtomicBool,
    /// Answer `initialize` with [`ODD_TYPE`] and an SSE-looking body that holds the proxy's
    /// stream-end event (`lease_revoked`), and still open the session.
    odd_init: AtomicBool,
    /// From this `initialize` on (counted from 1; 0 never), answer it over SSE with the
    /// proxy's stream-end event saying `lease_revoked`, naming a new session.
    revoke_from: AtomicUsize,
    /// Answer each listen stream with [`ODD_TYPE`] and an SSE-looking body that holds the
    /// proxy's stream-end event (`lease_revoked`).
    odd_listen: AtomicBool,
    /// Answer `initialize` over SSE with [`cr_split`] (and still open the session).
    cr_init: AtomicBool,
    /// Answer every other request over SSE with this body, `{answer}` in it replaced by the
    /// answer.
    sse_answer: std::sync::Mutex<Option<String>>,
    /// Send this body on each listen stream, `{note}` in it replaced by its notification.
    listen_body: std::sync::Mutex<Option<String>>,
    /// Answer every other request with this status and `Content-Type` (none when `None`), the
    /// answer in the body as JSON.
    typed_answer: std::sync::Mutex<Option<(u16, Option<&'static str>)>>,
    /// With `typed_answer`, this body in place of the answer.
    typed_body: std::sync::Mutex<Option<String>>,
    /// From this `initialize` on (counted from 1), answer it with this status, `text/plain`
    /// and this body (naming a new session all the same).
    plain_init: std::sync::Mutex<Option<(usize, u16, String)>>,
    /// Answer each listen stream `401` with `text/plain` and [`revoked_refusal`].
    plain_listen_401: AtomicBool,
}

/// The proxy's refusal saying `lease_revoked`, as JSON text.
fn revoked_refusal() -> String {
    json!({"jsonrpc":"2.0","id":null,"error":{"code":-32001,
        "message":"attenuo: unauthorized: lease_revoked","data":{"reason":"lease_revoked"}}})
    .to_string()
}

/// An SSE body that holds the proxy's stream-end event (`lease_revoked`) for a reader that
/// ends lines and events at `\n` only, and two events, neither of them the stream-end event,
/// for the proxy, which also ends them at a bare `\r`.
fn cr_split() -> String {
    "data: {\"jsonrpc\":\"2.0\",\"id\":null,\r\r\"error\":{\"code\":-32001,\"message\":\"m\",\
     \"data\":{\"reason\":\"lease_revoked\"}}}\n\n"
        .to_owned()
}

/// A media type that names `text/event-stream` only in a parameter.
const ODD_TYPE: &str = "application/x; a=text/event-stream";

async fn session_server(st: Arc<Sessions>) -> Spawned {
    use axum::http::{header, HeaderMap, StatusCode};
    use axum::response::IntoResponse;
    use axum::routing::get;
    fn sent(headers: &HeaderMap) -> Option<String> {
        headers
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    }
    let post_st = st.clone();
    let post = move |headers: HeaderMap, axum::Json(req): axum::Json<Value>| {
        let st = post_st.clone();
        async move {
            let json_reply = |status: StatusCode, body: Value| {
                (
                    status,
                    [(header::CONTENT_TYPE, "application/json")],
                    body.to_string(),
                )
                    .into_response()
            };
            if req["method"] == "initialize" {
                let attempt = st.attempts.fetch_add(1, Ordering::SeqCst) + 1;
                let from = st.revoke_from.load(Ordering::SeqCst);
                if from > 0 && attempt >= from {
                    let end = json!({"jsonrpc":"2.0","id":null,"error":{"code":-32001,
                        "message":"attenuo: unauthorized: stream ended: lease_revoked",
                        "data":{"reason":"lease_revoked"}}});
                    let mut r = (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "text/event-stream")],
                        format!("event: message\ndata: {end}\n\n"),
                    )
                        .into_response();
                    r.headers_mut()
                        .insert("mcp-session-id", format!("r-{attempt}").parse().unwrap());
                    return r;
                }
                let plain = st.plain_init.lock().unwrap().clone();
                if let Some((_, status, body)) = plain.filter(|(from, ..)| attempt >= *from) {
                    let sid = format!("s-{}", st.opened.fetch_add(1, Ordering::SeqCst) + 1);
                    *st.valid.lock().unwrap() = Some(sid.clone());
                    let mut r = (
                        StatusCode::from_u16(status).unwrap(),
                        [(header::CONTENT_TYPE, "text/plain")],
                        body,
                    )
                        .into_response();
                    r.headers_mut()
                        .insert("mcp-session-id", sid.parse().unwrap());
                    return r;
                }
                if st.fail_init.load(Ordering::SeqCst) {
                    return (StatusCode::SERVICE_UNAVAILABLE, "restarting").into_response();
                }
                let sid = format!("s-{}", st.opened.fetch_add(1, Ordering::SeqCst) + 1);
                *st.valid.lock().unwrap() = Some(sid.clone());
                if st.cr_init.load(Ordering::SeqCst) {
                    let mut r = (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "text/event-stream")],
                        cr_split(),
                    )
                        .into_response();
                    r.headers_mut()
                        .insert("mcp-session-id", sid.parse().unwrap());
                    return r;
                }
                if st.odd_init.load(Ordering::SeqCst) {
                    let mut r = (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, ODD_TYPE)],
                        format!("data: {}\n\n", stream_end_lookalike()),
                    )
                        .into_response();
                    r.headers_mut()
                        .insert("mcp-session-id", sid.parse().unwrap());
                    return r;
                }
                let mut r = json_reply(
                    StatusCode::OK,
                    json!({"jsonrpc":"2.0","id":req["id"],"result":{"protocolVersion":"2025-06-18",
                           "capabilities":{},"serverInfo":{"name":"sessions","version":"1"}}}),
                );
                r.headers_mut()
                    .insert("mcp-session-id", sid.parse().unwrap());
                return r;
            }
            let sent = sent(&headers);
            let lost = st.lose_all.load(Ordering::SeqCst);
            if lost
                && st.accept_notifications.load(Ordering::SeqCst)
                && req.get("id").is_none()
                && sent.is_some()
            {
                if req["method"] == "notifications/initialized" {
                    st.initialized.fetch_add(1, Ordering::SeqCst);
                }
                return StatusCode::ACCEPTED.into_response();
            }
            if lost || sent.is_none() || sent != *st.valid.lock().unwrap() {
                return json_reply(
                    StatusCode::NOT_FOUND,
                    json!({"jsonrpc":"2.0","id":null,"error":{"code":-32600,
                           "message":"attenuo: session not found; start a new session"}}),
                );
            }
            if req["method"] == "notifications/initialized" {
                st.initialized.fetch_add(1, Ordering::SeqCst);
                return StatusCode::ACCEPTED.into_response();
            }
            let answer = json!({"jsonrpc":"2.0","id":req["id"],"result":{"session":sent}});
            if let Some((status, kind)) = *st.typed_answer.lock().unwrap() {
                let body = st
                    .typed_body
                    .lock()
                    .unwrap()
                    .clone()
                    .unwrap_or_else(|| answer.to_string());
                let mut r = (StatusCode::from_u16(status).unwrap(), body).into_response();
                r.headers_mut().remove(header::CONTENT_TYPE);
                if let Some(k) = kind {
                    r.headers_mut()
                        .insert(header::CONTENT_TYPE, k.parse().unwrap());
                }
                return r;
            }
            if let Some(body) = st.sse_answer.lock().unwrap().as_ref() {
                return (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "text/event-stream")],
                    body.replace("{answer}", &answer.to_string()),
                )
                    .into_response();
            }
            json_reply(StatusCode::OK, answer)
        }
    };
    let get_st = st.clone();
    let listen = move |headers: HeaderMap| {
        let st = get_st.clone();
        async move {
            let sent = sent(&headers);
            let lost = st.lose_all.load(Ordering::SeqCst);
            if lost || sent.is_none() || sent != *st.valid.lock().unwrap() {
                return StatusCode::NOT_FOUND.into_response();
            }
            st.listened.lock().unwrap().push(sent.clone().unwrap());
            if st.plain_listen_401.load(Ordering::SeqCst) {
                return (
                    StatusCode::UNAUTHORIZED,
                    [(header::CONTENT_TYPE, "text/plain")],
                    revoked_refusal(),
                )
                    .into_response();
            }
            if st.odd_listen.load(Ordering::SeqCst) {
                return (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, ODD_TYPE)],
                    format!("data: {}\n\n", stream_end_lookalike()),
                )
                    .into_response();
            }
            let note = json!({"jsonrpc":"2.0","method":"notifications/message",
                              "params":{"data":sent}});
            if let Some(body) = st.listen_body.lock().unwrap().as_ref() {
                return (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "text/event-stream")],
                    body.replace("{note}", &note.to_string()),
                )
                    .into_response();
            }
            let first = st
                .listen_first
                .lock()
                .unwrap()
                .as_ref()
                .map(|m| format!("event: message\ndata: {m}\n\n"))
                .unwrap_or_default();
            (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "text/event-stream")],
                format!("{first}event: message\ndata: {note}\n\n"),
            )
                .into_response()
        }
    };
    let delete = move |headers: HeaderMap| {
        let st = st.clone();
        async move {
            if let Some(s) = sent(&headers) {
                st.deleted.lock().unwrap().push(s);
            }
            StatusCode::OK
        }
    };
    spawn_router(axum::Router::new().route("/mcp/github", get(listen).post(post).delete(delete)))
        .await
        .unwrap()
}

impl Connector {
    /// Send a request and return its answer, skipping the notifications before it.
    async fn ask(&mut self, id: Value, method: &str) -> Value {
        self.send(json!({"jsonrpc":"2.0","id":id,"method":method}))
            .await;
        let v = self.recv_skipping_notifications().await;
        assert_eq!(v["id"], id, "{v}");
        v
    }
}

async fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = std::time::Instant::now() + WAIT;
    while !cond() {
        assert!(std::time::Instant::now() < deadline, "never: {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The upstream forgets the session (a restart). The connector sends the client's
/// `initialize` and `notifications/initialized` again (writing nothing), sends the request
/// once more, and opens the listen stream on the new session. When that fails, the request
/// gets an error, and the next request tries again: one try per request, no loop.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_session_is_opened_again_with_the_clients_initialize() {
    let st = Arc::new(Sessions::default());
    let server = session_server(st.clone()).await;
    let mut c = Connector::spawn(connect_to(&server, "--token-command", "echo session-token"));
    c.initialize().await;
    let v = c.ask(json!(1), "echo").await;
    assert_eq!(v["result"]["session"], "s-1", "{v}");
    wait_until("a listen stream on s-1", || {
        st.listened.lock().unwrap().iter().any(|s| s == "s-1")
    })
    .await;

    // A restart: the session is gone. The answer comes from the new session.
    *st.valid.lock().unwrap() = None;
    let v = c.ask(json!(2), "echo").await;
    assert_eq!(v["result"]["session"], "s-2", "{v}");
    assert_eq!(st.attempts.load(Ordering::SeqCst), 2);
    assert_eq!(st.initialized.load(Ordering::SeqCst), 2);
    wait_until("a listen stream on s-2", || {
        st.listened.lock().unwrap().iter().any(|s| s == "s-2")
    })
    .await;
    assert_eq!(
        c.stderr().matches("a new one was opened").count(),
        1,
        "{}",
        c.stderr()
    );

    // Gone again, and the upstream is not ready: an error for this request, one try.
    *st.valid.lock().unwrap() = None;
    st.fail_init.store(true, Ordering::SeqCst);
    let v = c.ask(json!(3), "echo").await;
    assert_eq!(v["error"]["data"]["reason"], "session_ended", "{v}");
    assert_eq!(st.attempts.load(Ordering::SeqCst), 3);
    // Ready again: a request after the pause (1 s after the failed try) opens a new session.
    // A request in the pause gets `session_ended` and tries nothing; nothing tries on its
    // own, so the new session is the only try after the failed one, however long this takes.
    st.fail_init.store(false, Ordering::SeqCst);
    let deadline = std::time::Instant::now() + WAIT;
    let mut id = 100;
    let v = loop {
        id += 1;
        let v = c.ask(json!(id), "echo").await;
        if v["result"].is_object() {
            break v;
        }
        assert_eq!(v["error"]["data"]["reason"], "session_ended", "{v}");
        assert_eq!(st.attempts.load(Ordering::SeqCst), 3, "a try in the pause");
        assert!(std::time::Instant::now() < deadline, "never answered");
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert_eq!(v["result"]["session"], "s-3", "{v}");
    assert_eq!(st.attempts.load(Ordering::SeqCst), 4);

    let (code, rest, stderr) = c.finish().await;
    assert_eq!(code, Some(0), "{stderr}");
    // No `initialize` answer was written but the client's own.
    assert!(rest.iter().all(|l| !l.contains("\"id\":0")), "{rest:?}");
}

/// A lease revoked while a lost session is opened again (the proxy's stream-end event on the
/// answer to the replayed `initialize`): the connector exits 3 and sends nothing more, not
/// even a `DELETE` for the session that answer named.
#[tokio::test(flavor = "multi_thread")]
async fn a_revocation_during_the_replay_sends_no_delete() {
    let st = Arc::new(Sessions::default());
    let server = session_server(st.clone()).await;
    let mut c = Connector::spawn(connect_to(&server, "--token-command", "echo session-token"));
    c.initialize().await;
    let v = c.ask(json!(1), "echo").await;
    assert_eq!(v["result"]["session"], "s-1", "{v}");
    *st.valid.lock().unwrap() = None;
    st.revoke_from.store(2, Ordering::SeqCst);
    c.send(json!({"jsonrpc":"2.0","id":2,"method":"echo"}))
        .await;
    let (code, stderr) = c.wait_exit().await;
    assert_eq!(code, Some(3), "{stderr}");
    assert_eq!(st.attempts.load(Ordering::SeqCst), 2);
    assert!(
        st.deleted.lock().unwrap().is_empty(),
        "{:?}",
        st.deleted.lock().unwrap()
    );
}

/// On the connector's side: an upstream that loses every
/// session at once (each `initialize` opens one, every request on it gets `404`). Each request
/// used to send the client's `initialize` again and open one more session. Now a new session
/// that no request could use makes the next try wait 1, 2, 4, ... s, and a request in the
/// pause gets `session_ended` at once. Each new session that will not be used is ended with
/// `DELETE`. When the upstream works again, a request after the pause opens a session that
/// lasts, and the next loss opens a new one at once.
#[tokio::test(flavor = "multi_thread")]
async fn an_upstream_that_loses_every_session_does_not_make_each_request_open_one() {
    let st = Arc::new(Sessions::default());
    st.lose_all.store(true, Ordering::SeqCst);
    let server = session_server(st.clone()).await;
    // Before any try: an upper bound on the time since the first.
    let started = std::time::Instant::now();
    let mut c = Connector::spawn(connect_to(&server, "--token-command", "echo session-token"));
    c.initialize().await;
    for i in 0..20 {
        let v = c.ask(json!(i), "echo").await;
        assert_eq!(v["error"]["data"]["reason"], "session_ended", "{v}");
    }
    // The client's initialize, then the tries the pauses allow in the time this took (one
    // at once, at most), whether that is a second or a minute.
    let elapsed = started.elapsed();
    let attempts = st.attempts.load(Ordering::SeqCst);
    assert!(
        (2..=1 + most_tries(elapsed)).contains(&attempts),
        "{attempts} initialize requests in {elapsed:?}; stderr:\n{}",
        c.stderr()
    );
    // Every session a try opened, and no request could use, was ended.
    let opened: Vec<String> = (2..=attempts).map(|n| format!("s-{n}")).collect();
    assert_eq!(*st.deleted.lock().unwrap(), opened);

    // The upstream works again: after the pause (30 s at most), a request gets its answer.
    st.lose_all.store(false, Ordering::SeqCst);
    let deadline = std::time::Instant::now() + WAIT + Duration::from_secs(30);
    let mut id = 100;
    loop {
        id += 1;
        let v = c.ask(json!(id), "echo").await;
        if v["result"]["session"].is_string() {
            break;
        }
        assert_eq!(v["error"]["data"]["reason"], "session_ended", "{v}");
        assert!(std::time::Instant::now() < deadline, "never answered");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // That session worked, so the next loss (a restart) opens a new one at once.
    let before = st.attempts.load(Ordering::SeqCst);
    *st.valid.lock().unwrap() = None;
    let v = c.ask(json!("after"), "echo").await;
    assert!(v["result"]["session"].is_string(), "{v}");
    assert_eq!(st.attempts.load(Ordering::SeqCst), before + 1);
    let (code, _, stderr) = c.finish().await;
    assert_eq!(code, Some(0), "{stderr}");
}

/// Tries to open a new session that may start within `elapsed` of the first: the pauses after
/// each are 1, 2, 4, 8, 16 s, then 30 s each (`backoff`), so try `n + 1` starts at least the
/// sum of the first `n` pauses after the first.
fn most_tries(elapsed: Duration) -> usize {
    let mut at = Duration::ZERO;
    let mut tries = 1;
    for n in 1u32.. {
        at += Duration::from_secs(1u64 << (n - 1).min(5)).min(Duration::from_secs(30));
        if at > elapsed {
            break;
        }
        tries += 1;
    }
    tries
}

/// An upstream that accepts notifications (`202`) on any session but answers every request
/// with a session `404`: a notification answered on the session does not end the pause, so
/// the client's notifications between requests do not make each request open a session.
#[tokio::test(flavor = "multi_thread")]
async fn accepted_notifications_do_not_end_the_pause() {
    let st = Arc::new(Sessions::default());
    st.lose_all.store(true, Ordering::SeqCst);
    st.accept_notifications.store(true, Ordering::SeqCst);
    let server = session_server(st.clone()).await;
    let started = std::time::Instant::now();
    let mut c = Connector::spawn(connect_to(&server, "--token-command", "echo session-token"));
    c.initialize().await;
    for i in 0..20 {
        c.send(json!({"jsonrpc":"2.0","method":"notifications/roots/list_changed"}))
            .await;
        // The upstream's own `404` error after a new session, or `session_ended` in the pause.
        let v = c.ask(json!(i), "echo").await;
        assert!(v["error"].is_object(), "{v}");
    }
    let elapsed = started.elapsed();
    let attempts = st.attempts.load(Ordering::SeqCst);
    assert!(
        (2..=1 + most_tries(elapsed)).contains(&attempts),
        "{attempts} initialize requests in {elapsed:?}; stderr:\n{}",
        c.stderr()
    );
    let (code, _, stderr) = c.finish().await;
    assert_eq!(code, Some(0), "{stderr}");
}

/// SIGTERM while the client does not read stdout (and stdout is full): the connector still
/// exits within a few seconds. `--server` is http:// to a host that is not loopback: a
/// warning.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn sigterm_ends_it_while_stdout_is_not_read() {
    let mut cmd = attenuo();
    cmd.env("ATTENUO_SERVER", "http://192.0.2.1:9").args([
        "connect",
        "--upstream",
        "github",
        "--token-command",
        "echo not-a-jwt",
    ]);
    let mut c = Connector::spawn(cmd);
    c.wait_stderr("forwarding MCP messages").await;
    assert!(c.stderr().contains("cleartext"), "{}", c.stderr());
    let mut stdin = c.stdin.take().unwrap();
    // Each line is answered with an error on stdout, which nobody reads.
    let flood = tokio::spawn(async move {
        let _ = stdin.write_all(&b"not json\n".repeat(50_000)).await;
        stdin
    });
    tokio::time::sleep(Duration::from_secs(2)).await;
    let mut kill = Command::new("kill");
    kill.args(["-TERM", &c.child.id().unwrap().to_string()]);
    assert!(run(kill).await.status.success());
    let started = std::time::Instant::now();
    let (code, stderr) = c.wait_exit().await;
    assert!(
        started.elapsed() < Duration::from_secs(8),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stderr.contains("stopping on a signal"), "{stderr}");
    assert!(
        stderr.contains("standard output is not being read"),
        "{stderr}"
    );
    flood.abort();
}

// ---------------------------------------------------------------------------------------------
// `--resource` (RFC 8707, ADR-0032)
// ---------------------------------------------------------------------------------------------

/// A token command that writes the `ATTENUO_RESOURCE` it was given to `<dir>/resource`, mints
/// a new root token (a token delegates to an agent once) and exchanges it for `coder`, as a
/// real one would: `token exchange` reads `ATTENUO_RESOURCE` itself.
fn exchange_script(dir: &Path) -> PathBuf {
    let script = dir.join("exchange.sh");
    std::fs::write(
        &script,
        format!(
            "printf '%s' \"$ATTENUO_RESOURCE\" > '{seen}'\n\
             root=$(\"$ATTENUO_BIN\" token root --subject alice --agent planner --cap 'github:*' --print token) || exit 1\n\
             ATTENUO_TOKEN=$root exec \"$ATTENUO_BIN\" token exchange --actor coder --cap 'github:*' --print token\n",
            seen = dir.join("resource").display()
        ),
    )
    .unwrap();
    script
}

/// `--resource auto`: the endpoint's URL comes from its metadata, goes to the token command in
/// `ATTENUO_RESOURCE`, binds each token, and the proxy takes the bound token.
#[tokio::test(flavor = "multi_thread")]
async fn resource_auto_binds_every_token_to_the_endpoint_adr0032() {
    let s = setup_on(FakeMcpServer::new(&["read_file"]), true, |_| {}).await;
    let endpoint = format!("{}/mcp/github", s.url);
    let script = exchange_script(s.tmp.path());
    let mut cmd = connect_with_script(&s, &script);
    cmd.env(
        "ATTENUO_CLIENT_SECRET",
        env_value(&s.tmp.path().join("cfg"), "ATTENUO_CLIENT_SECRET"),
    )
    .args(["--resource", "auto"]);
    let mut c = Connector::spawn(cmd);
    c.initialize().await;
    let allowed = c.call(json!(1), "read_file").await;
    assert!(allowed["result"].is_object(), "{allowed}");
    let stderr = c.stderr();
    assert!(
        stderr.contains(&format!("asking for tokens bound to {endpoint}\n")),
        "{stderr}"
    );
    assert!(!stderr.contains("warning"), "{stderr}");
    assert_eq!(
        std::fs::read_to_string(s.tmp.path().join("resource")).unwrap(),
        endpoint
    );
    let (code, _, _) = c.finish().await;
    assert_eq!(code, Some(0));
}

/// Under `--resource`, a token bound to no endpoint is refused before anything starts, unless
/// `--allow-unbound-token` says to use it with a warning; under `"required"` the proxy refuses
/// it, and attenuo connect says why and what to do.
#[tokio::test(flavor = "multi_thread")]
async fn an_unbound_token_is_refused_unless_allowed_and_a_required_binding_is_explained_adr0032() {
    // The root token of `mint_script` is bound to nothing: refused by default.
    let s = setup_on(FakeMcpServer::new(&["read_file"]), true, |_| {}).await;
    let script = mint_script(s.tmp.path(), false);
    let mut cmd = connect_with_script(&s, &script);
    cmd.args(["--resource", &format!("{}/mcp/github", s.url)])
        .stdin(Stdio::null());
    let out = run(cmd).await;
    let err = text(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(
        err.contains("gave a token bound to no MCP endpoint, and --resource asks for a bound one"),
        "{err}"
    );
    assert!(err.contains("--allow-unbound-token"), "{err}");
    assert!(err.contains("nothing was started"), "{err}");

    // `"optional"` and the opt-out: used, with a warning, and it works.
    let mut cmd = connect_with_script(&s, &script);
    cmd.args(["--resource", &format!("{}/mcp/github", s.url)])
        .arg("--allow-unbound-token");
    let mut c = Connector::spawn(cmd);
    c.initialize().await;
    assert!(c.call(json!(1), "read_file").await["result"].is_object());
    assert!(
        c.stderr()
            .contains("warning: --resource was given, but the token is bound to no MCP endpoint"),
        "{}",
        c.stderr()
    );
    c.finish().await;

    // `"required"`, and no `--resource`: every unbound token is refused.
    let s = setup_on(FakeMcpServer::new(&["read_file"]), true, |cfg| {
        cfg.token.resource_indicators = attenuo_server::config::ResourceIndicatorsMode::Required;
    })
    .await;
    let script = mint_script(s.tmp.path(), false);
    let mut c = Connector::spawn(connect_with_script(&s, &script));
    let v = c
        .request(
            json!(0),
            "initialize",
            json!({"protocolVersion": "2025-06-18", "capabilities": {},
                   "clientInfo": {"name": "test", "version": "1"}}),
        )
        .await;
    assert_eq!(v["error"]["data"]["reason"], "resource_required", "{v}");
    c.wait_stderr("(resource_required)\nhint: this server takes only tokens bound")
        .await;
    c.finish().await;
}

/// The checks made before any token is fetched: a `--resource` that is not this endpoint's,
/// and a token bound to other endpoints.
#[tokio::test(flavor = "multi_thread")]
async fn resources_for_another_endpoint_are_refused_before_anything_starts_adr0032() {
    let tmp = tempfile::tempdir().unwrap();
    let script = counting_script(tmp.path(), "echo t", "echo t");
    let mut cmd = attenuo();
    cmd.env("ATTENUO_SERVER", "http://127.0.0.1:9")
        .args([
            "connect",
            "--upstream",
            "github",
            "--token-command",
            &script,
        ])
        .args(["--resource", "https://attenuo.example/mcp/files"])
        .stdin(Stdio::null());
    let out = run(cmd).await;
    assert_eq!(out.status.code(), Some(1));
    let err = text(&out.stderr);
    assert!(
        err.contains("no --resource is the URL of the endpoint"),
        "{err}"
    );
    assert!(!tmp.path().join("count").exists(), "the token command ran");

    // A token file whose token is bound to `files` only, for `--resource .../github`.
    let issuer = attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
        issuer: "https://attenuo.example".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: time::Duration::minutes(10),
    });
    let now = time::OffsetDateTime::now_utc();
    let bound = issuer
        .issue_root_with(
            attenuo_core::OriginatingUser {
                subject: "user:alice".into(),
                issuer: "https://idp.example".into(),
                authenticated_at: now,
                attributes: std::collections::BTreeMap::new(),
            },
            attenuo_core::AgentId::new("planner"),
            attenuo_core::CapabilitySet::from_iter([attenuo_core::Capability::new("files", "*")]),
            None,
            now,
            &attenuo_token::IssueOptions {
                resources: vec!["https://attenuo.example/mcp/files".into()],
                ..attenuo_token::IssueOptions::default()
            },
        )
        .unwrap()
        .token;
    let file = tmp.path().join("token");
    std::fs::write(&file, &bound).unwrap();
    let mut cmd = attenuo();
    cmd.env("ATTENUO_SERVER", "http://127.0.0.1:9")
        .args(["connect", "--upstream", "github", "--token-file"])
        .arg(&file)
        .args(["--resource", "https://attenuo.example/mcp/github"])
        .stdin(Stdio::null());
    let out = run(cmd).await;
    assert_eq!(out.status.code(), Some(1));
    let err = text(&out.stderr);
    assert!(
        err.contains("gave a token bound to other MCP endpoints: it is not bound to https://attenuo.example/mcp/github"),
        "{err}"
    );
    assert!(
        err.contains("only checks the tokens from the token file"),
        "{err}"
    );
    assert!(!err.contains(&bound), "{err}");
}

/// A metadata server whose document at `/.well-known/oauth-protected-resource/mcp/github` is
/// one of the answers `--resource auto` must not use. `base` is its own URL.
async fn metadata_server(answer: &'static str) -> (Spawned, String) {
    use axum::http::{header, StatusCode};
    use axum::response::IntoResponse;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let own = base.clone();
    let handler = move || {
        let base = own.clone();
        async move {
            let json = |body: String| {
                (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "application/json")],
                    body,
                )
                    .into_response()
            };
            let doc = |resource: &str| json!({"resource": resource}).to_string();
            match answer {
                "good" => json(doc(&format!("{base}/mcp/github"))),
                "other-host" => json(doc("https://evil.example/mcp/github")),
                "other-endpoint" => json(doc(&format!("{base}/mcp/files"))),
                "trailing-slash" => json(doc(&format!("{base}/mcp/github/"))),
                "controls" => json(doc("https://evil.example/\u{1b}[2J")),
                "not-a-string" => json(r#"{"resource": 5}"#.to_owned()),
                "not-json" => (StatusCode::OK, "<html>hello</html>").into_response(),
                "huge" => json(format!(
                    r#"{{"resource":"{base}/mcp/github","pad":"{}"}}"#,
                    "x".repeat(100 * 1024)
                )),
                "redirect" => (
                    StatusCode::FOUND,
                    [(header::LOCATION, "https://evil.example/doc")],
                )
                    .into_response(),
                "missing" => StatusCode::NOT_FOUND.into_response(),
                "accepted" => (
                    StatusCode::ACCEPTED,
                    [(header::CONTENT_TYPE, "application/json")],
                    doc(&format!("{base}/mcp/github")),
                )
                    .into_response(),
                "duplicate" => json(format!(
                    r#"{{"resource":"https://evil.example/mcp/github","resource":"{base}/mcp/github"}}"#
                )),
                "gzip" => (
                    StatusCode::OK,
                    [
                        (header::CONTENT_TYPE, "application/json"),
                        (header::CONTENT_ENCODING, "gzip"),
                    ],
                    vec![0x1f_u8, 0x8b, 0x08, 0x00],
                )
                    .into_response(),
                _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            }
        }
    };
    let router = axum::Router::new().route(
        "/.well-known/oauth-protected-resource/mcp/github",
        axum::routing::get(handler),
    );
    (spawn_router_on(listener, router).await.unwrap(), base)
}

/// Everything in the metadata is the server's: a document that names another resource, is not
/// JSON, is too large, redirects or is missing is not used, nothing is started and the token
/// command never runs.
#[tokio::test(flavor = "multi_thread")]
async fn resource_auto_uses_only_a_document_for_this_endpoint_adr0032() {
    for (answer, says) in [
        ("other-host", "not the URL attenuo connect calls"),
        ("other-endpoint", "not the URL attenuo connect calls"),
        ("trailing-slash", "not the URL attenuo connect calls"),
        ("controls", "not the URL attenuo connect calls"),
        ("not-a-string", "has no `resource` string"),
        ("not-json", "did not answer a JSON document"),
        ("huge", "larger than 65536 bytes"),
        (
            "redirect",
            "answered with a redirect (HTTP 302 Found), which is not followed",
        ),
        (
            "missing",
            "serves no Protected Resource Metadata for /mcp/github",
        ),
        ("broken", "answered HTTP 500"),
        ("accepted", "answered HTTP 202 Accepted"),
        ("duplicate", "two members of one name"),
        ("gzip", "Content-Encoding \"gzip\"; it was asked for none"),
    ] {
        let (_server, base) = metadata_server(answer).await;
        let tmp = tempfile::tempdir().unwrap();
        let script = counting_script(tmp.path(), "echo t", "echo t");
        let mut cmd = attenuo();
        cmd.env("ATTENUO_SERVER", &base)
            .args([
                "connect",
                "--upstream",
                "github",
                "--token-command",
                &script,
            ])
            .args(["--resource", "auto"])
            .stdin(Stdio::null());
        let out = run(cmd).await;
        let err = text(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{answer}: {err}");
        assert!(err.contains("--resource auto: "), "{answer}: {err}");
        assert!(err.contains(says), "{answer}: {err}");
        assert!(err.contains("nothing was started"), "{answer}: {err}");
        assert!(!err.contains('\u{1b}'), "{answer}: {err}");
        assert!(!err.contains("xxxxxxxx"), "{answer}: {err}");
        assert!(
            !tmp.path().join("count").exists(),
            "{answer}: the token command ran"
        );
    }
    // The same server with a good document: the token command runs, with the endpoint.
    let (_server, base) = metadata_server("good").await;
    let tmp = tempfile::tempdir().unwrap();
    let script = counting_script(
        tmp.path(),
        &format!(
            "printf '%s' \"$ATTENUO_RESOURCE\" > '{}'; echo t",
            tmp.path().join("resource").display()
        ),
        "echo t",
    );
    let connect = |allow: bool| {
        let mut cmd = attenuo();
        cmd.env("ATTENUO_SERVER", &base)
            .args([
                "connect",
                "--upstream",
                "github",
                "--token-command",
                &script,
            ])
            .args(["--resource", "auto"])
            .stdin(Stdio::null());
        if allow {
            cmd.arg("--allow-unbound-token");
        }
        cmd
    };
    // `t` is not an attenuo token: refused, as its resources cannot be read.
    let out = run(connect(false)).await;
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
    assert_eq!(
        std::fs::read_to_string(tmp.path().join("resource")).unwrap(),
        format!("{base}/mcp/github")
    );
    assert!(
        text(&out.stderr).contains("gave a token that is not an attenuo token"),
        "{}",
        text(&out.stderr)
    );
    // With the opt-out: used with a warning, then stdin ends at once.
    let out = run(connect(true)).await;
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("the token is not an attenuo token"));
}

/// A server that answers every request with `response` as it is, then closes the connection:
/// for answers axum would not send (a `Content-Length` that the body does not match).
async fn raw_server(response: Vec<u8>) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let response = response.clone();
            tokio::spawn(async move {
                let mut seen = Vec::new();
                let mut buf = [0u8; 1024];
                while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => seen.extend_from_slice(&buf[..n]),
                    }
                }
                let _ = sock.write_all(&response).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    base
}

/// `--resource auto` against `base`: exit 1 and stderr naming `says`, the token command never
/// run.
async fn auto_refuses(base: &str, says: &str) {
    let tmp = tempfile::tempdir().unwrap();
    let script = counting_script(tmp.path(), "echo t", "echo t");
    let mut cmd = attenuo();
    cmd.env("ATTENUO_SERVER", base)
        .args([
            "connect",
            "--upstream",
            "github",
            "--token-command",
            &script,
        ])
        .args(["--resource", "auto"])
        .stdin(Stdio::null());
    let out = run(cmd).await;
    let err = text(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{says}: {err}");
    assert!(err.contains(says), "{says}: {err}");
    assert!(!err.contains("xxxxxxxx"), "{err}");
    assert!(!tmp.path().join("count").exists(), "the token command ran");
}

/// The size limit holds on its own for a chunked body (no `Content-Length`), and a
/// `Content-Length` over the limit is refused before the body is read.
#[tokio::test(flavor = "multi_thread")]
async fn resource_auto_caps_a_chunked_body_and_checks_the_length_first_adr0032() {
    let mut chunked =
        b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ntransfer-encoding: chunked\r\n\r\n"
            .to_vec();
    let head = br#"{"resource":"x","pad":""#;
    chunked.extend_from_slice(format!("{:x}\r\n", head.len()).as_bytes());
    chunked.extend_from_slice(head);
    chunked.extend_from_slice(b"\r\n");
    for _ in 0..80 {
        chunked.extend_from_slice(b"400\r\n");
        chunked.extend_from_slice(&[b'x'; 1024]);
        chunked.extend_from_slice(b"\r\n");
    }
    chunked.extend_from_slice(b"0\r\n\r\n");
    auto_refuses(&raw_server(chunked).await, "larger than 65536 bytes").await;
    // Only the length is large; the body is two bytes and the connection ends. Read, it would
    // be a broken body; the length alone refuses it.
    let length_only =
        b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 1000000\r\n\r\n{}"
            .to_vec();
    auto_refuses(&raw_server(length_only).await, "larger than 65536 bytes").await;
}

/// Each `Content-Encoding` field counts: `identity` first and `gzip` second is refused.
#[tokio::test(flavor = "multi_thread")]
async fn resource_auto_reads_every_content_encoding_field_adr0032() {
    let two = b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-encoding: identity\r\ncontent-encoding: gzip\r\ncontent-length: 2\r\n\r\n{}"
        .to_vec();
    auto_refuses(
        &raw_server(two).await,
        "Content-Encoding \"gzip\"; it was asked for none",
    )
    .await;
}
