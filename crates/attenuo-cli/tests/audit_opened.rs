//! `attenuo audit export --open` against a server whose audit records are stored sealed: the
//! copy, its warning, its file, and the exit status of one that is not whole or has an entry that
//! could not be opened.

mod common;
#[allow(dead_code)]
#[path = "../../attenuo-server/tests/common/sealed.rs"]
mod sealed;

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use attenuo_audit::record_seal::testing::{unavailable, TestRecordSealer};
use attenuo_audit::{AuditEntry, AuditError, OpenedEnd, SealingFault, OPENED_FORMAT};
use attenuo_core::{DecisionRecord, TenantId};
use attenuo_proxy::testing::{spawn_router, Spawned};
use attenuo_server::{AppState, Config};
use serde_json::{json, Value};

use common::attenuo;

const ADMIN: &str = "audit-opened-test-admin";

struct Server {
    dir: tempfile::TempDir,
    server: Spawned,
    state: Arc<AppState>,
    keys: Option<sealed::Keys>,
}

/// A decision whose names only an opened record has.
fn decision(who: &str) -> DecisionRecord {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    serde_json::from_value(json!({
        "id": format!("00000000-0000-4000-8000-{id:012}"),
        "at": "2026-12-20T10:00:00Z",
        "kind": "decision",
        "chain_id": "l1",
        "decision": "allow",
        "reason": "policy_allow",
        "originating_subject": format!("user:{who}"),
        "agents": ["agent:planner"],
        "chain_depth": 1,
        "chain_digest": "",
        "leases": ["l1"],
        "server": "bank",
        "tool": "send",
        "arguments_digest": "",
    }))
    .unwrap()
}

impl Server {
    /// A server with one record in the clear, and sealed ones from there on with `sealed`.
    async fn start(sealed: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("audit.sqlite");
        let mut cfg = Config::default();
        cfg.audit.sqlite_path = db.to_string_lossy().into_owned();
        cfg.admin.token = Some(ADMIN.into());
        cfg.issuer.private_key_pem_path = Some(dir.path().join("issuer.pem"));
        let (router, state) = attenuo_server::build(&cfg).unwrap();
        state.unscoped_audit().append(decision("clear")).unwrap();
        let keys = sealed.then(|| {
            let sql = rusqlite::Connection::open(&db).unwrap();
            sql.execute_batch(sealed::RAISE_GATE).unwrap();
            attenuo_audit::read_as_sealed_build_for_tests(&db.to_string_lossy());
            sealed::seal(&state)
        });
        Self {
            server: spawn_router(router).await.unwrap(),
            dir,
            state,
            keys,
        }
    }

    fn append(&self, who: &str) -> AuditEntry {
        let e = self.state.unscoped_audit().append(decision(who)).unwrap();
        assert!(e.is_sealed());
        e
    }

    fn sealer(&self) -> &Arc<TestRecordSealer> {
        let keys = self.keys.as_ref().unwrap();
        keys.sealing.sealer(&TenantId::default_tenant())
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    async fn run(&self, args: &[&str]) -> Output {
        run_at(&self.server.url(""), args).await
    }

    /// `audit export --open --out <name>`.
    async fn export_to(&self, name: &str) -> Output {
        let out = self.path(name);
        self.run(&["audit", "export", "--open", "--out", out.to_str().unwrap()])
            .await
    }

    fn no_partial_files(&self) {
        for e in std::fs::read_dir(self.dir.path()).unwrap() {
            let name = e.unwrap().file_name().to_string_lossy().into_owned();
            assert!(!name.contains(".partial-"), "left behind: {name}");
        }
    }
}

async fn run_at(url: &str, args: &[&str]) -> Output {
    let mut c: Command = attenuo();
    c.env("ATTENUO_ADMIN_TOKEN", ADMIN)
        .args(["--server", url])
        .args(args);
    tokio::task::spawn_blocking(move || c.output().unwrap())
        .await
        .unwrap()
}

#[track_caller]
fn exits(out: &Output, code: i32) -> (String, String) {
    let text = |b: &[u8]| String::from_utf8(b.to_vec()).unwrap();
    let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
    assert_eq!(out.status.code(), Some(code), "{stdout}\n{stderr}");
    (stdout, stderr)
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// The whole of a sealed log in the clear, on stdout and in a file only its owner reads: a new
/// one, one in place of a file others could read, and one behind a symbolic link. The warning is
/// on stderr. No verifier takes the file.
#[tokio::test(flavor = "multi_thread")]
async fn an_opened_copy_is_written_for_its_owner_only() {
    let s = Server::start(true).await;
    s.append("mallory");
    let out = s.run(&["audit", "export", "--open"]).await;
    let (stdout, stderr) = exits(&out, 0);
    assert!(stderr.starts_with("warning: this copy holds"), "{stderr}");
    assert!(stderr.contains("no verifier"), "{stderr}");
    let first: Value = serde_json::from_str(stdout.lines().next().unwrap()).unwrap();
    assert_eq!(first["format"], OPENED_FORMAT);
    assert!(stdout.contains("user:mallory"), "{stdout}");
    let end = OpenedEnd::parse(stdout.lines().last().unwrap()).unwrap();
    assert_eq!((end.opened, end.unopened), (1, 0));
    // The filters are asked for beside it.
    let out = s
        .run(&["audit", "export", "--open", "--tool", "nothing"])
        .await;
    assert_eq!(exits(&out, 0).0.lines().count(), 2);

    let old = s.path("old.jsonl");
    std::fs::write(&old, "old").unwrap();
    std::fs::set_permissions(&old, std::fs::Permissions::from_mode(0o644)).unwrap();
    let target = s.path("target.jsonl");
    std::fs::write(&target, "old").unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::os::unix::fs::symlink(&target, s.path("link.jsonl")).unwrap();
    std::os::unix::fs::symlink(s.path("made.jsonl"), s.path("dangling.jsonl")).unwrap();
    for (name, file) in [
        ("new.jsonl", "new.jsonl"),
        ("old.jsonl", "old.jsonl"),
        ("link.jsonl", "target.jsonl"),
        ("dangling.jsonl", "made.jsonl"),
    ] {
        exits(&s.export_to(name).await, 0);
        let file = s.path(file);
        let text = std::fs::read_to_string(&file).unwrap();
        assert_eq!(
            text.lines().skip(1).collect::<Vec<_>>(),
            stdout.lines().skip(1).collect::<Vec<_>>()
        );
        assert_eq!(mode(&file), 0o600, "{name}");
        let is_link = std::fs::symlink_metadata(s.path(name))
            .unwrap()
            .is_symlink();
        assert_eq!(is_link, file != s.path(name), "a link stays: {name}");
        let verify = ["audit", "verify", "--file", file.to_str().unwrap()];
        let (_, stderr) = exits(&s.run(&verify).await, 1);
        assert!(
            stderr.contains("is an opened copy of an audit log"),
            "{stderr}"
        );
    }
    s.no_partial_files();
}

/// A file outside of the test's directory, removed at the end.
struct InDir(PathBuf);

impl InDir {
    /// `None` on a host with no such directory.
    fn shm(name: &str) -> Option<Self> {
        let dir = Path::new("/dev/shm");
        let name = format!("attenuo-test-{}-{name}", std::process::id());
        dir.is_dir().then(|| Self(dir.join(name)))
    }
}

impl Drop for InDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// What `--out` is decides how it is written, not where it is or how it is named: a file under
/// `/dev` is as private as any other, and so is the file that a link such as `/dev/stdout` leads
/// to. A device and a pipe are written as they are.
#[tokio::test(flavor = "multi_thread")]
async fn an_opened_copy_is_private_wherever_its_file_is() {
    let s = Server::start(true).await;
    s.append("mallory");
    let whole = |text: &str| {
        assert!(text.contains("user:mallory"), "{text}");
        assert!(OpenedEnd::parse(text.lines().last().unwrap()).is_some());
    };
    let open_to = |out: &str| {
        let args = ["audit", "export", "--open", "--out", out];
        args.map(str::to_owned)
    };
    if let Some(shm) = InDir::shm("copy.jsonl") {
        let out = open_to(shm.0.to_str().unwrap());
        let out = out.each_ref().map(String::as_str);
        for before in [None, Some("old")] {
            if let Some(text) = before {
                std::fs::write(&shm.0, text).unwrap();
                std::fs::set_permissions(&shm.0, std::fs::Permissions::from_mode(0o644)).unwrap();
            }
            exits(&s.run(&out).await, 0);
            whole(&std::fs::read_to_string(&shm.0).unwrap());
            assert_eq!(mode(&shm.0), 0o600, "{before:?}");
        }
        // One that is cut leaves it.
        s.sealer().fail_open(unavailable());
        exits(&s.run(&out).await, 1);
        whole(&std::fs::read_to_string(&shm.0).unwrap());
    }

    // Only where a command that wrongly replaces it could not: not as root.
    let probe = InDir(Path::new("/dev").join(format!("attenuo-test-{}", std::process::id())));
    if std::fs::File::create_new(&probe.0).is_err() {
        exits(
            &s.run(&open_to("/dev/null").each_ref().map(|a| &**a)).await,
            0,
        );
    }

    let fifo = s.path("fifo");
    let made = Command::new("mkfifo").arg(&fifo).status().unwrap();
    assert!(made.success());
    let reader = fifo.clone();
    let reader = std::thread::spawn(move || std::fs::read_to_string(reader).unwrap());
    exits(&s.export_to("fifo").await, 0);
    whole(&reader.join().unwrap());

    // The standard output of the command. Linux has a link there that names the file, macOS the
    // open file itself.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let stdout = match cfg!(target_os = "linux") {
            true => "/proc/self/fd/1",
            false => "/dev/fd/1",
        };
        // As `/dev/stdout`, but a command that wrongly replaces the link does not harm the host.
        let stdout_link = s.path("stdout");
        std::os::unix::fs::symlink(stdout, &stdout_link).unwrap();
        let to_stdout = open_to(stdout_link.to_str().unwrap());
        let (stdout, _) = exits(&s.run(&to_stdout.each_ref().map(|a| &**a)).await, 0);
        whole(&stdout);
        assert!(stdout_link.is_symlink());

        let redirected = s.path("redirected.jsonl");
        let run_into = |file: std::fs::File| {
            let mut c: Command = attenuo();
            c.env("ATTENUO_ADMIN_TOKEN", ADMIN)
                .args(["--server", &s.server.url("")])
                .args(&to_stdout)
                .stdout(file)
                .stderr(std::process::Stdio::piped());
            tokio::task::spawn_blocking(move || c.spawn().unwrap().wait_with_output().unwrap())
        };
        let file = std::fs::File::create(&redirected).unwrap();
        std::fs::set_permissions(&redirected, std::fs::Permissions::from_mode(0o644)).unwrap();
        exits(&run_into(file).await.unwrap(), 0);
        whole(&std::fs::read_to_string(&redirected).unwrap());
        assert_eq!(mode(&redirected), 0o600);

        // One that another file has the name of by now: neither gets a line.
        let file = std::fs::File::create(&redirected).unwrap();
        std::fs::remove_file(&redirected).unwrap();
        // The link of Linux says this of a file that was removed, and it can be a name too.
        let removed = s.path("redirected.jsonl (deleted)");
        for path in [&redirected, &removed] {
            std::fs::write(path, "another").unwrap();
        }
        exits(&run_into(file.try_clone().unwrap()).await.unwrap(), 1);
        for path in [&redirected, &removed] {
            assert_eq!(std::fs::read_to_string(path).unwrap(), "another");
        }
        assert_eq!(file.metadata().unwrap().len(), 0);
    }
    s.no_partial_files();
}

/// A command, started by `wrapper` if there is one, that writes an opened copy to `copy.jsonl` of
/// `s` and waits for the rest of it. A message to the sender sends the rest; dropping it closes
/// the connection.
async fn half_a_copy(
    s: &Server,
    wrapper: &[&str],
) -> (std::process::Child, PathBuf, std::sync::mpsc::Sender<()>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let (go_on, rest) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        read_head(&mut stream);
        let header = json!({"type": "header", "format": OPENED_FORMAT, "from": 1, "to": 1, "exported_at": "x"});
        let end = json!({"type": "end", "entries": 0, "opened": 0, "unopened": 0});
        let (header, end) = (format!("{header}\n"), format!("{end}\n"));
        let length = header.len() + end.len();
        write!(
            stream,
            "HTTP/1.1 200 OK\r\ncontent-length: {length}\r\n\r\n{header}"
        )
        .unwrap();
        if rest.recv().is_ok() {
            stream.write_all(end.as_bytes()).unwrap();
        }
    });
    let attenuo = attenuo();
    let mut words = wrapper.iter().map(std::ffi::OsStr::new);
    let mut c = match words.next() {
        Some(first) => {
            let mut c = Command::new(first);
            c.args(words).arg(attenuo.get_program());
            for (name, _) in attenuo.get_envs() {
                c.env_remove(name);
            }
            c
        }
        None => attenuo,
    };
    c.env("ATTENUO_ADMIN_TOKEN", ADMIN)
        .args(["--server", &url, "audit", "export", "--open", "--out"])
        .arg(s.path("copy.jsonl"))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = c.spawn().unwrap();
    let partial = || {
        let mut names = std::fs::read_dir(s.dir.path()).unwrap();
        names.find_map(|e| {
            let e = e.unwrap();
            let name = e.file_name();
            name.to_string_lossy()
                .contains(".partial-")
                .then(|| e.path())
        })
    };
    for _ in 0..500 {
        if let Some(partial) = partial() {
            return (child, partial, go_on);
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    child.kill().unwrap();
    child.wait().unwrap();
    panic!("the copy did not start");
}

fn signal(child: &std::process::Child, name: &str) {
    let pid = child.id().to_string();
    let kill = Command::new("kill").args([name, &pid]).status().unwrap();
    assert!(kill.success());
}

async fn ended(child: std::process::Child) -> Output {
    let done = tokio::task::spawn_blocking(move || child.wait_with_output().unwrap());
    done.await.unwrap()
}

/// A command that is stopped before the copy is whole leaves nothing of it, and the file it was
/// to replace. When the part cannot be removed, a line names it.
#[tokio::test(flavor = "multi_thread")]
async fn a_copy_that_is_stopped_is_no_file() {
    let s = Server::start(true).await;
    let out = s.path("copy.jsonl");
    std::fs::write(&out, "old").unwrap();
    let (child, _, _rest) = half_a_copy(&s, &[]).await;
    signal(&child, "-TERM");
    let (_, stderr) = exits(&ended(child).await, 1);
    assert!(stderr.contains("stopped by a signal"), "{stderr}");
    assert!(!stderr.contains(".partial-"), "{stderr}");
    s.no_partial_files();
    assert_eq!(std::fs::read_to_string(&out).unwrap(), "old");

    let (child, partial, _rest) = half_a_copy(&s, &[]).await;
    // A directory in its place cannot be removed as a file, by root neither.
    std::fs::remove_file(&partial).unwrap();
    std::fs::create_dir(&partial).unwrap();
    signal(&child, "-TERM");
    let (_, stderr) = exits(&ended(child).await, 1);
    let line = format!("{} could not be removed", partial.display());
    assert!(stderr.contains(&line), "{stderr}");
    assert!(stderr.contains("stopped by a signal"), "{stderr}");
}

/// A signal that the command was started to ignore stays ignored: a copy started with `nohup`
/// goes on when its terminal is gone, and one a script starts with `&` does at a Ctrl-C. The
/// other signals still stop it.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn a_signal_that_was_ignored_at_the_start_does_not_stop_a_copy() {
    let s = Server::start(true).await;
    let out = s.path("copy.jsonl");
    let ignoring_int = ["sh", "-c", "trap '' INT; exec \"$0\" \"$@\""];
    for (wrapper, ignored) in [(["nohup"].as_slice(), "-HUP"), (&ignoring_int, "-INT")] {
        std::fs::write(&out, "old").unwrap();
        let (mut child, _, rest) = half_a_copy(&s, wrapper).await;
        signal(&child, ignored);
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        assert!(child.try_wait().unwrap().is_none(), "stopped by {ignored}");
        rest.send(()).unwrap();
        exits(&ended(child).await, 0);
        let copy = std::fs::read_to_string(&out).unwrap();
        assert!(OpenedEnd::parse(copy.lines().last().unwrap()).is_some());
        s.no_partial_files();

        let (child, _, _rest) = half_a_copy(&s, wrapper).await;
        signal(&child, "-TERM");
        let (_, stderr) = exits(&ended(child).await, 1);
        assert!(stderr.contains("stopped by a signal"), "{stderr}");
        s.no_partial_files();
    }
}

/// An entry that could not be opened makes the exit status 1, and a line says how many there
/// were; the copy is kept.
#[tokio::test(flavor = "multi_thread")]
async fn a_copy_with_an_entry_that_was_not_opened_exits_1() {
    let s = Server::start(true).await;
    s.append("mallory");
    s.sealer().new_index_key();
    s.append("trent");
    s.sealer().fail_open(AuditError::Sealing {
        kind: SealingFault::Withdrawn,
        detail: "the key was disabled".into(),
    });
    let (_, stderr) = exits(&s.export_to("copy.jsonl").await, 1);
    assert!(
        stderr.contains("1 of the 2 sealed entries could not be opened"),
        "{stderr}"
    );
    let text = std::fs::read_to_string(s.path("copy.jsonl")).unwrap();
    assert!(text.contains(r#""unopened":"key_withdrawn""#), "{text}");
    assert!(text.contains("user:trent"), "{text}");
    s.no_partial_files();
}

/// `audit show` of a sealed entry: opened when its key can be used, and else what it is, with no
/// name and no tag of one.
#[tokio::test(flavor = "multi_thread")]
async fn a_sealed_entry_is_shown_opened_or_said_to_be_sealed() {
    let s = Server::start(true).await;
    let e = s.append("mallory");
    let (seq, id) = (e.seq.to_string(), e.record.id.to_string());
    for args in [
        ["audit", "show", seq.as_str()].as_slice(),
        &["audit", "show", "--id", id.as_str()],
    ] {
        let (text, _) = exits(&s.run(args).await, 0);
        assert!(text.contains("bank/send"), "{text}");
        assert!(text.contains("user:mallory"), "{text}");
        assert!(text.contains("record      stored sealed, opened"), "{text}");
    }
    let (kind, why) = (SealingFault::Withdrawn, "its key was withdrawn");
    s.sealer().fail_open(AuditError::Sealing {
        kind,
        detail: "the key was disabled".into(),
    });
    let (text, _) = exits(&s.run(&["audit", "show", &seq]).await, 0);
    assert!(text.contains(&format!("(sealed: {why})")), "{text}");
    assert!(text.contains(&format!("not opened: {why}.")), "{text}");
    assert!(
        !text.contains("mallory") && !text.contains("bank"),
        "{text}"
    );
    for tag in &e.record.agents {
        assert!(!text.contains(tag.0.as_str()), "{text}");
    }
}

/// A copy the server could not finish is no file, and the file it was to replace stays, also the
/// one behind a symbolic link: a key
/// that cannot be had for now, a log with nothing sealed in it, and an answer that ends without
/// its last line, or is no opened copy at all.
#[tokio::test(flavor = "multi_thread")]
async fn a_copy_that_is_not_whole_is_no_file() {
    let s = Server::start(true).await;
    s.append("mallory");
    let kept = |s: &Server| {
        s.no_partial_files();
        let text = std::fs::read_to_string(s.path("copy.jsonl")).unwrap();
        assert_eq!(text, "old");
        assert!(!s.path("none.jsonl").exists());
    };
    std::fs::write(s.path("copy.jsonl"), "old").unwrap();
    std::os::unix::fs::symlink(s.path("copy.jsonl"), s.path("link.jsonl")).unwrap();
    std::os::unix::fs::symlink(s.path("none.jsonl"), s.path("dangling.jsonl")).unwrap();
    for name in ["copy.jsonl", "none.jsonl", "link.jsonl", "dangling.jsonl"] {
        s.sealer().fail_open(unavailable());
        let (_, stderr) = exits(&s.export_to(name).await, 1);
        assert!(stderr.contains("the export was not written"), "{stderr}");
    }
    kept(&s);

    let clear = Server::start(false).await;
    std::fs::write(clear.path("copy.jsonl"), "old").unwrap();
    let (_, stderr) = exits(&clear.export_to("copy.jsonl").await, 1);
    assert!(stderr.contains("this chain has no keys here"), "{stderr}");
    kept(&clear);

    let header = |format: &str| json!({"type": "header", "format": format, "from": 1, "to": 1, "exported_at": "x"});
    let end = json!({"type": "end", "entries": 1, "opened": 0, "unopened": 0});
    for (body, why) in [
        (format!("{}\n", header(OPENED_FORMAT)), "last line"),
        (format!("{}\n{end}\n", header(OPENED_FORMAT)), "and 0 came"),
        (
            format!("{}\n", header(attenuo_audit::EXPORT_FORMAT_V4)),
            "did not answer with an opened copy",
        ),
    ] {
        let url = answers(body);
        let out = s.path("link.jsonl");
        let args = ["audit", "export", "--open", "--out", out.to_str().unwrap()];
        let (_, stderr) = exits(&run_at(&url, &args).await, 1);
        assert!(stderr.contains(why), "{stderr}");
        // On stdout what came is there, and the exit status says that it is not all.
        let (stdout, stderr) = exits(&run_at(&url, &args[..3]).await, 1);
        assert!(stderr.contains(why), "{stderr}");
        assert_eq!(stdout.is_empty(), why.starts_with("did not"), "{stdout}");
        kept(&s);
    }
}

/// `--format json` would collect the copy as an export: it is refused before the server is asked.
#[tokio::test(flavor = "multi_thread")]
async fn an_opened_copy_is_json_lines_only() {
    let args = ["audit", "export", "--open", "--format", "json"];
    let (stdout, stderr) = exits(&run_at("http://127.0.0.1:9", &args).await, 1);
    assert_eq!(stdout, "");
    assert!(stderr.contains("JSON Lines only"), "{stderr}");
}

/// Read `stream` to the end of a request's head.
fn read_head(stream: &mut std::net::TcpStream) {
    let (mut head, mut byte) = (Vec::new(), [0u8; 1]);
    while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap_or(0) == 1 {
        head.push(byte[0]);
    }
}

/// The address of a server that answers each request with `body`, whole.
fn answers(body: String) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            read_head(&mut stream);
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\ncontent-type: application/x-ndjson\r\ncontent-length: {}\r\n\
                 connection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    url
}
