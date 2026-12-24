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
        let verify = ["audit", "verify", "--file", file.to_str().unwrap()];
        let (_, stderr) = exits(&s.run(&verify).await, 1);
        assert!(
            stderr.contains("is an opened copy of an audit log"),
            "{stderr}"
        );
    }
    s.no_partial_files();
}

/// An entry that could not be opened makes the exit status 1, and a line says how many there
/// were; the copy is kept.
#[tokio::test(flavor = "multi_thread")]
async fn a_copy_with_an_entry_that_was_not_opened_exits_1() {
    let s = Server::start(true).await;
    s.append("mallory");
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

/// A copy the server could not finish is no file, and the file it was to replace stays: a key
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
    for name in ["copy.jsonl", "none.jsonl"] {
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
        let out = s.path("copy.jsonl");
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

/// The address of a server that answers each request with `body`, whole.
fn answers(body: String) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let (mut head, mut byte) = (Vec::new(), [0u8; 1]);
            while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap_or(0) == 1 {
                head.push(byte[0]);
            }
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
