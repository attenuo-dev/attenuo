//! `/.well-known/attenuo-audit-keys.json` and the CLI. A log whose older checkpoints are signed
//! by a key that is trusted for the audit log only (`[issuer] previous_audit_key_paths`)
//! verifies live, offline with the saved document and with the keys the CLI fetches, and is
//! pruned; a saved JWKS, which has no such key, does not verify it, and `attenuo token inspect
//! --verify` refuses a token of that key. Against servers that answer the document badly: the
//! JWKS is taken on a `404` only, and `authorities` verify nothing.
//! The tenant's path is in `tests/tenancy`.

// Configs are built field by field from `Config::default()`, as in the server tests.
#![allow(clippy::field_reassign_with_default)]

// The audit crate's record builders, under another name than this crate's `common`.
#[path = "../../attenuo-audit/tests/common/mod.rs"]
mod audit_common;

mod common;

use std::path::Path;
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};

use attenuo_proxy::testing::{spawn_router, Spawned};
use attenuo_server::config::{PruneMode, SinkKind, SinkSection};
use attenuo_server::{AppState, Config};
use axum::http::{header, HeaderMap, StatusCode, Uri};
use axum::response::IntoResponse as _;
use serde_json::{json, Value};
use time::{Duration, OffsetDateTime};

use common::attenuo;

const ADMIN: &str = "audit-keys-document-test-admin";

/// A server whose issuer key is the file `signing`, made when it is not there.
async fn start(dir: &Path, signing: &str, audit_only: &[&str]) -> (Spawned, Arc<AppState>) {
    let mut cfg = Config::from_toml("[dev]\nallow_root_mint = true\n").unwrap();
    cfg.audit.sqlite_path = dir.join("audit.sqlite").to_string_lossy().into_owned();
    cfg.admin.token = Some(ADMIN.into());
    cfg.issuer.private_key_pem_path = Some(dir.join(signing));
    cfg.issuer.previous_audit_key_paths = audit_only.iter().map(|f| dir.join(f)).collect();
    cfg.audit.checkpoint_every = 10;
    cfg.audit.retention.prune = PruneMode::Manual;
    // A prune needs its anchor to leave the host.
    let mut sink = SinkSection::new(SinkKind::File);
    sink.path = Some(dir.join("shipped.jsonl"));
    sink.initial_backoff_ms = 5;
    cfg.audit.sink = Some(sink);
    let (router, state) = attenuo_server::build(&cfg).unwrap();
    (spawn_router(router).await.unwrap(), state)
}

async fn mint(server: &Spawned) -> String {
    let body = json!({"subject": "alice", "issuer": "https://idp.test", "agent": "planner",
        "capabilities": [{"server": "github", "tool": "*"}]});
    let client = attenuo_tls::http_client_builder(attenuo_tls::Peer::Other)
        .build()
        .unwrap();
    let sent = client.post(server.url("/admin/root-token")).json(&body);
    let answer = sent.bearer_auth(ADMIN).send().await.unwrap();
    let v: Value = answer.json().await.unwrap();
    let token = v["access_token"].as_str();
    token.unwrap_or_else(|| panic!("{v}")).to_owned()
}

fn cli(server: &str, args: &[&str]) -> Command {
    let mut c = attenuo();
    c.env("ATTENUO_ADMIN_TOKEN", ADMIN);
    c.args(["--server", server]).args(args);
    c
}

async fn output(mut cmd: Command) -> Output {
    tokio::task::spawn_blocking(move || cmd.output().unwrap())
        .await
        .unwrap()
}

/// The output of `cmd` and its exit code.
async fn run(cmd: Command) -> (Option<i32>, String) {
    let out = output(cmd).await;
    let text = [out.stdout, out.stderr].concat();
    (
        out.status.code(),
        String::from_utf8_lossy(&text).into_owned(),
    )
}

#[tokio::test]
async fn an_export_verifies_with_the_saved_document_and_not_with_the_jwks() {
    let dir = tempfile::tempdir().unwrap();
    let (server, state) = start(dir.path(), "k1.pem", &[]).await;
    let old = mint(&server).await;
    state.unscoped_audit().settle_checkpoints().unwrap();
    let sign = |s: &AppState| {
        let now = time::OffsetDateTime::now_utc();
        s.unscoped_audit().checkpoint_if_new(now).unwrap()
    };
    let by_k1 = sign(&state).expect("a checkpoint of the first key");
    drop(server);
    let released = state.released();
    drop(state);
    tokio::time::timeout(std::time::Duration::from_secs(10), released)
        .await
        .expect("the server let go of its state");

    let (server, state) = start(dir.path(), "k2.pem", &["k1.pem"]).await;
    let new = mint(&server).await;
    let by_k2 = sign(&state).expect("a checkpoint of the second key");
    assert_ne!(by_k1.kid, by_k2.kid);
    let url = server.url("");
    let export = dir.path().join("export.jsonl");
    let export = export.to_str().unwrap();
    let (code, text) = run(cli(&url, &["audit", "export", "--out", export])).await;
    assert_eq!(code, Some(0), "{text}");
    for (path, code) in [
        ("/.well-known/attenuo-audit-keys.json", 0),
        ("/.well-known/jwks.json", 2),
    ] {
        let body = attenuo_tls::http_client_builder(attenuo_tls::Peer::Other)
            .build()
            .unwrap()
            .get(server.url(path))
            .send()
            .await
            .unwrap()
            .bytes()
            .await;
        let saved = dir.path().join("saved.json");
        std::fs::write(&saved, body.unwrap()).unwrap();
        let saved = saved.to_str().unwrap();
        // No server is asked: this one is not there.
        let verify = ["audit", "verify", "--file", export, "--jwks", saved];
        let (got, text) = run(cli("http://127.0.0.1:1", &verify)).await;
        assert_eq!(got, Some(code), "{path}: {text}");
        assert_eq!(text.contains(&by_k1.kid), code != 0, "{path}: {text}");
    }
    // The keys twice: a reader that takes the last ones finds nothing wrong.
    let body = attenuo_tls::http_client_builder(attenuo_tls::Peer::Other)
        .build()
        .unwrap()
        .get(server.url(DOCUMENT))
        .send()
        .await
        .unwrap();
    let twice = body
        .text()
        .await
        .unwrap()
        .replacen('{', r#"{"keys":[],"#, 1);
    let saved = dir.path().join("twice.json");
    std::fs::write(&saved, twice).unwrap();
    let verify = ["audit", "verify", "--file", export, "--jwks"];
    let verify = [&verify[..], &[saved.to_str().unwrap()]].concat();
    let (got, text) = run(cli("http://127.0.0.1:1", &verify)).await;
    assert_eq!(got, Some(1), "{text}");
    assert!(text.contains("duplicate member"), "{text}");
    for (token, ok) in [(&new, true), (&old, false)] {
        let (code, text) = run(cli(&url, &["token", "inspect", "--verify", token])).await;
        assert_eq!(code == Some(0), ok, "{text}");
        assert!(ok || text.contains(&by_k1.kid), "{text}");
    }
}

/// Stop `server` and wait until it has let go of its files.
async fn stop(server: Spawned, state: Arc<AppState>) {
    drop(server);
    let released = state.released();
    drop(state);
    tokio::time::timeout(std::time::Duration::from_secs(10), released)
        .await
        .expect("the server let go of its state");
}

/// `n` records from long enough ago to be pruned.
fn fill(state: &AppState, n: usize) {
    for i in 0..n {
        let mut r = audit_common::record(i);
        r.at = OffsetDateTime::now_utc() - Duration::days(200);
        state.unscoped_audit().append(r).unwrap();
    }
    state.unscoped_audit().settle_checkpoints().unwrap();
}

#[tokio::test]
async fn a_key_of_the_audit_list_counts_with_the_keys_the_cli_fetches() {
    let dir = tempfile::tempdir().unwrap();
    let (server, state) = start(dir.path(), "k1.pem", &[]).await;
    fill(&state, 25);
    stop(server, state).await;
    let (server, state) = start(dir.path(), "k2.pem", &["k1.pem"]).await;
    fill(&state, 15);
    let url = server.url("");
    let (code, text) = run(cli(&url, &["audit", "verify"])).await;
    assert_eq!(code, Some(0), "{text}");
    let export = dir.path().join("export.jsonl");
    let export = export.to_str().unwrap();
    let (code, text) = run(cli(&url, &["audit", "export", "--out", export])).await;
    assert_eq!(code, Some(0), "{text}");
    let (code, text) = run(cli(&url, &["audit", "verify", "--file", export])).await;
    assert_eq!(code, Some(0), "{text}");
    // The prune waits for the sink to have the checkpoints.
    let head = state.unscoped_audit().head().unwrap().unwrap().seq;
    let end = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while state.checkpoint_sink.as_ref().unwrap().delivered_through() < Some(head / 10 * 10) {
        assert!(std::time::Instant::now() < end, "the sink did not deliver");
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    // The archive is signed by the first key alone.
    let archive = dir.path().join("archive.jsonl");
    let archive = archive.to_str().unwrap();
    let prune = ["audit", "prune", "--through", "20", "--archive", archive];
    let (code, text) = run(cli(&url, &prune)).await;
    assert_eq!(code, Some(0), "{text}");
    assert!(std::path::Path::new(archive).exists(), "{text}");
    drop(state);
}

/// How the made-up server answers one path.
#[derive(Clone)]
enum Answer {
    /// Status and body, as `application/json`.
    Is(u16, String),
    /// `302` to this URL.
    To(String),
    /// The connection ends before an answer.
    Broken,
}

/// A server that answers each path as told (`404` with no body for the rest) and keeps the
/// paths it was asked for, and those of them that came with an `Authorization` header.
struct Fake {
    server: Spawned,
    answers: Arc<Mutex<Vec<(String, Answer)>>>,
    asked: Arc<Mutex<Vec<String>>>,
    authorized: Arc<Mutex<Vec<String>>>,
}

impl Fake {
    async fn start() -> Self {
        let answers: Arc<Mutex<Vec<(String, Answer)>>> = Arc::default();
        let asked: Arc<Mutex<Vec<String>>> = Arc::default();
        let authorized: Arc<Mutex<Vec<String>>> = Arc::default();
        let (to_give, to_note) = (answers.clone(), asked.clone());
        let to_name = authorized.clone();
        let router = axum::Router::new().fallback(move |uri: Uri, sent: HeaderMap| async move {
            to_note.lock().unwrap().push(uri.path().to_owned());
            if sent.contains_key(header::AUTHORIZATION) {
                to_name.lock().unwrap().push(uri.path().to_owned());
            }
            let found = to_give
                .lock()
                .unwrap()
                .iter()
                .find_map(|(p, a)| (p == uri.path()).then(|| a.clone()));
            match found {
                None => StatusCode::NOT_FOUND.into_response(),
                Some(Answer::Is(status, body)) => (
                    StatusCode::from_u16(status).unwrap(),
                    [(header::CONTENT_TYPE, "application/json")],
                    body,
                )
                    .into_response(),
                Some(Answer::To(url)) => {
                    (StatusCode::FOUND, [(header::LOCATION, url)]).into_response()
                }
                // The handler's task ends without an answer.
                Some(Answer::Broken) => panic!("no answer"),
            }
        });
        Self {
            server: spawn_router(router).await.unwrap(),
            answers,
            asked,
            authorized,
        }
    }

    fn answer(&self, answers: &[(&str, Answer)]) {
        *self.answers.lock().unwrap() = answers
            .iter()
            .map(|(p, a)| ((*p).to_owned(), a.clone()))
            .collect();
        self.asked.lock().unwrap().clear();
        self.authorized.lock().unwrap().clear();
    }

    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }

    fn authorized(&self) -> Vec<String> {
        self.authorized.lock().unwrap().clone()
    }
}

const DOCUMENT: &str = "/.well-known/attenuo-audit-keys.json";
const JWKS: &str = "/.well-known/jwks.json";
/// How the line about taking the JWKS begins.
const SAYS_JWKS: &str = "the server answers 404 for";

#[tokio::test]
async fn the_jwks_is_taken_on_a_404_only() {
    let dir = tempfile::tempdir().unwrap();
    let (server, state) = start(dir.path(), "k1.pem", &[]).await;
    fill(&state, 10);
    let export = dir.path().join("export.jsonl");
    let export = export.to_str().unwrap();
    let url = server.url("");
    let (code, text) = run(cli(&url, &["audit", "export", "--out", export])).await;
    assert_eq!(code, Some(0), "{text}");
    let body = |path: &str| {
        let url = server.url(path);
        async move {
            attenuo_tls::http_client_builder(attenuo_tls::Peer::Other)
                .build()
                .unwrap()
                .get(url)
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap()
        }
    };
    let (document, jwks) = (body(DOCUMENT).await, body(JWKS).await);
    let parsed: Value = serde_json::from_str(&document).unwrap();
    let keys = parsed["keys"].clone();
    // A document whose keys are another server's, with the signer among its authorities.
    let other = tempfile::tempdir().unwrap();
    let (second, second_state) = start(other.path(), "k2.pem", &[]).await;
    let strangers: Value = attenuo_tls::http_client_builder(attenuo_tls::Peer::Other)
        .build()
        .unwrap()
        .get(second.url(DOCUMENT))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let authority_only = json!({"format": "attenuo-audit-keys-v1",
        "keys": strangers["keys"], "authorities": keys})
    .to_string();

    let fake = Fake::start().await;
    let fake_url = fake.server.url("");
    let verify = ["audit", "verify", "--file", export];
    let ok = |b: &str| Answer::Is(200, b.to_owned());

    fake.answer(&[(DOCUMENT, ok(&document))]);
    let (code, text) = run(cli(&fake_url, &verify)).await;
    assert_eq!(code, Some(0), "{text}");
    assert_eq!(fake.asked(), [DOCUMENT]);
    // The document is public: the admin token, which the CLI has, is not sent with it.
    assert_eq!(fake.authorized(), Vec::<String>::new());
    assert!(!text.contains(SAYS_JWKS), "{text}");

    // A server from before the document. The line about it is on stderr only.
    fake.answer(&[(JWKS, ok(&jwks))]);
    let out = output(cli(&fake_url, &verify)).await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
    assert_eq!(fake.asked(), [DOCUMENT, JWKS]);
    assert_eq!(fake.authorized(), Vec::<String>::new());
    let line = format!(
        "{SAYS_JWKS} {DOCUMENT}; using its JWKS, which has no key that is for the audit \
         log only"
    );
    assert_eq!(stderr.lines().filter(|l| *l == line).count(), 1, "{stderr}");
    assert!(!stdout.contains(SAYS_JWKS), "{stdout}");

    fake.answer(&[(DOCUMENT, ok(&authority_only)), (JWKS, ok(&jwks))]);
    let (code, text) = run(cli(&fake_url, &verify)).await;
    assert_eq!(code, Some(2), "{text}");
    assert_eq!(fake.asked(), [DOCUMENT]);

    // Another server that has the document: a redirect to it is not followed.
    let elsewhere = Fake::start().await;
    elsewhere.answer(&[(DOCUMENT, ok(&document))]);
    let not_leader = r#"{"error":"not_leader","detail":"this node is a standby"}"#;
    let bad = [
        ("503", Answer::Is(503, not_leader.into()), "not_leader"),
        ("500", Answer::Is(500, String::new()), "500"),
        ("401", Answer::Is(401, String::new()), "401"),
        ("403", Answer::Is(403, String::new()), "403"),
        ("410", Answer::Is(410, String::new()), "410"),
        (
            "a member twice",
            ok(&document.replacen('{', r#"{"keys":[],"#, 1)),
            "cannot be read",
        ),
        (
            "202",
            Answer::Is(202, document.clone()),
            "answered 202 Accepted",
        ),
        ("cut body", ok(&document[..40]), "cannot be read"),
        ("not JSON", ok("<html></html>"), "cannot be read"),
        (
            "another format",
            ok(&document.replace("attenuo-audit-keys-v1", "attenuo-audit-keys-v2")),
            "does not have the format",
        ),
        ("no format", ok(&jwks), "does not have the format"),
        (
            "no keys",
            ok(r#"{"format":"attenuo-audit-keys-v1"}"#),
            "missing `keys` array",
        ),
        (
            "redirect",
            Answer::To(elsewhere.server.url(DOCUMENT)),
            "does not follow redirects",
        ),
        ("no answer", Answer::Broken, "could not reach the server"),
    ];
    for (case, answer, says) in bad {
        fake.answer(&[(DOCUMENT, answer), (JWKS, ok(&jwks))]);
        let (code, text) = run(cli(&fake_url, &verify)).await;
        assert_eq!(code, Some(1), "{case}: {text}");
        assert!(text.contains(says), "{case}: {text}");
        assert!(text.contains("pass --jwks <file>"), "{case}: {text}");
        assert_eq!(fake.asked(), [DOCUMENT], "{case}");
    }
    assert_eq!(elsewhere.asked(), Vec::<String>::new());

    // The JWKS of an older server is held to the same rules.
    let twice = jwks.replacen('{', r#"{"keys":[],"#, 1);
    let bad = [
        (Answer::Is(203, jwks.clone()), "answered 203"),
        (ok(&twice), "duplicate member"),
    ];
    for (answer, says) in bad {
        fake.answer(&[(JWKS, answer)]);
        let (code, text) = run(cli(&fake_url, &verify)).await;
        assert_eq!(code, Some(1), "{text}");
        assert!(text.contains(says), "{text}");
        assert_eq!(fake.asked(), [DOCUMENT, JWKS], "{text}");
    }

    // A tenant's chain is asked about below its own path, with the same rule.
    let tenant = ["audit", "verify", "--file", export, "--tenant", "acme"];
    let (documents, sets) = (format!("/t/acme{DOCUMENT}"), format!("/t/acme{JWKS}"));
    fake.answer(&[(&sets, ok(&jwks))]);
    let (_, text) = run(cli(&fake_url, &tenant)).await;
    assert_eq!(fake.asked(), [documents.clone(), sets.clone()], "{text}");
    assert_eq!(fake.authorized(), Vec::<String>::new());
    fake.answer(&[
        (&documents, Answer::Is(503, not_leader.into())),
        (&sets, ok(&jwks)),
    ]);
    let (code, text) = run(cli(&fake_url, &tenant)).await;
    assert_eq!(code, Some(1), "{text}");
    assert_eq!(fake.asked(), std::slice::from_ref(&documents), "{text}");
    // The platform chain has its own route and no second one.
    fake.answer(&[(JWKS, ok(&jwks))]);
    let platform = ["audit", "verify", "--file", export, "--platform"];
    let (code, text) = run(cli(&fake_url, &platform)).await;
    assert_eq!(code, Some(1), "{text}");
    assert_eq!(fake.asked(), ["/admin/platform/audit/keys"], "{text}");
    // The admin route does get the token, which shows that the stand-in notes it.
    assert_eq!(fake.authorized(), fake.asked(), "{text}");
    fake.answer(&[("/admin/platform/audit/keys", Answer::Is(202, jwks.clone()))]);
    let (code, text) = run(cli(&fake_url, &platform)).await;
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("answered 202 Accepted"), "{text}");
    drop((state, second_state));
}
