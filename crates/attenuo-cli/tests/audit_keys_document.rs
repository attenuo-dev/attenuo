//! `attenuo audit verify --jwks` with a saved `/.well-known/attenuo-audit-keys.json`: the export
//! of a log verifies whose older checkpoints are signed by a key that is trusted for the audit
//! log only (`[issuer] previous_audit_key_paths`), and `attenuo token inspect --verify` refuses a
//! token of that key. A saved JWKS, which has no such key, does not verify the export.

mod common;

use std::path::Path;
use std::process::{Command, Output};
use std::sync::Arc;

use attenuo_proxy::testing::{spawn_router, Spawned};
use attenuo_server::{AppState, Config};
use serde_json::{json, Value};

use common::attenuo;

const ADMIN: &str = "audit-keys-document-test-admin";

/// A server whose issuer key is the file `signing`, made when it is not there.
async fn start(dir: &Path, signing: &str, audit_only: &[&str]) -> (Spawned, Arc<AppState>) {
    let mut cfg = Config::from_toml("[dev]\nallow_root_mint = true\n").unwrap();
    cfg.audit.sqlite_path = dir.join("audit.sqlite").to_string_lossy().into_owned();
    cfg.admin.token = Some(ADMIN.into());
    cfg.issuer.private_key_pem_path = Some(dir.join(signing));
    cfg.issuer.previous_audit_key_paths = audit_only.iter().map(|f| dir.join(f)).collect();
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

/// The output of `cmd` and its exit code.
async fn run(mut cmd: Command) -> (Option<i32>, String) {
    let out: Output = tokio::task::spawn_blocking(move || cmd.output().unwrap())
        .await
        .unwrap();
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
    for (token, ok) in [(&new, true), (&old, false)] {
        let (code, text) = run(cli(&url, &["token", "inspect", "--verify", token])).await;
        assert_eq!(code == Some(0), ok, "{text}");
        assert!(ok || text.contains(&by_k1.kid), "{text}");
    }
}
