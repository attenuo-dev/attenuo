//! `attenuo encryption export-keys` against a running server whose store has key rows, and
//! against one that answers something else: the file is the server's bundle, for its owner
//! only, and is never written over another file nor from an answer that is not the bundle
//! asked for.

mod common;

use std::path::Path;
use std::process::Output;
use std::sync::Arc;

use attenuo_audit::{KeyBundle, KeyRow, KeyRowPurpose, KeyRowState};
use attenuo_core::TenantId;
use attenuo_proxy::testing::{spawn_router, Spawned};
use attenuo_server::{AppState, Config};
use axum::routing::get;
use axum::Router;
use common::attenuo;
use serde_json::{json, Value};
use time::OffsetDateTime;

const ADMIN: &str = "export-keys-test-admin";

/// A row as a store takes it. No key is behind `wrapped`: the command unwraps none.
fn row(id: &str, purpose: KeyRowPurpose) -> KeyRow {
    KeyRow {
        id: id.into(),
        purpose,
        kek_backend: "file".into(),
        kek_ref: "/etc/attenuo/kek".into(),
        kek_version: 1,
        wrapped: vec![7; 60],
        commitment: "ab".repeat(32),
        state: KeyRowState::Active,
        claimed_by: None,
        claimed_epoch: None,
        created_at: OffsetDateTime::UNIX_EPOCH,
        retired_at: None,
    }
}

async fn start(dir: &Path) -> (Spawned, Arc<AppState>) {
    let mut cfg = Config::default();
    cfg.audit.sqlite_path = dir.join("a.db").to_string_lossy().into_owned();
    cfg.admin.token = Some(ADMIN.into());
    let (router, state) = attenuo_server::build(&cfg).unwrap();
    (spawn_router(router).await.unwrap(), state)
}

/// The command run off the async runtime (the server runs on it).
async fn export(server: &Spawned, out: &Path, extra: &[&str]) -> Output {
    let mut c = attenuo();
    c.env("ATTENUO_ADMIN_TOKEN", ADMIN)
        .args(["--server", &server.url("")])
        .args(["encryption", "export-keys", "--out"])
        .arg(out)
        .args(extra);
    tokio::task::spawn_blocking(move || c.output().unwrap())
        .await
        .unwrap()
}

#[track_caller]
fn refused(out: &Output, want: &str) {
    let e = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(e.contains(want), "{e}");
}

/// The names in `dir` that this command could have left.
fn left(dir: &Path) -> Vec<String> {
    let names = std::fs::read_dir(dir).unwrap();
    let names = names.map(|e| e.unwrap().file_name().into_string().unwrap());
    let mut names: Vec<_> = names.filter(|n| n.contains("keys")).collect();
    names.sort();
    names
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_file_is_the_servers_bundle_and_never_replaces_another() {
    let dir = tempfile::tempdir().unwrap();
    let (server, state) = start(dir.path()).await;
    let out = dir.path().join("keys.json");

    // A log without keys has no bundle, and there is no file then.
    refused(&export(&server, &out, &[]).await, "no_encryption_keys");
    assert_eq!(left(dir.path()), [""; 0]);

    let default = TenantId::default_tenant();
    let rows = [
        row("d1", KeyRowPurpose::Dek),
        row("i1", KeyRowPurpose::Index),
    ];
    for r in &rows {
        assert!(state.unscoped_leases().insert_key_row(&default, r).unwrap());
    }
    let done = export(&server, &out, &[]).await;
    assert_eq!(done.status.code(), Some(0), "{done:?}");
    let said = String::from_utf8(done.stdout).unwrap();
    assert!(
        said.starts_with("wrote 2 wrapped keys of `default` to "),
        "{said}"
    );
    let text = std::fs::read_to_string(&out).unwrap();
    let bundle = KeyBundle::parse(&text).unwrap();
    assert_eq!((bundle.tenant(), bundle.keys()), (&default, &rows[..]));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&out).unwrap().permissions().mode();
        assert_eq!(mode & 0o7777, 0o600);
    }

    // Over that file, or over any other thing with the name, never.
    refused(&export(&server, &out, &[]).await, "refusing to overwrite");
    assert_eq!(std::fs::read_to_string(&out).unwrap(), text);
    #[cfg(unix)]
    {
        let link = dir.path().join("keys-link.json");
        std::os::unix::fs::symlink(dir.path().join("nowhere"), &link).unwrap();
        refused(&export(&server, &link, &[]).await, "refusing to overwrite");
        std::fs::remove_file(link).unwrap();
    }
    assert_eq!(left(dir.path()), ["keys.json"]);

    let second = dir.path().join("keys-2.json");
    let done = export(&server, &second, &["--json"]).await;
    let v: Value = serde_json::from_slice(&done.stdout).unwrap();
    assert_eq!(
        (&v["path"], &v["tenant"], &v["keys"]),
        (&json!(second), &json!("default"), &json!(2)),
        "{v}"
    );
    assert!(v["exported_at"].is_string(), "{v}");
}

/// `--tenant` asks the tenant's own route, and what is not the bundle of the tenant asked for
/// is not written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_the_bundle_that_was_asked_for_is_written() {
    let dir = tempfile::tempdir().unwrap();
    let acme = TenantId::parse("acme").unwrap();
    let rows = vec![row("d1", KeyRowPurpose::Dek)];
    let bundle = KeyBundle::new(acme, OffsetDateTime::UNIX_EPOCH, rows).unwrap();
    let text = bundle.to_json().unwrap();
    let (of_acme, more) = (text.clone(), text.replacen('{', "{\"note\":1,", 1));
    let answers = Router::new()
        .route("/t/acme/admin/encryption/keys", get(|| async { of_acme }))
        .route("/t/globex/admin/encryption/keys", get(|| async { more }));
    let answers = answers.route(
        "/admin/encryption/keys",
        get({
            let text = text.clone();
            || async { text }
        }),
    );
    let server = spawn_router(answers).await.unwrap();

    let out = dir.path().join("keys.json");
    let done = export(&server, &out, &[]).await;
    refused(&done, "the keys of `acme`, not of `default`");
    let done = export(&server, &out, &["--tenant", "globex"]).await;
    refused(&done, "not a key bundle");
    assert_eq!(left(dir.path()), [""; 0]);
    let done = export(&server, &out, &["--tenant", "acme"]).await;
    assert_eq!(done.status.code(), Some(0), "{done:?}");
    assert_eq!(std::fs::read_to_string(&out).unwrap(), text);
}
