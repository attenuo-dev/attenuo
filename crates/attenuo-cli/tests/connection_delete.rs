//! `attenuo connection delete`: what it sends to `POST /admin/connections/delete`, what it prints of
//! the answer, and that a refusal exits 1. The answers are those of a small server on loopback, and
//! the last one is that of an attenuo server without `[connect]`.

mod common;

use std::process::Output;
use std::sync::{Arc, Mutex};

use attenuo_proxy::testing::spawn_router;
use attenuo_server::Config;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse as _;
use axum::routing::post;
use axum::{Json, Router};
use serde_json::{json, Value};

use common::attenuo;

const ADMIN: &str = "connections-test-admin";
const ISSUER: &str = "https://idp.example";

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).to_string()
}

async fn delete(url: &str, more: &[&str]) -> Output {
    let mut cmd = attenuo();
    cmd.args(["--server", url, "connection", "delete"])
        .args(["--issuer", ISSUER, "--user-key", "u1"])
        .args(more)
        .env("ATTENUO_ADMIN_TOKEN", ADMIN);
    tokio::task::spawn_blocking(move || cmd.output().unwrap())
        .await
        .unwrap()
}

/// The answer to give, and the bearer and the body of each request.
#[derive(Default)]
struct Fake {
    answer: Mutex<(u16, Value)>,
    got: Mutex<Vec<(String, Value)>>,
}

async fn answer(
    State(fake): State<Arc<Fake>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> axum::response::Response {
    let bearer = headers["authorization"].to_str().unwrap().to_owned();
    fake.got.lock().unwrap().push((bearer, body));
    let (status, body) = fake.answer.lock().unwrap().clone();
    (StatusCode::from_u16(status).unwrap(), Json(body)).into_response()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_delete_names_the_user_and_prints_what_ended() {
    let fake = Arc::new(Fake::default());
    let app = Router::new()
        .route("/admin/connections/delete", post(answer))
        .with_state(fake.clone());
    let server = spawn_router(app).await.unwrap();
    let url = server.url("");
    let good = json!({
        "issuer": ISSUER, "issuer_in_force": true, "user_key": "u1", "page_sessions_ended": 1, "deleted": 1,
        "connections": [{"id": "c1", "provider": "github", "tool_is_asked": true}],
        "reason": "left", "audit_id": "A9",
    });
    *fake.answer.lock().unwrap() = (200, good.clone());
    let out = delete(&url, &["--reason", "left"]).await;
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(
        text(&out.stdout),
        "user      u1\nissuer    https://idp.example\nsessions  1 page session(s) ended\n\
         deleted   1 connection(s)\n  c1  github: the tool is asked to end the login\n\
         reason    left\naudit     A9\n"
    );
    // `--json` prints the answer as it is, and without `--reason` the server says why.
    let out = delete(&url, &["--json"]).await;
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let printed: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(printed, good);
    let bearer = format!("Bearer {ADMIN}");
    assert_eq!(
        *fake.got.lock().unwrap(),
        [
            (
                bearer.clone(),
                json!({"issuer": ISSUER, "user_key": "u1", "reason": "left"})
            ),
            (bearer, json!({"issuer": ISSUER, "user_key": "u1"})),
        ]
    );

    // No provider of the settings has the issuer: that is said, and it is no success when nothing
    // was deleted. A row can be there from before.
    for (deleted, status) in [(0, 2), (1, 0)] {
        let mut answer = good.clone();
        answer["issuer_in_force"] = json!(false);
        answer["deleted"] = json!(deleted);
        *fake.answer.lock().unwrap() = (200, answer.clone());
        let out = delete(&url, &[]).await;
        assert_eq!(out.status.code(), Some(status));
        assert!(text(&out.stdout).contains("entry of the server has this issuer"));
        assert_eq!(text(&out.stderr).contains("check --issuer"), deleted == 0);
        let out = delete(&url, &["--json"]).await;
        assert_eq!(out.status.code(), Some(status));
        let printed: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(printed, answer);
        assert_eq!(text(&out.stderr).contains("check --issuer"), deleted == 0);
    }

    // Not all have gone: the server's detail and what went are on stderr, and nothing on stdout.
    *fake.answer.lock().unwrap() = (
        503,
        json!({
            "error": "temporarily_unavailable", "code": "encryption_key_unavailable",
            "detail": "the connections could not all be deleted",
            "connections": {
                "deleted": 1, "left": 2, "audit_id": "A10",
                "gone": [{"id": "c1", "provider": "github", "tool_is_asked": true}],
            },
        }),
    );
    let out = delete(&url, &[]).await;
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(text(&out.stdout), "");
    let said = text(&out.stderr);
    assert!(said.contains("could not all be deleted"), "{said}");
    assert!(
        said.contains("deleted   1 connection(s)\n  c1  github"),
        "{said}"
    );
    assert!(said.contains("left      2 connection(s)"), "{said}");
    assert!(said.contains("audit     A10"), "{said}");
    let out = delete(&url, &["--json"]).await;
    assert_eq!(out.status.code(), Some(1));
    let printed: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(printed["connections"]["gone"][0]["id"], "c1");
}

/// The server can take longer than for other calls, whose limit is 30 seconds.
#[tokio::test(flavor = "multi_thread")]
async fn a_delete_waits_longer_than_other_calls() {
    let app = Router::new().route(
        "/admin/connections/delete",
        post(|| async {
            tokio::time::sleep(std::time::Duration::from_secs(33)).await;
            Json(json!({ "deleted": 0, "connections": [] }))
        }),
    );
    let server = spawn_router(app).await.unwrap();
    let out = delete(&server.url(""), &[]).await;
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
}

/// A server without `[connect]` has no connection of anyone.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_without_connect_pages_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.audit.sqlite_path = dir.path().join("audit.sqlite").display().to_string();
    cfg.admin.token = Some(ADMIN.into());
    let (router, _state) = attenuo_server::build(&cfg).unwrap();
    let server = spawn_router(router).await.unwrap();
    let out = delete(&server.url(""), &[]).await;
    assert_eq!(out.status.code(), Some(1));
    let said = text(&out.stderr);
    assert!(said.contains("[connect]"), "{said}");
}
