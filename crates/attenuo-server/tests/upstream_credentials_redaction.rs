//! ADR-0030: an upstream's secret is in no log line (every crate, at the most verbose level),
//! no audit record (through the admin API and in the database file itself), no admin answer,
//! no metric and no `Debug` or serialization of the configuration. One test in its own binary,
//! because it installs the process's log subscriber.

mod common;

use std::path::Path;
use std::sync::{Arc, Mutex};

use attenuo_proxy::testing::{spawn_router, FakeMcpServer};
use attenuo_server::Config;
use reqwest::StatusCode;
use serde_json::{json, Value};

const ADMIN: &str = "test-admin-token-0123456789abcdef";
const SECRET: &str = "ghp_REDACT-s3cr3t-0123456789abcdef";
const ENV_SECRET: &str = "sk_REDACT-env-s3cr3t-fedcba98765";

/// A `MakeWriter` that appends every log line to a shared buffer.
#[derive(Clone, Default)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn assert_clean(what: &str, text: &str) {
    for s in [SECRET, ENV_SECRET, "s3cr3t"] {
        assert!(!text.contains(s), "{what} holds the secret:\n{text}");
    }
}

fn secret_file(dir: &Path, text: &str) -> std::path::PathBuf {
    let path = dir.join("github.token");
    std::fs::write(&path, text).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    path
}

#[tokio::test]
async fn the_secret_is_in_no_log_record_admin_answer_or_metric() {
    let logs = LogBuf::default();
    let writer = logs.clone();
    tracing::subscriber::set_global_default(
        tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .finish(),
    )
    .unwrap();

    let dir = tempfile::tempdir().unwrap();
    let github = FakeMcpServer::new(&["read_file", "delete_repo"])
        .with_required_header("authorization", &format!("Bearer {SECRET}"));
    // An upstream that wants another key: the proxy's request is refused there.
    let slack = FakeMcpServer::new(&["read_file"]).with_required_header("x-api-key", "other");
    let github_up = github.spawn().await.unwrap();
    let slack_up = slack.spawn().await.unwrap();
    std::env::set_var("ATTENUO_TEST_REDACTION_SLACK_KEY", ENV_SECRET);
    let token_path = secret_file(dir.path(), &format!("{SECRET}\n"));
    let policy = dir.path().join("policies.cedar");
    std::fs::write(
        &policy,
        "permit(principal, action == Action::\"github/read_file\", resource);\n\
         permit(principal, action == Action::\"slack/read_file\", resource);\n",
    )
    .unwrap();
    let text = format!(
        "[issuer]\nprivate_key_pem_path = {:?}\n\n[audit]\nsqlite_path = {:?}\n\n\
         [policy]\npolicies_path = {policy:?}\n\n\
         [policy.catalog.github.read_file]\nreadonly = true\n\
         [policy.catalog.github.delete_repo]\ndestructive = true\n\
         [policy.catalog.slack.read_file]\nreadonly = true\n\n\
         [admin]\ntoken = {ADMIN:?}\n\n[dev]\nallow_root_mint = true\n\n\
         [[upstreams]]\nname = \"github\"\nurl = {:?}\n\
         [upstreams.credential]\nkind = \"bearer\"\nsecret_path = {token_path:?}\n\n\
         [[upstreams]]\nname = \"slack\"\nurl = {:?}\n\
         [upstreams.credential]\nkind = \"header\"\nheader = \"x-api-key\"\n\
         secret_env = \"ATTENUO_TEST_REDACTION_SLACK_KEY\"\n",
        dir.path().join("keys/issuer.pem"),
        dir.path().join("audit.sqlite"),
        github_up.url("/mcp"),
        slack_up.url("/mcp"),
    );
    let path = dir.path().join("attenuo.toml");
    std::fs::write(&path, &text).unwrap();
    let (mut cfg, _) = Config::load_with_env(&path, std::env::vars_os()).unwrap();
    cfg.apply_env();
    // The configuration says where the secrets are and holds neither.
    assert_clean("Debug of the config", &format!("{cfg:?}"));
    assert_clean(
        "the config serialized",
        &serde_json::to_string(&cfg).unwrap(),
    );
    assert_clean(
        "the section digests",
        &format!("{:?}", cfg.section_digests().unwrap()),
    );

    let (router, state) = attenuo_server::build(&cfg).unwrap();
    let server = spawn_router(router).await.unwrap();
    let client = reqwest::Client::new();
    let resp = client
        .post(server.url("/admin/root-token"))
        .bearer_auth(ADMIN)
        .json(
            &json!({"subject": "user:alice", "issuer": "https://idp.example",
                      "agent": "planner", "capabilities": ["github:*", "slack:*"]}),
        )
        .send()
        .await
        .unwrap();
    let token = resp.json::<Value>().await.unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let rpc = |server_name: &'static str, msg: Value| {
        client
            .post(server.url(&format!("/mcp/{server_name}")))
            .header("accept", "application/json, text/event-stream")
            .bearer_auth(&token)
            .json(&msg)
            .send()
    };
    let call = |id: u64, tool: &str| {
        json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
               "params": {"name": tool, "arguments": {}}})
    };
    let init = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}});
    assert_eq!(rpc("github", init).await.unwrap().status(), StatusCode::OK);
    let list = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"});
    assert_eq!(rpc("github", list).await.unwrap().status(), StatusCode::OK);
    let v: Value = rpc("github", call(3, "read_file"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(v["result"].is_object(), "{v}");
    let v: Value = rpc("github", call(4, "delete_repo"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v["error"]["code"], -32003, "{v}");
    // Refused by the upstream: the proxy relays a failure, naming nothing of the request.
    let resp = rpc("slack", call(5, "read_file")).await.unwrap();
    assert_ne!(resp.status(), StatusCode::OK);
    assert_clean("the answer to a refused call", &resp.text().await.unwrap());
    assert_eq!(slack.recorded_requests().len(), 1);

    // The audit log through the admin API: the allowed calls name the kind only.
    let audit: Value = client
        .get(server.url("/admin/audit"))
        .bearer_auth(ADMIN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let audit_text = audit.to_string();
    assert_clean("GET /admin/audit", &audit_text);
    let decisions: Vec<&Value> = audit["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| &e["record"])
        .filter(|r| r["kind"] == "decision")
        .collect();
    let kinds: Vec<(&str, &str, Option<&str>)> = decisions
        .iter()
        .map(|r| {
            (
                r["server"].as_str().unwrap(),
                r["decision"].as_str().unwrap(),
                r["upstream_credential"].as_str(),
            )
        })
        .collect();
    assert_eq!(
        kinds,
        [
            ("github", "allow", Some("bearer")),
            ("github", "deny", None),
            ("slack", "allow", Some("header")),
        ],
        "{audit_text}"
    );
    for r in &decisions {
        let id = r["id"].as_str().unwrap();
        let one = client
            .get(server.url(&format!("/admin/audit/records/{id}")))
            .bearer_auth(ADMIN)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_clean("GET /admin/audit/records/{id}", &one);
    }
    for path in [
        "/admin/whoami",
        "/admin/audit/verify",
        "/readyz",
        "/healthz",
    ] {
        let text = client
            .get(server.url(path))
            .bearer_auth(ADMIN)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_clean(path, &text);
    }
    assert_clean("the metrics", &state.metrics.render());

    // The database file itself, and its write-ahead log.
    for name in ["audit.sqlite", "audit.sqlite-wal"] {
        if let Ok(bytes) = std::fs::read(dir.path().join(name)) {
            assert_clean(name, &String::from_utf8_lossy(&bytes));
        }
    }

    let logged = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(logged.contains("request authorized"), "{logged}");
    assert_clean("the logs", &logged);
}
