//! ADR-0030: `[upstreams.credential]` on a server built from its TOML file. The secret comes
//! from a file or an environment variable, the proxy adds it to the calls the policy allows,
//! the agent's token never reaches the upstream, and a secret that cannot be used stops the
//! server with a message that does not hold it. The redaction checks (logs, audit, admin,
//! metrics) are in `upstream_credentials_redaction.rs`.

mod common;

use std::path::Path;

use attenuo_proxy::testing::{spawn_router, FakeMcpServer, RecordedRequest, Spawned};
use attenuo_server::Config;
use reqwest::StatusCode;
use serde_json::{json, Value};

const ADMIN: &str = "test-admin-token-0123456789abcdef";
const SECRET: &str = "ghp_FILE-s3cr3t-0123456789abcdef";
const ENV_SECRET: &str = "sk_ENV-s3cr3t-fedcba9876543210";

/// Write `text` to `name` in `dir` with mode 0600 (Unix).
fn secret_file(dir: &Path, name: &str, text: &str) -> std::path::PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, text).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    path
}

/// The server's TOML: one policy that allows `read_file` only, the catalog, the admin token
/// and the dev root mint, and `upstreams` as given.
fn config_text(dir: &Path, upstreams: &str) -> String {
    let policy = dir.join("policies.cedar");
    std::fs::write(
        &policy,
        "permit(principal, action == Action::\"github/read_file\", resource);\n\
         permit(principal, action == Action::\"slack/read_file\", resource);\n",
    )
    .unwrap();
    format!(
        "[issuer]\nprivate_key_pem_path = {:?}\n\n\
         [audit]\nsqlite_path = {:?}\n\n\
         [policy]\npolicies_path = {:?}\n\n\
         [policy.catalog.github.read_file]\nreadonly = true\n\
         [policy.catalog.github.delete_repo]\ndestructive = true\n\
         [policy.catalog.slack.read_file]\nreadonly = true\n\n\
         [admin]\ntoken = {ADMIN:?}\n\n[dev]\nallow_root_mint = true\n\n{upstreams}",
        dir.join("keys/issuer.pem"),
        dir.join("audit.sqlite"),
        policy,
    )
}

struct Harness {
    server: Spawned,
    _state: std::sync::Arc<attenuo_server::AppState>,
    client: reqwest::Client,
}

impl Harness {
    /// As the server starts: the text written to a file, loaded, then built.
    fn build(
        text: &str,
    ) -> anyhow::Result<(axum::Router, std::sync::Arc<attenuo_server::AppState>)> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("attenuo.toml");
        std::fs::write(&path, text)?;
        let (mut cfg, _) = Config::load_with_env(&path, std::env::vars_os())?;
        cfg.apply_env();
        attenuo_server::build(&cfg)
    }

    async fn start(text: &str) -> Self {
        let (router, state) = Self::build(text).unwrap();
        Self {
            server: spawn_router(router).await.unwrap(),
            _state: state,
            client: reqwest::Client::new(),
        }
    }

    async fn token(&self) -> String {
        self.token_for(&["github:*", "slack:*"]).await
    }

    async fn token_for(&self, capabilities: &[&str]) -> String {
        let resp = self
            .client
            .post(self.server.url("/admin/root-token"))
            .bearer_auth(ADMIN)
            .json(&json!({
                "subject": "user:alice", "issuer": "https://idp.example", "agent": "planner",
                "capabilities": capabilities,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let v: Value = resp.json().await.unwrap();
        v["access_token"].as_str().unwrap().to_owned()
    }

    async fn call(&self, server: &str, token: &str, tool: &str, extra: &[(&str, &str)]) -> Value {
        let mut req = self
            .client
            .post(self.server.url(&format!("/mcp/{server}")))
            .header("accept", "application/json, text/event-stream")
            .bearer_auth(token);
        for (n, v) in extra {
            req = req.header(*n, *v);
        }
        let resp = req
            .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                          "params": {"name": tool, "arguments": {"path": "README.md"}}}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        resp.json().await.unwrap()
    }
}

fn values(requests: &[RecordedRequest], name: &str) -> Vec<String> {
    requests
        .iter()
        .flat_map(|r| r.headers.get_all(name).iter())
        .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
        .collect()
}

fn assert_no_token(requests: &[RecordedRequest], token: &str) {
    for r in requests {
        for (name, value) in &r.headers {
            assert!(
                !String::from_utf8_lossy(value.as_bytes()).contains(token),
                "{name} carried the agent's token"
            );
        }
    }
}

/// A file secret as a bearer for one upstream, an environment secret as an API key header for
/// another: each upstream gets its own, on the allowed call only, and never the agent's token.
#[tokio::test]
async fn file_and_env_secrets_reach_their_own_upstream_on_allowed_calls() {
    let dir = tempfile::tempdir().unwrap();
    let github = FakeMcpServer::new(&["read_file", "delete_repo"])
        .with_required_header("authorization", &format!("Bearer {SECRET}"));
    let slack = FakeMcpServer::new(&["read_file"]).with_required_header("x-api-key", ENV_SECRET);
    let github_up = github.spawn().await.unwrap();
    let slack_up = slack.spawn().await.unwrap();
    let path = secret_file(dir.path(), "github.token", &format!("{SECRET}\n"));
    // Only this test reads this variable; setting it is safe with the others running.
    std::env::set_var("ATTENUO_TEST_UPSTREAM_SLACK_KEY", ENV_SECRET);
    let text = config_text(
        dir.path(),
        &format!(
            "[[upstreams]]\nname = \"github\"\nurl = {:?}\n\
             [upstreams.credential]\nkind = \"bearer\"\nsecret_path = {path:?}\n\n\
             [[upstreams]]\nname = \"slack\"\nurl = {:?}\n\
             [upstreams.credential]\nkind = \"header\"\nheader = \"X-Api-Key\"\n\
             secret_env = \"ATTENUO_TEST_UPSTREAM_SLACK_KEY\"\n",
            github_up.url("/mcp"),
            slack_up.url("/mcp"),
        ),
    );
    let h = Harness::start(&text).await;
    let token = h.token().await;

    let v = h
        .call(
            "github",
            &token,
            "read_file",
            &[("x-api-key", "agent-chosen")],
        )
        .await;
    assert!(v["result"].is_object(), "{v}");
    let v = h
        .call(
            "slack",
            &token,
            "read_file",
            &[("x-api-key", "agent-chosen")],
        )
        .await;
    assert!(v["result"].is_object(), "{v}");
    // Denied by the policy: answered by the proxy, nothing sent.
    let v = h.call("github", &token, "delete_repo", &[]).await;
    assert_eq!(v["error"]["code"], -32003, "{v}");

    let got = github.recorded_requests();
    assert_eq!(got.len(), 1, "the denied call reached the upstream");
    assert_eq!(values(&got, "authorization"), [format!("Bearer {SECRET}")]);
    assert!(values(&got, "x-api-key").is_empty());
    assert_no_token(&got, &token);
    let got = slack.recorded_requests();
    assert_eq!(got.len(), 1);
    assert_eq!(values(&got, "x-api-key"), [ENV_SECRET]);
    assert!(values(&got, "authorization").is_empty());
    assert_no_token(&got, &token);
}

/// The review's repro through the server: a token for `jira` only sends `initialize`,
/// `tools/list`, `ping` and a notification to the credentialed `github`, and opens a `GET`
/// stream. Each is `403` `capability_denied` with an audit record, and the upstream gets none.
#[tokio::test]
async fn a_token_for_another_server_never_has_the_credential_sent() {
    let dir = tempfile::tempdir().unwrap();
    let github = FakeMcpServer::new(&["read_file"])
        .with_listen_stream(true)
        .with_required_header("authorization", &format!("Bearer {SECRET}"));
    let github_up = github.spawn().await.unwrap();
    let path = secret_file(dir.path(), "github.token", SECRET);
    let text = config_text(
        dir.path(),
        &format!(
            "[[upstreams]]\nname = \"github\"\nurl = {:?}\n\
             [upstreams.credential]\nkind = \"bearer\"\nsecret_path = {path:?}\n",
            github_up.url("/mcp"),
        ),
    );
    let h = Harness::start(&text).await;
    let jira = h.token_for(&["jira:read_*"]).await;
    let url = h.server.url("/mcp/github");
    let mut ids = Vec::new();
    for msg in [
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        json!({"jsonrpc": "2.0", "id": 3, "method": "ping"}),
        json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 1}}),
    ] {
        let resp = h
            .client
            .post(&url)
            .header("accept", "application/json, text/event-stream")
            .bearer_auth(&jira)
            .json(&msg)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{msg}");
        let v: Value = resp.json().await.unwrap();
        assert_eq!(v["error"]["data"]["reason"], "capability_denied", "{v}");
        ids.push(
            v["error"]["data"]["decision_id"]
                .as_str()
                .unwrap()
                .to_owned(),
        );
    }
    let resp = h
        .client
        .get(&url)
        .header("accept", "text/event-stream")
        .bearer_auth(&jira)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(github.recorded_requests().is_empty());

    for id in &ids {
        let record: Value = h
            .client
            .get(h.server.url(&format!("/admin/audit/records/{id}")))
            .bearer_auth(ADMIN)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let r = &record["entry"]["record"];
        assert_eq!(r["decision"], "deny", "{record}");
        assert_eq!(r["reason"], "capability_denied", "{record}");
        assert_eq!(r["tool"], "http.POST", "{record}");
        assert_eq!(r["server"], "github", "{record}");
        assert!(r.get("upstream_credential").is_none(), "{record}");
    }
}

/// Each refusal at start names the upstream and the source, and never the secret.
#[tokio::test]
async fn a_secret_that_cannot_be_used_stops_the_server_without_echoing_it() {
    let dir = tempfile::tempdir().unwrap();
    let up = "https://mcp.example/mcp";
    let upstream = |credential: &str, url: &str| {
        config_text(
            dir.path(),
            &format!(
                "[[upstreams]]\nname = \"github\"\nurl = {url:?}\n\
                 [upstreams.credential]\n{credential}\n"
            ),
        )
    };
    let refusal = |text: String| match Harness::build(&text) {
        Ok(_) => panic!("started:\n{text}"),
        Err(e) => format!("{e:#}"),
    };
    let long = "k".repeat(attenuo_proxy::credential::MAX_SECRET_BYTES + 1);
    let empty = secret_file(dir.path(), "empty", "\n");
    let big = secret_file(dir.path(), "big", &long);
    let two_lines = secret_file(dir.path(), "two", &format!("{SECRET}\nmore\n"));
    let cases = [
        (
            upstream(
                "kind = \"bearer\"\nsecret_env = \"ATTENUO_TEST_UNSET_VAR_7c1\"",
                up,
            ),
            "the variable named by secret_env is not set",
        ),
        (
            upstream(&format!("kind = \"bearer\"\nsecret_path = {empty:?}"), up),
            "the secret is empty",
        ),
        (
            upstream(&format!("kind = \"bearer\"\nsecret_path = {big:?}"), up),
            "longer than 4096 bytes",
        ),
        (
            upstream(
                &format!("kind = \"bearer\"\nsecret_path = {two_lines:?}"),
                up,
            ),
            "not printable ASCII",
        ),
        (
            upstream("kind = \"bearer\"", up),
            "a secret cannot be written in the config file",
        ),
        (
            // An inline secret is not a key, and the refusal does not quote the line.
            upstream(&format!("kind = \"bearer\"\nsecret = {SECRET:?}"), up),
            "key `secret` in [upstreams.credential]): unknown field",
        ),
        (
            upstream(
                "kind = \"bearer\"\nsecret_env = \"ATTENUO_TEST_UNSET_VAR_7c1\"",
                "http://mcp.example/mcp",
            ),
            "cleartext",
        ),
    ];
    for (text, why) in cases {
        let err = refusal(text);
        assert!(err.contains(why), "{why}: {err}");
        assert!(!err.contains("ATTENUO_TEST_UNSET_VAR_7c1"), "{err}");
        assert!(!err.contains(SECRET) && !err.contains("kkkkkkkk"), "{err}");
    }
    // The empty variable is refused as empty, naming the variable.
    std::env::set_var("ATTENUO_TEST_UPSTREAM_EMPTY", "");
    let err = refusal(upstream(
        "kind = \"bearer\"\nsecret_env = \"ATTENUO_TEST_UPSTREAM_EMPTY\"",
        up,
    ));
    assert!(err.contains("secret_env") && err.contains("empty"), "{err}");
    assert!(!err.contains("ATTENUO_TEST_UPSTREAM_EMPTY"), "{err}");
    // A file open to others, as for the TLS private key.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let open = secret_file(dir.path(), "open", SECRET);
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = refusal(upstream(
            &format!("kind = \"bearer\"\nsecret_path = {open:?}"),
            up,
        ));
        assert!(err.contains("gives others access"), "{err}");
        assert!(!err.contains(SECRET), "{err}");
    }
}

/// Plain `http://` to a host that is not loopback starts only with `allow_insecure_http`. (A
/// loopback `http://` upstream needs no opt-in: the test above runs on one.)
#[tokio::test]
async fn http_off_loopback_needs_the_opt_in() {
    let dir = tempfile::tempdir().unwrap();
    std::env::set_var("ATTENUO_TEST_UPSTREAM_HTTP", "abc-0123456789abcdef");
    let text = |extra: &str| {
        config_text(
            dir.path(),
            &format!(
                "[[upstreams]]\nname = \"github\"\nurl = \"http://mcp.internal.example/mcp\"\n\
                 [upstreams.credential]\nkind = \"bearer\"\n\
                 secret_env = \"ATTENUO_TEST_UPSTREAM_HTTP\"\n{extra}"
            ),
        )
    };
    let err = format!("{:#}", Harness::build(&text("")).err().unwrap());
    assert!(err.contains("allow_insecure_http = true"), "{err}");
    let _started = Harness::build(&text("allow_insecure_http = true\n")).unwrap();
}
