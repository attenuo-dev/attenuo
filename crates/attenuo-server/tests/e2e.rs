//! End-to-end: the whole server (issuer, policy, audit, leases, proxy) on an ephemeral port in
//! front of a fake MCP server, driven over HTTP the way a client would.

mod common;

use attenuo_audit::{LeaseRegistry, LeaseTree};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use attenuo_core::ManualClock;
use attenuo_policy::authzen;
use attenuo_policy::{ArgType, ToolAttrs};
use attenuo_proxy::jsonrpc::CODE_DENIED;
use attenuo_proxy::testing::{spawn_router, FakeMcpServer, Spawned};
use attenuo_proxy::UpstreamConfig;
use attenuo_server::{AppState, Config};
use reqwest::StatusCode;
use serde_json::{json, Value};

use common::{agent_configs, sha256_hex};

const ADMIN: &str = "test-admin-token";
/// Agents registered in `[[agents]]`; each one's secret is [`agent_secret`].
const AGENTS: &[&str] = &["coder", "sneaky", "x", "reviewer"];

fn agent_secret(id: &str) -> String {
    format!("{id}-secret")
}
const TOOLS: &[&str] = &["read_file", "create_issue", "delete_repo"];

const POLICY_PUBLIC_READS: &str = r#"
@id("public_reads")
permit(principal, action == Action::"github/read_file", resource)
when { context.input has repo && context.input.repo like "alice/public-*" };

@id("issues")
permit(principal, action == Action::"github/create_issue", resource);
"#;

const POLICY_ALL_READS: &str = r#"
@id("all_reads")
permit(principal, action == Action::"github/read_file", resource);

@id("issues")
permit(principal, action == Action::"github/create_issue", resource);
"#;

struct Harness {
    upstream: FakeMcpServer,
    _upstream_task: Spawned,
    server: Spawned,
    state: Arc<AppState>,
    /// The server's clock: [`ManualClock::advance`] steps past a window.
    clock: Arc<ManualClock>,
    client: reqwest::Client,
    policy_path: PathBuf,
    db_path: Option<PathBuf>,
    _dir: tempfile::TempDir,
}

/// An `[issuer] max_ttl_seconds` past the last date a token can carry (the year 9999): a
/// request for `u64::MAX` seconds is cut down to it and still has no representable expiry.
const PAST_ANY_DATE: u64 = 400_000_000_000;

struct Minted {
    token: String,
    lease: String,
}

impl Harness {
    async fn start() -> Self {
        Self::start_with(false).await
    }

    /// `file_db`: back the audit log with a file in a temp dir instead of `:memory:`.
    async fn start_with(file_db: bool) -> Self {
        Self::start_tweaked(file_db, |_| {}).await
    }

    /// As [`start_with`](Self::start_with), with a last chance to change the config.
    async fn start_tweaked(file_db: bool, tweak: impl FnOnce(&mut Config)) -> Self {
        Self::start_against(file_db, FakeMcpServer::new(TOOLS), tweak).await
    }

    /// As [`start_tweaked`](Self::start_tweaked), in front of `upstream`.
    async fn start_against(
        file_db: bool,
        upstream: FakeMcpServer,
        tweak: impl FnOnce(&mut Config),
    ) -> Self {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_test_writer()
            .try_init();
        let dir = tempfile::tempdir().unwrap();
        let policy_path = dir.path().join("policies.cedar");
        std::fs::write(&policy_path, POLICY_PUBLIC_READS).unwrap();
        let db_path = file_db.then(|| dir.path().join("audit.sqlite"));

        let upstream_task = upstream.spawn().await.unwrap();

        let mut cfg = Config::default();
        cfg.issuer.issuer = "https://attenuo.test".into();
        cfg.issuer.audience = "attenuo-test".into();
        cfg.issuer.private_key_pem_path = Some(dir.path().join("keys/issuer.pem"));
        cfg.policy.policies_path = Some(policy_path.clone());
        let repo = || ToolAttrs::new().with_input("repo", ArgType::String);
        cfg.policy.catalog = BTreeMap::from([(
            "github".to_string(),
            BTreeMap::from([
                ("read_file".to_string(), repo().readonly(true)),
                ("create_issue".to_string(), repo()),
                ("delete_repo".to_string(), repo().sensitive(true)),
            ]),
        )]);
        cfg.audit.sqlite_path = match &db_path {
            Some(p) => p.to_string_lossy().into_owned(),
            None => ":memory:".into(),
        };
        cfg.upstreams = vec![UpstreamConfig::new("github", upstream_task.url("/mcp"))];
        cfg.admin.token = Some(ADMIN.into());
        cfg.dev.allow_root_mint = true;
        cfg.agents = agent_configs(AGENTS, agent_secret);
        tweak(&mut cfg);

        let clock = ManualClock::new();
        let (router, state) = attenuo_server::build_with_clock(&cfg, clock.clone()).unwrap();
        assert!(dir.path().join("keys/issuer.pem").exists());
        let server = spawn_router(router).await.unwrap();
        Self {
            upstream,
            _upstream_task: upstream_task,
            server,
            state,
            clock,
            client: reqwest::Client::new(),
            policy_path,
            db_path,
            _dir: dir,
        }
    }

    fn url(&self, path: &str) -> String {
        self.server.url(path)
    }

    async fn admin_post(&self, path: &str, body: Value) -> reqwest::Response {
        self.client
            .post(self.url(path))
            .bearer_auth(ADMIN)
            .json(&body)
            .send()
            .await
            .unwrap()
    }

    async fn admin_get(&self, path: &str) -> Value {
        let resp = self
            .client
            .get(self.url(path))
            .bearer_auth(ADMIN)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "GET {path}");
        resp.json().await.unwrap()
    }

    async fn mint_root(&self, subject: &str, agent: &str, caps: &[&str]) -> Minted {
        let resp = self
            .admin_post(
                "/admin/root-token",
                json!({
                    "subject": subject,
                    "issuer": "https://idp.example",
                    "agent": agent,
                    "capabilities": caps,
                }),
            )
            .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let v: Value = resp.json().await.unwrap();
        Minted {
            token: v["access_token"].as_str().unwrap().into(),
            lease: v["lease"].as_str().unwrap().into(),
        }
    }

    /// Exchange, authenticating as `actor` with its client secret.
    async fn exchange_raw(&self, parent: &str, actor: &str, caps: &[&str]) -> reqwest::Response {
        self.exchange_as(parent, actor, caps, Some((actor, &agent_secret(actor))))
            .await
    }

    /// Exchange with explicit client credentials (sent as `client_id` / `client_secret`).
    async fn exchange_as(
        &self,
        parent: &str,
        actor: &str,
        caps: &[&str],
        client: Option<(&str, &str)>,
    ) -> reqwest::Response {
        let caps: Vec<Value> = caps
            .iter()
            .map(|c| {
                let (s, t) = c.split_once(':').unwrap();
                json!({"server": s, "tool": t})
            })
            .collect();
        self.client
            .post(self.url("/token"))
            .json(&json!({
                "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
                "subject_token": parent,
                "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
                "actor": actor,
                "authorization_details": [{"type": "attenuo_capabilities", "capabilities": caps}],
                "client_id": client.map(|c| c.0),
                "client_secret": client.map(|c| c.1),
            }))
            .send()
            .await
            .unwrap()
    }

    async fn exchange(&self, parent: &str, actor: &str, caps: &[&str]) -> Minted {
        let resp = self.exchange_raw(parent, actor, caps).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let v: Value = resp.json().await.unwrap();
        Minted {
            token: v["access_token"].as_str().unwrap().into(),
            lease: v["lease"].as_str().unwrap().into(),
        }
    }

    async fn rpc(&self, token: &str, body: Value) -> Value {
        let resp = self
            .client
            .post(self.url("/mcp/github"))
            .bearer_auth(token)
            .header("accept", "application/json, text/event-stream")
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        resp.json().await.unwrap()
    }

    async fn call(&self, token: &str, tool: &str, args: Value) -> Value {
        self.rpc(
            token,
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": tool, "arguments": args}}),
        )
        .await
    }

    async fn list_tools(&self, token: &str) -> Vec<String> {
        let v = self
            .rpc(
                token,
                json!({"jsonrpc": "2.0", "id": 7, "method": "tools/list"}),
            )
            .await;
        v["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_string())
            .collect()
    }

    async fn audit_entries(&self) -> Vec<Value> {
        let v = self.admin_get("/admin/audit?from=1&limit=1000").await;
        v["entries"].as_array().unwrap().clone()
    }

    async fn authzen(&self, bearer: Option<&str>, body: Value) -> reqwest::Response {
        let mut req = self
            .client
            .post(self.url("/access/v1/evaluation"))
            .json(&body);
        if let Some(b) = bearer {
            req = req.bearer_auth(b);
        }
        req.send().await.unwrap()
    }
}

fn allowed(resp: &Value) -> bool {
    resp.get("result").is_some() && resp.get("error").is_none()
}

/// The denial reason, asserting the response is a -32003 denial.
fn denied_reason(resp: &Value) -> String {
    assert_eq!(resp["error"]["code"], json!(CODE_DENIED), "{resp}");
    resp["error"]["data"]["reason"]
        .as_str()
        .unwrap()
        .to_string()
}

fn tool_calls(entries: &[Value]) -> Vec<&Value> {
    entries
        .iter()
        .filter(|e| e["record"]["server"] == "github" && e["record"]["kind"] == "decision")
        .collect()
}

fn authzen_body(tool: &str, args: Value) -> Value {
    json!({
        "subject": {"type": "agent", "id": ""},
        "action": {"name": tool},
        "resource": {"type": "tool", "id": format!("github/{tool}"),
                     "properties": {"server": "github"}},
        "context": {"input": args},
    })
}

// ---------------------------------------------------------------------------------------------
// Scenario 1: argument-level policy through the proxy, with attribution in the audit log.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn policy_restricts_arguments_and_audit_attributes() {
    let h = Harness::start().await;
    let alice = h.mint_root("alice", "planner", &["github:*"]).await;

    let ok = h
        .call(
            &alice.token,
            "read_file",
            json!({"repo": "alice/public-site"}),
        )
        .await;
    assert!(allowed(&ok), "{ok}");

    let no = h
        .call(
            &alice.token,
            "read_file",
            json!({"repo": "alice/private-salaries"}),
        )
        .await;
    assert_eq!(denied_reason(&no), "policy_deny");

    // Only the allowed call reached the upstream.
    let calls = h.upstream.recorded_calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].arguments["repo"], "alice/public-site");

    let entries = h.audit_entries().await;
    // Issuance is recorded too, under server `attenuo`.
    assert_eq!(entries[0]["record"]["server"], "attenuo");
    assert_eq!(entries[0]["record"]["tool"], "token.root");
    assert_eq!(entries[0]["record"]["reason"], "token_issued");
    let calls = tool_calls(&entries);
    assert_eq!(calls.len(), 2);
    for e in &calls {
        assert_eq!(e["record"]["originating_subject"], "alice");
        assert_eq!(e["record"]["agents"], json!(["planner"]));
        assert_eq!(e["record"]["tool"], "read_file");
        assert_eq!(e["record"]["leases"], json!([alice.lease]));
    }
    assert_eq!(calls[0]["record"]["decision"], "allow");
    assert_eq!(calls[0]["record"]["policy_ids"], json!(["public_reads"]));
    assert_eq!(calls[1]["record"]["decision"], "deny");
    assert_eq!(calls[1]["record"]["reason"], "policy_deny");
}

/// `attenuo_proxy_stage_seconds_count{stage="..."}` from a metrics rendering.
fn stage_count(text: &str, stage: &str) -> u64 {
    let prefix = format!("attenuo_proxy_stage_seconds_count{{stage=\"{stage}\"}} ");
    text.lines()
        .find_map(|l| l.strip_prefix(prefix.as_str()))
        .unwrap_or_else(|| panic!("no {prefix} in:\n{text}"))
        .trim()
        .parse()
        .unwrap()
}

#[tokio::test]
async fn one_proxied_call_fills_every_stage_histogram() {
    let h = Harness::start().await;
    let alice = h.mint_root("alice", "planner", &["github:*"]).await;
    let before = h.state.metrics.render();
    for stage in attenuo_proxy::Stage::ALL {
        assert_eq!(
            stage_count(&before, stage.as_str()),
            0,
            "{}",
            stage.as_str()
        );
    }

    let ok = h
        .call(
            &alice.token,
            "read_file",
            json!({"repo": "alice/public-site"}),
        )
        .await;
    assert!(allowed(&ok), "{ok}");

    let text = h.state.metrics.render();
    assert!(text.contains("# TYPE attenuo_proxy_stage_seconds histogram\n"));
    // One call, first use of the token: a cache miss, then every stage once.
    for stage in [
        "token_verify_miss",
        "lease_check",
        "policy",
        "audit_append",
        "blocking_pool",
        "upstream",
        "response",
        "total",
    ] {
        assert_eq!(stage_count(&text, stage), 1, "{stage}");
        assert!(
            text.contains(&format!(
                "attenuo_proxy_stage_seconds_bucket{{stage=\"{stage}\",le=\"+Inf\"}} 1\n"
            )),
            "{stage}"
        );
    }
    assert_eq!(stage_count(&text, "token_verify_hit"), 0);

    // The same token again is answered from the verified-token cache; a denied call reaches
    // no upstream, so only the decision stages and the total move.
    let no = h
        .call(
            &alice.token,
            "read_file",
            json!({"repo": "alice/private-salaries"}),
        )
        .await;
    assert_eq!(denied_reason(&no), "policy_deny");
    let text = h.state.metrics.render();
    assert_eq!(stage_count(&text, "token_verify_hit"), 1);
    assert_eq!(stage_count(&text, "token_verify_miss"), 1);
    assert_eq!(stage_count(&text, "policy"), 2);
    assert_eq!(stage_count(&text, "audit_append"), 2);
    assert_eq!(stage_count(&text, "total"), 2);
    assert_eq!(stage_count(&text, "upstream"), 1);
    assert_eq!(stage_count(&text, "response"), 1);
}

// ---------------------------------------------------------------------------------------------
// Scenario 2: attenuation across an exchange.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn child_is_attenuated_and_cannot_widen() {
    let h = Harness::start().await;
    let root = h.mint_root("alice", "planner", &["github:*"]).await;
    let child = h
        .exchange(&root.token, "coder", &["github:read_file"])
        .await;

    let ok = h
        .call(
            &child.token,
            "read_file",
            json!({"repo": "alice/public-site"}),
        )
        .await;
    assert!(allowed(&ok), "{ok}");
    let no = h
        .call(
            &child.token,
            "create_issue",
            json!({"repo": "alice/public-site"}),
        )
        .await;
    assert_eq!(denied_reason(&no), "capability_denied");
    // The root could have made that call: the denial is the attenuation, not the policy.
    let root_ok = h
        .call(
            &root.token,
            "create_issue",
            json!({"repo": "alice/public-site"}),
        )
        .await;
    assert!(allowed(&root_ok), "{root_ok}");

    // Exchanging the child back up to github:* fails.
    let resp = h.exchange_raw(&child.token, "sneaky", &["github:*"]).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let err: Value = resp.json().await.unwrap();
    assert_eq!(err["error"], "invalid_scope");
    assert!(
        err["detail"]
            .as_str()
            .unwrap()
            .contains("delegation chain is invalid"),
        "{err}"
    );

    // The child's audit records name both agents, root first.
    let entries = h.audit_entries().await;
    let exchange = entries
        .iter()
        .find(|e| e["record"]["tool"] == "token.exchange")
        .unwrap();
    assert_eq!(exchange["record"]["agents"], json!(["planner", "coder"]));
    let child_call = tool_calls(&entries)[0];
    assert_eq!(child_call["record"]["agents"], json!(["planner", "coder"]));
    assert_eq!(
        child_call["record"]["leases"],
        json!([root.lease, child.lease])
    );
}

#[tokio::test]
async fn exchange_accepts_rfc8693_form_encoding() {
    let h = Harness::start().await;
    let root = h.mint_root("alice", "planner", &["github:*"]).await;
    let details = json!([{"type": "attenuo_capabilities",
                          "capabilities": [{"server": "github", "tool": "read_file"}]}])
    .to_string();
    let form = [
        (
            "grant_type",
            "urn:ietf:params:oauth:grant-type:token-exchange",
        ),
        ("subject_token", root.token.as_str()),
        ("subject_token_type", "urn:ietf:params:oauth:token-type:jwt"),
        ("actor", "coder"),
        ("client_id", "coder"),
        ("client_secret", "coder-secret"),
        ("authorization_details", details.as_str()),
        ("requested_ttl_seconds", "120"),
    ];
    let body = serde_urlencoded_body(&form);
    let resp = h
        .client
        .post(h.url("/token"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()["cache-control"], "no-store");
    let v: Value = resp.json().await.unwrap();
    assert_eq!(v["token_type"], "Bearer");
    assert_eq!(
        v["issued_token_type"],
        "urn:ietf:params:oauth:token-type:jwt"
    );
    assert!(v["expires_in"].as_u64().unwrap() <= 120);
    assert_eq!(
        h.list_tools(v["access_token"].as_str().unwrap()).await,
        vec!["read_file"]
    );

    // Wrong grant type, and a garbage subject token.
    let bad = serde_urlencoded_body(&[("grant_type", "client_credentials")]);
    let resp = h
        .client
        .post(h.url("/token"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(bad)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let resp = h
        .exchange_raw("not.a.token", "x", &["github:read_file"])
        .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        resp.json::<Value>().await.unwrap()["error"],
        "invalid_grant"
    );
}

fn serde_urlencoded_body(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", enc(k), enc(v)))
        .collect::<Vec<_>>()
        .join("&")
}

fn enc(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// SR-10: the actor of an exchange is authenticated, and an agent cannot appear twice.
#[tokio::test]
async fn exchange_actor_must_authenticate_as_itself() {
    let h = Harness::start().await;
    let root = h.mint_root("alice", "planner", &["github:*"]).await;
    let caps = &["github:read_file"];
    let error = |v: &Value| {
        (
            v["error"].as_str().unwrap_or_default().to_string(),
            v["error_description"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
        )
    };

    // No credentials: 401 invalid_client.
    let resp = h.exchange_as(&root.token, "coder", caps, None).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        error(&resp.json().await.unwrap()),
        ("invalid_client".into(), "client_auth_missing".into())
    );
    // Wrong secret, unknown client.
    for client in [("coder", "nope"), ("ghost", "ghost-secret")] {
        let resp = h
            .exchange_as(&root.token, "coder", caps, Some(client))
            .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{client:?}");
    }
    // A compromised sub-agent with its own valid credentials cannot name another agent.
    let resp = h
        .exchange_as(
            &root.token,
            "release-bot",
            caps,
            Some(("coder", "coder-secret")),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        error(&resp.json().await.unwrap()),
        ("invalid_request".into(), "actor_mismatch".into())
    );
    // HTTP Basic works too.
    let resp = h
        .client
        .post(h.url("/token"))
        .basic_auth("coder", Some("coder-secret"))
        .json(&json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": root.token,
            "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
            "actor": "coder",
            "authorization_details": [{"type": "attenuo_capabilities",
                "capabilities": [{"server": "github", "tool": "read_file"}]}],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let child: Value = resp.json().await.unwrap();

    // coder -> reviewer -> coder again is refused with a clear error.
    let reviewer = h
        .exchange(child["access_token"].as_str().unwrap(), "reviewer", caps)
        .await;
    let resp = h.exchange_raw(&reviewer.token, "coder", caps).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let err: Value = resp.json().await.unwrap();
    assert_eq!(
        error(&err),
        ("invalid_request".into(), "duplicate_actor".into())
    );
    assert!(err["detail"].as_str().unwrap().contains("coder"), "{err}");
}

/// SR-10: `[token] require_actor_auth = false` restores asserted actors (with a startup
/// warning), but credentials that are sent are still checked.
#[tokio::test]
async fn actor_auth_can_be_switched_off_explicitly() {
    let h = Harness::start_tweaked(false, |cfg| cfg.token.require_actor_auth = false).await;
    let root = h.mint_root("alice", "planner", &["github:*"]).await;
    let resp = h
        .exchange_as(&root.token, "anyone", &["github:read_file"], None)
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = h
        .exchange_as(
            &root.token,
            "coder",
            &["github:read_file"],
            Some(("coder", "wrong")),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

/// SR-12: a tool the upstream exposes but the catalog does not list is denied and audited,
/// even with a capability and a policy that would allow it.
#[tokio::test]
async fn uncatalogued_tools_are_denied_and_audited() {
    // The proxy's own SR-25 check would refuse these unlisted names first; switch it off to
    // reach the engine's catalog check.
    let h = Harness::start_tweaked(false, |c| c.proxy.require_listed_tools = false).await;
    std::fs::write(&h.policy_path, "permit(principal, action, resource);").unwrap();
    let resp = h.admin_post("/admin/policies/reload", json!({})).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let root = h.mint_root("alice", "planner", &["github:*"]).await;

    let no = h
        .call(&root.token, "delete_org", json!({"org": "acme"}))
        .await;
    assert_eq!(denied_reason(&no), "tool_not_in_catalog");
    let no = h
        .call(&root.token, "Delete_Repo", json!({"repo": "acme/x"}))
        .await;
    assert_eq!(denied_reason(&no), "tool_not_in_catalog");
    assert!(allowed(
        &h.call(&root.token, "read_file", json!({"repo": "acme/x"}))
            .await
    ));
    assert_eq!(h.upstream.recorded_calls().len(), 1);
    let entries = h.audit_entries().await;
    let denied: Vec<_> = tool_calls(&entries)
        .into_iter()
        .filter(|e| e["record"]["reason"] == "tool_not_in_catalog")
        .collect();
    assert_eq!(denied.len(), 2);
    assert_eq!(denied[0]["record"]["tool"], "delete_org");
    assert_eq!(denied[0]["record"]["decision"], "deny");
}

/// SR-25: with `unknown_tools = "allow"` an uncatalogued spelling such as `Delete_Repo` would
/// be evaluated, and a `forbid` on `Action::"github/delete_repo"` would not see it. The proxy
/// refuses names the upstream never listed and the catalog does not know, and audits it.
#[tokio::test]
async fn unlisted_tool_names_are_refused_by_the_proxy_and_audited() {
    let h = Harness::start_tweaked(false, |c| {
        c.policy.unknown_tools = attenuo_policy::UnknownTools::Allow;
    })
    .await;
    std::fs::write(
        &h.policy_path,
        "permit(principal, action, resource);\n\
         forbid(principal, action == Action::\"github/delete_repo\", resource);",
    )
    .unwrap();
    let resp = h.admin_post("/admin/policies/reload", json!({})).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let root = h.mint_root("alice", "planner", &["github:*"]).await;
    assert_eq!(h.list_tools(&root.token).await.len(), 3);
    for name in ["Delete_Repo", "delete_org"] {
        let no = h.call(&root.token, name, json!({"repo": "acme/x"})).await;
        assert_eq!(denied_reason(&no), "tool_not_listed", "{name}");
    }
    let no = h
        .call(&root.token, "delete repo", json!({"repo": "acme/x"}))
        .await;
    assert_eq!(denied_reason(&no), "invalid_name");
    assert_eq!(
        denied_reason(
            &h.call(&root.token, "delete_repo", json!({"repo": "acme/x"}))
                .await
        ),
        "policy_deny"
    );
    assert!(h.upstream.recorded_calls().is_empty());
    let entries = h.audit_entries().await;
    let refused: Vec<&str> = entries
        .iter()
        .filter(|e| e["record"]["reason"] == "tool_not_listed")
        .filter_map(|e| e["record"]["tool"].as_str())
        .collect();
    assert_eq!(refused, vec!["Delete_Repo", "delete_org"]);
}

/// SR-15: revocations, policy reloads (good and bad) and dev root mints are audited as admin
/// actions, and the audit chain still verifies.
#[tokio::test]
async fn admin_actions_are_audited() {
    let h = Harness::start().await;
    let root = h.mint_root("alice", "planner", &["github:*"]).await;
    let resp = h.admin_post("/admin/policies/reload", json!({})).await;
    assert_eq!(resp.status(), StatusCode::OK);
    std::fs::write(
        &h.policy_path,
        "permit(principal, action == Action::\"github/nope\", resource);",
    )
    .unwrap();
    let resp = h.admin_post("/admin/policies/reload", json!({})).await;
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let resp = h
        .admin_post(
            &format!("/admin/leases/{}/revoke", root.lease),
            json!({"reason": "incident 42"}),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let v: Value = resp.json().await.unwrap();
    assert!(v["audit_id"].is_string(), "{v}");

    let entries = h.audit_entries().await;
    let admin: Vec<(String, String, String)> = entries
        .iter()
        .filter(|e| e["record"]["originating_subject"] == "urn:attenuo:admin")
        .map(|e| {
            let r = &e["record"];
            (
                r["tool"].as_str().unwrap().to_string(),
                r["decision"].as_str().unwrap().to_string(),
                r["reason"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    let s = |a: &str, b: &str, c: &str| (a.to_string(), b.to_string(), c.to_string());
    assert_eq!(
        admin,
        vec![
            s("admin.root_token", "allow", "admin_action"),
            s("admin.policies.reload", "allow", "admin_action"),
            s("admin.policies.reload", "deny", "policy_invalid"),
            s("admin.lease.revoke", "allow", "admin_action"),
        ]
    );
    let revoke = entries
        .iter()
        .find(|e| e["record"]["tool"] == "admin.lease.revoke")
        .unwrap();
    assert_eq!(revoke["record"]["leases"], json!([root.lease]));
    assert_eq!(revoke["record"]["server"], "attenuo");
    // Without `[tenancy]` every record keeps the first record format: neither member of the
    // second (`tenancy`, `access`) is written.
    assert!(!entries.is_empty());
    for e in &entries {
        let r = e["record"].as_object().unwrap();
        assert!(
            !r.contains_key("tenancy") && !r.contains_key("access"),
            "{e}"
        );
    }
    let report = h.admin_get("/admin/audit/verify").await;
    assert_eq!(report["ok"], true);
}

// ---------------------------------------------------------------------------------------------
// Scenario 3: revoking the root lease cuts off the child on its next call.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn revoking_root_lease_cascades_to_child() {
    let h = Harness::start().await;
    let root = h.mint_root("alice", "planner", &["github:*"]).await;
    let child = h
        .exchange(&root.token, "coder", &["github:read_file"])
        .await;
    let args = json!({"repo": "alice/public-site"});

    assert!(allowed(
        &h.call(&child.token, "read_file", args.clone()).await
    ));

    let resp = h
        .admin_post(
            &format!("/admin/leases/{}/revoke", root.lease),
            json!({"reason": "user logged out"}),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let v: Value = resp.json().await.unwrap();
    assert_eq!(v["revoked"], 2, "root and child leases");

    let after = h.call(&child.token, "read_file", args.clone()).await;
    assert_eq!(denied_reason(&after), "lease_revoked");
    assert_eq!(h.upstream.recorded_calls().len(), 1);

    let status = h.admin_get(&format!("/admin/leases/{}", child.lease)).await;
    assert_eq!(status["active"], false);
    assert_eq!(status["parent"], json!(root.lease));
    assert_eq!(status["revoke_reason"], "user logged out");

    // A revoked token cannot delegate further either.
    let resp = h
        .exchange_raw(&child.token, "x", &["github:read_file"])
        .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let err: Value = resp.json().await.unwrap();
    assert!(err["detail"].as_str().unwrap().contains("lease_revoked"));
    assert_eq!(err["code"], "lease_revoked", "{err}");

    // Unknown leases are 404, not a silent success.
    let resp = h
        .admin_post("/admin/leases/nope/revoke", json!({"reason": "x"}))
        .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

/// A revocation of the subject token's parent, or of a lease above it, that lands after the
/// exchange's chain check and before the child's lease is registered: the store refuses the
/// register, and the exchange answers exactly as the chain check answers a revoked chain (400
/// `invalid_grant`, code `lease_revoked`, one `deny` record). No token is returned, no lease
/// is registered for it and no issuance is recorded. The revocation runs in the store's hook
/// at the start of the register, so the interleaving is forced, not hoped for.
#[tokio::test]
async fn a_revocation_between_the_chain_check_and_the_register_refuses_the_exchange() {
    let h = Harness::start().await;
    let leases = |h: &Harness| -> i64 {
        h.state
            .unscoped_leases()
            .with_connection(|c| Ok(c.query_row("SELECT COUNT(*) FROM leases", [], |r| r.get(0))?))
            .unwrap()
    };
    // The parent: exchange from the root's token, the root revoked in between. The
    // grandparent: exchange from a child's token, the root revoked in between.
    for grandparent in [false, true] {
        let root = h.mint_root("alice", "planner", &["github:*"]).await;
        let subject = if grandparent {
            h.exchange(&root.token, "coder", &["github:read_file"])
                .await
        } else {
            Minted {
                token: root.token.clone(),
                lease: root.lease.clone(),
            }
        };
        let actor = if grandparent { "reviewer" } else { "coder" };
        let before = h.audit_entries().await.len();
        let rows = leases(&h);
        let state = h.state.clone();
        let revoked = root.lease.clone();
        h.state.unscoped_leases().before_next_register(move || {
            state
                .tenants()
                .default_tenant()
                .stores
                .leases
                .revoke(
                    &LeaseId::new(&revoked),
                    "incident",
                    OffsetDateTime::now_utc(),
                )
                .unwrap();
        });
        let resp = h
            .exchange_raw(&subject.token, actor, &["github:read_file"])
            .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{grandparent}");
        let id = resp.headers()["x-attenuo-decision-id"]
            .to_str()
            .unwrap()
            .to_string();
        let err: Value = resp.json().await.unwrap();
        assert_eq!(err["error"], "invalid_grant", "{err}");
        assert_eq!(err["code"], "lease_revoked", "{err}");
        assert!(err.get("access_token").is_none(), "{err}");
        let detail = err["detail"].as_str().unwrap();
        assert!(
            detail.starts_with("subject token cannot delegate: lease_revoked (revoked leases: "),
            "{err}"
        );
        assert!(
            detail.contains(&subject.lease),
            "the nearest revoked lease: {err}"
        );
        assert_eq!(leases(&h), rows, "{grandparent}: no lease registered");
        let entries = h.audit_entries().await;
        assert_eq!(
            entries.len(),
            before + 1,
            "{grandparent}: one deny, no issuance"
        );
        let r = &entries.last().unwrap()["record"];
        assert_eq!(r["id"], id);
        assert_eq!(r["decision"], "deny");
        assert_eq!(r["reason"], "lease_revoked");
        assert_eq!(r["kind"], "decision");
        // The subject token's own lease is revoked now, so a retry meets the chain check.
        let retry = h
            .exchange_raw(&subject.token, actor, &["github:read_file"])
            .await;
        assert_eq!(retry.status(), StatusCode::BAD_REQUEST);
        let err: Value = retry.json().await.unwrap();
        assert_eq!(err["code"], "lease_revoked", "{err}");
    }
}

/// A revocation by user that arrives while the server registers a new lease for that user,
/// after the lease row and before its subject: before the fix the subject was a later write
/// of its own, so the revocation matched nothing and the token went out live. The lease and
/// its records are one store transaction now, so the revocation (started from the store's hook
/// at that point, on a thread of its own: the hook fixes when it starts, the scheduler when
/// it runs) waits for it, finds the new lease and revokes it, and the token that was handed
/// out is refused. A store that wrote the subject later would be caught here only in some
/// runs; the store's tests check the records before the commit on every run. Both mint paths
/// that take a user's chain here: the dev root and a token exchange.
#[tokio::test]
async fn a_revocation_by_user_during_an_issue_revokes_the_token_it_issued() {
    let h = Harness::start().await;
    let args = json!({"repo": "alice/public-site"});
    for exchange in [false, true] {
        let user = if exchange { "bob" } else { "alice" };
        let parent = if exchange {
            Some(h.mint_root(user, "planner", &["github:*"]).await)
        } else {
            None
        };
        let (tx, rx) = std::sync::mpsc::channel();
        let state = h.state.clone();
        let who = user.to_string();
        h.state.unscoped_leases().in_next_issue(move || {
            std::thread::spawn(move || {
                let out = state
                    .tenants()
                    .default_tenant()
                    .stores
                    .leases
                    .revoke_selected(
                        &attenuo_audit::LeaseSelector::Subject(who),
                        "incident",
                        OffsetDateTime::now_utc(),
                    );
                tx.send(out).unwrap();
            });
            Ok(())
        });
        let issued = match &parent {
            Some(p) => h.exchange(&p.token, "coder", &["github:read_file"]).await,
            None => h.mint_root(user, "planner", &["github:*"]).await,
        };
        let out = tokio::task::spawn_blocking(move || {
            rx.recv_timeout(std::time::Duration::from_secs(60))
        })
        .await
        .unwrap()
        .expect("the revocation answered")
        .unwrap();
        assert!(
            out.matched.contains(&LeaseId::new(&issued.lease)),
            "{exchange}: the revocation found the new lease: {out:?}"
        );
        let after = h.call(&issued.token, "read_file", args.clone()).await;
        assert_eq!(denied_reason(&after), "lease_revoked", "{exchange}");
    }
    assert!(h.upstream.recorded_calls().is_empty());
}

// ---------------------------------------------------------------------------------------------
// Scenario 4: the AuthZEN endpoint agrees with the proxy.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn authzen_matches_proxy_decisions() {
    let h = Harness::start().await;
    let root = h.mint_root("alice", "planner", &["github:*"]).await;
    let child = h
        .exchange(&root.token, "coder", &["github:read_file"])
        .await;

    let cases = [
        ("read_file", json!({"repo": "alice/public-site"})),
        ("read_file", json!({"repo": "alice/private-salaries"})),
        ("create_issue", json!({"repo": "alice/public-site"})),
    ];
    for (tool, args) in &cases {
        let proxy = h.call(&child.token, tool, args.clone()).await;
        let resp = h
            .authzen(Some(&child.token), authzen_body(tool, args.clone()))
            .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let az: Value = resp.json().await.unwrap();
        assert_eq!(
            az["decision"].as_bool().unwrap(),
            allowed(&proxy),
            "{tool} {args}"
        );
        if !allowed(&proxy) {
            assert_eq!(az["context"]["reason"], proxy["error"]["data"]["reason"]);
        }
        assert!(az["context"]["decision_id"].is_string());
    }

    // Without a bearer the endpoint refuses by default, even for a genuine chain (SR-08).
    let chain = h
        .state
        .tenants()
        .default_tenant()
        .keys()
        .verifier
        .verify(&child.token, time::OffsetDateTime::now_utc())
        .unwrap()
        .chain;
    let call =
        attenuo_core::ToolCall::new("github", "read_file", json!({"repo": "alice/public-site"}));
    let body = serde_json::to_value(authzen::to_request(&chain, &call)).unwrap();
    let resp = h.authzen(None, body).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert!(resp.headers().contains_key("www-authenticate"));

    // A body chain that disagrees with the bearer is rejected.
    let mut forged = chain.clone();
    for (i, hop) in forged.hops.iter_mut().enumerate() {
        hop.lease = attenuo_core::LeaseId::new(format!("forged-{i}"));
    }
    let body = serde_json::to_value(authzen::to_request(&forged, &call)).unwrap();
    let resp = h.authzen(Some(&child.token), body).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        resp.json::<Value>().await.unwrap()["error"],
        "chain_mismatch"
    );

    // No bearer and no chain.
    let resp = h.authzen(None, authzen_body("read_file", json!({}))).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    // A bad bearer.
    let resp = h
        .authzen(Some("garbage"), authzen_body("read_file", json!({})))
        .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Discovery.
    let cfg: Value = h
        .client
        .get(h.url("/.well-known/authzen-configuration"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        cfg["access_evaluation_endpoint"],
        h.url("/access/v1/evaluation")
    );
}

const PEP_SECRET: &str = "pep-secret-for-tests";

/// SR-08: with `allow_unsigned_chain`, a body chain needs PEP credentials and must match, hop by
/// hop, a chain this server issued. Lease ids alone (they are printed in every token) are not
/// enough to forge a user, attributes or capabilities, and a refused chain leaves no audit
/// record in the victim's name.
#[tokio::test]
async fn unsigned_authzen_chains_need_a_pep_and_an_issued_chain() {
    let h = Harness::start_tweaked(false, |cfg| {
        cfg.authzen.allow_unsigned_chain = true;
        cfg.peps = vec![attenuo_server::config::PepConfig::with_secret_sha256(
            "gateway",
            sha256_hex(PEP_SECRET),
        )];
    })
    .await;
    let root = h.mint_root("alice", "planner", &["github:*"]).await;
    let child = h
        .exchange(&root.token, "coder", &["github:read_file"])
        .await;
    let chain = h
        .state
        .tenants()
        .default_tenant()
        .keys()
        .verifier
        .verify(&child.token, time::OffsetDateTime::now_utc())
        .unwrap()
        .chain;
    let read =
        attenuo_core::ToolCall::new("github", "read_file", json!({"repo": "alice/public-site"}));
    let with_pep = |chain: &attenuo_core::DelegationChain,
                    call: &attenuo_core::ToolCall,
                    secret: Option<&str>| {
        let mut body = serde_json::to_value(authzen::to_request(chain, call)).unwrap();
        if let Some(s) = secret {
            body["pep_id"] = json!("gateway");
            body["pep_secret"] = json!(s);
        }
        body
    };
    let audit_len = |entries: Vec<Value>| entries.len();

    // The genuine chain from an authenticated PEP: decided and audited.
    let before = audit_len(h.audit_entries().await);
    let az: Value = h
        .authzen(None, with_pep(&chain, &read, Some(PEP_SECRET)))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(az["decision"], true, "{az}");
    assert_eq!(audit_len(h.audit_entries().await), before + 1);
    // The root chain alone is a genuine chain too.
    let root_chain = attenuo_core::DelegationChain {
        originating_user: chain.originating_user.clone(),
        hops: chain.hops[..1].to_vec(),
    };
    let az: Value = h
        .authzen(None, with_pep(&root_chain, &read, Some(PEP_SECRET)))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(az["decision"], true, "{az}");

    // PEP credentials are required: none, wrong, and HTTP Basic.
    let resp = h.authzen(None, with_pep(&chain, &read, None)).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        resp.json::<Value>().await.unwrap()["error"],
        "invalid_client"
    );
    let resp = h
        .authzen(None, with_pep(&chain, &read, Some("wrong")))
        .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let resp = h
        .client
        .post(h.url("/access/v1/evaluation"))
        .basic_auth("gateway", Some(PEP_SECRET))
        .json(&with_pep(&chain, &read, None))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Forgeries built from real, live lease ids. None of them is decided or audited.
    let before = audit_len(h.audit_entries().await);
    let mut other_user = chain.clone();
    other_user.originating_user.subject = "bob".into();
    let mut mfa = chain.clone();
    mfa.originating_user
        .attributes
        .insert("mfa".into(), json!(true));
    let mut wider = chain.clone();
    wider.hops[1].capabilities = root_chain.hops[0].capabilities.clone();
    let mut other_agent = chain.clone();
    other_agent.hops[1].agent = attenuo_core::AgentId::new("release-bot");
    let mut root_lease_twice = chain.clone();
    root_lease_twice.hops[1].lease = chain.hops[0].lease.clone();
    let mut swapped = root_chain.clone();
    swapped.hops[0].lease = chain.hops[1].lease.clone();
    for (name, forged, status) in [
        ("other user", &other_user, StatusCode::FORBIDDEN),
        ("mfa attribute", &mfa, StatusCode::FORBIDDEN),
        ("wider child", &wider, StatusCode::FORBIDDEN),
        ("other agent", &other_agent, StatusCode::FORBIDDEN),
        (
            "child lease on the root hop",
            &swapped,
            StatusCode::FORBIDDEN,
        ),
        (
            "root lease twice",
            &root_lease_twice,
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let resp = h
            .authzen(None, with_pep(forged, &read, Some(PEP_SECRET)))
            .await;
        assert_eq!(resp.status(), status, "{name}");
        let err: Value = resp.json().await.unwrap();
        if status == StatusCode::FORBIDDEN {
            assert_eq!(err["error"], "chain_not_issued", "{name}: {err}");
        }
    }
    assert_eq!(
        audit_len(h.audit_entries().await),
        before,
        "refused chains write no audit records"
    );

    // The bearer path still works alongside.
    let resp = h
        .authzen(
            Some(&child.token),
            authzen_body("read_file", json!({"repo": "alice/public-site"})),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
}

/// A PEP's chain that this server issued is judged by the state of its leases: with a revoked
/// one the answer is a decision, `lease_revoked`, on the record, and no 403. A lease store that
/// cannot be read is a server fault, 500 `server_error`, and says nothing about the chain.
#[tokio::test]
async fn an_issued_chain_of_a_pep_with_a_dead_lease_is_a_decision_and_a_store_fault_a_500() {
    let h = Harness::start_tweaked(false, |cfg| {
        cfg.authzen.allow_unsigned_chain = true;
        cfg.peps = vec![attenuo_server::config::PepConfig::with_secret_sha256(
            "gateway",
            sha256_hex(PEP_SECRET),
        )];
    })
    .await;
    let root = h.mint_root("alice", "planner", &["github:*"]).await;
    let child = h
        .exchange(&root.token, "coder", &["github:read_file"])
        .await;
    let chain = h
        .state
        .tenants()
        .default_tenant()
        .keys()
        .verifier
        .verify(&child.token, time::OffsetDateTime::now_utc())
        .unwrap()
        .chain;
    let read =
        attenuo_core::ToolCall::new("github", "read_file", json!({"repo": "alice/public-site"}));
    let mut body = serde_json::to_value(authzen::to_request(&chain, &read)).unwrap();
    body["pep_id"] = json!("gateway");
    body["pep_secret"] = json!(PEP_SECRET);

    let resp = h.authzen(None, body.clone()).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.json::<Value>().await.unwrap()["decision"], true);

    // The child's lease alone, then its parent's.
    for lease in [&child.lease, &root.lease] {
        let resp = h
            .admin_post(
                &format!("/admin/leases/{lease}/revoke"),
                json!({"reason": "test"}),
            )
            .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let before = h.audit_entries().await.len();
        let resp = h.authzen(None, body.clone()).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let v: Value = resp.json().await.unwrap();
        assert_eq!(v["decision"], false, "{v}");
        assert_eq!(v["context"]["reason"], "lease_revoked", "{v}");
        let entries = h.audit_entries().await;
        assert_eq!(entries.len(), before + 1);
        let last = &entries.last().unwrap()["record"];
        assert_eq!(last["reason"], "lease_revoked", "{last}");
    }

    h.state
        .unscoped_leases()
        .with_connection(|c| {
            Ok(c.execute_batch("ALTER TABLE lease_bindings RENAME TO lease_bindings_away")?)
        })
        .unwrap();
    let resp = h.authzen(None, body).await;
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let v: Value = resp.json().await.unwrap();
    assert_eq!(v["error"], "server_error", "{v}");
    assert!(!v.to_string().contains("chain_not_issued"), "{v}");
}

/// Action search takes the same unsigned-chain path as evaluation: with `allow_unsigned_chain`,
/// a `[[peps]]` entry may search for a chain this server issued, and answers come from that
/// chain's capabilities. A PEP without its credentials, or a chain the server did not issue, is
/// refused as at evaluation. Each accepted search writes one `search` record for its chain (SR-117)
/// and a refused one writes none.
#[tokio::test]
async fn unsigned_authzen_chains_can_search_actions_from_a_pep() {
    let h = Harness::start_tweaked(false, |cfg| {
        cfg.authzen.allow_unsigned_chain = true;
        cfg.peps = vec![attenuo_server::config::PepConfig::with_secret_sha256(
            "gateway",
            sha256_hex(PEP_SECRET),
        )];
    })
    .await;
    let root = h.mint_root("alice", "planner", &["github:*"]).await;
    let child = h
        .exchange(&root.token, "coder", &["github:read_file"])
        .await;
    let chain = h
        .state
        .tenants()
        .default_tenant()
        .keys()
        .verifier
        .verify(&child.token, time::OffsetDateTime::now_utc())
        .unwrap()
        .chain;
    let call =
        attenuo_core::ToolCall::new("github", "read_file", json!({"repo": "alice/public-site"}));
    let search_body = |chain: &attenuo_core::DelegationChain, secret: Option<&str>| {
        let mut body = serde_json::to_value(authzen::to_request(chain, &call)).unwrap();
        let obj = body.as_object_mut().unwrap();
        obj.remove("action");
        obj.insert(
            "resource".into(),
            json!({"type": "mcp_server", "id": "github"}),
        );
        if let Some(s) = secret {
            obj.insert("pep_id".into(), json!("gateway"));
            obj.insert("pep_secret".into(), json!(s));
        }
        body
    };
    let search = |body: Value| {
        h.client
            .post(h.url("/access/v1/search/action"))
            .json(&body)
            .send()
    };
    let before = h.audit_entries().await.len();

    // Accepted: the issued child chain, from an authenticated PEP (body credentials).
    let resp = search(search_body(&chain, Some(PEP_SECRET))).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let b: Value = resp.json().await.unwrap();
    assert_eq!(
        b["results"],
        json!([{"name": "read_file", "properties": {"server": "github"}}]),
        "{b}"
    );
    assert_eq!(b["page"], json!({"next_token": "", "count": 1}), "{b}");
    // And with HTTP Basic: the root chain holds `github:*`, so more of the catalog is a result.
    let root_chain = attenuo_core::DelegationChain {
        originating_user: chain.originating_user.clone(),
        hops: chain.hops[..1].to_vec(),
    };
    let resp = h
        .client
        .post(h.url("/access/v1/search/action"))
        .basic_auth("gateway", Some(PEP_SECRET))
        .json(&search_body(&root_chain, None))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let b: Value = resp.json().await.unwrap();
    let names: Vec<&str> = b["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"read_file"), "{b}");

    // Refused: no PEP credentials, a wrong secret, and wrong Basic credentials.
    for (name, body) in [
        ("no credentials", search_body(&chain, None)),
        ("wrong secret", search_body(&chain, Some("wrong"))),
    ] {
        let resp = search(body).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{name}");
        assert_eq!(
            resp.json::<Value>().await.unwrap()["error"],
            "invalid_client",
            "{name}"
        );
    }
    let resp = h
        .client
        .post(h.url("/access/v1/search/action"))
        .basic_auth("gateway", Some("wrong"))
        .json(&search_body(&chain, None))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Refused: chains this server did not issue, built from real lease ids.
    let mut other_user = chain.clone();
    other_user.originating_user.subject = "bob".into();
    let mut wider = chain.clone();
    wider.hops[1].capabilities = root_chain.hops[0].capabilities.clone();
    for (name, forged) in [("other user", &other_user), ("wider child", &wider)] {
        let resp = search(search_body(forged, Some(PEP_SECRET))).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{name}");
        let err: Value = resp.json().await.unwrap();
        assert_eq!(err["error"], "chain_not_issued", "{name}: {err}");
    }

    let after = h.audit_entries().await;
    let written: Vec<&Value> = after[before..].iter().map(|e| &e["record"]).collect();
    assert_eq!(
        written.len(),
        2,
        "the two accepted searches write a record each, the refused ones none: {written:?}"
    );
    let chain_id = attenuo_core::chain_id_of(&chain).unwrap();
    for (r, agents) in written
        .iter()
        .zip([json!(["planner", "coder"]), json!(["planner"])])
    {
        assert_eq!(r["kind"], "search", "{r}");
        assert_eq!(r["tool"], "authzen.search", "{r}");
        assert_eq!(r["server"], "github", "{r}");
        assert_eq!(r["chain_id"], chain_id.as_str(), "{r}");
        assert_eq!(r["agents"], agents, "{r}");
    }
}

// ---------------------------------------------------------------------------------------------
// Scenario 5: audit verification, and tamper detection on a file-backed log.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn audit_verify_detects_tampering() {
    let h = Harness::start_with(true).await;
    let alice = h.mint_root("alice", "planner", &["github:*"]).await;
    h.call(
        &alice.token,
        "read_file",
        json!({"repo": "alice/public-site"}),
    )
    .await;
    h.call(
        &alice.token,
        "read_file",
        json!({"repo": "alice/private-salaries"}),
    )
    .await;

    let report = h.admin_get("/admin/audit/verify").await;
    assert_eq!(report["ok"], true);
    // token.root, admin.root_token, two calls, the allowed call's tool_result
    assert_eq!(report["entries"], 5);
    assert_eq!(report["first_bad_seq"], Value::Null);
    let cp = h.admin_get("/admin/audit/checkpoint").await;
    assert_eq!(cp["seq"], 5);
    assert_eq!(cp["hash"].as_str().unwrap().len(), 64);

    // Turn the recorded denial into an allow behind the server's back.
    let entries = h.audit_entries().await;
    let deny_seq = entries
        .iter()
        .find(|e| e["record"]["decision"] == "deny")
        .unwrap()["seq"]
        .as_u64()
        .unwrap();
    let conn = rusqlite::Connection::open(h.db_path.as_ref().unwrap()).unwrap();
    let changed = conn
        .execute(
            "UPDATE audit SET record_json = replace(record_json, '\"decision\":\"deny\"', \
             '\"decision\":\"allow\"'), decision = 'allow' WHERE seq = ?1",
            [deny_seq as i64],
        )
        .unwrap();
    assert_eq!(changed, 1);
    drop(conn);

    let report = h.admin_get("/admin/audit/verify").await;
    assert_eq!(report["ok"], false);
    assert_eq!(report["first_bad_seq"], deny_seq);
}

// ---------------------------------------------------------------------------------------------
// Scenario 6: tools/list is filtered to what the token could ever call.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn tools_list_is_filtered_for_child() {
    let h = Harness::start().await;
    let root = h.mint_root("alice", "planner", &["github:*"]).await;
    let child = h
        .exchange(&root.token, "coder", &["github:read_file"])
        .await;
    let mut all = h.list_tools(&root.token).await;
    all.sort();
    assert_eq!(all, vec!["create_issue", "delete_repo", "read_file"]);
    assert_eq!(h.list_tools(&child.token).await, vec!["read_file"]);
}

// ---------------------------------------------------------------------------------------------
// Scenario 7: policy hot reload.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn policy_reload_changes_decision_without_restart() {
    let h = Harness::start().await;
    let alice = h.mint_root("alice", "planner", &["github:*"]).await;
    let private = json!({"repo": "alice/private-salaries"});

    let before = h.call(&alice.token, "read_file", private.clone()).await;
    assert_eq!(denied_reason(&before), "policy_deny");

    std::fs::write(&h.policy_path, POLICY_ALL_READS).unwrap();
    let resp = h.admin_post("/admin/policies/reload", json!({})).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let v: Value = resp.json().await.unwrap();
    assert_eq!(v["policy_ids"], json!(["all_reads", "issues"]));

    let after = h.call(&alice.token, "read_file", private.clone()).await;
    assert!(allowed(&after), "{after}");

    // An invalid file is refused and the last good set stays in force.
    std::fs::write(
        &h.policy_path,
        "permit(principal, action == Action::\"github/no_such_tool\", resource);",
    )
    .unwrap();
    let resp = h.admin_post("/admin/policies/reload", json!({})).await;
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        resp.json::<Value>().await.unwrap()["error"],
        "policy_invalid"
    );
    assert!(allowed(&h.call(&alice.token, "read_file", private).await));
}

// ---------------------------------------------------------------------------------------------
// Admin auth, discovery, health.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn admin_routes_require_the_admin_token() {
    let h = Harness::start().await;
    for (method, path) in [
        ("POST", "/admin/root-token"),
        ("GET", "/admin/audit"),
        ("GET", "/admin/audit/verify"),
        ("POST", "/admin/policies/reload"),
        ("POST", "/admin/leases/x/revoke"),
    ] {
        let req = match method {
            "POST" => h.client.post(h.url(path)).json(&json!({})),
            _ => h.client.get(h.url(path)),
        };
        let resp = req.try_clone().unwrap().send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{path}");
        let resp = req.bearer_auth("wrong").send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{path}");
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["error"], "unauthorized");
    }
    // A delegation token is not an admin token.
    let alice = h.mint_root("alice", "planner", &["github:*"]).await;
    let resp = h
        .client
        .get(h.url("/admin/audit"))
        .bearer_auth(&alice.token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn jwks_verifies_issued_tokens_and_health_is_ok() {
    let h = Harness::start().await;
    let health: Value = h
        .client
        .get(h.url("/healthz"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["status"], "ok");

    let jwks: Value = h
        .client
        .get(h.url("/.well-known/jwks.json"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let key = &jwks["keys"][0];
    assert_eq!(key["kty"], "OKP");
    assert_eq!(key["crv"], "Ed25519");
    assert_eq!(key["alg"], "EdDSA");
    assert_eq!(key["kid"].as_str().unwrap().len(), 22);

    // Rebuild a PEM from the JWK alone and verify a token with it, as a third party would.
    use base64::Engine;
    let x = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(key["x"].as_str().unwrap())
        .unwrap();
    let mut spki = hex::decode("302a300506032b6570032100").unwrap();
    spki.extend_from_slice(&x);
    let pem = format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        base64::engine::general_purpose::STANDARD.encode(&spki)
    );
    let verifier =
        attenuo_token::Verifier::from_public_pem("https://attenuo.test", "attenuo-test", 8, &pem)
            .unwrap();
    let alice = h.mint_root("alice", "planner", &["github:read_file"]).await;
    let verified = verifier
        .verify(&alice.token, time::OffsetDateTime::now_utc())
        .unwrap();
    assert_eq!(verified.chain.originating_user.subject, "alice");

    // An unauthenticated proxy call is a 401 with JSON-RPC -32001.
    let resp = h
        .client
        .post(h.url("/mcp/github"))
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

// ---------------------------------------------------------------------------------------------
// Scenario 7: lease renewal and expiry.
// ---------------------------------------------------------------------------------------------

use attenuo_core::LeaseId;
use time::{Duration, OffsetDateTime};

impl Harness {
    fn lease_expiry(&self, lease: &str) -> OffsetDateTime {
        self.state
            .tenants()
            .default_tenant()
            .stores
            .leases
            .get(&LeaseId::new(lease))
            .unwrap()
            .unwrap()
            .expires_at
    }

    /// Force a lease's expiry, as if time had passed since the last renewal.
    fn set_lease_expiry(&self, lease: &str, at: OffsetDateTime) {
        self.state
            .tenants()
            .default_tenant()
            .stores
            .leases
            .renew(&LeaseId::new(lease), at, OffsetDateTime::now_utc())
            .unwrap();
    }

    async fn renew_raw(&self, token: Option<&str>) -> reqwest::Response {
        let mut req = self.client.post(self.url("/token/renew"));
        if let Some(t) = token {
            req = req.bearer_auth(t);
        }
        req.send().await.unwrap()
    }
}

fn near(a: OffsetDateTime, b: OffsetDateTime) -> bool {
    (a - b).abs() < Duration::seconds(5)
}

#[tokio::test]
async fn leases_are_issued_with_the_lease_interval_not_the_token_ttl() {
    let h = Harness::start().await;
    let now = OffsetDateTime::now_utc();
    let root = h.mint_root("alice", "planner", &["github:*"]).await;
    // Default token TTL is 900 s, default lease interval 300 s.
    assert!(near(
        h.lease_expiry(&root.lease),
        now + Duration::seconds(300)
    ));
    let child = h
        .exchange(&root.token, "coder", &["github:read_file"])
        .await;
    assert!(near(
        h.lease_expiry(&child.lease),
        now + Duration::seconds(300)
    ));
}

#[tokio::test]
async fn renew_extends_by_the_interval_and_is_audited() {
    let h = Harness::start().await;
    let root = h.mint_root("alice", "planner", &["github:*"]).await;
    let soon = OffsetDateTime::now_utc() + Duration::seconds(20);
    h.set_lease_expiry(&root.lease, soon);

    let resp = h.renew_raw(Some(&root.token)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()["cache-control"], "no-store");
    let v: Value = resp.json().await.unwrap();
    assert_eq!(v["lease"], json!(root.lease));
    let expires_at = OffsetDateTime::parse(
        v["expires_at"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    assert!(near(
        expires_at,
        OffsetDateTime::now_utc() + Duration::seconds(300)
    ));
    assert_eq!(h.lease_expiry(&root.lease), expires_at);
    assert!((298..=300).contains(&v["expires_in"].as_i64().unwrap()));

    let entries = h.audit_entries().await;
    let last = entries.last().unwrap();
    assert_eq!(last["record"]["tool"], "lease.renew");
    assert_eq!(last["record"]["reason"], "lease_renewed");
    assert_eq!(last["record"]["server"], "attenuo");
}

#[tokio::test]
async fn renew_never_goes_beyond_token_expiry() {
    let h = Harness::start().await;
    let resp = h
        .admin_post(
            "/admin/root-token",
            json!({"subject": "alice", "issuer": "https://idp.example", "agent": "planner",
                   "capabilities": ["github:*"], "ttl_seconds": 100}),
        )
        .await;
    let v: Value = resp.json().await.unwrap();
    let token = v["access_token"].as_str().unwrap();
    let lease = v["lease"].as_str().unwrap();
    // Issued lease is capped by the 100 s token, not the 300 s interval.
    let issued_exp = h.lease_expiry(lease);
    assert!(near(
        issued_exp,
        OffsetDateTime::now_utc() + Duration::seconds(100)
    ));
    h.set_lease_expiry(lease, OffsetDateTime::now_utc() + Duration::seconds(10));

    let resp = h.renew_raw(Some(token)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let renewed = h.lease_expiry(lease);
    assert!(
        near(renewed, issued_exp) && renewed <= issued_exp + Duration::seconds(1),
        "{renewed} vs token exp {issued_exp}"
    );
}

#[tokio::test]
async fn renew_never_goes_beyond_the_parent_lease() {
    let h = Harness::start().await;
    let root = h.mint_root("alice", "planner", &["github:*"]).await;
    let child = h
        .exchange(&root.token, "coder", &["github:read_file"])
        .await;
    let parent_exp = OffsetDateTime::now_utc() + Duration::seconds(60);
    h.set_lease_expiry(&root.lease, parent_exp);
    h.set_lease_expiry(
        &child.lease,
        OffsetDateTime::now_utc() + Duration::seconds(5),
    );

    let resp = h.renew_raw(Some(&child.token)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(h.lease_expiry(&child.lease), parent_exp);
    // Renewing the child did not touch the parent.
    assert_eq!(h.lease_expiry(&root.lease), parent_exp);
}

#[tokio::test]
async fn unrenewed_lease_denies_even_though_the_jwt_is_valid() {
    let h = Harness::start().await;
    let root = h.mint_root("alice", "planner", &["github:*"]).await;
    let args = json!({"repo": "alice/public-site"});
    assert!(allowed(
        &h.call(&root.token, "read_file", args.clone()).await
    ));

    // The agent stops renewing: the lease lapses while the token is still good for minutes.
    h.set_lease_expiry(
        &root.lease,
        OffsetDateTime::now_utc() - Duration::seconds(1),
    );
    let denied = h.call(&root.token, "read_file", args.clone()).await;
    assert_eq!(denied_reason(&denied), "lease_expired");
    assert_eq!(h.upstream.recorded_calls().len(), 1);

    // tools/list needs a live lease as well.
    let resp = h
        .client
        .post(h.url("/mcp/github"))
        .bearer_auth(&root.token)
        .json(&json!({"jsonrpc": "2.0", "id": 7, "method": "tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Renewing revives it (the lease lapsed but was not revoked).
    assert_eq!(
        h.renew_raw(Some(&root.token)).await.status(),
        StatusCode::OK
    );
    assert!(allowed(&h.call(&root.token, "read_file", args).await));
}

#[tokio::test]
async fn expired_parent_blocks_child_renewal_and_calls() {
    let h = Harness::start().await;
    let root = h.mint_root("alice", "planner", &["github:*"]).await;
    let child = h
        .exchange(&root.token, "coder", &["github:read_file"])
        .await;
    h.set_lease_expiry(
        &root.lease,
        OffsetDateTime::now_utc() - Duration::seconds(1),
    );

    let resp = h.renew_raw(Some(&child.token)).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let err: Value = resp.json().await.unwrap();
    assert_eq!(err["error"], "invalid_grant");
    assert!(err["detail"].as_str().unwrap().contains("lease_expired"));
    assert_eq!(err["code"], "lease_expired", "{err}");

    let denied = h
        .call(&child.token, "read_file", json!({"repo": "alice/public-x"}))
        .await;
    assert_eq!(denied_reason(&denied), "lease_expired");

    // Renewing the parent restores both.
    assert_eq!(
        h.renew_raw(Some(&root.token)).await.status(),
        StatusCode::OK
    );
    assert_eq!(
        h.renew_raw(Some(&child.token)).await.status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn revoked_lease_cannot_be_renewed_and_token_problems_are_401() {
    let h = Harness::start().await;
    let root = h.mint_root("alice", "planner", &["github:*"]).await;
    let child = h
        .exchange(&root.token, "coder", &["github:read_file"])
        .await;
    h.admin_post(
        &format!("/admin/leases/{}/revoke", root.lease),
        json!({"reason": "logout"}),
    )
    .await;
    let before = h.lease_expiry(&child.lease);

    for token in [&root.token, &child.token] {
        let resp = h.renew_raw(Some(token)).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let err: Value = resp.json().await.unwrap();
        assert_eq!(err["error"], "invalid_grant");
        assert!(err["detail"].as_str().unwrap().contains("lease_revoked"));
    }
    assert_eq!(h.lease_expiry(&child.lease), before, "no extension");

    assert_eq!(
        h.renew_raw(None).await.status(),
        StatusCode::UNAUTHORIZED,
        "no bearer"
    );
    assert_eq!(
        h.renew_raw(Some("not.a.jwt")).await.status(),
        StatusCode::UNAUTHORIZED
    );
    // The admin token is not a delegation token.
    assert_eq!(
        h.renew_raw(Some(ADMIN)).await.status(),
        StatusCode::UNAUTHORIZED
    );
}

/// A refused renewal of a verified token leaves one `deny` record against its chain, tool
/// `lease.renew`, whose id the 400 carries.
async fn refused_renewal_record(h: &Harness, token: &str, reason: &str) -> Value {
    let before = h.audit_entries().await.len();
    let resp = h.renew_raw(Some(token)).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let id = resp.headers()["x-attenuo-decision-id"]
        .to_str()
        .unwrap()
        .to_string();
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["error"], "invalid_grant", "{body}");
    assert!(body["detail"].as_str().unwrap().contains(reason), "{body}");
    assert_eq!(body["code"], reason, "{body}");
    assert_eq!(body["decision_id"], id, "{body}");
    let entries = h.audit_entries().await;
    assert_eq!(entries.len(), before + 1, "exactly one record");
    let r = entries.last().unwrap()["record"].clone();
    assert_eq!(r["id"], id);
    assert_eq!(r["decision"], "deny");
    assert_eq!(r["kind"], "decision");
    assert_eq!(r["reason"], reason);
    assert_eq!(r["server"], "attenuo");
    assert_eq!(r["tool"], "lease.renew");
    r
}

/// Refused renewals of a token that verified are audited with the lease reason: the token's
/// own lease revoked, an ancestor revoked, an ancestor expired. A successful renewal is
/// unchanged (one `allow` of kind `lease_renew`, no decision id).
#[tokio::test]
async fn refused_renewals_are_audited_against_the_token_chain() {
    let h = Harness::start().await;
    let root = h.mint_root("alice", "planner", &["github:*"]).await;
    let child = h
        .exchange(&root.token, "coder", &["github:read_file"])
        .await;

    // The token's own lease revoked.
    h.admin_post(
        &format!("/admin/leases/{}/revoke", child.lease),
        json!({"reason": "test"}),
    )
    .await;
    let r = refused_renewal_record(&h, &child.token, "lease_revoked").await;
    assert_eq!(r["agents"], json!(["planner", "coder"]));
    assert_eq!(r["originating_subject"], "alice");

    // An ancestor revoked: the root's lease, refusing a second child.
    let other = h
        .exchange(&root.token, "reviewer", &["github:read_file"])
        .await;
    h.admin_post(
        &format!("/admin/leases/{}/revoke", root.lease),
        json!({"reason": "test"}),
    )
    .await;
    let r = refused_renewal_record(&h, &other.token, "lease_revoked").await;
    assert_eq!(r["agents"], json!(["planner", "reviewer"]));

    // An ancestor that stopped renewing.
    let bob = h.mint_root("bob", "planner", &["github:*"]).await;
    let bob_child = h.exchange(&bob.token, "coder", &["github:read_file"]).await;
    h.set_lease_expiry(&bob.lease, OffsetDateTime::now_utc() - Duration::seconds(1));
    let r = refused_renewal_record(&h, &bob_child.token, "lease_expired").await;
    assert_eq!(r["originating_subject"], "bob");

    // A successful renewal is as before: one `allow` record, no decision id.
    let before = h.audit_entries().await.len();
    let resp = h.renew_raw(Some(&bob.token)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers().get("x-attenuo-decision-id").is_none());
    let body: Value = resp.json().await.unwrap();
    assert!(body.get("decision_id").is_none(), "{body}");
    let entries = h.audit_entries().await;
    assert_eq!(entries.len(), before + 1);
    let r = &entries.last().unwrap()["record"];
    assert_eq!(r["decision"], "allow");
    assert_eq!(r["kind"], "lease_renew");
    assert_eq!(r["reason"], "lease_renewed");
    assert_eq!(r["tool"], "lease.renew");

    // `audit tail --tool lease.renew --decision deny` finds the three refusals and nothing
    // else.
    let refused = h
        .admin_get("/admin/audit?tool=lease.renew&decision=deny&limit=100")
        .await;
    let reasons: Vec<&str> = refused["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["record"]["reason"].as_str().unwrap())
        .collect();
    assert_eq!(reasons, ["lease_revoked", "lease_revoked", "lease_expired"]);

    assert_eq!(h.admin_get("/admin/audit/verify").await["ok"], true);
    let metrics = h.state.metrics.render();
    for (reason, n) in [("lease_revoked", 2), ("lease_expired", 1)] {
        assert!(
            metrics.contains(&format!(
                "attenuo_decisions_total{{decision=\"deny\",reason=\"{reason}\"}} {n}\n"
            )),
            "{reason}: {metrics}"
        );
    }
}

/// A renewal whose token does not verify (garbage, a forged signature, the admin token, no
/// token) is a 401 and a log line only (SR-18): no record, no decision id, no metric.
#[tokio::test]
async fn unverified_renewals_leave_no_record() {
    let h = Harness::start().await;
    let root = h.mint_root("alice", "planner", &["github:*"]).await;
    h.admin_post(
        &format!("/admin/leases/{}/revoke", root.lease),
        json!({"reason": "test"}),
    )
    .await;
    let before = h.audit_entries().await.len();
    let (head, sig) = root.token.rsplit_once('.').unwrap();
    let flipped = if sig.starts_with('A') { 'B' } else { 'A' };
    let forged = format!("{head}.{flipped}{}", &sig[1..]);
    for token in [
        Some("not-a-token"),
        Some(forged.as_str()),
        Some(ADMIN),
        None,
    ] {
        let resp = h.renew_raw(token).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert!(resp.headers().get("x-attenuo-decision-id").is_none());
        let body: Value = resp.json().await.unwrap();
        assert!(body.get("decision_id").is_none(), "{body}");
    }
    assert_eq!(h.audit_entries().await.len(), before);
    assert!(!h
        .state
        .metrics
        .render()
        .contains("decision=\"deny\",reason=\"lease_"));
}

#[tokio::test]
async fn revoked_token_cannot_list_tools_over_the_proxy() {
    let h = Harness::start().await;
    let root = h.mint_root("alice", "planner", &["github:*"]).await;
    assert!(!h.list_tools(&root.token).await.is_empty());
    h.admin_post(
        &format!("/admin/leases/{}/revoke", root.lease),
        json!({"reason": "x"}),
    )
    .await;
    let resp = h
        .client
        .post(h.url("/mcp/github"))
        .bearer_auth(&root.token)
        .json(&json!({"jsonrpc": "2.0", "id": 7, "method": "tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let resp = h
        .client
        .get(h.url("/mcp/github"))
        .bearer_auth(&root.token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

/// LangChain's MCP adapter opens a session per call, so after a revocation its next call fails
/// at `initialize`, before any `tools/call`. That refusal is a `deny` record with the lease
/// reason, the verified token's subject and chain, and the proxied server, and it is counted in
/// `decisions_total`. A token that does not verify leaves no record.
#[tokio::test]
async fn initialize_on_a_revoked_lease_is_audited() {
    let h = Harness::start().await;
    let root = h.mint_root("alice", "planner", &["github:*"]).await;
    let child = h
        .exchange(&root.token, "coder", &["github:read_file"])
        .await;
    h.admin_post(
        &format!("/admin/leases/{}/revoke", root.lease),
        json!({"reason": "agent session compromised"}),
    )
    .await;
    let before = h.audit_entries().await;
    assert_eq!(
        before.last().unwrap()["record"]["tool"],
        "admin.lease.revoke"
    );

    let initialize = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                   "clientInfo": {"name": "langchain-mcp-adapters", "version": "0"}}});
    let open = |token: String| {
        let req = h
            .client
            .post(h.url("/mcp/github"))
            .header("accept", "application/json, text/event-stream")
            .bearer_auth(token)
            .json(&initialize);
        async move { req.send().await.unwrap() }
    };
    let resp = open(child.token.clone()).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let decision_id = resp.headers()["x-attenuo-decision-id"]
        .to_str()
        .unwrap()
        .to_string();
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["error"]["data"]["reason"], "lease_revoked");
    assert_eq!(body["error"]["data"]["decision_id"], decision_id);

    let after = h.audit_entries().await;
    assert_eq!(after.len(), before.len() + 1);
    let r = &after.last().unwrap()["record"];
    assert_eq!(r["id"], decision_id);
    assert_eq!(r["decision"], "deny");
    assert_eq!(r["reason"], "lease_revoked");
    assert_eq!(r["originating_subject"], "alice");
    assert_eq!(r["agents"], json!(["planner", "coder"]));
    assert_eq!(r["server"], "github");
    assert_eq!(r["tool"], "initialize");
    assert_eq!(r["leases"], json!([root.lease, child.lease]));
    assert_eq!(h.admin_get("/admin/audit/verify").await["ok"], true);
    assert!(h
        .state
        .metrics
        .render()
        .contains("attenuo_decisions_total{decision=\"deny\",reason=\"lease_revoked\"} 1\n"));

    // Unauthenticated noise leaves no record: garbage, and the child token with its signature
    // changed.
    let (head, sig) = child.token.rsplit_once('.').unwrap();
    let flipped = if sig.starts_with('A') { 'B' } else { 'A' };
    let forged = format!("{head}.{flipped}{}", &sig[1..]);
    for token in ["not-a-token".to_string(), forged] {
        let resp = open(token).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert!(resp.headers().get("x-attenuo-decision-id").is_none());
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["error"]["data"]["reason"], "invalid_token");
    }
    assert_eq!(h.audit_entries().await.len(), after.len());
    assert!(h.upstream.recorded_methods().is_empty());
}

/// A client that keeps retrying `initialize` on a revoked lease (LangChain's adapter, retried)
/// is refused with 401 every time, but leaves one `deny` record per chain, tool and reason per
/// minute: the others are counted in `audit_records_suppressed_total{tool,reason}`, not in
/// `decisions_total`, and their 401 names the first record. Refused renewals and exchanges are
/// decided requests and stay one record each.
#[tokio::test]
async fn retried_initialize_on_a_revoked_lease_leaves_one_record() {
    let h = Harness::start().await;
    let root = h.mint_root("alice", "planner", &["github:*"]).await;
    let child = h
        .exchange(&root.token, "coder", &["github:read_file"])
        .await;
    h.admin_post(
        &format!("/admin/leases/{}/revoke", root.lease),
        json!({"reason": "agent session compromised"}),
    )
    .await;
    let before = h.audit_entries().await.len();

    let initialize = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                   "clientInfo": {"name": "langchain-mcp-adapters", "version": "0"}}});
    const N: usize = 4;
    let mut named = Vec::new();
    for _ in 0..N {
        let resp = h
            .client
            .post(h.url("/mcp/github"))
            .header("accept", "application/json, text/event-stream")
            .bearer_auth(&child.token)
            .json(&initialize)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let header = resp.headers()["x-attenuo-decision-id"]
            .to_str()
            .unwrap()
            .to_string();
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["error"]["data"]["reason"], "lease_revoked");
        assert_eq!(body["error"]["data"]["decision_id"], header);
        named.push(header);
    }
    let after = h.audit_entries().await;
    assert_eq!(after.len(), before + 1, "exactly one record");
    let r = &after.last().unwrap()["record"];
    assert_eq!(r["tool"], "initialize");
    assert_eq!(r["reason"], "lease_revoked");
    assert_eq!(r["agents"], json!(["planner", "coder"]));
    assert!(named.iter().all(|id| r["id"] == *id), "{named:?}");
    let metrics = h.state.metrics.render();
    assert!(
        metrics.contains("attenuo_decisions_total{decision=\"deny\",reason=\"lease_revoked\"} 1\n"),
        "{metrics}"
    );
    assert!(
        metrics.contains(&format!(
            "attenuo_audit_records_suppressed_total{{tool=\"initialize\",reason=\"lease_revoked\"}} {}\n",
            N - 1
        )),
        "{metrics}"
    );

    // Renewals and exchanges refused on the same revoked chain are decisions: one record each.
    for _ in 0..3 {
        refused_renewal_record(&h, &child.token, "lease_revoked").await;
    }
    // The same actor three times: a refused exchange does not use up the (parent, actor) slot.
    for actor in ["reviewer"; 3] {
        let before = h.audit_entries().await.len();
        let resp = h
            .exchange_raw(&child.token, actor, &["github:read_file"])
            .await;
        let r = refused_exchange_record(&h, resp, ("invalid_grant", "")).await;
        assert_eq!(r["reason"], "lease_revoked");
        assert_eq!(h.audit_entries().await.len(), before + 1);
    }
    assert_eq!(h.audit_entries().await.len(), before + 7);
    let metrics = h.state.metrics.render();
    assert!(
        metrics.contains("attenuo_decisions_total{decision=\"deny\",reason=\"lease_revoked\"} 7\n"),
        "{metrics}"
    );
    assert!(!metrics.contains("tool=\"lease.renew\""), "{metrics}");
    assert!(!metrics.contains("tool=\"token.exchange\""), "{metrics}");
    assert_eq!(h.admin_get("/admin/audit/verify").await["ok"], true);
}

/// `[proxy] record_window_seconds` sets the window: at 1 s, a refused `initialize` 1.1 s after
/// the first gets its own record, where the default minute would count it instead (above).
/// A window of 0 refuses to start, naming the key.
#[tokio::test]
async fn record_window_seconds_sets_the_lease_refusal_window() {
    let h = Harness::start_tweaked(false, |cfg| cfg.proxy.record_window_seconds = 1).await;
    let root = h.mint_root("alice", "planner", &["github:*"]).await;
    h.admin_post(
        &format!("/admin/leases/{}/revoke", root.lease),
        json!({"reason": "agent session compromised"}),
    )
    .await;
    let before = h.audit_entries().await.len();
    let initialize = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                   "clientInfo": {"name": "t", "version": "0"}}});
    let refuse = || async {
        let resp = h
            .client
            .post(h.url("/mcp/github"))
            .header("accept", "application/json, text/event-stream")
            .bearer_auth(&root.token)
            .json(&initialize)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        resp.headers()["x-attenuo-decision-id"]
            .to_str()
            .unwrap()
            .to_string()
    };
    let first = refuse().await;
    // Within the second: still one record.
    assert_eq!(refuse().await, first);
    assert_eq!(h.audit_entries().await.len(), before + 1);
    // Past the one-second window, on the server's clock.
    h.clock.advance(std::time::Duration::from_millis(1_100));
    let second = refuse().await;
    assert_ne!(second, first);
    let after = h.audit_entries().await;
    assert_eq!(after.len(), before + 2, "a record per window");
    assert_eq!(after.last().unwrap()["record"]["id"], second);
    assert_eq!(after.last().unwrap()["record"]["tool"], "initialize");
    let metrics = h.state.metrics.render();
    assert!(
        metrics.contains(
            "attenuo_audit_records_suppressed_total{tool=\"initialize\",reason=\"lease_revoked\"} 1\n"
        ),
        "{metrics}"
    );

    let mut cfg = Config::default();
    cfg.proxy.record_window_seconds = 0;
    let err = attenuo_server::build(&cfg)
        .err()
        .expect("refused")
        .to_string();
    assert_eq!(
        err,
        "[proxy] record_window_seconds must be between 1 and 3600, not 0"
    );
}

/// SR-28: a listen stream the proxy cuts because its lease was revoked leaves one `deny`
/// record of `stream.end` against the token's chain and the session's hash tag, so the log
/// tells a revoked stream from a dropped one. The final event names the record.
#[tokio::test]
async fn a_listen_stream_cut_by_revocation_is_audited() {
    use futures_util::StreamExt;
    let h = Harness::start_against(
        false,
        FakeMcpServer::new(TOOLS).with_listen_stream(true),
        |cfg| cfg.proxy.stream_recheck_seconds = 1,
    )
    .await;
    let root = h.mint_root("alice", "planner", &["github:*"]).await;
    let init = h
        .client
        .post(h.url("/mcp/github"))
        .header("accept", "application/json, text/event-stream")
        .bearer_auth(&root.token)
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}))
        .send()
        .await
        .unwrap();
    assert_eq!(init.status(), StatusCode::OK);
    let sid = init.headers()["mcp-session-id"]
        .to_str()
        .unwrap()
        .to_owned();
    let resp = h
        .client
        .get(h.url("/mcp/github"))
        .header("accept", "text/event-stream")
        .header("mcp-session-id", &sid)
        .bearer_auth(&root.token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mut stream = resp.bytes_stream();
    let mut text = String::new();
    while !text.contains("\n\n") {
        let chunk = tokio::time::timeout(std::time::Duration::from_secs(5), stream.next())
            .await
            .expect("first event")
            .expect("stream open")
            .unwrap();
        text.push_str(std::str::from_utf8(&chunk).unwrap());
    }
    assert!(text.contains("listening"), "{text}");

    h.admin_post(
        &format!("/admin/leases/{}/revoke", root.lease),
        json!({"reason": "incident"}),
    )
    .await;
    let before = h.audit_entries().await.len();
    // The re-check is a tokio interval of `stream_recheck_seconds` (whole seconds): tokio
    // time is moved past its next tick instead of this test sleeping up to a second for it,
    // and runs again before the wait for the stream's end. Paused for that wait, the runtime
    // could jump to the wait's own deadline while the end is still on the socket, when no
    // other timer is pending.
    tokio::time::pause();
    tokio::time::advance(std::time::Duration::from_secs(1)).await;
    tokio::time::resume();
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while let Some(Ok(chunk)) = stream.next().await {
            text.push_str(std::str::from_utf8(&chunk).unwrap());
        }
    })
    .await
    .expect("the stream ends after the revocation");
    let last: Value = serde_json::from_str(
        text.split("\n\n")
            .filter_map(|e| e.lines().find_map(|l| l.strip_prefix("data: ")))
            .last()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(last["error"]["code"], -32001);
    assert_eq!(last["error"]["data"]["reason"], "lease_revoked");

    let after = h.audit_entries().await;
    assert_eq!(after.len(), before + 1);
    let r = &after.last().unwrap()["record"];
    assert_eq!(r["decision"], "deny");
    assert_eq!(r["reason"], "lease_revoked");
    assert_eq!(r["tool"], "stream.end");
    assert_eq!(r["server"], "github");
    assert_eq!(r["originating_subject"], "alice");
    assert_eq!(r["leases"], json!([root.lease]));
    assert_eq!(r["session_id"], attenuo_proxy::session::session_tag(&sid));
    assert_eq!(last["error"]["data"]["decision_id"], r["id"]);
    assert_eq!(h.admin_get("/admin/audit/verify").await["ok"], true);
    assert!(h
        .state
        .metrics
        .render()
        .contains("attenuo_decisions_total{decision=\"deny\",reason=\"lease_revoked\"} 1\n"));
    // The stream is counted once by cause; nothing was suppressed (one stream, one record).
    let ended = "attenuo_proxy_streams_ended_total{cause=\"lease_revoked\"} 1\n";
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !h.state.metrics.render().contains(ended) && std::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let text = h.state.metrics.render();
    assert!(text.contains(ended), "{text}");
    assert!(text.contains("attenuo_proxy_streams_ended_total{cause=\"client_disconnect\"} 0\n"));
    assert!(text.contains(
        "attenuo_audit_records_suppressed_total{tool=\"stream.end\",reason=\"lease_revoked\"} 0\n"
    ));
}

#[tokio::test]
async fn resources_and_unknown_methods_are_authorized_through_the_pipeline() {
    let h = Harness::start().await;
    let root = h.mint_root("alice", "planner", &["github:read_file"]).await;
    let denied = h
        .rpc(
            &root.token,
            json!({"jsonrpc": "2.0", "id": 3, "method": "resources/read",
                   "params": {"uri": "file:///etc/passwd"}}),
        )
        .await;
    assert_eq!(denied_reason(&denied), "capability_denied");
    let denied = h
        .rpc(
            &root.token,
            json!({"jsonrpc": "2.0", "id": 4, "method": "vendor/x", "params": {}}),
        )
        .await;
    assert_eq!(denied_reason(&denied), "capability_denied");
    assert!(h.upstream.recorded_methods().is_empty());
    // Both decisions are in the audit log under the method name.
    let entries = h.audit_entries().await;
    let tools: Vec<&str> = entries
        .iter()
        .filter_map(|e| e["record"]["tool"].as_str())
        .collect();
    assert!(tools.contains(&"resources/read") && tools.contains(&"vendor/x"));
}

/// A parent token delegates to a given actor once; other actors are unaffected.
#[tokio::test]
async fn exchanging_the_same_parent_for_the_same_actor_twice_is_refused() {
    let h = Harness::start().await;
    let root = h.mint_root("alice", "planner", &["github:*"]).await;
    // A refused exchange (it asks for more than the parent holds) does not use up the slot.
    let refused = h
        .exchange_raw(&root.token, "coder", &["gitlab:read_file"])
        .await;
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    let _coder = h
        .exchange(&root.token, "coder", &["github:read_file"])
        .await;
    let resp = h
        .exchange_raw(&root.token, "coder", &["github:read_file"])
        .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["error"], "invalid_grant", "{body}");
    assert_eq!(body["error_description"], "replayed", "{body}");
    // A different actor from the same parent is fine.
    let _reviewer = h
        .exchange(&root.token, "reviewer", &["github:read_file"])
        .await;
}

/// Exchange with an extra `may_act` for the child, authenticating as `actor`.
async fn exchange_with_may_act(
    h: &Harness,
    parent: &str,
    actor: &str,
    may_act: Value,
) -> reqwest::Response {
    h.client
        .post(h.url("/token"))
        .json(&json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": parent,
            "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
            "actor": actor,
            "authorization_details": [{"type": "attenuo_capabilities",
                "capabilities": [{"server": "github", "tool": "read_file"}]}],
            "client_id": actor,
            "client_secret": agent_secret(actor),
            "may_act": may_act,
        }))
        .send()
        .await
        .unwrap()
}

async fn error_description(resp: reqwest::Response) -> (StatusCode, String) {
    let status = resp.status();
    let v: Value = resp.json().await.unwrap();
    (
        status,
        v["error_description"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
    )
}

/// RFC 8693 §4.4: `may_act` on the parent lists who may exchange it.
#[tokio::test]
async fn may_act_on_the_parent_limits_who_may_exchange_it() {
    let h = Harness::start().await;
    let resp = h
        .admin_post(
            "/admin/root-token",
            json!({"subject": "alice", "issuer": "https://idp.example", "agent": "planner",
                   "capabilities": ["github:*"], "may_act": ["coder"]}),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let root: Value = resp.json().await.unwrap();
    let root = root["access_token"].as_str().unwrap();
    let claims = h
        .state
        .tenants()
        .default_tenant()
        .keys()
        .verifier
        .verify(root, time::OffsetDateTime::now_utc())
        .unwrap()
        .claims;
    assert_eq!(claims.may_act.unwrap().sub, ["coder"]);

    // Unlisted (and properly authenticated) actor: refused.
    let resp = h
        .exchange_raw(root, "reviewer", &["github:read_file"])
        .await;
    assert_eq!(
        error_description(resp).await,
        (StatusCode::BAD_REQUEST, "actor_not_permitted".into())
    );
    // Listed actor: fine. It sets the child's own may_act.
    let resp = exchange_with_may_act(&h, root, "coder", json!({"sub": ["x"]})).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let child: Value = resp.json().await.unwrap();
    let child = child["access_token"].as_str().unwrap();
    let resp = h
        .exchange_raw(child, "reviewer", &["github:read_file"])
        .await;
    assert_eq!(
        error_description(resp).await,
        (StatusCode::BAD_REQUEST, "actor_not_permitted".into())
    );
    h.exchange(child, "x", &["github:read_file"]).await;

    // Without may_act, anyone authenticated may exchange (the behaviour before may_act).
    let open = h.mint_root("bob", "planner", &["github:*"]).await;
    h.exchange(&open.token, "reviewer", &["github:read_file"])
        .await;
}

/// The refused exchange's response names the audit record, in the header and the body; the
/// record is the log's last entry. Returns the record.
async fn refused_exchange_record(
    h: &Harness,
    resp: reqwest::Response,
    want: (&str, &str),
) -> Value {
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let id = resp.headers()["x-attenuo-decision-id"]
        .to_str()
        .unwrap()
        .to_string();
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["error"], want.0, "{body}");
    assert_eq!(
        body["error_description"].as_str().unwrap_or_default(),
        want.1,
        "{body}"
    );
    assert_eq!(body["decision_id"], id, "{body}");
    let entries = h.audit_entries().await;
    let r = entries.last().unwrap()["record"].clone();
    assert_eq!(r["id"], id);
    assert_eq!(r["decision"], "deny");
    assert_eq!(r["kind"], "decision");
    assert_eq!(r["server"], "attenuo");
    assert_eq!(r["tool"], "token.exchange");
    assert_eq!(r["originating_subject"], "alice");
    r
}

/// A refused exchange whose subject token verified is audited: one `deny` record against the
/// parent chain, with a fixed reason code, whose id the 400 carries.
#[tokio::test]
async fn refused_exchanges_are_audited_against_the_parent_chain() {
    let h = Harness::start().await;
    let root = h.mint_root("alice", "planner", &["github:*"]).await;
    let child = h
        .exchange(&root.token, "coder", &["github:read_file"])
        .await;

    // Widening: the child asks for more than it holds.
    let before = h.audit_entries().await.len();
    let resp = h.exchange_raw(&child.token, "sneaky", &["github:*"]).await;
    let r = refused_exchange_record(&h, resp, ("invalid_scope", "")).await;
    assert_eq!(h.audit_entries().await.len(), before + 1);
    assert_eq!(r["reason"], "exchange_widening");
    assert_eq!(r["agents"], json!(["planner", "coder"]));
    assert_eq!(r["leases"], json!([root.lease, child.lease]));
    assert_eq!(r["chain_id"], root.lease);
    assert_eq!(r["chain_depth"], 2);

    // An authenticated agent naming another agent as the actor.
    let resp = h
        .exchange_as(
            &root.token,
            "reviewer",
            &["github:read_file"],
            Some(("sneaky", "sneaky-secret")),
        )
        .await;
    let r = refused_exchange_record(&h, resp, ("invalid_request", "actor_mismatch")).await;
    assert_eq!(r["reason"], "exchange_actor_mismatch");
    assert_eq!(r["agents"], json!(["planner"]));

    // A cycle back to an agent above.
    let resp = h
        .exchange_raw(&child.token, "coder", &["github:read_file"])
        .await;
    let r = refused_exchange_record(&h, resp, ("invalid_request", "duplicate_actor")).await;
    assert_eq!(r["reason"], "exchange_duplicate_actor");

    // A second delegation of the same parent to the same actor.
    let resp = h
        .exchange_raw(&root.token, "coder", &["github:read_file"])
        .await;
    let r = refused_exchange_record(&h, resp, ("invalid_grant", "replayed")).await;
    assert_eq!(r["reason"], "exchange_replayed");

    // A revoked parent cannot delegate.
    h.admin_post(
        &format!("/admin/leases/{}/revoke", root.lease),
        json!({"reason": "test"}),
    )
    .await;
    let resp = h
        .exchange_raw(&child.token, "reviewer", &["github:read_file"])
        .await;
    let r = refused_exchange_record(&h, resp, ("invalid_grant", "")).await;
    assert_eq!(r["reason"], "lease_revoked");
    assert_eq!(r["agents"], json!(["planner", "coder"]));

    assert_eq!(h.admin_get("/admin/audit/verify").await["ok"], true);
    let metrics = h.state.metrics.render();
    for reason in [
        "exchange_widening",
        "exchange_actor_mismatch",
        "exchange_duplicate_actor",
        "exchange_replayed",
        "lease_revoked",
    ] {
        assert!(
            metrics.contains(&format!(
                "attenuo_decisions_total{{decision=\"deny\",reason=\"{reason}\"}} 1\n"
            )),
            "{reason}: {metrics}"
        );
    }
}

/// A `may_act` refusal is audited with the parent's chain.
#[tokio::test]
async fn a_may_act_refusal_is_audited() {
    let h = Harness::start().await;
    let resp = h
        .admin_post(
            "/admin/root-token",
            json!({"subject": "alice", "issuer": "https://idp.example", "agent": "planner",
                   "capabilities": ["github:*"], "may_act": ["coder"]}),
        )
        .await;
    let root: Value = resp.json().await.unwrap();
    let (token, lease) = (
        root["access_token"].as_str().unwrap(),
        root["lease"].as_str().unwrap(),
    );
    let resp = h
        .exchange_raw(token, "reviewer", &["github:read_file"])
        .await;
    let r = refused_exchange_record(&h, resp, ("invalid_request", "actor_not_permitted")).await;
    assert_eq!(r["reason"], "exchange_actor_not_permitted");
    assert_eq!(r["agents"], json!(["planner"]));
    assert_eq!(r["leases"], json!([lease]));
    // A refused exchange uses up nothing: the listed actor still gets its delegation.
    h.exchange(token, "coder", &["github:read_file"]).await;
    assert!(h.state.metrics.render().contains(
        "attenuo_decisions_total{decision=\"deny\",reason=\"exchange_actor_not_permitted\"} 1\n"
    ));
}

/// A subject token that does not verify leaves no record (SR-18), and neither does a caller
/// that fails actor authentication with a good subject token.
#[tokio::test]
async fn unverified_exchanges_leave_no_record() {
    let h = Harness::start().await;
    let root = h.mint_root("alice", "planner", &["github:*"]).await;
    let before = h.audit_entries().await.len();
    let (head, sig) = root.token.rsplit_once('.').unwrap();
    let flipped = if sig.starts_with('A') { 'B' } else { 'A' };
    let forged = format!("{head}.{flipped}{}", &sig[1..]);
    for token in ["not-a-token", forged.as_str()] {
        let resp = h.exchange_raw(token, "coder", &["github:*"]).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert!(resp.headers().get("x-attenuo-decision-id").is_none());
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["error"], "invalid_grant", "{body}");
        assert!(body.get("decision_id").is_none(), "{body}");
    }
    let resp = h
        .exchange_as(
            &root.token,
            "coder",
            &["github:read_file"],
            Some(("coder", "wrong")),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert!(resp.headers().get("x-attenuo-decision-id").is_none());
    assert_eq!(h.audit_entries().await.len(), before);
    assert!(!h.state.metrics.render().contains("reason=\"exchange_"));
}

/// `[[root_grants]] may_act` is a ceiling for the root token's `may_act`.
#[tokio::test]
async fn root_grant_may_act_is_applied_and_cannot_be_widened() {
    let h = Harness::start_tweaked(false, |cfg| {
        cfg.root_grants = vec![attenuo_server::config::RootGrant {
            subject: None,
            issuer: "https://idp.example".into(),
            agent: "planner".into(),
            capabilities: vec![attenuo_server::config::CapSpec::Short("github:*".into())],
            attributes: BTreeMap::new(),
            may_act: Some(vec!["coder".into(), "reviewer".into()]),
        }];
    })
    .await;
    // The grant's may_act applies when the request names none.
    let root = h.mint_root("alice", "planner", &["github:*"]).await;
    let resp = h
        .exchange_raw(&root.token, "sneaky", &["github:read_file"])
        .await;
    assert_eq!(
        error_description(resp).await,
        (StatusCode::BAD_REQUEST, "actor_not_permitted".into())
    );
    h.exchange(&root.token, "reviewer", &["github:read_file"])
        .await;
    // A request may narrow it but not widen it.
    let mint = |may_act: Value| {
        h.admin_post(
            "/admin/root-token",
            json!({"subject": "alice", "issuer": "https://idp.example", "agent": "planner",
                   "may_act": may_act}),
        )
    };
    let resp = mint(json!(["coder", "sneaky"])).await;
    assert_eq!(
        error_description(resp).await,
        (StatusCode::BAD_REQUEST, "may_act_exceeds_grant".into())
    );
    let resp = mint(json!(["coder"])).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let narrow: Value = resp.json().await.unwrap();
    let resp = h
        .exchange_raw(
            narrow["access_token"].as_str().unwrap(),
            "reviewer",
            &["github:read_file"],
        )
        .await;
    assert_eq!(
        error_description(resp).await,
        (StatusCode::BAD_REQUEST, "actor_not_permitted".into())
    );
}

/// `may_act: []` on the dev root mint (`token root --no-delegation`): a root token nobody may
/// exchange, accepted with and without a `[[root_grants]]` `may_act` ceiling.
#[tokio::test]
async fn root_mint_with_an_empty_may_act_is_exchangeable_by_nobody() {
    for with_grant in [false, true] {
        let h = Harness::start_tweaked(false, |cfg| {
            if with_grant {
                cfg.root_grants = vec![attenuo_server::config::RootGrant {
                    subject: None,
                    issuer: "https://idp.example".into(),
                    agent: "planner".into(),
                    capabilities: vec![attenuo_server::config::CapSpec::Short("github:*".into())],
                    attributes: BTreeMap::new(),
                    may_act: Some(vec!["coder".into()]),
                }];
            }
        })
        .await;
        let resp = h
            .admin_post(
                "/admin/root-token",
                json!({"subject": "alice", "issuer": "https://idp.example", "agent": "planner",
                       "capabilities": ["github:*"], "may_act": {"sub": []}}),
            )
            .await;
        assert_eq!(resp.status(), StatusCode::OK, "with_grant = {with_grant}");
        let root: Value = resp.json().await.unwrap();
        let root = root["access_token"].as_str().unwrap();
        let claims = h
            .state
            .tenants()
            .default_tenant()
            .keys()
            .verifier
            .verify(root, time::OffsetDateTime::now_utc())
            .unwrap()
            .claims;
        assert_eq!(claims.may_act.unwrap().sub, Vec::<String>::new());
        for actor in ["coder", "reviewer"] {
            let resp = h.exchange_raw(root, actor, &["github:read_file"]).await;
            assert_eq!(
                error_description(resp).await,
                (StatusCode::BAD_REQUEST, "actor_not_permitted".into()),
                "with_grant = {with_grant}, actor = {actor}"
            );
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Audit I/O runs on the blocking pool; the chain must survive concurrent callers.
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_decisions_keep_the_audit_chain_valid() {
    let h = Harness::start_with(true).await;
    let alice = h.mint_root("alice", "planner", &["github:*"]).await;
    let before = h.audit_entries().await.len();

    let mut tasks = Vec::new();
    for i in 0..48 {
        let client = h.client.clone();
        let (authzen_url, mcp_url) = (h.url("/access/v1/evaluation"), h.url("/mcp/github"));
        let token = alice.token.clone();
        tasks.push(tokio::spawn(async move {
            if i % 2 == 0 {
                let resp = client
                    .post(authzen_url)
                    .bearer_auth(&token)
                    .json(&authzen_body(
                        "read_file",
                        json!({"repo": "alice/public-x"}),
                    ))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::OK);
            } else {
                let resp = client
                    .post(mcp_url)
                    .bearer_auth(&token)
                    .header("accept", "application/json, text/event-stream")
                    .json(&json!({"jsonrpc": "2.0", "id": i, "method": "tools/call",
                                  "params": {"name": "read_file",
                                             "arguments": {"repo": "alice/public-x"}}}))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::OK);
            }
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }

    let entries = h.audit_entries().await;
    // 48 decisions, plus a tool_result for each of the 24 calls that went upstream.
    assert_eq!(entries.len(), before + 72);
    let seqs: Vec<u64> = entries.iter().map(|e| e["seq"].as_u64().unwrap()).collect();
    assert_eq!(seqs, (1..=seqs.len() as u64).collect::<Vec<_>>());
    let verify = h.admin_get("/admin/audit/verify").await;
    assert_eq!(verify["ok"], true, "{verify}");
    assert_eq!(verify["entries"].as_u64().unwrap(), seqs.len() as u64);
}

// ---------------------------------------------------------------------------------------------
// AuthZEN batch evaluation and its size bound.
// ---------------------------------------------------------------------------------------------

fn batch_body(n: usize) -> Value {
    json!({
        "subject": {"type": "agent", "id": ""},
        "resource": {"type": "tool", "id": "github/read_file",
                     "properties": {"server": "github"}},
        "action": {"name": "read_file"},
        "evaluations": (0..n)
            .map(|i| json!({"context": {"input": {"repo": format!("alice/public-{i}")}}}))
            .collect::<Vec<_>>(),
    })
}

async fn post_batch(h: &Harness, token: &str, body: &Value) -> reqwest::Response {
    h.client
        .post(h.url("/access/v1/evaluations"))
        .bearer_auth(token)
        .json(body)
        .send()
        .await
        .unwrap()
}

#[tokio::test]
async fn authzen_batches_are_bounded_by_max_batch() {
    let h = Harness::start_tweaked(false, |cfg| cfg.authzen.max_batch = 3).await;
    let alice = h.mint_root("alice", "planner", &["github:*"]).await;
    let before = h.audit_entries().await.len();

    let ok = post_batch(&h, &alice.token, &batch_body(3)).await;
    assert_eq!(ok.status(), StatusCode::OK);
    let v: Value = ok.json().await.unwrap();
    let results = v["evaluations"].as_array().unwrap();
    assert_eq!(results.len(), 3);
    assert!(results.iter().all(|r| r["decision"] == true), "{v}");
    assert_eq!(h.audit_entries().await.len(), before + 3);

    let too_big = post_batch(&h, &alice.token, &batch_body(4)).await;
    assert_eq!(too_big.status(), StatusCode::BAD_REQUEST);
    let e: Value = too_big.json().await.unwrap();
    assert_eq!(e["error"], "batch_too_large", "{e}");
    // Refused before anything was decided: nothing new in the audit log.
    assert_eq!(h.audit_entries().await.len(), before + 3);

    // No entries: a single evaluation of the defaults (AuthZEN 1.0 section 7.1), answered
    // with a single decision. The defaults carry no `repo`, so the read is denied.
    let empty = post_batch(&h, &alice.token, &batch_body(0)).await;
    assert_eq!(empty.status(), StatusCode::OK);
    let v: Value = empty.json().await.unwrap();
    assert_eq!(v["decision"], false, "{v}");
    assert!(v.get("evaluations").is_none(), "{v}");
    assert_eq!(h.audit_entries().await.len(), before + 4);
    let anon = h
        .client
        .post(h.url("/access/v1/evaluations"))
        .json(&batch_body(1))
        .send()
        .await
        .unwrap();
    assert_eq!(anon.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn authzen_default_max_batch_is_64() {
    let h = Harness::start().await;
    let alice = h.mint_root("alice", "planner", &["github:*"]).await;
    let ok = post_batch(&h, &alice.token, &batch_body(64)).await;
    assert_eq!(ok.status(), StatusCode::OK);
    let v: Value = ok.json().await.unwrap();
    assert_eq!(v["evaluations"].as_array().unwrap().len(), 64);
    let no = post_batch(&h, &alice.token, &batch_body(65)).await;
    assert_eq!(no.status(), StatusCode::BAD_REQUEST);
    let cfg: Value = h
        .client
        .get(h.url("/.well-known/authzen-configuration"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(cfg["access_evaluations_endpoint"]
        .as_str()
        .unwrap()
        .ends_with("/access/v1/evaluations"));
}

// ---------------------------------------------------------------------------------------------
// Signed audit checkpoints.
// ---------------------------------------------------------------------------------------------

async fn jwks_keys(h: &Harness) -> attenuo_audit::CheckpointKeys {
    let jwks: Value = h
        .client
        .get(h.url("/.well-known/jwks.json"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    attenuo_audit::CheckpointKeys::from_jwks(&jwks).unwrap()
}

#[tokio::test]
async fn checkpoint_endpoint_returns_a_signed_checkpoint_verifiable_with_the_jwks() {
    let h = Harness::start().await;
    let alice = h.mint_root("alice", "planner", &["github:*"]).await;
    h.call(&alice.token, "read_file", json!({"repo": "alice/public-a"}))
        .await;

    // Reading the head through the entries page signs nothing.
    let page = h.admin_get("/admin/audit?from=1&limit=1").await;
    // token.root, admin.root_token, the call and its tool_result.
    assert_eq!(page["head"], 4);
    assert_eq!(h.admin_get("/admin/audit/verify").await["checkpoints"], 0);

    let v = h.admin_get("/admin/audit/checkpoint").await;
    let cp: attenuo_audit::Checkpoint = serde_json::from_value(v.clone()).unwrap();
    assert_eq!(cp.seq, 4);
    assert_eq!(v["hash"], v["head_hash"], "legacy alias");
    jwks_keys(&h).await.verify(&cp).unwrap();
    let head = h.audit_entries().await.pop().unwrap();
    assert_eq!(cp.head_hash, head["entry_hash"].as_str().unwrap());
    // Same head, same checkpoint.
    assert_eq!(h.admin_get("/admin/audit/checkpoint").await, v);

    let report = h.admin_get("/admin/audit/verify").await;
    assert_eq!(report["ok"], true, "{report}");
    assert_eq!(report["checkpoints"], 1);
    assert_eq!(report["last_signed_seq"], 4);
    assert_eq!(report["unsigned_tail"], 0);

    // A forged checkpoint row (right hash, wrong signature) makes verify fail.
    let mut forged = cp.clone();
    forged.seq = 2;
    forged.head_hash = h.audit_entries().await[1]["entry_hash"]
        .as_str()
        .unwrap()
        .into();
    assert!(jwks_keys(&h).await.verify(&forged).is_err());
}

#[tokio::test]
async fn checkpoints_are_written_automatically_every_n_entries() {
    let h = Harness::start_tweaked(true, |cfg| cfg.audit.checkpoint_every = 3).await;
    let alice = h.mint_root("alice", "planner", &["github:*"]).await; // entries 1, 2

    // The signer signs one boundary a pass (the newest it sees): settled after each step,
    // no boundary is passed unseen.
    h.state.unscoped_audit().settle_checkpoints().unwrap();
    for i in 0..4 {
        h.call(
            &alice.token,
            "read_file",
            json!({"repo": format!("alice/public-{i}")}),
        )
        .await;
        h.state.unscoped_audit().settle_checkpoints().unwrap();
    }
    // 10 entries so far (a decision and a tool_result per call): checkpoints at 3, 6 and 9,
    // tail of 1.
    let report = h.admin_get("/admin/audit/verify").await;
    assert_eq!(report["ok"], true, "{report}");
    assert_eq!(report["entries"], 10);
    assert_eq!(report["checkpoints"], 3);
    assert_eq!(report["last_signed_seq"], 9);
    assert_eq!(report["unsigned_tail"], 1);
}

#[tokio::test]
async fn checkpoint_timer_signs_the_tail_of_a_quiet_log() {
    let h = Harness::start_tweaked(false, |cfg| cfg.audit.checkpoint_every = 1000).await;
    let alice = h.mint_root("alice", "planner", &["github:*"]).await;
    h.call(&alice.token, "read_file", json!({"repo": "alice/public-a"}))
        .await;
    assert_eq!(h.admin_get("/admin/audit/verify").await["checkpoints"], 0);

    let timer =
        attenuo_server::spawn_checkpointer(h.state.clone(), std::time::Duration::from_millis(40));
    // Poll the verify report until the timer has signed the tail. The deadline is only for a
    // timer that never signs: a loaded machine can take well over the 2 s this loop used to
    // allow (50 polls 40 ms apart), and then the test failed with the log still unsigned.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let signed = loop {
        let report = h.admin_get("/admin/audit/verify").await;
        if report["last_signed_seq"] != Value::Null && report["last_signed_seq"] != 0 {
            break report;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the timer signed nothing within 60 s: {report}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    };
    timer.abort();
    assert_eq!(signed["last_signed_seq"], 4, "{signed}");
    assert_eq!(signed["ok"], true, "{signed}");
    assert_eq!(signed["checkpoints"], 1);
    assert_eq!(signed["unsigned_tail"], 0);
}

#[tokio::test]
async fn tampering_after_a_signed_checkpoint_is_reported_with_the_last_signed_seq() {
    let h = Harness::start_tweaked(true, |cfg| cfg.audit.checkpoint_every = 3).await;
    let alice = h.mint_root("alice", "planner", &["github:*"]).await;
    for i in 0..4 {
        h.call(
            &alice.token,
            "read_file",
            json!({"repo": format!("alice/public-{i}")}),
        )
        .await;
    }
    let conn = rusqlite::Connection::open(h.db_path.as_ref().unwrap()).unwrap();
    conn.execute("UPDATE audit SET reason = 'edited' WHERE seq = 5", [])
        .unwrap();
    drop(conn);
    let report = h.admin_get("/admin/audit/verify").await;
    assert_eq!(report["ok"], false);
    assert_eq!(report["first_bad_seq"], 5);
    assert_eq!(report["last_signed_seq"], 3);
}

// ---------------------------------------------------------------------------------------------
// Audit export and offline verification.
// ---------------------------------------------------------------------------------------------

async fn export_text(h: &Harness, query: &str) -> String {
    let resp = h
        .client
        .get(h.url(&format!("/admin/audit/export{query}")))
        .bearer_auth(ADMIN)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()["content-type"].to_str().unwrap(),
        "application/x-ndjson"
    );
    resp.text().await.unwrap()
}

/// Append `n` synthetic records straight to the log (cheaper than `n` HTTP calls).
fn append_synthetic(h: &Harness, n: usize) {
    for i in 0..n {
        let record = attenuo_core::DecisionRecord {
            id: uuid::Uuid::new_v4(),
            at: time::OffsetDateTime::now_utc(),
            kind: attenuo_core::RecordKind::Decision,
            chain_id: None,
            decision: attenuo_core::Decision::Allow,
            reason: "synthetic".into(),
            originating_subject: "load".into(),
            agents: Vec::new(),
            chain_depth: 0,
            chain_digest: format!("{i:064}"),
            leases: Vec::new(),
            server: "attenuo".into(),
            tool: "synthetic".into(),
            arguments_digest: format!("{i:064}"),
            session_id: None,
            policy_ids: Vec::new(),
            policy_source: None,
            dpop_bound: false,
            cert_bound: false,
            decision_id: None,
            result: None,
            labels: None,
            approval: None,
            budget: None,
            usage: None,
            search: None,
            id_jag_ceiling: None,
            upstream_credential: None,
            single_writer: None,
            tenant: None,
            tenancy: None,
            access: None,
            encryption: None,
        };
        h.state.unscoped_audit().append(record).unwrap();
    }
}

#[tokio::test]
async fn export_streams_a_range_that_verifies_offline_with_only_the_jwks() {
    let h = Harness::start_tweaked(false, |cfg| cfg.audit.checkpoint_every = 400).await;
    let alice = h.mint_root("alice", "planner", &["github:*"]).await; // entries 1, 2
    h.call(&alice.token, "read_file", json!({"repo": "alice/public-a"}))
        .await; // entries 3, 4 (the decision and its tool_result)
                // Past one export page (500) and two automatic checkpoints (400, 800).
    append_synthetic(&h, 1099);
    let keys = jwks_keys(&h).await;

    // The whole log: entries 1..=1103, checkpoints at 400, 800 and 1100.
    let text = export_text(&h, "").await;
    let export = attenuo_audit::parse_export(&text).unwrap();
    assert_eq!(export.header.as_ref().unwrap().to, 1103);
    assert_eq!(export.entries.len(), 1103);
    assert_eq!(
        export.checkpoints.iter().map(|c| c.seq).collect::<Vec<_>>(),
        [400, 800]
    );
    // Entries 801..=1103 are after the last checkpoint: a strict verification refuses them,
    // and accepting them is an explicit choice (`--allow-unsigned-tail`).
    let report = attenuo_audit::verify_export(&export, &keys).unwrap();
    assert!(
        !report.report.ok && report.unsigned_tail_rejected,
        "{report:?}"
    );
    let allow = attenuo_audit::VerifyOptions {
        allow_unsigned_tail: true,
        ..Default::default()
    };
    let report = attenuo_audit::verify_export_with(&export, &keys, allow).unwrap();
    assert!(report.report.ok, "{report:?}");
    assert!(report.from_genesis);
    assert_eq!(report.report.last_signed_seq, Some(800));
    assert_eq!(report.report.unsigned_tail, 303);
    // Up to a checkpoint, the strict check passes.
    let text = export_text(&h, "?to=800").await;
    let export = attenuo_audit::parse_export(&text).unwrap();
    let report = attenuo_audit::verify_export(&export, &keys).unwrap();
    assert!(report.report.ok, "{report:?}");

    // A sub-range is a verifiable window.
    let text = export_text(&h, "?from=390&to=810").await;
    let export = attenuo_audit::parse_export(&text).unwrap();
    assert_eq!(export.entries.first().unwrap().seq, 390);
    assert_eq!(export.entries.last().unwrap().seq, 810);
    let report = attenuo_audit::verify_export_with(&export, &keys, allow).unwrap();
    assert!(report.report.ok, "{report:?}");
    assert!(!report.from_genesis);
    assert_eq!(report.report.last_signed_seq, Some(800));

    // `to` beyond the head is clamped; the exported entries equal the paged API's.
    let text = export_text(&h, "?from=1100&to=999999").await;
    let export = attenuo_audit::parse_export(&text).unwrap();
    assert_eq!(export.entries.len(), 4);
    assert_eq!(export.header.unwrap().to, 1103);

    // A file edited after export fails offline verification.
    let text = export_text(&h, "?from=1&to=20").await;
    let edited = text.replacen(
        "\"reason\":\"token_issued\"",
        "\"reason\":\"nothing_to_see\"",
        1,
    );
    assert_ne!(edited, text);
    let report =
        attenuo_audit::verify_export(&attenuo_audit::parse_export(&edited).unwrap(), &keys)
            .unwrap();
    assert!(!report.report.ok);
    assert_eq!(report.report.first_bad_seq, Some(1));
}

#[tokio::test]
async fn export_validates_its_query_and_needs_the_admin_token() {
    let h = Harness::start().await;
    h.mint_root("alice", "planner", &["github:*"]).await;
    for q in ["?from=0", "?from=5&to=2"] {
        let resp = h
            .client
            .get(h.url(&format!("/admin/audit/export{q}")))
            .bearer_auth(ADMIN)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{q}");
    }
    let anon = h
        .client
        .get(h.url("/admin/audit/export"))
        .send()
        .await
        .unwrap();
    assert_eq!(anon.status(), StatusCode::UNAUTHORIZED);

    // An empty range (nothing past the head) is just a header.
    let text = export_text(&h, "?from=500").await;
    let export = attenuo_audit::parse_export(&text).unwrap();
    assert!(export.entries.is_empty() && export.checkpoints.is_empty());
}

#[tokio::test]
async fn every_record_has_a_kind_and_chains_share_a_chain_id_and_export_filters_on_both() {
    let h = Harness::start().await;
    let alice = h.mint_root("alice", "planner", &["github:*"]).await;
    let bob = h.mint_root("bob", "planner", &["github:*"]).await;
    let child = h
        .exchange(&alice.token, "coder", &["github:read_file"])
        .await;
    h.call(&child.token, "read_file", json!({"repo": "alice/public-a"}))
        .await;
    h.set_lease_expiry(
        &alice.lease,
        OffsetDateTime::now_utc() + Duration::seconds(20),
    );
    assert_eq!(
        h.renew_raw(Some(&alice.token)).await.status(),
        StatusCode::OK
    );
    let resp = h
        .admin_post(
            &format!("/admin/leases/{}/revoke", bob.lease),
            json!({"reason": "test"}),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::OK);

    let all = attenuo_audit::parse_export(&export_text(&h, "").await).unwrap();
    let kinds: Vec<_> = all
        .entries
        .iter()
        .map(|e| (e.record.kind.as_str(), e.record.tool.as_str()))
        .collect();
    assert_eq!(
        kinds,
        [
            ("root_token", "token.root"),
            ("admin", "admin.root_token"),
            ("root_token", "token.root"),
            ("admin", "admin.root_token"),
            ("exchange", "token.exchange"),
            ("decision", "read_file"),
            ("tool_result", "read_file"),
            ("lease_renew", "lease.renew"),
            ("lease_revoke", "admin.lease.revoke"),
        ]
    );
    // The chain id is the root lease, the same for the root token, the exchange, the call, its
    // result and the renewal; admin records have none.
    let chain_ids: Vec<_> = all
        .entries
        .iter()
        .map(|e| e.record.chain_id.clone())
        .collect();
    let (a, b) = (Some(alice.lease.clone()), Some(bob.lease.clone()));
    assert_eq!(
        chain_ids,
        [
            a.clone(),
            None,
            b,
            None,
            a.clone(),
            a.clone(),
            a.clone(),
            a,
            None
        ]
    );

    // `?kind=` and `?chain_id=` filter, and combine; the header says the file is filtered.
    let text = export_text(&h, "?kind=admin").await;
    let export = attenuo_audit::parse_export(&text).unwrap();
    assert_eq!(export.entries.len(), 2);
    assert!(export
        .entries
        .iter()
        .all(|e| e.record.kind.as_str() == "admin"));
    let header = export.header.unwrap();
    assert_eq!(header.filter.unwrap().kind.unwrap().as_str(), "admin");
    assert_eq!((header.from, header.to), (1, 9));

    let q = format!("?chain_id={}", alice.lease);
    let export = attenuo_audit::parse_export(&export_text(&h, &q).await).unwrap();
    assert_eq!(
        export.entries.iter().map(|e| e.seq).collect::<Vec<_>>(),
        [1, 5, 6, 7, 8]
    );
    let q = format!("?chain_id={}&kind=lease_renew", alice.lease);
    let export = attenuo_audit::parse_export(&export_text(&h, &q).await).unwrap();
    assert_eq!(
        export.entries.iter().map(|e| e.seq).collect::<Vec<_>>(),
        [8]
    );
    let export =
        attenuo_audit::parse_export(&export_text(&h, "?kind=exchange&from=6").await).unwrap();
    assert!(export.entries.is_empty());
    let export = attenuo_audit::parse_export(&export_text(&h, "?chain_id=nope").await).unwrap();
    assert!(export.entries.is_empty());

    // Entries in a filtered export still hash correctly, but the file has gaps, so offline
    // verification refuses it with an explanation.
    let keys = jwks_keys(&h).await;
    let export = attenuo_audit::parse_export(&export_text(&h, "?kind=decision").await).unwrap();
    assert!(export.entries.iter().all(|e| e.hash_matches()));
    let err = attenuo_audit::verify_export(&export, &keys).unwrap_err();
    assert!(err.to_string().contains("filtered"), "{err}");

    // `tool` and `decision` filter on the server too, and are named in the header.
    let all = attenuo_audit::parse_export(&export_text(&h, "").await).unwrap();
    let tool = all.entries[0].record.tool.clone();
    let export = attenuo_audit::parse_export(
        &export_text(&h, &format!("?tool={tool}&decision=allow")).await,
    )
    .unwrap();
    let want: Vec<u64> = all
        .entries
        .iter()
        .filter(|e| e.record.tool == tool && e.record.decision.is_allow())
        .map(|e| e.seq)
        .collect();
    assert!(!want.is_empty());
    assert_eq!(
        export.entries.iter().map(|e| e.seq).collect::<Vec<_>>(),
        want
    );
    let filter = export.header.as_ref().unwrap().filter.clone().unwrap();
    assert_eq!(filter.tool.as_deref(), Some(tool.as_str()));
    assert_eq!(filter.decision, Some(attenuo_core::Decision::Allow));
    assert_eq!((filter.kind, filter.chain_id), (None, None));
    let err = attenuo_audit::verify_export(&export, &keys).unwrap_err();
    assert!(err.to_string().contains("filtered"), "{err}");
    let export = attenuo_audit::parse_export(&export_text(&h, "?tool=no.such.tool").await).unwrap();
    assert!(export.entries.is_empty());

    // Unknown kinds and decisions, more than one kind, and empty values are a 400.
    for q in [
        "?kind=checkpoint",
        "?kind=",
        "?kind=decision,exchange",
        "?chain_id=",
        "?tool=",
        "?decision=",
        "?decision=maybe",
    ] {
        let resp = h
            .client
            .get(h.url(&format!("/admin/audit/export{q}")))
            .bearer_auth(ADMIN)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{q}");
    }
}

// ---------------------------------------------------------------------------------------------
// Audit metrics.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn audit_append_latency_and_checkpoint_metrics_are_exported() {
    let h = Harness::start_tweaked(false, |cfg| cfg.audit.checkpoint_every = 3).await;
    let alice = h.mint_root("alice", "planner", &["github:*"]).await; // 2 appends
    for i in 0..3 {
        h.call(
            &alice.token,
            "read_file",
            json!({"repo": format!("alice/public-{i}")}),
        )
        .await;
    }
    let entries = h.audit_entries().await.len() as u64;
    // Two appends per call: the decision and its tool_result.
    assert_eq!(entries, 8);
    let text = h.state.metrics.render();
    let value = |prefix: &str| -> u64 {
        text.lines()
            .find_map(|l| l.strip_prefix(prefix))
            .unwrap_or_else(|| panic!("no `{prefix}` in\n{text}"))
            .trim()
            .parse()
            .unwrap()
    };
    assert!(text.contains("# TYPE attenuo_audit_append_duration_seconds histogram"));
    // Every successful append was timed: root-token issuance (2), plus two per call.
    assert_eq!(
        value("attenuo_audit_append_duration_seconds_count "),
        entries
    );
    assert_eq!(
        value("attenuo_audit_append_duration_seconds_bucket{le=\"+Inf\"} "),
        entries
    );
    // Checkpoints at seq 3 and 6.
    assert_eq!(value("attenuo_audit_checkpoints_total "), 2);
    // A manual checkpoint of a new head counts; asking again for the same head does not.
    h.admin_get("/admin/audit/checkpoint").await;
    h.admin_get("/admin/audit/checkpoint").await;
    let text = h.state.metrics.render();
    assert!(
        text.contains("attenuo_audit_checkpoints_total 3\n"),
        "{text}"
    );
}

// ---------------------------------------------------------------------------------------------
// SR-33: a declared user attribute of the wrong type is denied, not skipped.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn mistyped_user_attribute_is_denied_and_audited() {
    let h = Harness::start_tweaked(false, |cfg| {
        cfg.policy
            .user_attributes
            .insert("status".into(), "string".into());
    })
    .await;
    std::fs::write(
        &h.policy_path,
        r#"@id("not_suspended")
permit(principal, action == Action::"github/read_file", resource)
when { context.originating_user.attributes has status
       && context.originating_user.attributes.status != "suspended" };"#,
    )
    .unwrap();
    assert_eq!(
        h.admin_post("/admin/policies/reload", json!({}))
            .await
            .status(),
        StatusCode::OK
    );
    let mint = |subject: &'static str, status: Value| {
        let h = &h;
        async move {
            let resp = h
                .admin_post(
                    "/admin/root-token",
                    json!({"subject": subject, "issuer": "https://idp.example",
                           "agent": "planner", "capabilities": ["github:*"],
                           "attributes": {"status": status}}),
                )
                .await;
            assert_eq!(resp.status(), StatusCode::OK);
            resp.json::<Value>().await.unwrap()["access_token"]
                .as_str()
                .unwrap()
                .to_string()
        }
    };
    let args = json!({"repo": "alice/x"});
    let good = mint("alice", json!("active")).await;
    assert!(allowed(&h.call(&good, "read_file", args.clone()).await));
    // `["suspended"] != "suspended"` is true in Cedar; the declared type stops it.
    let bad = mint("bob", json!(["suspended"])).await;
    let denied = h.call(&bad, "read_file", args).await;
    assert_eq!(denied_reason(&denied), "attribute_type_mismatch");
    let entries = h.audit_entries().await;
    assert!(
        entries
            .iter()
            .any(|e| e["record"]["reason"] == "attribute_type_mismatch"),
        "{entries:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// Stable codes: a refusal names its specific reason in `code`, not only in `detail`.
// ---------------------------------------------------------------------------------------------

/// The generic classes a `code` may fall back to. A refusal that answers one of these as its
/// `code` must be on [`GENERIC_REFUSALS`].
const GENERIC_CODES: &[&str] = &[
    "invalid_grant",
    "invalid_request",
    "invalid_scope",
    "invalid_client",
    "unauthorized",
    "forbidden",
    "server_error",
];

/// The refusals driven below whose `code` is a generic class on purpose, with why no more
/// specific reason exists. Every entry must be driven (so the list cannot rot), and nothing
/// else may answer a generic class.
const GENERIC_REFUSALS: &[(&str, &str)] = &[
    (
        "token: subject token that does not verify",
        "the subject token is not one of ours (signature, issuer, audience, type, shape): one \
         class, as `invalid_token` is for a bearer; an expired one answers `token_expired`",
    ),
    (
        "admin: query parameter that does not parse",
        "a malformed parameter: `detail` names it and the type it needs",
    ),
    (
        "authzen: body that is not an object",
        "a malformed request body: no reason beyond the class",
    ),
    (
        "authzen batch: entry that is not an object",
        "a malformed batch entry: no reason beyond the class",
    ),
    (
        "proxy: JSON that is not a JSON-RPC message",
        "a malformed JSON-RPC message (JSON-RPC's own `invalid_request` class)",
    ),
];

/// Is `s` a machine-style token (`^[a-z][a-z0-9_]+$`)?
fn is_machine_token(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 2
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

/// Checks each refusal's stable code and records which allowlisted generic ones were seen.
#[derive(Default)]
struct CodeAudit {
    generic_seen: std::collections::BTreeSet<&'static str>,
}

impl CodeAudit {
    /// `code` must be in `ERROR_CODES`, equal `want` when given, and not be a generic class
    /// unless `path` is on [`GENERIC_REFUSALS`]. And a `code` that only repeats `error` while
    /// `detail` is a single machine-style token naming something else is the bug this guards
    /// against: the specific reason left in `detail`.
    fn check(
        &mut self,
        path: &'static str,
        code: &str,
        error: Option<&str>,
        detail: &str,
        want: Option<&str>,
    ) {
        assert!(
            attenuo_core::error_codes::lookup(code).is_some(),
            "{path}: code `{code}` is not in ERROR_CODES"
        );
        if let Some(w) = want {
            assert_eq!(code, w, "{path}");
        }
        if error == Some(code) && is_machine_token(detail) {
            assert_eq!(
                detail, code,
                "{path}: `code` is the generic `error` while `detail` names the reason `{detail}`"
            );
        }
        if GENERIC_CODES.contains(&code) {
            assert!(
                GENERIC_REFUSALS.iter().any(|(p, _)| *p == path),
                "{path}: `code` is the generic class `{code}` (detail {detail:?}); give it its \
                 specific code, or add it to GENERIC_REFUSALS with the reason none exists"
            );
            self.generic_seen.insert(path);
        }
    }

    /// A REST error body.
    async fn rest(
        &mut self,
        path: &'static str,
        resp: reqwest::Response,
        status: StatusCode,
        want: Option<&str>,
    ) -> Value {
        assert_eq!(resp.status(), status, "{path}");
        let b: Value = resp.json().await.unwrap();
        self.check(
            path,
            b["code"].as_str().unwrap_or_default(),
            b["error"].as_str(),
            b["detail"].as_str().unwrap_or_default(),
            want,
        );
        b
    }

    /// A JSON-RPC error of the proxy: its `data.code`.
    fn rpc(&mut self, path: &'static str, body: &Value, want: Option<&str>) {
        let e = &body["error"];
        self.check(
            path,
            e["data"]["code"].as_str().unwrap_or_default(),
            None,
            e["message"].as_str().unwrap_or_default(),
            want,
        );
    }
}

/// A lifetime of 0 seconds, at `POST /admin/root-token` and at an exchange, is a `400`
/// `ttl_out_of_range`: such a token would have expired when it was issued, and was answered
/// `500` before. A negative or fractional lifetime is a body that does not parse (`400`), and
/// one far past any date is cut down to `[issuer] max_ttl_seconds` at the root and to the
/// parent's expiry at an exchange, as before.
#[tokio::test]
async fn a_lifetime_of_zero_seconds_is_refused_with_400() {
    let h = Harness::start().await;
    let root = |ttl: Value| {
        h.admin_post(
            "/admin/root-token",
            json!({"subject": "alice", "issuer": "https://idp.example", "agent": "planner",
                   "capabilities": ["github:*"], "ttl_seconds": ttl}),
        )
    };
    let resp = root(json!(0)).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let b: Value = resp.json().await.unwrap();
    assert_eq!(b["error"], "invalid_grant", "{b}");
    assert_eq!(b["code"], "ttl_out_of_range", "{b}");
    for bad in [json!(-1), json!(0.5), json!("60")] {
        let resp = root(bad.clone()).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{bad}");
        let b: Value = resp.json().await.unwrap();
        assert_eq!(b["error"], "invalid_request", "{bad}: {b}");
    }
    for ttl in [1, u64::MAX] {
        let resp = root(json!(ttl)).await;
        assert_eq!(resp.status(), StatusCode::OK, "{ttl}");
    }

    // A parent is exchanged once (a second exchange is refused as replayed): each case gets
    // a parent of its own.
    let mut exchanges = Vec::new();
    for ttl in [json!(0), json!(-1), json!(1), json!(u64::MAX)] {
        let parent = h.mint_root("alice", "planner", &["github:*"]).await;
        let resp = h
            .client
            .post(h.url("/token"))
            .json(&json!({
                "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
                "subject_token": parent.token,
                "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
                "actor": "coder",
                "authorization_details": [{"type": "attenuo_capabilities",
                    "capabilities": [{"server": "github", "tool": "read_file"}]}],
                "requested_ttl_seconds": ttl,
                "client_id": "coder",
                "client_secret": agent_secret("coder"),
            }))
            .send()
            .await
            .unwrap();
        let status = resp.status();
        let b: Value = resp.json().await.unwrap();
        exchanges.push((status, b));
    }
    let (status, b) = &exchanges[0];
    assert_eq!(*status, StatusCode::BAD_REQUEST, "{b}");
    assert_eq!(b["error"], "invalid_grant", "{b}");
    assert_eq!(b["code"], "ttl_out_of_range", "{b}");
    let (status, b) = &exchanges[1];
    assert_eq!(*status, StatusCode::BAD_REQUEST, "{b}");
    assert_eq!(b["code"], "malformed_request", "{b}");
    for (status, b) in &exchanges[2..] {
        assert_eq!(*status, StatusCode::OK, "{b}");
    }
}

/// Drive the known refusal paths of `/token`, `/token/renew`, `/admin/*`, AuthZEN and the proxy
/// and check each one's `code` ([`CodeAudit::check`]), and that the specific reasons fixed in
/// the stable-code sweep keep `error`, `detail` and the absence of `error_description` as they
/// were.
#[tokio::test]
async fn every_refusal_names_its_specific_reason_in_code() {
    // A root token's lifetime is cut down to `[issuer] max_ttl_seconds`; with a cap past the
    // last date a token can carry, a lifetime out of range is still refused as such.
    let h = Harness::start_tweaked(false, |cfg| {
        cfg.issuer.max_ttl_seconds = Some(PAST_ANY_DATE);
    })
    .await;
    let mut a = CodeAudit::default();
    let read = ["github:read_file"];

    // --- /token/renew ---
    // The token's own lease revoked: `detail` was always the reason; `code` is it now too.
    let root = h.mint_root("alice", "planner", &["github:*"]).await;
    let own = h.exchange(&root.token, "coder", &read).await;
    h.admin_post(&format!("/admin/leases/{}/revoke", own.lease), json!({}))
        .await;
    let b = a
        .rest(
            "renew: own lease revoked",
            h.renew_raw(Some(&own.token)).await,
            StatusCode::BAD_REQUEST,
            Some("lease_revoked"),
        )
        .await;
    assert_eq!(b["error"], "invalid_grant");
    assert_eq!(b["detail"], "lease_revoked");
    assert!(b.get("error_description").is_none(), "{b}");
    // An ancestor revoked.
    let root2 = h.mint_root("bob", "planner", &["github:*"]).await;
    let child2 = h.exchange(&root2.token, "coder", &read).await;
    h.admin_post(&format!("/admin/leases/{}/revoke", root2.lease), json!({}))
        .await;
    let b = a
        .rest(
            "renew: ancestor lease revoked",
            h.renew_raw(Some(&child2.token)).await,
            StatusCode::BAD_REQUEST,
            Some("lease_revoked"),
        )
        .await;
    assert_eq!(b["error"], "invalid_grant");
    assert_eq!(b["detail"], "an ancestor lease is not live: lease_revoked");
    assert!(b.get("error_description").is_none(), "{b}");
    // An ancestor expired.
    let root3 = h.mint_root("carol", "planner", &["github:*"]).await;
    let child3 = h.exchange(&root3.token, "coder", &read).await;
    h.set_lease_expiry(
        &root3.lease,
        OffsetDateTime::now_utc() - Duration::seconds(1),
    );
    a.rest(
        "renew: ancestor lease expired",
        h.renew_raw(Some(&child3.token)).await,
        StatusCode::BAD_REQUEST,
        Some("lease_expired"),
    )
    .await;
    a.rest(
        "renew: no bearer",
        h.renew_raw(None).await,
        StatusCode::UNAUTHORIZED,
        Some("missing_token"),
    )
    .await;
    a.rest(
        "renew: bearer that is not a token",
        h.renew_raw(Some("not.a.jwt")).await,
        StatusCode::UNAUTHORIZED,
        Some("invalid_token"),
    )
    .await;

    // --- POST /token (exchange) ---
    let b = a
        .rest(
            "token: parent lease revoked",
            h.exchange_raw(&child2.token, "x", &read).await,
            StatusCode::BAD_REQUEST,
            Some("lease_revoked"),
        )
        .await;
    assert_eq!(b["error"], "invalid_grant");
    assert!(
        b["detail"]
            .as_str()
            .unwrap()
            .starts_with("subject token cannot delegate: lease_revoked"),
        "{b}"
    );
    assert!(b.get("error_description").is_none(), "{b}");
    assert!(b["decision_id"].is_string(), "still audited: {b}");
    a.rest(
        "token: parent's ancestor lease expired",
        h.exchange_raw(&child3.token, "x", &read).await,
        StatusCode::BAD_REQUEST,
        Some("lease_expired"),
    )
    .await;
    let live = h.mint_root("dave", "planner", &["github:*"]).await;
    let b = a
        .rest(
            "token: no capability requested",
            h.exchange_raw(&live.token, "coder", &[]).await,
            StatusCode::BAD_REQUEST,
            Some("no_capabilities_requested"),
        )
        .await;
    assert_eq!(b["error"], "invalid_request");
    assert!(b.get("error_description").is_none(), "{b}");
    let post_token = |body: Value| h.client.post(h.url("/token")).json(&body).send();
    let exchange_body = |grant: &str, ty: &str| {
        json!({"grant_type": grant, "subject_token": live.token, "subject_token_type": ty,
               "actor": "coder", "client_id": "coder", "client_secret": agent_secret("coder"),
               "authorization_details": [{"type": "attenuo_capabilities",
                   "capabilities": [{"server": "github", "tool": "read_file"}]}]})
    };
    const EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
    const JWT: &str = "urn:ietf:params:oauth:token-type:jwt";
    let b = a
        .rest(
            "token: unsupported subject_token_type",
            post_token(exchange_body(EXCHANGE, "urn:example:saml"))
                .await
                .unwrap(),
            StatusCode::BAD_REQUEST,
            Some("unsupported_token_type"),
        )
        .await;
    assert_eq!(b["error"], "invalid_request");
    a.rest(
        "token: unsupported grant_type",
        post_token(exchange_body("password", JWT)).await.unwrap(),
        StatusCode::BAD_REQUEST,
        Some("unsupported_grant_type"),
    )
    .await;
    let mut no_actor = exchange_body(EXCHANGE, JWT);
    no_actor.as_object_mut().unwrap().remove("actor");
    let b = a
        .rest(
            "token: body without `actor`",
            post_token(no_actor).await.unwrap(),
            StatusCode::BAD_REQUEST,
            Some("malformed_request"),
        )
        .await;
    assert_eq!(b["error"], "invalid_request");
    assert_eq!(b["detail"], "missing field `actor`");
    assert!(b.get("error_description").is_none(), "{b}");
    a.rest(
        "token: body that is not JSON",
        h.client
            .post(h.url("/token"))
            .header("content-type", "application/json")
            .body("{")
            .send()
            .await
            .unwrap(),
        StatusCode::BAD_REQUEST,
        Some("malformed_request"),
    )
    .await;
    let post_form = |body: String| {
        h.client
            .post(h.url("/token"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(body)
            .send()
    };
    a.rest(
        "token: form parameter repeated",
        post_form("actor=a&actor=b".into()).await.unwrap(),
        StatusCode::BAD_REQUEST,
        Some("malformed_request"),
    )
    .await;
    let b = a
        .rest(
            "token: form scope entry that is not server:tool",
            post_form(format!(
                "grant_type={EXCHANGE}&subject_token={}&subject_token_type={JWT}&actor=coder\
                 &scope=github",
                live.token
            ))
            .await
            .unwrap(),
            StatusCode::BAD_REQUEST,
            Some("invalid_capability"),
        )
        .await;
    assert_eq!(b["error"], "invalid_scope");
    assert!(b.get("error_description").is_none(), "{b}");
    let mut forged = exchange_body(EXCHANGE, JWT);
    forged["subject_token"] = json!("eyJhbGciOiJFUzI1NiJ9.e30.c2ln");
    a.rest(
        "token: subject token that does not verify",
        post_token(forged).await.unwrap(),
        StatusCode::BAD_REQUEST,
        Some("invalid_grant"),
    )
    .await;
    a.rest(
        "token: wrong client secret",
        h.exchange_as(&live.token, "coder", &read, Some(("coder", "wrong")))
            .await,
        StatusCode::UNAUTHORIZED,
        None,
    )
    .await;
    let narrow = h.exchange(&live.token, "coder", &read).await;
    let b = a
        .rest(
            "token: request wider than the parent",
            h.exchange_raw(&narrow.token, "reviewer", &["github:delete_repo"])
                .await,
            StatusCode::BAD_REQUEST,
            Some("scope_exceeds_parent"),
        )
        .await;
    assert_eq!(b["error"], "invalid_scope");
    assert!(b.get("error_description").is_none(), "{b}");
    assert!(b["decision_id"].is_string(), "still audited: {b}");
    let any = h.mint_root("fay", "planner", &["*:*"]).await;
    let b = a
        .rest(
            "token: capability with an invalid name",
            h.exchange_raw(&any.token, "coder", &["evil/github:x"])
                .await,
            StatusCode::BAD_REQUEST,
            Some("invalid_capability"),
        )
        .await;
    assert_eq!(b["error"], "invalid_grant");
    assert!(b["decision_id"].is_string(), "still audited: {b}");
    // A limit that parses but is malformed is the same refusal.
    let mut bad_limit = exchange_body(EXCHANGE, JWT);
    bad_limit["subject_token"] = json!(any.token);
    bad_limit["authorization_details"][0]["capabilities"] = json!([{"server": "github",
        "tool": "x", "limits": {"sum": {"arg": "n", "max": 1, "derive": "host"}}}]);
    let b = a
        .rest(
            "token: capability with a malformed limit",
            post_token(bad_limit).await.unwrap(),
            StatusCode::BAD_REQUEST,
            Some("invalid_capability"),
        )
        .await;
    assert_eq!(b["error"], "invalid_grant");
    // An unknown limit kind does not parse: the request is malformed.
    let mut unknown_limit = exchange_body(EXCHANGE, JWT);
    unknown_limit["authorization_details"][0]["capabilities"] =
        json!([{"server": "github", "tool": "read_file", "limits": {"often": 1}}]);
    a.rest(
        "token: capability with an unknown limit kind",
        post_token(unknown_limit).await.unwrap(),
        StatusCode::BAD_REQUEST,
        Some("malformed_request"),
    )
    .await;
    a.rest(
        "token: actor already in the chain",
        h.exchange_raw(&narrow.token, "coder", &read).await,
        StatusCode::BAD_REQUEST,
        Some("duplicate_actor"),
    )
    .await;

    // --- /admin/* ---
    let b = a
        .rest(
            "admin: root token without capabilities",
            h.admin_post(
                "/admin/root-token",
                json!({"subject": "erin", "issuer": "https://idp.example", "agent": "planner"}),
            )
            .await,
            StatusCode::BAD_REQUEST,
            Some("no_capabilities_requested"),
        )
        .await;
    assert_eq!(b["error"], "invalid_request");
    assert_eq!(b["detail"], "capabilities are required");
    let root_token = |subject: &str, agent: &str, caps: Value, ttl: Option<u64>| {
        let mut body = json!({"subject": subject, "issuer": "https://idp.example",
                              "agent": agent, "capabilities": caps});
        if let Some(t) = ttl {
            body["ttl_seconds"] = json!(t);
        }
        h.admin_post("/admin/root-token", body)
    };
    for (path, resp, error, code) in [
        (
            "admin: root token with a lifetime out of range",
            root_token("erin", "planner", json!(["github:*"]), Some(u64::MAX)).await,
            "invalid_grant",
            "ttl_out_of_range",
        ),
        (
            "admin: root token for an empty agent",
            root_token("erin", "", json!(["github:*"]), None).await,
            "invalid_grant",
            "invalid_agent",
        ),
        (
            "admin: root token for an empty subject",
            root_token("", "planner", json!(["github:*"]), None).await,
            "invalid_grant",
            "invalid_subject",
        ),
        (
            "admin: root token with an invalid capability name",
            root_token("erin", "planner", json!(["evil/github:x"]), None).await,
            "invalid_grant",
            "invalid_capability",
        ),
        (
            "admin: root token capability that is not server:tool",
            root_token("erin", "planner", json!(["github"]), None).await,
            "invalid_scope",
            "invalid_capability",
        ),
    ] {
        let b = a
            .rest(path, resp, StatusCode::BAD_REQUEST, Some(code))
            .await;
        assert_eq!(b["error"], error, "{path}");
        assert!(b.get("error_description").is_none(), "{path}: {b}");
    }
    a.rest(
        "admin: root token for a reserved subject",
        h.admin_post(
            "/admin/root-token",
            json!({"subject": "urn:attenuo:x", "issuer": "https://idp.example", "agent": "planner",
                   "capabilities": ["github:*"]}),
        )
        .await,
        StatusCode::BAD_REQUEST,
        Some("reserved_subject"),
    )
    .await;
    a.rest(
        "admin: no bearer",
        h.client.get(h.url("/admin/leases/x")).send().await.unwrap(),
        StatusCode::UNAUTHORIZED,
        Some("missing_token"),
    )
    .await;
    a.rest(
        "admin: wrong bearer",
        h.client
            .get(h.url("/admin/leases/x"))
            .bearer_auth("wrong")
            .send()
            .await
            .unwrap(),
        StatusCode::UNAUTHORIZED,
        Some("invalid_token"),
    )
    .await;
    a.rest(
        "admin: unknown lease",
        h.admin_post("/admin/leases/nope/revoke", json!({})).await,
        StatusCode::NOT_FOUND,
        Some("not_found"),
    )
    .await;
    a.rest(
        "admin: query parameter that does not parse",
        h.client
            .get(h.url("/admin/audit?from=abc"))
            .bearer_auth(ADMIN)
            .send()
            .await
            .unwrap(),
        StatusCode::BAD_REQUEST,
        Some("invalid_request"),
    )
    .await;

    a.rest(
        "admin: operators reload without a config file",
        h.admin_post("/admin/operators/reload", json!({})).await,
        StatusCode::CONFLICT,
        Some("reload_unavailable"),
    )
    .await;
    a.rest(
        "admin: agents reload without a config file",
        h.admin_post("/admin/agents/reload", json!({})).await,
        StatusCode::CONFLICT,
        Some("reload_unavailable"),
    )
    .await;
    a.rest(
        "admin: keys reload without a config file",
        h.admin_post("/admin/keys/reload", json!({})).await,
        StatusCode::CONFLICT,
        Some("reload_unavailable"),
    )
    .await;
    // Named operators (one expired) and a config file to reload them from.
    let ops_dir = tempfile::tempdir().unwrap();
    let ops_path = ops_dir.path().join("attenuo.toml");
    let op_entry = |name: &str, token: &str, role: &str, expires: &str| {
        format!(
            "[[admin.operators]]\nname = \"{name}\"\ntoken_sha256 = \"{}\"\nrole = \
             \"{role}\"\n{expires}",
            sha256_hex(token)
        )
    };
    let ops_path_cfg = ops_path.clone();
    let h2 = Harness::start_tweaked(false, move |cfg| {
        cfg.admin.token = None;
        cfg.admin.operators = attenuo_server::operators::operators_from_toml(
            &(op_entry("ada", "ada-token", "admin", "")
                + &op_entry(
                    "old",
                    "old-token",
                    "viewer",
                    "expires_at = \"2020-01-01T00:00:00Z\"\n",
                )),
        )
        .unwrap();
        cfg.source_path = Some(ops_path_cfg);
    })
    .await;
    let reload_as = |token: &'static str| {
        h2.client
            .post(h2.url("/admin/operators/reload"))
            .bearer_auth(token)
            .send()
    };
    a.rest(
        "admin: expired operator credential",
        h2.client
            .get(h2.url("/admin/whoami"))
            .bearer_auth("old-token")
            .send()
            .await
            .unwrap(),
        StatusCode::UNAUTHORIZED,
        Some("admin_credential_expired"),
    )
    .await;
    a.rest(
        "admin: operators reload of a config file that cannot be read",
        reload_as("ada-token").await.unwrap(),
        StatusCode::INTERNAL_SERVER_ERROR,
        Some("config_unreadable"),
    )
    .await;
    std::fs::write(&ops_path, "[[admin.operators]\n").unwrap();
    a.rest(
        "admin: operators reload of a file that is not TOML",
        reload_as("ada-token").await.unwrap(),
        StatusCode::UNPROCESSABLE_ENTITY,
        Some("operators_invalid"),
    )
    .await;
    a.rest(
        "admin: agents reload of a file that is not TOML",
        h2.client
            .post(h2.url("/admin/agents/reload"))
            .bearer_auth("ada-token")
            .send()
            .await
            .unwrap(),
        StatusCode::UNPROCESSABLE_ENTITY,
        Some("agents_invalid"),
    )
    .await;
    a.rest(
        "admin: keys reload of a file that is not TOML",
        h2.client
            .post(h2.url("/admin/keys/reload"))
            .bearer_auth("ada-token")
            .send()
            .await
            .unwrap(),
        StatusCode::UNPROCESSABLE_ENTITY,
        Some("keys_config_invalid"),
    )
    .await;
    std::fs::write(&ops_path, op_entry("ada", "ada-token", "viewer", "")).unwrap();
    a.rest(
        "admin: operators reload that leaves no admin",
        reload_as("ada-token").await.unwrap(),
        StatusCode::UNPROCESSABLE_ENTITY,
        Some("operators_no_admin"),
    )
    .await;

    // --- AuthZEN ---
    a.rest(
        "authzen: no bearer",
        h.authzen(None, authzen_body("read_file", json!({"repo": "alice/x"})))
            .await,
        StatusCode::UNAUTHORIZED,
        Some("missing_token"),
    )
    .await;
    a.rest(
        "authzen: body that is not an object",
        h.authzen(Some(&live.token), json!([1])).await,
        StatusCode::BAD_REQUEST,
        Some("invalid_request"),
    )
    .await;
    let batch: Value = post_batch(&h, &live.token, &json!({"evaluations": [7]}))
        .await
        .json()
        .await
        .unwrap();
    let e = &batch["evaluations"][0]["context"]["error"];
    a.check(
        "authzen batch: entry that is not an object",
        e["code"].as_str().unwrap_or_default(),
        None,
        e["message"].as_str().unwrap_or_default(),
        Some("invalid_request"),
    );

    // --- the proxy ---
    let denied = h
        .call(&narrow.token, "delete_repo", json!({"repo": "alice/x"}))
        .await;
    a.rpc(
        "proxy: call outside the capabilities",
        &denied,
        Some("capability_denied"),
    );
    let resp = h
        .client
        .post(h.url("/mcp/github"))
        .bearer_auth(&own.token)
        .header("accept", "application/json, text/event-stream")
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    a.rpc(
        "proxy: revoked lease",
        &resp.json().await.unwrap(),
        Some("lease_revoked"),
    );
    let resp = h
        .client
        .post(h.url("/mcp/github"))
        .header("accept", "application/json, text/event-stream")
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}))
        .send()
        .await
        .unwrap();
    a.rpc(
        "proxy: no bearer",
        &resp.json().await.unwrap(),
        Some("missing_token"),
    );
    let resp = h
        .client
        .post(h.url("/mcp/github"))
        .bearer_auth(&live.token)
        .header("accept", "application/json, text/event-stream")
        .header("content-type", "application/json")
        .body("{not json")
        .send()
        .await
        .unwrap();
    a.rpc(
        "proxy: body that is not JSON",
        &resp.json().await.unwrap(),
        Some("parse_error"),
    );
    let resp = h
        .client
        .post(h.url("/mcp/github"))
        .bearer_auth(&live.token)
        .header("accept", "application/json, text/event-stream")
        .json(&json!(42))
        .send()
        .await
        .unwrap();
    a.rpc(
        "proxy: JSON that is not a JSON-RPC message",
        &resp.json().await.unwrap(),
        Some("invalid_request"),
    );

    // --- RFC 8707 `resource` (ADR-0032): no OAuth discovery here, so no endpoint has a URL ---
    let b = a
        .rest(
            "token: resource without OAuth discovery",
            h.client
                .post(h.url("/token"))
                .json(&json!({
                    "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
                    "subject_token": live.token,
                    "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
                    "actor": "coder",
                    "authorization_details": [{"type": "attenuo_capabilities",
                        "capabilities": [{"server": "github", "tool": "read_file"}]}],
                    "client_id": "coder",
                    "client_secret": agent_secret("coder"),
                    "resource": "https://attenuo.example/mcp/github",
                }))
                .send()
                .await
                .unwrap(),
            StatusCode::BAD_REQUEST,
            Some("resource_unavailable"),
        )
        .await;
    assert_eq!(b["error"], "invalid_target");
    assert_eq!(b["error_description"], "resource_unavailable", "{b}");

    // --- last: an expired subject token (the clock moves past every token here) ---
    h.clock
        .advance(std::time::Duration::from_secs(400 * 24 * 3600));
    let b = a
        .rest(
            "token: subject token expired",
            h.exchange_raw(&live.token, "coder", &read).await,
            StatusCode::BAD_REQUEST,
            Some("token_expired"),
        )
        .await;
    assert_eq!(b["error"], "invalid_grant");
    assert!(b.get("error_description").is_none(), "{b}");

    // Every allowlisted generic refusal was driven.
    for (path, _) in GENERIC_REFUSALS {
        assert!(
            a.generic_seen.contains(path),
            "GENERIC_REFUSALS lists `{path}`, which no longer answers a generic code (or is \
             not driven): remove it"
        );
    }
}

/// The paths that need another configuration: a `[[root_grants]]` ceiling at
/// `/admin/root-token`, a PEP's unsigned AuthZEN chain that does not validate, and an exchange
/// too deep for a small `[issuer] max_depth` or naming an empty `actor` (with
/// `require_actor_auth = false`).
#[tokio::test]
async fn grant_and_body_chain_refusals_name_their_reason_in_code() {
    let h = Harness::start_tweaked(false, |cfg| {
        cfg.root_grants = vec![attenuo_server::config::RootGrant {
            subject: None,
            issuer: "https://idp.example".into(),
            agent: "planner".into(),
            capabilities: vec![attenuo_server::config::CapSpec::Short(
                "github:read_file".into(),
            )],
            attributes: BTreeMap::new(),
            may_act: None,
        }];
        cfg.authzen.allow_unsigned_chain = true;
        cfg.peps = vec![attenuo_server::config::PepConfig::with_secret_sha256(
            "gateway",
            sha256_hex(PEP_SECRET),
        )];
    })
    .await;
    let mut a = CodeAudit::default();
    let b = a
        .rest(
            "admin: root token wider than its grant",
            h.admin_post(
                "/admin/root-token",
                json!({"subject": "alice", "issuer": "https://idp.example", "agent": "planner",
                       "capabilities": ["github:*"]}),
            )
            .await,
            StatusCode::BAD_REQUEST,
            Some("scope_exceeds_grant"),
        )
        .await;
    assert_eq!(b["error"], "invalid_scope");
    assert!(b.get("error_description").is_none(), "{b}");

    // A genuine chain, sent once its hop has expired: it no longer validates.
    let root = h.mint_root("alice", "planner", &["github:read_file"]).await;
    let chain = h
        .state
        .tenants()
        .default_tenant()
        .keys()
        .verifier
        .verify(&root.token, time::OffsetDateTime::now_utc())
        .unwrap()
        .chain;
    let call =
        attenuo_core::ToolCall::new("github", "read_file", json!({"repo": "alice/public-site"}));
    let mut body = serde_json::to_value(authzen::to_request(&chain, &call)).unwrap();
    body["pep_id"] = json!("gateway");
    body["pep_secret"] = json!(PEP_SECRET);
    h.clock
        .advance(std::time::Duration::from_secs(400 * 24 * 3600));
    let b = a
        .rest(
            "authzen: PEP body chain that does not validate",
            h.authzen(None, body).await,
            StatusCode::BAD_REQUEST,
            Some("invalid_chain"),
        )
        .await;
    assert_eq!(b["error"], "invalid_request");
    assert!(b.get("error_description").is_none(), "{b}");

    // A chain deeper than `[issuer] max_depth`, and an empty `actor` (which only an exchange
    // without actor authentication can name).
    let h = Harness::start_tweaked(false, |cfg| {
        cfg.issuer.max_depth = 2;
        cfg.token.require_actor_auth = false;
    })
    .await;
    let root = h.mint_root("alice", "planner", &["github:*"]).await;
    let b = a
        .rest(
            "token: empty actor",
            h.exchange_as(&root.token, "", &["github:read_file"], None)
                .await,
            StatusCode::BAD_REQUEST,
            Some("invalid_agent"),
        )
        .await;
    assert_eq!(b["error"], "invalid_grant");
    assert!(b["decision_id"].is_string(), "still audited: {b}");
    let child = h
        .exchange(&root.token, "coder", &["github:read_file"])
        .await;
    let b = a
        .rest(
            "token: chain deeper than max_depth",
            h.exchange_raw(&child.token, "reviewer", &["github:read_file"])
                .await,
            StatusCode::BAD_REQUEST,
            Some("chain_too_deep"),
        )
        .await;
    assert_eq!(b["error"], "invalid_scope");
    assert!(b.get("error_description").is_none(), "{b}");
    assert!(b["decision_id"].is_string(), "still audited: {b}");
}

/// The proxy's refusal of an upstream's `401`: the upstream (a fake that wants a header the
/// proxy does not send) refused attenuo's own credentials, so the agent gets
/// `upstream_auth_refused`, not a generic upstream code and not a `401`.
#[tokio::test]
async fn an_upstream_refusal_names_its_reason_in_code() {
    let upstream = FakeMcpServer::new(TOOLS).with_required_header("x-upstream-key", "unset");
    let h = Harness::start_against(false, upstream, |_| {}).await;
    let mut a = CodeAudit::default();
    let root = h.mint_root("alice", "planner", &["github:*"]).await;
    let resp = h
        .client
        .post(h.url("/mcp/github"))
        .bearer_auth(&root.token)
        .header("accept", "application/json, text/event-stream")
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    assert!(resp.headers().get("www-authenticate").is_none());
    a.rpc(
        "proxy: the upstream refused attenuo's credentials",
        &resp.json().await.unwrap(),
        Some("upstream_auth_refused"),
    );
}

/// A refusal as the client sees it: status, every header but `date` and `content-length`, and
/// the whole JSON body, with a decision id (body and `X-Attenuo-Decision-Id`) replaced by
/// `<decision_id>` once checked to be the same in both.
async fn refusal_as_sent(resp: reqwest::Response) -> Value {
    let status = resp.status().as_u16();
    let mut headers = serde_json::Map::new();
    for (k, v) in resp.headers() {
        if k == "date" || k == "content-length" {
            continue;
        }
        headers.insert(k.as_str().into(), json!(v.to_str().unwrap()));
    }
    let mut body: Value = resp.json().await.unwrap();
    if let Some(id) = body.get("decision_id").cloned() {
        assert_eq!(
            headers.get("x-attenuo-decision-id"),
            Some(&id),
            "the header names the body's decision"
        );
        body["decision_id"] = json!("<decision_id>");
        headers.insert("x-attenuo-decision-id".into(), json!("<decision_id>"));
    }
    json!({"status": status, "headers": headers, "body": body})
}

/// Every refusal whose class or code was chosen from message text, or whose code was the
/// generic class, as sent before the change that chose them from typed errors: status, headers
/// and the whole body. Only `code` may change, and only where the expectation below says so.
#[tokio::test]
async fn refusal_bodies_are_pinned() {
    let h = Harness::start_tweaked(false, |cfg| {
        cfg.issuer.max_depth = 3;
        // As in `every_refusal_names_its_specific_reason_in_code`.
        cfg.issuer.max_ttl_seconds = Some(PAST_ANY_DATE);
    })
    .await;
    let open = Harness::start_tweaked(false, |cfg| cfg.token.require_actor_auth = false).await;
    let root = h.mint_root("alice", "planner", &["github:*"]).await;
    let any = h.mint_root("bob", "planner", &["*:*"]).await;
    const EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
    const JWT: &str = "urn:ietf:params:oauth:token-type:jwt";
    let json_body = |grant: &str, ty: &str| {
        json!({"grant_type": grant, "subject_token": root.token, "subject_token_type": ty,
               "actor": "coder", "client_id": "coder", "client_secret": agent_secret("coder"),
               "authorization_details": [{"type": "attenuo_capabilities",
                   "capabilities": [{"server": "github", "tool": "read_file"}]}]})
    };
    let post_json = |body: Value| h.client.post(h.url("/token")).json(&body).send();
    let post_raw = |ct: &'static str, body: String| {
        h.client
            .post(h.url("/token"))
            .header("content-type", ct)
            .body(body)
            .send()
    };
    const FORM: &str = "application/x-www-form-urlencoded";
    let form = |extra: &str| {
        format!(
            "grant_type={EXCHANGE}&subject_token={}&subject_token_type={JWT}&actor=coder\
             &client_id=coder&client_secret={}{extra}",
            root.token,
            agent_secret("coder")
        )
    };

    let mut seen = Vec::new();
    let mut pin = |name: &str, got: Value| seen.push((name.to_string(), got));

    pin(
        "token: unsupported grant_type",
        refusal_as_sent(post_json(json_body("password", JWT)).await.unwrap()).await,
    );
    pin(
        "token: unsupported subject_token_type",
        refusal_as_sent(
            post_json(json_body(EXCHANGE, "urn:example:saml"))
                .await
                .unwrap(),
        )
        .await,
    );
    let mut no_actor = json_body(EXCHANGE, JWT);
    no_actor.as_object_mut().unwrap().remove("actor");
    pin(
        "token: body without actor",
        refusal_as_sent(post_json(no_actor).await.unwrap()).await,
    );
    let mut bad_ttl = json_body(EXCHANGE, JWT);
    bad_ttl["requested_ttl_seconds"] = json!("soon");
    pin(
        "token: ill-typed requested_ttl_seconds",
        refusal_as_sent(post_json(bad_ttl).await.unwrap()).await,
    );
    // A field whose text names another refusal: decided by type, not by the words.
    let mut lookalike = json_body(EXCHANGE, JWT);
    lookalike["requested_ttl_seconds"] = json!("unsupported grant_type");
    pin(
        "token: field whose error text quotes a refusal",
        refusal_as_sent(post_json(lookalike).await.unwrap()).await,
    );
    pin(
        "token: body that is not JSON",
        refusal_as_sent(post_raw("application/json", "{".into()).await.unwrap()).await,
    );
    pin(
        "token: form parameter repeated",
        refusal_as_sent(post_raw(FORM, form("&actor=coder")).await.unwrap()).await,
    );
    pin(
        "token: form authorization_details not JSON",
        refusal_as_sent(
            post_raw(FORM, form("&authorization_details=nope"))
                .await
                .unwrap(),
        )
        .await,
    );
    pin(
        "token: form requested_ttl_seconds not a number",
        refusal_as_sent(
            post_raw(FORM, form("&requested_ttl_seconds=soon"))
                .await
                .unwrap(),
        )
        .await,
    );
    pin(
        "token: form may_act not JSON",
        refusal_as_sent(post_raw(FORM, form("&may_act=%5Bnope")).await.unwrap()).await,
    );
    pin(
        "token: form scope and authorization_details",
        refusal_as_sent(
            post_raw(
                FORM,
                form("&scope=github:read_file&authorization_details=%5B%5D"),
            )
            .await
            .unwrap(),
        )
        .await,
    );
    pin(
        "token: form scope entry that is not server:tool",
        refusal_as_sent(post_raw(FORM, form("&scope=github")).await.unwrap()).await,
    );

    // Minting refusals once the subject token verified (audited).
    let child = h
        .exchange(&root.token, "coder", &["github:read_file"])
        .await;
    pin(
        "token: delegation replayed",
        refusal_as_sent(
            h.exchange_raw(&root.token, "coder", &["github:read_file"])
                .await,
        )
        .await,
    );
    pin(
        "token: request wider than the parent",
        refusal_as_sent(
            h.exchange_raw(&child.token, "reviewer", &["github:delete_repo"])
                .await,
        )
        .await,
    );
    let grandchild = h
        .exchange(&child.token, "reviewer", &["github:read_file"])
        .await;
    pin(
        "token: chain deeper than max_depth",
        refusal_as_sent(
            h.exchange_raw(&grandchild.token, "x", &["github:read_file"])
                .await,
        )
        .await,
    );
    pin(
        "token: capability with an invalid name",
        refusal_as_sent(
            h.exchange_raw(&any.token, "coder", &["evil/github:x"])
                .await,
        )
        .await,
    );
    let open_root = open.mint_root("carol", "planner", &["github:*"]).await;
    pin(
        "token: empty actor",
        refusal_as_sent(
            open.exchange_as(&open_root.token, "", &["github:read_file"], None)
                .await,
        )
        .await,
    );

    // The same minting refusals at `POST /admin/root-token`.
    let root_token = |body: Value| h.admin_post("/admin/root-token", body);
    pin(
        "admin: root token with a lifetime out of range",
        refusal_as_sent(
            root_token(json!({"subject": "dan", "issuer": "https://idp.example",
                              "agent": "planner", "capabilities": ["github:*"],
                              "ttl_seconds": u64::MAX}))
            .await,
        )
        .await,
    );
    pin(
        "admin: root token for an empty agent",
        refusal_as_sent(
            root_token(json!({"subject": "dan", "issuer": "https://idp.example",
                              "agent": "", "capabilities": ["github:*"]}))
            .await,
        )
        .await,
    );
    pin(
        "admin: root token for an empty subject",
        refusal_as_sent(
            root_token(json!({"subject": "", "issuer": "https://idp.example",
                              "agent": "planner", "capabilities": ["github:*"]}))
            .await,
        )
        .await,
    );
    pin(
        "admin: root token with an invalid capability name",
        refusal_as_sent(
            root_token(json!({"subject": "dan", "issuer": "https://idp.example",
                              "agent": "planner", "capabilities": ["evil/github:x"]}))
            .await,
        )
        .await,
    );
    pin(
        "admin: root token capability that is not server:tool",
        refusal_as_sent(
            root_token(json!({"subject": "dan", "issuer": "https://idp.example",
                              "agent": "planner", "capabilities": ["github"]}))
            .await,
        )
        .await,
    );

    let got = Value::Array(
        seen.into_iter()
            .map(|(n, v)| json!({"name": n, "sent": v}))
            .collect(),
    );
    let want: Value = serde_json::from_str(PINNED_REFUSALS).unwrap();
    if got != want {
        panic!(
            "refusals differ from the pinned ones; as sent now:\n{}",
            serde_json::to_string_pretty(&got).unwrap()
        );
    }
}

/// What [`refusal_bodies_are_pinned`] expects, in its order.
const PINNED_REFUSALS: &str = r#"[
  {"name": "token: unsupported grant_type", "sent": {"status": 400, "headers": {"content-type": "application/json", "cache-control": "no-store"}, "body": {"error": "unsupported_grant_type", "code": "unsupported_grant_type", "detail": "unsupported grant_type `password`"}}},
  {"name": "token: unsupported subject_token_type", "sent": {"status": 400, "headers": {"content-type": "application/json", "cache-control": "no-store"}, "body": {"error": "invalid_request", "code": "unsupported_token_type", "detail": "unsupported subject_token_type `urn:example:saml`"}}},
  {"name": "token: body without actor", "sent": {"status": 400, "headers": {"content-type": "application/json", "cache-control": "no-store"}, "body": {"error": "invalid_request", "code": "malformed_request", "detail": "missing field `actor`"}}},
  {"name": "token: ill-typed requested_ttl_seconds", "sent": {"status": 400, "headers": {"content-type": "application/json", "cache-control": "no-store"}, "body": {"error": "invalid_request", "code": "malformed_request", "detail": "invalid type: string \"soon\", expected u64"}}},
  {"name": "token: field whose error text quotes a refusal", "sent": {"status": 400, "headers": {"content-type": "application/json", "cache-control": "no-store"}, "body": {"error": "invalid_request", "code": "malformed_request", "detail": "invalid type: string \"unsupported grant_type\", expected u64"}}},
  {"name": "token: body that is not JSON", "sent": {"status": 400, "headers": {"content-type": "application/json", "cache-control": "no-store"}, "body": {"error": "invalid_request", "code": "malformed_request", "detail": "EOF while parsing an object at line 1 column 1"}}},
  {"name": "token: form parameter repeated", "sent": {"status": 400, "headers": {"content-type": "application/json", "cache-control": "no-store"}, "body": {"error": "invalid_request", "code": "malformed_request", "detail": "parameter `actor` repeated"}}},
  {"name": "token: form authorization_details not JSON", "sent": {"status": 400, "headers": {"content-type": "application/json", "cache-control": "no-store"}, "body": {"error": "invalid_request", "code": "malformed_request", "detail": "authorization_details is not JSON: expected ident at line 1 column 2"}}},
  {"name": "token: form requested_ttl_seconds not a number", "sent": {"status": 400, "headers": {"content-type": "application/json", "cache-control": "no-store"}, "body": {"error": "invalid_request", "code": "malformed_request", "detail": "requested_ttl_seconds: invalid digit found in string"}}},
  {"name": "token: form may_act not JSON", "sent": {"status": 400, "headers": {"content-type": "application/json", "cache-control": "no-store"}, "body": {"error": "invalid_request", "code": "malformed_request", "detail": "may_act is not JSON: expected ident at line 1 column 3"}}},
  {"name": "token: form scope and authorization_details", "sent": {"status": 400, "headers": {"content-type": "application/json", "cache-control": "no-store"}, "body": {"error": "invalid_request", "code": "malformed_request", "detail": "use either scope or authorization_details, not both"}}},
  {"name": "token: form scope entry that is not server:tool", "sent": {"status": 400, "headers": {"content-type": "application/json", "cache-control": "no-store"}, "body": {"error": "invalid_scope", "code": "invalid_capability", "detail": "capability `github` must look like `server:tool`"}}},
  {"name": "token: delegation replayed", "sent": {"status": 400, "headers": {"content-type": "application/json", "x-attenuo-decision-id": "<decision_id>", "cache-control": "no-store"}, "body": {"error": "invalid_grant", "code": "replayed", "detail": "this credential was already used; present a fresh one", "error_description": "replayed", "decision_id": "<decision_id>"}}},
  {"name": "token: request wider than the parent", "sent": {"status": 400, "headers": {"content-type": "application/json", "x-attenuo-decision-id": "<decision_id>", "cache-control": "no-store"}, "body": {"error": "invalid_scope", "code": "scope_exceeds_parent", "detail": "delegation chain is invalid: hop 2 widens capabilities relative to hop 1: requested capability `github:delete_repo` is not covered by the parent capability set", "decision_id": "<decision_id>"}}},
  {"name": "token: chain deeper than max_depth", "sent": {"status": 400, "headers": {"content-type": "application/json", "x-attenuo-decision-id": "<decision_id>", "cache-control": "no-store"}, "body": {"error": "invalid_scope", "code": "chain_too_deep", "detail": "delegation chain is invalid: chain depth 4 exceeds the maximum of 3", "decision_id": "<decision_id>"}}},
  {"name": "token: capability with an invalid name", "sent": {"status": 400, "headers": {"content-type": "application/json", "x-attenuo-decision-id": "<decision_id>", "cache-control": "no-store"}, "body": {"error": "invalid_grant", "code": "invalid_capability", "detail": "delegation chain is invalid: hop 1 has an invalid capability: server name \"evil/github\" contains '/', which is not allowed", "decision_id": "<decision_id>"}}},
  {"name": "token: empty actor", "sent": {"status": 400, "headers": {"content-type": "application/json", "x-attenuo-decision-id": "<decision_id>", "cache-control": "no-store"}, "body": {"error": "invalid_grant", "code": "invalid_agent", "detail": "delegation chain is invalid: hop 1 has an empty agent id", "decision_id": "<decision_id>"}}},
  {"name": "admin: root token with a lifetime out of range", "sent": {"status": 400, "headers": {"content-type": "application/json", "cache-control": "no-store", "x-content-type-options": "nosniff"}, "body": {"error": "invalid_grant", "code": "ttl_out_of_range", "detail": "delegation chain is invalid: requested lifetime is out of range"}}},
  {"name": "admin: root token for an empty agent", "sent": {"status": 400, "headers": {"content-type": "application/json", "cache-control": "no-store", "x-content-type-options": "nosniff"}, "body": {"error": "invalid_grant", "code": "invalid_agent", "detail": "delegation chain is invalid: hop 0 has an empty agent id"}}},
  {"name": "admin: root token for an empty subject", "sent": {"status": 400, "headers": {"content-type": "application/json", "cache-control": "no-store", "x-content-type-options": "nosniff"}, "body": {"error": "invalid_grant", "code": "invalid_subject", "detail": "delegation chain is invalid: originating user subject is empty"}}},
  {"name": "admin: root token with an invalid capability name", "sent": {"status": 400, "headers": {"content-type": "application/json", "cache-control": "no-store", "x-content-type-options": "nosniff"}, "body": {"error": "invalid_grant", "code": "invalid_capability", "detail": "delegation chain is invalid: hop 0 has an invalid capability: server name \"evil/github\" contains '/', which is not allowed"}}},
  {"name": "admin: root token capability that is not server:tool", "sent": {"status": 400, "headers": {"content-type": "application/json", "cache-control": "no-store", "x-content-type-options": "nosniff"}, "body": {"error": "invalid_scope", "code": "invalid_capability", "detail": "capability `github` must look like `server:tool`"}}}
]"#;
