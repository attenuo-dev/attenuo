//! AuthZEN conformance fixtures: every `tests/fixtures/authzen/*.json` file is a request (or a
//! short sequence of requests) and the answer the server must give, modelled on the OpenID
//! AuthZEN Authorization API 1.0 shapes. What the server implements, extends and leaves out
//! is in `docs/reference/authzen.md`.
//!
//! Fixture format (one JSON object per file):
//!
//! ```json
//! {
//!   "_note": "which spec section this exercises, and why",
//!   "token": { "capabilities": ["github:*"], "revoke": false },
//!   "steps": [
//!     {
//!       "method": "POST",
//!       "path": "/access/v1/evaluation",
//!       "auth": "bearer",
//!       "headers": { "x-request-id": "abc" },
//!       "grant_previous_approval": false,
//!       "body": { "subject": { "type": "agent", "id": "" }, "...": "..." },
//!       "raw_body": "only instead of body: sent as is, as application/json",
//!       "expect": { "status": 200, "headers": { "x-request-id": "abc" }, "body": { } }
//!     }
//!   ]
//! }
//! ```
//!
//! - `token` (optional): a root token is minted for `alice`, agent `planner`, through the dev
//!   root-mint route, with these capabilities (default `["github:*"]`); `revoke` revokes its
//!   lease before the first step. Each fixture gets its own run, so budgets and approvals do
//!   not leak between fixtures.
//! - `auth`: `"bearer"` (default: the fixture's token), `"none"`, or any other string, sent
//!   verbatim as the `Authorization` header.
//! - `grant_previous_approval`: before this step, grant (as an operator) the approval named by
//!   the previous answer's `context.approval_id`; the string `"$approval_token"` anywhere in
//!   this step's body is then replaced by the grant's approval token.
//! - `"$next_token"` anywhere in a step's body is replaced by the latest non-empty
//!   `page.next_token` an earlier step was answered with (an action search token is bound to
//!   the fixture's chain, whose lease id is random).
//! - The answer is normalised before it is compared, so only values that are random or depend
//!   on the clock are tolerated: `decision_id`, `approval_id`, `call_hash`, `expires_at`,
//!   `approval.id` and a non-empty `next_token` become `"<decision_id>"`, `"<approval_id>"`,
//!   ... (an empty `next_token`, the last page, is compared as is) and the server's base URL
//!   inside a string becomes `<base>`. Everything else, `decision` and `context.reason` above
//!   all, is compared exactly, and a member the fixture does not list is a failure. The
//!   expected value `"<any>"` accepts any value that is present (used for free-text error
//!   details).

// Configs are built field by field from `Config::default()`, as in the other server tests.
#![allow(clippy::field_reassign_with_default)]

#[path = "../../attenuo-audit/tests/common/without_bounds.rs"]
mod without_bounds;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use attenuo_policy::{ArgType, ToolAttrs};
use attenuo_proxy::testing::{spawn_router, Spawned};
use attenuo_server::{AppState, Config};
use reqwest::StatusCode;
use serde_json::{json, Map, Value};

const ADMIN: &str = "authzen-conformance-admin";

/// The policy every fixture runs against. The ids are what fixtures expect in
/// `context.policy_ids`.
const POLICY: &str = r#"
@id("public_reads")
permit(principal, action == Action::"github/read_file", resource)
when { context.input has repo && context.input.repo like "alice/public-*" };

@id("issues")
permit(principal, action == Action::"github/create_issue", resource);

@id("quarantined_sessions")
forbid(principal, action, resource)
when { context has session_id && context.session_id == "quarantined" };

@id("deletes")
permit(principal, action == Action::"github/delete_repo", resource);

@id("confirm_deletes")
@obligation("approval")
forbid(principal, action == Action::"github/delete_repo", resource)
when { !context.approval.present };

@id("payments")
permit(principal, action == Action::"github/pay", resource);
"#;

struct Harness {
    server: Spawned,
    state: Arc<AppState>,
    client: reqwest::Client,
    _dir: tempfile::TempDir,
}

impl Harness {
    async fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let policy_path = dir.path().join("policies.cedar");
        std::fs::write(&policy_path, POLICY).unwrap();
        let mut cfg = Config::default();
        cfg.issuer.issuer = "https://attenuo.test".into();
        cfg.issuer.audience = "attenuo-test".into();
        cfg.issuer.private_key_pem_path = Some(dir.path().join("keys/issuer.pem"));
        cfg.policy.policies_path = Some(policy_path);
        let repo = || ToolAttrs::new().with_input("repo", ArgType::String);
        cfg.policy.catalog = BTreeMap::from([(
            "github".to_string(),
            BTreeMap::from([
                ("read_file".to_string(), repo().readonly(true)),
                ("create_issue".to_string(), repo()),
                ("delete_repo".to_string(), repo()),
                (
                    "pay".to_string(),
                    ToolAttrs::new()
                        .with_input("recipient", ArgType::String)
                        .with_input("amount", ArgType::Long),
                ),
            ]),
        )]);
        cfg.audit.sqlite_path = dir.path().join("audit.db").to_string_lossy().into_owned();
        cfg.admin.token = Some(ADMIN.into());
        cfg.dev.allow_root_mint = true;
        let (router, state) = attenuo_server::build(&cfg).unwrap();
        Self {
            server: spawn_router(router).await.unwrap(),
            state,
            client: reqwest::Client::new(),
            _dir: dir,
        }
    }

    fn base(&self) -> String {
        self.server.url("")
    }

    async fn admin_post(&self, path: &str, body: Value) -> Value {
        let resp = self
            .client
            .post(self.server.url(path))
            .bearer_auth(ADMIN)
            .json(&body)
            .send()
            .await
            .unwrap();
        let status = resp.status();
        let v: Value = resp.json().await.unwrap_or(Value::Null);
        assert_eq!(status, StatusCode::OK, "POST {path}: {v}");
        v
    }

    /// A root token for alice and agent `planner`, as `token` in the fixture asks.
    async fn mint(&self, spec: &Value) -> String {
        let caps = spec
            .get("capabilities")
            .cloned()
            .unwrap_or_else(|| json!(["github:*"]));
        let v = self
            .admin_post(
                "/admin/root-token",
                json!({"subject": "alice", "issuer": "https://idp.example",
                       "agent": "planner", "capabilities": caps}),
            )
            .await;
        if spec.get("revoke").and_then(Value::as_bool) == Some(true) {
            let lease = v["lease"].as_str().unwrap();
            self.admin_post(
                &format!("/admin/leases/{lease}/revoke"),
                json!({"reason": "conformance fixture"}),
            )
            .await;
        }
        v["access_token"].as_str().unwrap().to_string()
    }
}

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/authzen")
}

fn fixtures() -> Vec<(String, Value)> {
    let mut out: Vec<(String, Value)> = std::fs::read_dir(fixture_dir())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .map(|p| {
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            let text = std::fs::read_to_string(&p).unwrap();
            let v: Value =
                serde_json::from_str(&text).unwrap_or_else(|e| panic!("{name}: not JSON: {e}"));
            (name, v)
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// Replace values that are random or clock-dependent with fixed placeholders.
fn normalise(v: &mut Value, base: &str) {
    match v {
        Value::Object(map) => {
            for (k, val) in map.iter_mut() {
                let placeholder = match k.as_str() {
                    "decision_id" | "approval_id" | "call_hash" | "expires_at" => {
                        Some(format!("<{k}>"))
                    }
                    "next_token" if val.as_str().is_some_and(|t| !t.is_empty()) => {
                        Some(format!("<{k}>"))
                    }
                    _ => None,
                };
                match placeholder {
                    Some(p) if val.is_string() => *val = Value::String(p),
                    _ => normalise(val, base),
                }
            }
            // `context.approval.id` is the approval's id.
            if map.contains_key("by") && map.get("id").is_some_and(Value::is_string) {
                map.insert("id".into(), json!("<approval_id>"));
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|i| normalise(i, base)),
        Value::String(s) if s.contains(base) => *s = s.replace(base, "<base>"),
        _ => {}
    }
}

/// Exact comparison, except that the expected string `"<any>"` accepts any present value.
/// Returns the path of the first difference.
fn matches(expected: &Value, actual: &Value, path: &str) -> Result<(), String> {
    match (expected, actual) {
        (Value::String(s), _) if s == "<any>" => Ok(()),
        (Value::Object(e), Value::Object(a)) => {
            for k in e.keys().chain(a.keys()) {
                let p = format!("{path}.{k}");
                match (e.get(k), a.get(k)) {
                    (Some(ev), Some(av)) => matches(ev, av, &p)?,
                    (Some(_), None) => return Err(format!("{p}: missing from the answer")),
                    (None, Some(av)) => return Err(format!("{p}: not expected, got {av}")),
                    (None, None) => unreachable!(),
                }
            }
            Ok(())
        }
        (Value::Array(e), Value::Array(a)) => {
            if e.len() != a.len() {
                return Err(format!("{path}: {} entries, expected {}", a.len(), e.len()));
            }
            for (i, (ev, av)) in e.iter().zip(a).enumerate() {
                matches(ev, av, &format!("{path}[{i}]"))?;
            }
            Ok(())
        }
        _ if expected == actual => Ok(()),
        _ => Err(format!("{path}: expected {expected}, got {actual}")),
    }
}

fn substitute(v: &mut Value, vars: &Map<String, Value>) {
    match v {
        Value::String(s) if s.starts_with('$') => {
            if let Some(val) = vars.get(&s[1..]) {
                *v = val.clone();
            }
        }
        Value::Object(map) => map.values_mut().for_each(|x| substitute(x, vars)),
        Value::Array(items) => items.iter_mut().for_each(|x| substitute(x, vars)),
        _ => {}
    }
}

async fn run_fixture(h: &Harness, name: &str, fx: &Value) -> Result<(), String> {
    let note = fx.get("_note").and_then(Value::as_str).unwrap_or_default();
    if note.trim().is_empty() {
        return Err("no `_note` naming the spec section it exercises".into());
    }
    let token = match fx.get("token") {
        Some(spec) => Some(h.mint(spec).await),
        None => None,
    };
    let steps = fx["steps"].as_array().ok_or("`steps` must be an array")?;
    if steps.is_empty() {
        return Err("`steps` is empty".into());
    }
    let mut vars = Map::new();
    let mut previous: Option<Value> = None;
    for (i, step) in steps.iter().enumerate() {
        let at = format!("{name} step {i}");
        if step.get("grant_previous_approval").and_then(Value::as_bool) == Some(true) {
            let id = previous
                .as_ref()
                .and_then(|p| p["context"]["approval_id"].as_str())
                .ok_or_else(|| format!("{at}: the previous answer has no approval_id"))?
                .to_string();
            let granted = h
                .admin_post(
                    &format!("/admin/approvals/{id}"),
                    json!({"decision": "grant"}),
                )
                .await;
            let t = granted["approval_token"]
                .as_str()
                .ok_or_else(|| format!("{at}: the grant carried no approval_token: {granted}"))?;
            vars.insert("approval_token".into(), json!(t));
        }

        let method = step.get("method").and_then(Value::as_str).unwrap_or("POST");
        let path = step["path"].as_str().ok_or(format!("{at}: no path"))?;
        let url = h.server.url(path);
        let mut req = match method {
            "GET" => h.client.get(&url),
            "POST" => h.client.post(&url),
            m => return Err(format!("{at}: unsupported method {m}")),
        };
        match step.get("auth").and_then(Value::as_str).unwrap_or("bearer") {
            "bearer" => {
                let t = token
                    .as_deref()
                    .ok_or_else(|| format!("{at}: auth bearer needs a `token` block"))?;
                req = req.bearer_auth(t);
            }
            "none" => {}
            raw => req = req.header("authorization", raw),
        }
        if let Some(hs) = step.get("headers").and_then(Value::as_object) {
            for (k, v) in hs {
                req = req.header(k.as_str(), v.as_str().unwrap_or_default());
            }
        }
        if let Some(raw) = step.get("raw_body").and_then(Value::as_str) {
            req = req
                .header("content-type", "application/json")
                .body(raw.to_string());
        } else if let Some(body) = step.get("body") {
            let mut body = body.clone();
            substitute(&mut body, &vars);
            req = req.json(&body);
        }
        let resp = req.send().await.map_err(|e| format!("{at}: {e}"))?;

        let expect = &step["expect"];
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        let text = resp.text().await.unwrap_or_default();
        let mut body: Value = serde_json::from_str(&text)
            .map_err(|e| format!("{at}: answer is not JSON ({e}): {text}"))?;
        let want_status = expect["status"]
            .as_u64()
            .ok_or(format!("{at}: no status"))?;
        if u64::from(status) != want_status {
            return Err(format!(
                "{at}: status {status}, expected {want_status}: {body}"
            ));
        }
        if let Some(hs) = expect.get("headers").and_then(Value::as_object) {
            for (k, v) in hs {
                let got = headers.get(k.as_str()).and_then(|x| x.to_str().ok());
                match (v, got) {
                    (Value::Null, None) => {}
                    (Value::Null, Some(g)) => {
                        return Err(format!("{at}: header {k} should be absent, got {g:?}"))
                    }
                    (Value::String(w), Some(g)) if w == g => {}
                    (w, g) => return Err(format!("{at}: header {k}: expected {w}, got {g:?}")),
                }
            }
        }
        if let Some(t) = body["page"]["next_token"]
            .as_str()
            .filter(|t| !t.is_empty())
        {
            vars.insert("next_token".into(), json!(t));
        }
        previous = Some(body.clone());
        normalise(&mut body, &h.base());
        let want = expect
            .get("body")
            .ok_or(format!("{at}: no expected body"))?;
        matches(want, &body, "$").map_err(|e| format!("{at}: {e}\n  answer: {body}"))?;
    }
    Ok(())
}

/// Every fixture in the directory, in name order, against one server. Failures are collected
/// so one run names them all.
#[tokio::test]
async fn authzen_fixtures_conform() {
    let h = Harness::start().await;
    let all = fixtures();
    assert!(
        all.len() >= 20,
        "expected the full fixture set, found {}",
        all.len()
    );
    let mut failures = Vec::new();
    for (name, fx) in &all {
        if let Err(e) = run_fixture(&h, name, fx).await {
            failures.push(e);
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} fixtures failed:\n{}",
        failures.len(),
        all.len(),
        failures.join("\n")
    );
}

/// The comparator and normaliser themselves: a fixture suite that accepts anything proves
/// nothing.
#[test]
fn comparator_is_exact_where_it_should_be() {
    let exp = json!({"decision": false, "context": {"reason": "policy_deny", "detail": "<any>"}});
    assert!(matches(
        &exp,
        &json!({"decision": false, "context": {"reason": "policy_deny", "detail": "x"}}),
        "$"
    )
    .is_ok());
    // A different decision, a different reason, an extra member and a missing member fail.
    for bad in [
        json!({"decision": true, "context": {"reason": "policy_deny", "detail": "x"}}),
        json!({"decision": false, "context": {"reason": "policy_allow", "detail": "x"}}),
        json!({"decision": false, "context": {"reason": "policy_deny", "detail": "x", "more": 1}}),
        json!({"decision": false, "context": {"reason": "policy_deny"}}),
    ] {
        assert!(matches(&exp, &bad, "$").is_err(), "{bad}");
    }
    let mut v = json!({"context": {"decision_id": "0193-abc", "approval": {"id": "a1", "by": "operator"},
                                   "url": "http://127.0.0.1:1/x"}});
    normalise(&mut v, "http://127.0.0.1:1");
    assert_eq!(
        v,
        json!({"context": {"decision_id": "<decision_id>",
                           "approval": {"id": "<approval_id>", "by": "operator"},
                           "url": "<base>/x"}})
    );
}

/// A batch stopped by `deny_on_first_deny` or `permit_on_first_permit` (AuthZEN 1.0 section
/// 7.1.2.1) audits exactly the entries it decided: one record per answered entry, with the
/// answer's `decision_id`, and none for the entries after the stop.
#[tokio::test]
async fn stopped_batch_audits_only_what_it_ran() {
    let h = Harness::start().await;
    let token = h.mint(&json!({})).await;
    let entry = |repo: &str, session: &str| json!({"context": {"input": {"repo": repo}, "session_id": session}});
    let cases = [
        (
            "deny_on_first_deny",
            [
                entry("alice/public-a", "dofd-1"),
                entry("alice/private-b", "dofd-2"),
                entry("alice/public-c", "dofd-3"),
            ],
            vec![("dofd-1", "allow"), ("dofd-2", "deny")],
        ),
        (
            "permit_on_first_permit",
            [
                entry("alice/private-b", "pofp-1"),
                entry("alice/public-a", "pofp-2"),
                entry("alice/private-d", "pofp-3"),
            ],
            vec![("pofp-1", "deny"), ("pofp-2", "allow")],
        ),
    ];
    for (semantic, entries, want) in cases {
        let body = json!({
            "subject": {"type": "agent", "id": ""},
            "action": {"name": "read_file"},
            "resource": {"type": "tool", "id": "github/read_file", "properties": {"server": "github"}},
            "options": {"evaluations_semantic": semantic},
            "evaluations": entries,
        });
        let resp = h
            .client
            .post(h.server.url("/access/v1/evaluations"))
            .bearer_auth(&token)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{semantic}");
        let answer: Value = resp.json().await.unwrap();
        let answered = answer["evaluations"].as_array().unwrap();
        assert_eq!(answered.len(), want.len(), "{semantic}: {answer}");

        let listing = h
            .client
            .get(h.server.url("/admin/audit?from=1&limit=1000"))
            .bearer_auth(ADMIN)
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap();
        let prefix = &want[0].0[..5];
        let records: Vec<&Value> = listing["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| &e["record"])
            .filter(|r| {
                r["session_id"]
                    .as_str()
                    .is_some_and(|s| s.starts_with(prefix))
            })
            .collect();
        let got: Vec<(&str, &str)> = records
            .iter()
            .map(|r| {
                (
                    r["session_id"].as_str().unwrap(),
                    r["decision"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(got, want, "{semantic}: records {records:?}");
        for (r, a) in records.iter().zip(answered) {
            assert_eq!(r["id"], a["context"]["decision_id"], "{semantic}");
            assert_eq!(r["tool"], "read_file");
        }
    }
}

impl Harness {
    async fn admin_get(&self, path: &str) -> Value {
        let resp = self
            .client
            .get(self.server.url(path))
            .bearer_auth(ADMIN)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "GET {path}");
        resp.json().await.unwrap()
    }

    /// The `entries` of an audit listing.
    async fn entries(&self, path: &str) -> Vec<Value> {
        self.admin_get(path).await["entries"]
            .as_array()
            .unwrap()
            .clone()
    }

    async fn post_as(&self, token: &str, path: &str, body: &Value) -> Value {
        let resp = self
            .client
            .post(self.server.url(path))
            .bearer_auth(token)
            .json(body)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "POST {path}");
        resp.json().await.unwrap()
    }
}

/// The catalog's github tools, in the order action search evaluates them.
const GITHUB_TOOLS: [&str; 4] = ["create_issue", "delete_repo", "pay", "read_file"];

/// Action search (AuthZEN 1.0 section 8) acts on nothing but the audit log: however often it
/// runs, over an approval-gated tool and a tool with a run limit alike, each request appends
/// exactly one `search` record (SR-117), and none of them is a decision, creates a pending
/// approval or charges a limit.
#[tokio::test]
async fn action_search_writes_one_search_record_and_charges_nothing() {
    let h = Harness::start().await;
    let token = h
        .mint(&json!({"capabilities": [
            "github:create_issue", "github:delete_repo", "github:read_file",
            {"server": "github", "tool": "pay", "limits": {"calls": 1}},
        ]}))
        .await;
    let before = h.entries("/admin/audit?from=1&limit=1000").await.len();
    let decisions_before = h
        .entries("/admin/audit?kind=decision&limit=1000")
        .await
        .len();
    let body = json!({
        "subject": {"type": "agent", "id": ""},
        "resource": {"type": "mcp_server", "id": "github"},
        "context": {"input": {"repo": "alice/public-site"}},
    });
    for _ in 0..3 {
        let a = h.post_as(&token, "/access/v1/search/action", &body).await;
        let names: Vec<&str> = a["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["create_issue", "pay", "read_file"], "{a}");
    }
    let after = h.entries("/admin/audit?from=1&limit=1000").await;
    let written: Vec<&Value> = after[before..].iter().map(|e| &e["record"]).collect();
    assert_eq!(written.len(), 3, "one record per search: {written:?}");
    for r in &written {
        assert_eq!(r["kind"], "search", "{r}");
        assert_eq!(r["search"], json!({"evaluated": 4, "permitted": 3}), "{r}");
    }
    // None of them is a decision: `kind=decision` lists what it listed before.
    let decisions = h.admin_get("/admin/audit?kind=decision&limit=1000").await;
    assert_eq!(
        decisions["entries"].as_array().unwrap().len(),
        decisions_before,
        "a search record is listed as a decision: {decisions}"
    );
    let approvals = h.admin_get("/admin/approvals").await;
    assert_eq!(
        approvals["approvals"].as_array().map(Vec::len),
        Some(0),
        "a search created an approval: {approvals}"
    );
    // The one call the run limit allows is still there: the searches charged nothing.
    let e = h
        .post_as(
            &token,
            "/access/v1/evaluation",
            &json!({
                "subject": {"type": "agent", "id": ""},
                "action": {"name": "pay", "properties": {"server": "github"}},
                "resource": {"type": "mcp_server", "id": "github"},
            }),
        )
        .await;
    assert_eq!(e["decision"], true, "{e}");
    assert_eq!(e["context"]["budget"]["calls_remaining"], 1, "{e}");
    // No search moved a decision metric: the evaluation above is the only decision.
    let metrics = h.state.metrics.render();
    let decided: u64 = metrics
        .lines()
        .filter(|l| l.starts_with("attenuo_decisions_total{"))
        .filter_map(|l| l.rsplit(' ').next()?.parse::<u64>().ok())
        .sum();
    assert_eq!(decided, 1, "{metrics}");
}

/// SR-117: the record of an action search names the search: kind `search`, `allow`,
/// `search_answered`, the run's chain, the searched server, tool `authzen.search`, the page's
/// counts, and the call's session and DPoP flag. Its `arguments_digest` is the digest of
/// `context.input` that an evaluation of the same request records, so an operator can match a
/// search to the calls that followed it. The log still verifies, hash chain and signature.
#[tokio::test]
async fn action_search_record_names_the_search_sr117() {
    let h = Harness::start().await;
    let token = h.mint(&json!({})).await;
    let input = json!({"repo": "alice/public-site"});
    let search = json!({
        "subject": {"type": "agent", "id": ""},
        "resource": {"type": "mcp_server", "id": "github"},
        "context": {"input": input, "session_id": "s-117"},
        "page": {"limit": 2},
    });
    let a = h.post_as(&token, "/access/v1/search/action", &search).await;
    // The first page: `create_issue` and `delete_repo`, of which the gated delete is no result.
    assert_eq!(
        a["results"],
        json!([{"name": "create_issue", "properties": {"server": "github"}}]),
        "{a}"
    );
    let records = h.admin_get("/admin/audit?kind=search&limit=1000").await;
    let records = records["entries"].as_array().unwrap();
    assert_eq!(records.len(), 1, "{records:?}");
    let r = &records[0]["record"];
    assert_eq!(r["kind"], "search");
    assert_eq!(r["decision"], "allow");
    assert_eq!(r["reason"], "search_answered");
    assert_eq!(r["server"], "github");
    assert_eq!(r["tool"], "authzen.search");
    assert_eq!(r["search"], json!({"evaluated": 2, "permitted": 1}));
    assert_eq!(r["session_id"], "s-117");
    assert!(r.get("dpop_bound").is_none(), "no DPoP proof was sent: {r}");
    assert_eq!(r["agents"], json!(["planner"]));
    assert_eq!(r["originating_subject"], "alice");
    assert!(
        r.get("policy_ids").is_none() && r.get("budget").is_none(),
        "{r}"
    );
    assert_eq!(
        r["arguments_digest"],
        attenuo_core::digest::sha256_json(&input),
        "the digest of context.input"
    );
    // The run's chain: the chain id of the root token's issuance.
    let roots = h.admin_get("/admin/audit?kind=root_token&limit=1000").await;
    let root = roots["entries"].as_array().unwrap().last().unwrap()["record"].clone();
    assert_eq!(r["chain_id"], root["chain_id"], "{r}");
    assert_eq!(r["chain_digest"], root["chain_digest"], "{r}");

    // An evaluation of the same request, a result as its action: the same arguments digest,
    // session and chain.
    let mut eval = search.clone();
    eval.as_object_mut().unwrap().remove("page");
    eval["action"] = json!({"name": "create_issue", "properties": {"server": "github"}});
    let e = h.post_as(&token, "/access/v1/evaluation", &eval).await;
    assert_eq!(e["decision"], true, "{e}");
    let id = e["context"]["decision_id"].as_str().unwrap();
    let d = h.admin_get(&format!("/admin/audit/records/{id}")).await;
    let d = &d["entry"]["record"];
    assert_eq!(d["kind"], "decision");
    assert_eq!(d["arguments_digest"], r["arguments_digest"], "{d}");
    assert_eq!(d["session_id"], r["session_id"], "{d}");
    assert_eq!(d["chain_id"], r["chain_id"], "{d}");
    assert_eq!(d["dpop_bound"], r["dpop_bound"], "{d}");

    // The hash chain and a signed checkpoint over the head, which holds the search record.
    let cp = h.admin_get("/admin/audit/checkpoint").await;
    let report = h.admin_get("/admin/audit/verify").await;
    assert_eq!(report["ok"], true, "{report}");
    assert_eq!(report["bad_checkpoints"], json!([]), "{report}");
    assert_eq!(report["last_signed_seq"], cp["seq"], "{report}");
    assert_eq!(report["unsigned_tail"], 0, "{report}");
    assert!(
        records[0]["seq"].as_u64().unwrap() <= cp["seq"].as_u64().unwrap(),
        "the checkpoint covers the search record"
    );
}

/// SR-117: a search refused before any candidate is evaluated writes no record: a malformed
/// `page` (refused before authentication), no token, an approval token and a page token of
/// another query (both refused after it).
#[tokio::test]
async fn a_refused_action_search_writes_no_record_sr117() {
    let h = Harness::start().await;
    let token = h.mint(&json!({})).await;
    let other = h.mint(&json!({})).await;
    let body = json!({
        "subject": {"type": "agent", "id": ""},
        "resource": {"type": "mcp_server", "id": "github"},
        "context": {"input": {"repo": "alice/public-site"}},
        "page": {"limit": 1},
    });
    // A page token of the other run, for the cursor refusal below.
    let theirs = h.post_as(&other, "/access/v1/search/action", &body).await;
    let theirs = theirs["page"]["next_token"].as_str().unwrap().to_string();
    let before = h.entries("/admin/audit?from=1&limit=1000").await.len();
    let mut bad_page = body.clone();
    bad_page["page"] = json!({"limit": 0});
    let mut approval = body.clone();
    approval["context"]["approval_token"] = json!("eyJ.not.checked");
    let mut cursor = body.clone();
    cursor["page"]["token"] = json!(theirs);
    for (what, bearer, body, status, code) in [
        ("invalid page", Some(&token), &bad_page, 400, "invalid_page"),
        ("no token", None, &body, 401, "missing_token"),
        (
            "approval token",
            Some(&token),
            &approval,
            400,
            "approval_token_not_accepted",
        ),
        (
            "another run's page token",
            Some(&token),
            &cursor,
            400,
            "invalid_cursor",
        ),
    ] {
        let mut req = h
            .client
            .post(h.server.url("/access/v1/search/action"))
            .json(body);
        if let Some(b) = bearer {
            req = req.bearer_auth(b);
        }
        let resp = req.send().await.unwrap();
        assert_eq!(resp.status().as_u16(), status, "{what}");
        let v: Value = resp.json().await.unwrap();
        assert_eq!(v["code"], code, "{what}: {v}");
    }
    assert_eq!(
        h.entries("/admin/audit?from=1&limit=1000").await.len(),
        before,
        "a refused search wrote a record"
    );
}

/// SR-117: a search whose record cannot be appended fails closed, as an issuance does: 500
/// `server_error` and no results, and the failed append is counted.
#[tokio::test]
async fn an_action_search_that_cannot_be_recorded_answers_nothing_sr117() {
    let h = Harness::start().await;
    let token = h.mint(&json!({})).await;
    // Every insert into the log fails, as on a full disk.
    h.state
        .unscoped_audit()
        .with_connection(|c| {
            c.execute_batch(
                "CREATE TRIGGER full_disk BEFORE INSERT ON audit \
                 BEGIN SELECT RAISE(FAIL, 'database or disk is full'); END;",
            )?;
            Ok(())
        })
        .unwrap();
    let resp = h
        .client
        .post(h.server.url("/access/v1/search/action"))
        .bearer_auth(&token)
        .json(&json!({
            "subject": {"type": "agent", "id": ""},
            "resource": {"type": "mcp_server", "id": "github"},
            "context": {"input": {"repo": "alice/public-site"}},
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let v: Value = resp.json().await.unwrap();
    assert_eq!(v["code"], "server_error", "{v}");
    assert!(v.get("results").is_none(), "{v}");
    assert!(
        h.state
            .metrics
            .render()
            .contains("attenuo_audit_append_errors_total 1\n"),
        "the failed append is counted"
    );
}

/// What action search returns is exactly the set of candidates that `POST
/// /access/v1/evaluation` decides `true` for the same subject, resource and context: it tells
/// a caller nothing that evaluating each tool one at a time would not, and it leaves out no
/// tool evaluation would allow without an approval.
#[tokio::test]
async fn action_search_agrees_with_evaluation() {
    let h = Harness::start().await;
    let contexts = [
        json!(null),
        json!({"input": {"repo": "alice/public-site"}}),
        json!({"input": {"repo": "alice/private"}}),
        json!({"input": {"repo": "alice/public-site"}, "session_id": "quarantined"}),
    ];
    for caps in [
        json!(["github:*"]),
        json!(["github:read_file", "github:pay"]),
    ] {
        // A fresh run per capability set; nothing here is limited, so evaluations change no
        // later answer.
        let token = h.mint(&json!({ "capabilities": caps })).await;
        for context in &contexts {
            let mut search = json!({
                "subject": {"type": "agent", "id": ""},
                "resource": {"type": "mcp_server", "id": "github"},
            });
            if !context.is_null() {
                search["context"] = context.clone();
            }
            let found = h.post_as(&token, "/access/v1/search/action", &search).await;
            let found: Vec<String> = found["results"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r["name"].as_str().unwrap().to_string())
                .collect();
            let mut allowed = Vec::new();
            for tool in GITHUB_TOOLS {
                let mut eval = search.clone();
                eval["action"] = json!({"name": tool, "properties": {"server": "github"}});
                let e = h.post_as(&token, "/access/v1/evaluation", &eval).await;
                if e["decision"] == true {
                    allowed.push(tool.to_string());
                }
            }
            assert_eq!(found, allowed, "capabilities {caps}, context {context}");
        }
    }
}

/// SR-116: action search paged over every catalogued tool of the server, the ones the token's
/// capabilities do not name included, so the pages of a `page.limit` of 1 counted the catalog
/// (and placed the caller's own tools in it), which evaluating one tool at a time does not
/// tell: a tool outside the capabilities is `capability_denied` whether it is catalogued or
/// not. The candidates are now the catalogued tools the capabilities could permit, the
/// proxy's `tools/list` filter, so paging shows nothing the caller's own token does not name.
#[tokio::test]
async fn action_search_pages_only_over_the_tools_the_capabilities_name_sr116() {
    let h = Harness::start().await;
    let token = h.mint(&json!({"capabilities": ["github:read_file"]})).await;
    let mut body = json!({
        "subject": {"type": "agent", "id": ""},
        "resource": {"type": "mcp_server", "id": "github"},
        "context": {"input": {"repo": "alice/public-site"}},
        "page": {"limit": 1},
    });
    let mut pages = Vec::new();
    loop {
        let a = h.post_as(&token, "/access/v1/search/action", &body).await;
        let next = a["page"]["next_token"].as_str().unwrap().to_string();
        pages.push(a["results"].clone());
        if next.is_empty() {
            break;
        }
        assert!(pages.len() < 10, "paging did not end");
        body["page"]["token"] = json!(next);
    }
    assert_eq!(
        pages,
        [json!([{"name": "read_file", "properties": {"server": "github"}}])],
        "one page, holding the one tool the token names"
    );
    // What evaluation tells about a tool outside the capabilities: the same answer for a
    // catalogued tool and one the catalog does not have.
    let reason = |tool: &str| {
        let eval = json!({
            "subject": {"type": "agent", "id": ""},
            "action": {"name": tool, "properties": {"server": "github"}},
            "resource": {"type": "mcp_server", "id": "github"},
            "context": {"input": {"repo": "alice/public-site"}},
        });
        let h = &h;
        let token = &token;
        async move {
            let e = h.post_as(token, "/access/v1/evaluation", &eval).await;
            assert_eq!(e["decision"], false, "{e}");
            e["context"]["reason"].clone()
        }
    };
    assert_eq!(reason("pay").await, json!("capability_denied"));
    assert_eq!(reason("not_catalogued").await, json!("capability_denied"));
    // A server the token does not name at all: no candidate, no next page.
    body["resource"]["id"] = json!("vault");
    body["page"] = json!({"limit": 1});
    let a = h.post_as(&token, "/access/v1/search/action", &body).await;
    assert_eq!(
        a,
        json!({"page": {"next_token": "", "count": 0}, "results": []})
    );
}

/// AuthZEN 1.0 section 8.2: an action search `page.token` belongs to the query it was issued
/// for, the chain above all. Another run's token, even for the same server, context and
/// position, is refused rather than continued under this run; an old-format token (an offset
/// only, as tokens were before they were bound) is refused too.
#[tokio::test]
async fn action_search_token_of_another_run_is_refused() {
    let h = Harness::start().await;
    let alice = h.mint(&json!({})).await;
    let other = h.mint(&json!({})).await;
    let mut body = json!({
        "subject": {"type": "agent", "id": ""},
        "resource": {"type": "mcp_server", "id": "github"},
        "context": {"input": {"repo": "alice/public-site"}},
        "page": {"limit": 1},
    });
    let first = h.post_as(&alice, "/access/v1/search/action", &body).await;
    let token = first["page"]["next_token"].as_str().unwrap().to_string();
    assert!(!token.is_empty(), "{first}");
    // The other run's own first page gives another token for the same position.
    let theirs = h.post_as(&other, "/access/v1/search/action", &body).await;
    assert_ne!(theirs["page"]["next_token"], first["page"]["next_token"]);
    let search = |bearer: &str, body: &Value| {
        h.client
            .post(h.server.url("/access/v1/search/action"))
            .bearer_auth(bearer.to_string())
            .json(body)
            .send()
    };
    body["page"]["token"] = json!(token);
    for (bearer, t, what) in [
        (&other, token.as_str(), "another subject (delegation chain)"),
        (&alice, "AQQBAAAAAAAAAAE", "not a cursor this server issued"),
    ] {
        body["page"]["token"] = json!(t);
        let resp = search(bearer, &body).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let e: Value = resp.json().await.unwrap();
        assert_eq!(e["code"], "invalid_cursor", "{e}");
        let detail = e["detail"].as_str().unwrap();
        assert!(detail.contains(what), "{detail}");
        assert!(!detail.contains(&token), "{detail}");
    }
    // Under its own run, the token continues: the second candidate, delete_repo, is
    // approval-gated, so the page is empty and more remain.
    body["page"]["token"] = json!(token);
    let second = h.post_as(&alice, "/access/v1/search/action", &body).await;
    assert_eq!(second["page"]["count"], 0, "{second}");
    assert_ne!(second["page"]["next_token"], "", "{second}");
}
