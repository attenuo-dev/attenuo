//! Two server nodes on one Postgres database (ADR-0037 section 2; plan PR 7b): only one leads;
//! a leader whose lease connection is killed is replaced within the TTL plus a renewal; and a
//! leader that was replaced but has not noticed yet answers `503 not_leader` on every
//! enforcement and write route, because the database refuses its epoch and the server turns
//! that refusal into the answer. The SQLite half (a leadership the test sets) is in
//! `leadership.rs`.
//!
//! The database comes from `ATTENUO_TEST_POSTGRES_URL` (no password in it; `PGPASSWORD` gives
//! one), as for the audit crate's Postgres tests; without it these tests print why and pass,
//! unless `ATTENUO_REQUIRE_POSTGRES=1`. Each test migrates a schema of its own and drops it.
#![cfg(feature = "postgres")]
// Configs are built field by field from `Config::default()`, as in the other server tests.
#![allow(clippy::field_reassign_with_default)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use attenuo_audit::{Fence, LeaderConfig, PasswordSource, PostgresConfig, PostgresLeaseStore};
use attenuo_policy::ToolAttrs;
use attenuo_proxy::testing::{spawn_router, FakeMcpServer, Spawned};
use attenuo_proxy::{ExtAuthzRoute, UpstreamConfig};
use attenuo_server::cluster::{Role, LEADER_ONLY_ROUTES};
use attenuo_server::{AppState, Config};
use reqwest::StatusCode;
use serde_json::{json, Value};

const URL_ENV: &str = "ATTENUO_TEST_POSTGRES_URL";
const REQUIRE_ENV: &str = "ATTENUO_REQUIRE_POSTGRES";
const ADMIN: &str = "cluster-admin";
const GATEWAY: &str = "cluster-gateway";

const TTL: Duration = Duration::from_millis(2_000);
const RENEW_EVERY: Duration = Duration::from_millis(200);
const MARGIN: Duration = Duration::from_millis(500);

const CONFIG: &str = r#"
[issuer]
issuer = "https://attenuo.example"
audience = "attenuo-test"
"#;

/// A migrated schema of its own, with a handle that runs SQL outside the fence; dropped at the
/// end of the test. `None` after saying why the test does not run.
struct Db {
    config: PostgresConfig,
    admin: PostgresLeaseStore,
    dir: tempfile::TempDir,
    upstream: Spawned,
}

impl Db {
    async fn new(test: &str) -> Option<Self> {
        let Ok(url) = std::env::var(URL_ENV) else {
            let required = std::env::var(REQUIRE_ENV).is_ok_and(|v| v == "1");
            assert!(!required, "{REQUIRE_ENV}=1 but {URL_ENV} is not set");
            eprintln!("{test}: skipped, {URL_ENV} is not set");
            return None;
        };
        let mut config = PostgresConfig::new(url);
        if std::env::var_os("PGPASSWORD").is_some() {
            config.password = PasswordSource::Env("PGPASSWORD".into());
        }
        config.schema = format!("pgserver_{}", uuid::Uuid::new_v4().simple());
        let admin = tokio::task::spawn_blocking({
            let config = config.clone();
            move || {
                PostgresLeaseStore::migrate(&config).expect("migrate a fresh schema");
                PostgresLeaseStore::open(&config, &Fence::new()).expect("open it")
            }
        })
        .await
        .unwrap();
        let upstream = FakeMcpServer::new(&["read_file"]).spawn().await.unwrap();
        Some(Self {
            config,
            admin,
            dir: tempfile::tempdir().unwrap(),
            upstream,
        })
    }

    /// Start a node named `name`. The nodes of one test share the issuer key and the policy
    /// file, as the replicas of one deployment do.
    async fn node(&self, name: &str) -> Node {
        let mut cfg = Config::from_toml(CONFIG).unwrap();
        cfg.issuer.private_key_pem_path = Some(self.dir.path().join("issuer.pem"));
        cfg.audit.sqlite_path = self
            .dir
            .path()
            .join(format!("{name}.sqlite"))
            .to_string_lossy()
            .into_owned();
        let policy = self.dir.path().join("policies.cedar");
        std::fs::write(&policy, "permit(principal, action, resource);").unwrap();
        cfg.policy.policies_path = Some(policy);
        cfg.policy.catalog = BTreeMap::from([(
            "github".to_string(),
            BTreeMap::from([("read_file".to_string(), ToolAttrs::new())]),
        )]);
        cfg.upstreams = vec![UpstreamConfig::new("github", self.upstream.url("/mcp"))];
        cfg.ext_authz = vec![ExtAuthzRoute {
            server: "github".into(),
            secret_sha256: {
                use sha2::Digest;
                hex::encode(sha2::Sha256::digest(GATEWAY.as_bytes()))
            },
            dpop_url: None,
        }];
        cfg.admin.token = Some(ADMIN.into());
        cfg.dev.allow_root_mint = true;
        // Refused on Postgres until a new leader takes the DPoP fence at takeover (PR 7b-2).
        cfg.token.dpop = attenuo_server::config::DpopMode::Off;
        let mut leader = LeaderConfig::new(name);
        leader.ttl = TTL;
        leader.renew_every = RENEW_EVERY;
        leader.margin = MARGIN;
        let pg = self.config.clone();
        let build = cfg.clone();
        let state = tokio::task::spawn_blocking(move || {
            AppState::from_config_on_postgres(
                &build,
                attenuo_core::clock::system_clock(),
                &pg,
                leader,
            )
            .map(Arc::new)
        })
        .await
        .unwrap()
        .expect("a node on Postgres");
        let main = attenuo_server::router(state.clone(), cfg.upstreams.clone(), &cfg);
        Node {
            main: spawn_router(main).await.unwrap(),
            state: Some(state),
            client: reqwest::Client::new(),
        }
    }

    /// Run the lease out now, as a release by its holder would.
    fn run_out(&self) {
        self.admin
            .execute_batch("UPDATE cluster_lease SET lease_until = '-infinity'")
            .unwrap();
    }
}

impl Drop for Db {
    fn drop(&mut self) {
        let _ = self.admin.execute_batch(&format!(
            "DROP SCHEMA IF EXISTS {} CASCADE",
            self.config.schema
        ));
    }
}

struct Node {
    main: Spawned,
    /// Taken by `Drop`, which stops the node's lease thread off the runtime.
    state: Option<Arc<AppState>>,
    client: reqwest::Client,
}

impl Node {
    fn state(&self) -> &AppState {
        self.state.as_ref().unwrap()
    }

    fn serving(&self) -> Option<u64> {
        self.state().leadership.serving_epoch()
    }

    fn fence(&self) -> &Fence {
        self.state().leadership.fence().unwrap()
    }

    /// Tick on the lease's thread now, off the runtime.
    async fn tick(&self) -> Role {
        self.try_tick().await.unwrap()
    }

    async fn try_tick(&self) -> Result<Role, String> {
        let state = self.state.clone().unwrap();
        tokio::task::spawn_blocking(move || state.leadership.tick_now())
            .await
            .unwrap()
    }

    async fn get(&self, path: &str) -> (StatusCode, Value) {
        let resp = self
            .client
            .get(self.main.url(path))
            .bearer_auth(ADMIN)
            .send()
            .await
            .unwrap();
        (resp.status(), resp.json().await.unwrap_or(Value::Null))
    }

    /// `method path` with `bearer`, extra headers and `body` (JSON): the status and body (the
    /// `data:` line of an event stream answer too).
    async fn send(
        &self,
        method: &str,
        path: &str,
        bearer: &str,
        headers: &[(&str, &str)],
        body: &Value,
    ) -> (StatusCode, Value) {
        let mut req = match method {
            "GET" => self.client.get(self.main.url(path)),
            _ => self.client.post(self.main.url(path)).json(body),
        };
        req = req
            .bearer_auth(bearer)
            .header("accept", "application/json, text/event-stream");
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let resp = req.send().await.unwrap();
        let status = resp.status();
        let text = resp.text().await.unwrap();
        let body = serde_json::from_str(&text)
            .ok()
            .or_else(|| {
                text.lines()
                    .find_map(|l| l.strip_prefix("data: "))
                    .and_then(|d| serde_json::from_str(d).ok())
            })
            .unwrap_or(Value::Null);
        (status, body)
    }

    async fn mint_root(&self) -> String {
        let (status, v) = self
            .send(
                "POST",
                "/admin/root-token",
                ADMIN,
                &[],
                &json!({"subject": "alice", "issuer": "https://idp.example",
                        "agent": "planner", "capabilities": ["github:*"]}),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{v}");
        v["access_token"].as_str().unwrap().to_owned()
    }

    async fn initialize(&self, token: &str) -> String {
        let resp = self
            .client
            .post(self.main.url("/mcp/github"))
            .header("accept", "application/json, text/event-stream")
            .bearer_auth(token)
            .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        resp.headers()["mcp-session-id"]
            .to_str()
            .unwrap()
            .to_owned()
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        // The lease thread steps down and is joined: blocking, so not on a runtime thread.
        if let Some(state) = self.state.take() {
            let _ = std::thread::spawn(move || drop(state)).join();
        }
    }
}

/// A request: method, path, bearer, extra headers and JSON body.
type Request<'a> = (&'a str, &'a str, &'a str, &'a [(&'a str, &'a str)], Value);

/// The stable code of an answer: REST `code`, or JSON-RPC `error.data.code`.
fn code_of(v: &Value) -> Option<&str> {
    v["code"].as_str().or(v["error"]["data"]["code"].as_str())
}

/// Poll `ready` until it holds, at most 30 s; false when it never did.
async fn eventually(mut ready: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if ready() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    false
}

/// Two nodes on one database: the first leads, the second waits. Only the leader serves; both
/// are ready; `/leaderz` tells them apart; and they keep their roles tick after tick.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_nodes_on_one_database_and_only_one_leads() {
    let Some(db) = Db::new("two_nodes_on_one_database_and_only_one_leads").await else {
        return;
    };
    let a = db.node("a").await;
    let b = db.node("b").await;
    for _ in 0..3 {
        assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
        assert_eq!(b.tick().await, Role::Standby);
    }
    assert_eq!((a.serving(), b.serving()), (Some(1), None));
    assert_eq!(
        a.get("/leaderz").await,
        (StatusCode::OK, json!({"leader": true}))
    );
    assert_eq!(
        b.get("/leaderz").await,
        (StatusCode::SERVICE_UNAVAILABLE, json!({"leader": false}))
    );
    let (status, ready) = a.get("/readyz").await;
    assert_eq!(status, StatusCode::OK, "{ready}");
    assert_eq!(ready["checks"]["leader"], "leader");
    assert_eq!(ready["checks"]["database"], "ok");
    let (status, ready) = b.get("/readyz").await;
    assert_eq!(status, StatusCode::OK, "{ready}");
    assert_eq!(
        ready,
        json!({"ready": true, "checks": {"audit": "standby", "leases": "standby",
                                         "database": "ok", "leader": "standby"}})
    );
    // The leader issues and enforces; the standby refuses before it reads anything.
    let token = a.mint_root().await;
    let sid = a.initialize(&token).await;
    let call = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                      "params": {"name": "read_file", "arguments": {}}});
    let (status, v) = a
        .send(
            "POST",
            "/mcp/github",
            &token,
            &[("mcp-session-id", &sid)],
            &call,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert!(v["error"].is_null(), "{v}");
    let (status, v) = b
        .send(
            "POST",
            "/mcp/github",
            &token,
            &[("mcp-session-id", &sid)],
            &call,
        )
        .await;
    assert_eq!(
        (status, code_of(&v)),
        (StatusCode::SERVICE_UNAVAILABLE, Some("not_leader")),
        "{v}"
    );
    let (status, v) = b
        .send(
            "POST",
            "/admin/root-token",
            ADMIN,
            &[],
            &json!({"subject": "alice", "issuer": "https://idp.example",
                    "agent": "planner", "capabilities": ["github:*"]}),
        )
        .await;
    assert_eq!(
        (status, code_of(&v)),
        (StatusCode::SERVICE_UNAVAILABLE, Some("not_leader")),
        "{v}"
    );
}

/// The leader's process stops ticking and its lease connection is killed: the standby, ticking
/// on its own timer, leads within the TTL plus one renewal (and a tolerance for the test's own
/// scheduling), by which time the old leader's self-fence has run out, so the two never serve
/// at once. The old leader then answers `not_leader` and, ticking again, finds the new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn killing_the_leaders_lease_connection_promotes_the_standby() {
    let Some(db) = Db::new("killing_the_leaders_lease_connection_promotes_the_standby").await
    else {
        return;
    };
    let a = db.node("a").await;
    let b = db.node("b").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.tick().await, Role::Standby);
    let la = a.state.clone().unwrap();
    let pid = tokio::task::spawn_blocking(move || {
        la.leadership.pause_ticks(true);
        la.leadership
            .with_lease_for_tests(|l| l.backend_pid())
            .unwrap()
            .unwrap()
    })
    .await
    .unwrap();
    db.admin
        .execute_batch(&format!("SELECT pg_terminate_backend({pid})"))
        .unwrap();
    let killed = Instant::now();
    let mut both = false;
    assert!(
        eventually(|| {
            let (sa, sb) = (a.serving(), b.serving());
            both |= sa.is_some() && sb.is_some();
            sb == Some(2)
        })
        .await,
        "the standby never led"
    );
    let took = killed.elapsed();
    // The scheduling tolerance: the standby's tick that finds the lease run out may begin up to
    // a renewal after it did, and runs a round trip; the test's own polling adds a little.
    let tolerance = Duration::from_millis(1_000);
    assert!(took <= TTL + RENEW_EVERY + tolerance, "took {took:?}");
    assert!(!both, "two nodes served at once");
    assert_eq!(a.serving(), None, "the old leader still serves");
    let (status, v) = a.get("/admin/audit").await;
    assert_eq!(
        (status, code_of(&v)),
        (StatusCode::SERVICE_UNAVAILABLE, Some("not_leader")),
        "{v}"
    );
    assert_eq!(
        a.get("/leaderz").await,
        (StatusCode::SERVICE_UNAVAILABLE, json!({"leader": false}))
    );
    assert_eq!(
        b.get("/leaderz").await,
        (StatusCode::OK, json!({"leader": true}))
    );
    // The old leader ticks again: the first tick finds its connection broken (an error, which
    // extends nothing), the next reconnects and finds the new leader. It never leads again.
    let first = a.try_tick().await;
    assert!(matches!(first, Err(_) | Ok(Role::Standby)), "{first:?}");
    assert_eq!(a.serving(), None);
    assert_eq!(a.tick().await, Role::Standby);
    a.state().leadership.pause_ticks(false);
    assert_eq!(a.serving(), None);
}

/// A leader replaced while its ticks were stopped, whose own clock says it still leads (its
/// fence pinned, as a node whose clock stopped): every enforcement and write route answers
/// `503 not_leader`, because the database refuses the old epoch and the server turns the
/// refusal into the answer; no route answers a success; and the node has learned it was
/// deposed. The fence is pinned again before each request, so each one is the first the node
/// sends after it was replaced.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deposed_leader_answers_not_leader_before_it_has_noticed() {
    let Some(db) = Db::new("a_deposed_leader_answers_not_leader_before_it_has_noticed").await
    else {
        return;
    };
    let a = db.node("a").await;
    let b = db.node("b").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    a.state().leadership.pause_ticks(true);
    b.state().leadership.pause_ticks(true);
    a.fence().pin_for_tests(1);
    // Made while `a` leads: a token, its lease, and a session.
    let token = a.mint_root().await;
    let sid = a.initialize(&token).await;
    let (_, v) = a.get("/admin/audit").await;
    assert!(v["entries"].is_array(), "{v}");
    let lease = {
        let (status, v) = a
            .send("POST", "/token/renew", &token, &[], &json!({}))
            .await;
        assert_eq!(status, StatusCode::OK, "{v}");
        v["lease"].as_str().unwrap().to_owned()
    };
    // `b` takes over; `a` has not ticked since.
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    b.state().leadership.pause_ticks(false);

    let call = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                      "params": {"name": "read_file", "arguments": {}}});
    let evaluation = json!({
        "subject": {"type": "agent", "id": ""},
        "action": {"name": "read_file"},
        "resource": {"type": "tool", "id": "github/read_file",
                     "properties": {"server": "github"}},
        "context": {"input": {}},
    });
    let session = [("mcp-session-id", sid.as_str())];
    let gateway = [
        ("mcp-session-id", sid.as_str()),
        ("x-attenuo-gateway-secret", GATEWAY),
        ("x-envoy-auth-partial-body", "false"),
    ];
    let root = json!({"subject": "alice", "issuer": "https://idp.example",
                      "agent": "planner", "capabilities": ["github:*"]});
    let lease_path = format!("/admin/leases/{lease}");
    let revoke_path = format!("/admin/leases/{lease}/revoke");
    // Requests a leader would answer with a success.
    let requests: Vec<Request<'_>> = vec![
        ("POST", "/mcp/github", &token, &session, call.clone()),
        (
            "POST",
            "/ext-authz/v1/mcp/github",
            &token,
            &gateway,
            call.clone(),
        ),
        (
            "POST",
            "/access/v1/evaluation",
            &token,
            &[],
            evaluation.clone(),
        ),
        (
            "POST",
            "/access/v1/evaluations",
            &token,
            &[],
            json!({"evaluations": [evaluation.clone()]}),
        ),
        ("POST", "/token/renew", &token, &[], json!({})),
        ("POST", "/admin/root-token", ADMIN, &[], root),
        ("GET", "/admin/audit", ADMIN, &[], Value::Null),
        ("GET", "/admin/audit/verify", ADMIN, &[], Value::Null),
        ("GET", "/admin/audit/checkpoints", ADMIN, &[], Value::Null),
        ("GET", "/admin/audit/checkpoint", ADMIN, &[], Value::Null),
        ("GET", &lease_path, ADMIN, &[], Value::Null),
        ("POST", &revoke_path, ADMIN, &[], json!({})),
        (
            "POST",
            "/admin/leases/revoke",
            ADMIN,
            &[],
            json!({"user": "alice"}),
        ),
        ("GET", "/admin/approvals", ADMIN, &[], Value::Null),
        ("POST", "/admin/policies/reload", ADMIN, &[], json!({})),
    ];
    for (method, path, bearer, headers, body) in &requests {
        a.fence().pin_for_tests(1);
        let (status, v) = a.send(method, path, bearer, headers, body).await;
        assert_eq!(
            (status, code_of(&v)),
            (StatusCode::SERVICE_UNAVAILABLE, Some("not_leader")),
            "{method} {path}: {v}"
        );
        assert_eq!(
            a.serving(),
            None,
            "{method} {path}: the node did not learn it was deposed"
        );
    }
    // Every leader-only route, as the admin, with a body of `{}`: no success, except the routes
    // below, which read no store and change nothing. A route that answers before it reads a
    // store (a bad body) may answer its own error.
    let local_reads = [
        (
            "GET /admin/policies",
            "the policy files as loaded, from memory",
        ),
        (
            "GET /admin/policies/check",
            "reads the policy file and compares it with the loaded set",
        ),
    ];
    let mut succeeded = Vec::new();
    for (route, why) in LEADER_ONLY_ROUTES {
        let path = route
            .replace("{server}", "github")
            .replace("{lease_id}", &lease)
            .replace("{id}", "00000000-0000-0000-0000-000000000001")
            .replace("{seq}", "1");
        for method in ["GET", "POST"] {
            a.fence().pin_for_tests(1);
            let (status, _) = a.send(method, &path, ADMIN, &[], &json!({})).await;
            if status.is_success() {
                eprintln!("{method} {path} ({why}): {status}");
                succeeded.push(format!("{method} {route}"));
            }
        }
    }
    assert_eq!(
        succeeded,
        local_reads
            .iter()
            .map(|(r, _)| (*r).to_owned())
            .collect::<Vec<_>>(),
        "a deposed leader answered a success"
    );
    // `b` serves the same token and session's lease.
    let (status, v) = b
        .send("POST", "/token/renew", &token, &[], &json!({}))
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
}
