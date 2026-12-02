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

use std::sync::Arc;
use std::time::{Duration, Instant};

use attenuo_audit::{Fence, LeaderConfig, PasswordSource, PostgresConfig, PostgresLeaseStore};
use attenuo_proxy::testing::{spawn_router, FakeMcpServer, Spawned};
use attenuo_server::cluster::{ClusterCounters, Role, LEADER_ONLY_ROUTES};
use attenuo_server::operators::token_sha256_hex;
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

/// The deployment's files, as the replicas share them: the config file names the signing key,
/// the retired keys still trusted, and the operators; the policy file is beside it.
struct Files<'a> {
    signing: &'a str,
    previous: &'a [&'a str],
    /// `[[admin.operators]]` with role `admin`; the credential of `name` is
    /// [`operator_credential`] of it.
    operators: &'a [&'a str],
}

impl Default for Files<'_> {
    fn default() -> Self {
        Self {
            signing: "k1.pem",
            previous: &[],
            operators: &[],
        }
    }
}

/// An operator's credential, made at run time.
fn operator_credential(name: &str) -> String {
    format!("{name}-cluster-credential")
}

/// A migrated schema of its own, with a handle that runs SQL outside the fence; dropped at the
/// end of the test. `None` after saying why the test does not run.
struct Db {
    config: PostgresConfig,
    admin: PostgresLeaseStore,
    dir: tempfile::TempDir,
    upstream: Spawned,
    fake: FakeMcpServer,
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
        let fake = FakeMcpServer::new(&["read_file"]).with_listen_stream(true);
        let upstream = fake.spawn().await.unwrap();
        let dir = tempfile::tempdir().unwrap();
        for name in ["k1.pem", "k2.pem"] {
            let key = attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
                issuer: "https://attenuo.example".into(),
                audience: "attenuo-test".into(),
                max_depth: 4,
                default_ttl: time::Duration::minutes(5),
            });
            std::fs::write(dir.path().join(name), key.private_key_pem()).unwrap();
        }
        let db = Self {
            config,
            admin,
            dir,
            upstream,
            fake,
        };
        db.write_policy("permit(principal, action, resource);");
        db.write_config(&Files::default());
        Some(db)
    }

    fn path(&self, name: &str) -> std::path::PathBuf {
        self.dir.path().join(name)
    }

    fn write_policy(&self, text: &str) {
        std::fs::write(self.path("policies.cedar"), text).unwrap();
    }

    /// Write the shared config file (whole, then renamed into place).
    fn write_config(&self, files: &Files) {
        let gateway = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(GATEWAY.as_bytes()))
        };
        let previous: Vec<String> = files
            .previous
            .iter()
            .map(|p| format!("{:?}", self.path(p).display().to_string()))
            .collect();
        let operators: String = files
            .operators
            .iter()
            .map(|name| {
                format!(
                    "[[admin.operators]]\nname = \"{name}\"\ntoken_sha256 = \"{}\"\nrole = \"admin\"\n\n",
                    token_sha256_hex(&operator_credential(name))
                )
            })
            .collect();
        let text = format!(
            "[issuer]\nissuer = \"https://attenuo.example\"\naudience = \"attenuo-test\"\n\
             private_key_pem_path = {signing:?}\nprevious_key_paths = [{previous}]\n\n\
             [audit]\nsqlite_path = {sqlite:?}\n\n\
             [token]\ndpop = \"off\"\n\n\
             [proxy]\nstream_recheck_seconds = 1\n\n\
             [dev]\nallow_root_mint = true\n\n\
             [policy]\npolicies_path = {policy:?}\n\n\
             [policy.catalog.github.read_file]\n\n\
             [[upstreams]]\nname = \"github\"\nurl = {upstream:?}\n\n\
             [[ext_authz]]\nserver = \"github\"\nsecret_sha256 = \"{gateway}\"\n\n\
             [admin]\ntoken = \"{ADMIN}\"\n\n{operators}",
            signing = self.path(files.signing).display().to_string(),
            previous = previous.join(", "),
            sqlite = self.path("unused.sqlite").display().to_string(),
            policy = self.path("policies.cedar").display().to_string(),
            upstream = self.upstream.url("/mcp"),
        );
        let tmp = self.path("attenuo.toml.tmp");
        std::fs::write(&tmp, text).unwrap();
        std::fs::rename(&tmp, self.path("attenuo.toml")).unwrap();
    }

    /// Start a node named `name` from the shared files, as they are now.
    async fn node(&self, name: &str) -> Node {
        let cfg = Config::load(&self.path("attenuo.toml")).unwrap();
        // Refused on Postgres until a new leader takes the DPoP fence at takeover (PR 7b-2).
        assert_eq!(cfg.token.dpop, attenuo_server::config::DpopMode::Off);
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

    /// Run the takeover reload when one is owed (as the next request would), then
    /// [`serving`](Self::serving).
    async fn ready(&self) -> Option<u64> {
        self.state().leadership.ensure_ready().await;
        self.serving()
    }

    /// Block the lease thread, as a process that stopped would: it neither ticks nor publishes
    /// a role until the guard is dropped, so the published role stays what it was while the
    /// fence runs out on its own clock.
    fn stall(&self) -> Stall {
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let (started, running) = std::sync::mpsc::channel::<()>();
        let state = self.state.clone().unwrap();
        let thread = std::thread::spawn(move || {
            state.leadership.with_lease_for_tests(move |_| {
                let _ = started.send(());
                let _ = wait.recv();
            });
        });
        running.recv().expect("the lease thread runs the stall");
        Stall {
            release: Some(release),
            thread: Some(thread),
        }
    }

    fn counters(&self) -> Arc<ClusterCounters> {
        self.state().leadership.counters()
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

/// A stalled lease thread ([`Node::stall`]); dropping it lets the thread go on.
struct Stall {
    release: Option<std::sync::mpsc::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Stall {
    fn drop(&mut self) {
        drop(self.release.take());
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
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

/// Poll `node` until it serves (running an owed takeover reload, as a request would), at most
/// 30 s: the epoch it serves at, `None` when it never did.
async fn eventually_serving(node: &Node) -> Option<u64> {
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if let Some(epoch) = node.ready().await {
            return Some(epoch);
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    None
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
    // A new leader serves once its takeover reload has run: `/leaderz` runs it when no
    // request has.
    assert_eq!(a.serving(), None);
    assert_eq!(
        a.get("/leaderz").await,
        (StatusCode::OK, json!({"leader": true}))
    );
    assert_eq!((a.serving(), b.ready().await), (Some(1), None));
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
    assert_eq!(a.ready().await, Some(1));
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
    let deadline = killed + Duration::from_secs(30);
    loop {
        let sa = a.serving();
        let sb = b.ready().await;
        both |= sa.is_some() && sb.is_some();
        if sb == Some(2) {
            break;
        }
        assert!(Instant::now() < deadline, "the standby never led");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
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

/// A leader replaced while its lease thread was stalled (its published role still says it
/// leads), whose own clock says it still leads (its fence pinned, as a node whose clock
/// stopped): every enforcement and write route answers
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
    assert_eq!(a.ready().await, Some(1));
    let _stalled = a.stall();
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
    // The dry run with a valid body: when the body states the run's labels (`session`) and
    // limits (`budget`) it reads no store, so a deposed node that has not noticed answers it
    // from what it holds in memory (no record, no charge, nothing changed). Without them it
    // reads them from the lease store, which refuses the old epoch: the node learns it was
    // deposed, and the gate turns the answer into `not_leader`.
    let mut dry_run = evaluation.clone();
    dry_run["token"] = json!(token);
    a.fence().pin_for_tests(1);
    let (status, v) = a
        .send("POST", "/admin/policies/evaluate", ADMIN, &[], &dry_run)
        .await;
    assert_eq!(
        (status, code_of(&v)),
        (StatusCode::SERVICE_UNAVAILABLE, Some("not_leader")),
        "{v}"
    );
    dry_run["session"] = json!({});
    dry_run["budget"] = json!({});
    a.fence().pin_for_tests(1);
    let (status, v) = a
        .send("POST", "/admin/policies/evaluate", ADMIN, &[], &dry_run)
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["lease_check"], "skipped", "{v}");
    // `b` serves the same token and session's lease.
    let (status, v) = b
        .send("POST", "/token/renew", &token, &[], &json!({}))
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
}

/// An AuthZEN evaluation of `github/read_file` for the bearer's own chain.
fn evaluation() -> Value {
    json!({
        "subject": {"type": "agent", "id": ""},
        "action": {"name": "read_file"},
        "resource": {"type": "tool", "id": "github/read_file",
                     "properties": {"server": "github"}},
        "context": {"input": {}},
    })
}

fn read_file_call() -> Value {
    json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
           "params": {"name": "read_file", "arguments": {}}})
}

/// A new leader enforces the files as they are when it takes over, not as it loaded them at
/// start: the old leader reloaded a tighter policy, removed an operator and retired a signing
/// key; the standby, started before all that, takes over and enforces each change, before it
/// serves its first request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_leader_enforces_the_files_the_old_leader_reloaded() {
    let Some(db) = Db::new("a_new_leader_enforces_the_files_the_old_leader_reloaded").await else {
        return;
    };
    db.write_config(&Files {
        operators: &["ops-old"],
        ..Files::default()
    });
    let a = db.node("a").await;
    let b = db.node("b").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.tick().await, Role::Standby);
    let old_operator = operator_credential("ops-old");
    // A token signed with k1, and an operator who works, while `a` leads.
    let token = a.mint_root().await;
    let (status, v) = a
        .send("POST", "/access/v1/evaluation", &token, &[], &evaluation())
        .await;
    assert_eq!(
        (status, &v["decision"]),
        (StatusCode::OK, &json!(true)),
        "{v}"
    );
    let (status, v) = a
        .send("GET", "/admin/audit", &old_operator, &[], &Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");

    // The files change: a policy that forbids everything, the operator removed, k1 retired
    // for k2 (and no longer trusted). The leader reloads each.
    db.write_policy("forbid(principal, action, resource);");
    db.write_config(&Files {
        signing: "k2.pem",
        ..Files::default()
    });
    for (path, body) in [
        ("/admin/policies/reload", json!({})),
        ("/admin/operators/reload", json!({})),
        (
            "/admin/keys/reload",
            json!({"allow_drop_current": true, "allow_drop_audit_key": true}),
        ),
    ] {
        let (status, v) = a.send("POST", path, ADMIN, &[], &body).await;
        assert_eq!(status, StatusCode::OK, "{path}: {v}");
    }
    let signed_with_k2 = a.mint_root().await;
    let (status, v) = a
        .send(
            "POST",
            "/access/v1/evaluation",
            &signed_with_k2,
            &[],
            &evaluation(),
        )
        .await;
    assert_eq!(
        (status, &v["decision"]),
        (StatusCode::OK, &json!(false)),
        "{v}"
    );
    let (status, v) = a
        .send("POST", "/access/v1/evaluation", &token, &[], &evaluation())
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{v}");
    let (status, v) = a
        .send("GET", "/admin/audit", &old_operator, &[], &Value::Null)
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{v}");
    // A standby does not reload (the routes are leader-only): until it takes over, its
    // any-node answers show the files it loaded at start.
    let (status, v) = b
        .send("POST", "/admin/policies/reload", ADMIN, &[], &json!({}))
        .await;
    assert_eq!(code_of(&v), Some("not_leader"), "{status} {v}");
    let (status, v) = b
        .send("GET", "/admin/whoami", &old_operator, &[], &Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");

    // `b` takes over.
    let _stalled = a.stall();
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    let reloads = b.counters().takeover_reloads[0].load(std::sync::atomic::Ordering::Relaxed);
    // Its first request runs the takeover reload, and is decided by the files as they are.
    let fresh = b.mint_root().await;
    assert_eq!(
        b.counters().takeover_reloads[0].load(std::sync::atomic::Ordering::Relaxed),
        reloads + 1
    );
    let (status, v) = b
        .send("POST", "/access/v1/evaluation", &fresh, &[], &evaluation())
        .await;
    assert_eq!(
        (status, &v["decision"]),
        (StatusCode::OK, &json!(false)),
        "{v}"
    );
    assert_eq!(v["context"]["reason"], "policy_deny", "{v}");
    let sid = b.initialize(&fresh).await;
    let calls = db.fake.recorded_calls().len();
    let (status, v) = b
        .send(
            "POST",
            "/mcp/github",
            &fresh,
            &[("mcp-session-id", &sid)],
            &read_file_call(),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert!(
        !v["error"].is_null(),
        "the forbidden call was answered: {v}"
    );
    assert_eq!(
        db.fake.recorded_calls().len(),
        calls,
        "the forbidden call was forwarded"
    );
    // The removed operator is refused, everywhere on the node.
    for path in ["/admin/audit", "/admin/whoami"] {
        let (status, v) = b.send("GET", path, &old_operator, &[], &Value::Null).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}: {v}");
    }
    // The token signed with the retired key is not trusted, and `/jwks` lists k2 only.
    let (status, v) = b
        .send("POST", "/access/v1/evaluation", &token, &[], &evaluation())
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{v}");
    let (_, jwks) = b.get("/.well-known/jwks.json").await;
    let (_, on_a) = a.get("/.well-known/jwks.json").await;
    assert_eq!(
        jwks, on_a,
        "the new leader publishes the keys the old one did"
    );
    assert_eq!(jwks["keys"].as_array().map(Vec::len), Some(1), "{jwks}");
    // The reload's records name the takeover.
    let (status, v) = b.get("/admin/audit?order=desc&limit=50").await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let text = v.to_string();
    assert!(
        text.contains(attenuo_server::takeover::TAKEOVER_OPERATOR),
        "{v}"
    );
}

/// A takeover reload that fails (the policy file does not parse): the new leader does not
/// serve, forwards nothing, steps down and counts it; once the file is fixed it takes the
/// lease again and serves.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_takeover_reload_keeps_the_node_from_serving() {
    let Some(db) = Db::new("a_failed_takeover_reload_keeps_the_node_from_serving").await else {
        return;
    };
    let a = db.node("a").await;
    let b = db.node("b").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));
    let token = a.mint_root().await;
    let sid = a.initialize(&token).await;
    db.write_policy("this is not a policy");
    a.state().leadership.pause_ticks(true);
    b.state().leadership.pause_ticks(true);
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    let requests = db.fake.recorded_requests().len();
    let (status, v) = b
        .send(
            "POST",
            "/mcp/github",
            &token,
            &[("mcp-session-id", &sid)],
            &read_file_call(),
        )
        .await;
    assert_eq!(
        (status, code_of(&v)),
        (StatusCode::SERVICE_UNAVAILABLE, Some("not_leader")),
        "{v}"
    );
    assert_eq!(
        db.fake.recorded_requests().len(),
        requests,
        "a request was forwarded"
    );
    let (status, v) = b
        .send("POST", "/access/v1/evaluation", &token, &[], &evaluation())
        .await;
    assert_eq!(
        (status, code_of(&v)),
        (StatusCode::SERVICE_UNAVAILABLE, Some("not_leader")),
        "{v}"
    );
    assert_eq!(
        b.get("/leaderz").await,
        (StatusCode::SERVICE_UNAVAILABLE, json!({"leader": false}))
    );
    let failed = b.counters().takeover_reloads[1].load(std::sync::atomic::Ordering::Relaxed);
    assert!(failed >= 1, "the failed reload was not counted");
    // It stepped down: its role is no longer a leader's.
    assert_eq!(b.serving(), None);
    assert!(
        eventually(|| b.state().leadership.state().role == Role::Standby).await,
        "{:?}",
        b.state().leadership.state()
    );
    // Fixed: the next tick takes the lease again (a new term) and the reload succeeds.
    let term = b.state().leadership.state().term;
    db.write_policy("permit(principal, action, resource);");
    b.state().leadership.pause_ticks(false);
    eventually_serving(&b)
        .await
        .expect("b serves once the file is fixed");
    assert!(b.state().leadership.state().term > term);
    let (status, v) = b
        .send("POST", "/access/v1/evaluation", &token, &[], &evaluation())
        .await;
    assert_eq!(
        (status, &v["decision"]),
        (StatusCode::OK, &json!(true)),
        "{v}"
    );
}

/// A leader whose lease thread stalls (so its published role still says it leads) stops
/// serving at its self-fence, TTL minus the margin after its last renewal: `/leaderz` and the
/// leader-only routes answer 503 although nobody deposed it. A standby whose thread stalls is
/// not ready once the database's last answer is older than the TTL.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stalled_lease_thread_stops_serving_at_the_self_fence() {
    let Some(db) = Db::new("a_stalled_lease_thread_stops_serving_at_the_self_fence").await else {
        return;
    };
    let a = db.node("a").await;
    let b = db.node("b").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));
    let stalled = a.stall();
    let since = Instant::now();
    assert!(eventually(|| a.serving().is_none()).await);
    assert!(
        since.elapsed() <= TTL - MARGIN + Duration::from_secs(1),
        "{:?}",
        since.elapsed()
    );
    assert_eq!(a.state().leadership.state().role, Role::Leader { epoch: 1 });
    assert_eq!(
        a.get("/leaderz").await,
        (StatusCode::SERVICE_UNAVAILABLE, json!({"leader": false}))
    );
    let (status, v) = a.get("/admin/audit").await;
    assert_eq!(
        (status, code_of(&v)),
        (StatusCode::SERVICE_UNAVAILABLE, Some("not_leader")),
        "{v}"
    );
    drop(stalled);
    // One of the two leads again (`a` renewed in time, or `b` took the lease).
    let deadline = Instant::now() + Duration::from_secs(30);
    let standby = loop {
        if a.ready().await.is_some() {
            break &b;
        }
        if b.ready().await.is_some() {
            break &a;
        }
        assert!(Instant::now() < deadline, "nobody leads again");
        tokio::time::sleep(Duration::from_millis(5)).await;
    };

    // The standby's thread stalls: its readiness is the database's last answer.
    let (status, _) = standby.get("/readyz").await;
    assert_eq!(status, StatusCode::OK);
    let _stalled = standby.stall();
    assert!(eventually(|| !standby.state().leadership.database_answers()).await);
    let (status, v) = standby.get("/readyz").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert_eq!(v["checks"]["database"], "error", "{v}");
    assert_eq!(v["checks"]["leader"], "standby", "{v}");
}

/// A tick that panics is caught and counted and the thread goes on (the node still leads);
/// a lease thread that ended makes `/healthz` answer 503, so the process is restarted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dead_lease_thread_fails_the_health_check() {
    let Some(db) = Db::new("a_dead_lease_thread_fails_the_health_check").await else {
        return;
    };
    let a = db.node("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    a.state().leadership.panic_next_tick();
    let panics = || {
        a.counters()
            .tick_panics
            .load(std::sync::atomic::Ordering::Relaxed)
    };
    // The next tick panics: this one, or the timer's if it comes first.
    let _ = a.try_tick().await;
    assert!(eventually(|| panics() == 1).await);
    assert_eq!(a.get("/healthz").await.0, StatusCode::OK);
    assert!(a.state().leadership.ticking());
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));

    a.state().leadership.kill_ticks();
    assert!(eventually(|| !a.state().leadership.ticking()).await);
    let (status, v) = a.get("/healthz").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert_eq!(v["status"], "lease_thread_stopped", "{v}");
}

/// A listen stream on a leader deposed before it noticed (its thread stalled, its clock
/// stopped) ends at its next re-check with `not_leader`, not `lease_error`: the database
/// refuses the old epoch (to the re-check's lease read, or to a job that read first), and
/// the node then knows it does not lead. The unit test
/// `authz::recheck_tests::a_lease_check_refused_because_the_node_was_deposed_is_not_leader`
/// pins the case where the re-check's own read is the one refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stream_on_a_deposed_leader_ends_with_not_leader() {
    use futures_util::StreamExt;
    let Some(db) = Db::new("a_stream_on_a_deposed_leader_ends_with_not_leader").await else {
        return;
    };
    let a = db.node("a").await;
    let b = db.node("b").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let _stalled = a.stall();
    b.state().leadership.pause_ticks(true);
    a.fence().pin_for_tests(1);
    let token = a.mint_root().await;
    let sid = a.initialize(&token).await;
    let resp = a
        .client
        .get(a.main.url("/mcp/github"))
        .header("accept", "text/event-stream")
        .header("mcp-session-id", &sid)
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mut stream = resp.bytes_stream();
    let mut text = String::new();
    while !text.contains("\n\n") {
        let chunk = tokio::time::timeout(Duration::from_secs(10), stream.next())
            .await
            .expect("first event")
            .expect("stream open")
            .unwrap();
        text.push_str(std::str::from_utf8(&chunk).unwrap());
    }
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    tokio::time::timeout(Duration::from_secs(30), async {
        while let Some(Ok(chunk)) = stream.next().await {
            text.push_str(std::str::from_utf8(&chunk).unwrap());
        }
    })
    .await
    .expect("the stream ends once the node was deposed");
    let last: Value = serde_json::from_str(
        text.split("\n\n")
            .filter_map(|e| e.lines().find_map(|l| l.strip_prefix("data: ")))
            .last()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(last["error"]["data"]["code"], "not_leader", "{last}");
    assert_eq!(a.serving(), None);
}

/// A deposed leader that has not noticed forwards nothing upstream on any path of the MCP
/// endpoint: every request is refused before it reaches the upstream.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deposed_leader_forwards_nothing_upstream() {
    let Some(db) = Db::new("a_deposed_leader_forwards_nothing_upstream").await else {
        return;
    };
    let a = db.node("a").await;
    let b = db.node("b").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let _stalled = a.stall();
    b.state().leadership.pause_ticks(true);
    a.fence().pin_for_tests(1);
    let token = a.mint_root().await;
    let sid = a.initialize(&token).await;
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    let session = [("mcp-session-id", sid.as_str())];
    let bodies = [
        read_file_call(),
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}}),
        json!({"jsonrpc": "2.0", "id": 4, "method": "ping"}),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json!([{"jsonrpc": "2.0", "id": 5, "method": "ping"}, read_file_call()]),
        json!({"jsonrpc": "2.0", "id": 7, "method": "initialize", "params": {}}),
    ];
    let before = db.fake.recorded_requests().len();
    for body in &bodies {
        a.fence().pin_for_tests(1);
        let (status, v) = a.send("POST", "/mcp/github", &token, &session, body).await;
        assert_eq!(
            (status, code_of(&v)),
            (StatusCode::SERVICE_UNAVAILABLE, Some("not_leader")),
            "{body}: {v}"
        );
        assert_eq!(
            db.fake.recorded_requests().len(),
            before,
            "{body} was forwarded"
        );
    }
    for method in [reqwest::Method::GET, reqwest::Method::DELETE] {
        a.fence().pin_for_tests(1);
        let resp = a
            .client
            .request(method.clone(), a.main.url("/mcp/github"))
            .bearer_auth(&token)
            .header("accept", "text/event-stream")
            .header("mcp-session-id", &sid)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE, "{method}");
        assert_eq!(
            db.fake.recorded_requests().len(),
            before,
            "{method} was forwarded"
        );
        assert!(db.fake.deleted_sessions().is_empty(), "{method}");
    }
}
