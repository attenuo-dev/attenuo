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

mod common;
mod fake_vault;
#[path = "cluster_postgres/lone_node.rs"]
mod lone_node;
#[path = "cluster_postgres/opened_reads.rs"]
mod opened_reads;

use std::sync::Arc;
use std::time::{Duration, Instant};

use attenuo_audit::{Fence, LeaderConfig, PasswordSource, PostgresConfig, PostgresLeaseStore};
use attenuo_proxy::testing::{spawn_router, FakeMcpServer, Spawned};
use attenuo_server::cluster::{ClusterCounters, Role, LEADER_ONLY_ROUTES};
use attenuo_server::console_oidc::{CSRF_HEADER, LOGIN_COOKIE, SESSION_COOKIE, STEP_UP_PATH};
use attenuo_server::operators::token_sha256_hex;
use attenuo_server::{AppState, Config};
use common::console_idp::{cookie_set, Provider};
use reqwest::StatusCode;
use serde_json::{json, Value};

const URL_ENV: &str = "ATTENUO_TEST_POSTGRES_URL";
const REQUIRE_ENV: &str = "ATTENUO_REQUIRE_POSTGRES";
const ADMIN: &str = "cluster-admin";
const GATEWAY: &str = "cluster-gateway";

/// The lease of a test's node: far longer than a busy machine (or its database) stops a test
/// for. A node that has no renewal confirmed for the TTL less the margin stops leading, as it
/// must, and a test that needs it to lead then fails.
const TTL: Duration = Duration::from_secs(30);
const RENEW_EVERY: Duration = Duration::from_millis(200);
const MARGIN: Duration = Duration::from_secs(1);

/// The lease of a node that is about to lose it by time alone ([`Node::let_run_out`]), and of
/// a standby whose database answers are to become too old. Never of a node a test needs to
/// lead.
const SHORT_TTL: Duration = Duration::from_secs(2);
const SHORT_MARGIN: Duration = Duration::from_millis(500);

/// The lease of a node whose takeover reload is held for longer than the TTL while it renews.
/// Between two limits: the lease outlives a stall of up to four seconds, and a reload held for
/// the TTL and the margin ends four seconds before the server gives up on reading a file.
const RENEWED_TTL: Duration = Duration::from_secs(5);

/// The time limit of a takeover reload that a test holds until the limit cuts it off: its
/// first steps, which use the database, are to be done before.
const HELD_RELOAD_LIMIT: Duration = Duration::from_secs(5);

/// The deployment's files, as the replicas share them: the config file names the signing key,
/// the retired keys still trusted, and the operators; the policy file is beside it.
struct Files<'a> {
    signing: &'a str,
    previous: &'a [&'a str],
    /// `[[admin.operators]]` with role `admin`; the credential of `name` is
    /// [`operator_credential`] of it.
    operators: &'a [&'a str],
    /// The `[token]` section's body.
    token: &'a str,
    /// More TOML at the end of the file (`[audit.sink]`, `[leases.notify]`, ...).
    extra: &'a str,
}

impl Default for Files<'_> {
    fn default() -> Self {
        Self {
            signing: "k1.pem",
            previous: &[],
            operators: &[],
            token: "dpop = \"off\"",
            extra: "",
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
    /// A reader of the cluster tables outside any node, opened while the schema is as the
    /// migration made it: a test that plants a fault trigger on a store table later would
    /// have a new handle refused at open (`audit_ready`).
    reader: Arc<attenuo_audit::ClusterStore>,
    dir: tempfile::TempDir,
    upstream: Spawned,
    fake: FakeMcpServer,
}

impl Db {
    async fn new(test: &str) -> Option<Self> {
        common::hang_watchdog::hang_watchdog();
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
        // The tests' throwaway cluster has no standby; the rollback tests set a reference.
        config.replication = Some(attenuo_audit::ReplicationMode::Storage);
        config.rollback_reference = attenuo_audit::RollbackReference::NoneAttested;
        let (admin, reader) = tokio::task::spawn_blocking({
            let config = config.clone();
            move || {
                PostgresLeaseStore::migrate(&config).expect("migrate a fresh schema");
                (
                    PostgresLeaseStore::open(&config, &Fence::new()).expect("open it"),
                    attenuo_audit::ClusterStore::open(&config, &Fence::new(), "test-reader")
                        .expect("open the cluster tables"),
                )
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
            reader: Arc::new(reader),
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
             [token]\n{token}\n\n\
             [proxy]\nstream_recheck_seconds = 1\n\n\
             [dev]\nallow_root_mint = true\n\n\
             [policy]\npolicies_path = {policy:?}\n\n\
             [policy.catalog.github.read_file]\n\n\
             [[upstreams]]\nname = \"github\"\nurl = {upstream:?}\n\n\
             [[ext_authz]]\nserver = \"github\"\nsecret_sha256 = \"{gateway}\"\n\n\
             [admin]\ntoken = \"{ADMIN}\"\n\n{operators}{extra}",
            signing = self.path(files.signing).display().to_string(),
            previous = previous.join(", "),
            sqlite = self.path("unused.sqlite").display().to_string(),
            policy = self.path("policies.cedar").display().to_string(),
            upstream = self.upstream.url("/mcp"),
            token = files.token,
            extra = files.extra,
        );
        let tmp = self.path("attenuo.toml.tmp");
        std::fs::write(&tmp, text).unwrap();
        std::fs::rename(&tmp, self.path("attenuo.toml")).unwrap();
    }

    /// A Vault with an issuer key, and its token in the file [`write_vault_config`] names.
    ///
    /// [`write_vault_config`]: Self::write_vault_config
    fn vault(&self) -> fake_vault::FakeVault {
        let vault = fake_vault::FakeVault::start("transit", "attenuo-issuer");
        let token = self.path("vault-token");
        std::fs::write(&token, vault.token()).unwrap();
        std::fs::set_permissions(
            &token,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o600),
        )
        .unwrap();
        vault
    }

    /// Write the shared config file with the signing key in `vault`: `version` signs, and
    /// `pinned` are the versions the key may have. A checkpoint every 2 entries.
    fn write_vault_config(&self, vault: &fake_vault::FakeVault, version: u64, pinned: &[u64]) {
        self.write_config(&Files::default());
        checkpoint_every(self, 2);
        let path = self.path("attenuo.toml");
        let text = std::fs::read_to_string(&path).unwrap();
        let start = text.find("private_key_pem_path").unwrap();
        let end = text.find("[audit]").unwrap();
        let kid = |version| attenuo_token::Issuer::public_key_id(vault.public_key(version));
        let kids: Vec<String> = pinned.iter().copied().map(kid).collect();
        let section = format!(
            "[issuer.vault]\naddress = {:?}\nkey = \"attenuo-issuer\"\ntoken_path = {:?}\n\
             key_version = {version}\nexpected_kids = {}\n\n",
            vault.address(),
            self.path("vault-token").display().to_string(),
            serde_json::to_string(&kids).unwrap(),
        );
        let text = format!("{}{section}{}", &text[..start], &text[end..]);
        std::fs::write(&path, text).unwrap();
    }

    /// The key of `tenant`'s chain (plan PR 7), made the first time it is asked for, for a
    /// test that runs the full check on a store it opened itself.
    fn tenant_key(&self, tenant: &str) -> attenuo_token::DetachedSigner {
        let file = format!("tenant-{tenant}.pem");
        if !self.path(&file).exists() {
            let key = attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
                issuer: format!("https://attenuo.example/t/{tenant}"),
                audience: format!("https://attenuo.example/t/{tenant}"),
                max_depth: 4,
                default_ttl: time::Duration::minutes(5),
            });
            std::fs::write(self.path(&file), key.private_key_pem()).unwrap();
        }
        signer_of(self, &file)
    }

    /// Start a node named `name` from the shared files, as they are now.
    async fn node(&self, name: &str) -> Node {
        self.node_with(name, TTL, MARGIN).await
    }

    /// Start a node named `name`, or say why it did not start.
    async fn try_node(&self, name: &str) -> Result<Node, String> {
        let cfg = Config::load(&self.path("attenuo.toml")).unwrap();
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
        .map_err(|e| format!("{e:#}"))?;
        let main = attenuo_server::router(state.clone(), cfg.upstreams.clone(), &cfg);
        Ok(Node {
            main: spawn_router(main).await.unwrap(),
            state: Some(state),
            client: attenuo_tls::http_client_builder(attenuo_tls::Peer::Other)
                .build()
                .unwrap(),
        })
    }

    /// [`node`](Self::node) with a lease of `ttl` and a self-fence `margin` before its end.
    async fn node_with(&self, name: &str, ttl: Duration, margin: Duration) -> Node {
        self.node_on(name, ttl, margin, attenuo_core::clock::system_clock())
            .await
    }

    /// [`node_with`](Self::node_with) on `clock`.
    async fn node_on(
        &self,
        name: &str,
        ttl: Duration,
        margin: Duration,
        clock: Arc<dyn attenuo_core::Clock>,
    ) -> Node {
        let cfg = Config::load(&self.path("attenuo.toml")).unwrap();
        let mut leader = LeaderConfig::new(name);
        leader.ttl = ttl;
        leader.renew_every = RENEW_EVERY;
        leader.margin = margin;
        let pg = self.config.clone();
        let build = cfg.clone();
        let state = tokio::task::spawn_blocking(move || {
            AppState::from_config_on_postgres(&build, clock, &pg, leader).map(Arc::new)
        })
        .await
        .unwrap()
        .expect("a node on Postgres");
        let main = attenuo_server::router(state.clone(), cfg.upstreams.clone(), &cfg);
        Node {
            main: spawn_router(main).await.unwrap(),
            state: Some(state),
            client: attenuo_tls::http_client_builder(attenuo_tls::Peer::Other)
                .build()
                .unwrap(),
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
        drop_schema(&self.admin, &self.config);
    }
}

/// Drop the schema of `config` with `admin`, a handle opened outside any fence when the schema
/// was made (a test may have deposed the fence its other handles act on, and a fenced
/// statement is then refused; it may have broken the schema, and a new handle is then
/// refused). A failure (a lock a node's connection still holds, a connection a test killed)
/// is tried again for up to 30 s, on a new handle too; a schema left over is named on
/// stderr, never silently.
fn drop_schema(admin: &PostgresLeaseStore, config: &PostgresConfig) {
    let sql = format!("DROP SCHEMA IF EXISTS {} CASCADE", config.schema);
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let result = admin.execute_batch(&sql).or_else(|_| {
            PostgresLeaseStore::open(config, &Fence::new()).and_then(|a| a.execute_batch(&sql))
        });
        match result {
            Ok(()) => return,
            Err(e) if Instant::now() >= deadline => {
                eprintln!("could not drop the test schema {}: {e}", config.schema);
                return;
            }
            Err(_) => std::thread::sleep(Duration::from_millis(200)),
        }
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

    /// From its next renewal or takeover on, the node holds its lease for `ttl`, with the
    /// self-fence `margin` before its end. A renewal still has the time of a long lease to be
    /// confirmed.
    async fn set_ttl(&self, ttl: Duration, margin: Duration) {
        self.set_lease(ttl, margin, TTL - MARGIN).await;
    }

    /// [`set_ttl`](Self::set_ttl) with `budget` as the time a renewal has to be confirmed.
    async fn set_lease(&self, ttl: Duration, margin: Duration, budget: Duration) {
        let state = self.state.clone().unwrap();
        tokio::task::spawn_blocking(move || {
            state
                .leadership
                .with_lease_for_tests(move |l| l.set_ttl_for_tests(ttl, margin, budget))
        })
        .await
        .unwrap()
        .expect("the lease thread runs");
    }

    /// Renew the lease a last time, for [`SHORT_TTL`], and tick no more, as a process that
    /// stopped would: the node may act until its self-fence, then its lease runs out on the
    /// database's clock. No renewal has to come in time for it: the node has its long lease
    /// until this one, and again from its next tick on.
    async fn let_run_out(&self) {
        self.state().leadership.pause_ticks(true);
        self.set_ttl(SHORT_TTL, SHORT_MARGIN).await;
        let role = self.tick().await;
        assert!(matches!(role, Role::Leader { .. }), "{role:?}");
        self.set_ttl(TTL, MARGIN).await;
    }

    /// Block the lease thread, as a process that stopped would: it neither ticks nor publishes
    /// a role until the guard is dropped, so the published role stays what it was while the
    /// fence runs out on its own clock.
    fn stall(&self) -> Stall {
        self.stall_after(|_| {})
    }

    /// [`stall`](Self::stall) once `f` has run on the lease's thread, with nothing published
    /// between the two.
    fn stall_after(
        &self,
        f: impl FnOnce(&mut attenuo_audit::LeaderLease) + Send + 'static,
    ) -> Stall {
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let (started, running) = std::sync::mpsc::channel::<()>();
        let state = self.state.clone().unwrap();
        let thread = std::thread::spawn(move || {
            state.leadership.with_lease_for_tests(move |lease| {
                f(lease);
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
        // The lease thread ends its tick in flight, steps down and is joined before this
        // returns, as at a server's stop, though the router's task (aborted only when `main`
        // drops, and then later, on the runtime) still holds the state: blocking, so not on a
        // runtime thread.
        if let Some(state) = self.state.take() {
            let _ = std::thread::spawn(move || {
                state.leadership.shutdown();
                drop(state);
            })
            .join();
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

/// `GET /admin/cluster` on `node`, as the admin.
async fn cluster(node: &Node) -> Value {
    let (status, v) = node.get("/admin/cluster").await;
    assert_eq!(status, StatusCode::OK, "{v}");
    v
}

/// Accept the files on `node`'s disk now over the newest record of the digests in force, by
/// the value `GET /admin/cluster` shows for it (`in_force.accept_value`: the files' combined
/// digest, then the record), as an operator does for a deliberate change made while no leader
/// ran. The value accepted.
async fn accept_files(node: &Node) -> String {
    let v = cluster(node).await;
    let value = v["in_force"]["accept_value"]
        .as_str()
        .unwrap_or_else(|| panic!("{v}"))
        .to_owned();
    let combined = v["files"]["combined"]
        .as_str()
        .unwrap_or_else(|| panic!("{v}"));
    assert_eq!(
        value,
        format!(
            "{combined}@{}.{}",
            v["in_force"]["epoch"], v["in_force"]["seq"]
        ),
        "{v}"
    );
    node.state()
        .leadership
        .accept_cluster_digests(&value)
        .unwrap();
    value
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
/// on its own timer, takes the lead, and only after the old leader's self-fence ran out (the
/// old leader's last moment to act comes before the new leader's takeover is confirmed), so
/// the two never act at once. The old leader then answers `not_leader` and, ticking again, finds
/// the new one. Order, not durations: nothing here depends on how fast the machine is.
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
    // Its last renewal: it may act until then, and no later (no tick runs while paused).
    a.let_run_out().await;
    let a_until = a.fence().until_for_tests().expect("a leads");
    db.admin
        .execute_batch(&format!("SELECT pg_terminate_backend({pid})"))
        .unwrap();
    // The new leader may act from its confirmed takeover on, and not from when it sent it: a
    // database that stops meanwhile judges the old lease by its own clock when it goes on.
    assert!(
        eventually(|| b.fence().epoch().is_some()).await,
        "the standby never led"
    );
    let b_from = Instant::now();
    assert!(
        a_until <= b_from,
        "the old leader could act until {:?} after the new one took over",
        a_until - b_from
    );
    assert_eq!(eventually_serving(&b).await, Some(2));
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
        ("GET /.well-known/jwks.json", "the keys in memory"),
        (
            "GET /.well-known/attenuo-key-certificates.json",
            "the keys in memory",
        ),
        (
            "GET /.well-known/attenuo-audit-keys.json",
            "the keys in memory",
        ),
        (
            "GET /.well-known/authzen-configuration",
            "metadata built from the config",
        ),
        ("GET /admin/whoami", "the operators in memory"),
    ];
    // `a`'s own store threads (its checkpoint signer looks once a second) act too while the
    // fence is pinned: the database refuses them and `a` learns again that it was deposed. A
    // local read in flight then ends `not_leader` at the gate, as it should. So a local read
    // is asked again while that is its answer; every other route is asked once.
    let mut succeeded = Vec::new();
    for (route, why) in LEADER_ONLY_ROUTES {
        let path = route
            .replace("{server}", "github")
            .replace("{lease_id}", &lease)
            .replace("{id}", "00000000-0000-0000-0000-000000000001")
            .replace("{seq}", "1");
        for method in ["GET", "POST"] {
            let local = local_reads
                .iter()
                .any(|(r, _)| *r == format!("{method} {route}"));
            let mut status = StatusCode::SERVICE_UNAVAILABLE;
            for _ in 0..if local { 20 } else { 1 } {
                a.fence().pin_for_tests(1);
                let (s, v) = a.send(method, &path, ADMIN, &[], &json!({})).await;
                status = s;
                if code_of(&v) != Some("not_leader") {
                    break;
                }
            }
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
    // Asked again while it answers `not_leader` (`a`'s own store threads, as above).
    let mut answer = (StatusCode::SERVICE_UNAVAILABLE, Value::Null);
    for _ in 0..20 {
        a.fence().pin_for_tests(1);
        answer = a
            .send("POST", "/admin/policies/evaluate", ADMIN, &[], &dry_run)
            .await;
        if code_of(&answer.1) != Some("not_leader") {
            break;
        }
    }
    let (status, v) = answer;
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
    let (_, on_a) = a.get("/.well-known/jwks.json").await;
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
    // A standby does not reload (the routes are leader-only), nor vouch for an operator from
    // the files it loaded at start (`/admin/whoami` is leader-only too).
    let (status, v) = b
        .send("POST", "/admin/policies/reload", ADMIN, &[], &json!({}))
        .await;
    assert_eq!(code_of(&v), Some("not_leader"), "{status} {v}");
    let (status, v) = b
        .send("GET", "/admin/whoami", &old_operator, &[], &Value::Null)
        .await;
    assert_eq!(code_of(&v), Some("not_leader"), "{status} {v}");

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
    // The standby starts with a short TTL, which says how old the database's last answer may
    // be; the lease it takes later is a long one.
    let b = db.node_with("b", SHORT_TTL, SHORT_MARGIN).await;
    b.set_ttl(TTL, MARGIN).await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));

    // The standby's thread stalls: its readiness is the database's last answer. (It ticks
    // again by itself if a stop of the machine made one answer too old before.)
    assert!(eventually_async(|| async { b.get("/readyz").await.0 == StatusCode::OK }).await);
    let stalled = b.stall();
    assert!(eventually(|| !b.state().leadership.database_answers()).await);
    let (status, v) = b.get("/readyz").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert_eq!(v["checks"]["database"], "error", "{v}");
    assert_eq!(v["checks"]["leader"], "standby", "{v}");
    drop(stalled);

    // The leader's thread stalls after a last renewal, for the short TTL: the node stops
    // serving at the end that one gave, and not before.
    let stalled = a.stall_after(|lease| {
        lease.set_ttl_for_tests(SHORT_TTL, SHORT_MARGIN, TTL - MARGIN);
        lease.tick().expect("the last renewal");
        lease.set_ttl_for_tests(TTL, MARGIN, TTL - MARGIN);
    });
    let until = a.fence().until_for_tests().expect("a leads");
    assert!(eventually(|| a.serving().is_none()).await);
    assert!(
        Instant::now() >= until,
        "it stopped serving before its self-fence"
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
    while a.ready().await.is_none() && b.ready().await.is_none() {
        assert!(Instant::now() < deadline, "nobody leads again");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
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

/// A request whose headers passed the gate, with its body still to come (held at the
/// socket): it was admitted in the term the node served then.
struct Held {
    conn: tokio::net::TcpStream,
    rest: Vec<u8>,
}

impl Held {
    async fn start(
        node: &Node,
        method: &str,
        path: &str,
        bearer: &str,
        extra: &[(&str, &str)],
        body: &Value,
    ) -> Self {
        use tokio::io::AsyncWriteExt;
        let url = node.main.url(path);
        let addr = url
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap()
            .to_owned();
        let body = body.to_string().into_bytes();
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\nhost: {addr}\r\nauthorization: Bearer {bearer}\r\n\
             accept: application/json, text/event-stream\r\ncontent-type: application/json\r\n\
             content-length: {}\r\nconnection: close\r\n",
            body.len()
        );
        for (k, v) in extra {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str("\r\n");
        let admitted = || {
            node.counters()
                .admitted
                .load(std::sync::atomic::Ordering::Relaxed)
        };
        let before = admitted();
        let mut conn = tokio::net::TcpStream::connect(&addr).await.unwrap();
        conn.write_all(head.as_bytes()).await.unwrap();
        conn.write_all(&body[..1]).await.unwrap();
        conn.flush().await.unwrap();
        let held = Self {
            conn,
            rest: body[1..].to_vec(),
        };
        // The handler runs (it waits for the body) once the gate admitted the request.
        assert!(
            eventually(|| admitted() > before).await,
            "the request never passed the gate"
        );
        held
    }

    /// Send the rest of the body and read the answer: the status and the JSON body.
    async fn finish(mut self) -> (u16, Value) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // A route that reads no body may have answered and closed already: the write then
        // fails, and the answer is read all the same.
        let _ = self.conn.write_all(&self.rest).await;
        let _ = self.conn.flush().await;
        let mut answer = String::new();
        let read = tokio::time::timeout(
            Duration::from_secs(30),
            self.conn.read_to_string(&mut answer),
        )
        .await
        .expect("an answer");
        assert!(read.is_ok() || !answer.is_empty(), "{read:?}");
        let status = answer
            .split(' ')
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let body = answer.split("\r\n\r\n").nth(1).unwrap_or("");
        let body = serde_json::from_str(body)
            .ok()
            .or_else(|| {
                body.lines()
                    .find_map(|l| l.strip_prefix("data: "))
                    .and_then(|d| serde_json::from_str(d).ok())
            })
            .unwrap_or(Value::Null);
        (status, body)
    }
}

/// When the held request's body comes: before the new term's takeover reload, or after it.
#[derive(Debug, Clone, Copy)]
enum BodyComes {
    BeforeTheReload,
    AfterTheReload,
}

/// `a` led in term 1 and admitted a request; then `b` led (and tightened the policy), then
/// `a` took the lease back (term 3). Answers the epoch `a` holds in its new term.
async fn lose_and_take_back(db: &Db, a: &Node, b: &Node, comes: BodyComes) {
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(b.ready().await, Some(2));
    db.write_policy("forbid(principal, action, resource);");
    let (status, v) = b
        .send("POST", "/admin/policies/reload", ADMIN, &[], &json!({}))
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    db.run_out();
    assert_eq!(a.tick().await, Role::Leader { epoch: 3 });
    assert_eq!(a.serving(), None, "served before its reload");
    if matches!(comes, BodyComes::AfterTheReload) {
        assert_eq!(a.ready().await, Some(3));
    }
}

/// Two nodes, `a` leading at epoch 1 and serving; both lease threads paused, so the test
/// moves the lease.
async fn two_paused(db: &Db) -> (Node, Node) {
    let a = db.node("a").await;
    let b = db.node("b").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));
    a.state().leadership.pause_ticks(true);
    b.state().leadership.pause_ticks(true);
    (a, b)
}

/// The node serves only the (term, epoch) its stores admit: when the stores' admission is
/// gone (as after a failed takeover or a step down), the gate lets nothing in, though the
/// node still holds the lease and its reload is marked done.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_serves_only_what_its_stores_admit() {
    let Some(db) = Db::new("a_node_serves_only_what_its_stores_admit").await else {
        return;
    };
    let a = db.node("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let (status, _) = a.get("/admin/audit/checkpoint").await;
    assert_eq!(status, StatusCode::OK);
    a.fence().withdraw();
    assert_eq!(a.serving(), None);
    let (status, v) = a.get("/admin/audit/checkpoint").await;
    assert_eq!(
        (status, code_of(&v)),
        (StatusCode::SERVICE_UNAVAILABLE, Some("not_leader")),
        "{v}"
    );
}

/// A request admitted in one term never acts in another (the round-two finding: a call
/// whose body came after the node lost the lead and took it back was forwarded on the
/// policy of before). Its body comes once the node leads again in term 3, before the
/// takeover reload of term 3 and after it: the call is not forwarded, a root token is not
/// minted (no lease, no record), a lease is not revoked; each is answered `not_leader`, and
/// the node serves term 3 after.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_admitted_in_one_term_never_acts_in_another() {
    for comes in [BodyComes::BeforeTheReload, BodyComes::AfterTheReload] {
        let Some(db) = Db::new("a_request_admitted_in_one_term_never_acts_in_another").await else {
            return;
        };
        let (a, b) = two_paused(&db).await;
        let token = a.mint_root().await;
        let sid = a.initialize(&token).await;
        let lease = {
            let (status, v) = a
                .send("POST", "/token/renew", &token, &[], &json!({}))
                .await;
            assert_eq!(status, StatusCode::OK, "{v}");
            v["lease"].as_str().unwrap().to_owned()
        };
        let (_, before) = a.get("/admin/audit?order=desc&limit=1").await;
        let head = before["entries"][0]["seq"].as_u64().unwrap();
        let call = Held::start(
            &a,
            "POST",
            "/mcp/github",
            &token,
            &[("mcp-session-id", &sid)],
            &read_file_call(),
        )
        .await;
        let mint = Held::start(
            &a,
            "POST",
            "/admin/root-token",
            ADMIN,
            &[],
            &json!({"subject": "mallory", "issuer": "https://idp.example",
                    "agent": "planner", "capabilities": ["github:*"]}),
        )
        .await;
        let revoke = Held::start(
            &a,
            "POST",
            &format!("/admin/leases/{lease}/revoke"),
            ADMIN,
            &[],
            &json!({"reason": "held across terms"}),
        )
        .await;
        lose_and_take_back(&db, &a, &b, comes).await;
        let calls = db.fake.recorded_calls().len();
        for (what, held) in [("call", call), ("mint", mint), ("revoke", revoke)] {
            let (status, v) = held.finish().await;
            assert_eq!(
                (status, code_of(&v)),
                (503, Some("not_leader")),
                "{comes:?} {what}: {v}"
            );
        }
        assert_eq!(
            db.fake.recorded_calls().len(),
            calls,
            "{comes:?}: the held call was forwarded"
        );
        // Term 3 is served, and nothing of the held requests is in it.
        assert_eq!(a.ready().await, Some(3));
        let (status, v) = a.get(&format!("/admin/leases/{lease}")).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        assert_eq!(v["active"], json!(true), "{comes:?}: revoked: {v}");
        let (_, v) = a
            .get(&format!("/admin/audit?from={}&limit=200", head + 1))
            .await;
        let text = v.to_string();
        assert!(v["entries"].is_array(), "{v}");
        for marker in ["mallory", "held across terms", "read_file"] {
            assert!(
                !text.contains(marker),
                "{comes:?}: {marker} was recorded: {v}"
            );
        }
    }
}

/// A stream opened in term 1 ends at its next re-check with `not_leader` once the node
/// serves term 3 (it lost the lead and took it back, reload done): its re-check runs as the
/// request that opened it, in term 1, which is not served any more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stream_opened_in_one_term_ends_in_another() {
    use futures_util::StreamExt;
    let Some(db) = Db::new("a_stream_opened_in_one_term_ends_in_another").await else {
        return;
    };
    let (a, b) = two_paused(&db).await;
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
    lose_and_take_back(&db, &a, &b, BodyComes::AfterTheReload).await;
    tokio::time::timeout(Duration::from_secs(30), async {
        while let Some(Ok(chunk)) = stream.next().await {
            text.push_str(std::str::from_utf8(&chunk).unwrap());
        }
    })
    .await
    .expect("the stream ends in the new term");
    let last: Value = serde_json::from_str(
        text.split("\n\n")
            .filter_map(|e| e.lines().find_map(|l| l.strip_prefix("data: ")))
            .last()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(last["error"]["data"]["code"], "not_leader", "{last}");
    assert_eq!(a.serving(), Some(3), "the node serves its new term");
}

/// The takeover never waives `config_file_mismatch`: a config file whose `[issuer]` is
/// another server's fails the takeover (the node does not serve), and once the file is right
/// again the node serves.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_config_file_of_another_server_fails_the_takeover() {
    let Some(db) = Db::new("a_config_file_of_another_server_fails_the_takeover").await else {
        return;
    };
    let (a, b) = two_paused(&db).await;
    let good = std::fs::read_to_string(db.path("attenuo.toml")).unwrap();
    let other = good.replace(
        "audience = \"attenuo-test\"",
        "audience = \"another-server\"",
    );
    assert_ne!(other, good);
    std::fs::write(db.path("attenuo.toml"), other).unwrap();
    drop(a);
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(b.ready().await, None, "served a file of another server");
    assert_eq!(
        b.counters().takeover_reloads[1].load(std::sync::atomic::Ordering::Relaxed),
        1
    );
    std::fs::write(db.path("attenuo.toml"), good).unwrap();
    b.state().leadership.pause_ticks(false);
    eventually_serving(&b)
        .await
        .expect("b serves once the file is its own again");
    // The refusal is the keys reload's, the first step, made without `allow_mismatch`.
    let (_, v) = b.get("/admin/audit?order=desc&limit=50").await;
    let refusals: Vec<String> = v["entries"]
        .as_array()
        .unwrap_or_else(|| panic!("{v}"))
        .iter()
        .map(Value::to_string)
        .filter(|e| e.contains("config_file_mismatch"))
        .collect();
    assert_eq!(refusals.len(), 1, "{v}");
    // One refusal record of the takeover, which lists the reloads (the keys reload's refusal
    // among them) in its arguments.
    assert!(refusals[0].contains("cluster.promote"), "{}", refusals[0]);
    assert!(refusals[0].contains("cluster.takeover"), "{}", refusals[0]);
}

/// A refused takeover leaves nothing of it in memory: the policies, the operators and the
/// keys a reload put in force before the refusal go back to what the node held.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_takeover_puts_every_set_back() {
    let Some(db) = Db::new("a_refused_takeover_puts_every_set_back").await else {
        return;
    };
    let (a, b) = two_paused(&db).await;
    let policy = b
        .state()
        .tenants()
        .default_tenant()
        .pipeline
        .policy()
        .snapshot();
    let operators = b.state().admin_credentials.snapshot();
    let keys = b.state().tenants().default_tenant().keys.snapshot();
    let kid = b.state().unscoped_audit().checkpoint_signer_kid();
    // New keys, a new policy and a new operator, then agents that fail the reload: the agents
    // reload comes after the keys, policies and operators.
    db.write_policy("forbid(principal, action, resource);");
    db.write_config(&Files {
        signing: "k2.pem",
        operators: &["carol"],
        ..Files::default()
    });
    let text = std::fs::read_to_string(db.path("attenuo.toml")).unwrap();
    std::fs::write(
        db.path("attenuo.toml"),
        format!(
            "{text}\n[[agents]]\nid = \"attenuo\"\nsecret_sha256 = \"{}\"\n",
            "0".repeat(64)
        ),
    )
    .unwrap();
    drop(a);
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(b.ready().await, None, "served after a refused reload");
    let state = b.state();
    assert!(
        Arc::ptr_eq(
            &state
                .tenants()
                .default_tenant()
                .pipeline
                .policy()
                .snapshot(),
            &policy
        ),
        "the policy stayed"
    );
    assert!(
        Arc::ptr_eq(&state.admin_credentials.snapshot(), &operators),
        "the operators stayed"
    );
    assert!(
        Arc::ptr_eq(&state.tenants().default_tenant().keys.snapshot(), &keys),
        "the keys stayed"
    );
    assert_eq!(
        state.unscoped_audit().checkpoint_signer_kid(),
        kid,
        "the signer stayed"
    );
    db.write_config(&Files::default());
    db.write_policy("permit(principal, action, resource);");
    b.state().leadership.pause_ticks(false);
    eventually_serving(&b)
        .await
        .expect("b serves once the files are fixed");
    // The refusal was the agents reload's: one `cluster.promote` deny record with its
    // reason, which lists the keys, policies and operators reloads before it in its
    // arguments; no reload is a record of its own.
    let (_, v) = b.get("/admin/audit?order=asc&limit=200").await;
    let takeover: Vec<&Value> = v["entries"]
        .as_array()
        .unwrap_or_else(|| panic!("{v}"))
        .iter()
        .filter(|e| e.to_string().contains("cluster.takeover"))
        .collect();
    let refusal = takeover
        .iter()
        .find(|e| e["record"]["reason"] == "agents_invalid")
        .unwrap_or_else(|| panic!("{takeover:#?}"));
    assert_eq!(refusal["record"]["tool"], PROMOTE, "{refusal}");
    assert_eq!(refusal["record"]["decision"], "deny", "{refusal}");
    assert!(
        takeover.iter().all(|e| !e["record"]["tool"]
            .as_str()
            .unwrap_or_default()
            .ends_with(".reload")),
        "{takeover:#?}"
    );
}

/// A takeover refused after its agents reload swapped the agents and PEPs puts them back: the
/// file on disk names an agent the last leader never had in force, so every reload passes and
/// the digest check after the last one refuses the takeover. The test above is refused at the
/// agents step, before the agents change, so it cannot see this put back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_refused_after_the_agents_reload_puts_the_agents_back() {
    let Some(db) = Db::new("a_takeover_refused_after_the_agents_reload_puts_the_agents_back").await
    else {
        return;
    };
    let (a, b) = two_paused(&db).await;
    let clients = b.state().tenants().default_tenant().clients.snapshot();
    // A valid agents list the leader never loaded: the agents reload takes it, and the digest
    // check that follows the last reload refuses the takeover.
    write_with_agents(&db, &Files::default(), &["agent-late"]);
    drop(a);
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(
        b.ready().await,
        None,
        "served agents the cluster never had in force"
    );
    assert_eq!(
        b.counters().takeover_digest_mismatches[3].load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the refusal is the digest check's on the agents, after every reload"
    );
    let state = b.state();
    assert!(
        Arc::ptr_eq(
            &state.tenants().default_tenant().clients.snapshot(),
            &clients
        ),
        "the refused takeover's agents and PEPs stayed in force"
    );
}

/// No record of a takeover's own reloads: the promotion (or refusal) record lists them.
fn assert_no_reload_record(records: &[(String, String, String)]) {
    assert!(
        records.iter().all(|r| !r.0.ends_with(".reload")),
        "a takeover's reload is a record of its own: {records:#?}"
    );
}

/// A refused takeover puts the TLS certificate back too (finding A2): the TLS reload is the
/// takeover's last step, but the digest check after it refuses a standby whose files differ,
/// and the certificate that reload put in force must not stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_takeover_puts_the_tls_certificate_back() {
    let Some(db) = Db::new("a_refused_takeover_puts_the_tls_certificate_back").await else {
        return;
    };
    let ca = common::tls::Ca::new("cluster tls test CA");
    let (cert, key) = ca.write_server_files(db.dir.path(), &["127.0.0.1"]);
    let extra = format!(
        "[server]\npublic_url = \"https://127.0.0.1\"\n\n[server.tls]\ncert_pem_path = {:?}\n\
         key_pem_path = {:?}\n",
        cert.display().to_string(),
        key.display().to_string()
    );
    db.write_config(&Files {
        extra: &extra,
        ..Files::default()
    });
    let (a, b) = two_paused(&db).await;
    // The main listener answers only over TLS: `GET /admin/cluster` on the admin listener.
    let admin = spawn_router(attenuo_server::admin_router(b.state.clone().unwrap()))
        .await
        .unwrap();
    let cluster = |_: &Node| {
        let url = admin.url("/admin/cluster");
        let client = b.client.clone();
        async move {
            let resp = client.get(url).bearer_auth(ADMIN).send().await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            resp.json::<Value>().await.unwrap()
        }
    };
    let before = cluster(&b).await["in_memory"]["tls_certificate"].clone();
    assert!(before.is_string(), "{before}");
    // A new certificate on disk, and a policy that differs from the one in force: the
    // takeover reloads the certificate, then its digest check refuses it.
    ca.write_server_files(db.dir.path(), &["127.0.0.1"]);
    db.write_policy("forbid(principal, action, resource);");
    let on_disk = cluster(&b).await["files"]["tls_certificate"].clone();
    assert_ne!(on_disk, before);
    drop(a);
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(b.ready().await, None, "served with files that differ");
    assert_eq!(
        b.counters().takeover_digest_mismatches[1].load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    let v = cluster(&b).await;
    assert_eq!(
        v["in_memory"]["tls_certificate"], before,
        "the refused takeover's certificate stayed in force: {v}"
    );
}

/// A leader whose self-fence came before its renewal (a paused process, a slow database),
/// though no other node took the lease, renews at the same epoch: the stores withdraw the
/// admission of the term before the lapse, and the node takes the epoch up as a new term with
/// a takeover of its own, so nothing admitted in the old term acts in the new one (finding
/// A4).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_renewal_after_the_self_fence_starts_a_new_term() {
    let Some(db) = Db::new("a_renewal_after_the_self_fence_starts_a_new_term").await else {
        return;
    };
    let a = db.node("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    a.state().leadership.pause_ticks(true);
    let term = a.state().leadership.state().term;
    // The fence runs out half a second after this renewal; the lease in the database lasts a
    // minute. The next renewal is for the long lease again.
    a.set_ttl(Duration::from_secs(60), Duration::from_millis(59_500))
        .await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    a.set_ttl(TTL, MARGIN).await;
    assert_eq!(a.fence().admitted(), Some((1, term)));
    assert!(eventually(|| a.fence().epoch().is_none()).await);
    assert_eq!(a.serving(), None);
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.fence().admitted(), None, "the old term is still admitted");
    assert_eq!(a.state().leadership.state().term, term + 1);
    assert_eq!(a.ready().await, Some(1), "the new term was never served");
    assert_eq!(a.fence().admitted(), Some((1, term + 1)));
    assert_eq!(takeover_count(&a, true), 2);
}

/// The checkpoint interval of the shared config file, set to `every`.
fn checkpoint_every(db: &Db, every: u64) {
    let p = db.path("attenuo.toml");
    let text = std::fs::read_to_string(&p).unwrap();
    let text = text.replace(
        "[audit]\n",
        &format!("[audit]\ncheckpoint_every = {every}\n"),
    );
    let tmp = db.path("attenuo.toml.every");
    std::fs::write(&tmp, text).unwrap();
    std::fs::rename(&tmp, &p).unwrap();
}

/// The kid of every checkpoint `node` reads, by seq.
async fn checkpoint_kids(node: &Node) -> Vec<(u64, String)> {
    let (status, v) = node.get("/admin/audit/checkpoints?limit=200").await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let mut out: Vec<(u64, String)> = v["checkpoints"]
        .as_array()
        .unwrap_or_else(|| panic!("{v}"))
        .iter()
        .map(|c| {
            (
                c["seq"].as_u64().unwrap(),
                c["kid"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    out.sort();
    out
}

/// The `kid` of the key in `file`.
fn kid_of(db: &Db, file: &str) -> String {
    let pem = std::fs::read_to_string(db.path(file)).unwrap();
    attenuo_token::Issuer::from_pem(
        attenuo_token::IssuerConfig {
            issuer: "https://attenuo.example".into(),
            audience: "attenuo-test".into(),
            max_depth: 4,
            default_ttl: time::Duration::minutes(5),
        },
        &pem,
    )
    .unwrap()
    .key_id()
}

/// A standby takes over after the leader rotated its key, at small checkpoint intervals and
/// whether or not the file keeps the old key: it trusts every key the file lists (the
/// round-two finding: at `checkpoint_every` 1 or 2 it never could, since it took the
/// leader's checkpoints under the new key for unsigned), and from the takeover on it signs
/// with the key the file names, never with the one it started with (it did before).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_standby_takes_over_after_a_key_rotation() {
    for (every, keep_previous, rotations) in [
        (1, true, 2),
        (1, true, 3),
        (1, true, 1),
        (1, false, 1),
        (2, true, 1),
        (2, false, 1),
        (10, false, 1),
    ] {
        let Some(db) = Db::new("a_standby_takes_over_after_a_key_rotation").await else {
            return;
        };
        let k3 = attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
            issuer: "https://attenuo.example".into(),
            audience: "attenuo-test".into(),
            max_depth: 4,
            default_ttl: time::Duration::minutes(5),
        });
        std::fs::write(db.path("k3.pem"), k3.private_key_pem()).unwrap();
        checkpoint_every(&db, every);
        let a = db.node("a").await;
        let b = db.node("b").await;
        assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
        assert_eq!(b.tick().await, Role::Standby);
        assert_eq!(a.ready().await, Some(1));
        a.mint_root().await;
        // Rotations 3: the file names a key the leader never reloaded (k3), and lists the one
        // it signed with last (k2), which the standby never signed with: the standby must
        // learn k2 from the file at its reload.
        let chain: &[(&str, &[&str])] = if rotations >= 2 {
            &[("k2.pem", &["k1.pem"]), ("k3.pem", &["k2.pem", "k1.pem"])]
        } else if keep_previous {
            &[("k2.pem", &["k1.pem"])]
        } else {
            &[("k2.pem", &[])]
        };
        for (step, (signing, previous)) in chain.iter().enumerate() {
            db.write_config(&Files {
                signing,
                previous,
                ..Files::default()
            });
            checkpoint_every(&db, every);
            if rotations == 3 && step + 1 == chain.len() {
                break;
            }
            let (status, v) = a
                .send(
                    "POST",
                    "/admin/keys/reload",
                    ADMIN,
                    &[],
                    &json!({"allow_drop_current": true, "allow_drop_audit_key": true}),
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{v}");
            a.mint_root().await;
        }
        let (status, _) = a.get("/admin/audit/checkpoint").await;
        assert_eq!(status, StatusCode::OK);
        let current = kid_of(&db, chain.last().unwrap().0);
        let label = format!("every {every}, keep {keep_previous}, rotations {rotations}");
        let (_, v) = a.get("/admin/audit?order=desc&limit=1").await;
        let a_head = v["entries"][0]["seq"].as_u64().unwrap();
        let _stalled = a.stall();
        if rotations == 3 {
            // The file names a key the leader never put in force: its digests differ from
            // the ones in force, so an operator accepts these files for the takeover.
            accept_files(&b).await;
        }
        db.run_out();
        assert_eq!(b.tick().await, Role::Leader { epoch: 2 }, "{label}");
        assert_eq!(
            eventually_serving(&b).await,
            Some(2),
            "{label}: the standby never served"
        );
        b.mint_root().await;
        let (status, cp) = b.get("/admin/audit/checkpoint").await;
        assert_eq!(status, StatusCode::OK, "{label}: {cp}");
        // Every checkpoint at or after the takeover is signed with the file's key.
        let (_, v) = b.get("/admin/audit?order=desc&limit=200").await;
        let takeover_seq = v["entries"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e.to_string().contains("cluster.takeover"))
            .filter_map(|e| e["seq"].as_u64())
            .filter(|seq| *seq > a_head)
            .min()
            .expect("the takeover's records");
        let after: Vec<(u64, String)> = checkpoint_kids(&b)
            .await
            .into_iter()
            .filter(|(seq, _)| *seq >= takeover_seq)
            .collect();
        assert!(
            !after.is_empty(),
            "{label}: no checkpoint since the takeover"
        );
        for (seq, kid) in &after {
            assert_eq!(kid, &current, "{label}: seq {seq} signed with another key");
        }
        let (status, v) = b.get("/admin/audit/verify").await;
        assert_eq!(status, StatusCode::OK, "{v}");
        if keep_previous || rotations >= 2 {
            assert_eq!(v["ok"], json!(true), "{label}: {v}");
        }
    }
}

/// A node whose takeover reload keeps failing (a broken policy file) and is alone: it does
/// not take the lease over and over. After each failure it waits, and while it waits no
/// request (an unauthenticated one included) starts a reload and it does not take the
/// lease; each reason is logged once a wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failing_takeover_backs_off() {
    let Some(db) = Db::new("a_failing_takeover_backs_off").await else {
        return;
    };
    let (a, b) = two_paused(&db).await;
    db.write_policy("this is not a policy");
    drop(a);
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(b.ready().await, None);
    let failed = || b.counters().takeover_reloads[1].load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(failed(), 1);
    assert!(b.state().leadership.backing_off());
    // Its first wait is 1 s, which a slow database alone can take: this one lasts for all that
    // follows.
    b.state()
        .leadership
        .set_reload_wait(Duration::from_secs(300));
    assert!(eventually(|| b.state().leadership.state().role == Role::Standby).await);
    // Within the wait: ticks do not take the lease, requests start no reload.
    for _ in 0..20 {
        let r = b.try_tick().await;
        assert!(matches!(r, Ok(Role::Standby)), "{r:?}");
        let resp = b
            .client
            .post(b.main.url("/token"))
            .form(&[("grant_type", "client_credentials")])
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let _ = b.get("/leaderz").await;
    }
    assert_eq!(failed(), 1, "a reload ran within the wait");
    assert!(b.state().leadership.backing_off());
    // After the wait it takes the lease and tries once more; fixed, it serves.
    db.write_policy("permit(principal, action, resource);");
    b.state()
        .leadership
        .set_reload_wait(attenuo_server::cluster::FIRST_RELOAD_BACKOFF);
    b.state().leadership.pause_ticks(false);
    eventually_serving(&b)
        .await
        .expect("b serves after the wait");
    assert_eq!(failed(), 1);
}

/// `files`, then `[[agents]]` with `ids` (secrets their own).
fn write_with_agents(db: &Db, files: &Files, ids: &[&str]) {
    use sha2::Digest;
    db.write_config(files);
    let mut text = std::fs::read_to_string(db.path("attenuo.toml")).unwrap();
    for id in ids {
        text.push_str(&format!(
            "\n[[agents]]\nid = \"{id}\"\nsecret_sha256 = \"{}\"\n",
            hex::encode(sha2::Sha256::digest(format!("{id}-secret").as_bytes()))
        ));
    }
    let tmp = db.path("attenuo.toml.tmp");
    std::fs::write(&tmp, text).unwrap();
    std::fs::rename(&tmp, db.path("attenuo.toml")).unwrap();
}

/// The `admin.*.reload` records after `head`, made by an operator (not the takeover).
async fn reload_records_after(node: &Node, head: u64) -> Vec<String> {
    let (_, v) = node
        .get(&format!("/admin/audit?from={}&limit=200", head + 1))
        .await;
    v["entries"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or(&[])
        .iter()
        .filter(|e| {
            let text = e.to_string();
            text.contains(".reload") && !text.contains("cluster.takeover")
        })
        .map(|e| e["record"]["tool"].to_string())
        .collect()
}

/// A reload admitted in one term changes nothing in another (round three of the review: a
/// keys reload whose body came in term 3 swapped the keys and the audit signer, with no
/// record, and answered 503). Its body comes in term 3, after the takeover reload of term 3
/// and after the file changed: the keys reload and a narrowing agents reload answer
/// `not_leader`, swap nothing and record nothing. A policies and an operators reload (no
/// body: held at their reload lock) reach their swap in term 3 before its takeover reload:
/// `not_leader` too, and no record.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_admitted_in_one_term_changes_nothing_in_another() {
    let Some(db) = Db::new("a_reload_admitted_in_one_term_changes_nothing_in_another").await else {
        return;
    };
    write_with_agents(&db, &Files::default(), &["agent-a", "agent-b"]);
    let (a, b) = two_paused(&db).await;
    let keys = Held::start(
        &a,
        "POST",
        "/admin/keys/reload",
        ADMIN,
        &[],
        &json!({"allow_drop_current": true, "allow_drop_audit_key": true}),
    )
    .await;
    let agents = Held::start(&a, "POST", "/admin/agents/reload", ADMIN, &[], &json!({})).await;
    lose_and_take_back(&db, &a, &b, BodyComes::AfterTheReload).await;
    // Records after this point: b's own reload of term 2 and a's takeover come before.
    let (_, before) = a.get("/admin/audit?order=desc&limit=1").await;
    let head = before["entries"][0]["seq"].as_u64().unwrap();
    // The files change after the takeover; nobody of term 3 asked for a reload.
    write_with_agents(
        &db,
        &Files {
            signing: "k2.pem",
            previous: &["k1.pem"],
            ..Files::default()
        },
        &["agent-a"],
    );
    let (in_force, signer, clients, trust) = (
        a.state().tenants().default_tenant().keys.snapshot(),
        a.state().unscoped_audit().checkpoint_signer_kid(),
        a.state().tenants().default_tenant().clients.snapshot(),
        a.state().unscoped_audit().checkpoint_trust(),
    );
    for (what, held) in [("keys", keys), ("agents", agents)] {
        let (status, v) = held.finish().await;
        assert_eq!(
            (status, code_of(&v)),
            (503, Some("not_leader")),
            "{what}: {v}"
        );
    }
    assert!(
        Arc::ptr_eq(
            &a.state().tenants().default_tenant().keys.snapshot(),
            &in_force
        ),
        "keys swapped"
    );
    assert_eq!(
        a.state().unscoped_audit().checkpoint_signer_kid(),
        signer,
        "signer swapped"
    );
    assert_eq!(
        a.state().unscoped_audit().checkpoint_trust(),
        trust,
        "the trusted checkpoint keys changed"
    );
    assert!(
        Arc::ptr_eq(
            &a.state().tenants().default_tenant().clients.snapshot(),
            &clients
        ),
        "agents swapped"
    );
    assert_eq!(reload_records_after(&a, head).await, Vec::<String>::new());

    // Policies and operators: held at their reload lock while the node leaves term 3 and
    // takes the lease back in term 5; they reach their swap before term 5's takeover reload.
    let (_, before) = a.get("/admin/audit?order=desc&limit=1").await;
    let head = before["entries"][0]["seq"].as_u64().unwrap();
    let policy_lock = Arc::clone(&a.state().tenants().default_tenant().policy_reload)
        .lock_owned()
        .await;
    let operators_lock = Arc::clone(&a.state().operators_reload).lock_owned().await;
    let policies = Held::start(&a, "POST", "/admin/policies/reload", ADMIN, &[], &json!({})).await;
    let operators = Held::start(
        &a,
        "POST",
        "/admin/operators/reload",
        ADMIN,
        &[],
        &json!({}),
    )
    .await;
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 4 });
    db.run_out();
    assert_eq!(a.tick().await, Role::Leader { epoch: 5 });
    db.write_policy("permit(principal, action, resource);");
    write_with_agents(
        &db,
        &Files {
            signing: "k2.pem",
            previous: &["k1.pem"],
            operators: &["carol"],
            ..Files::default()
        },
        &["agent-a"],
    );
    let (policy, operators_in_force) = (
        a.state()
            .tenants()
            .default_tenant()
            .pipeline
            .policy()
            .snapshot(),
        a.state().admin_credentials.snapshot(),
    );
    drop(policy_lock);
    drop(operators_lock);
    for (what, held) in [("policies", policies), ("operators", operators)] {
        let (status, v) = held.finish().await;
        assert_eq!(
            (status, code_of(&v)),
            (503, Some("not_leader")),
            "{what}: {v}"
        );
    }
    // Nothing swapped (term 5's takeover reload has not run: no request asked for it).
    assert!(
        Arc::ptr_eq(
            &a.state()
                .tenants()
                .default_tenant()
                .pipeline
                .policy()
                .snapshot(),
            &policy
        ),
        "policies swapped"
    );
    assert!(
        Arc::ptr_eq(&a.state().admin_credentials.snapshot(), &operators_in_force),
        "operators swapped"
    );
    // The files changed while nobody reloaded them: an operator accepts them for the
    // takeover (their digests differ from the ones in force).
    accept_files(&a).await;
    assert_eq!(eventually_serving(&a).await, Some(5));
    assert_eq!(reload_records_after(&a, head).await, Vec::<String>::new());
}

/// A node that takes over trusts the checkpoint keys its file lists and no other, as a node
/// that starts does (round five of the PR 7b-1 review, probe P2). The leader drops k1 with
/// a keys reload; whoever holds k1 and a database credential then plants checkpoints and an
/// anchor signed with it. The standby, which ran since before the drop and so trusted k1,
/// takes over: it does not trust k1, lists neither planted checkpoint as signed, and the
/// anchor hides no record. A ceiling read from the log at the takeover would trust them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_that_takes_over_does_not_trust_a_key_the_leader_dropped() {
    let Some(db) = Db::new("a_node_that_takes_over_does_not_trust_a_key_the_leader_dropped").await
    else {
        return;
    };
    checkpoint_every(&db, 1000);
    let a = db.node("a").await;
    let b = db.node("b").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));
    a.mint_root().await;
    let (k1, k2) = (kid_of(&db, "k1.pem"), kid_of(&db, "k2.pem"));
    db.write_config(&Files {
        signing: "k2.pem",
        previous: &[],
        ..Files::default()
    });
    checkpoint_every(&db, 1000);
    let (status, v) = a
        .send(
            "POST",
            "/admin/keys/reload",
            ADMIN,
            &[],
            &json!({"allow_drop_current": true, "allow_drop_audit_key": true}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    a.mint_root().await;
    assert!(
        !a.state()
            .unscoped_audit()
            .checkpoint_trust()
            .kids()
            .any(|k| k == k1),
        "k1 signed nothing the log holds"
    );
    // Planted with k1: copies of the head row at h + 1 and h + 2, the head at h + 2,
    // checkpoints at both, and an anchor through h + 1 whose prune record is h + 2.
    let (_, v) = a.get("/admin/audit?order=desc&limit=1").await;
    let h = v["entries"][0]["seq"].as_u64().unwrap();
    let k1_signer = {
        let pem = std::fs::read_to_string(db.path("k1.pem")).unwrap();
        attenuo_token::Issuer::from_pem(
            attenuo_token::IssuerConfig {
                issuer: "https://attenuo.example".into(),
                audience: "attenuo-test".into(),
                max_depth: 4,
                default_ttl: time::Duration::minutes(5),
            },
            &pem,
        )
        .unwrap()
        .detached_signer()
    };
    let copy = |to: u64| {
        format!(
            "INSERT INTO audit (seq, prev_hash, entry_hash, record_id, at, decision, reason, \
             originating_subject, agents, chain_depth, chain_digest, leases, server, tool, \
             arguments_digest, session_id, policy_ids, record_json, kind, chain_id, epoch) \
             SELECT {to}, p.entry_hash, audit_entry_hash({to}, p.entry_hash, a.record_json), \
             a.record_id, a.at, a.decision, a.reason, a.originating_subject, a.agents, \
             a.chain_depth, a.chain_digest, a.leases, a.server, a.tool, a.arguments_digest, \
             a.session_id, a.policy_ids, a.record_json, a.kind, a.chain_id, a.epoch \
             FROM ({}) a, audit p WHERE a.seq = {h} AND p.seq = {}",
            rows_with_record_id_of(to),
            to - 1
        )
    };
    let now = time::OffsetDateTime::now_utc();
    db.admin
        .with_raw_tx(|tx| {
            let hash = |tx: &mut attenuo_audit::postgres::TestTx<'_, '_>, seq: u64, prev: &str| {
                tx.value_text(&format!(
                    "SELECT audit_entry_hash({seq}, '{prev}', \
                     (SELECT record_json FROM ({}) a WHERE seq = {h}))",
                    rows_with_record_id_of(seq)
                ))
            };
            let head = tx.value_text(&format!("SELECT entry_hash FROM audit WHERE seq = {h}"))?;
            let h1 = hash(tx, h + 1, &head)?;
            let h2 = hash(tx, h + 2, &h1)?;
            let checkpoint = |seq: u64, hash: &str| {
                let cp = attenuo_audit::Checkpoint::sign(&k1_signer, seq, hash, now).unwrap();
                format!(
                    "INSERT INTO checkpoints (seq, head_hash, at, kid, signature) VALUES \
                     ({seq}, '{}', '{}', '{}', '{}')",
                    cp.head_hash, cp.at, cp.kid, cp.signature
                )
            };
            let anchor =
                attenuo_audit::Anchor::sign(&k1_signer, h + 1, &h1, h + 2, &h2, None, None, now)
                    .unwrap();
            tx.batch(&format!(
                "{}; {}; UPDATE audit_head SET seq = {}, entry_hash = '{h2}' WHERE id = 1; {}; \
                 INSERT INTO audit_anchors (through_seq, through_hash, prune_seq, \
                 prune_entry_hash, previous_through_seq, archive_sha256, at, kid, signature, \
                 state, shipped_at) VALUES ({}, '{h1}', {}, '{h2}', NULL, NULL, '{}', '{}', \
                 '{}', 'deleting', NULL); {}",
                copy(h + 1),
                copy(h + 2),
                h + 2,
                checkpoint(h + 1, &h1),
                h + 1,
                h + 2,
                anchor.at,
                anchor.kid,
                anchor.signature,
                checkpoint(h + 2, &h2),
            ))
        })
        .unwrap();
    let by_k1 = |cps: &[(u64, String)]| cps.iter().any(|(_, k)| *k == k1);
    let first = |v: &Value| v["entries"][0]["seq"].as_u64();
    assert!(!by_k1(&checkpoint_kids(&a).await), "the leader");
    let (_, v) = a.get("/admin/audit?order=asc&limit=1").await;
    assert_eq!(first(&v), Some(1), "the leader: {v}");
    // Failover to the standby, which trusted k1 until its takeover.
    assert!(b
        .state()
        .unscoped_audit()
        .checkpoint_trust()
        .kids()
        .any(|k| k == k1));
    let _stalled = a.stall();
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(eventually_serving(&b).await, Some(2));
    let trust = b.state().unscoped_audit().checkpoint_trust();
    assert_eq!(trust.kids().collect::<Vec<_>>(), [k2.as_str()]);
    assert_eq!(trust.ceiling(&k1), None);
    assert!(
        !by_k1(&checkpoint_kids(&b).await),
        "the new leader lists a checkpoint the dropped key signed after the drop"
    );
    let (_, v) = b.get("/admin/audit?order=asc&limit=1").await;
    assert_eq!(first(&v), Some(1), "the planted anchor hides records: {v}");
}

/// A keys reload on the leader that cannot read which keys signed the log's rows fails and
/// changes nothing: no key, no signer, no trusted checkpoint key swapped, and no
/// `admin.keys.reload` record (round five of the PR 7b-1 review). The route reads them twice,
/// for the drop check and for the trust plan; this fails at the first, and the audit tests
/// show the plan fails the same way. A takeover does not read those rows: it trusts the keys
/// its file lists.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_keys_reload_that_cannot_read_the_logs_keys_changes_nothing() {
    let Some(db) = Db::new("a_keys_reload_that_cannot_read_the_logs_keys_changes_nothing").await
    else {
        return;
    };
    checkpoint_every(&db, 1000);
    let a = db.node("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    a.mint_root().await;
    let (_, v) = a.get("/admin/audit?order=desc&limit=1").await;
    let head = v["entries"][0]["seq"].as_u64().unwrap();
    db.write_config(&Files {
        signing: "k2.pem",
        previous: &["k1.pem"],
        ..Files::default()
    });
    checkpoint_every(&db, 1000);
    let (keys, signer, trust) = (
        a.state().tenants().default_tenant().keys.snapshot(),
        a.state().unscoped_audit().checkpoint_signer_kid(),
        a.state().unscoped_audit().checkpoint_trust(),
    );
    let rename = |from: &str, to: &str| {
        db.admin
            .with_raw_tx(|tx| tx.batch(&format!("ALTER TABLE {from} RENAME TO {to}")))
            .unwrap();
    };
    rename("checkpoints", "checkpoints_away");
    let (status, v) = a
        .send(
            "POST",
            "/admin/keys/reload",
            ADMIN,
            &[],
            &json!({"allow_drop_current": true, "allow_drop_audit_key": true}),
        )
        .await;
    rename("checkpoints_away", "checkpoints");
    assert_eq!(
        (status, code_of(&v)),
        (StatusCode::INTERNAL_SERVER_ERROR, Some("server_error")),
        "{v}"
    );
    assert!(
        Arc::ptr_eq(&a.state().tenants().default_tenant().keys.snapshot(), &keys),
        "keys swapped"
    );
    assert_eq!(a.state().unscoped_audit().checkpoint_signer_kid(), signer);
    assert_eq!(a.state().unscoped_audit().checkpoint_trust(), trust);
    assert_eq!(reload_records_after(&a, head).await, Vec::<String>::new());
    // Readable again: the same reload goes through.
    let (status, v) = a
        .send(
            "POST",
            "/admin/keys/reload",
            ADMIN,
            &[],
            &json!({"allow_drop_current": true, "allow_drop_audit_key": true}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(
        a.state().unscoped_audit().checkpoint_signer_kid(),
        Some(kid_of(&db, "k2.pem"))
    );
}

/// A file of the deployment replaced by a FIFO: a reload that reads it waits until the guard
/// is dropped, which puts `content` in its place and lets a reader that waits read it.
struct Fifo<'a> {
    db: &'a Db,
    name: &'static str,
    content: Vec<u8>,
}

impl<'a> Fifo<'a> {
    fn new(db: &'a Db, name: &'static str, content: &[u8]) -> Self {
        let path = db.path(name);
        let _ = std::fs::remove_file(&path);
        let made = std::process::Command::new("mkfifo")
            .arg(&path)
            .status()
            .unwrap();
        assert!(made.success(), "mkfifo");
        Self {
            db,
            name,
            content: content.to_vec(),
        }
    }
}

impl Drop for Fifo<'_> {
    fn drop(&mut self) {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let path = self.db.path(self.name);
        // Opened without waiting (O_NONBLOCK): it fails when no reader waits on the FIFO.
        let writer = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(0o4000)
            .open(&path);
        let tmp = self.db.path(&format!("{}.tmp", self.name));
        std::fs::write(&tmp, &self.content).unwrap();
        std::fs::rename(&tmp, &path).unwrap();
        if let Ok(mut writer) = writer {
            let _ = writer.write_all(&self.content);
        }
    }
}

fn takeover_count(node: &Node, ok: bool) -> u64 {
    node.counters().takeover_reloads[usize::from(!ok)].load(std::sync::atomic::Ordering::SeqCst)
}

/// A takeover reload whose caller goes away (a client that hung up after 300 ms) runs on to
/// its end with no one waiting (the round-three finding: the reload was dropped with its
/// caller, the keys it had swapped were put back, and nothing else happened: the node held
/// the lease and did not serve, and its stores' own threads went on). Here it runs into its
/// time limit (the policy file is held open): the node withdraws the stores' admission, puts
/// the keys back, waits and steps down, and the other node takes over.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_whose_caller_goes_away_still_ends() {
    let Some(db) = Db::new("a_takeover_whose_caller_goes_away_still_ends").await else {
        return;
    };
    let (a, b) = two_paused(&db).await;
    db.write_config(&Files {
        signing: "k2.pem",
        previous: &["k1.pem"],
        ..Files::default()
    });
    let held = Fifo::new(
        &db,
        "policies.cedar",
        b"permit(principal, action, resource);",
    );
    let (keys, signer) = (
        b.state().tenants().default_tenant().keys.snapshot(),
        b.state().unscoped_audit().checkpoint_signer_kid(),
    );
    let stalled = a.stall();
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    b.state().leadership.set_reload_timeout(HELD_RELOAD_LIMIT);
    // `b` does not tick here (its lease outlives the reload), so it does not take the lease
    // back after the wait that follows a failed reload, before `a` ticks.
    let gone = tokio::time::timeout(
        Duration::from_millis(300),
        b.state().leadership.ensure_ready(),
    )
    .await;
    assert!(gone.is_err(), "the caller waited for the reload to end");
    // The keys step ran: the file's key is in force while the reload waits.
    let kid = Some(kid_of(&db, "k2.pem"));
    assert!(eventually(|| b.state().unscoped_audit().checkpoint_signer_kid() == kid).await);
    assert!(eventually(|| takeover_count(&b, false) == 1).await);
    assert_eq!(
        b.counters()
            .takeover_timeouts
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    assert!(eventually(|| b.state().leadership.state().role == Role::Standby).await);
    assert_eq!(b.fence().admitted(), None);
    assert!(!b.fence().background_allowed());
    assert!(
        Arc::ptr_eq(&b.state().tenants().default_tenant().keys.snapshot(), &keys),
        "the keys were not put back"
    );
    assert_eq!(b.state().unscoped_audit().checkpoint_signer_kid(), signer);
    assert_eq!(b.serving(), None);
    // The lease was given up: the other node takes it at once.
    drop(stalled);
    assert_eq!(a.tick().await, Role::Leader { epoch: 3 });
    drop(held);
}

/// A node that leads while it waits after a failed takeover reload gives the lease up at its
/// next tick, with no request or job to run anything (the round-three finding: a step down
/// judged too late left the node holding the lease, not serving, until some request came).
/// Here the failed reload's step down names a term the node already left (it stepped down
/// and took the lease again during the reload), so only the lease's thread can give it up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_held_off_gives_the_lease_up_with_no_caller() {
    let Some(db) = Db::new("a_node_held_off_gives_the_lease_up_with_no_caller").await else {
        return;
    };
    let (a, b) = two_paused(&db).await;
    let held = Fifo::new(&db, "policies.cedar", b"this is not a policy");
    let stalled = a.stall();
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    let term = b.state().leadership.state().term;
    let l = Arc::clone(&b.state.as_ref().unwrap().leadership);
    let caller = tokio::spawn(async move { l.ensure_ready().await });
    // The keys step is done, the policies step waits. The stores' own threads may not act
    // yet: the digest check has not run (finding A3).
    assert!(eventually(|| b.state().leadership.takeover_records_held() == 1).await);
    assert!(!b.fence().background_allowed());
    // Stepped down and back during the reload: a new term, at a new epoch.
    let state = b.state.clone().unwrap();
    tokio::task::spawn_blocking(move || {
        state
            .leadership
            .with_lease_for_tests(|lease| lease.step_down().unwrap())
    })
    .await
    .unwrap();
    // Its own released lease: taken again at the same epoch.
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(b.state().leadership.state().term, term + 1);
    // The reload of the term left fails.
    drop(held);
    caller.await.unwrap();
    assert_eq!(takeover_count(&b, false), 1);
    assert!(b.state().leadership.backing_off());
    assert_eq!(
        (b.state().leadership.state().term, b.fence().held_epoch()),
        (term + 1, Some(2)),
        "the step down of the term left was not ignored"
    );
    // One tick, and the lease is free.
    assert!(matches!(b.tick().await, Role::Standby), "it kept the lease");
    drop(stalled);
    assert_eq!(a.tick().await, Role::Leader { epoch: 3 });
}

/// A takeover reload that takes longer than the lease's TTL succeeds: the node renews its
/// lease meanwhile, and no other node takes over (the round-three finding: the limit was half
/// of the TTL less the margin, so a reload of more than about a second failed every time, and
/// no node could ever lead).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_reload_longer_than_the_ttl_succeeds() {
    let Some(db) = Db::new("a_takeover_reload_longer_than_the_ttl_succeeds").await else {
        return;
    };
    let (a, b) = two_paused(&db).await;
    let held = Fifo::new(
        &db,
        "policies.cedar",
        b"permit(principal, action, resource);",
    );
    let stalled = a.stall();
    db.run_out();
    b.set_ttl(RENEWED_TTL, MARGIN).await;
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    b.state().leadership.pause_ticks(false);
    let l = Arc::clone(&b.state.as_ref().unwrap().leadership);
    let caller = tokio::spawn(async move {
        l.ensure_ready().await;
        l.serving_epoch()
    });
    drop(stalled);
    let until = Instant::now() + RENEWED_TTL + MARGIN;
    while Instant::now() < until {
        assert_eq!(a.tick().await, Role::Standby, "the other node took over");
        tokio::time::sleep(RENEW_EVERY).await;
    }
    assert!(!caller.is_finished());
    drop(held);
    assert_eq!(caller.await.unwrap(), Some(2));
    assert_eq!(takeover_count(&b, true), 1);
    assert_eq!(takeover_count(&b, false), 0);
}

/// A takeover reload that never ends fails at its limit (a bound of its own, longer than the
/// TTL here), and the node steps down: the other node then takes over.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_reload_that_never_ends_lets_another_node_lead() {
    let Some(db) = Db::new("a_takeover_reload_that_never_ends_lets_another_node_lead").await else {
        return;
    };
    let (a, b) = two_paused(&db).await;
    let held = Fifo::new(
        &db,
        "policies.cedar",
        b"permit(principal, action, resource);",
    );
    let stalled = a.stall();
    db.run_out();
    b.set_ttl(RENEWED_TTL, MARGIN).await;
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    b.state()
        .leadership
        .set_reload_timeout(RENEWED_TTL + MARGIN);
    b.state().leadership.pause_ticks(false);
    drop(stalled);
    let started = Instant::now();
    let l = Arc::clone(&b.state.as_ref().unwrap().leadership);
    let caller = tokio::spawn(async move {
        l.ensure_ready().await;
        (l.serving_epoch(), started.elapsed())
    });
    // It renews for longer than the TTL, then ticks no more: it does not take the lease back
    // after the wait that follows a failed reload, before `a` ticks.
    tokio::time::sleep(RENEWED_TTL + RENEW_EVERY).await;
    b.state().leadership.pause_ticks(true);
    let (served, took) = caller.await.unwrap();
    assert_eq!(served, None);
    assert!(took >= RENEWED_TTL, "{took:?}");
    assert_eq!(
        b.counters()
            .takeover_timeouts
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    assert!(eventually(|| b.state().leadership.state().role == Role::Standby).await);
    assert_eq!(a.tick().await, Role::Leader { epoch: 3 });
    drop(held);
}

/// The stores' own threads do not act while the takeover reload has not put the file's keys
/// in force: with a checkpoint owed, nothing is signed while the keys step waits (on the
/// config file, held open), and the checkpoint is signed once it is done.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_is_signed_before_the_takeover_reloads_the_keys() {
    let Some(db) = Db::new("nothing_is_signed_before_the_takeover_reloads_the_keys").await else {
        return;
    };
    // `a` checkpoints at the default interval (it signs none of the few rows here); `b`
    // after every row: rows are owed to it as soon as it may sign. The file changes after
    // `a`'s takeover reload (which checks it is `a`'s own).
    let a = db.node("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    a.mint_root().await;
    checkpoint_every(&db, 1);
    // `a` renews until `b` is up, then both stop ticking.
    let b = db.node("b").await;
    assert_eq!(b.tick().await, Role::Standby);
    a.state().leadership.pause_ticks(true);
    b.state().leadership.pause_ticks(true);
    let checkpoints = || {
        db.admin
            .with_raw_tx(|tx| tx.value_i64("SELECT count(*) FROM checkpoints"))
            .unwrap()
    };
    assert_eq!(checkpoints(), 0);
    // The keys step reads the config file first (a key file must be a regular file).
    let text = std::fs::read(db.path("attenuo.toml")).unwrap();
    let held = Fifo::new(&db, "attenuo.toml", &text);
    let stalled = a.stall();
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    b.state().leadership.pause_ticks(false);
    let l = Arc::clone(&b.state.as_ref().unwrap().leadership);
    let caller = tokio::spawn(async move {
        l.ensure_ready().await;
        l.serving_epoch()
    });
    // Longer than two looks of an idle signer (one a second).
    tokio::time::sleep(Duration::from_millis(2_500)).await;
    assert!(!caller.is_finished());
    assert!(!b.fence().background_allowed());
    assert_eq!(checkpoints(), 0, "signed before the keys were reloaded");
    drop(held);
    assert_eq!(caller.await.unwrap(), Some(2));
    assert!(eventually(|| checkpoints() > 0).await, "never signed");
    drop(stalled);
}

/// A node with a lease always starts the maintenance timer, even with no retention and no
/// prune set: on a standby it cannot read whether a prune is deleting (the round-three
/// finding: the deletes of a prune another node left never resumed after a takeover), and the
/// timer runs the takeover reload with no request needed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_with_a_lease_starts_the_maintenance_timer() {
    let Some(db) = Db::new("a_node_with_a_lease_starts_the_maintenance_timer").await else {
        return;
    };
    // No retention and no prune: only the lease asks for the timer.
    let text = std::fs::read_to_string(db.path("attenuo.toml")).unwrap();
    std::fs::write(
        db.path("attenuo.toml"),
        format!(
            "{text}\n[leases]\nsession_retention_seconds = 0\nretention_seconds = 0\n\
             run_state_retention_seconds = 0\nuser_window_retention_seconds = 0\n"
        ),
    )
    .unwrap();
    let (_a, b) = two_paused(&db).await;
    let state = b.state();
    assert!(state.session_retention.is_none() && state.lease_retention.is_none());
    assert!(state.run_state_retention.is_none() && state.user_window_retention.is_none());
    assert_eq!(
        state.retention.prune,
        attenuo_server::config::PruneMode::Off
    );
    assert!(
        b.state().unscoped_audit().newest_anchor().is_err(),
        "a standby read it"
    );
    assert!(attenuo_server::maintenance_timer_wanted(b.state()));
}

/// A takeover reload that fails after the node's self-fence came (its renewals stopped: the
/// database did not answer) still gives the lease up: the node still holds its epoch in the
/// lease row (the round-three finding: the step down was judged too late and ignored, and the
/// node took the lease again at its next tick, holding it while it did not serve).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_that_fails_past_the_self_fence_gives_the_lease_up() {
    let Some(db) = Db::new("a_takeover_that_fails_past_the_self_fence_gives_the_lease_up").await
    else {
        return;
    };
    let (a, b) = two_paused(&db).await;
    let held = Fifo::new(&db, "policies.cedar", b"this is not a policy");
    let _stalled = a.stall();
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    let l = Arc::clone(&b.state.as_ref().unwrap().leadership);
    let caller = tokio::spawn(async move { l.ensure_ready().await });
    // The reload waits at its policies step.
    assert!(eventually(|| b.state().leadership.takeover_records_held() == 1).await);
    // The last renewal: the self-fence comes half a second after it, the lease in the database
    // lasts a minute.
    b.set_ttl(Duration::from_secs(60), Duration::from_millis(59_500))
        .await;
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert!(eventually(|| b.fence().epoch().is_none()).await);
    assert_eq!(takeover_count(&b, false), 0, "the reload already failed");
    // The reload fails now, past the self-fence.
    drop(held);
    caller.await.unwrap();
    assert_eq!(takeover_count(&b, false), 1);
    // Given up (a release, not the lease running out), with no tick.
    let released = || {
        db.admin
            .with_raw_tx(|tx| {
                tx.value_i64("SELECT (lease_until = '-infinity')::int::bigint FROM cluster_lease")
            })
            .unwrap()
            == 1
    };
    assert!(eventually(released).await, "the lease was not given up");
}

/// A refused takeover puts back the trusted checkpoint keys exactly: the key its file named is
/// not trusted after the put back (round four of the PR 7b-1 review, L5). And it signed
/// nothing meanwhile: the stores' checkpoint signer may act at the new epoch only once the
/// takeover's digest check passed, so a standby whose keys file names a key the cluster does
/// not use never signs with it (finding A3; at `checkpoint_every` 1 every record is owed a
/// checkpoint at once, the refusal record too).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_takeover_trusts_no_key_its_file_added() {
    let Some(db) = Db::new("a_refused_takeover_trusts_no_key_its_file_added").await else {
        return;
    };
    checkpoint_every(&db, 1);
    let (a, b) = two_paused(&db).await;
    let before = b.state().unscoped_audit().checkpoint_trust();
    let k2 = kid_of(&db, "k2.pem");
    assert!(!before.kids().any(|k| k == k2));
    // b's file: signs with k2, then agents that fail the takeover after the keys, policies
    // and operators.
    db.write_config(&Files {
        signing: "k2.pem",
        previous: &["k1.pem"],
        ..Files::default()
    });
    checkpoint_every(&db, 1);
    let text = std::fs::read_to_string(db.path("attenuo.toml")).unwrap();
    std::fs::write(
        db.path("attenuo.toml"),
        format!(
            "{text}\n[[agents]]\nid = \"attenuo\"\nsecret_sha256 = \"{}\"\n",
            "0".repeat(64)
        ),
    )
    .unwrap();
    drop(a);
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(b.ready().await, None, "served after a refused reload");
    assert_eq!(takeover_count(&b, false), 1);
    let signed = db
        .admin
        .with_raw_tx(|tx| {
            tx.value_i64(&format!(
                "SELECT count(*) FROM checkpoints WHERE kid = '{k2}'"
            ))
        })
        .unwrap();
    assert_eq!(signed, 0, "the refused takeover's key signed a checkpoint");
    assert_eq!(
        b.state().unscoped_audit().checkpoint_trust(),
        before,
        "the trusted checkpoint keys were not put back as they were"
    );
}

/// A failed takeover's step down waits behind a busy lease thread (a tick that waits for a
/// slow database): the node is still in the same (term, epoch), and no second takeover of
/// that pair starts until the step down is carried out (round four of the PR 7b-1 review,
/// probe P1: a second one started, and a step of the first, cut off at its limit and
/// waiting for a lock, then wrote its record and swapped the policies during it). The step
/// cut off writes nothing once it gets the lock (its takeover attempt was withdrawn), and the
/// next takeover is a new term that runs to its end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_takeover_starts_before_the_last_one_stepped_down() {
    let Some(mut db) = Db::new("no_takeover_starts_before_the_last_one_stepped_down").await else {
        return;
    };
    // The database ends neither the wait for the head nor the transaction that holds it.
    let long = Duration::from_secs(120);
    db.config.lock_timeout = long;
    db.config.statement_timeout = long;
    db.config.idle_in_transaction_timeout = long;
    db.config.transaction_timeout = long;
    db.config.io_timeout = long;
    let a = db.node("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    // `a` renews until `b` is up, then both stop ticking.
    let b = db.node("b").await;
    assert_eq!(b.tick().await, Role::Standby);
    a.state().leadership.pause_ticks(true);
    b.state().leadership.pause_ticks(true);
    let _stalled_a = a.stall();
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    let term = b.state().leadership.state().term;
    b.state().leadership.set_reload_timeout(HELD_RELOAD_LIMIT);
    let held = Fifo::new(
        &db,
        "policies.cedar",
        b"permit(principal, action, resource);",
    );
    // b's lease thread is busy from here on: the step down waits.
    let stalled_b = b.stall();
    let l = Arc::clone(&b.state.as_ref().unwrap().leadership);
    let first = tokio::spawn(async move { l.ensure_ready().await });
    assert!(eventually(|| b.state().leadership.takeover_records_held() == 1).await);
    assert!(!b.fence().background_allowed());
    // The database is slow: appends wait for the head.
    let (unlock, wait) = std::sync::mpsc::channel::<()>();
    let (locked, has) = std::sync::mpsc::channel::<()>();
    let config = db.config.clone();
    let locker = std::thread::spawn(move || {
        let admin = PostgresLeaseStore::open(&config, &Fence::new()).unwrap();
        admin
            .with_raw_tx(|tx| {
                tx.value_i64(
                    "SELECT 1 FROM (SELECT seq FROM audit_head WHERE id = 1 FOR UPDATE) h",
                )?;
                let _ = locked.send(());
                let _ = wait.recv_timeout(Duration::from_secs(60));
                Ok(())
            })
            .expect("the head is held until the test lets it go");
    });
    has.recv_timeout(Duration::from_secs(30)).unwrap();
    // The policies step reads its file; the promotion then waits for the head on the blocking
    // pool.
    let policy = b
        .state()
        .tenants()
        .default_tenant()
        .pipeline
        .policy()
        .snapshot();
    drop(held);
    tokio::time::timeout(Duration::from_secs(30), first)
        .await
        .expect("the first takeover ends at its limit")
        .unwrap();
    assert_eq!(
        takeover_count(&b, false),
        1,
        "the first takeover did not fail"
    );
    assert_eq!(b.state().leadership.state().role, Role::Leader { epoch: 2 });
    assert_eq!(b.state().leadership.state().term, term);
    // Past the back-off, the step down still not carried out: no second takeover.
    assert!(eventually(|| !b.state().leadership.backing_off()).await);
    assert_eq!(b.ready().await, None);
    assert_eq!(
        (takeover_count(&b, true), takeover_count(&b, false)),
        (0, 1),
        "a second takeover of the same pair started"
    );
    assert!(!b.fence().background_allowed());
    // The step cut off gets the lock: it writes no record and swaps nothing.
    let _ = unlock.send(());
    locker.join().unwrap();
    assert!(
        Arc::ptr_eq(
            &b.state()
                .tenants()
                .default_tenant()
                .pipeline
                .policy()
                .snapshot(),
            &policy
        ),
        "the step cut off swapped the policies"
    );
    // The step down is carried out; the next takeover is a new term.
    drop(stalled_b);
    assert!(eventually(|| b.state().leadership.state().role == Role::Standby).await);
    assert!(eventually(|| !b.state().leadership.backing_off()).await);
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(b.state().leadership.state().term, term + 1);
    assert_eq!(b.ready().await, Some(2));
    // Two promotion records, a's takeover's and b's good one, and no reload record: b's
    // attempt cut off at its time limit (whose changes were put back) wrote nothing, and a
    // takeover's reloads are listed in its promotion record, not written on their own.
    let (_, v) = b.get("/admin/audit?order=asc&limit=200").await;
    let tools: Vec<String> = v["entries"]
        .as_array()
        .unwrap_or_else(|| panic!("{v}"))
        .iter()
        .map(|e| e["record"]["tool"].as_str().unwrap_or_default().to_owned())
        .filter(|t| t.ends_with(".reload") || t == PROMOTE)
        .collect();
    assert_eq!(tools, [PROMOTE, PROMOTE], "a record of the attempt cut off");
}

// ---- Plan PR 7b-2a: the digests in force, the promotion record, the key ceilings, the clock.

/// The audit entries after `head`, oldest first, as `(tool, reason, decision)`.
async fn records_after(node: &Node, head: u64) -> Vec<(String, String, String)> {
    let (status, v) = node
        .get(&format!(
            "/admin/audit?from={}&limit=500&order=asc",
            head + 1
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    v["entries"]
        .as_array()
        .unwrap_or_else(|| panic!("{v}"))
        .iter()
        .map(|e| {
            let r = &e["record"];
            (
                r["tool"].as_str().unwrap_or_default().to_owned(),
                r["reason"].as_str().unwrap_or_default().to_owned(),
                r["decision"].as_str().unwrap_or_default().to_owned(),
            )
        })
        .collect()
}

/// The newest audit seq `node` reads (0 for none).
async fn head_of(node: &Node) -> u64 {
    let (_, v) = node.get("/admin/audit?order=desc&limit=1").await;
    v["entries"][0]["seq"].as_u64().unwrap_or(0)
}

async fn newest_in_force(db: &Db) -> Option<attenuo_audit::InForceRecord> {
    let store = Arc::clone(&db.reader);
    tokio::task::spawn_blocking(move || store.newest_in_force().unwrap())
        .await
        .unwrap()
}

/// What an admin reload of `path` answers on `node`.
async fn reload(node: &Node, path: &str, body: &Value) -> (StatusCode, Value) {
    node.send("POST", path, ADMIN, &[], body).await
}

const PROMOTE: &str = "cluster.promote";
const NO_DRIFT: &str = "promote_no_config_drift";

/// The first leader ever finds no digests in force: it promotes (the promotion record first,
/// written without the slack, then its reloads' records) and records the digests of what it
/// put in force, signed by its key. Each reload of the leader records them again before its
/// own record. A standby with the same files shows no drift in `GET /admin/cluster` (served
/// on a standby, which answers other admin routes `not_leader`), and takes over with a
/// promotion record that says no digest differs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_first_leader_records_the_digests_in_force_and_each_reload_updates_them() {
    let Some(db) =
        Db::new("the_first_leader_records_the_digests_in_force_and_each_reload_updates_them").await
    else {
        return;
    };
    let a = db.node("a").await;
    let b = db.node("b").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(newest_in_force(&db).await, None);
    assert_eq!(a.ready().await, Some(1));
    // The promotion record first, written as a widening change (no digests to match), then
    // the takeover's reloads.
    let records = records_after(&a, 0).await;
    assert_eq!(
        records[0],
        (PROMOTE.into(), "admin_action".into(), "allow".into()),
        "{records:#?}"
    );
    assert_no_reload_record(&records);
    let row = newest_in_force(&db).await.expect("the digests in force");
    assert_eq!((row.epoch, row.seq), (1, 1));
    assert_eq!(Some(row.node_id.as_str()), a.state().leadership.node_id());
    row.verify(&a.state().tenants().default_tenant().keys().checkpoint_keys)
        .unwrap();
    let mine = cluster(&a).await;
    assert_eq!(
        serde_json::from_str::<Value>(&row.digests).unwrap(),
        mine["in_memory"]["digests"]
    );
    assert_eq!(mine["drift"], json!([]), "{mine}");
    assert_eq!(mine["in_force"]["verified"], json!(true), "{mine}");
    // Without console sign-in there is no `console_roles` set: the digests are as before.
    assert!(
        mine["in_memory"]["digests"].get("console_roles").is_none(),
        "{mine}"
    );
    // Without tenancy no import pins are shown, by the route or in a node's row.
    let state = Arc::clone(a.state.as_ref().unwrap());
    attenuo_server::cluster_status::report_now(&state)
        .await
        .unwrap();
    let rows = tokio::task::spawn_blocking(move || {
        let store = state.leadership.cluster_store().unwrap();
        store.nodes().unwrap()
    })
    .await
    .unwrap();
    assert!(rows[0].report["files"].is_object(), "{rows:?}");
    assert_eq!(rows[0].report.get("import_pins"), None);
    assert_eq!(rows[0].report.get("import_pins_differing"), None);
    let mine = cluster(&a).await;
    assert!(mine["nodes"][0].is_object(), "{mine}");
    assert!(!mine.to_string().contains("import_pins"), "{mine}");

    // A reload records the digests again, the policy's new digest in them.
    let text = "permit(principal, action, resource) when { context has nothing };";
    db.write_policy(text);
    let (status, v) = reload(&a, "/admin/policies/reload", &json!({})).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let row = newest_in_force(&db).await.unwrap();
    assert_eq!((row.epoch, row.seq), (1, 2));
    let digests: Value = serde_json::from_str(&row.digests).unwrap();
    assert_eq!(digests["policies"], v["sha256"]);

    // The standby: the same files, no drift; its own row and the leader's after a report.
    let (status, v) = b.get("/admin/whoami").await;
    assert_eq!(
        (status, code_of(&v)),
        (StatusCode::SERVICE_UNAVAILABLE, Some("not_leader"))
    );
    let theirs = cluster(&b).await;
    assert_eq!(theirs["node"]["role"], "standby", "{theirs}");
    assert_eq!(theirs["drift"], json!([]), "{theirs}");
    assert_eq!(theirs["in_force"]["seq"], 2, "{theirs}");
    assert_eq!(theirs["lease"]["epoch"], 1, "{theirs}");
    for n in [&a, &b] {
        attenuo_server::cluster_status::report_now(n.state.as_ref().unwrap())
            .await
            .unwrap();
    }
    let theirs = cluster(&b).await;
    let nodes = theirs["nodes"].as_array().unwrap();
    assert_eq!(nodes.len(), 2, "{theirs}");
    assert!(nodes.iter().all(|n| n["drift"] == json!([])), "{theirs}");

    // Failover: no digest differs, so the promotion record says so (and may use the slack).
    let head = head_of(&a).await;
    let _stalled = a.stall();
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(eventually_serving(&b).await, Some(2));
    let records = records_after(&b, head).await;
    assert_eq!(
        records[0],
        (PROMOTE.into(), NO_DRIFT.into(), "allow".into()),
        "{records:#?}"
    );
    assert_no_reload_record(&records);
    let row = newest_in_force(&db).await.unwrap();
    assert_eq!((row.epoch, row.seq), (2, 1));
    assert_eq!(Some(row.node_id.as_str()), b.state().leadership.node_id());
}

/// A standby whose files are behind (the leader reloaded a new policy; the standby's disk
/// still has the old one) shows the drift early, in `GET /admin/cluster`, in its own row and
/// in its gauge; when it takes the lease it does not serve: the takeover is refused with a
/// `cluster.promote` deny record (`cluster_digest_mismatch`), counted by set, and what its
/// reload put in force is put back. Once its disk has the leader's file it takes over, and
/// its promotion record is the first record of that term.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_standby_whose_files_are_behind_does_not_take_over() {
    let Some(db) = Db::new("a_standby_whose_files_are_behind_does_not_take_over").await else {
        return;
    };
    let a = db.node("a").await;
    let b = db.node("b").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));
    let tighter = "forbid(principal, action, resource);";
    db.write_policy(tighter);
    let (status, v) = reload(&a, "/admin/policies/reload", &json!({})).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    // The standby's disk is behind.
    db.write_policy("permit(principal, action, resource);");
    let v = cluster(&b).await;
    assert_eq!(v["drift"], json!(["policies"]), "{v}");
    attenuo_server::cluster_status::report_now(b.state.as_ref().unwrap())
        .await
        .unwrap();
    let v = cluster(&a).await;
    let row = v["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["node_id"].as_str() == b.state().leadership.node_id())
        .cloned()
        .unwrap_or_else(|| panic!("{v}"));
    assert_eq!(row["drift"], json!(["policies"]), "{v}");
    let gauge =
        |n: &Node, i: usize| n.counters().digest_drift[i].load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(gauge(&b, 1), 1);
    assert_eq!(gauge(&b, 0), 0);

    let head = head_of(&a).await;
    let policy = b
        .state()
        .tenants()
        .default_tenant()
        .pipeline
        .policy()
        .snapshot();
    let stalled = a.stall();
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(b.ready().await, None, "a standby with older files served");
    let mismatches = |n: &Node, i: usize| {
        n.counters().takeover_digest_mismatches[i].load(std::sync::atomic::Ordering::SeqCst)
    };
    assert_eq!(mismatches(&b, 1), 1);
    assert_eq!(mismatches(&b, 0), 0);
    assert_eq!(takeover_count(&b, false), 1);
    assert!(
        Arc::ptr_eq(
            &b.state()
                .tenants()
                .default_tenant()
                .pipeline
                .policy()
                .snapshot(),
            &policy
        ),
        "the reloaded policy was not put back"
    );
    // The leader's file reaches the standby's disk: it takes over at its next try.
    db.write_policy(tighter);
    assert!(eventually_serving(&b).await.is_some());
    drop(stalled);
    let records = records_after(&b, head).await;
    let deny = records
        .iter()
        .position(|r| r.0 == PROMOTE && r.2 == "deny")
        .unwrap_or_else(|| panic!("{records:#?}"));
    assert_eq!(records[deny].1, "cluster_digest_mismatch");
    let allow = records
        .iter()
        .position(|r| r.0 == PROMOTE && r.2 == "allow")
        .unwrap_or_else(|| panic!("{records:#?}"));
    assert!(deny < allow, "{records:#?}");
    assert_eq!(records[allow].1, NO_DRIFT, "{records:#?}");
    // The takeover's reloads are in its promotion record, not records of their own.
    assert_no_reload_record(&records[allow..]);
    assert_eq!(gauge(&b, 1), 0);
}

/// The config file with another `[token]` section than [`Files::default`]'s: a setting that
/// only a start reads, so a node started from it has another `config` digest.
fn write_other_config(db: &Db) {
    db.write_config(&Files {
        token: "dpop = \"off\"\ndpop_max_age_seconds = 120",
        ..Files::default()
    });
}

/// A standby started with another value of a setting that only a start reads shows it: `config`
/// is in its drift, in its own row and in its gauge, and no other set is. It takes over all the
/// same, with no value to accept, and its promotion record is not one that says that no digest
/// differs. From then on its settings are the ones in force: the old file is the one that
/// differs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_standby_with_another_config_shows_it_and_takes_over() {
    let Some(db) = Db::new("a_standby_with_another_config_shows_it_and_takes_over").await else {
        return;
    };
    let a = db.node("a").await;
    write_other_config(&db);
    let b = db.node("b").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));
    let (mine, theirs) = (cluster(&a).await, cluster(&b).await);
    assert_eq!(mine["drift"], json!([]), "{mine}");
    assert_eq!(theirs["drift"], json!(["config"]), "{theirs}");
    let config = |v: &Value, of: &str| v[of]["digests"]["config"].as_str().unwrap().to_owned();
    for v in [&mine, &theirs] {
        assert_eq!(config(v, "files"), config(v, "in_memory"), "{v}");
        assert_eq!(config(v, "in_force"), config(&mine, "in_memory"), "{v}");
        // It is no part of what an operator accepts.
        assert_eq!(v["files"]["combined"], mine["files"]["combined"], "{v}");
    }
    assert_ne!(config(&mine, "in_memory"), config(&theirs, "in_memory"));
    let set = attenuo_server::cluster_status::drift_set("config").unwrap();
    let gauges = |n: &Node| {
        let n = n.counters();
        let of = |all: &[std::sync::atomic::AtomicU64]| -> Vec<usize> {
            let on = |i: &usize| all[*i].load(std::sync::atomic::Ordering::SeqCst) != 0;
            (0..all.len()).filter(on).collect()
        };
        (of(&n.digest_drift), of(&n.takeover_digest_mismatches))
    };
    for node in [&a, &b] {
        attenuo_server::cluster_status::report_now(node.state.as_ref().unwrap())
            .await
            .unwrap();
    }
    assert_eq!(gauges(&a), (vec![], vec![]));
    assert_eq!(gauges(&b), (vec![set], vec![]));
    let row = cluster(&a).await["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["node_id"].as_str() == b.state().leadership.node_id())
        .cloned()
        .expect("b's row");
    assert_eq!(row["drift"], json!(["config"]), "{row}");

    let head = head_of(&a).await;
    let stalled = a.stall();
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(b.ready().await, Some(2), "a difference of `config` refused");
    let records = records_after(&b, head).await;
    let promote = (
        PROMOTE.to_owned(),
        "admin_action".to_owned(),
        "allow".to_owned(),
    );
    assert_eq!(records[0], promote, "{records:#?}");
    assert_eq!(gauges(&b), (vec![], vec![]));
    let v = cluster(&b).await;
    assert_eq!(v["drift"], json!([]), "{v}");
    assert_eq!(config(&v, "in_force"), config(&theirs, "in_memory"), "{v}");
    drop(stalled);
    // The old leader's settings are the ones that differ now.
    assert_eq!(a.tick().await, Role::Standby);
    let v = cluster(&a).await;
    assert_eq!(v["drift"], json!(["config"]), "{v}");
}

/// At the bound of the entries no checkpoint covers, a takeover with another `config` writes its
/// promotion record as the first leader does: the new leader's signer signs a checkpoint, then
/// the record is written, then the node serves. While nothing can be signed it neither serves
/// nor leads without the record, and once something can it serves with the record. A takeover
/// with no difference goes on within the slack, as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_with_another_config_has_its_record_at_the_unsigned_bound() {
    for (other, signs) in [(true, true), (true, false), (false, false)] {
        let label = format!("another config: {other}, a checkpoint can be signed: {signs}");
        let Some(db) =
            Db::new("a_takeover_with_another_config_has_its_record_at_the_unsigned_bound").await
        else {
            return;
        };
        let every = 4;
        checkpoint_every(&db, every);
        let a = db.node("a").await;
        if other {
            write_other_config(&db);
            checkpoint_every(&db, every);
        }
        let b = db.node("b").await;
        assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
        assert_eq!(b.tick().await, Role::Standby);
        assert_eq!(a.ready().await, Some(1));
        a.state().leadership.pause_ticks(true);
        b.state().leadership.pause_ticks(true);
        // No checkpoint is stored from here on, so the leader writes up to its bound.
        db.admin
            .execute_batch(
                "CREATE FUNCTION test_no_checkpoint() RETURNS trigger LANGUAGE plpgsql AS $$ \
                 BEGIN RAISE EXCEPTION 'test: no checkpoint'; END $$; \
                 CREATE TRIGGER test_no_checkpoint BEFORE INSERT ON checkpoints FOR EACH ROW \
                 EXECUTE FUNCTION test_no_checkpoint();",
            )
            .unwrap();
        let sign_again = || {
            db.admin
                .execute_batch(
                    "DROP TRIGGER test_no_checkpoint ON checkpoints; \
                     DROP FUNCTION test_no_checkpoint();",
                )
                .unwrap();
        };
        let head = "SELECT seq FROM audit_head WHERE id = 1";
        let unsigned =
            || count(&db, head) - count(&db, "SELECT coalesce(max(seq), 0) FROM checkpoints");
        let mint = json!({"subject": "alice", "issuer": "https://idp.example",
                          "agent": "planner", "capabilities": ["github:*"]});
        let mut refused = false;
        for _ in 0..40 {
            let (status, _) = a.send("POST", "/admin/root-token", ADMIN, &[], &mint).await;
            refused = status.is_server_error();
            if refused {
                break;
            }
        }
        assert!(refused, "{label}: the leader has no bound");
        // An append without the slack leaves fewer entries than `ordinary_tail_limit(every)`.
        let bound = i64::try_from(attenuo_audit::ordinary_tail_limit(every)).unwrap() - 1;
        assert_eq!(unsigned(), bound, "{label}");
        let last = u64::try_from(count(&db, head)).unwrap();
        // The old leader is gone before anything can be signed: the bound is the new one's.
        drop(a);
        if signs {
            sign_again();
        }
        db.run_out();
        assert_eq!(unsigned(), bound, "{label}");
        assert_eq!(b.tick().await, Role::Leader { epoch: 2 }, "{label}");
        let of_the_term = format!("SELECT count(*) FROM audit WHERE seq > {last}");
        if other && !signs {
            assert_eq!(b.ready().await, None, "{label}: served with no record");
            assert_eq!(count(&db, &of_the_term), 0, "{label}");
            assert_eq!(
                newest_in_force(&db).await.map(|r| r.epoch),
                Some(1),
                "{label}"
            );
            sign_again();
            b.state().leadership.pause_ticks(false);
            assert!(eventually_serving(&b).await.is_some(), "{label}");
        } else {
            assert_eq!(b.ready().await, Some(2), "{label}");
        }
        let records = records_after(&b, last).await;
        let reason = if other { "admin_action" } else { NO_DRIFT };
        let promote = (PROMOTE.to_owned(), reason.to_owned(), "allow".to_owned());
        assert_eq!(records[0], promote, "{label}: {records:#?}");
        if !signs && !other {
            assert!(unsigned() > bound, "{label}: written within the slack");
            sign_again();
        }
    }
}

/// The `[admin_ui.oidc]` of the shared config, with a client secret file in `db`'s directory
/// and the role mappings `roles` (`(value, role)` of the claim `groups`, each on the platform).
fn console_section(db: &Db, roles: &[(&str, &str)]) -> String {
    console_section_with(db, roles, "")
}

/// [`console_section`] with `more` (lines of `[admin_ui.oidc]`) added to the section.
fn console_section_with(db: &Db, roles: &[(&str, &str)], more: &str) -> String {
    let secret = db.path("console-secret");
    if !secret.exists() {
        std::fs::write(&secret, format!("s{}\n", uuid::Uuid::new_v4().simple())).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let mut t = format!(
        "[admin_ui]\nenabled = true\nlisten = \"127.0.0.1:0\"\n\n\
         [admin_ui.oidc]\nissuer = \"http://127.0.0.1:9\"\nclient_id = \"console\"\n\
         client_secret_file = {:?}\n\
         redirect_uri = \"http://localhost:9/admin/ui/callback\"\n{more}\n",
        secret.display().to_string()
    );
    for (value, role) in roles {
        t.push_str(&format!(
            "[[admin_ui.oidc.roles]]\nclaim = \"groups\"\nvalue = \"{value}\"\n\
             scope = \"platform\"\nrole = \"{role}\"\n\n"
        ));
    }
    t
}

/// The way back from the provider to `console`, of the sign-in or step-up that sent the browser
/// to `location` with the cookie `login`.
async fn back_from(
    provider: &Provider,
    browser: &reqwest::Client,
    console: String,
    location: &str,
    login: &str,
) -> reqwest::Result<reqwest::Response> {
    let url = reqwest::Url::parse(location).unwrap();
    let of = |name: &str| {
        let found = url.query_pairs().find(|(k, _)| k == name);
        found.unwrap().1.into_owned()
    };
    *provider.nonce.lock().unwrap() = of("nonce");
    browser
        .get(format!("{console}/admin/ui/callback"))
        .query(&[("code", "granted"), ("state", &of("state"))])
        .header("cookie", format!("{LOGIN_COOKIE}={login}"))
        .send()
        .await
}

/// A sign-in that started on one leader ends on the next, whose issuer key is the same, and
/// one that was used on the first is not used again on the next.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sign_in_ends_on_the_next_leader() {
    let Some(db) = Db::new("a_sign_in_ends_on_the_next_leader").await else {
        return;
    };
    let provider = Provider::start().await;
    let section = console_section(&db, &[("ops", "admin")]).replace(
        "issuer = \"http://127.0.0.1:9\"",
        &format!("issuer = \"{}\"", provider.served.url("")),
    );
    db.write_config(&Files {
        extra: &section,
        ..Files::default()
    });
    let (a, b) = two_paused(&db).await;
    let cfg = Config::load(&db.path("attenuo.toml")).unwrap();
    let console_of = |node: &Node| {
        spawn_router(attenuo_server::admin_ui::router(
            node.state.clone().unwrap(),
            &cfg,
        ))
    };
    let (on_a, on_b) = (console_of(&a).await.unwrap(), console_of(&b).await.unwrap());
    let browser = attenuo_tls::http_client_builder(attenuo_tls::Peer::Other)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let start = || async {
        let started = browser.get(on_a.url("/admin/ui/login")).send();
        let started = started.await.unwrap();
        assert_eq!(started.status(), StatusCode::SEE_OTHER);
        let location = started.headers()["location"].to_str().unwrap().to_owned();
        (location, cookie_set(&started, LOGIN_COOKIE))
    };
    let used = start().await;
    let done = back_from(&provider, &browser, on_a.url(""), &used.0, &used.1).await;
    assert_eq!(done.unwrap().status(), StatusCode::SEE_OTHER);
    let under_way = start().await;

    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(b.ready().await, Some(2));
    // The provider of this test takes a code any number of times.
    let again = back_from(&provider, &browser, on_b.url(""), &used.0, &used.1).await;
    let again = again.unwrap();
    assert_eq!(again.status(), StatusCode::BAD_REQUEST);
    let v: Value = again.json().await.unwrap();
    assert_eq!(code_of(&v), Some("console_login_state_invalid"), "{v}");
    let done = back_from(
        &provider,
        &browser,
        on_b.url(""),
        &under_way.0,
        &under_way.1,
    )
    .await;
    let done = done.unwrap();
    assert_eq!(done.status(), StatusCode::SEE_OTHER);
    assert!(!cookie_set(&done, SESSION_COOKIE).is_empty());
}

/// Console sign-in on the leader of a cluster: the sign-in, the session it makes, the use of
/// the session, a step-up, the logout and the maintenance pass each reach the store and the
/// audit log inside the scope they were admitted in, which the fence asks for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_leader_signs_an_operator_in_to_the_console() {
    let Some(db) = Db::new("a_leader_signs_an_operator_in_to_the_console").await else {
        return;
    };
    let provider = Provider::start().await;
    let section = console_section(&db, &[("ops", "admin")]).replace(
        "issuer = \"http://127.0.0.1:9\"",
        &format!("issuer = \"{}\"", provider.served.url("")),
    );
    db.write_config(&Files {
        extra: &section,
        ..Files::default()
    });
    let a = db.node("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let head = head_of(&a).await;
    let cfg = Config::load(&db.path("attenuo.toml")).unwrap();
    let console = spawn_router(attenuo_server::admin_ui::router(
        a.state.clone().unwrap(),
        &cfg,
    ))
    .await
    .unwrap();
    let browser = attenuo_tls::http_client_builder(attenuo_tls::Peer::Other)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let back = |location: String, login: String| {
        let (provider, browser, console) = (&provider, &browser, console.url(""));
        async move { back_from(provider, browser, console, &location, &login).await }
    };

    let started = browser
        .get(console.url("/admin/ui/login"))
        .send()
        .await
        .unwrap();
    assert_eq!(started.status(), StatusCode::SEE_OTHER);
    let signed_in = back(
        started.headers()["location"].to_str().unwrap().to_owned(),
        cookie_set(&started, LOGIN_COOKIE),
    )
    .await
    .unwrap();
    assert_eq!(signed_in.status(), StatusCode::SEE_OTHER);
    let session = format!(
        "{SESSION_COOKIE}={}",
        cookie_set(&signed_in, SESSION_COOKIE)
    );
    let whoami = || async {
        let r = browser
            .get(console.url("/admin/whoami"))
            .header("cookie", &session)
            .send()
            .await
            .unwrap();
        (r.status(), r.json::<Value>().await.unwrap())
    };
    let (status, who) = whoami().await;
    assert_eq!(status, StatusCode::OK, "{who}");
    assert_eq!(who["role"], "admin", "{who}");
    let post = |path: &str| {
        browser
            .post(console.url(path))
            .header("cookie", &session)
            .header("origin", "http://localhost:9")
            .header(CSRF_HEADER, who["csrf_token"].as_str().unwrap())
            .json(&json!({}))
            .send()
    };

    let started = post(STEP_UP_PATH).await.unwrap();
    assert_eq!(started.status(), StatusCode::OK);
    let login = cookie_set(&started, LOGIN_COOKIE);
    let v: Value = started.json().await.unwrap();
    let raised = back(v["authorization_url"].as_str().unwrap().to_owned(), login)
        .await
        .unwrap();
    assert_eq!(raised.status(), StatusCode::SEE_OTHER);

    // The marks of the sign-in and the step-up, when their time is over: a maintenance pass of
    // this term deletes them.
    db.admin
        .execute_batch("UPDATE console_used_sign_ins SET keep_until = 0")
        .unwrap();
    let state = a.state.clone().unwrap();
    let pass = attenuo_server::cluster::Scope::Term { term: 1, epoch: 1 };
    let pruned = attenuo_server::cluster::scoped(Some(pass), async {
        attenuo_server::prune_console_sessions(&state).await
    });
    assert_eq!(pruned.await, 2);

    let ended = post("/admin/ui/logout").await.unwrap();
    assert_eq!(ended.status(), StatusCode::OK);
    let (status, v) = whoami().await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{v}");
    let records = records_after(&a, head).await;
    let of = |tool: &str| {
        let of_tool = records.iter().filter(|(t, _, d)| t == tool && d == "allow");
        of_tool.count()
    };
    for tool in [
        "admin.console.login",
        "admin.console.step_up",
        "admin.console.logout",
    ] {
        assert_eq!(of(tool), 1, "{tool}: {records:?}");
    }
    drop(state);
}

/// A node with every listener that `attenuo-server` opens: the console and the identity
/// provider's, each at an address of its own.
struct Served {
    node: Node,
    console: String,
    scim: common::console_idp::Scim,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    run: Option<tokio::task::JoinHandle<()>>,
}

const SCIM_TOKEN: &str = "cluster-provider-credential";

impl Served {
    async fn start(db: &Db, name: &str) -> Self {
        let node = db.node(name).await;
        let mut cfg = Config::load(&db.path("attenuo.toml")).unwrap();
        let (console, scim) = (common::free_port(), common::free_port());
        cfg.admin_ui.listen = console;
        cfg.admin_ui.scim.as_mut().unwrap().listen = scim;
        let state = node.state.clone().unwrap();
        let app = attenuo_server::router(state.clone(), cfg.upstreams.clone(), &cfg);
        let main = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let run = tokio::spawn(async move {
            let stopped = async move {
                let _ = stopped.await;
            };
            attenuo_server::run(&cfg, state, app, main, stopped)
                .await
                .unwrap();
        });
        let served = Self {
            node,
            console: format!("http://{console}"),
            scim: common::console_idp::Scim {
                at: format!("http://{scim}"),
                token: SCIM_TOKEN.to_owned(),
            },
            stop: Some(stop),
            run: Some(run),
        };
        for addr in [console, scim] {
            let begun = Instant::now();
            while tokio::net::TcpStream::connect(addr).await.is_err() {
                assert!(begun.elapsed() < Duration::from_secs(10), "it listens");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
        served
    }

    /// Stop the node, as a shutdown does.
    async fn stop(mut self) {
        let _ = self.stop.take().unwrap().send(());
        self.run.take().unwrap().await.unwrap();
    }
}

/// `[admin_ui.scim]` on two nodes (ADR-0045): the provider's accounts and groups are in the
/// database, so a session that one node made ends on the other when the person leaves a group
/// there. A node that does not lead answers the provider with a 503.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_person_who_leaves_a_group_is_signed_out_on_the_next_leader() {
    use common::console_idp::{whoami, CAROL};
    let test = "a_person_who_leaves_a_group_is_signed_out_on_the_next_leader";
    let Some(db) = Db::new(test).await else {
        return;
    };
    let provider = Provider::start().await;
    let section = console_section(&db, &[("ops", "admin")]).replace(
        "issuer = \"http://127.0.0.1:9\"",
        &format!("issuer = \"{}\"", provider.served.url("")),
    );
    let scim = format!(
        "[admin_ui.scim]\nlisten = \"127.0.0.1:0\"\nname = \"test-idp\"\njoin_claim = \"sub\"\n\
         unknown_accounts = \"refuse\"\n\n\
         [[admin_ui.scim.tokens]]\ntoken_sha256 = \"{}\"\n",
        token_sha256_hex(SCIM_TOKEN)
    );
    db.write_config(&Files {
        extra: &format!("{section}{scim}"),
        ..Files::default()
    });
    let a = Served::start(&db, "a").await;
    assert!(eventually_serving(&a.node).await.is_some());
    let b = Served::start(&db, "b").await;

    let person = a.scim.person(CAROL).await;
    let group = a.scim.group("ops", &person).await;
    let session = provider.sign_in(&a.console).await.unwrap();
    let admin = (StatusCode::OK, Value::from("admin"));
    assert_eq!(whoami(&a.console, &session).await, admin);
    assert_eq!(b.scim.take_out(&group, &person).await, 503);
    assert_eq!(whoami(&a.console, &session).await, admin);

    a.stop().await;
    db.run_out();
    assert!(eventually_serving(&b.node).await.is_some());
    assert_eq!(whoami(&b.console, &session).await, admin);
    assert_eq!(b.scim.take_out(&group, &person).await, 204);
    let (status, _) = whoami(&b.console, &session).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let session = provider.sign_in(&b.console).await.unwrap();
    assert_eq!(whoami(&b.console, &session).await, admin);
    b.stop().await;
}

/// The sets whose drift gauge of `node` is 1, counted.
fn drift_gauges(node: &Node) -> usize {
    let counters = node.counters();
    let gauges = counters.digest_drift.iter();
    gauges
        .filter(|g| g.load(std::sync::atomic::Ordering::SeqCst) == 1)
        .count()
}

/// A node whose files cannot be read, or that a reload would refuse, would not take over: its
/// own report names every set as drift and its gauges are 1, as `GET /admin/cluster` says. With
/// no record of the digests in force there is nothing to differ from.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_whose_files_are_in_error_reports_every_set_as_drift() {
    let Some(db) = Db::new("a_node_whose_files_are_in_error_reports_every_set_as_drift").await
    else {
        return;
    };
    let a = db.node("a").await;
    let b = db.node("b").await;
    let shows = async |node: &Node, error: bool, drift: &[&str]| {
        attenuo_server::cluster_status::report_now(node.state.as_ref().unwrap())
            .await
            .unwrap();
        let v = cluster(node).await;
        let id = node.state().leadership.node_id();
        let rows = v["nodes"].as_array().unwrap();
        let row = rows.iter().find(|n| n["node_id"].as_str() == id).unwrap();
        for said in [&v, row] {
            assert_eq!(said["files"]["error"].is_string(), error, "{v}");
            assert_eq!(said["drift"], json!(drift), "{v}");
        }
        assert_eq!(drift_gauges(node), drift.len(), "{v}");
        v["in_force"]["verified"].clone()
    };
    let (config, policies) = (db.path("attenuo.toml"), db.path("policies.cedar"));
    let good = std::fs::read_to_string(&config).unwrap();
    let sets = attenuo_server::cluster_status::SETS;
    std::fs::write(&config, "not a config").unwrap();
    assert_eq!(shows(&b, true, &[]).await, Value::Null);
    std::fs::write(&config, &good).unwrap();
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));
    for node in [&a, &b] {
        assert_eq!(shows(node, false, &[]).await, true);
        // A file that a reload would refuse, then one that is gone.
        std::fs::write(&config, "not a config").unwrap();
        assert_eq!(shows(node, true, &sets).await, false);
        std::fs::write(&config, &good).unwrap();
        let text = std::fs::read_to_string(&policies).unwrap();
        std::fs::remove_file(&policies).unwrap();
        assert_eq!(shows(node, true, &sets).await, false);
        std::fs::write(&policies, text).unwrap();
        assert_eq!(shows(node, false, &[]).await, true);
    }
    // The digests in force cannot be read: what differs is not known, so the gauges stay.
    let rename = |from: &str, to: &str| {
        let sql = format!("ALTER TABLE {from} RENAME TO {to}");
        db.admin.execute_batch(&sql).unwrap();
    };
    std::fs::write(&config, "not a config").unwrap();
    assert_eq!(shows(&b, true, &sets).await, false);
    std::fs::write(&config, &good).unwrap();
    rename("cluster_in_force", "cluster_in_force_away");
    let state = b.state.as_ref().unwrap();
    attenuo_server::cluster_status::report_now(state)
        .await
        .unwrap();
    assert_eq!(drift_gauges(&b), sets.len());
    rename("cluster_in_force_away", "cluster_in_force");
    let v = cluster(&b).await;
    let id = b.state().leadership.node_id();
    let rows = v["nodes"].as_array().unwrap();
    let row = rows.iter().find(|n| n["node_id"].as_str() == id).unwrap();
    assert_eq!(row["files"]["error"], Value::Null, "{v}");
    assert_eq!(row["drift"], Value::Null, "{v}");
    assert_eq!(shows(&b, false, &[]).await, true);
}

/// With the key in Vault (`[issuer.vault]`) a node does not read its keys for a report: the
/// digests in force are checked with the keys in memory. The leader and a standby show them
/// verified and no drift. After the leader took a new version of the key, the standby, whose
/// memory has the old one, does not know whether they verify: null, and still only a set that
/// differs is drift. Another key in the config file is no drift either: `keys` is `unchecked`.
/// A record that no key signed is not null on the leader: it does not verify.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn with_the_key_in_vault_a_node_shows_no_drift_between_takeovers() {
    let Some(db) = Db::new("with_the_key_in_vault_a_node_shows_no_drift_between_takeovers").await
    else {
        return;
    };
    let vault = db.vault();
    let kid = |version| attenuo_token::Issuer::public_key_id(vault.public_key(version));
    let write = |version, pinned: &[u64]| db.write_vault_config(&vault, version, pinned);
    write(1, &[1]);
    let a = db.node("a").await;
    let b = db.node("b").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));
    assert_eq!(newest_in_force(&db).await.unwrap().kid, kid(1));
    // What the route says, and the node's own row and gauges say the same.
    let shows = async |node: &Node, name: &str, verified: Value, drift: Value| {
        attenuo_server::cluster_status::report_now(node.state.as_ref().unwrap())
            .await
            .unwrap();
        let v = cluster(node).await;
        assert_eq!(v["files"]["digests"]["keys"], "unchecked", "{v}");
        assert!(v["files"].get("unread").is_none(), "{v}");
        assert_eq!(v["in_force"]["verified"], verified, "{name}: {v}");
        assert_eq!(v["drift"], drift, "{name}: {v}");
        let rows = v["nodes"].as_array().unwrap();
        let id = node.state().leadership.node_id();
        let row = rows.iter().find(|n| n["node_id"].as_str() == id).unwrap();
        assert_eq!(row["drift"], drift, "{name}: {v}");
        let drift = drift.as_array().unwrap().len();
        assert_eq!(drift_gauges(node), drift, "{name}");
    };
    shows(&a, "a", json!(true), json!([])).await;
    shows(&b, "b", json!(true), json!([])).await;

    for _ in 0..3 {
        a.mint_root().await;
    }
    // The old version has signed a checkpoint (the signer runs behind the appends).
    let deadline = Instant::now() + Duration::from_secs(30);
    while signed_by(&a, &kid(1)).await.is_empty() {
        assert!(Instant::now() < deadline, "no checkpoint was signed");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // A new version of the key, taken by the leader.
    assert_eq!(vault.rotate_key(), 2);
    write(2, &[1, 2]);
    let (status, v) = reload(&a, "/admin/keys/reload", &json!({})).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let (status, v) = reload(&a, "/admin/policies/reload", &json!({})).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(newest_in_force(&db).await.unwrap().kid, kid(2));
    shows(&a, "a", json!(true), json!([])).await;
    shows(&b, "b", Value::Null, json!([])).await;
    // A set that differs is still named.
    let policies = std::fs::read_to_string(db.path("policies.cedar")).unwrap();
    std::fs::write(db.path("policies.cedar"), format!("{policies}\n// more\n")).unwrap();
    shows(&a, "a", json!(true), json!(["policies"])).await;
    shows(&b, "b", Value::Null, json!(["policies"])).await;
    std::fs::write(db.path("policies.cedar"), policies).unwrap();

    // The leader drops the old version, and signs its ceiling with the new one: the standby
    // does not know whether that one verifies either.
    write(2, &[2]);
    let flags = json!({"allow_drop_current": true, "allow_drop_audit_key": true});
    let (status, v) = reload(&a, "/admin/keys/reload", &flags).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let ceiling = async |node: &Node, of: &str| {
        let v = cluster(node).await;
        let ceilings = v["key_ceilings"].as_array().unwrap();
        let ceiling = ceilings.iter().find(|c| c["kid"] == of);
        ceiling.unwrap_or_else(|| panic!("{v}"))["verified"].clone()
    };
    assert_eq!(ceiling(&a, &kid(1)).await, true);
    assert_eq!(ceiling(&b, &kid(1)).await, Value::Null);

    // The takeover reads the keys from Vault, and serves.
    let stalled = a.stall();
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    // It leads, but its takeover is not done: it still has the keys of a standby.
    shows(&b, "b", Value::Null, json!([])).await;
    assert_eq!(b.ready().await, Some(2));
    shows(&b, "b", json!(true), json!([])).await;
    assert_eq!(ceiling(&b, &kid(1)).await, true);
    drop(stalled);
    while a.tick().await != Role::Standby {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    shows(&a, "a", json!(true), json!([])).await;

    // A record and a ceiling that no key signed: on the leader, whose memory has the keys in
    // force, they do not verify, and every set is drift. The standby does not know.
    let row = newest_in_force(&db).await.unwrap();
    let planted = attenuo_token::Issuer::public_key_id([7; 32]);
    db.admin
        .execute_batch(&format!(
            "INSERT INTO cluster_in_force (epoch, seq, node_id, digests, kid, signature, \
             recorded_at) VALUES ({}, {}, '{}', '{}', '{}', 'AAAA', now()); \
             INSERT INTO audit_key_ceilings (kid, signer_kid, public_key, ceiling, signature, \
             recorded_at) VALUES ('{planted}', '{}', '\\x{}', 1, 'AAAA', now())",
            row.epoch,
            row.seq + 1,
            row.node_id,
            row.digests,
            row.kid,
            row.kid,
            hex::encode([7; 32]),
        ))
        .unwrap();
    let all = json!(attenuo_server::cluster_status::SETS);
    shows(&b, "b", json!(false), all).await;
    assert_eq!(ceiling(&b, &planted).await, false);
    assert_eq!(ceiling(&b, &kid(1)).await, true);
    shows(&a, "a", Value::Null, json!([])).await;
    assert_eq!(ceiling(&a, &planted).await, Value::Null);
}

/// A config file that names an HSM (`[issuer.pkcs11]`): a report does not ask it for the key, so
/// it says of the keys what it says with Vault, and not what it says of a key file. No module is
/// loaded, so this needs neither an HSM nor a build with the feature `pkcs11`. The digests in
/// force are checked with the keys in memory: verified, and no drift, on the leader and on a
/// standby. After the leader took another key the standby does not know: null, and only a set
/// that differs is drift. There is no value that accepts files of which one was not read. A
/// file that names a key file too is one that a takeover would refuse. A node that cannot use
/// the HSM does not serve when it takes the lead.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn with_the_key_in_an_hsm_a_report_does_not_ask_for_it() {
    let Some(db) = Db::new("with_the_key_in_an_hsm_a_report_does_not_ask_for_it").await else {
        return;
    };
    let path = db.path("attenuo.toml");
    let section = format!(
        "[issuer.pkcs11]\nmodule_path = \"/nowhere/hsm.so\"\nmodule_sha256 = \"{}\"\n\
         slot_label = \"attenuo\"\nkey_label = \"issuer\"\nmechanism = \"eddsa\"\n\
         token_signing = \"direct\"\npin_path = \"/nowhere/pin\"\nexpected_kids = []\n\n",
        "0".repeat(64)
    );
    // The file names the HSM in place of the key file, or beside it.
    let write_hsm = |files: &Files, beside: bool| {
        db.write_config(files);
        let text = std::fs::read_to_string(&path).unwrap();
        let start = text.find("private_key_pem_path").unwrap();
        let end = start + text[start..].find('\n').unwrap() + 1;
        let audit = text.find("[audit]").unwrap();
        let file = if beside { &text[start..end] } else { "" };
        let (before, between, after) = (&text[..start], &text[end..audit], &text[audit..]);
        std::fs::write(&path, format!("{before}{file}{between}{section}{after}")).unwrap();
    };
    let a = db.node("a").await;
    let b = db.node("b").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));

    // What the route says, and the node's own row and gauges say the same.
    let shows = async |node: &Node, verified: Value, drift: Value| {
        let state = node.state.as_ref().unwrap();
        attenuo_server::cluster_status::report_now(state)
            .await
            .unwrap();
        let v = cluster(node).await;
        assert_eq!(v["in_force"]["verified"], verified, "{v}");
        assert_eq!(v["in_force"]["accept_value"], Value::Null, "{v}");
        assert_eq!(v["drift"], drift, "{v}");
        let rows = v["nodes"].as_array().unwrap();
        let id = node.state().leadership.node_id();
        let row = rows.iter().find(|n| n["node_id"].as_str() == id).unwrap();
        assert_eq!(row["drift"], drift, "{v}");
        assert_eq!(drift_gauges(node), drift.as_array().unwrap().len());
        v["files"].clone()
    };
    write_hsm(&Files::default(), false);
    for node in [&a, &b] {
        let files = shows(node, json!(true), json!([])).await;
        assert_eq!(files["digests"]["keys"], "unchecked", "{files}");
        assert!(files.get("unread").is_none(), "{files}");
    }
    // Two sources of the key.
    let all = json!(attenuo_server::cluster_status::SETS);
    write_hsm(&Files::default(), true);
    for node in [&a, &b] {
        let files = shows(node, json!(false), all.clone()).await;
        let error = files["error"].as_str().unwrap();
        assert!(error.contains("[issuer.pkcs11]"), "{error}");
    }

    // The leader takes another key, whose record the standby cannot check.
    let next = Files {
        signing: "k2.pem",
        previous: &["k1.pem"],
        ..Files::default()
    };
    db.write_config(&next);
    let (status, v) = reload(&a, "/admin/keys/reload", &json!({})).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let (status, v) = reload(&a, "/admin/policies/reload", &json!({})).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    write_hsm(&next, false);
    shows(&a, json!(true), json!([])).await;
    shows(&b, Value::Null, json!([])).await;
    let policies = std::fs::read_to_string(db.path("policies.cedar")).unwrap();
    std::fs::write(db.path("policies.cedar"), format!("{policies}\n// more\n")).unwrap();
    shows(&a, json!(true), json!(["policies"])).await;
    shows(&b, Value::Null, json!(["policies"])).await;
    std::fs::write(db.path("policies.cedar"), policies).unwrap();

    // The takeover asks for the key, and there is no module.
    let stalled = a.stall();
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(b.ready().await, None, "served without the key");
    let failed = &b.counters().takeover_reloads[1];
    assert_eq!(failed.load(std::sync::atomic::Ordering::Relaxed), 1);
    drop(stalled);
}

/// Finding C of the outside audit: the console's role mappings (`[[admin_ui.oidc.roles]]`) are
/// a set of the cluster's digests, `console_roles`. A node whose mappings differ from the ones
/// in force shows the drift in `GET /admin/cluster` and in its gauge; the leader's operators
/// reload records the new mappings in force; and a standby whose file still has older
/// mappings does not take over with them: its takeover is refused (`cluster_digest_mismatch`,
/// counted under `console_roles`) until its file has the leader's mappings. The refused
/// takeover puts back the mappings the standby had in memory, not the ones in its file.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_standby_with_older_console_roles_does_not_take_over() {
    let Some(db) = Db::new("a_standby_with_older_console_roles_does_not_take_over").await else {
        return;
    };
    let older = console_section(&db, &[("ops", "admin"), ("staff", "viewer")]);
    let newer = console_section(&db, &[("ops", "admin")]);
    db.write_config(&Files {
        extra: &older,
        ..Files::default()
    });
    let a = db.node("a").await;
    let b = db.node("b").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));
    let in_force = |row: &attenuo_audit::InForceRecord| -> Value {
        serde_json::from_str::<Value>(&row.digests).unwrap()["console_roles"].clone()
    };
    let first = in_force(&newest_in_force(&db).await.unwrap());
    assert!(first.is_string(), "{first}");
    assert_eq!(cluster(&b).await["drift"], json!([]));

    // The leader narrows the mappings: the standby's file has them too, so no drift.
    db.write_config(&Files {
        extra: &newer,
        ..Files::default()
    });
    let v = cluster(&b).await;
    assert_eq!(v["drift"], json!(["console_roles"]), "{v}");
    let (status, v) = reload(&a, "/admin/operators/reload", &json!({})).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["console_roles"], "changed", "{v}");
    let second = in_force(&newest_in_force(&db).await.unwrap());
    assert_ne!(second, first);
    assert_eq!(cluster(&b).await["drift"], json!([]));

    // The standby's file gets mappings of its own (a node not updated, then edited): neither
    // the ones in its memory (the older two) nor the ones in force. Drift, and no takeover
    // with them.
    let third = console_section(
        &db,
        &[("ops", "admin"), ("staff", "viewer"), ("qa", "viewer")],
    );
    db.write_config(&Files {
        extra: &third,
        ..Files::default()
    });
    let v = cluster(&b).await;
    assert_eq!(v["drift"], json!(["console_roles"]), "{v}");
    attenuo_server::cluster_status::report_now(b.state.as_ref().unwrap())
        .await
        .unwrap();
    let set = attenuo_server::cluster_status::drift_set("console_roles").unwrap();
    let counter =
        |c: &[std::sync::atomic::AtomicU64]| c[set].load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(counter(&b.counters().digest_drift), 1);
    let stalled = a.stall();
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(
        b.ready().await,
        None,
        "a standby with older mappings served"
    );
    assert_eq!(counter(&b.counters().takeover_digest_mismatches), 1);
    assert_eq!(
        b.state().console_oidc().unwrap().roles().len(),
        2,
        "the refused takeover puts back the mappings the standby had in memory, not its file's"
    );
    // The leader's mappings reach its file: it takes over with them.
    db.write_config(&Files {
        extra: &newer,
        ..Files::default()
    });
    assert!(eventually_serving(&b).await.is_some());
    drop(stalled);
    assert_eq!(b.state().console_oidc().unwrap().roles().len(), 1);
    assert_eq!(in_force(&newest_in_force(&db).await.unwrap()), second);
}

/// The `console_roles` digest of a node's files takes the mappings from the file and every other
/// sign-in setting from memory, as the takeover does: those settings are read only at start.
/// A file without `[admin_ui.oidc]` keeps the digest in memory (turning sign-in off takes a
/// restart), both in what `GET /admin/cluster` compares and in what the leader's operators
/// reload records in force; and a file whose `tenant_claims` differ from the ones the node
/// started with shows no drift.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn console_settings_are_compared_as_they_are_in_memory() {
    let Some(db) = Db::new("console_settings_are_compared_as_they_are_in_memory").await else {
        return;
    };
    let roles = [("ops", "admin"), ("staff", "viewer")];
    let started = console_section_with(&db, &roles, "tenant_claims = [\"team\"]\n");
    db.write_config(&Files {
        extra: &started,
        ..Files::default()
    });
    let a = db.node("a").await;
    let b = db.node("b").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));
    let in_force = |row: &attenuo_audit::InForceRecord| -> Value {
        serde_json::from_str::<Value>(&row.digests).unwrap()["console_roles"].clone()
    };
    let first_row = newest_in_force(&db).await.unwrap();
    let first = in_force(&first_row);
    assert!(first.is_string(), "{first}");
    assert_eq!(cluster(&b).await["drift"], json!([]));

    // Other `tenant_claims` in the file, the same mappings: read at start only, so no drift.
    let other_claims = console_section_with(&db, &roles, "tenant_claims = [\"dept\"]\n");
    db.write_config(&Files {
        extra: &other_claims,
        ..Files::default()
    });
    let v = cluster(&b).await;
    assert_eq!(v["drift"], json!([]), "{v}");

    // No `[admin_ui.oidc]` at all: the mappings in memory stay, so no drift either.
    db.write_config(&Files::default());
    let v = cluster(&b).await;
    assert_eq!(v["drift"], json!([]), "{v}");
    // The leader's operators reload keeps the digest in force.
    let (status, v) = reload(&a, "/admin/operators/reload", &json!({})).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["console_roles"], "restart_needed", "{v}");
    let row = newest_in_force(&db).await.unwrap();
    assert!(
        (row.epoch, row.seq) > (first_row.epoch, first_row.seq),
        "the reload recorded no digests in force"
    );
    assert_eq!(in_force(&row), first);
    assert_eq!(a.state().console_oidc().unwrap().roles().len(), 2);
    assert_eq!(cluster(&b).await["drift"], json!([]));
}

/// Files changed on purpose while no leader ran (an operator edited the policy with every
/// node down): the takeover is refused until an operator accepts these very files by their
/// combined digest; a digest of other files is not enough. The accepted takeover's promotion
/// record is written as a widening change, not with the slack, the files become the digests
/// in force, and the acceptance is used up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_operator_accepts_files_changed_while_no_leader_ran() {
    let Some(db) = Db::new("an_operator_accepts_files_changed_while_no_leader_ran").await else {
        return;
    };
    let a = db.node("a").await;
    let b = db.node("b").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));
    let head = head_of(&a).await;
    let _stalled = a.stall();
    db.run_out();
    db.write_policy("forbid(principal, action, resource);");
    let in_force = newest_in_force(&db).await.unwrap();
    b.state()
        .leadership
        .accept_cluster_digests(&format!(
            "{}@{}.{}",
            "0".repeat(64),
            in_force.epoch,
            in_force.seq
        ))
        .unwrap();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(
        b.ready().await,
        None,
        "served with a digest of other files accepted"
    );
    // The refusal leaves the exact value to pass in `GET /admin/cluster`.
    let shown = cluster(&b).await["in_force"]["accept_value"].clone();
    let value = accept_files(&b).await;
    assert_eq!(shown, json!(value));
    assert_eq!(cluster(&b).await["accepted_digests"], json!(value));
    let epoch = eventually_serving(&b).await.expect("served once accepted");
    let records = records_after(&b, head).await;
    let allow = records
        .iter()
        .position(|r| r.0 == PROMOTE && r.2 == "allow")
        .unwrap_or_else(|| panic!("{records:#?}"));
    assert_eq!(records[allow].1, "admin_action", "{records:#?}");
    let row = newest_in_force(&db).await.unwrap();
    assert_eq!(row.epoch, epoch);
    let v = cluster(&b).await;
    assert_eq!(v["accepted_digests"], Value::Null, "{v}");
    let combined = value.split('@').next().unwrap();
    assert_eq!(v["files"]["combined"], json!(combined), "{v}");
    assert_eq!(v["drift"], json!([]), "{v}");

    // The acceptance is spent for good: the takeover wrote a newer record. The leader then
    // reloads other files (another record), and the accepted files come back on disk while
    // no leader runs: the same value given again (a restart with the same flag) lets no
    // takeover through, though the files' combined digest is the one it names.
    db.write_policy("permit(principal, action, resource);");
    let (status, v) = b
        .send("POST", "/admin/policies/reload", ADMIN, &[], &json!({}))
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    db.write_policy("forbid(principal, action, resource);");
    let _stalled_b = b.stall();
    db.run_out();
    let c = db.node("c").await;
    c.state().leadership.accept_cluster_digests(&value).unwrap();
    let v = cluster(&c).await;
    assert_eq!(v["files"]["combined"], json!(combined), "{v}");
    assert_eq!(c.tick().await, Role::Leader { epoch: epoch + 1 });
    assert_eq!(c.ready().await, None, "a spent acceptance was used again");
    let v = cluster(&c).await;
    let row = newest_in_force(&db).await.unwrap();
    assert_eq!(
        v["in_force"]["accept_value"],
        json!(format!("{combined}@{}.{}", row.epoch, row.seq)),
        "{v}"
    );
    assert_ne!(v["in_force"]["accept_value"], json!(value), "{v}");
}

/// A record of the digests in force that does not verify under a key the node's file lists
/// (planted with the runtime role's grant) refuses the takeover, as a drift would.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_planted_record_of_the_digests_in_force_refuses_the_takeover() {
    let Some(db) = Db::new("a_planted_record_of_the_digests_in_force_refuses_the_takeover").await
    else {
        return;
    };
    let a = db.node("a").await;
    let b = db.node("b").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));
    let row = newest_in_force(&db).await.unwrap();
    // The same digests, a newer seq, a signature that is not one.
    db.admin
        .execute_batch(&format!(
            "INSERT INTO cluster_in_force (epoch, seq, node_id, digests, kid, signature, \
             recorded_at) VALUES (1, 2, '{}', '{}', '{}', 'AAAA', now())",
            row.node_id, row.digests, row.kid
        ))
        .unwrap();
    assert_eq!(cluster(&b).await["in_force"]["verified"], json!(false));
    let _stalled = a.stall();
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(
        b.ready().await,
        None,
        "served on a record that does not verify"
    );
    assert_eq!(
        b.counters().takeover_digest_mismatches[0].load(std::sync::atomic::Ordering::SeqCst),
        1
    );
}

/// A takeover that cannot write its promotion record does not serve: it steps down and waits,
/// as for a refused reload, and writes nothing of the new term: no record of the digests in
/// force, no reload record, no other record. Once the record can be written
/// it takes over, with the promotion record first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_that_cannot_write_its_promotion_record_does_not_serve() {
    let Some(db) =
        Db::new("a_takeover_that_cannot_write_its_promotion_record_does_not_serve").await
    else {
        return;
    };
    let (a, b) = two_paused(&db).await;
    let head = head_of(&a).await;
    // The owner refuses every allowed promotion record (a signer or a database that fails at
    // just that moment).
    db.admin
        .execute_batch(
            "CREATE FUNCTION test_refuse_promote() RETURNS trigger LANGUAGE plpgsql AS $$ \
             BEGIN RAISE EXCEPTION 'test: no promotion record'; END $$; \
             CREATE TRIGGER test_refuse_promote BEFORE INSERT ON audit FOR EACH ROW \
             WHEN (NEW.tool = 'cluster.promote' AND NEW.decision = 'allow') \
             EXECUTE FUNCTION test_refuse_promote();",
        )
        .unwrap();
    drop(a);
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(b.ready().await, None, "served with no promotion record");
    assert_eq!(takeover_count(&b, false), 1);
    assert!(b.state().leadership.backing_off());
    assert!(eventually(|| b.state().leadership.state().role == Role::Standby).await);
    assert_eq!(
        newest_in_force(&db).await.map(|r| r.epoch),
        Some(1),
        "the failed takeover recorded digests in force"
    );
    // Nor any reload record, nor anything else of it (the node does not serve, so the log
    // is read in the database).
    let mut after = 0;
    db.admin
        .with_raw_tx(|tx| {
            after = tx.value_i64(&format!(
                "SELECT count(*) FROM audit WHERE seq > {head} AND epoch = 2"
            ))?;
            Ok(())
        })
        .unwrap();
    assert_eq!(after, 0, "the failed promotion left records of its term");
    db.admin
        .execute_batch(
            "DROP TRIGGER test_refuse_promote ON audit; DROP FUNCTION test_refuse_promote();",
        )
        .unwrap();
    b.state().leadership.pause_ticks(false);
    let epoch = eventually_serving(&b)
        .await
        .expect("b serves after the wait");
    let records = records_after(&b, head).await;
    let first = records
        .iter()
        .position(|r| r.0 == PROMOTE && r.2 == "allow")
        .unwrap_or_else(|| panic!("{records:#?}"));
    assert_eq!(records[first].1, NO_DRIFT, "{records:#?}");
    // Nothing of the term that failed was written before it.
    assert!(
        records[..first].iter().all(|r| r.0 != "admin.keys.reload"),
        "{records:#?}"
    );
    assert_eq!(newest_in_force(&db).await.map(|r| r.epoch), Some(epoch));
}

/// The checkpoints `node` lists as signed by `kid`, by seq.
async fn signed_by(node: &Node, kid: &str) -> Vec<u64> {
    checkpoint_kids(node)
        .await
        .into_iter()
        .filter(|(_, k)| k == kid)
        .map(|(s, _)| s)
        .collect()
}

/// The rows of `audit`, each with a record id (in `record_id` and in its record) that ends in
/// `n` in place of its last twelve digits: a copy of a row the store wrote must not keep its
/// record id, which is in the chain once (schema 21).
fn rows_with_record_id_of(n: u64) -> String {
    format!(
        "SELECT c.seq, i.id AS record_id, c.at, c.decision, c.reason, c.originating_subject, \
         c.agents, c.chain_depth, c.chain_digest, c.leases, c.server, c.tool, \
         c.arguments_digest, c.session_id, c.policy_ids, \
         pg_catalog.replace(c.record_json, c.record_id, i.id) AS record_json, c.kind, \
         c.chain_id, c.epoch FROM audit c, LATERAL (SELECT pg_catalog.left(c.record_id, 24) \
         || pg_catalog.lpad(pg_catalog.to_hex({n}::bigint), 12, '0') AS id) i"
    )
}

/// Plant, with `key`, a copy of the head row at h + 1 and a checkpoint of it: what the holder
/// of a dropped key and a database credential can add after the drop.
fn plant_checkpoint_above_head(db: &Db, key: &attenuo_token::DetachedSigner) -> u64 {
    let mut seq = 0;
    db.admin
        .with_raw_tx(|tx| {
            let h =
                u64::try_from(tx.value_i64("SELECT seq FROM audit_head WHERE id = 1")?).unwrap();
            let head = tx.value_text(&format!("SELECT entry_hash FROM audit WHERE seq = {h}"))?;
            let h1 = tx.value_text(&format!(
                "SELECT audit_entry_hash({}, '{head}', (SELECT record_json FROM ({}) a WHERE \
                 seq = {h}))",
                h + 1,
                rows_with_record_id_of(h + 1)
            ))?;
            let cp =
                attenuo_audit::Checkpoint::sign(key, h + 1, &h1, time::OffsetDateTime::now_utc())
                    .unwrap();
            seq = h + 1;
            tx.batch(&format!(
                "INSERT INTO audit (seq, prev_hash, entry_hash, record_id, at, decision, reason, \
                 originating_subject, agents, chain_depth, chain_digest, leases, server, tool, \
                 arguments_digest, session_id, policy_ids, record_json, kind, chain_id, epoch) \
                 SELECT {seq}, '{head}', '{h1}', a.record_id, a.at, a.decision, a.reason, \
                 a.originating_subject, a.agents, a.chain_depth, a.chain_digest, a.leases, \
                 a.server, a.tool, a.arguments_digest, a.session_id, a.policy_ids, \
                 a.record_json, a.kind, a.chain_id, a.epoch FROM ({}) a WHERE a.seq = {h}; \
                 UPDATE audit_head SET seq = {seq}, entry_hash = '{h1}' WHERE id = 1; \
                 INSERT INTO checkpoints (seq, head_hash, at, kid, signature) VALUES \
                 ({seq}, '{}', '{}', '{}', '{}')",
                rows_with_record_id_of(seq),
                cp.head_hash,
                cp.at,
                cp.kid,
                cp.signature
            ))
        })
        .unwrap();
    seq
}

fn signer_of(db: &Db, file: &str) -> attenuo_token::DetachedSigner {
    let pem = std::fs::read_to_string(db.path(file)).unwrap();
    attenuo_token::Issuer::from_pem(
        attenuo_token::IssuerConfig {
            issuer: "https://attenuo.example".into(),
            audience: "attenuo-test".into(),
            max_depth: 4,
            default_ttl: time::Duration::minutes(5),
        },
        &pem,
    )
    .unwrap()
    .detached_signer()
}

/// The leader drops k1, which signed checkpoints, with a keys reload: it stores k1's ceiling
/// (signed with k2). Then k1's holder plants a checkpoint above it. A node started after the
/// drop (as after a restart: its file never listed k1) takes over: it trusts k1 for the
/// checkpoints up to the stored ceiling and lists none above it. With `plant`, a row for k1
/// under the leader's new key was planted before the drop: it does not verify, so the keys
/// reload is refused (`key_ceiling_unrecorded`) until the operator deletes the row; then it
/// goes as without one.
async fn dropped_key_after_failover(test: &str, plant: bool) {
    let Some(db) = Db::new(test).await else {
        return;
    };
    checkpoint_every(&db, 2);
    let a = db.node("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    for _ in 0..3 {
        a.mint_root().await;
    }
    let (k1, k2) = (kid_of(&db, "k1.pem"), kid_of(&db, "k2.pem"));
    let by_k1 = signed_by(&a, &k1).await;
    assert!(!by_k1.is_empty(), "k1 signed checkpoints");
    if plant {
        let pk = signer_of(&db, "k1.pem").public_key();
        db.admin
            .execute_batch(&format!(
                "INSERT INTO audit_key_ceilings (kid, signer_kid, public_key, ceiling, \
                 signature, recorded_at) VALUES ('{k1}', '{k2}', '\\x{}', 1, 'AAAA', now())",
                hex::encode(pk)
            ))
            .unwrap();
    }
    db.write_config(&Files {
        signing: "k2.pem",
        previous: &[],
        ..Files::default()
    });
    checkpoint_every(&db, 2);
    let drop_k1 = json!({"allow_drop_current": true, "allow_drop_audit_key": true});
    if plant {
        // A planted row for the same key and signing key does not verify: the reload is
        // refused, and goes through once the operator deleted the row.
        let (status, v) = reload(&a, "/admin/keys/reload", &drop_k1).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{v}");
        assert!(v.to_string().contains("key_ceiling_unrecorded"), "{v}");
        db.admin
            .execute_batch(&format!(
                "BEGIN; SET LOCAL session_replication_role = replica; \
                 DELETE FROM audit_key_ceilings WHERE kid = '{k1}' AND signer_kid = '{k2}'; \
                 COMMIT"
            ))
            .unwrap();
    }
    let (status, v) = reload(&a, "/admin/keys/reload", &drop_k1).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let ceiling = a
        .state()
        .unscoped_audit()
        .checkpoint_trust()
        .ceiling(&k1)
        .expect("the leader keeps k1 under a ceiling");
    // Read again now that k1 signs nothing more: the signer runs behind the appends, so k1
    // may have signed a checkpoint after the first read and before the reload.
    let by_k1 = signed_by(&a, &k1).await;
    let conflicts = a
        .counters()
        .key_ceiling_conflicts
        .load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(conflicts, 0);
    let v = cluster(&a).await;
    let rows: Vec<&Value> = v["key_ceilings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["kid"] == json!(k1))
        .collect();
    assert_eq!(rows.len(), 1, "{v}");
    assert_eq!(rows[0]["verified"], json!(true), "{v}");
    assert_eq!(rows[0]["ceiling"], json!(ceiling), "{v}");
    a.mint_root().await;
    let planted = plant_checkpoint_above_head(&db, &signer_of(&db, "k1.pem"));
    assert!(planted > ceiling);
    // A node started now, from the file without k1.
    let c = db.node("c").await;
    assert!(!c
        .state()
        .unscoped_audit()
        .checkpoint_trust()
        .kids()
        .any(|k| k == k1));
    let _stalled = a.stall();
    db.run_out();
    assert_eq!(c.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(eventually_serving(&c).await, Some(2));
    let trust = c.state().unscoped_audit().checkpoint_trust();
    let listed = signed_by(&c, &k1).await;
    assert_eq!(trust.ceiling(&k1), Some(ceiling));
    let expected: Vec<u64> = by_k1.iter().copied().filter(|s| *s <= ceiling).collect();
    assert_eq!(listed, expected, "history up to the ceiling, nothing after");
    assert!(!listed.contains(&planted));
    assert!(trust.kids().any(|k| k == k2));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_node_trusts_a_dropped_key_up_to_its_stored_ceiling_only() {
    dropped_key_after_failover(
        "a_new_node_trusts_a_dropped_key_up_to_its_stored_ceiling_only",
        false,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_planted_key_ceiling_refuses_the_keys_reload_until_it_is_deleted() {
    dropped_key_after_failover(
        "a_planted_key_ceiling_refuses_the_keys_reload_until_it_is_deleted",
        true,
    )
    .await;
}

/// A node whose clock is further from the database's than the bound (2 s) does not take the
/// lease over, counts it and shows it in `GET /admin/cluster`; with its clock right it does.
/// A leader whose clock goes off keeps leading and serving (the lease runs on the database's
/// clock), and shows the gap too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_whose_clock_is_off_does_not_take_over() {
    let Some(db) = Db::new("a_node_whose_clock_is_off_does_not_take_over").await else {
        return;
    };
    let (a, b) = two_paused(&db).await;
    let a_state = a.state.clone().unwrap();
    tokio::task::spawn_blocking(move || {
        a_state
            .leadership
            .with_lease_for_tests(|l| l.set_clock_offset_for_tests(Duration::from_secs(10), false))
    })
    .await
    .unwrap();
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let v = cluster(&a).await;
    assert_eq!(v["clock"]["over_bound"], json!(true), "{v}");
    assert!(v["clock"]["skew_seconds"].as_f64().unwrap() > 9.0, "{v}");
    assert_eq!(v["clock"]["max_seconds"], json!(2.0), "{v}");
    let b_state = b.state.clone().unwrap();
    tokio::task::spawn_blocking(move || {
        b_state
            .leadership
            .with_lease_for_tests(|l| l.set_clock_offset_for_tests(Duration::from_secs(10), true))
    })
    .await
    .unwrap();
    let _stalled = a.stall();
    db.run_out();
    assert!(matches!(b.tick().await, Role::Standby));
    assert_eq!(
        b.counters()
            .takeover_skew_refusals
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    let v = cluster(&b).await;
    assert_eq!(v["clock"]["over_bound"], json!(true), "{v}");
    assert!(v["clock"]["skew_seconds"].as_f64().unwrap() < -9.0, "{v}");
    let b_state = b.state.clone().unwrap();
    tokio::task::spawn_blocking(move || {
        b_state
            .leadership
            .with_lease_for_tests(|l| l.set_clock_offset_for_tests(Duration::ZERO, true))
    })
    .await
    .unwrap();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(eventually_serving(&b).await, Some(2));
    assert_eq!(cluster(&b).await["clock"]["over_bound"], json!(false));
}

/// A receiver of the server's own deliveries (notices, checkpoints, export batches): it
/// answers 503 while `failing`, 200 after, and keeps the bodies it accepted, in order.
#[derive(Default)]
struct Hook {
    failing: std::sync::atomic::AtomicBool,
    seen: std::sync::atomic::AtomicUsize,
    got: std::sync::Mutex<Vec<axum::body::Bytes>>,
    /// What `GET` answers in place of the newest checkpoint accepted ([`Hook::plant`]).
    planted: std::sync::Mutex<Option<Vec<u8>>>,
}

impl Hook {
    /// A receiver that refuses everything until [`accept`](Self::accept), and its URL.
    async fn start() -> (Arc<Self>, Spawned, String) {
        use std::sync::atomic::Ordering;
        async fn receive(
            axum::extract::State(h): axum::extract::State<Arc<Hook>>,
            body: axum::body::Bytes,
        ) -> axum::http::StatusCode {
            h.seen.fetch_add(1, Ordering::SeqCst);
            if h.failing.load(Ordering::SeqCst) {
                return axum::http::StatusCode::SERVICE_UNAVAILABLE;
            }
            h.got.lock().unwrap().push(body);
            axum::http::StatusCode::OK
        }
        // `reference_url`: the newest checkpoint taken, as the sink posted it; 404 for none.
        // With `tenant=<t>`, the newest of that tenant's chain (plan PR 5, part 5c).
        async fn newest(
            axum::extract::State(h): axum::extract::State<Arc<Hook>>,
            axum::extract::Query(q): axum::extract::Query<
                std::collections::HashMap<String, String>,
            >,
        ) -> axum::response::Response {
            use axum::response::IntoResponse;
            let tenant = q.get("tenant").cloned();
            let planted = h.planted.lock().unwrap().clone();
            if let Some(body) = planted.filter(|_| tenant.is_none()) {
                return body.into_response();
            }
            let got = h.got.lock().unwrap().clone();
            let newest = got
                .iter()
                .flat_map(|b| {
                    std::str::from_utf8(b)
                        .unwrap()
                        .lines()
                        .map(str::to_owned)
                        .collect::<Vec<_>>()
                })
                .filter_map(|l| {
                    let v: Value = serde_json::from_str(&l).ok()?;
                    let of = v["checkpoint"]["tenant"].as_str().map(str::to_owned);
                    (of == tenant).then_some(())?;
                    Some((v["checkpoint"]["seq"].as_u64()?, l))
                })
                .max_by_key(|(seq, _)| *seq);
            match newest {
                Some((_, line)) => line.into_response(),
                None => axum::http::StatusCode::NOT_FOUND.into_response(),
            }
        }
        let hook = Arc::new(Self::default());
        hook.failing.store(true, Ordering::SeqCst);
        let app = axum::Router::new()
            .route("/hook", axum::routing::post(receive).get(newest))
            .with_state(hook.clone());
        let spawned = spawn_router(app).await.unwrap();
        let url = spawned.url("/hook");
        (hook, spawned, url)
    }

    fn accept(&self) {
        self.failing
            .store(false, std::sync::atomic::Ordering::SeqCst);
    }

    /// Answer `GET` with `shipped` from now on, as a sink that holds a checkpoint the
    /// database lost.
    fn plant(&self, shipped: &attenuo_audit::ShippedCheckpoint) {
        *self.planted.lock().unwrap() = Some(shipped.to_canonical_json());
    }

    /// Requests that arrived, accepted or not.
    fn seen(&self) -> usize {
        self.seen.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The accepted bodies, as JSON (one value per line of each body).
    fn accepted(&self) -> Vec<Vec<Value>> {
        self.got
            .lock()
            .unwrap()
            .iter()
            .map(|b| {
                std::str::from_utf8(b)
                    .unwrap()
                    .lines()
                    .filter(|l| !l.trim().is_empty())
                    .map(|l| serde_json::from_str(l).unwrap())
                    .collect()
            })
            .collect()
    }
}

/// The sum of every sample of the counter or gauge `name` (labels or not) on `node`.
fn metric(node: &Node, name: &str) -> u64 {
    node.state()
        .metrics
        .render()
        .lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| {
            let (series, value) = l.rsplit_once(' ')?;
            let base = series.split('{').next()?;
            base.ends_with(&format!("_{name}"))
                .then(|| value.parse::<f64>().ok())
                .flatten()
        })
        .map(|v| v as u64)
        .sum()
}

/// `from` stops ticking, as a process that stopped would; once its self-fence has run out (it
/// serves no more) its lease runs out on the database's clock, and `to`, ticking on its own
/// timer, takes over and serves `epoch`.
async fn fail_over(from: &Node, to: &Node, epoch: u64) {
    to.state().leadership.pause_ticks(false);
    from.let_run_out().await;
    assert!(
        eventually(|| from.serving().is_none()).await,
        "the old leader still serves"
    );
    assert_eq!(eventually_serving(to).await, Some(epoch), "no takeover");
}

/// A root token minted on `node` and its lease.
async fn lease_on(node: &Node) -> String {
    let token = node.mint_root().await;
    let (status, v) = node
        .send("POST", "/token/renew", &token, &[], &json!({}))
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    v["lease"].as_str().unwrap().to_owned()
}

/// The state of the checkpoint signer in the metrics of each node: the leader shows the entries
/// that no checkpoint covers, a standby and a deposed leader none; a signer that found a row of
/// its own changed says so there and in `/readyz`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_nodes_metrics_show_the_state_of_its_checkpoint_signer() {
    let Some(db) = Db::new("a_nodes_metrics_show_the_state_of_its_checkpoint_signer").await else {
        return;
    };
    checkpoint_every(&db, 1000);
    let a = db.node("a").await;
    let b = db.node("b").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));
    a.mint_root().await;
    let head = "SELECT seq FROM audit_head WHERE id = 1";
    let unsigned = || {
        let signed = "SELECT coalesce(max(seq), 0) FROM checkpoints";
        u64::try_from(count(&db, head) - count(&db, signed)).unwrap()
    };
    let shows = |node: &Node| {
        [
            "audit_unsigned_tail",
            "audit_checkpoint_signer_failing",
            "audit_checkpoint_signer_latched",
            "audit_checkpoint_refused_rows_total",
        ]
        .map(|name| metric(node, name))
    };
    assert!(unsigned() > 0);
    assert!(eventually(|| shows(&a) == [unsigned(), 0, 0, 0]).await);
    assert_eq!(shows(&b), [0; 4], "a standby");

    fail_over(&a, &b, 2).await;
    assert!(eventually(|| shows(&b) == [unsigned(), 0, 0, 0]).await);
    assert_eq!(shows(&a), [0; 4], "a node that no longer leads");

    // The head this node wrote is changed behind its back. Its timer stops first: a tick
    // between the write and the change would note the head, and the next one would take the
    // change for a rollback of the database.
    b.state().leadership.pause_ticks(true);
    b.mint_root().await;
    db.admin
        .execute_batch(&format!(
            "SET LOCAL session_replication_role = replica; \
             UPDATE audit SET reason = 'x' || reason, record_json = replace(record_json, '\"reason\":\"', \
             '\"reason\":\"x') WHERE seq = ({head}); \
             UPDATE audit SET entry_hash = audit_entry_hash(seq, prev_hash, record_json) \
             WHERE seq = ({head}); \
             UPDATE audit_head h SET entry_hash = a.entry_hash FROM audit a \
             WHERE h.id = 1 AND a.seq = h.seq"
        ))
        .unwrap();
    let mint = json!({"subject": "alice", "issuer": "https://idp.example",
                      "agent": "planner", "capabilities": ["github:*"]});
    let (status, v) = b.send("POST", "/admin/root-token", ADMIN, &[], &mint).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{v}");
    assert!(
        eventually(|| shows(&b)[1..] == [1, 1, 1]).await,
        "{:?}",
        shows(&b)
    );
    let (_, ready) = b.get("/readyz").await;
    assert_eq!(
        ready["checks"]["audit_checkpoint_signer"], "latched",
        "{ready}"
    );
    assert_eq!(ready["degraded"], true);
    // Also once it stands by: the latch stays until a restart.
    b.let_run_out().await;
    assert!(eventually(|| b.serving().is_none()).await);
    let (_, ready) = b.get("/readyz").await;
    assert_eq!(ready["checks"]["leader"], "standby", "{ready}");
    assert_eq!(ready["checks"]["audit_checkpoint_signer"], "latched");
}

/// `[leases.notify]` across failovers (plan PR 7b-2b): a notice stored and queued while `a`
/// led (the receiver refusing it) is not sent by `a` once it no longer serves; the next leader
/// reads the outbox when its term begins and delivers it, once. When `a` leads again, what it
/// had queued in its first term is gone from its memory: it sends only what the outbox still
/// owes, then its new notice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lease_notice_queued_before_a_failover_is_delivered_once_by_the_next_leader() {
    let Some(db) =
        Db::new("a_lease_notice_queued_before_a_failover_is_delivered_once_by_the_next_leader")
            .await
    else {
        return;
    };
    let (hook, _receiver, url) = Hook::start().await;
    let env = "ATTENUO_TEST_CLUSTER_LEASE_NOTIFY_SECRET";
    std::env::set_var(env, "cluster-notify-".repeat(3));
    let extra = format!(
        "[leases.notify]\nurl = {url:?}\nsecret_env = {env:?}\ninitial_backoff_ms = 20\n\
         max_backoff_seconds = 1\nmax_attempts = 1000\n"
    );
    db.write_config(&Files {
        extra: &extra,
        ..Files::default()
    });
    let a = db.node("a").await;
    let b = db.node("b").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));

    // Term 1 on `a`: a revocation stores and queues a notice; the receiver refuses it.
    let first = lease_on(&a).await;
    let (status, v) = a
        .send(
            "POST",
            &format!("/admin/leases/{first}/revoke"),
            ADMIN,
            &[],
            &json!({"reason": "before the failover"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert!(eventually(|| hook.seen() >= 1).await, "a never tried");

    // `b` takes over; the receiver accepts from now on.
    fail_over(&a, &b, 2).await;
    hook.accept();
    assert!(eventually(|| hook.accepted().len() == 1).await);
    let got = hook.accepted();
    assert_eq!(got[0][0]["type"], "lease.revoked");
    assert_eq!(got[0][0]["lease_ids"], json!([first]));
    // Counted once the answer is back, which may be a moment after the receiver has it.
    assert!(eventually(|| metric(&b, "lease_notify_delivered_total") == 1).await);
    assert_eq!(
        metric(&a, "lease_notify_delivered_total"),
        0,
        "the deposed leader delivered"
    );

    // `a` leads again (term 3): its first term's queue is gone; a new notice is the next one
    // the receiver gets.
    fail_over(&b, &a, 3).await;
    let second = lease_on(&a).await;
    let (status, v) = a
        .send(
            "POST",
            &format!("/admin/leases/{second}/revoke"),
            ADMIN,
            &[],
            &json!({"reason": "after the failover"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert!(eventually(|| hook.accepted().len() >= 2).await);
    let got = hook.accepted();
    assert_eq!(
        got[1][0]["lease_ids"],
        json!([second]),
        "a notice of the first term was sent again: {got:?}"
    );
    assert!(eventually(|| metric(&a, "lease_notify_delivered_total") == 1).await);
}

/// `[audit.sink]` across failovers (plan PR 7b-2b): the checkpoints `a` queued while the
/// receiver refused them are not shipped by `a` once it no longer serves; the next leader
/// ships the newest checkpoint when its term begins (it covers every earlier one). When `a`
/// leads again it ships nothing it had queued in its first term: every checkpoint it ships
/// is at least as new as the ones `b` shipped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn checkpoints_queued_before_a_failover_are_shipped_by_the_next_leader() {
    let Some(db) =
        Db::new("checkpoints_queued_before_a_failover_are_shipped_by_the_next_leader").await
    else {
        return;
    };
    let (hook, _receiver, url) = Hook::start().await;
    let extra = format!(
        "[audit.sink]\nkind = \"webhook\"\nurl = {url:?}\ninitial_backoff_ms = 20\n\
         max_backoff_seconds = 1\n"
    );
    db.write_config(&Files {
        extra: &extra,
        ..Files::default()
    });
    checkpoint_every(&db, 1);
    let a = db.node("a").await;
    let b = db.node("b").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));
    // Records, so checkpoints, in term 1; the receiver refuses them.
    a.mint_root().await;
    assert!(eventually(|| hook.seen() >= 1).await, "a never tried");
    let newest_of_a = checkpoint_kids(&a).await.last().unwrap().0;

    fail_over(&a, &b, 2).await;
    hook.accept();
    let shipped = |from: usize| -> Vec<u64> {
        hook.accepted()[from..]
            .iter()
            .filter_map(|b| b[0]["checkpoint"]["seq"].as_u64())
            .collect()
    };
    assert!(
        eventually(|| shipped(0).iter().any(|&s| s >= newest_of_a)).await,
        "the next leader did not ship what the old one owed"
    );
    assert_eq!(
        metric(&a, "audit_sink_delivered_total"),
        0,
        "the deposed leader shipped"
    );
    // Everything `b` has made so far is shipped before `a` takes back the lead.
    let newest_of_b = checkpoint_kids(&b).await.last().unwrap().0;
    assert!(eventually(|| shipped(0).iter().any(|&s| s >= newest_of_b)).await);
    let before = hook.accepted().len();
    let highest = shipped(0).into_iter().max().unwrap();

    fail_over(&b, &a, 3).await;
    a.mint_root().await;
    let newest = checkpoint_kids(&a).await.last().unwrap().0;
    assert!(eventually(|| shipped(before).iter().any(|&s| s >= newest)).await);
    let later = shipped(before);
    assert!(
        later.iter().all(|&s| s >= highest),
        "a checkpoint of the first term was shipped again in the third: {later:?} after {highest}"
    );
}

/// `[[audit.export]]` across failovers (plan PR 7b-2b): `a` registers its cursor in term 1 and
/// its batch is refused; the next leader registers the cursor again when its term begins and
/// delivers every record from it; when `a` leads again it starts from the cursor `b`
/// committed, not from what it held in memory. Every record arrives exactly once (no batch
/// was in flight at a failover here; in general a batch delivered and not committed is sent
/// again, at least once).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_audit_export_resumes_from_the_committed_cursor_after_a_failover() {
    let Some(db) =
        Db::new("the_audit_export_resumes_from_the_committed_cursor_after_a_failover").await
    else {
        return;
    };
    let (hook, _receiver, url) = Hook::start().await;
    let extra = format!(
        "[[audit.export]]\nname = \"siem\"\nformat = \"webhook\"\nurl = {url:?}\n\
         poll_interval_ms = 50\ninitial_backoff_ms = 20\nmax_backoff_seconds = 1\n"
    );
    db.write_config(&Files {
        extra: &extra,
        ..Files::default()
    });
    let a = db.node("a").await;
    let b = db.node("b").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));
    a.mint_root().await;
    assert!(eventually(|| hook.seen() >= 1).await, "a never tried");

    fail_over(&a, &b, 2).await;
    hook.accept();
    let seqs = || -> Vec<u64> {
        hook.accepted()
            .iter()
            .flatten()
            .filter_map(|l| l["seq"].as_u64())
            .collect()
    };
    let head = head_of(&b).await;
    assert!(
        eventually(|| seqs().contains(&head)).await,
        "b did not export"
    );
    // Committed: the cursor metric of `b` is at the head before `a` takes back the lead.
    assert!(eventually(|| metric(&b, "audit_export_delivered_seq") >= head).await);
    assert_eq!(
        metric(&a, "audit_export_records_delivered_total"),
        0,
        "the deposed leader exported"
    );

    fail_over(&b, &a, 3).await;
    a.mint_root().await;
    let head = head_of(&a).await;
    assert!(
        eventually(|| seqs().contains(&head)).await,
        "a did not export"
    );
    let got = seqs();
    let mut sorted = got.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(
        sorted.len(),
        got.len(),
        "a record was exported twice: {got:?}"
    );
    assert_eq!(sorted, (1..=head).collect::<Vec<_>>(), "{got:?}");
}

/// The DPoP fence across a failover (ADR-0037 section 2, step 5; plan PR 7b-2b): a proof the
/// old leader accepted is refused by the new one, whose replay cache never saw it, and so is
/// any proof made before the old leader's last liveness marker. Meanwhile the new leader is
/// ready and `/leaderz` is 503, then 200 once its clock passes the marker; a fresh proof is
/// accepted then, with the nonce the old leader gave out (the same keys file), and the captured
/// proof is still refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_leader_refuses_the_dpop_proofs_the_old_one_accepted() {
    use attenuo_token::DpopKey;
    let Some(db) = Db::new("a_new_leader_refuses_the_dpop_proofs_the_old_one_accepted").await
    else {
        return;
    };
    // One public URL, so a proof names the same `htu` on either node.
    db.write_config(&Files {
        token: "dpop = \"optional\"\ndpop_nonce = \"required\"\ndpop_future_skew_seconds = 1",
        extra: "[server]\npublic_url = \"http://127.0.0.1\"\n",
        ..Files::default()
    });
    let a = db.node("a").await;
    let b = db.node("b").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));
    let now = time::OffsetDateTime::now_utc;
    let key = DpopKey::generate().unwrap();
    let root_htu = "http://127.0.0.1/admin/root-token";
    let mint = |node: &Node, proof: String| {
        node.client
            .post(node.main.url("/admin/root-token"))
            .bearer_auth(ADMIN)
            .header("DPoP", proof)
            .json(&json!({"subject": "alice", "issuer": "https://idp.example",
                          "agent": "planner", "capabilities": ["github:*"]}))
            .send()
    };
    // The nonce flow on `a`: no nonce, then the one it gives.
    let resp = mint(&a, key.proof("POST", root_htu, None, now()))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let nonce = resp.headers()["dpop-nonce"].to_str().unwrap().to_owned();
    let resp = mint(
        &a,
        key.proof_with_nonce("POST", root_htu, None, Some(&nonce), now()),
    )
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let v: Value = resp.json().await.unwrap();
    assert_eq!(v["token_type"], "DPoP", "{v}");
    let token = v["access_token"].as_str().unwrap().to_owned();
    let renew = |node: &Node, proof: String| {
        node.client
            .post(node.main.url("/token/renew"))
            .header("authorization", format!("DPoP {token}"))
            .header("DPoP", proof)
            .send()
    };
    let renew_htu = "http://127.0.0.1/token/renew";
    let captured = key.proof_with_nonce("POST", renew_htu, Some(&token), Some(&nonce), now());
    let resp = renew(&a, captured.clone()).await.unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "{}",
        resp.text().await.unwrap()
    );

    fail_over(&a, &b, 2).await;
    // The marker the last leader left, as `b` read it at takeover.
    let marker = b.state().dpop.fence().expect("b took the DPoP fence");
    // Ready all along: on Postgres the fence holds `/leaderz`, not `/readyz`.
    let (status, ready) = b.get("/readyz").await;
    assert_eq!(status, StatusCode::OK, "{ready}");
    // Replayed to the new leader: refused by the fence, though its replay cache never saw it.
    let resp = renew(&b, captured.clone()).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let v: Value = resp.json().await.unwrap();
    assert_eq!(v["error"], "invalid_dpop_proof", "{v}");
    // Its own text: the node took over, it did not restart.
    assert_eq!(
        v["detail"],
        "DPoP proof iat is from before this server took over as leader; make a new proof",
        "{v}"
    );
    // A proof made now, with the old leader's nonce: refused too while the clock is at or
    // before the marker, and `/leaderz` keeps the load balancer away meanwhile. (Checked
    // only when the clock is still there after the answer, so the test does not depend on
    // how fast the takeover ran.)
    let fresh = key.proof_with_nonce("POST", renew_htu, Some(&token), Some(&nonce), now());
    let resp = renew(&b, fresh).await.unwrap();
    let leaderz = b.get("/leaderz").await;
    if now().unix_timestamp() <= marker {
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            leaderz,
            (StatusCode::SERVICE_UNAVAILABLE, json!({"leader": false}))
        );
        let (_, ready) = b.get("/readyz").await;
        assert_eq!(ready["checks"]["dpop_restart_fence"], "fenced", "{ready}");
    }
    // Once the clock is past the marker: `/leaderz` is 200, a fresh proof with the nonce
    // goes through, and the captured one is still refused.
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if b.get("/leaderz").await.0 == StatusCode::OK {
            break;
        }
        assert!(Instant::now() < deadline, "/leaderz never 200");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(now().unix_timestamp() > marker);
    let fresh = key.proof_with_nonce("POST", renew_htu, Some(&token), Some(&nonce), now());
    let resp = renew(&b, fresh).await.unwrap();
    let status = resp.status();
    let text = resp.text().await.unwrap();
    // The nonce `a` gave is accepted by `b`: both started from the same keys file.
    assert_eq!(status, StatusCode::OK, "{text}");
    let resp = renew(&b, captured).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

/// A key-bound token takes the `DPoP` scheme only, on Postgres as on SQLite
/// (`tests/dpop.rs`, `tests/approvals.rs`): sent as `Bearer` it is `dpop_required` whatever
/// proof comes with it, at the proxy, `POST /token/renew`, AuthZEN and `GET /approvals/{id}`,
/// and the same proof then passes with the `DPoP` scheme.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_bound_token_is_refused_as_a_bearer_token_on_postgres() {
    use attenuo_token::DpopKey;
    let Some(db) = Db::new("a_key_bound_token_is_refused_as_a_bearer_token_on_postgres").await
    else {
        return;
    };
    db.write_config(&Files {
        token: "dpop = \"optional\"",
        ..Files::default()
    });
    db.write_policy(
        "@id(\"allow\")\npermit(principal, action, resource);\n\n\
         @id(\"ask\")\n@obligation(\"approval\")\nforbid(principal, action, resource)\n\
         when { !context.approval.present };",
    );
    let a = db.node("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let now = time::OffsetDateTime::now_utc;
    let key = DpopKey::generate().unwrap();
    let root_url = a.main.url("/admin/root-token");
    let resp = a
        .client
        .post(&root_url)
        .bearer_auth(ADMIN)
        .header("DPoP", key.proof("POST", &root_url, None, now()))
        .json(&json!({"subject": "alice", "issuer": "https://idp.example",
                      "agent": "planner", "capabilities": ["github:*"]}))
        .send()
        .await
        .unwrap();
    let v: Value = resp.json().await.unwrap();
    assert_eq!(v["token_type"], "DPoP", "{v}");
    let token = v["access_token"].as_str().unwrap().to_owned();
    // Refused as `Bearer`, then taken as `DPoP` with the same proof: the answer's body.
    let send = async |method: reqwest::Method, path: &str, body: Value| -> Value {
        let url = a.main.url(path);
        let proof = key.proof(method.as_str(), &url, Some(&token), now());
        let with = |scheme: &str| {
            a.client
                .request(method.clone(), &url)
                .header("authorization", format!("{scheme} {token}"))
                .header("DPoP", &proof)
                .json(&body)
                .send()
        };
        let resp = with("Bearer").await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{path}");
        assert_eq!(
            resp.headers()["www-authenticate"],
            "DPoP error=\"invalid_token\", error_description=\"dpop_required\", \
             algs=\"EdDSA ES256\"",
            "{path}"
        );
        let resp = with("DPoP").await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{path}");
        resp.json().await.unwrap()
    };
    let post = reqwest::Method::POST;
    let v = send(post.clone(), "/mcp/github", read_file_call()).await;
    let id = v["error"]["data"]["approval_id"]
        .as_str()
        .unwrap_or_else(|| panic!("the call was not gated: {v}"))
        .to_owned();
    send(post.clone(), "/token/renew", json!({})).await;
    let read = json!({
        "subject": {"type": "agent", "id": ""},
        "action": {"name": "read_file"},
        "resource": {"type": "tool", "id": "github/read_file"},
    });
    send(post, "/access/v1/evaluation", read).await;
    let v = send(
        reqwest::Method::GET,
        &format!("/approvals/{id}"),
        json!(null),
    )
    .await;
    assert_eq!(v["approval_id"], id, "{v}");
}

/// The takeover's schema and record-format gates (ADR-0037 section 9; plan PR 7b-2b): a
/// standby that started on a database this build runs on does not lead once the database
/// says it needs a newer reader (`attenuo store activate-format` ran meanwhile), nor once a
/// migration this build does not run on was applied. Its takeover fails before it writes
/// anything (the audit head does not move), and it serves once the database is one it can
/// lead on again (the migration taken back).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_standby_does_not_lead_on_a_schema_or_format_newer_than_its_build() {
    let Some(db) =
        Db::new("a_standby_does_not_lead_on_a_schema_or_format_newer_than_its_build").await
    else {
        return;
    };
    let head = |db: &Db| -> i64 {
        db.admin
            .with_raw_tx(|tx| tx.value_i64("SELECT seq FROM audit_head WHERE id = 1"))
            .unwrap()
    };
    let newer = attenuo_audit::postgres::POSTGRES_SCHEMA_VERSION + 1;
    let reader = attenuo_audit::postgres::READER_VERSION + 1;
    // The reader version only grows (a trigger keeps it so): that case comes last, undone
    // by nothing.
    let cases = [
        (
            format!(
                "INSERT INTO schema_migrations (version, compatible_from, description) \
                 VALUES ({newer}, {newer}, 'from a newer build')"
            ),
            Some(format!(
                "DELETE FROM schema_migrations WHERE version = {newer}"
            )),
        ),
        (
            format!("UPDATE audit_meta SET value = '{reader}' WHERE key = 'min_reader_version'"),
            None,
        ),
    ];
    // The lease of `a` does not lapse before both others are standbys; `run_out` ends it for
    // each case.
    let a = db.node("a").await;
    let b = db.node("b").await;
    let c = db.node("c").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    for n in [&a, &b, &c] {
        n.state().leadership.pause_ticks(true);
    }
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(c.tick().await, Role::Standby);
    drop(a);
    // Each case on a standby of its own: `b`, then `c` (a node that took the lease back
    // itself, in the same term, runs no takeover).
    let mut epoch = 1;
    for (node, (change, undo)) in [&b, &c].into_iter().zip(cases) {
        let failed_before = takeover_count(node, false);
        db.admin.execute_batch(&change).unwrap();
        let at = head(&db);
        db.run_out();
        epoch += 1;
        assert_eq!(node.tick().await, Role::Leader { epoch });
        assert_eq!(node.ready().await, None, "led after: {change}");
        assert_eq!(takeover_count(node, false), failed_before + 1);
        assert_eq!(head(&db), at, "the refused takeover wrote a record");
        let Some(undo) = undo else { break };
        // Fixed: it leads after its back-off.
        db.admin.execute_batch(&undo).unwrap();
        assert!(eventually(|| node.state().leadership.state().role == Role::Standby).await);
        node.state().leadership.pause_ticks(false);
        epoch = eventually_serving(node).await.expect("serves once fixed");
        node.state().leadership.pause_ticks(true);
        assert!(head(&db) > at, "no promotion record");
    }
}

/// A pair the server commits with its record (plan PR 7b-2c), for
/// [`a_change_whose_node_loses_the_lead_before_its_record_leaves_neither`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pair {
    Issuance,
    Renewal,
    ApprovalDecision,
    ApprovalCreation,
    ApprovalTake,
    Charge,
    Labels,
    Revocation,
    Refund,
}

impl Pair {
    /// Whether the policy asks for an approval of every call.
    fn gated(self) -> bool {
        matches!(
            self,
            Pair::ApprovalDecision | Pair::ApprovalCreation | Pair::ApprovalTake
        )
    }

    /// Which change unit of the request loses the lead (1 is the first): the call's own
    /// decision comes before an approval's creation and a result's labels.
    fn unit(self) -> usize {
        match self {
            Pair::ApprovalCreation | Pair::Labels => 2,
            _ => 1,
        }
    }

    /// Whether the request reaches the upstream: a result's labels follow the call.
    fn forwards(self) -> bool {
        self == Pair::Labels
    }

    /// Whether `record` (tool, reason, decision) is one the pair writes with its change.
    fn writes(self, (tool, reason, _): &(String, String, String)) -> bool {
        match self {
            Pair::Issuance => tool == "token.root" || tool == "admin.root_token",
            Pair::Renewal => tool == "lease.renew",
            Pair::ApprovalDecision | Pair::ApprovalTake | Pair::Charge => tool == "read_file",
            Pair::ApprovalCreation => reason == "approval_requested",
            Pair::Labels => reason == "tool_result",
            Pair::Revocation => tool == "admin.lease.revoke",
            Pair::Refund => tool == "admin.budget.refund",
        }
    }
}

/// A digest of the store's state rows a pair changes (leases, approvals, charges and
/// counters, hop limits, run labels and spans, pending records), read outside any node.
/// With `labels_only`, the run labels and spans alone (a result's labels follow its call's
/// charge, which commits).
async fn store_rows(db: &Db, labels_only: bool) -> i64 {
    let config = db.config.clone();
    let filter = if labels_only {
        " WHERE t LIKE 'r%' OR t LIKE 's%'"
    } else {
        ""
    };
    tokio::task::spawn_blocking(move || {
        let admin = PostgresLeaseStore::open(&config, &Fence::new()).unwrap();
        admin
            .with_raw_tx(|tx| {
                tx.value_i64(&format!(
                    "SELECT ('x' || substr(md5(coalesce(string_agg(t, '|' ORDER BY t), '')), \
                     1, 15))::bit(60)::bigint FROM (\
                     SELECT 'l' || x::text AS t FROM leases x \
                     UNION ALL SELECT 'a' || x::text FROM approvals x \
                     UNION ALL SELECT 'c' || x::text FROM budget_charges x \
                     UNION ALL SELECT 'n' || x::text FROM budget_counters x \
                     UNION ALL SELECT 'h' || x::text FROM hop_limits x \
                     UNION ALL SELECT 'r' || x::text FROM run_labels x \
                     UNION ALL SELECT 's' || x::text FROM run_spans x \
                     UNION ALL SELECT 'p' || x::text FROM audit_pending x) s{filter}",
                ))
            })
            .unwrap()
    })
    .await
    .unwrap()
}

/// Arm `node` so that the change unit of `pair` loses the lead between its change and its
/// record: the node's admission is withdrawn there, as its leadership does when the lease is
/// lost. Before the records are chained for most pairs; before the commit for a result's
/// labels, which are written after its record.
fn lose_the_lead_before_the_record(node: &Node, pair: Pair) {
    let audit = node
        .state()
        .unscoped_audit()
        .as_any()
        .downcast_ref::<attenuo_audit::PostgresAudit>()
        .expect("a Postgres audit log");
    let fence = node.fence().clone();
    if pair == Pair::Labels {
        audit.before_unit_commit_number(pair.unit(), move || fence.withdraw());
    } else {
        audit.before_unit_chain_number(pair.unit(), move || fence.withdraw());
    }
}

/// A `read_file` call of the session `sid` on `node` with `token`.
async fn read_call(node: &Node, token: &str, sid: &str) -> (StatusCode, Value) {
    node.send(
        "POST",
        "/mcp/github",
        token,
        &[("mcp-session-id", sid)],
        &read_file_call(),
    )
    .await
}

/// The id of the newest `read_file` record `node` reads that allowed the call.
async fn newest_allow(node: &Node) -> String {
    let (status, v) = node.get("/admin/audit?order=desc&limit=20").await;
    assert_eq!(status, StatusCode::OK, "{v}");
    v["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| &e["record"])
        .find(|r| r["tool"] == "read_file" && r["decision"] == "allow" && r["kind"] == "decision")
        .and_then(|r| r["id"].as_str())
        .unwrap_or_else(|| panic!("no allowed call: {v}"))
        .to_owned()
}

/// Each pair the server writes (an issuance, a renewal, an approval's decision, creation
/// and take, a charge, a result's labels, a revocation, a refund) is made on node `a`, which
/// loses the lead between the change and its record. `a` answers `503 not_leader` (a call
/// is refused, a result withheld), node `b` takes over, and neither the change nor its record
/// is in the database: the store's rows are as they were and no record of the pair is in the
/// log. The lead is lost by a hook in the unit, so nothing sleeps.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_whose_node_loses_the_lead_before_its_record_leaves_neither() {
    for pair in [
        Pair::Issuance,
        Pair::Renewal,
        Pair::ApprovalDecision,
        Pair::ApprovalCreation,
        Pair::ApprovalTake,
        Pair::Charge,
        Pair::Labels,
        Pair::Revocation,
        Pair::Refund,
    ] {
        let Some(db) =
            Db::new("a_change_whose_node_loses_the_lead_before_its_record_leaves_neither").await
        else {
            return;
        };
        if pair.gated() {
            db.write_policy(
                "@id(\"allow\")\npermit(principal, action, resource);\n\n\
                 @id(\"ask\")\n@obligation(\"approval\")\nforbid(principal, action, resource)\n\
                 when { !context.approval.present };",
            );
        }
        let (a, b) = two_paused(&db).await;
        // A token with a call limit on read_file, so a call charges it.
        let (status, v) = a
            .send(
                "POST",
                "/admin/root-token",
                ADMIN,
                &[],
                &json!({"subject": "alice", "issuer": "https://idp.example",
                        "agent": "planner",
                        "capabilities": [{"server": "github", "tool": "read_file",
                                          "limits": {"calls": 5}}]}),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{v}");
        let token = v["access_token"].as_str().unwrap().to_owned();
        let lease = v["lease"].as_str().unwrap().to_owned();
        let sid = a.initialize(&token).await;
        // What the pair acts on: a pending approval, a granted one, a charged call.
        let mut approval = None;
        let mut charged = None;
        if matches!(pair, Pair::ApprovalDecision | Pair::ApprovalTake) {
            let (_, v) = read_call(&a, &token, &sid).await;
            approval = v["error"]["data"]["approval_id"]
                .as_str()
                .map(str::to_owned);
            assert!(approval.is_some(), "{pair:?}: the call was not gated: {v}");
        }
        if pair == Pair::ApprovalTake {
            let id = approval.clone().unwrap();
            let (status, v) = a
                .send(
                    "POST",
                    &format!("/admin/approvals/{id}"),
                    ADMIN,
                    &[],
                    &json!({"decision": "grant"}),
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{v}");
        }
        if pair == Pair::Refund {
            let (_, v) = read_call(&a, &token, &sid).await;
            assert!(v["result"].is_object(), "{v}");
            charged = Some(newest_allow(&a).await);
        }
        let head = head_of(&a).await;
        let rows = store_rows(&db, pair == Pair::Labels).await;
        let calls = db.fake.recorded_calls().len();
        lose_the_lead_before_the_record(&a, pair);
        let (status, v) = match pair {
            Pair::Issuance => {
                a.send(
                    "POST",
                    "/admin/root-token",
                    ADMIN,
                    &[],
                    &json!({"subject": "mallory", "issuer": "https://idp.example",
                            "agent": "planner", "capabilities": ["github:*"]}),
                )
                .await
            }
            Pair::Renewal => {
                a.send("POST", "/token/renew", &token, &[], &json!({}))
                    .await
            }
            Pair::ApprovalDecision => {
                let id = approval.clone().unwrap();
                a.send(
                    "POST",
                    &format!("/admin/approvals/{id}"),
                    ADMIN,
                    &[],
                    &json!({"decision": "grant"}),
                )
                .await
            }
            Pair::ApprovalCreation | Pair::ApprovalTake | Pair::Charge | Pair::Labels => {
                read_call(&a, &token, &sid).await
            }
            Pair::Revocation => {
                a.send(
                    "POST",
                    &format!("/admin/leases/{lease}/revoke"),
                    ADMIN,
                    &[],
                    &json!({"reason": "lost the lead"}),
                )
                .await
            }
            Pair::Refund => {
                a.send(
                    "POST",
                    "/admin/budgets/refund",
                    ADMIN,
                    &[],
                    &json!({"decision_id": charged.clone().unwrap()}),
                )
                .await
            }
        };
        match pair {
            // A call is refused in the protocol, a result withheld; an approval asked for
            // with no request record is not offered.
            Pair::ApprovalCreation | Pair::ApprovalTake | Pair::Charge | Pair::Labels => {
                assert!(v["error"].is_object(), "{pair:?}: {status} {v}");
                assert!(
                    v["error"]["data"]["approval_id"].is_null(),
                    "{pair:?}: an approval offered: {v}"
                );
            }
            _ => assert_eq!(
                (status, code_of(&v)),
                (StatusCode::SERVICE_UNAVAILABLE, Some("not_leader")),
                "{pair:?}: {v}"
            ),
        }
        assert_eq!(
            db.fake.recorded_calls().len(),
            calls + usize::from(pair.forwards()),
            "{pair:?}: forwarded"
        );
        // The other node takes over: nothing of the pair is there.
        db.run_out();
        assert_eq!(b.tick().await, Role::Leader { epoch: 2 }, "{pair:?}");
        assert_eq!(eventually_serving(&b).await, Some(2), "{pair:?}");
        assert_eq!(
            store_rows(&db, pair == Pair::Labels).await,
            rows,
            "{pair:?}: the change stayed"
        );
        let after = records_after(&b, head).await;
        assert!(
            !after.iter().any(|r| pair.writes(r)),
            "{pair:?}: a record stayed: {after:?}"
        );
    }
}

/// A count the database's owner reads.
fn count(db: &Db, sql: &str) -> i64 {
    db.admin.with_raw_tx(|tx| tx.value_i64(sql)).unwrap()
}

/// Make the owner refuse every insert into `table` that `when` matches (a signer or a
/// database that fails at just that moment); [`unrefuse`] takes it away.
fn refuse(db: &Db, table: &str, when: &str) {
    db.admin
        .execute_batch(&format!(
            "CREATE FUNCTION test_refuse() RETURNS trigger LANGUAGE plpgsql AS $$ \
             BEGIN RAISE EXCEPTION 'test: refused'; END $$; \
             CREATE TRIGGER test_refuse BEFORE INSERT ON {table} FOR EACH ROW \
             WHEN ({when}) EXECUTE FUNCTION test_refuse();"
        ))
        .unwrap();
}

fn unrefuse(db: &Db, table: &str) {
    db.admin
        .execute_batch(&format!(
            "DROP TRIGGER test_refuse ON {table}; DROP FUNCTION test_refuse();"
        ))
        .unwrap();
}

/// The promotion record and the record of the digests in force commit in one transaction
/// (plan PR 7b-2c): when the digests in force cannot be recorded, the promotion record is
/// not in the log either, and the node does not serve. Once they can, it takes over.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_promotion_whose_digests_in_force_fail_leaves_no_promotion_record() {
    let Some(db) =
        Db::new("a_promotion_whose_digests_in_force_fail_leaves_no_promotion_record").await
    else {
        return;
    };
    let (a, b) = two_paused(&db).await;
    let head = head_of(&a).await;
    refuse(&db, "cluster_in_force", "NEW.epoch > 1");
    drop(a);
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(b.ready().await, None, "served with no digests in force");
    assert_eq!(takeover_count(&b, false), 1);
    assert!(eventually(|| b.state().leadership.state().role == Role::Standby).await);
    assert_eq!(newest_in_force(&db).await.map(|r| r.epoch), Some(1));
    assert_eq!(
        count(
            &db,
            &format!("SELECT count(*) FROM audit WHERE seq > {head} AND tool = '{PROMOTE}'")
        ),
        0,
        "a promotion record without its digests in force"
    );
    unrefuse(&db, "cluster_in_force");
    b.state().leadership.pause_ticks(false);
    let epoch = eventually_serving(&b)
        .await
        .expect("b serves after the wait");
    let records = records_after(&b, head).await;
    assert_eq!(
        records[0],
        (PROMOTE.into(), NO_DRIFT.into(), "allow".into()),
        "{records:#?}"
    );
    assert_eq!(newest_in_force(&db).await.map(|r| r.epoch), Some(epoch));
}

/// A reload's record and the digests in force it records (and, for a keys reload that drops
/// a key, that key's ceiling) commit in one transaction on a leader on Postgres (plan PR
/// 7b-2c): a reload applied only with its record leaves none of them when the record cannot
/// be written, and changes nothing. A defensive reload (one that only removes agents) is
/// applied without its record, as everywhere, with its digests in force.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_whose_record_fails_leaves_no_digests_in_force_and_no_key_ceiling() {
    let Some(db) =
        Db::new("a_reload_whose_record_fails_leaves_no_digests_in_force_and_no_key_ceiling").await
    else {
        return;
    };
    write_with_agents(&db, &Files::default(), &["agent-a", "agent-b"]);
    checkpoint_every(&db, 2);
    let a = db.node("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    for _ in 0..3 {
        a.mint_root().await;
    }
    let seq = || async { newest_in_force(&db).await.map(|r| r.seq) };
    let before = seq().await;
    let ceilings = || count(&db, "SELECT count(*) FROM audit_key_ceilings");

    // A policies reload whose record is refused: no digests in force, the policy unchanged.
    let (_, old) = a.get("/admin/policies").await;
    db.write_policy("permit(principal, action, resource) when { context has nothing };");
    refuse(&db, "audit", "NEW.tool = 'admin.policies.reload'");
    let (status, v) = reload(&a, "/admin/policies/reload", &json!({})).await;
    // 500: the database refused the record (503 for a store that is unavailable).
    assert_eq!(
        (status, code_of(&v)),
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Some("admin_action_not_audited")
        ),
        "{v}"
    );
    assert_eq!(
        seq().await,
        before,
        "digests in force without their reload's record"
    );
    assert_eq!(a.get("/admin/policies").await.1["sha256"], old["sha256"]);
    unrefuse(&db, "audit");

    // A keys reload that drops k1 (which signed checkpoints), its record refused: no ceiling,
    // no digests in force, k1 still trusted with no ceiling.
    let k1 = kid_of(&db, "k1.pem");
    assert!(
        !signed_by(&a, &k1).await.is_empty(),
        "k1 signed checkpoints"
    );
    write_with_agents(
        &db,
        &Files {
            signing: "k2.pem",
            ..Files::default()
        },
        &["agent-a", "agent-b"],
    );
    checkpoint_every(&db, 2);
    let drop_k1 = json!({"allow_drop_current": true, "allow_drop_audit_key": true});
    refuse(&db, "audit", "NEW.tool = 'admin.keys.reload'");
    let (status, v) = reload(&a, "/admin/keys/reload", &drop_k1).await;
    // 500: the database refused the record (503 for a store that is unavailable).
    assert_eq!(
        (status, code_of(&v)),
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Some("admin_action_not_audited")
        ),
        "{v}"
    );
    assert_eq!(ceilings(), 0, "a key ceiling without its reload's record");
    assert_eq!(
        seq().await,
        before,
        "digests in force without their reload's record"
    );
    assert_eq!(
        a.state().unscoped_audit().checkpoint_trust().ceiling(&k1),
        None
    );
    assert!(a
        .state()
        .unscoped_audit()
        .checkpoint_trust()
        .kids()
        .any(|k| k == k1));
    unrefuse(&db, "audit");

    // The same reload once its record can be written: all three.
    let head = head_of(&a).await;
    let (status, v) = reload(&a, "/admin/keys/reload", &drop_k1).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(ceilings(), 1);
    assert_eq!(seq().await, before.map(|s| s + 1));
    assert!(records_after(&a, head)
        .await
        .iter()
        .any(|r| r.0 == "admin.keys.reload"));

    // An agents reload that only removes an agent is applied without its record, and the
    // digests in force are recorded alone.
    write_with_agents(
        &db,
        &Files {
            signing: "k2.pem",
            ..Files::default()
        },
        &["agent-a"],
    );
    checkpoint_every(&db, 2);
    refuse(&db, "audit", "NEW.tool = 'admin.agents.reload'");
    let (status, v) = reload(&a, "/admin/agents/reload", &json!({})).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["audit_id"], Value::Null, "{v}");
    assert_eq!(seq().await, before.map(|s| s + 2));
    unrefuse(&db, "audit");
}

/// A defensive reload goes on without its record, with its digests in force alone. When the
/// commit of those gets no answer it is refused and changes nothing, and the digests of what
/// stays in force are recorded again at once: a node with the same files is not refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_defensive_reload_whose_digests_get_no_answer_leaves_the_old_ones_in_force() {
    let Some(db) =
        Db::new("a_defensive_reload_whose_digests_get_no_answer_leaves_the_old_ones_in_force")
            .await
    else {
        return;
    };
    write_with_agents(&db, &Files::default(), &["agent-a", "agent-b"]);
    let a = db.node("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let before = newest_in_force(&db).await.unwrap();
    write_with_agents(&db, &Files::default(), &["agent-a"]);
    refuse(&db, "audit", "NEW.tool = 'admin.agents.reload'");
    let store = a.state().leadership.cluster_store().unwrap();
    store
        .store_for_tests()
        .fail_next_write_commit(attenuo_audit::postgres::CommitFault::ErrorAfterCommit);
    let (status, v) = reload(&a, "/admin/agents/reload", &json!({})).await;
    assert_eq!(
        (status, code_of(&v)),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Some("cluster_in_force_unrecorded")
        ),
        "{v}"
    );
    unrefuse(&db, "audit");
    // The one whose answer was lost, then the one that puts the digests right.
    let after = newest_in_force(&db).await.unwrap();
    assert_eq!(after.seq, before.seq + 2);
    assert_eq!(after.digests, before.digests);
}

/// The root mint's own admin record (`admin.root_token`) is not in the unit of the lease and
/// its issuance record (`token.root`): a unit's records go in whole, and a log whose bound of
/// unsigned entries is one (`[audit] checkpoint_every = 1`) takes one record per commit. It
/// is appended right after that unit, and when it cannot be written the mint fails and the
/// lease is revoked (`audit_error`): no live lease and no token come out of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_root_mint_whose_admin_record_fails_revokes_its_lease() {
    let Some(db) = Db::new("a_root_mint_whose_admin_record_fails_revokes_its_lease").await else {
        return;
    };
    let a = db.node("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let live = || count(&db, "SELECT count(*) FROM leases WHERE revoked_at IS NULL");
    let undone = || {
        count(
            &db,
            "SELECT count(*) FROM leases WHERE revoke_reason = 'audit_error'",
        )
    };
    let before = live();
    refuse(&db, "audit", "NEW.tool = 'admin.root_token'");
    let (status, v) = a
        .send(
            "POST",
            "/admin/root-token",
            ADMIN,
            &[],
            &json!({"subject": "alice", "issuer": "https://idp.example",
                    "agent": "planner", "capabilities": ["github:*"]}),
        )
        .await;
    assert!(status.is_server_error(), "{status} {v}");
    assert!(v.get("access_token").is_none(), "{v}");
    assert_eq!(live(), before, "a live lease without its admin record");
    assert_eq!(undone(), 1, "the issuance was not undone");
    unrefuse(&db, "audit");
    a.mint_root().await;
    assert_eq!(live(), before + 1);
}

/// Arm a renewal of `node` to wait at a gate: the next renewal its lease thread starts says so
/// on the first channel, then waits until the second one is sent to (or dropped).
fn renewal_gate(node: &Node) -> (std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
    let (entered_tx, entered) = std::sync::mpsc::channel::<()>();
    let (release, gate) = std::sync::mpsc::channel::<()>();
    node.state().leadership.with_lease_for_tests(move |l| {
        l.before_next_renewal(move || {
            let _ = entered_tx.send(());
            let _ = gate.recv();
        });
    });
    (entered, release)
}

/// A node stopped while a renewal of its lease is in flight renews no more once its stop
/// returns, though something else still holds its state (here the test, as the router's
/// task does until its abort is carried out on the runtime): the stop waits for the tick in
/// flight, then the lease thread steps down and ends. So the standby takes over at its next
/// tick with no help (no `run_out`). Before the fix the stop returned at once, the renewal
/// landed after it (after a `run_out` too), and the lease thread went on while the state was
/// held: the standby's tick found the lease live (`a_failing_takeover_backs_off` failed so,
/// once in 15 runs, with a timer tick in flight when its ticks were paused).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_stopped_during_a_renewal_renews_no_more_and_gives_the_lease_up() {
    let Some(db) =
        Db::new("a_node_stopped_during_a_renewal_renews_no_more_and_gives_the_lease_up").await
    else {
        return;
    };
    let (a, b) = two_paused(&db).await;
    let (entered, release) = renewal_gate(&a);
    // A tick of a's lease thread, as its timer makes one: its renewal waits at the gate.
    let held = a.state.clone().unwrap();
    let st = Arc::clone(&held);
    let ticking = tokio::task::spawn_blocking(move || st.leadership.tick_now());
    tokio::task::spawn_blocking(move || entered.recv().unwrap())
        .await
        .unwrap();
    let stopping = tokio::task::spawn_blocking(move || drop(a));
    release.send(()).unwrap();
    stopping.await.unwrap();
    assert_eq!(ticking.await.unwrap(), Ok(Role::Leader { epoch: 1 }));
    assert!(!held.leadership.ticking(), "the lease thread runs on");
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM cluster_lease WHERE lease_until < now()"
        ),
        1,
        "the lease is live after the node's stop"
    );
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    drop(held);
}

/// `attenuo_server::run` stops the leader lease at its end: once it returns the node renews
/// no more and has given the lease up, though a request (here the test) still holds the
/// state, so the standby takes over at its next tick.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_that_stops_gives_its_lease_up() {
    let Some(db) = Db::new("a_server_that_stops_gives_its_lease_up").await else {
        return;
    };
    let (a, b) = two_paused(&db).await;
    let state = a.state.clone().unwrap();
    let cfg = Config::load(&db.path("attenuo.toml")).unwrap();
    let app = attenuo_server::router(state.clone(), cfg.upstreams.clone(), &cfg);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn({
        let state = state.clone();
        async move {
            attenuo_server::run(&cfg, state, app, listener, async move {
                let _ = stopped.await;
            })
            .await
        }
    });
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
    assert!(!state.leadership.ticking(), "the lease thread runs on");
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    drop(a);
    drop(state);
}

/// A webhook `[audit.sink]` that is also the rollback reference (`reference_url`), accepting
/// from the start; `checkpoint_every = 1`, and the reference required.
async fn with_reference(db: &mut Db) -> (Arc<Hook>, Spawned) {
    with_reference_every(db, 1).await
}

/// [`with_reference`] with `checkpoint_every = every`.
async fn with_reference_every(db: &mut Db, every: u64) -> (Arc<Hook>, Spawned) {
    let (hook, receiver, url) = Hook::start().await;
    hook.accept();
    let extra = format!(
        "[audit.sink]\nkind = \"webhook\"\nurl = {url:?}\nreference_url = {url:?}\n\
         initial_backoff_ms = 20\nmax_backoff_seconds = 1\n"
    );
    db.write_config(&Files {
        extra: &extra,
        ..Files::default()
    });
    checkpoint_every(db, every);
    db.config.rollback_reference = attenuo_audit::RollbackReference::Required;
    (hook, receiver)
}

/// The highest checkpoint seq whose delivery the database records, 0 for none.
fn delivered_in_db(db: &Db) -> u64 {
    let mut n = 0;
    db.admin
        .with_raw_tx(|tx| {
            n = u64::try_from(tx.value_i64(
                "SELECT coalesce(max(seq), 0) FROM checkpoint_deliveries WHERE kind = 'checkpoint'",
            )?)
            .unwrap();
            Ok(())
        })
        .unwrap();
    n
}

/// A checkpoint signed with the deployment's key at `seq`, over a hash no row has: what the
/// sink holds when the database lost the entries it covers (the database is behind it).
fn shipped_ahead(db: &Db, seq: u64) -> attenuo_audit::ShippedCheckpoint {
    shipped_ahead_by(db, "k1.pem", seq)
}

/// [`shipped_ahead`], signed with the key in `file`.
fn shipped_ahead_by(db: &Db, file: &str, seq: u64) -> attenuo_audit::ShippedCheckpoint {
    let cp = attenuo_audit::Checkpoint::sign(
        &signer_of(db, file),
        seq,
        &"ab".repeat(32),
        time::OffsetDateTime::now_utc(),
    )
    .unwrap();
    attenuo_audit::ShippedCheckpoint::new(&cp, None)
}

/// The issuer key is in Vault, and the leader takes a new version of it and ships a checkpoint
/// signed with that version. A standby that holds the old version reads the key from Vault at
/// its takeover and judges the log under it. When its database connection is opened again
/// before that, it asks Vault nothing, and does not go on until it is restarted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_standby_takes_over_after_a_new_version_of_the_key_in_vault() {
    let Some(mut db) =
        Db::new("a_standby_takes_over_after_a_new_version_of_the_key_in_vault").await
    else {
        return;
    };
    let vault = fake_vault::FakeVault::start("transit", "attenuo-issuer");
    let token = db.path("vault-token");
    std::fs::write(&token, vault.token()).unwrap();
    std::fs::set_permissions(
        &token,
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o600),
    )
    .unwrap();
    let (_hook, _receiver) = with_reference(&mut db).await;
    let path = db.path("attenuo.toml");
    let files = std::fs::read_to_string(&path).unwrap();
    let kid = |version| attenuo_token::Issuer::public_key_id(vault.public_key(version));
    let write = |version: u64, pinned: &[u64]| {
        let start = files.find("private_key_pem_path").unwrap();
        let end = files.find("[audit]").unwrap();
        let kids: Vec<String> = pinned.iter().copied().map(kid).collect();
        let section = format!(
            "[issuer.vault]\naddress = {:?}\nkey = \"attenuo-issuer\"\ntoken_path = {:?}\n\
             key_version = {version}\nexpected_kids = {}\n\n",
            vault.address(),
            token.display().to_string(),
            serde_json::to_string(&kids).unwrap(),
        );
        let text = format!("{}{section}{}", &files[..start], &files[end..]);
        std::fs::write(&path, text).unwrap();
    };
    write(1, &[1]);
    let a = db.node("a").await;
    let b = db.node("b").await;
    let c = db.node("c").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(c.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));

    assert_eq!(vault.rotate_key(), 2);
    write(2, &[1, 2]);
    let (status, v) = reload(&a, "/admin/keys/reload", &json!({})).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    a.mint_root().await;
    let deadline = Instant::now() + Duration::from_secs(30);
    let signed = loop {
        if let Some(seq) = signed_by(&a, &kid(2)).await.pop() {
            break seq;
        }
        assert!(Instant::now() < deadline, "no checkpoint was signed");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert!(
        eventually(|| delivered_in_db(&db) >= signed).await,
        "the delivery of {signed} was not recorded"
    );

    let state = c.state.clone().unwrap();
    let out = tokio::task::spawn_blocking(move || {
        state
            .leadership
            .with_lease_for_tests(|l| l.reconnect_from_timeline_for_tests(None))
    })
    .await
    .unwrap();
    assert!(out.is_some(), "c has a lease");
    let e = c.try_tick().await.expect_err("the check cannot be made");
    assert!(e.contains("restart this node"), "{e}");

    let stalled = a.stall();
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(b.ready().await, Some(2));
    drop(stalled);
}

/// The leader takes a new key and signs with it, and then the files move on to a third one and
/// keep the two before it for the audit log only (`[issuer] previous_audit_key_paths`). The
/// sink's newest checkpoint is signed with a key no standby holds. A standby whose database
/// connection is opened again reads the key files again and judges the log under that list, and
/// a standby that takes over does the same. The new leader verifies the whole log, publishes all
/// three keys for it, and takes no token of the two old ones. A standby does not answer the
/// document.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_leader_keeps_the_old_keys_for_the_audit_log_only() {
    let Some(mut db) = Db::new("a_new_leader_keeps_the_old_keys_for_the_audit_log_only").await
    else {
        return;
    };
    let k3 = attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
        issuer: "https://attenuo.example".into(),
        audience: "attenuo-test".into(),
        max_depth: 4,
        default_ttl: time::Duration::minutes(5),
    });
    std::fs::write(db.path("k3.pem"), k3.private_key_pem()).unwrap();
    let (_hook, _receiver) = with_reference(&mut db).await;
    let path = db.path("attenuo.toml");
    let first = std::fs::read_to_string(&path).unwrap();
    // The file with `signing` as the key, and the list `list` = `files`.
    let write = |signing: &str, list: &str, files: &[&str]| {
        let files: Vec<String> = files
            .iter()
            .map(|f| format!("{:?}", db.path(f).display().to_string()))
            .collect();
        let text = first
            .replacen("k1.pem", signing, 1)
            .replacen("previous_key_paths = []\n", "", 1)
            .replacen(
                "[audit]\n",
                &format!("{list} = [{}]\n\n[audit]\n", files.join(", ")),
                1,
            );
        std::fs::write(&path, text).unwrap();
    };
    let a = db.node("a").await;
    let b = db.node("b").await;
    let c = db.node("c").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(c.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));
    let by_k1 = a.mint_root().await;
    write("k2.pem", "previous_key_paths", &["k1.pem"]);
    let (status, v) = reload(&a, "/admin/keys/reload", &json!({})).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let by_k2 = a.mint_root().await;
    let [k1, k2] = ["k1.pem", "k2.pem"].map(|f| kid_of(&db, f));
    let k3 = k3.key_id();
    let (seq, kid) = checkpoint_kids(&a).await.pop().unwrap();
    assert_eq!(kid, k2);
    assert!(eventually(|| delivered_in_db(&db) >= seq).await);
    let kids = |v: &Value| -> Vec<String> {
        let keys = v["keys"].as_array().unwrap_or_else(|| panic!("{v}"));
        let kid = |k: &Value| k["kid"].as_str().unwrap().to_owned();
        keys.iter().map(kid).collect()
    };
    let document = "/.well-known/attenuo-audit-keys.json";
    let (_, v) = a.get(document).await;
    assert_eq!(kids(&v), [k2.clone(), k1.clone()]);
    let (status, v) = b.get(document).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(code_of(&v), Some("not_leader"), "{v}");

    write("k3.pem", "previous_audit_key_paths", &["k2.pem", "k1.pem"]);
    let state = c.state.clone().unwrap();
    let out = tokio::task::spawn_blocking(move || {
        state
            .leadership
            .with_lease_for_tests(|l| l.reconnect_from_timeline_for_tests(None))
    })
    .await
    .unwrap();
    assert!(out.is_some(), "c has a lease");
    assert_eq!(c.try_tick().await, Ok(Role::Standby));

    // Any standby whose timer runs takes a lease that ran out, and looks at its files only
    // then: `c`, whose files nobody accepted, does not take it before `b`.
    c.state().leadership.pause_ticks(true);
    let _stalled = a.stall();
    accept_files(&b).await;
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(b.ready().await, Some(2));
    let (_, v) = b.get(document).await;
    assert_eq!(kids(&v), [k3.clone(), k2.clone(), k1.clone()]);
    let (_, v) = b.get("/.well-known/jwks.json").await;
    assert_eq!(kids(&v), [k3]);
    let (_, v) = b.get("/admin/audit/verify").await;
    assert_eq!(v["ok"], true, "{v}");
    for kid in [&k1, &k2] {
        assert!(!signed_by(&b, kid).await.is_empty());
    }
    let new = b.mint_root().await;
    for (token, expected) in [
        (&by_k1, StatusCode::UNAUTHORIZED),
        (&by_k2, StatusCode::UNAUTHORIZED),
        (&new, StatusCode::OK),
    ] {
        let (status, v) = b.send("POST", "/token/renew", token, &[], &json!({})).await;
        assert_eq!(status, expected, "{v}");
    }
}

/// Plan PR 8: what the sink delivers is kept in the database, so a new leader ships again
/// only the newest checkpoint no node delivered, not every checkpoint at each term. `a`'s
/// deliveries are recorded; `b` takes over (its promotion record signs no checkpoint, at
/// `checkpoint_every` 1000) and ships nothing `a` delivered; `b`'s own deliveries are
/// recorded under its node id.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_leader_ships_again_only_a_checkpoint_not_yet_delivered() {
    let Some(mut db) =
        Db::new("a_new_leader_ships_again_only_a_checkpoint_not_yet_delivered").await
    else {
        return;
    };
    let (hook, _receiver) = with_reference_every(&mut db, 1000).await;
    let a = db.node("a").await;
    let b = db.node("b").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));
    a.mint_root().await;
    let (status, v) = a.get("/admin/audit/checkpoint").await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let newest_of_a = checkpoint_kids(&a).await.last().unwrap().0;
    assert!(
        eventually(|| delivered_in_db(&db) >= newest_of_a).await,
        "a's delivery of {newest_of_a} was not recorded"
    );
    let shipped = |from: usize| -> Vec<u64> {
        hook.accepted()[from..]
            .iter()
            .filter_map(|b| b[0]["checkpoint"]["seq"].as_u64())
            .collect()
    };
    let recorded = delivered_in_db(&db);
    let before = hook.accepted().len();
    fail_over(&a, &b, 2).await;
    // `b` signs a checkpoint of its own and it is shipped; the newest checkpoint of `a`,
    // shipped again at the start of `b`'s term, would have come first. (Whether the sink
    // starts `b`'s term before or after this checkpoint is up to its thread, so the rule
    // itself is tested in `state::tests`.)
    let (status, v) = b.get("/admin/audit/checkpoint").await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert!(eventually(|| shipped(before).iter().any(|&s| s > recorded)).await);
    let again: Vec<u64> = shipped(before)
        .into_iter()
        .filter(|&s| s <= recorded)
        .collect();
    assert!(
        again.is_empty(),
        "shipped again: {again:?} (recorded through {recorded})"
    );
    let newest_of_b = checkpoint_kids(&b).await.last().unwrap().0;
    assert!(eventually(|| delivered_in_db(&db) >= newest_of_b).await);
    let mut by_b = 0;
    db.admin
        .with_raw_tx(|tx| {
            by_b = tx.value_i64(
                "SELECT count(*) FROM checkpoint_deliveries WHERE node_id LIKE 'b/%' AND epoch = 2",
            )?;
            Ok(())
        })
        .unwrap();
    if by_b == 0 {
        let mut rows = String::new();
        db.admin
            .with_raw_tx(|tx| {
                rows = tx.value_text(
                    "SELECT string_agg(kind || ':' || seq || ':' || node_id || ':' || epoch, ' ') \
                     FROM checkpoint_deliveries",
                )?;
                Ok(())
            })
            .unwrap();
        panic!("b's deliveries are not recorded: {rows}");
    }
    // The takeover's check passed (the promotion record keeps only a digest of its
    // arguments, which name it).
    let v = cluster(&b).await;
    assert_eq!(v["replication"]["mode"], "storage", "{v}");
    assert_eq!(v["replication"]["rollback_reference"], "required", "{v}");
    assert_eq!(v["replication"]["reference"], "webhook", "{v}");
    assert_eq!(
        v["replication"]["last_full_check"]["when"], "takeover",
        "{v}"
    );
    assert_eq!(v["replication"]["last_full_check"]["result"], "ok", "{v}");
    assert_eq!(v["replication"]["rollback_detected"], false, "{v}");
}

/// Deliveries that name a key no node holds: a node that starts goes by what the sink answers,
/// and its metrics count that no delivery of the chain is known.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_chain_with_no_delivery_that_counts_is_counted() {
    let Some(mut db) = Db::new("a_chain_with_no_delivery_that_counts_is_counted").await else {
        return;
    };
    let (_hook, _receiver) = with_reference(&mut db).await;
    let a = db.node("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    a.mint_root().await;
    let (status, v) = a.get("/admin/audit/checkpoint").await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let newest = checkpoint_kids(&a).await.last().unwrap().0;
    assert!(eventually(|| delivered_in_db(&db) >= newest).await);
    let unknown = |node: &Node| metric(node, "cluster_deliveries_unknown_total");
    let b = db.node("b").await;
    assert_eq!(unknown(&b), 0);
    db.admin
        .with_raw_tx(|tx| {
            tx.batch(
                "ALTER TABLE checkpoint_deliveries DISABLE TRIGGER USER; \
                 UPDATE checkpoint_deliveries SET kid = 'gone'; \
                 ALTER TABLE checkpoint_deliveries ENABLE TRIGGER USER",
            )
        })
        .unwrap();
    let c = db.node("c").await;
    assert!(unknown(&c) > 0);
}

/// Plan PR 8: the sink holds a checkpoint the database does not (it lost the entries, as a
/// failover to a standby that was behind does). A standby that takes over runs the full check
/// and refuses: it never leads, and answers `503 audit_rollback_detected`; a node that starts
/// against that database does not start.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_database_behind_the_sink_refuses_the_takeover_and_the_start() {
    let Some(mut db) =
        Db::new("a_database_behind_the_sink_refuses_the_takeover_and_the_start").await
    else {
        return;
    };
    let (hook, _receiver) = with_reference(&mut db).await;
    let a = db.node("a").await;
    let b = db.node("b").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));
    a.mint_root().await;
    let head = head_of(&a).await;
    assert!(
        eventually(|| delivered_in_db(&db) > 0).await,
        "no delivery recorded"
    );
    // First the sink holds a checkpoint under a key no node trusts: it is no reference, so
    // the takeover cannot be checked (a delivery is recorded) and is refused, with no
    // rollback found.
    hook.plant(&shipped_ahead_by(&db, "k2.pem", head + 10));
    b.state().leadership.pause_ticks(false);
    a.let_run_out().await;
    assert!(eventually(|| a.serving().is_none()).await);
    let checks = || metric(&b, "cluster_rollback_checks_total");
    let before = checks();
    let deadline = Instant::now() + Duration::from_secs(30);
    while checks() == before && Instant::now() < deadline {
        let _ = b.ready().await;
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let v = cluster(&b).await;
    assert_eq!(
        v["replication"]["last_full_check"]["result"], "unavailable",
        "{v}"
    );
    assert!(
        v["replication"]["last_full_check"]["detail"]
            .as_str()
            .is_some_and(|d| d.contains("does not verify")),
        "{v}"
    );
    assert!(b.state().leadership.rollback_detected().is_none());
    assert_eq!(b.serving(), None);
    // Then a checkpoint the node's key signed: the database is behind it. The standby's
    // files also differ from the digests in force now: the rollback check runs before the
    // digest check, so no refusal record (nor any other) is chained onto the database that
    // lost commits.
    hook.plant(&shipped_ahead(&db, head + 10));
    db.write_policy("forbid(principal, action, resource);");
    let written = || {
        let mut n = (0, 0, 0);
        db.admin
            .with_raw_tx(|tx| {
                n = (
                    tx.value_i64("SELECT coalesce(max(seq), 0) FROM audit")?,
                    tx.value_i64("SELECT count(*) FROM cluster_in_force")?,
                    tx.value_i64("SELECT count(*) FROM audit_key_ceilings")?,
                );
                Ok(())
            })
            .unwrap();
        n
    };
    let before_rollback = written();
    let deadline = Instant::now() + Duration::from_secs(30);
    while b.state().leadership.rollback_detected().is_none() && Instant::now() < deadline {
        // A request would run the owed takeover; so does this.
        let _ = b.ready().await;
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        b.state().leadership.rollback_detected().is_some(),
        "the takeover's check found nothing: {}",
        cluster(&b).await
    );
    let why = b.state().leadership.rollback_detected().unwrap();
    assert!(why.contains("below the checkpoint"), "{why}");
    assert_eq!(b.ready().await, None, "b serves");
    assert_eq!(
        written(),
        before_rollback,
        "the refused takeover wrote to the database"
    );
    let (status, v) = b.get("/admin/audit").await;
    assert_eq!(
        (status, code_of(&v)),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Some("audit_rollback_detected")
        ),
        "{v}"
    );
    assert_eq!(metric(&b, "cluster_rollback_detected"), 1);
    let (status, v) = b.get("/readyz").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert_eq!(v["checks"]["rollback"], "detected", "{v}");
    let v = cluster(&b).await;
    assert_eq!(v["replication"]["rollback_detected"], true, "{v}");
    assert_eq!(
        v["replication"]["last_full_check"]["result"], "rollback",
        "{v}"
    );
    // For good: it never leads again in this process.
    for _ in 0..3 {
        let _ = b.try_tick().await;
        assert_eq!(b.serving(), None);
    }
    // A node started now does not start.
    let err = db.try_node("c").await.err().expect("c must not start");
    assert!(err.contains("audit_rollback_detected"), "{err}");
    assert_eq!(metric(&a, "cluster_rollback_detected"), 0);
}

/// Plan PR 8: a node stops serving the moment it finds a rollback, before its lease thread
/// steps down. Here the lease thread is stalled, so the fence still admits the term; the
/// node serves nothing all the same and answers `503 audit_rollback_detected`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rollback_stops_serving_before_the_lease_steps_down() {
    let Some(db) = Db::new("a_rollback_stops_serving_before_the_lease_steps_down").await else {
        return;
    };
    let a = db.node("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let stall = a.stall();
    a.state()
        .leadership
        .found_rollback("the head is behind the sink");
    assert!(
        a.fence().admitted().is_some(),
        "the lease has not stepped down"
    );
    assert_eq!(a.serving(), None);
    let (status, v) = a.get("/admin/audit/checkpoint").await;
    assert_eq!(
        (status, code_of(&v)),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Some("audit_rollback_detected")
        ),
        "{v}"
    );
    drop(stall);
}

/// Plan PR 8, the cheap check: the database loses its newest entries (made here by the
/// schema's owner with the triggers off). The leader and a running standby that saw the head
/// find it at their next tick, with no reference; neither leads again in this process, and
/// both answer `503 audit_rollback_detected`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_head_that_moved_back_stops_the_leader_and_a_running_standby() {
    let Some(db) = Db::new("a_head_that_moved_back_stops_the_leader_and_a_running_standby").await
    else {
        return;
    };
    checkpoint_every(&db, 1);
    let a = db.node("a").await;
    let b = db.node("b").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));
    a.mint_root().await;
    a.mint_root().await;
    let head = head_of(&a).await;
    assert!(head > 2);
    // Both nodes see the head.
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.tick().await, Role::Standby);
    let keep = head - 2;
    db.admin
        .execute_batch(&format!(
            "SET session_replication_role = replica; \
             DELETE FROM checkpoints WHERE seq > {keep}; DELETE FROM audit WHERE seq > {keep}; \
             UPDATE audit_head SET seq = {keep}, \
             entry_hash = (SELECT entry_hash FROM audit WHERE seq = {keep}); \
             SET session_replication_role = origin"
        ))
        .unwrap();
    let out = a.try_tick().await;
    assert!(out.is_err(), "{out:?}");
    assert!(b.try_tick().await.is_err());
    for node in [&a, &b] {
        assert!(node.state().leadership.rollback_detected().is_some());
        assert_eq!(node.serving(), None);
        let (status, v) = node.get("/admin/audit").await;
        assert_eq!(
            (status, code_of(&v)),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Some("audit_rollback_detected")
            ),
            "{v}"
        );
        assert_eq!(metric(node, "cluster_rollback_detected"), 1);
    }
    db.run_out();
    assert!(b.try_tick().await.is_err());
    assert_eq!(b.serving(), None, "the standby took over");
}

/// Plan PR 8: `[store] replication = "synchronous"` is checked at every tick. Settings that do
/// not give it keep the node from leading; once they do, it leads; when they change back, the
/// leader steps down at its next tick and says why in `GET /admin/cluster` and the metrics.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_leader_steps_down_when_the_replication_settings_change() {
    let Some(mut db) = Db::new("the_leader_steps_down_when_the_replication_settings_change").await
    else {
        return;
    };
    db.config.replication = Some(attenuo_audit::ReplicationMode::Synchronous);
    let a = db.node("a").await;
    let set = |node: &Node, names: &str| {
        let names = names.to_owned();
        node.state()
            .leadership
            .with_lease_for_tests(move |l| {
                l.override_settings_for_tests(Some(("on".into(), names)));
            })
            .unwrap();
    };
    set(&a, "");
    assert!(a.try_tick().await.is_err());
    assert_eq!(a.serving(), None);
    assert_eq!(metric(&a, "cluster_replication_refused"), 1);
    let (_, v) = a.get("/readyz").await;
    assert_eq!(v["checks"]["replication"], "refused", "{v}");
    let v = cluster(&a).await;
    assert_eq!(v["replication"]["mode"], "synchronous", "{v}");
    assert_eq!(v["replication"]["ok"], false, "{v}");
    assert!(v["replication"]["refused"].is_string(), "{v}");
    set(&a, "FIRST 1 (s1)");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    assert_eq!(metric(&a, "cluster_replication_refused"), 0);
    let v = cluster(&a).await;
    assert_eq!(v["replication"]["ok"], true, "{v}");
    assert_eq!(
        v["replication"]["settings"]["synchronous_commit"], "on",
        "{v}"
    );
    set(&a, "");
    assert!(a.try_tick().await.is_err());
    assert_eq!(a.serving(), None, "the leader did not step down");
    let mut given_up = 0;
    db.admin
        .with_raw_tx(|tx| {
            given_up =
                tx.value_i64("SELECT (lease_until = '-infinity')::int::bigint FROM cluster_lease")?;
            Ok(())
        })
        .unwrap();
    assert_eq!(given_up, 1, "the lease was not given up");
    assert_eq!(metric(&a, "cluster_replication_refused"), 1);
}

/// Plan PR 8: after the leader's lease connection was opened again, the full check runs
/// before the new connection is used: a database now behind the sink stops the node for good.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lease_connection_opened_again_runs_the_full_check() {
    let Some(mut db) = Db::new("a_lease_connection_opened_again_runs_the_full_check").await else {
        return;
    };
    let (hook, _receiver) = with_reference(&mut db).await;
    let a = db.node("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    a.mint_root().await;
    let checks = |node: &Node| metric(node, "cluster_rollback_checks_total");
    let before = checks(&a);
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
    let head = head_of(&a).await;
    hook.plant(&shipped_ahead(&db, head + 10));
    db.admin
        .execute_batch(&format!("SELECT pg_terminate_backend({pid})"))
        .unwrap();
    // The tick that meets the dead connection fails; the next opens a new one and checks.
    let deadline = Instant::now() + Duration::from_secs(30);
    while a.state().leadership.rollback_detected().is_none() && Instant::now() < deadline {
        let _ = a.try_tick().await;
    }
    assert!(
        a.state().leadership.rollback_detected().is_some(),
        "no check found it"
    );
    assert!(checks(&a) > before);
    assert_eq!(a.serving(), None);
    let v = cluster(&a).await;
    assert_eq!(
        v["replication"]["last_full_check"]["when"], "reconnect",
        "{v}"
    );
}

/// Plan PR 8, the same rule when the call that meets the broken connection is not the tick's
/// gate: a backend that ended may be seen only after the gate looked (the client reads the
/// server's `FATAL` at its next poll), and the call that then opens a new connection must
/// still have the full check run before the new connection is used. Here a call made after
/// the backend is surely gone (`backend_pid`) opens the new connection, as a renewal does
/// when the gate missed the end: the next tick runs the check and finds the database behind
/// the sink.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lease_connection_opened_again_after_the_gate_looked_runs_the_full_check() {
    let Some(mut db) =
        Db::new("a_lease_connection_opened_again_after_the_gate_looked_runs_the_full_check").await
    else {
        return;
    };
    let (hook, _receiver) = with_reference(&mut db).await;
    let a = db.node("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    a.mint_root().await;
    let checks = |node: &Node| metric(node, "cluster_rollback_checks_total");
    let before = checks(&a);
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
    let head = head_of(&a).await;
    hook.plant(&shipped_ahead(&db, head + 10));
    db.admin
        .execute_batch(&format!("SELECT pg_terminate_backend({pid})"))
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let mut alive = 0;
        db.admin
            .with_raw_tx(|tx| {
                alive = tx.value_i64(&format!(
                    "SELECT count(*) FROM pg_stat_activity WHERE pid = {pid}"
                ))?;
                Ok(())
            })
            .unwrap();
        if alive == 0 {
            break;
        }
        assert!(Instant::now() < deadline, "the backend did not end");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let la = a.state.clone().unwrap();
    let new_pid = tokio::task::spawn_blocking(move || {
        la.leadership
            .with_lease_for_tests(|l| l.backend_pid())
            .unwrap()
            .unwrap()
    })
    .await
    .unwrap();
    assert_ne!(new_pid, pid, "the connection was not opened again");
    // One tick: it must not renew on the new connection before the check.
    let _ = a.try_tick().await;
    assert!(
        a.state().leadership.rollback_detected().is_some(),
        "the new connection was used with no check"
    );
    assert!(checks(&a) > before);
    assert_eq!(a.serving(), None);
}

/// Plan PR 9: a node does not start on a schema an `attenuo store import` began to fill and
/// did not finish (its marker `pending`), and never takes the lease there; once the marker
/// says `done`, a node starts and leads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_does_not_start_on_an_unfinished_import() {
    let Some(db) = Db::new("a_node_does_not_start_on_an_unfinished_import").await else {
        return;
    };
    db.admin
        .execute_batch(
            "INSERT INTO audit_meta (key, value) \
             VALUES ('import_from_sqlite', '{\"state\":\"pending\"}')",
        )
        .unwrap();
    let err = db.try_node("a").await.err().expect("a must not start");
    assert!(err.contains("did not finish"), "{err}");
    let epoch = db
        .admin
        .with_raw_tx(|tx| tx.value_i64("SELECT epoch FROM cluster_epoch WHERE id = 1"))
        .unwrap();
    assert_eq!(epoch, 0, "no node took the lease");
    db.admin
        .execute_batch(
            "UPDATE audit_meta SET value = '{\"state\":\"done\"}' \
             WHERE key = 'import_from_sqlite'",
        )
        .unwrap();
    let a = db.node("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
}

// ---------------------------------------------------------------------------------------
// Random failovers under load with a reference model (plan PR 10, the history checker).
// ---------------------------------------------------------------------------------------

/// A small seeded generator (xorshift64*), so a schedule is replayed from its seed alone.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// The seed of a schedule: `ATTENUO_FAULT_SEED`, else one from the clock, printed so a
/// failing run can be replayed.
fn schedule_seed(test: &str) -> u64 {
    let seed = std::env::var("ATTENUO_FAULT_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(1)
        });
    eprintln!("{test}: seed {seed} (replay with ATTENUO_FAULT_SEED={seed})");
    seed
}

/// The number of steps of a schedule: `ATTENUO_FAULT_STEPS`, else `default`.
fn schedule_steps(default: usize) -> usize {
    std::env::var("ATTENUO_FAULT_STEPS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(default)
}

/// What must be true of one lease, by the model.
#[derive(Debug, Clone)]
struct ModelLease {
    token: String,
    lease: String,
    /// Calls allowed so far (each charged once).
    used: i64,
    /// A revocation was acknowledged (`200`).
    revoked: bool,
}

/// The calls a lease may make (`limits.calls`).
const MODEL_LIMIT: i64 = 3;

/// The reference model: what the operations acknowledged so far make true, compared after
/// every step with what the database and the leader say.
#[derive(Default)]
struct Model {
    leases: Vec<ModelLease>,
    /// Revocations acknowledged.
    revocations: i64,
    /// The epoch the database is at.
    epoch: u64,
}

/// One step of a schedule.
#[derive(Debug, Clone, Copy)]
enum Step {
    Issue,
    Call(usize),
    Revoke(usize),
    /// A request sent to a node that is not the leader.
    Deposed(usize),
    /// The lease runs out and another node takes over (the old leader not told).
    Failover(usize),
    /// The leader's lease connection is killed, then the lease runs out and another node
    /// takes over.
    KillAndFailover(usize),
}

/// Check the model against the store (read outside any node) and the leader.
async fn check_model(db: &Db, nodes: &[Node], leader: usize, model: &Model, step: &str) {
    // At most one node serves the database's epoch; a node that serves an older one is
    // deposed and has not noticed (its requests are refused by the database).
    let serving: Vec<usize> = (0..nodes.len())
        .filter(|&i| nodes[i].serving() == Some(model.epoch))
        .collect();
    assert!(
        serving.len() <= 1,
        "{step}: two nodes serve epoch {}",
        model.epoch
    );
    assert_eq!(
        count(db, "SELECT epoch FROM cluster_epoch") as u64,
        model.epoch,
        "{step}: the epoch"
    );
    for m in &model.leases {
        let revoked = count(
            db,
            &format!(
                "SELECT count(*) FROM leases WHERE id = '{}' AND revoked_at IS NOT NULL",
                m.lease
            ),
        );
        // An acknowledged revocation is never lost (rule 5); no lease is revoked that the
        // model did not ask for.
        assert_eq!(revoked == 1, m.revoked, "{step}: lease {} revoked", m.lease);
        // Spend never above the limit (rule 3), and every charge has its record and the other
        // way round.
        let used = count(
            db,
            &format!(
                "SELECT coalesce(sum(used), 0)::bigint FROM budget_counters WHERE lease = '{}'",
                m.lease
            ),
        );
        let allowed = count(
            db,
            &format!(
                "SELECT count(*) FROM audit WHERE tool = 'read_file' AND decision = 'allow' \
                 AND kind = 'decision' AND leases LIKE '%{}%'",
                m.lease
            ),
        );
        assert!(
            used <= MODEL_LIMIT,
            "{step}: lease {} spent {used}",
            m.lease
        );
        assert_eq!(used, m.used, "{step}: lease {} counter", m.lease);
        assert_eq!(allowed, m.used, "{step}: lease {} allow records", m.lease);
    }
    assert_eq!(
        count(
            db,
            "SELECT count(*) FROM audit WHERE tool = 'admin.lease.revoke' AND decision = 'allow'"
        ),
        model.revocations,
        "{step}: revocation records"
    );
    // The chain: no gap, the head is the newest row, rows link, epochs never go back.
    let (n, lo, hi) = (
        count(db, "SELECT count(*) FROM audit"),
        count(db, "SELECT coalesce(min(seq), 0) FROM audit"),
        count(db, "SELECT coalesce(max(seq), 0) FROM audit"),
    );
    assert_eq!(n, hi - lo + 1, "{step}: a gap");
    assert_eq!(
        count(db, "SELECT seq FROM audit_head"),
        hi,
        "{step}: the head"
    );
    assert_eq!(
        count(
            db,
            "SELECT count(*) FROM audit a JOIN audit p ON p.seq = a.seq - 1 \
             WHERE a.prev_hash <> p.entry_hash OR a.epoch < p.epoch"
        ),
        0,
        "{step}: the chain does not link, or an epoch went back"
    );
    let (status, v) = nodes[leader].get("/admin/audit/verify").await;
    assert_eq!(status, StatusCode::OK, "{step}: {v}");
    assert_eq!(v["ok"], json!(true), "{step}: {v}");
}

/// Run a schedule of `steps` random steps over `n` nodes from `seed`.
async fn run_schedule(test: &str, n: usize, steps: usize) {
    let Some(db) = Db::new(test).await else {
        return;
    };
    let seed = schedule_seed(test);
    let mut rng = Rng::new(seed);
    let mut nodes = Vec::new();
    for i in 0..n {
        nodes.push(db.node(&format!("n{i}")).await);
    }
    assert_eq!(nodes[0].tick().await, Role::Leader { epoch: 1 });
    for node in &nodes[1..] {
        assert_eq!(node.tick().await, Role::Standby);
    }
    assert_eq!(nodes[0].ready().await, Some(1));
    for node in &nodes {
        node.state().leadership.pause_ticks(true);
    }
    let mut leader = 0;
    let mut model = Model {
        epoch: 1,
        ..Model::default()
    };
    // MCP sessions are per node: (node, lease index) -> session id.
    let mut sessions: std::collections::HashMap<(usize, usize), String> = Default::default();
    let mut history = Vec::new();
    let mut drawn = std::collections::BTreeSet::new();
    for i in 0..steps {
        // The leader renews, as its lease thread would (the threads are paused so the test
        // moves the lease).
        assert_eq!(
            nodes[leader].tick().await,
            Role::Leader { epoch: model.epoch },
            "seed {seed}, step {i}: the leader's renewal"
        );
        let others: Vec<usize> = (0..n).filter(|&j| j != leader).collect();
        // Every kind of step runs at least once: the last steps of a schedule take the kinds
        // it has not drawn yet.
        let unseen: Vec<usize> = [2, 5, 6, 7, 9]
            .into_iter()
            .filter(|k| !drawn.contains(k))
            .collect();
        let draw = if steps >= 8 && steps - i <= unseen.len() {
            unseen[0]
        } else {
            rng.below(10)
        };
        let step = match draw {
            _ if model.leases.is_empty() => Step::Issue,
            0 | 1 => Step::Issue,
            2..=4 => Step::Call(rng.below(model.leases.len())),
            5 => Step::Revoke(rng.below(model.leases.len())),
            6 => Step::Deposed(others[rng.below(others.len())]),
            7 | 8 => Step::Failover(others[rng.below(others.len())]),
            _ => Step::KillAndFailover(others[rng.below(others.len())]),
        };
        drawn.insert(match step {
            Step::Issue => 0,
            Step::Call(_) => 2,
            Step::Revoke(_) => 5,
            Step::Deposed(_) => 6,
            Step::Failover(_) => 7,
            Step::KillAndFailover(_) => 9,
        });
        let name = format!("seed {seed}, step {i}: {step:?} (leader n{leader})");
        history.push(name.clone());
        match step {
            Step::Issue => {
                let (status, v) = nodes[leader]
                    .send(
                        "POST",
                        "/admin/root-token",
                        ADMIN,
                        &[],
                        &json!({"subject": "alice", "issuer": "https://idp.example",
                                "agent": "planner",
                                "capabilities": [{"server": "github", "tool": "read_file",
                                                  "limits": {"calls": MODEL_LIMIT}}]}),
                    )
                    .await;
                assert_eq!(status, StatusCode::OK, "{name}: {v}");
                model.leases.push(ModelLease {
                    token: v["access_token"].as_str().unwrap().to_owned(),
                    lease: v["lease"].as_str().unwrap().to_owned(),
                    used: 0,
                    revoked: false,
                });
            }
            Step::Call(k) => {
                let m = model.leases[k].clone();
                let sid = match sessions.get(&(leader, k)) {
                    Some(s) => Some(s.clone()),
                    None => {
                        let resp = nodes[leader]
                            .client
                            .post(nodes[leader].main.url("/mcp/github"))
                            .header("accept", "application/json, text/event-stream")
                            .bearer_auth(&m.token)
                            .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                          "params": {}}))
                            .send()
                            .await
                            .unwrap();
                        let ok = resp.status() == StatusCode::OK;
                        assert_eq!(ok, !m.revoked, "{name}: initialize {}", resp.status());
                        resp.headers()
                            .get("mcp-session-id")
                            .map(|h| h.to_str().unwrap().to_owned())
                    }
                };
                if let Some(sid) = sid {
                    sessions.insert((leader, k), sid.clone());
                    let (_, v) = read_call(&nodes[leader], &m.token, &sid).await;
                    let allowed = v["result"].is_object();
                    // No allow after an acknowledged revocation (rule 1); every call within
                    // the limit is allowed, none past it.
                    let expect = !m.revoked && m.used < MODEL_LIMIT;
                    assert_eq!(allowed, expect, "{name}: {v}");
                    if allowed {
                        model.leases[k].used += 1;
                    }
                }
            }
            Step::Revoke(k) => {
                let lease = model.leases[k].lease.clone();
                let (status, v) = nodes[leader]
                    .send(
                        "POST",
                        &format!("/admin/leases/{lease}/revoke"),
                        ADMIN,
                        &[],
                        &json!({"reason": "model"}),
                    )
                    .await;
                assert_eq!(status, StatusCode::OK, "{name}: {v}");
                // Every acknowledged revocation is recorded, one that changed nothing too.
                assert_eq!(
                    v["revoked"].as_u64(),
                    Some(u64::from(!model.leases[k].revoked)),
                    "{name}: {v}"
                );
                model.revocations += 1;
                model.leases[k].revoked = true;
            }
            Step::Deposed(j) => {
                // A node that does not lead changes nothing and says so.
                let Some(k) = (!model.leases.is_empty()).then(|| rng.below(model.leases.len()))
                else {
                    continue;
                };
                let lease = model.leases[k].lease.clone();
                let (status, v) = nodes[j]
                    .send(
                        "POST",
                        &format!("/admin/leases/{lease}/revoke"),
                        ADMIN,
                        &[],
                        &json!({"reason": "deposed"}),
                    )
                    .await;
                assert_eq!(
                    (status, code_of(&v)),
                    (StatusCode::SERVICE_UNAVAILABLE, Some("not_leader")),
                    "{name}: {v}"
                );
                if let Some(sid) = sessions.get(&(j, k)).cloned() {
                    let token = model.leases[k].token.clone();
                    let (_, v) = read_call(&nodes[j], &token, &sid).await;
                    assert!(v["result"].is_null(), "{name}: a deposed node allowed: {v}");
                }
            }
            Step::Failover(j) | Step::KillAndFailover(j) => {
                if matches!(step, Step::KillAndFailover(_)) {
                    let state = nodes[leader].state.clone().unwrap();
                    let pid = tokio::task::spawn_blocking(move || {
                        state
                            .leadership
                            .with_lease_for_tests(|l| l.backend_pid())
                            .unwrap()
                            .unwrap()
                    })
                    .await
                    .unwrap();
                    db.admin
                        .execute_batch(&format!("SELECT pg_terminate_backend({pid})"))
                        .unwrap();
                }
                db.run_out();
                model.epoch += 1;
                assert_eq!(
                    nodes[j].tick().await,
                    Role::Leader { epoch: model.epoch },
                    "{name}"
                );
                assert_eq!(nodes[j].ready().await, Some(model.epoch), "{name}");
                // The old leader is told at its next tick, or not at all (half the time),
                // so later steps meet a deposed node that has not noticed.
                if rng.below(2) == 0 {
                    let _ = nodes[leader].try_tick().await;
                }
                leader = j;
            }
        }
        check_model(&db, &nodes, leader, &model, &name).await;
    }
    eprintln!("{test}: {} steps passed, seed {seed}", history.len());
}

/// Two nodes, a seeded schedule of issues, calls, revocations, requests to the deposed node
/// and failovers (some after the leader's lease connection is killed), each step checked
/// against the model: no allow after an acknowledged revocation, spend never past its limit
/// and every charge with its record, every acknowledged revocation in the store and the
/// chain, at most one node serving the database's epoch, a deposed node refusing with
/// `not_leader`, and a chain with no gap that verifies. `ATTENUO_FAULT_SEED` replays a seed,
/// `ATTENUO_FAULT_STEPS` sets the length (default 24).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn random_failovers_under_load_on_two_nodes_keep_the_model() {
    run_schedule(
        "random_failovers_under_load_on_two_nodes_keep_the_model",
        2,
        schedule_steps(24),
    )
    .await;
}

/// The same with three nodes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn random_failovers_under_load_on_three_nodes_keep_the_model() {
    run_schedule(
        "random_failovers_under_load_on_three_nodes_keep_the_model",
        3,
        schedule_steps(24),
    )
    .await;
}

/// The long run: `cargo test -p attenuo-server --features postgres --test cluster_postgres
/// -- --ignored random_failovers_soak`, 400 steps on three nodes unless `ATTENUO_FAULT_STEPS`
/// says otherwise.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "a long soak; run it by hand (docs/design/postgres-fault-suite.md)"]
async fn random_failovers_soak() {
    run_schedule("random_failovers_soak", 3, schedule_steps(400)).await;
}

// ---- Plan PR 10: the gaps the earlier PRs left untested.

/// The approval expiry watch across a failover (plan PR 7b-2b, untested until PR 10): an
/// approval opened on `a`, whose `approval.pending` notice the receiver refuses, is still
/// pending when `b` takes over. `b` reads the pending approvals at the start of its term and
/// sends `approval.expired` once it is due; `a`, deposed, sends nothing. Each notice reaches
/// the receiver once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_approval_expiry_watch_carries_over_a_failover() {
    let Some(db) = Db::new("the_approval_expiry_watch_carries_over_a_failover").await else {
        return;
    };
    db.write_policy(
        "@id(\"allow\")\npermit(principal, action, resource);\n\n\
         @id(\"ask\")\n@obligation(\"approval\")\nforbid(principal, action, resource)\n\
         when { !context.approval.present };",
    );
    let (hook, _receiver, url) = Hook::start().await;
    let env = "ATTENUO_TEST_CLUSTER_APPROVAL_NOTIFY_SECRET";
    std::env::set_var(env, "cluster-approval-".repeat(3));
    // Fifteen seconds: long enough for the failover to end first, so the expiry is `b`'s to
    // find (checked below, not assumed).
    let extra = format!(
        "[approvals]\nttl_seconds = 15\n\n\
         [approvals.notify]\nurl = {url:?}\nsecret_env = {env:?}\ninitial_backoff_ms = 20\n\
         max_backoff_seconds = 1\nmax_attempts = 1000\n"
    );
    db.write_config(&Files {
        extra: &extra,
        ..Files::default()
    });
    let a = db.node("a").await;
    let b = db.node("b").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));

    let (status, v) = a
        .send(
            "POST",
            "/admin/root-token",
            ADMIN,
            &[],
            &json!({"subject": "alice", "issuer": "https://idp.example", "agent": "planner",
                    "capabilities": [{"server": "github", "tool": "read_file"}]}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let token = v["access_token"].as_str().unwrap().to_owned();
    let sid = a.initialize(&token).await;
    let (_, v) = read_call(&a, &token, &sid).await;
    let id = v["error"]["data"]["approval_id"]
        .as_str()
        .unwrap_or_else(|| panic!("the call was not gated: {v}"))
        .to_owned();
    assert!(eventually(|| hook.seen() >= 1).await, "a never tried");

    fail_over(&a, &b, 2).await;
    let mut left = 0;
    db.admin
        .with_raw_tx(|tx| {
            left = tx.value_i64(&format!(
                "SELECT (expires_at::timestamptz > clock_timestamp())::int FROM approvals \
                 WHERE id = '{id}' AND state = 'pending'"
            ))?;
            Ok(())
        })
        .unwrap();
    assert_eq!(
        left, 1,
        "the approval expired before the failover ended; the test needs a longer ttl"
    );
    hook.accept();
    let of = |kind: &str| -> usize {
        hook.accepted()
            .iter()
            .flatten()
            .filter(|n| n["type"] == kind && n["approval_id"] == id.as_str())
            .count()
    };
    assert!(
        eventually(|| of("approval.expired") >= 1).await,
        "no approval.expired after the failover: {:?}",
        hook.accepted()
    );
    assert!(eventually(|| metric(&b, "approval_notify_delivered_total") == 2).await);
    assert_eq!(of("approval.pending"), 1, "{:?}", hook.accepted());
    assert_eq!(of("approval.expired"), 1, "{:?}", hook.accepted());
    assert_eq!(
        metric(&a, "approval_notify_delivered_total"),
        0,
        "the deposed leader delivered"
    );
}

/// The re-ship rule of plan PR 8, through a hook: the receiver accepts `a`'s newest
/// checkpoint but its delivery cannot be recorded (a trigger refuses every row of
/// `checkpoint_deliveries` that `a` writes, counting each refusal in a sequence, which no
/// rollback undoes).
/// No node can tell it was delivered, so `b` ships it again at the start of its term and
/// records the delivery; a second copy at the receiver is harmless.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_checkpoint_delivered_but_not_recorded_is_shipped_again_by_the_next_leader() {
    let Some(mut db) =
        Db::new("a_checkpoint_delivered_but_not_recorded_is_shipped_again_by_the_next_leader")
            .await
    else {
        return;
    };
    let (hook, _receiver) = with_reference_every(&mut db, 1000).await;
    let a = db.node("a").await;
    let b = db.node("b").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));
    a.mint_root().await;
    db.admin
        .execute_batch(
            "CREATE SEQUENCE test_refused; \
             CREATE FUNCTION test_refuse_delivery() RETURNS trigger LANGUAGE plpgsql \
             SECURITY DEFINER AS $$ BEGIN PERFORM nextval('test_refused'); \
             RAISE EXCEPTION 'test: not recorded'; END $$; \
             CREATE TRIGGER test_refuse_delivery BEFORE INSERT ON checkpoint_deliveries \
             FOR EACH ROW WHEN (NEW.node_id LIKE 'a/%') EXECUTE FUNCTION test_refuse_delivery();",
        )
        .unwrap();
    let refused = || -> i64 {
        let mut n = 0;
        db.admin
            .with_raw_tx(|tx| {
                n = tx.value_i64(
                    "SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM test_refused",
                )?;
                Ok(())
            })
            .unwrap();
        n
    };
    let recorded = delivered_in_db(&db);
    let before = refused();
    let (status, v) = a.get("/admin/audit/checkpoint").await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let newest_of_a = checkpoint_kids(&a).await.last().unwrap().0;
    assert!(newest_of_a > recorded);
    let copies = |seq: u64| -> usize {
        hook.accepted()
            .iter()
            .flatten()
            .filter(|c| c["checkpoint"]["seq"].as_u64() == Some(seq))
            .count()
    };
    // `a` ships it (once, or twice when its sink's term began after the checkpoint was
    // signed: delivery is at least once), and every record of it is refused.
    assert!(
        eventually(|| copies(newest_of_a) >= 1).await,
        "a did not ship it"
    );
    assert!(
        eventually(|| refused() > before).await,
        "no record was tried"
    );
    assert_eq!(delivered_in_db(&db), recorded);
    fail_over(&a, &b, 2).await;
    assert!(
        eventually(|| copies(newest_of_a) >= 2).await,
        "b did not ship it again: {:?}",
        hook.accepted()
    );
    assert!(eventually(|| delivered_in_db(&db) >= newest_of_a).await);
    let mut by_b = 0;
    db.admin
        .with_raw_tx(|tx| {
            by_b = tx.value_i64(&format!(
                "SELECT count(*) FROM checkpoint_deliveries \
                 WHERE kind = 'checkpoint' AND seq = {newest_of_a} AND node_id LIKE 'b/%' \
                 AND epoch = 2"
            ))?;
            Ok(())
        })
        .unwrap();
    assert_eq!(by_b, 1, "b did not record the delivery");
}

/// A takeover writes one record (finding L2): its reloads are listed in its promotion record,
/// not written as records of their own. A database that refuses every reload record (a
/// trigger) does not stop the takeover, and the term's log starts with its promotion and
/// holds no reload record of it. (Before, each held reload record was written after the
/// promotion in its own transaction, and a failure left the promotion record with only some
/// reload records after it, in a term that never served.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_writes_its_reloads_in_its_promotion_record() {
    let Some(db) = Db::new("a_takeover_writes_its_reloads_in_its_promotion_record").await else {
        return;
    };
    let (a, b) = two_paused(&db).await;
    let head = head_of(&a).await;
    db.admin
        .execute_batch(
            "CREATE FUNCTION test_refuse_held() RETURNS trigger LANGUAGE plpgsql AS $$ \
             BEGIN RAISE EXCEPTION 'test: no reload record'; END $$; \
             CREATE TRIGGER test_refuse_held BEFORE INSERT ON audit FOR EACH ROW \
             WHEN (NEW.tool LIKE 'admin.%.reload') EXECUTE FUNCTION test_refuse_held();",
        )
        .unwrap();
    drop(a);
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(
        eventually_serving(&b).await,
        Some(2),
        "a takeover wrote a reload record of its own"
    );
    assert_eq!(takeover_count(&b, false), 0);
    db.admin
        .execute_batch("DROP TRIGGER test_refuse_held ON audit; DROP FUNCTION test_refuse_held();")
        .unwrap();
    let records = records_after(&b, head).await;
    assert_eq!(records[0].0, PROMOTE, "{records:#?}");
    assert_eq!(records[0].2, "allow", "{records:#?}");
    assert_no_reload_record(&records);
    let (status, v) = b.get("/admin/audit/verify").await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["ok"], json!(true), "{v}");
}

/// The audit record ids after `head`.
async fn record_ids_after(node: &Node, head: u64) -> Vec<String> {
    let (status, v) = node
        .get(&format!(
            "/admin/audit?from={}&limit=500&order=asc",
            head + 1
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    v["entries"]
        .as_array()
        .unwrap_or_else(|| panic!("{v}"))
        .iter()
        .filter_map(|e| e["record"]["id"].as_str().map(str::to_owned))
        .collect()
}

/// An admin revocation whose unit cannot commit is made again with its record pending (plan
/// PR 7b-2c), and waits for that record to be chained up to the append timeout (ADR-0037
/// section 5, plan PR 11). Chained in time, the answer names it with `audit_pending` false.
/// Still pending then (the chain refuses it), the revocation stands, the answer names the
/// record it will have with `"audit_pending": true`, and the record is chained once the log
/// takes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_admin_revocation_answers_audit_pending_until_its_record_is_chained() {
    let Some(db) =
        Db::new("an_admin_revocation_answers_audit_pending_until_its_record_is_chained").await
    else {
        return;
    };
    let a = db.node("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let revoke = || async {
        a.send(
            "POST",
            "/admin/leases/revoke",
            ADMIN,
            &[],
            &json!({"user": "alice", "reason": "test"}),
        )
        .await
    };

    // The unit's record is refused once; the pending record's drain passes.
    a.mint_root().await;
    let head = head_of(&a).await;
    db.admin
        .execute_batch(
            "CREATE SEQUENCE test_once; \
             CREATE FUNCTION test_refuse() RETURNS trigger LANGUAGE plpgsql AS $$ \
             BEGIN IF nextval('test_once') = 1 THEN RAISE EXCEPTION 'test: refused once'; \
             END IF; RETURN NEW; END $$; \
             CREATE TRIGGER test_refuse BEFORE INSERT ON audit FOR EACH ROW \
             WHEN (NEW.tool = 'admin.lease.revoke') EXECUTE FUNCTION test_refuse();",
        )
        .unwrap();
    let (status, v) = revoke().await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["revoked_count"], json!(1), "{v}");
    assert_eq!(v["audit_pending"], json!(false), "{v}");
    let id = v["audit_id"].as_str().unwrap_or_else(|| panic!("{v}"));
    assert!(record_ids_after(&a, head).await.iter().any(|r| r == id));
    unrefuse(&db, "audit");

    // Refused for 1.5 seconds, well inside the append timeout (10 s): the first drain fails,
    // a later one within the wait chains it, and the answer is not pending.
    a.mint_root().await;
    let head = head_of(&a).await;
    db.admin
        .execute_batch(
            "DO $do$ BEGIN EXECUTE format( \
               'CREATE FUNCTION test_refuse() RETURNS trigger LANGUAGE plpgsql AS %L', \
               'BEGIN IF clock_timestamp() < ' \
               || quote_literal((clock_timestamp() + interval '1500 milliseconds')::text) \
               || '::timestamptz THEN RAISE EXCEPTION ''test: refused for a while''; END IF; \
                RETURN NEW; END'); END $do$; \
             CREATE TRIGGER test_refuse BEFORE INSERT ON audit FOR EACH ROW \
             WHEN (NEW.tool = 'admin.lease.revoke') EXECUTE FUNCTION test_refuse();",
        )
        .unwrap();
    let (status, v) = revoke().await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["revoked_count"], json!(1), "{v}");
    assert_eq!(v["audit_pending"], json!(false), "{v}");
    let id = v["audit_id"].as_str().unwrap_or_else(|| panic!("{v}"));
    assert!(record_ids_after(&a, head).await.iter().any(|r| r == id));
    unrefuse(&db, "audit");

    // Refused for as long as the trigger is there: pending past the wait.
    a.mint_root().await;
    let head = head_of(&a).await;
    refuse(&db, "audit", "NEW.tool = 'admin.lease.revoke'");
    let (status, v) = revoke().await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["revoked_count"], json!(1), "{v}");
    assert_eq!(v["audit_pending"], json!(true), "{v}");
    let id = v["audit_id"]
        .as_str()
        .unwrap_or_else(|| panic!("{v}"))
        .to_owned();
    assert_eq!(
        count(&db, "SELECT count(*) FROM audit_pending"),
        1,
        "the record is durable"
    );
    unrefuse(&db, "audit");
    let chained = eventually_async(|| {
        let id = id.clone();
        let a = &a;
        async move { record_ids_after(a, head).await.contains(&id) }
    })
    .await;
    assert!(chained, "the pending record was never chained");
}

/// Poll the async `check` until it holds, at most 30 s.
async fn eventually_async<F, Fut>(mut check: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if check().await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

/// A request whose audit record would hold the character U+0000, which the Postgres store
/// cannot record, is denied before its record is built (plan PR 11, the PR 6 note on U+0000):
/// a root token for such a subject is refused with `invalid_subject` and writes nothing; a
/// `tools/call` of such a name is denied `invalid_name`, and its deny record names the tool
/// without the character, so the refusal is in the log.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_whose_record_would_hold_nul_is_denied_before_its_record() {
    let Some(db) =
        Db::new("a_request_whose_record_would_hold_nul_is_denied_before_its_record").await
    else {
        return;
    };
    let a = db.node("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let head = head_of(&a).await;
    let (status, v) = a
        .send(
            "POST",
            "/admin/root-token",
            ADMIN,
            &[],
            &json!({"subject": "al\u{0}ice", "issuer": "https://idp.example",
                    "agent": "planner", "capabilities": ["github:*"]}),
        )
        .await;
    assert_eq!(
        (status, code_of(&v)),
        (StatusCode::BAD_REQUEST, Some("invalid_subject")),
        "{v}"
    );
    assert_eq!(head_of(&a).await, head, "a refused mint wrote a record");

    let token = a.mint_root().await;
    let sid = a.initialize(&token).await;
    let head = head_of(&a).await;
    let call = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                      "params": {"name": "read\u{0}file", "arguments": {}}});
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
    assert_eq!(v["error"]["data"]["reason"], json!("invalid_name"), "{v}");
    let id = v["error"]["data"]["decision_id"]
        .as_str()
        .unwrap_or_else(|| panic!("{v}"))
        .to_owned();
    let (status, log) = a
        .get(&format!(
            "/admin/audit?from={}&limit=50&order=asc",
            head + 1
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "{log}");
    let record = log["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| &e["record"])
        .find(|r| r["id"] == json!(id))
        .unwrap_or_else(|| panic!("the deny record is not in the log: {log}"));
    assert_eq!(record["decision"], json!("deny"), "{record}");
    assert_eq!(record["reason"], json!("invalid_name"), "{record}");
    assert_eq!(record["tool"], json!("readfile"), "{record}");
}

/// A sink reader that answers from a map: the newest checkpoint of each chain (`None` key:
/// the default chain), or nothing.
struct MapReference(std::collections::BTreeMap<Option<String>, attenuo_audit::ShippedCheckpoint>);

impl attenuo_server::sink::reference::ReadReference for MapReference {
    fn newest_in(
        &self,
        tenant: Option<&str>,
        _hint: u64,
    ) -> Result<Option<attenuo_audit::ShippedCheckpoint>, String> {
        Ok(self.0.get(&tenant.map(str::to_owned)).cloned())
    }

    fn kind(&self) -> &'static str {
        "map"
    }
}

/// The full check judges the registered tenants too, not only the chains the database lists
/// (plan PR 5, part 5c): a database restored from before a tenant's chain was born holds no
/// row of it. A checkpoint of that chain in the sink that verifies is a rollback; a sink that
/// holds nothing for it passes; a checkpoint that does not verify for it is no reference, and
/// the run fails, required or not, unless the check holds the tenant.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registered_tenant_whose_chain_the_database_lost_is_a_rollback() {
    use attenuo_audit::{ChainRef, Checkpoint, RollbackVerdict, ShippedCheckpoint};
    use attenuo_core::TenantId;
    use attenuo_server::rollback::{FullCheck, SharedFacts, When};
    let Some(db) = Db::new("a_registered_tenant_whose_chain_the_database_lost_is_a_rollback").await
    else {
        return;
    };
    let config = db.config.clone();
    let audit = tokio::task::spawn_blocking(move || {
        Arc::new(attenuo_audit::PostgresAudit::open(&config, &Fence::new()).unwrap())
    })
    .await
    .unwrap();
    let acme = TenantId::parse("acme").unwrap();
    // As the server opens it: acme's chain is signed by its own key and trusts it alone, and
    // a chain with no key trusts nothing (plan PR 7).
    attenuo_audit::AuditChainsIn::chains_require_own_keys(&*audit);
    attenuo_audit::AuditChainsIn::chain_set_signer(&*audit, &acme, Some(db.tenant_key("acme")))
        .unwrap();
    db.tenant_key("beta");
    let signed_with = |key: &str, t: &str, seq: u64| {
        let c = Checkpoint::sign_in(
            &signer_of(&db, key),
            &ChainRef::of(&TenantId::parse(t).unwrap()),
            seq,
            &"ab".repeat(32),
            time::OffsetDateTime::now_utc(),
        )
        .unwrap();
        ShippedCheckpoint::new(&c, None)
    };
    let signed_for = |t: &str, seq: u64| signed_with(&format!("tenant-{t}.pem"), t, seq);
    let check = |sink: Vec<(&str, ShippedCheckpoint)>, registered: Vec<TenantId>, required| {
        let map = sink
            .into_iter()
            .map(|(t, s)| (Some(t.to_owned()), s))
            .collect();
        let audit = Arc::clone(&audit);
        async move {
            tokio::task::spawn_blocking(move || {
                FullCheck::new(
                    audit,
                    Some(Box::new(MapReference(map))),
                    required,
                    SharedFacts::default(),
                    registered,
                )
                .run(When::Start)
            })
            .await
            .unwrap()
        }
    };
    // The sink holds nothing for acme: it passes, required or not.
    for required in [true, false] {
        assert_eq!(check(vec![], vec![acme.clone()], required).await, Ok(None));
    }
    // The sink holds acme's checkpoint and the database no chain of acme: a rollback.
    let out = check(
        vec![("acme", signed_for("acme", 3))],
        vec![acme.clone()],
        true,
    )
    .await;
    let Err(RollbackVerdict::Rollback(why)) = out else {
        panic!("{out:?}");
    };
    assert!(why.contains("tenant `acme`"), "{why}");
    assert!(why.contains("seq 3"), "{why}");
    let out = check(
        vec![("acme", signed_for("acme", 3))],
        vec![acme.clone()],
        false,
    )
    .await;
    assert!(matches!(out, Err(RollbackVerdict::Rollback(_))), "{out:?}");
    // Unregistered, the database alone does not name acme: nothing judges it.
    assert_eq!(
        check(vec![("acme", signed_for("acme", 3))], vec![], true).await,
        Ok(None)
    );
    // A checkpoint in acme's place that is beta's does not verify for acme: whether acme's
    // chain was lost cannot be told, with a reference required or not.
    for required in [true, false] {
        let out = check(
            vec![("acme", signed_for("beta", 3))],
            vec![acme.clone()],
            required,
        )
        .await;
        assert!(
            matches!(out, Err(RollbackVerdict::Unavailable(_))),
            "required {required}: {out:?}"
        );
    }
    // A check that holds (a start with tenancy on) holds acme instead, for the start to take
    // its keys away, and the run passes.
    for required in [true, false] {
        let checked = Arc::clone(&audit);
        let sink = MapReference(
            [(Some("acme".to_owned()), signed_for("beta", 3))]
                .into_iter()
                .collect(),
        );
        let registered = vec![acme.clone()];
        let (out, held) = tokio::task::spawn_blocking(move || {
            let check = FullCheck::new(
                checked,
                Some(Box::new(sink)),
                required,
                SharedFacts::default(),
                registered,
            )
            .holding(true);
            (check.run(When::Start), check.take_held())
        })
        .await
        .unwrap();
        assert_eq!(out, Ok(None), "required {required}");
        assert_eq!(
            held.keys().cloned().collect::<Vec<_>>(),
            vec![acme.clone()],
            "required {required}"
        );
    }
    // At a reconnect the run starts the hold and still fails, every run, until the hold has
    // taken acme's keys: a hold that does nothing leaves the check owed and the node renewing
    // nothing (the lease's gate turns the failure into no renewal).
    for required in [true, false] {
        let checked = Arc::clone(&audit);
        let sink = MapReference(
            [(Some("acme".to_owned()), signed_for("beta", 3))]
                .into_iter()
                .collect(),
        );
        let registered = vec![acme.clone()];
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&asked);
        let outs = tokio::task::spawn_blocking(move || {
            let check = FullCheck::new(
                checked,
                Some(Box::new(sink)),
                required,
                SharedFacts::default(),
                registered,
            )
            .holding(true);
            check.hold_at_reconnect(Box::new(move |held| {
                assert_eq!(
                    held.keys().map(TenantId::as_str).collect::<Vec<_>>(),
                    ["acme"]
                );
                counted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }));
            [check.run(When::Reconnect), check.run(When::Reconnect)]
        })
        .await
        .unwrap();
        for out in outs {
            let Err(RollbackVerdict::Unavailable(why)) = &out else {
                panic!("required {required}: {out:?}");
            };
            assert!(why.contains("tenant `acme`"), "{why}");
            assert!(why.contains("held with no keys"), "{why}");
        }
        assert_eq!(asked.load(std::sync::atomic::Ordering::Relaxed), 2);
    }
    // A checkpoint of acme's chain signed by the platform's key, which the node trusts for
    // the default chain, is no reference for acme either (plan PR 7).
    for required in [true, false] {
        let out = check(
            vec![("acme", signed_with("k1.pem", "acme", 3))],
            vec![acme.clone()],
            required,
        )
        .await;
        assert!(
            matches!(out, Err(RollbackVerdict::Unavailable(_))),
            "required {required}: {out:?}"
        );
    }
    // Beta is registered with no key (its key could not be read: its chain trusts nothing),
    // and the sink holds a checkpoint of its chain: there is no key to judge it by, so it is
    // not judged here, with a reference required or not. Beta has no keys and fails closed,
    // and its chain is judged under its keys before they go in force; an object a writer to
    // the sink planted at a keyless tenant's place does not refuse the whole node. Logged and
    // counted.
    let beta = TenantId::parse("beta").unwrap();
    for required in [true, false] {
        let counters = Arc::new(attenuo_server::cluster::ClusterCounters::default());
        let facts = SharedFacts::counted(Arc::clone(&counters));
        let checked = Arc::clone(&audit);
        let sink = MapReference(
            [(Some("beta".to_owned()), signed_for("beta", 2))]
                .into_iter()
                .collect(),
        );
        let registered = vec![beta.clone()];
        let out = tokio::task::spawn_blocking(move || {
            FullCheck::new(checked, Some(Box::new(sink)), required, facts, registered)
                .run(When::Start)
        })
        .await
        .unwrap();
        assert_eq!(out, Ok(None), "required {required}");
        assert_eq!(
            counters
                .rollback_unjudged
                .load(std::sync::atomic::Ordering::Relaxed),
            1,
            "required {required}"
        );
    }
    // With the sink holding nothing for beta, nothing is counted.
    let counters = Arc::new(attenuo_server::cluster::ClusterCounters::default());
    let facts = SharedFacts::counted(Arc::clone(&counters));
    let checked = Arc::clone(&audit);
    let out = tokio::task::spawn_blocking(move || {
        FullCheck::new(
            checked,
            Some(Box::new(MapReference(Default::default()))),
            true,
            facts,
            vec![beta],
        )
        .run(When::Start)
    })
    .await
    .unwrap();
    assert_eq!(out, Ok(None));
    assert_eq!(
        counters
            .rollback_unjudged
            .load(std::sync::atomic::Ordering::Relaxed),
        0
    );
}

// ---- Delegated token keys (ADR-0041 section 2): a takeover, two nodes at once, a leader that
// ends between the steps of a new key. No setting turns these keys on: the nodes are made by a
// constructor for tests.

const JWKS: &str = "/.well-known/jwks.json";
const CERTIFICATES: &str = "/.well-known/attenuo-key-certificates.json";
/// The tool of a new delegated key's audit record.
const DELEGATE: &str = "admin.keys.delegate";

/// The system clock and what the test adds to it, in milliseconds.
#[derive(Debug, Default)]
struct MovedClock(std::sync::atomic::AtomicI64);

impl MovedClock {
    fn by(ms: i64) -> Arc<Self> {
        Arc::new(Self(ms.into()))
    }

    fn set(&self, ms: i64) {
        self.0.store(ms, std::sync::atomic::Ordering::SeqCst);
    }
}

impl attenuo_core::Clock for MovedClock {
    fn now_utc(&self) -> time::OffsetDateTime {
        let ms = self.0.load(std::sync::atomic::Ordering::SeqCst);
        time::OffsetDateTime::now_utc() + time::Duration::milliseconds(ms)
    }
    fn now(&self) -> Instant {
        Instant::now()
    }
}

impl Db {
    /// Start a node whose tokens delegated keys sign, on `clock`.
    async fn delegating(&self, name: &str, clock: &Arc<MovedClock>) -> Node {
        let cfg = Config::load(&self.path("attenuo.toml")).unwrap();
        let mut leader = LeaderConfig::new(name);
        leader.ttl = TTL;
        leader.renew_every = RENEW_EVERY;
        leader.margin = MARGIN;
        let (pg, build, clock) = (self.config.clone(), cfg.clone(), clock.clone());
        let state = tokio::task::spawn_blocking(move || {
            AppState::from_config_on_postgres_with_delegated_keys_for_tests(
                &build,
                clock,
                &pg,
                leader,
                attenuo_server::config::DelegatedKeyTimes::default(),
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
            client: attenuo_tls::http_client_builder(attenuo_tls::Peer::Other)
                .build()
                .unwrap(),
        }
    }

    /// Two nodes with delegated keys, `a` leading at epoch 1 and serving, both lease threads
    /// paused.
    async fn delegating_pair(&self, a: &Arc<MovedClock>, b: &Arc<MovedClock>) -> (Node, Node) {
        let (a, b) = (self.delegating("a", a).await, self.delegating("b", b).await);
        assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
        assert_eq!(b.tick().await, Role::Standby);
        assert_eq!(a.ready().await, Some(1));
        a.state().leadership.pause_ticks(true);
        b.state().leadership.pause_ticks(true);
        (a, b)
    }

    /// The rows of the delegated keys that `when` matches.
    fn key_rows(&self, when: &str) -> i64 {
        let sql = format!("SELECT count(*) FROM delegated_keys WHERE {when}");
        count(self, &sql)
    }
}

impl Node {
    /// The `kid`s of a published list (`keys` of the JWK Set, `certificates` of the document).
    async fn kids_of(&self, path: &str, member: &str) -> Vec<String> {
        let (status, v) = self.get(path).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        let list = v[member].as_array().unwrap();
        let kid = |k: &Value| k["kid"].as_str().unwrap().to_owned();
        list.iter().map(kid).collect()
    }

    async fn listed(&self) -> Vec<String> {
        self.kids_of(JWKS, "keys").await
    }

    /// `POST /admin/root-token`: the status and the stable code.
    async fn mint(&self) -> (StatusCode, Value) {
        self.send(
            "POST",
            "/admin/root-token",
            ADMIN,
            &[],
            &json!({"subject": "alice", "issuer": "https://idp.example",
                    "agent": "planner", "capabilities": ["github:*"]}),
        )
        .await
    }

    /// Whether this node takes `token` on a request that needs no signature.
    async fn takes(&self, token: &str) -> bool {
        let path = "/access/v1/evaluation";
        let (status, v) = self.send("POST", path, token, &[], &evaluation()).await;
        match status {
            StatusCode::OK => true,
            StatusCode::UNAUTHORIZED => false,
            other => panic!("{other} {v}"),
        }
    }

    /// Wait until a key signs here, and answer a token it signed.
    async fn signs(&self) -> String {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let (status, v) = self.mint().await;
            if status == StatusCode::OK {
                return v["access_token"].as_str().unwrap().to_owned();
            }
            assert_eq!(code_of(&v), Some("signer_unavailable"), "{v}");
            assert!(Instant::now() < deadline, "no key signs");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

/// The `kid` a token was signed with.
fn signed_with(token: &str) -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    let header = URL_SAFE_NO_PAD.decode(token.split('.').next().unwrap());
    let header: Value = serde_json::from_slice(&header.unwrap()).unwrap();
    header["kid"].as_str().unwrap().to_owned()
}

/// A takeover: only the leader publishes keys, so whoever reads the JWKS reads it from the node
/// that signs. The new leader lists the old leader's key from its first request on, takes the
/// tokens it signed, and signs with a key of its own that has a record and a row of its term.
/// The old leader signs nothing and holds none of the keys. A withdrawal on the new leader ends
/// the old leader's keys too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_leader_lists_the_keys_of_the_old_one_and_signs_with_its_own() {
    let name = "a_new_leader_lists_the_keys_of_the_old_one_and_signs_with_its_own";
    let Some(db) = Db::new(name).await else {
        return;
    };
    let clock = MovedClock::by(0);
    let (a, b) = db.delegating_pair(&clock, &clock).await;
    let old = a.mint_root().await;
    let of_a = signed_with(&old);
    assert_eq!(a.listed().await, [of_a.as_str()]);
    for path in [JWKS, CERTIFICATES] {
        let (status, v) = b.get(path).await;
        assert_eq!(
            (status, code_of(&v)),
            (StatusCode::SERVICE_UNAVAILABLE, Some("not_leader")),
            "{path} {v}"
        );
    }
    assert!(b.serving().is_none());

    fail_over(&a, &b, 2).await;
    let listed = b.listed().await;
    assert_eq!(listed.len(), 2, "{listed:?}");
    assert!(listed.contains(&of_a), "the old leader's key");
    let new = b.mint_root().await;
    let of_b = signed_with(&new);
    assert!(of_b != of_a && listed.contains(&of_b), "a key of its own");
    assert!(b.takes(&old).await && b.takes(&new).await);
    let (status, v) = b.send("POST", "/token/renew", &old, &[], &json!({})).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let (_, v) = b.get(CERTIFICATES).await;
    let nodes: std::collections::BTreeSet<&str> = v["certificates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["node"].as_str().unwrap())
        .collect();
    assert_eq!(nodes, ["leader-1", "leader-2"].into());
    assert_eq!(db.key_rows(&format!("kid = '{of_a}' AND epoch = 1")), 1);
    assert_eq!(db.key_rows(&format!("kid = '{of_b}' AND epoch = 2")), 1);
    let records = records_after(&b, 0).await;
    let made = |r: &&(String, String, String)| r.0 == DELEGATE;
    assert_eq!(records.iter().filter(made).count(), 2, "{records:?}");
    let promoted = records.iter().rposition(|r| r.0 == "cluster.promote");
    let own = records.iter().rposition(|r| r.0 == DELEGATE);
    assert!(own > promoted, "in the new term: {records:?}");

    // The old leader: nothing signed, no key in memory, no list published.
    let (status, v) = a.mint().await;
    assert_eq!(
        (status, code_of(&v)),
        (StatusCode::SERVICE_UNAVAILABLE, Some("not_leader")),
        "{v}"
    );
    assert_eq!(a.get(JWKS).await.0, StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        eventually(|| metric(&a, "delegated_keys_listed") == 0).await,
        "the old leader still holds the keys"
    );

    let body = json!({"withdraw_delegated_keys": true});
    let (status, v) = b
        .send("POST", "/admin/keys/reload", ADMIN, &[], &body)
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let withdrawn = v["withdrawal"]["withdrawn"].as_array().unwrap();
    assert_eq!(withdrawn.len(), 2, "{v}");
    assert!(!b.takes(&old).await && !b.takes(&new).await);
    assert_eq!(b.listed().await, [v["token_signing_kid"].as_str().unwrap()]);
    b.mint_root().await;
}

/// The way back to direct signing on two nodes: each trusts the key of before while it leads. One
/// of them withdraws it, and then no node takes its tokens or lists it, also the one that trusted
/// it when it led before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_withdrawn_on_one_leader_is_not_trusted_by_a_leader_of_before() {
    let name = "a_key_withdrawn_on_one_leader_is_not_trusted_by_a_leader_of_before";
    let Some(db) = Db::new(name).await else {
        return;
    };
    // Before the change back: a leader whose tokens a delegated key signs.
    let clock = MovedClock::by(0);
    let before = db.delegating("before", &clock).await;
    assert_eq!(before.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(before.ready().await, Some(1));
    let old = before.mint_root().await;
    let kid = signed_with(&old);
    let (a, b) = (db.node("a").await, db.node("b").await);
    for node in [&a, &b] {
        node.state().leadership.pause_ticks(true);
    }

    fail_over(&before, &a, 2).await;
    assert!(a.takes(&old).await);
    assert!(a.listed().await.contains(&kid));
    fail_over(&a, &b, 3).await;
    assert!(b.takes(&old).await);
    let body = json!({"withdraw_delegated_keys": true});
    let (status, v) = b
        .send("POST", "/admin/keys/reload", ADMIN, &[], &body)
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["withdrawal"]["withdrawn"], json!([kid]), "{v}");
    assert!(!b.takes(&old).await);

    fail_over(&b, &a, 4).await;
    assert!(!a.takes(&old).await);
    assert!(!a.listed().await.contains(&kid));
    let (_, v) = a.get(CERTIFICATES).await;
    assert_eq!(v["certificates"], json!([]), "{v}");
    assert!(a.takes(&a.mint_root().await).await);
    assert_eq!(metric(&a, "delegated_keys_listed"), 0);
}

/// Two nodes that both think they lead: the one that was replaced, whose own clock still says
/// it leads, stores and records no key, withdraws none and issues no token, since the database
/// refuses its epoch. The new leader's keys are as they were.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replaced_leader_makes_no_key_and_withdraws_none() {
    let Some(db) = Db::new("a_replaced_leader_makes_no_key_and_withdraws_none").await else {
        return;
    };
    let (clock_a, clock_b) = (MovedClock::by(0), MovedClock::by(0));
    let (a, b) = db.delegating_pair(&clock_a, &clock_b).await;
    let old = a.mint_root().await;
    let _stalled = a.stall();
    a.fence().pin_for_tests(1);
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    b.state().leadership.pause_ticks(false);
    assert_eq!(b.ready().await, Some(2));
    let listed = b.listed().await;
    let withdraw = json!({"withdraw_delegated_keys": true});
    let failed = || {
        let text = a.state().metrics.render();
        let series = "attenuo_delegated_key_failures_total{step=\"record\"} ";
        let line = text.lines().find_map(|l| l.strip_prefix(series));
        line.unwrap().parse::<u64>().unwrap()
    };
    assert_eq!(failed(), 0);
    // The time of `a` to make the next key, and past the end of the one it has.
    clock_a.set(3_300_000);
    let deadline = Instant::now() + Duration::from_secs(30);
    while failed() == 0 {
        assert!(Instant::now() < deadline, "it never tried");
        a.fence().pin_for_tests(1);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    for path in ["/admin/root-token", "/admin/keys/reload"] {
        a.fence().pin_for_tests(1);
        let (status, v) = if path == "/admin/root-token" {
            a.mint().await
        } else {
            a.send("POST", path, ADMIN, &[], &withdraw).await
        };
        assert_eq!(
            (status, code_of(&v)),
            (StatusCode::SERVICE_UNAVAILABLE, Some("not_leader")),
            "{path} {v}"
        );
    }
    let records = records_after(&b, 0).await;
    let made = records.iter().filter(|r| r.0 == DELEGATE).count();
    assert_eq!(made, 2, "one of each term: {records:?}");
    assert!(
        !records.iter().any(|r| r.0 == "admin.keys.withdraw"),
        "{records:?}"
    );
    assert_eq!(db.key_rows("true"), 2);
    assert_eq!(db.key_rows("withdrawn_at IS NOT NULL"), 0);
    assert_eq!(b.listed().await, listed);
    assert!(b.takes(&old).await);
}

/// A leader that ends after the record of a new key and before its row: the key was never
/// published and signed nothing, and the next leader does not know it. The takeover itself goes
/// through while the table takes no row: the node serves, takes the tokens of before and issues
/// none, until the table works again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_leader_that_ends_before_the_row_of_a_key_leaves_a_record_only() {
    let name = "a_leader_that_ends_before_the_row_of_a_key_leaves_a_record_only";
    let Some(db) = Db::new(name).await else {
        return;
    };
    let clock = MovedClock::by(0);
    let (a, b) = db.delegating_pair(&clock, &clock).await;
    let old = a.mint_root().await;
    refuse(&db, "delegated_keys", "true");
    fail_over(&a, &b, 2).await;
    assert_eq!(b.listed().await, [signed_with(&old)], "no key of its own");
    assert!(b.takes(&old).await);
    let (status, v) = b.mint().await;
    assert_eq!(
        (status, code_of(&v)),
        (StatusCode::SERVICE_UNAVAILABLE, Some("signer_unavailable")),
        "{v}"
    );
    let (_, ready) = b.get("/readyz").await;
    assert_eq!(ready["checks"]["delegated_key"], "none", "{ready}");
    unrefuse(&db, "delegated_keys");
    // `b` ends here, with a record that has no row; `a` leads again.
    fail_over(&b, &a, 3).await;
    let token = a.signs().await;
    let records = records_after(&a, 0).await;
    let made = records.iter().filter(|r| r.0 == DELEGATE).count();
    let rows = db.key_rows("true");
    assert!(
        i64::try_from(made).unwrap() > rows,
        "{made} records, {rows} rows"
    );
    let listed = a.listed().await;
    assert_eq!(i64::try_from(listed.len()).unwrap(), rows, "rows only");
    assert!(listed.contains(&signed_with(&token)) && a.takes(&old).await);
}

/// A leader that ends after the row of a new key and before the key is published: its lease
/// runs out while the database commits the row. It neither lists nor uses the key; the
/// next leader lists it, though nobody can sign with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_leader_that_ends_after_the_row_of_a_key_never_uses_it() {
    let Some(db) = Db::new("a_leader_that_ends_after_the_row_of_a_key_never_uses_it").await else {
        return;
    };
    let (clock_a, clock_b) = (MovedClock::by(0), MovedClock::by(0));
    let (a, b) = db.delegating_pair(&clock_a, &clock_b).await;
    let first = signed_with(&a.mint_root().await);
    // The commit of the row, which `a` may still ask for, takes longer than it may act once its
    // lease runs out.
    let slow = SHORT_TTL.as_secs_f64() + 1.0;
    db.admin
        .execute_batch(&format!(
            "CREATE SEQUENCE test_slow_calls; \
             CREATE FUNCTION test_slow() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS $$ \
             BEGIN PERFORM nextval('{schema}.test_slow_calls'); PERFORM pg_sleep({slow}); \
             RETURN NULL; END $$; \
             CREATE CONSTRAINT TRIGGER test_slow AFTER INSERT ON delegated_keys \
             DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION test_slow();",
            schema = db.config.schema
        ))
        .unwrap();
    // The next key of `a` is due; it leads until the row is on its way.
    a.state().leadership.pause_ticks(false);
    clock_a.set(3_000_000);
    let began = "SELECT CASE WHEN is_called THEN 1 ELSE 0 END FROM test_slow_calls";
    assert!(
        eventually(|| count(&db, began) == 1).await,
        "the row is written"
    );
    a.let_run_out().await;
    assert_eq!(db.key_rows("true"), 1, "not committed yet");
    assert!(
        eventually(|| db.key_rows("true") == 2).await,
        "it was committed"
    );
    assert!(a.serving().is_none(), "it may not act any more");
    db.admin
        .execute_batch("DROP TRIGGER test_slow ON delegated_keys")
        .unwrap();
    b.state().leadership.pause_ticks(false);
    assert_eq!(eventually_serving(&b).await, Some(2));
    let listed = b.listed().await;
    assert_eq!(listed.len(), 3, "both keys of the old leader: {listed:?}");
    assert!(listed.contains(&first));
    let own = signed_with(&b.signs().await);
    assert_eq!(db.key_rows(&format!("kid = '{own}' AND epoch = 2")), 1);
    assert_eq!(db.key_rows("epoch = 1"), 2);
    assert!(
        eventually(|| metric(&a, "delegated_keys_listed") == 0).await,
        "the old leader keeps no key"
    );
}

/// The clocks of the two nodes differ by as much as a takeover allows, the new leader's behind:
/// it signs at once with a key that is in force by its own clock, and takes the token the old
/// leader has just signed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_leader_with_a_clock_behind_signs_and_takes_the_tokens_of_before() {
    let name = "a_new_leader_with_a_clock_behind_signs_and_takes_the_tokens_of_before";
    let Some(db) = Db::new(name).await else {
        return;
    };
    let (ahead, behind) = (MovedClock::by(1_500), MovedClock::by(-1_500));
    let (a, b) = db.delegating_pair(&ahead, &behind).await;
    let old = a.mint_root().await;
    fail_over(&a, &b, 2).await;
    let new = b.mint_root().await;
    assert_ne!(signed_with(&new), signed_with(&old));
    assert!(b.takes(&old).await && b.takes(&new).await);
    // And back: the node ahead takes what the node behind signed.
    fail_over(&b, &a, 3).await;
    let third = a.mint_root().await;
    assert!(a.takes(&new).await && a.takes(&third).await && a.takes(&old).await);
    assert_eq!(a.listed().await.len(), 3);
}

/// The key service certifies nothing while a node takes over. The takeover goes through: the
/// new leader takes the tokens of the old one and answers `signer_unavailable` for a new one,
/// and it signs by itself once the key service is back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_service_that_certifies_nothing_fails_no_takeover() {
    let Some(db) = Db::new("a_key_service_that_certifies_nothing_fails_no_takeover").await else {
        return;
    };
    let vault = db.vault();
    db.write_vault_config(&vault, 1, &[1]);
    let clock = MovedClock::by(0);
    let (a, b) = db.delegating_pair(&clock, &clock).await;
    let old = a.mint_root().await;
    let certificates = fake_vault::Asks::Certificates;
    vault.set_mode(fake_vault::Mode::FailOnly(certificates, 503));
    fail_over(&a, &b, 2).await;
    assert_eq!(b.listed().await, [signed_with(&old)]);
    assert!(b.takes(&old).await);
    let (status, v) = b.mint().await;
    assert_eq!(
        (status, code_of(&v)),
        (StatusCode::SERVICE_UNAVAILABLE, Some("signer_unavailable")),
        "{v}"
    );
    vault.set_mode(fake_vault::Mode::Normal);
    let new = b.signs().await;
    assert_ne!(signed_with(&new), signed_with(&old));
    assert_eq!(b.listed().await.len(), 2);
}

/// The rows of the keys cannot be read for longer than a takeover waits for them. The node serves
/// after 10 s without them, and goes on reading: then it takes the tokens of the old leader and
/// signs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_waits_for_the_token_keys_for_a_short_time_only() {
    let name = "a_takeover_waits_for_the_token_keys_for_a_short_time_only";
    let Some(mut db) = Db::new(name).await else {
        return;
    };
    let held = Duration::from_secs(20);
    for timeout in [
        &mut db.config.lock_timeout,
        &mut db.config.statement_timeout,
        &mut db.config.transaction_timeout,
        &mut db.config.io_timeout,
    ] {
        *timeout = 2 * held;
    }
    let clock = MovedClock::by(0);
    let (a, b) = db.delegating_pair(&clock, &clock).await;
    let old = a.mint_root().await;
    db.admin
        .execute_batch("BEGIN; LOCK TABLE delegated_keys IN ACCESS EXCLUSIVE MODE")
        .unwrap();
    let start = Instant::now();
    fail_over(&a, &b, 2).await;
    assert!(start.elapsed() < held, "{:?}", start.elapsed());
    assert!(b.listed().await.is_empty());
    let (status, v) = b.mint().await;
    assert_eq!(
        (status, code_of(&v)),
        (StatusCode::SERVICE_UNAVAILABLE, Some("signer_unavailable")),
        "{v}"
    );
    db.admin.execute_batch("COMMIT").unwrap();
    let new = b.signs().await;
    assert_ne!(signed_with(&new), signed_with(&old));
    assert!(b.takes(&old).await);
    assert_eq!(b.listed().await.len(), 2);
}

/// The same where the issuer key signs the tokens: the new leader serves and refuses the tokens of
/// the delegated key of before, and `/readyz` says so though no read has failed. Once the rows are
/// read it takes them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_leader_shows_that_it_has_not_read_the_token_keys() {
    let name = "a_new_leader_shows_that_it_has_not_read_the_token_keys";
    let Some(mut db) = Db::new(name).await else {
        return;
    };
    for timeout in [
        &mut db.config.lock_timeout,
        &mut db.config.statement_timeout,
        &mut db.config.transaction_timeout,
        &mut db.config.io_timeout,
    ] {
        *timeout = Duration::from_secs(40);
    }
    let before = db.delegating("before", &MovedClock::by(0)).await;
    assert_eq!(before.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(before.ready().await, Some(1));
    let old = before.mint_root().await;
    let a = db.node("a").await;
    a.state().leadership.pause_ticks(true);
    db.admin
        .execute_batch("BEGIN; LOCK TABLE delegated_keys IN ACCESS EXCLUSIVE MODE")
        .unwrap();
    fail_over(&before, &a, 2).await;
    let (status, ready) = a.get("/readyz").await;
    assert_eq!(status, StatusCode::OK, "{ready}");
    assert_eq!(ready["checks"]["delegated_key"], "failing", "{ready}");
    assert!(!a.takes(&old).await);
    assert!(a.takes(&a.mint_root().await).await);
    db.admin.execute_batch("COMMIT").unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while !a.takes(&old).await {
        assert!(Instant::now() < deadline, "the rows are not read");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (_, ready) = a.get("/readyz").await;
    assert_eq!(ready["checks"]["delegated_key"], Value::Null, "{ready}");
}

/// A node without `[encryption]` does not start over a database that holds sealed content,
/// whether it would lead or stand by, and never takes the lease. Before that row, it starts;
/// and a standby that started before it does not lead: its takeover fails before it writes.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_without_encryption_refuses_a_sealed_database() {
    let Some(db) = Db::new("a_node_without_encryption_refuses_a_sealed_database").await else {
        return;
    };
    let leader = db
        .node_with("node-a", Duration::from_secs(60), MARGIN)
        .await;
    assert_eq!(leader.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(leader.ready().await, Some(1));
    let standby = db.node("node-c").await;
    for n in [&leader, &standby] {
        n.state().leadership.pause_ticks(true);
    }
    assert_eq!(standby.tick().await, Role::Standby);
    db.admin
        .execute_batch(
            "BEGIN; SET LOCAL attenuo.tenant = 'acme'; \
             INSERT INTO encryption_state (tenant, values_sealed_at) \
             VALUES ('acme', '2026-12-10T00:00:00Z'); COMMIT",
        )
        .unwrap();
    let refused = |e: String| {
        assert!(
            e.contains("tenant `acme`") && e.contains("[encryption] section back"),
            "{e}"
        );
    };
    refused(db.try_node("node-b").await.err().expect("as a standby"));
    drop(leader);
    let head = || -> i64 {
        db.admin
            .with_raw_tx(|tx| tx.value_i64("SELECT seq FROM audit_head WHERE id = 1"))
            .unwrap()
    };
    let (failed, at) = (takeover_count(&standby, false), head());
    db.run_out();
    assert_eq!(standby.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(standby.ready().await, None, "it led over a sealed store");
    assert_eq!(takeover_count(&standby, false), failed + 1);
    assert_eq!(head(), at, "the refused takeover wrote a record");
    drop(standby);
    db.run_out();
    refused(db.try_node("node-a").await.err().expect("as the leader"));
    db.admin
        .execute_batch(
            "DO $$ BEGIN IF (SELECT lease_until FROM cluster_lease) <> '-infinity' THEN \
             RAISE EXCEPTION 'the refused node took the lease'; END IF; END $$",
        )
        .unwrap();
}

/// A decision record to append to a chain.
fn a_record() -> attenuo_core::DecisionRecord {
    use attenuo_core::{
        AgentId, Capability, CapabilitySet, Decision, DecisionRecord, DelegationChain,
        OriginatingUser, ToolCall,
    };
    let now = time::OffsetDateTime::now_utc();
    let chain = DelegationChain::root(
        OriginatingUser {
            subject: "alice".into(),
            issuer: "idp".into(),
            authenticated_at: now,
            attributes: Default::default(),
        },
        AgentId::new("planner"),
        CapabilitySet::from_iter([Capability::new("github", "read_file")]),
        now,
        time::Duration::hours(1),
        attenuo_core::LeaseId::new("l1"),
    )
    .unwrap();
    let call = ToolCall::new("github", "read_file", serde_json::json!({}));
    DecisionRecord::new(now, Decision::Allow, "ok", &chain, &call, Vec::new())
}

/// A log whose records are stored sealed, on Postgres: its export and its archives name the
/// format of one, whatever a filter leaves, and a run whose prune failed after its archive was
/// written leaves a file that the next run checks against the log and uses.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sealed_logs_export_and_archive_name_its_format() {
    use attenuo_server::auto_prune::{archive_file_name, OUTCOME_FAILED, OUTCOME_PRUNED};
    use common::sealed;

    let Some(mut db) = Db::new("a_sealed_logs_export_and_archive_name_its_format").await else {
        return;
    };
    let (hook, _receiver, url) = Hook::start().await;
    hook.accept();
    let archive = db.path("archive");
    std::fs::create_dir(&archive).unwrap();
    let extra = format!(
        "[audit.sink]\nkind = \"webhook\"\nurl = {url:?}\nreference_url = {url:?}\n\
         initial_backoff_ms = 20\nmax_backoff_seconds = 1\n\n\
         [audit.retention]\nprune = \"auto\"\nkeep_seconds = 7776000\n\
         interval_seconds = 86400\narchive_dir = {:?}\n",
        archive.display().to_string()
    );
    db.write_config(&Files {
        extra: &extra,
        ..Files::default()
    });
    checkpoint_every(&db, 10);
    db.config.rollback_reference = attenuo_audit::RollbackReference::Required;
    db.admin.execute_batch(sealed::RAISE_GATE).unwrap();
    attenuo_audit::read_as_sealed_build_for_tests(&db.config.schema);
    let clock = attenuo_core::clock::ManualClock::new();
    let node = db.node_on("a", TTL, MARGIN, clock.clone()).await;
    node.tick().await;
    assert!(node.ready().await.is_some());
    let export = |query: String| {
        let request = node
            .client
            .get(node.main.url(&format!("/admin/audit/export{query}")))
            .bearer_auth(ADMIN);
        async move {
            let r = request.send().await.unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            r.text().await.unwrap()
        }
    };

    // What the node wrote as it started is in the clear.
    let state = node.state.clone().unwrap();
    let log = state.unscoped_audit();
    // In the scope of the server's own threads, which act while the node serves.
    let serving = attenuo_audit::FenceScope::Serving;
    let _keys = serving.run(|| sealed::seal(&state));
    let append = || {
        let mut r = a_record();
        r.at = state.now();
        assert!(serving.run(|| log.append(r).unwrap()).is_sealed());
    };
    let clear = serving.run(|| log.head().unwrap().unwrap().seq);
    (0..25).for_each(|_| append());
    clock.advance(Duration::from_secs(200 * 86_400));
    append();
    for (query, format) in [
        (String::new(), attenuo_audit::EXPORT_FORMAT_V4),
        (format!("?to={clear}"), attenuo_audit::EXPORT_FORMAT),
        (
            "?chain_id=nobody".to_owned(),
            attenuo_audit::EXPORT_FORMAT_V4,
        ),
    ] {
        let header = sealed::header(&export(query.clone()).await);
        assert_eq!(header["format"], format, "{query}");
        assert!(header.get("chain").is_none(), "{header}");
    }

    // The key bundle of the same store: the default tenant's rows, and not another's.
    let acme = attenuo_core::TenantId::parse("acme").unwrap();
    let (rows, own) = (
        state.unscoped_leases(),
        attenuo_core::TenantId::default_tenant(),
    );
    let stored = serving.run(|| {
        let mut theirs = rows.key_rows(&own).unwrap()[0].clone();
        theirs.id = "of-acme".into();
        assert!(rows.insert_key_row(&acme, &theirs).unwrap());
        rows.key_rows(&own).unwrap()
    });
    let request = node.client.get(node.main.url("/admin/encryption/keys"));
    let answer = request.bearer_auth(ADMIN).send().await.unwrap();
    assert_eq!(answer.status(), StatusCode::OK);
    let bundle = attenuo_audit::KeyBundle::parse(&answer.text().await.unwrap()).unwrap();
    assert_eq!(
        (bundle.tenant(), bundle.keys().len()),
        (&own, 2),
        "{bundle:?}"
    );
    assert_eq!(bundle.keys(), stored);
    // Its record is in the chain, sealed as every record of it.
    let entry = serving.run(|| log.head().unwrap().unwrap());
    assert!(entry.is_sealed(), "{entry:?}");
    let record = serving.run(|| log.open_entry(&entry).unwrap());
    assert_eq!(
        (record.tool.as_str(), record.originating_subject.as_str()),
        ("admin.encryption.keys.export", "urn:attenuo:admin")
    );
    assert_eq!(record.at, bundle.exported_at());

    let last = serving.run(|| log.head().unwrap().unwrap().seq) / 10 * 10;
    assert!(eventually(|| delivered_in_db(&db) >= last).await);
    // As the timer runs one: in the term the node serves.
    let (term, epoch) = state.leadership.serving().unwrap();
    let served = attenuo_server::cluster::Scope::Term { term, epoch };
    let prune =
        || attenuo_server::cluster::scoped(Some(served), attenuo_server::auto_prune_once(&state));
    log.postgres().fail_prune_at_step(3);
    let run = prune().await;
    assert_eq!(
        (run.outcome, run.reason),
        (OUTCOME_FAILED, "error"),
        "{run:?}"
    );
    let through = run.through.unwrap_or_else(|| panic!("{run:?}"));
    let name = archive_file_name(1, through);
    let file = std::fs::read_to_string(archive.join(&name)).unwrap();
    let header = sealed::header(&file);
    assert_eq!(header["format"], attenuo_audit::EXPORT_FORMAT_V4);
    log.postgres().fail_prune_at_step(0);
    // The failed prune wrote the records of the keys again, at a time of 200 days before the
    // node's: they do not count as the newest entry.
    let newest = serving.run(|| log.head().unwrap().unwrap().record);
    assert!(newest.encryption.is_some() && newest.at < state.now() - time::Duration::days(100));
    let run = prune().await;
    assert_eq!(
        (run.outcome, run.archive.as_deref()),
        (OUTCOME_PRUNED, Some(name.as_str())),
        "{run:?}"
    );
    let anchor = serving.run(|| log.newest_anchor().unwrap().unwrap().anchor);
    let kept = std::fs::read_to_string(archive.join(&name)).unwrap();
    assert_eq!(kept, file);
    assert_eq!(
        anchor.archive_sha256,
        Some(common::sha256_hex(&file)),
        "the anchor names the file of the first run"
    );
    drop(state);
}
