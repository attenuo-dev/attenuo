//! The Postgres store selected by the config file (`[store] backend = "postgres"`, plan
//! PR 11), with the start-up checks a start from the file adds to the store seam the other
//! Postgres tests use (`AppState::from_config_on_postgres`): the login's privileges, a pooler
//! in transaction mode, an import that did not finish, and the operator's
//! `--accept-cluster-digests`. The clock check at start is a unit test of the server
//! (`state::start_skew_verdict`); a two-node run of the release binary from config files is
//! `scripts/ha-smoke.sh`.
//!
//! The database comes from `ATTENUO_TEST_POSTGRES_URL` (no password in it; `PGPASSWORD` gives
//! one); without it these tests print why and pass, unless `ATTENUO_REQUIRE_POSTGRES=1`. The
//! tests that start with a runtime login make login roles and run `roles.sql`, so they need
//! `ATTENUO_TEST_POSTGRES_THROWAWAY=1` (a cluster made for the tests). The pooler test needs
//! `ATTENUO_TEST_PGBOUNCER_URL` (PgBouncer in transaction mode in front of the test database).
#![cfg(feature = "postgres")]

use std::path::Path;
use std::time::{Duration, Instant};

use attenuo_audit::{Fence, PasswordSource, PostgresConfig, PostgresLeaseStore};
use attenuo_server::config::Config;
use reqwest::StatusCode;
use serde_json::Value;

const URL_ENV: &str = "ATTENUO_TEST_POSTGRES_URL";
const REQUIRE_ENV: &str = "ATTENUO_REQUIRE_POSTGRES";
const ADMIN: &str = "store-postgres-admin-credential";

/// A fresh lower-case name.
fn fresh(prefix: &str) -> String {
    format!("{prefix}_{}", uuid::Uuid::new_v4().simple())
}

/// The test database as its superuser, or `None` after saying why `test` does not run.
fn base(test: &str) -> Option<PostgresConfig> {
    let Ok(url) = std::env::var(URL_ENV) else {
        let required = std::env::var(REQUIRE_ENV).is_ok_and(|v| v == "1");
        assert!(!required, "{REQUIRE_ENV}=1 but {URL_ENV} is not set");
        eprintln!("{test}: skipped, {URL_ENV} is not set");
        return None;
    };
    let mut c = PostgresConfig::new(url);
    if std::env::var_os("PGPASSWORD").is_some() {
        c.password = PasswordSource::Env("PGPASSWORD".into());
    }
    Some(c)
}

fn throwaway(test: &str) -> bool {
    if std::env::var("ATTENUO_TEST_POSTGRES_THROWAWAY").as_deref() == Ok("1") {
        return true;
    }
    eprintln!(
        "{test}: skipped, it makes login roles; set ATTENUO_TEST_POSTGRES_THROWAWAY=1 on a \
         cluster made for the tests"
    );
    false
}

/// Held while a test changes the cluster's roles (`roles.sql`, a new login), which the tests
/// of this binary share.
fn roles_lock() -> std::sync::MutexGuard<'static, ()> {
    static ROLES: std::sync::Mutex<()> = std::sync::Mutex::new(());
    ROLES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// `url` with its user replaced.
fn with_user(url: &str, user: &str) -> String {
    let rest = url.strip_prefix("postgres://").expect("a postgres:// URL");
    let host = rest.split_once('@').map_or(rest, |(_, h)| h);
    format!("postgres://{user}@{host}")
}

/// A schema of its own (made as `roles.sql` makes it when `roles` is set), migrated, and the
/// files of a server on it; the schema and the roles made are dropped at the end.
struct Site {
    admin: PostgresLeaseStore,
    superuser: PostgresConfig,
    schema: String,
    dir: tempfile::TempDir,
    roles: Vec<String>,
}

impl Site {
    fn new(base: PostgresConfig, roles: bool) -> Self {
        let schema = fresh("pgstore");
        let mut superuser = base;
        superuser.schema.clone_from(&schema);
        if roles {
            // `roles.sql` for this schema, run by the superuser through a handle on a probe
            // schema of its own: the group roles, the schema owned by attenuo_migrate, and
            // what PUBLIC loses.
            // Cluster-wide: two tests running it at once can meet in the role catalog
            // ("tuple concurrently updated").
            let _roles = roles_lock();
            let mut probe = superuser.clone();
            probe.schema = fresh("pgprobe");
            PostgresLeaseStore::migrate(&probe).expect("migrate a probe schema");
            let any = PostgresLeaseStore::open(&probe, &Fence::new()).expect("open it");
            let ran = any.execute_batch(&attenuo_audit::postgres::roles_sql(&schema).unwrap());
            any.execute_batch(&format!("DROP SCHEMA {} CASCADE", probe.schema))
                .unwrap();
            ran.unwrap();
        }
        PostgresLeaseStore::migrate(&superuser).expect("migrate a fresh schema");
        let admin = PostgresLeaseStore::open(&superuser, &Fence::new()).expect("open it");
        let dir = tempfile::tempdir().unwrap();
        let key = attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
            issuer: "https://attenuo.example".into(),
            audience: "attenuo-test".into(),
            max_depth: 4,
            default_ttl: time::Duration::minutes(5),
        });
        std::fs::write(dir.path().join("issuer.pem"), key.private_key_pem()).unwrap();
        std::fs::write(
            dir.path().join("policies.cedar"),
            "permit(principal, action, resource);",
        )
        .unwrap();
        Self {
            admin,
            superuser,
            schema,
            dir,
            roles: Vec::new(),
        }
    }

    /// A login role in `group`, with its password in a private file: (url, password file).
    fn login(&mut self, group: &str) -> (String, std::path::PathBuf) {
        let name = fresh("storetest");
        let password = fresh("pw");
        let _roles = roles_lock();
        self.admin
            .execute_batch(&format!(
                "CREATE ROLE {name} LOGIN PASSWORD '{password}' IN ROLE {group}"
            ))
            .unwrap();
        self.roles.push(name.clone());
        let file = self.dir.path().join(&name);
        write_private(&file, &password);
        (with_user(&self.superuser.url, &name), file)
    }

    /// The config file of a node: `[store]` with `store` (TOML lines) added. Its lease is far
    /// longer than a busy machine stops a test for: no test here waits for one to run out.
    fn config(&self, store: &str) -> Config {
        let text = format!(
            "[issuer]\nissuer = \"https://attenuo.example\"\naudience = \"attenuo-test\"\n\
             private_key_pem_path = {key:?}\n\n\
             [policy]\npolicies_path = {policy:?}\n\n\
             [dev]\nallow_root_mint = true\n\n\
             [admin]\ntoken = \"{ADMIN}\"\n\n\
             [store]\nbackend = \"postgres\"\nschema = \"{schema}\"\ntls = \"disable\"\n\
             replication = \"storage\"\nrollback_reference = \"none_attested\"\n\
             leader_ttl_seconds = 30\nleader_renew_ms = 200\nleader_margin_ms = 1000\n{store}\n",
            key = self.dir.path().join("issuer.pem").display().to_string(),
            policy = self.dir.path().join("policies.cedar").display().to_string(),
            schema = self.schema,
        );
        let path = self.dir.path().join(format!("{}.toml", fresh("node")));
        std::fs::write(&path, text).unwrap();
        Config::load(&path).unwrap()
    }
}

impl Drop for Site {
    fn drop(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(30);
        let sql = format!("DROP SCHEMA IF EXISTS {} CASCADE", self.schema);
        while self.admin.execute_batch(&sql).is_err() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(200));
        }
        let _roles = roles_lock();
        for r in &self.roles {
            let _ = self.admin.execute_batch(&format!(
                "REVOKE ALL ON DATABASE attenuo_test FROM {r}; DROP OWNED BY {r}; DROP ROLE {r}"
            ));
        }
    }
}

fn write_private(path: &Path, text: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// Start a node from `config` off the runtime: the error text when it does not start.
async fn start(config: Config) -> Result<Node, String> {
    let built = tokio::task::spawn_blocking(move || {
        attenuo_server::build(&config).map(|(app, state)| (app, state, config))
    })
    .await
    .unwrap()
    .map_err(|e| format!("{e:#}"))?;
    let (app, state, config) = built;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn({
        let state = state.clone();
        async move {
            let _ = attenuo_server::run(&config, state, app, listener, async {
                let _ = stopped.await;
            })
            .await;
        }
    });
    Ok(Node {
        url,
        stop: Some(stop),
        task: Some(task),
    })
}

struct Node {
    url: String,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl Node {
    async fn get(&self, path: &str) -> (StatusCode, Value) {
        let resp = attenuo_tls::http_client_builder(attenuo_tls::Peer::Other)
            .build()
            .unwrap()
            .get(format!("{}{path}", self.url))
            .bearer_auth(ADMIN)
            .send()
            .await
            .unwrap();
        (resp.status(), resp.json().await.unwrap_or(Value::Null))
    }

    /// Poll `/leaderz` until it answers 200, at most 30 s.
    async fn leads(&self) -> bool {
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            if self.get("/leaderz").await.0 == StatusCode::OK {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        false
    }

    async fn stop(mut self) {
        if let Some(s) = self.stop.take() {
            let _ = s.send(());
        }
        if let Some(t) = self.task.take() {
            let _ = t.await;
        }
    }
}

/// The tests' own login is a superuser: refused before anything is opened.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_superuser_login_does_not_start() {
    let Some(base) = base("a_superuser_login_does_not_start") else {
        return;
    };
    let site = Site::new(base, false);
    let config = site.config(&format!(
        "url = {:?}\npassword_env = \"PGPASSWORD\"",
        site.superuser.url
    ));
    let e = start(config)
        .await
        .err()
        .expect("a superuser was let start");
    assert!(e.contains("is a superuser"), "{e}");
    assert!(e.contains("[store] url"), "{e}");
}

/// A runtime login and a prune login made as `roles.sql` makes them start a node that leads,
/// and the operator's accepted digest reaches the node (`GET /admin/cluster`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_runtime_login_starts_a_node_that_leads() {
    let test = "a_runtime_login_starts_a_node_that_leads";
    let Some(base) = base(test) else {
        return;
    };
    if !throwaway(test) {
        return;
    }
    let mut site = Site::new(base, true);
    let (runtime, runtime_pw) = site.login("attenuo_runtime");
    let (prune, prune_pw) = site.login("attenuo_prune");
    let mut config = site.config(&format!(
        "url = {runtime:?}\npassword_file = {:?}\nprune_url = {prune:?}\n\
         prune_password_file = {:?}\nnode_name = \"node-a\"",
        runtime_pw.display().to_string(),
        prune_pw.display().to_string(),
    ));
    let accepted = format!("{}@1.1", "ab".repeat(32));
    config.store.accept_cluster_digests = Some(accepted.clone());
    let node = start(config).await.expect("a node from [store]");
    let (status, cluster) = node.get("/admin/cluster").await;
    assert_eq!(status, StatusCode::OK, "{cluster}");
    assert_eq!(
        cluster["accepted_digests"],
        Value::String(accepted),
        "{cluster}"
    );
    assert!(node.leads().await, "the only node never led");
    let (status, ready) = node.get("/readyz").await;
    assert_eq!(status, StatusCode::OK, "{ready}");
    node.stop().await;
}

/// A prune login that is not a member of `attenuo_prune` is refused at start, though the
/// runtime login passes: it could not delete pruned rows or mark an anchor as shipped, and
/// a login that is not in that role is not what `roles.sql` made for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_prune_login_outside_the_prune_role_does_not_start() {
    let test = "a_prune_login_outside_the_prune_role_does_not_start";
    let Some(base) = base(test) else {
        return;
    };
    if !throwaway(test) {
        return;
    }
    let mut site = Site::new(base, true);
    let (runtime, runtime_pw) = site.login("attenuo_runtime");
    // A second runtime login, given as the prune login.
    let (prune, prune_pw) = site.login("attenuo_runtime");
    let config = site.config(&format!(
        "url = {runtime:?}\npassword_file = {:?}\nprune_url = {prune:?}\n\
         prune_password_file = {:?}\nnode_name = \"node-a\"",
        runtime_pw.display().to_string(),
        prune_pw.display().to_string(),
    ));
    let e = start(config)
        .await
        .err()
        .expect("a prune login outside attenuo_prune was let start");
    assert!(e.contains("is not a member of attenuo_prune"), "{e}");
    assert!(e.contains("[store] prune_url"), "{e}");
}

/// A schema an import began to fill and did not finish is refused at start.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unfinished_import_refuses_the_start() {
    let test = "an_unfinished_import_refuses_the_start";
    let Some(base) = base(test) else {
        return;
    };
    if !throwaway(test) {
        return;
    }
    let mut site = Site::new(base, true);
    // As `attenuo store import` leaves it after its first step: the schema's owner writes
    // the marker (the superuser here).
    site.admin
        .execute_batch(
            "INSERT INTO audit_meta (key, value) VALUES ('import_from_sqlite', \
             '{\"state\":\"pending\"}')",
        )
        .unwrap();
    let (runtime, runtime_pw) = site.login("attenuo_runtime");
    let config = site.config(&format!(
        "url = {runtime:?}\npassword_file = {:?}",
        runtime_pw.display().to_string()
    ));
    let e = start(config)
        .await
        .err()
        .expect("an unfinished import started");
    assert!(e.contains("import"), "{e}");
}

/// A pooler in transaction mode refuses the start with its own message, before the privilege
/// check.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_transaction_pooler_refuses_the_start() {
    let test = "a_transaction_pooler_refuses_the_start";
    let Some(base) = base(test) else {
        return;
    };
    let Ok(pooler) = std::env::var("ATTENUO_TEST_PGBOUNCER_URL") else {
        let required = std::env::var("ATTENUO_REQUIRE_PGBOUNCER").is_ok_and(|v| v == "1");
        assert!(
            !required,
            "ATTENUO_REQUIRE_PGBOUNCER=1 but no ATTENUO_TEST_PGBOUNCER_URL"
        );
        eprintln!("{test}: skipped, ATTENUO_TEST_PGBOUNCER_URL is not set");
        return;
    };
    let site = Site::new(base, false);
    let config = site.config(&format!("url = {pooler:?}\npassword_env = \"PGPASSWORD\""));
    let e = start(config)
        .await
        .err()
        .expect("a transaction pooler started");
    assert!(e.contains("pooler in transaction mode"), "{e}");
}

/// A webhook receiver that takes everything: its URL and the number of bodies taken.
async fn receiver() -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let taken = std::sync::Arc::new(AtomicUsize::new(0));
    let app = axum::Router::new()
        .route(
            "/",
            axum::routing::post(
                |axum::extract::State(n): axum::extract::State<std::sync::Arc<AtomicUsize>>| async move {
                    n.fetch_add(1, Ordering::SeqCst);
                    StatusCode::OK
                },
            ),
        )
        .with_state(std::sync::Arc::clone(&taken));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });
    (url, taken)
}

/// With `prune_url`, a node started from the file records an anchor it shipped
/// (`shipped_at`), which only the prune login may write: a new term then reads it as shipped
/// and does not ship it again (the known limit of PR 7b-2b, closed by the prune login).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_prune_login_records_a_shipped_anchor() {
    let test = "the_prune_login_records_a_shipped_anchor";
    let Some(base) = base(test) else {
        return;
    };
    if !throwaway(test) {
        return;
    }
    let mut site = Site::new(base, true);
    let (runtime, runtime_pw) = site.login("attenuo_runtime");
    let (prune, prune_pw) = site.login("attenuo_prune");
    let (hook, taken) = receiver().await;
    let config = site.config(&format!(
        "url = {runtime:?}\npassword_file = {:?}\nprune_url = {prune:?}\n\
         prune_password_file = {:?}\n\n\
         [audit]\ncheckpoint_every = 1\n\n\
         [leases]\nretention_seconds = 0\nrun_state_retention_seconds = 0\n\
         user_window_retention_seconds = 0\n\n\
         [audit.retention]\nprune = \"manual\"\nmin_age_seconds = 0\n\n\
         [audit.sink]\nkind = \"webhook\"\nurl = {hook:?}\n",
        runtime_pw.display().to_string(),
        prune_pw.display().to_string(),
    ));
    let node = start(config).await.expect("a node from [store]");
    assert!(node.leads().await, "the only node never led");
    // The takeover's records are in the log; prune through the first once the sink took
    // its checkpoint (the prune guard waits for that).
    let deadline = Instant::now() + Duration::from_secs(30);
    let client = attenuo_tls::http_client_builder(attenuo_tls::Peer::Other)
        .build()
        .unwrap();
    loop {
        let resp = client
            .post(format!("{}/admin/audit/prune", node.url))
            .bearer_auth(ADMIN)
            .json(&serde_json::json!({"through": 1}))
            .send()
            .await
            .unwrap();
        let status = resp.status();
        let body = resp.text().await.unwrap();
        if status == StatusCode::OK {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the prune never went: {status} {body}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let shipped = || {
        let mut n = 0;
        site.admin
            .with_raw_tx(|tx| {
                n = tx
                    .value_i64("SELECT count(*) FROM audit_anchors WHERE shipped_at IS NOT NULL")?;
                Ok(())
            })
            .unwrap();
        n
    };
    let deadline = Instant::now() + Duration::from_secs(30);
    while shipped() == 0 {
        assert!(
            Instant::now() < deadline,
            "the anchor was not recorded as shipped ({} bodies taken)",
            taken.load(std::sync::atomic::Ordering::SeqCst)
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    node.stop().await;
}
