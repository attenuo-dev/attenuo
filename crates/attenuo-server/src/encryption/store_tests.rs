//! The whole server on a store whose values are sealed under a real key ring, with the fake
//! key service and a chain of key records that is a map (`ring_tests.rs`): a gated call, its
//! grant and its retry, the approval token, a revocation by user, the lease tree, both
//! notifiers across a restart, an outage of the key service, and a server that gets its keys at
//! a restart. No config reaches this: `[encryption]` is refused at start. `server_tests` starts
//! the server as a release that accepts the section will, with a key file.
//!
//! The ring keeps its keys in the store that uses it, so the two would hold each other and the
//! database would never close: the ring's side is a [`Weak`] here ([`KeysOf`]).

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

use attenuo_audit::seal::SEALED_VALUE_V1;
use attenuo_audit::value_seal::{TenantSealer, ValueSealing, REASON_KEY_UNAVAILABLE};
use attenuo_audit::{
    AuditError, KeyRow, KeyRowsIn, NewNotice, Rewrapped, ServerStore, SetValuesSealed,
    SqliteLeaseStore,
};
use attenuo_core::{ManualClock, TenantId};
use attenuo_kms::{CacheConfig, KeyCache, WrapErrorKind, RETRY_PAUSE};
use attenuo_proxy::testing::{spawn_router, FakeMcpServer, Spawned};
use attenuo_proxy::UpstreamConfig;
use axum::body::Bytes;
use axum::routing::post;
use reqwest::StatusCode;
use serde_json::{json, Value};
use time::OffsetDateTime;

use super::ring::{KeyRecord, KeyRing, RingConfig, RingParts};
use super::ring_tests::{node, Chain, Kek};
use super::sealer::{KeyRecorder, RingSealer};
use crate::config::{LeaseNotifySection, NotifySection};
use crate::{AppState, Config};

mod delegated_tests;
mod outage_tests;
pub(crate) mod reader_tests;
mod rewrap_tests;
mod running_tests;
pub(crate) mod server_tests;
pub(crate) mod vault_tests;

const POLICY: &str = r#"
@id("allow")
permit(principal, action, resource);

@id("ask")
@obligation("approval")
forbid(principal, action == Action::"github/delete_repo", resource)
when { !context.approval.present };
"#;

/// The key rows of the store the ring seals for, which holds the ring.
#[derive(Default)]
struct KeysOf(OnceLock<Weak<SqliteLeaseStore>>);

impl KeysOf {
    fn store(&self) -> Result<Arc<SqliteLeaseStore>, AuditError> {
        self.0
            .get()
            .and_then(Weak::upgrade)
            .ok_or_else(|| AuditError::Storage("the store is closed".into()))
    }
}

impl KeyRowsIn for KeysOf {
    fn insert_key_row(&self, tenant: &TenantId, row: &KeyRow) -> Result<bool, AuditError> {
        self.store()?.insert_key_row(tenant, row)
    }
    fn key_row(&self, tenant: &TenantId, id: &str) -> Result<Option<KeyRow>, AuditError> {
        self.store()?.key_row(tenant, id)
    }
    fn key_rows(&self, tenant: &TenantId) -> Result<Vec<KeyRow>, AuditError> {
        self.store()?.key_rows(tenant)
    }
    fn activate_spare(
        &self,
        tenant: &TenantId,
        id: &str,
        node: &str,
        epoch: u64,
    ) -> Result<bool, AuditError> {
        self.store()?.activate_spare(tenant, id, node, epoch)
    }
    fn retire_key_row(
        &self,
        tenant: &TenantId,
        id: &str,
        at: OffsetDateTime,
    ) -> Result<bool, AuditError> {
        self.store()?.retire_key_row(tenant, id, at)
    }
    fn retire_spare_row(
        &self,
        tenant: &TenantId,
        id: &str,
        at: OffsetDateTime,
    ) -> Result<bool, AuditError> {
        self.store()?.retire_spare_row(tenant, id, at)
    }
    fn replace_wrapped_key(
        &self,
        tenant: &TenantId,
        id: &str,
        before: &[u8],
        now: &Rewrapped,
    ) -> Result<bool, AuditError> {
        self.store()?.replace_wrapped_key(tenant, id, before, now)
    }
    fn values_sealed_at(&self, tenant: &TenantId) -> Result<Option<OffsetDateTime>, AuditError> {
        self.store()?.values_sealed_at(tenant)
    }
}

/// Writes the key records to the test's chain.
struct ToChain(Arc<Chain>);

impl KeyRecorder for ToChain {
    fn record(&self, _: &TenantId, records: &[KeyRecord]) -> Result<(), AuditError> {
        self.0.write(records);
        Ok(())
    }
}

/// The rings of one process, one for each tenant and one for the platform.
struct Rings {
    platform: TenantId,
    keys: Arc<KeysOf>,
    deployment: Deployment,
    cache: Arc<KeyCache>,
    sealers: Mutex<HashMap<String, Arc<RingSealer>>>,
}

impl ValueSealing for Rings {
    fn tenant(&self, tenant: &TenantId) -> Option<Arc<dyn TenantSealer>> {
        let mut sealers = self.sealers.lock().unwrap();
        let sealer = sealers
            .entry(tenant.as_str().to_owned())
            .or_insert_with(|| {
                let d = &self.deployment;
                let parts = RingParts {
                    store: self.keys.clone(),
                    wrapper: d.kek.clone(),
                    cache: self.cache.clone(),
                    clock: d.clock.clone(),
                    chain: d.chain.clone(),
                    node: node(),
                    may_write: Arc::new(|| Ok(())),
                    first_keys: true,
                    config: RingConfig::default(),
                };
                let ring = KeyRing::new(tenant.clone(), parts).unwrap();
                Arc::new(RingSealer::new(
                    Arc::new(ring),
                    Arc::new(ToChain(d.chain.clone())),
                ))
            });
        Some(sealer.clone())
    }

    fn platform(&self) -> Option<Arc<dyn TenantSealer>> {
        self.tenant(&self.platform)
    }
}

/// How the next store a [`Deployment`] opens keeps its values.
#[derive(Clone, Copy, Default, PartialEq)]
enum Values {
    /// Clear: the server has no keys.
    Clear,
    /// Sealed from now on, and the clear ones of before are still read.
    SealedFromNow,
    /// Sealed, all of them.
    #[default]
    Sealed,
}

/// What outlives a process: the key service, the chain and the time.
#[derive(Clone, Default)]
pub(crate) struct Deployment {
    kek: Arc<Kek>,
    chain: Arc<Chain>,
    /// The key ring's clock, not the server's.
    pub(crate) clock: Arc<attenuo_kms::testing::ManualClock>,
    values: Values,
    /// `[encryption]`, for a server that starts with it.
    pub(crate) section: Option<crate::config::EncryptionSection>,
    /// The key service of that server, for the one the section names.
    pub(crate) service: Option<Arc<dyn attenuo_kms::KeyWrapper>>,
    /// The times of that server's delegated token keys; `None` when the issuer key signs.
    delegated: Option<crate::config::DelegatedKeyTimes>,
    /// The Postgres schema of that server and its node, for a database file.
    #[cfg(feature = "postgres")]
    pub(crate) schema: Option<(attenuo_audit::PostgresConfig, attenuo_audit::LeaderConfig)>,
}

impl Deployment {
    /// Nothing that needs a key works from now on: the key service fails with `fault`, and the
    /// keys in use are out of the cache.
    pub(crate) fn lose_the_keys(&self, fault: WrapErrorKind) {
        self.kek.fail_all(Some(fault));
        self.clock.advance(Duration::from_secs(7 * 24 * 3600));
    }

    /// The key `id` alone does not open any more, and the keys in use are out of the cache.
    pub(crate) fn lose_the_key(&self, id: &str) {
        self.kek.refuse_key(id, WrapErrorKind::UnwrapRefused);
        self.clock.advance(Duration::from_secs(7 * 24 * 3600));
    }

    /// The key `id` opens again.
    pub(crate) fn find_the_key(&self, id: &str) {
        self.kek.refuse_key_no_more(id);
        self.clock.advance(super::ring::REFUSED_FOR);
    }

    /// The key service answers again, and is asked again: it is left alone for a while after a
    /// failed call.
    pub(crate) fn find_the_keys(&self) {
        self.kek.fail_all(None);
        self.clock.advance(RETRY_PAUSE);
    }

    /// Seal the values of the next lease store this thread opens, also the platform's, as `values`
    /// says.
    pub(crate) fn seal_the_next_store(&self) {
        if self.values == Values::Clear {
            return;
        }
        let deployment = self.clone();
        let share = move |store: SqliteLeaseStore, platform: TenantId| -> Arc<dyn ServerStore> {
            let keys = Arc::new(KeysOf::default());
            let cache = KeyCache::new(CacheConfig::default(), deployment.clock.clone());
            let rings = Rings {
                platform: platform.clone(),
                keys: keys.clone(),
                cache: Arc::new(cache),
                deployment,
                sealers: Mutex::default(),
            };
            let all =
                (rings.deployment.values == Values::Sealed).then_some(OffsetDateTime::UNIX_EPOCH);
            for t in [&TenantId::default_tenant(), &platform] {
                store.set_values_sealed_at_for_tests(t, all).unwrap();
            }
            let store = Arc::new(store.with_value_sealing(Arc::new(rings)));
            keys.0.set(Arc::downgrade(&store)).unwrap();
            store
        };
        crate::state::SHARE_FOR_TESTS.set(Some(Box::new(share)));
    }
}

impl Deployment {
    fn storage(&self) -> crate::state::Storage {
        #[cfg(feature = "postgres")]
        if let Some((config, leader)) = &self.schema {
            return crate::state::Storage::Postgres {
                config: Box::new(config.clone()),
                leader: leader.clone(),
                checks: None,
            };
        }
        crate::state::Storage::Sqlite(None)
    }

    /// The server of `cfg`: with `[encryption]` through the start that accepts it, else with
    /// the values of its store sealed as `values` says.
    fn build(
        &self,
        cfg: &Config,
        clock: Arc<ManualClock>,
    ) -> anyhow::Result<(axum::Router, Arc<AppState>)> {
        let Some(section) = &self.section else {
            self.seal_the_next_store();
            let built = crate::build_with_clock(cfg, clock);
            assert!(crate::state::SHARE_FOR_TESTS.take().is_none());
            return built;
        };
        let mut cfg = cfg.clone();
        cfg.encryption = Some(section.clone());
        let keys = crate::encryption::of_server::TestKeys {
            clock: Some(self.clock.clone()),
            wrapper: self.service.clone(),
        };
        let state = Arc::new(AppState::from_config_accepting_encryption_for_tests(
            &cfg,
            clock,
            self.storage(),
            keys,
            self.delegated,
        )?);
        crate::takeover::install(&state);
        let router = crate::router(state.clone(), cfg.upstreams.clone(), &cfg);
        Ok((router, state))
    }
}

pub(crate) struct Server {
    http: Spawned,
    pub(crate) state: Arc<AppState>,
    clock: Arc<ManualClock>,
    client: reqwest::Client,
    upstream: FakeMcpServer,
    _upstream: Spawned,
    dir: tempfile::TempDir,
    admin: String,
}

/// A receiver of notices: the bodies it was sent.
async fn receiver() -> (Arc<Mutex<Vec<Value>>>, Spawned) {
    let got: Arc<Mutex<Vec<Value>>> = Arc::default();
    let keep = got.clone();
    let app = axum::Router::new().route(
        "/hook",
        post(move |body: Bytes| {
            let keep = keep.clone();
            async move {
                keep.lock()
                    .unwrap()
                    .push(serde_json::from_slice(&body).unwrap());
                StatusCode::NO_CONTENT
            }
        }),
    );
    (got, spawn_router(app).await.unwrap())
}

impl Server {
    pub(crate) async fn start(
        d: &Deployment,
        dir: tempfile::TempDir,
        notify: Option<&str>,
    ) -> Self {
        Self::start_with(d, dir, notify, |_| {}).await
    }

    pub(crate) async fn start_with(
        d: &Deployment,
        dir: tempfile::TempDir,
        notify: Option<&str>,
        change: impl FnOnce(&mut Config),
    ) -> Self {
        let upstream = FakeMcpServer::new(&["read_web", "delete_repo"]);
        let task = upstream.spawn().await.unwrap();
        let admin = uuid::Uuid::new_v4().to_string();
        let policies = dir.path().join("policies.cedar");
        std::fs::write(&policies, POLICY).unwrap();
        let mut cfg = Config::default();
        cfg.issuer.private_key_pem_path = Some(dir.path().join("keys/issuer.pem"));
        cfg.audit.sqlite_path = Self::database(&dir);
        cfg.policy.policies_path = Some(policies);
        cfg.policy.catalog = BTreeMap::from([(
            "github".to_string(),
            BTreeMap::from([
                ("read_web".to_string(), attenuo_policy::ToolAttrs::new()),
                ("delete_repo".to_string(), attenuo_policy::ToolAttrs::new()),
            ]),
        )]);
        cfg.upstreams = vec![UpstreamConfig::new("github", task.url("/mcp"))];
        cfg.admin.token = Some(admin.clone());
        cfg.dev.allow_root_mint = true;
        if let Some(url) = notify {
            const ENV: &str = "ATTENUO_TEST_SEALED_NOTIFY_SECRET";
            std::env::set_var(ENV, "0123456789".repeat(4));
            let mut leases = LeaseNotifySection::with_url(url);
            leases.secret_env = ENV.into();
            leases.timeout_seconds = 1;
            leases.max_attempts = 100;
            leases.initial_backoff_ms = 10;
            leases.max_backoff_seconds = 1;
            cfg.leases.notify = Some(leases);
            let mut approvals = NotifySection::new(url);
            approvals.secret_env = ENV.into();
            approvals.timeout_seconds = 1;
            approvals.max_attempts = 100;
            approvals.initial_backoff_ms = 10;
            approvals.max_backoff_seconds = 1;
            cfg.approvals.notify = Some(approvals);
        }
        change(&mut cfg);
        let clock = ManualClock::new();
        let (router, state) = if d.section.is_some() {
            // What the start asks of a key service or a database is not for the runtime's threads.
            let (d, clock) = (d.clone(), clock.clone());
            tokio::task::spawn_blocking(move || d.build(&cfg, clock))
                .await
                .unwrap()
                .unwrap()
        } else {
            d.build(&cfg, clock.clone()).unwrap()
        };
        Self {
            http: spawn_router(router).await.unwrap(),
            state,
            clock,
            client: reqwest::Client::new(),
            upstream,
            _upstream: task,
            dir,
            admin,
        }
    }

    fn database(dir: &tempfile::TempDir) -> String {
        let path = dir.path().join("attenuo.sqlite");
        path.to_string_lossy().into_owned()
    }

    /// Stop with no grace for the notifiers, and wait until the database is closed.
    pub(crate) async fn stop(self) -> tempfile::TempDir {
        let state = self.state.clone();
        tokio::task::spawn_blocking(move || {
            let t = state.tenants().default_tenant();
            if let Some(n) = &t.lease_notifier {
                n.shutdown(Duration::ZERO);
            }
            if let Some(n) = &t.approval_notifier {
                n.shutdown(Duration::ZERO);
            }
        })
        .await
        .unwrap();
        let released = self.state.released();
        let Self {
            http,
            state,
            client,
            dir,
            ..
        } = self;
        drop((client, http, state));
        tokio::time::timeout(Duration::from_secs(20), released)
            .await
            .expect("the store and its keys hold each other");
        dir
    }

    pub(crate) async fn admin(&self, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        let url = self.http.url(path);
        let req = match body {
            Some(b) => self.client.post(url).json(&b),
            None => self.client.get(url),
        };
        let resp = req.bearer_auth(&self.admin).send().await.unwrap();
        let status = resp.status();
        (status, resp.json().await.unwrap_or(Value::Null))
    }

    async fn mint(&self, subject: &str) -> (StatusCode, Value) {
        let body = json!({
            "subject": subject,
            "issuer": "https://idp.example",
            "agent": "planner",
            "capabilities": ["github:*"],
        });
        self.admin("/admin/root-token", Some(body)).await
    }

    /// A new run of `subject`: its token and its lease.
    pub(crate) async fn root(&self, subject: &str) -> (String, String) {
        let (status, v) = self.mint(subject).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        let text = |k: &str| v[k].as_str().unwrap().to_owned();
        (text("access_token"), text("lease"))
    }

    pub(crate) async fn call(&self, token: &str, params: Value) -> Value {
        let resp = self
            .client
            .post(self.http.url("/mcp/github"))
            .header("accept", "application/json, text/event-stream")
            .bearer_auth(token)
            .json(&json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        resp.json().await.unwrap()
    }

    async fn delete(&self, token: &str, repo: &str) -> Value {
        let params = json!({"name": "delete_repo", "arguments": {"repo": repo}});
        self.call(token, params).await
    }

    /// The approval a call of `repo` asks for.
    pub(crate) async fn gated(&self, token: &str, repo: &str) -> String {
        let v = self.delete(token, repo).await;
        assert_eq!(v["error"]["code"], -32008, "{v}");
        let id = &v["error"]["data"]["approval_id"];
        id.as_str().unwrap_or_else(|| panic!("{v}")).to_owned()
    }

    /// The answer to a renewal of the token's lease.
    async fn renew(&self, token: &str) -> (StatusCode, Value) {
        let url = self.http.url("/token/renew");
        let resp = self.client.post(url).bearer_auth(token).send().await;
        let resp = resp.unwrap();
        (resp.status(), resp.json().await.unwrap_or(Value::Null))
    }

    async fn grant(&self, id: &str) -> Value {
        let path = format!("/admin/approvals/{id}");
        let (status, v) = self.admin(&path, Some(json!({"decision": "grant"}))).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        v
    }

    /// The text of `sql` in the server's database, read as another process would.
    fn stored(&self, sql: &str) -> String {
        let db = rusqlite::Connection::open(Self::database(&self.dir)).unwrap();
        db.query_row(sql, [], |r| r.get(0)).unwrap()
    }

    /// Run `sql` in the server's database, as another process would.
    fn change(&self, sql: &str) -> usize {
        let db = rusqlite::Connection::open(Self::database(&self.dir)).unwrap();
        db.execute(sql, []).unwrap()
    }
}

/// A gated call is asked for, granted and retried once; a second one is used by its approval
/// token. The rows are sealed, and what the operator and the agent read is the content.
#[tokio::test]
async fn a_gated_call_is_granted_and_retried_on_a_sealed_store() {
    let d = Deployment::default();
    let s = Server::start(&d, tempfile::tempdir().unwrap(), None).await;
    let (token, _) = s.root("alice").await;
    let id = s.gated(&token, "alice/site").await;
    assert_eq!(s.gated(&token, "alice/site").await, id, "joined");
    let row = s.stored("SELECT arguments || server || tool || chain FROM approvals");
    assert_eq!(row.matches(SEALED_VALUE_V1).count(), 4, "{row}");
    assert!(!row.contains("alice") && !row.contains("delete_repo"));

    let path = format!("/admin/approvals/{id}");
    let (_, seen) = s.admin(&path, None).await;
    assert_eq!(
        seen["call"]["arguments"],
        json!({"repo": "alice/site"}),
        "{seen}"
    );
    s.grant(&id).await;
    let v = s.delete(&token, "alice/site").await;
    assert!(v.get("result").is_some(), "{v}");
    let (_, seen) = s.admin(&path, None).await;
    assert_eq!(seen["state"], "consumed", "{seen}");
    // Once only.
    let second = s.gated(&token, "alice/site").await;
    assert_ne!(second, id);

    let granted = s.grant(&second).await;
    let with = |approval: &Value| {
        json!({
            "name": "delete_repo",
            "arguments": {"repo": "alice/site"},
            "_meta": {"dev.attenuo/approval": approval},
        })
    };
    let v = s.call(&token, with(&granted["approval_token"])).await;
    assert!(v.get("result").is_some(), "{v}");
    let v = s.call(&token, with(&granted["approval_token"])).await;
    assert_eq!(v["error"]["data"]["reason"], "approval_invalid", "{v}");
    let deletes = s
        .upstream
        .recorded_calls()
        .iter()
        .filter(|c| c.params["name"] == "delete_repo")
        .count();
    assert_eq!(deletes, 2);
    let chain = s.state.unscoped_audit().verify_chain().unwrap();
    assert!(chain.ok, "{chain:?}");
    s.stop().await;
}

/// A user's leases are found by the user's name and shown with it, over tags made in an
/// earlier process too.
#[tokio::test]
async fn a_user_is_revoked_and_shown_on_a_sealed_store() {
    let d = Deployment::default();
    let s = Server::start(&d, tempfile::tempdir().unwrap(), None).await;
    let (_, first) = s.root("alice").await;
    let (_, bobs) = s.root("bob").await;
    let dir = s.stop().await;

    let s = Server::start(&d, dir, None).await;
    let (_, second) = s.root("alice").await;
    let subjects = s.stored("SELECT group_concat(subject || issuer) FROM lease_subjects");
    assert!(!subjects.contains("alice") && !subjects.contains("idp.example"));
    let tree = |lease: &str| format!("/admin/leases/{lease}/tree");
    let (_, v) = s.admin(&tree(&first), None).await;
    assert_eq!(v["nodes"][0]["subject"], "alice", "{v}");

    let body = json!({"user": "alice", "reason": "laptop stolen"});
    let (status, v) = s.admin("/admin/leases/revoke", Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["revoked_count"], 2, "{v}");
    for (lease, active) in [(&first, false), (&second, false), (&bobs, true)] {
        let (_, v) = s.admin(&format!("/admin/leases/{lease}"), None).await;
        assert_eq!(v["active"], active, "{v}");
    }
    let reasons = s.stored("SELECT group_concat(revoke_reason) FROM leases");
    assert_eq!(reasons.matches(SEALED_VALUE_V1).count(), 2);
    assert!(!reasons.contains("laptop"));
    s.stop().await;
}

/// The notices of both notifiers left open at a stop are stored sealed, and delivered whole
/// after the restart, each once.
#[tokio::test]
async fn both_notifiers_deliver_sealed_notices_across_a_restart() {
    let d = Deployment::default();
    // A port nothing listens on any more: every delivery fails until the restart.
    let closed = {
        let (_, gone) = receiver().await;
        gone.url("/hook")
    };
    let s = Server::start(&d, tempfile::tempdir().unwrap(), Some(&closed)).await;
    let (token, lease) = s.root("alice").await;
    let approval = s.gated(&token, "alice/site").await;
    let path = format!("/admin/leases/{lease}/revoke");
    let (status, _) = s.admin(&path, Some(json!({"reason": "left"}))).await;
    assert_eq!(status, StatusCode::OK);
    let event = uuid::Uuid::new_v4().to_string();
    let body = json!({"type": "approval.pending", "event_id": event, "n": 1}).to_string();
    let notice = NewNotice {
        event_id: &event,
        kind: "approval.pending",
        approval_id: "a-1",
        body: body.as_bytes(),
    };
    let store = s.state.unscoped_leases().clone();
    store
        .outbox_insert(
            &TenantId::default_tenant(),
            notice,
            OffsetDateTime::now_utc(),
        )
        .unwrap();
    assert_eq!(store.outbox_open_count().unwrap(), 3);
    drop(store);
    let stored = s.stored("SELECT group_concat(CAST(body AS TEXT)) FROM notice_outbox");
    assert_eq!(stored.matches(SEALED_VALUE_V1).count(), 3, "{stored}");
    let dir = s.stop().await;

    let (got, hook) = receiver().await;
    let s = Server::start(&d, dir, Some(&hook.url("/hook"))).await;
    for _ in 0..500 {
        if s.state.unscoped_leases().outbox_open_count().unwrap() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(s.state.unscoped_leases().outbox_open_count().unwrap(), 0);
    let got = got.lock().unwrap().clone();
    let of = |kind: &str| got.iter().filter(|v| v["type"] == kind).collect::<Vec<_>>();
    let pending = of("approval.pending");
    assert_eq!(pending.len(), 2, "{got:?}");
    assert_eq!(pending[0]["approval_id"], approval.as_str());
    assert_eq!(pending[1]["event_id"], event.as_str());
    let revoked = of("lease.revoked");
    assert_eq!(revoked.len(), 1, "{got:?}");
    assert_eq!(revoked[0]["lease_ids"], json!([lease]));
    s.stop().await;
}

/// With the key service gone, or its key disabled, and the keys out of the cache, calls with no
/// approval are decided and a lease is revoked. What needs a key is refused and stores nothing:
/// for now while the service is gone (503), and until access is given back for a withdrawn key
/// (410), of which an agent that asks for a token is told as of the first. A revocation by user
/// says in both cases that no lease was revoked. The audit log is not sealed here
/// (`outage_tests` has one that is).
#[tokio::test]
async fn an_outage_of_the_key_service_stops_only_what_needs_a_key() {
    for (fault, refused) in [
        (
            WrapErrorKind::Unavailable,
            (
                StatusCode::SERVICE_UNAVAILABLE,
                crate::error::SEALING_UNAVAILABLE_DETAIL,
            ),
        ),
        (
            WrapErrorKind::KeyDisabled,
            (StatusCode::GONE, crate::error::SEALING_WITHDRAWN_DETAIL),
        ),
    ] {
        what_an_outage_stops(fault, refused).await;
    }
}

async fn what_an_outage_stops(fault: WrapErrorKind, refused: (StatusCode, &str)) {
    let d = Deployment::default();
    let s = Server::start(&d, tempfile::tempdir().unwrap(), None).await;
    let (token, lease) = s.root("alice").await;
    let id = s.gated(&token, "alice/site").await;
    d.lose_the_keys(fault);
    let code = match refused.0 {
        StatusCode::SERVICE_UNAVAILABLE => "encryption_key_unavailable",
        _ => "encryption_key_withdrawn",
    };
    let is_refused_as = |(status, v): (StatusCode, Value), detail: &str| {
        assert_eq!((status, v["detail"].as_str().unwrap()), (refused.0, detail));
        assert_eq!(v["code"], code, "{v}");
    };
    let is_refused = |answer| is_refused_as(answer, refused.1);

    let read = json!({"name": "read_web", "arguments": {"repo": "x"}});
    let v = s.call(&token, read).await;
    assert!(v.get("result").is_some(), "{v}");
    let v = s.delete(&token, "alice/other").await;
    assert!(v.get("result").is_none(), "{v}");
    assert!(v["error"]["data"].get("approval_id").is_none(), "{v}");
    let records = "SELECT CAST(count(*) AS TEXT) FROM audit";
    let before = s.stored(records);
    let path = format!("/admin/approvals/{id}");
    is_refused(s.admin(&path, Some(json!({"decision": "grant"}))).await);
    assert_eq!(s.stored("SELECT state FROM approvals"), "pending");
    let (status, v) = s.mint("bob").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert_eq!(v["code"], "encryption_key_unavailable", "{v}");
    let leases = s.stored("SELECT CAST(count(*) AS TEXT) FROM leases");
    assert_eq!(leases, "1", "a lease of a refused token is stored");
    let user = json!({"user": "alice"});
    let nothing = crate::error::REVOKED_NOTHING_DETAIL;
    let revoke = "/admin/leases/revoke";
    is_refused_as(s.admin(revoke, Some(user.clone())).await, nothing);
    let preview = "/admin/leases/revoke?preview=true";
    is_refused_as(s.admin(preview, Some(user.clone())).await, nothing);
    let request = s.client.post(s.http.url(revoke)).bearer_auth(&s.admin);
    let headers = request.json(&user).send().await.unwrap().headers().clone();
    let wait = headers.get("retry-after").map(|v| v.to_str().unwrap());
    let unavailable = refused.0 == StatusCode::SERVICE_UNAVAILABLE;
    assert_eq!(wait, unavailable.then_some("5"));
    let (_, v) = s.admin(&format!("/admin/leases/{lease}"), None).await;
    assert_eq!(v["active"], true, "{v}");
    assert_eq!(s.stored(records), before, "a refused change has a record");
    // The tree is shown without what is sealed in it, also when no reason is.
    d.clock.advance(RETRY_PAUSE);
    let asked = d.kek.calls();
    let (status, v) = s.admin(&format!("/admin/leases/{lease}/tree"), None).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["keys_unavailable"], true, "{v}");
    assert_eq!(v["nodes"][0]["active"], true, "{v}");
    assert_eq!(v["nodes"][0]["subject"], Value::Null, "{v}");
    assert_eq!(d.kek.calls() - asked, 1);
    let path = format!("/admin/leases/{lease}/revoke");
    let (status, v) = s.admin(&path, Some(json!({"reason": "left"}))).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let reason = s.stored("SELECT coalesce(revoke_reason, 'none') FROM leases");
    assert_eq!(reason, "none");
    s.stop().await;
}

/// While the key of a stored reason cannot be used, every view of a revoked lease still says
/// that it is revoked, with a fixed text in place of the reason, and asks for a key once. Once
/// the key is back the reason is shown.
#[tokio::test]
async fn a_revoked_lease_is_shown_while_its_reason_cannot_be_opened() {
    for fault in [WrapErrorKind::Unavailable, WrapErrorKind::KeyDisabled] {
        revoked_leases_are_shown(fault).await;
    }
}

async fn revoked_leases_are_shown(fault: WrapErrorKind) {
    let d = Deployment::default();
    let s = Server::start(&d, tempfile::tempdir().unwrap(), None).await;
    let (token, lease) = s.root("alice").await;
    s.root("alice").await;
    let body = json!({"user": "alice", "reason": "laptop stolen"});
    let (status, v) = s.admin("/admin/leases/revoke", Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["revoked_count"], 2, "{v}");
    let seq = s.stored("SELECT CAST(max(seq) AS TEXT) FROM audit");
    let one = format!("/admin/leases/{lease}");
    let tree = format!("{one}/tree");
    let entry = format!("/admin/audit/entries/{seq}");

    let shown = async |reason: &str, asked: u64| {
        for path in [&one, &tree, &entry] {
            d.clock.advance(RETRY_PAUSE);
            let before = d.kek.calls();
            let (status, v) = s.admin(path, None).await;
            assert_eq!(status, StatusCode::OK, "{path}: {v}");
            assert_eq!(d.kek.calls() - before, asked, "{path}");
            let leases = match v.get("nodes").or_else(|| v.get("lease_states")) {
                Some(l) => l.as_array().unwrap().clone(),
                None => vec![v.clone()],
            };
            assert_eq!(leases.len(), if *path == entry { 2 } else { 1 }, "{v}");
            for l in &leases {
                assert_eq!(l["active"], false, "{path}: {v}");
                assert!(l["revoked_at"].is_string(), "{path}: {v}");
                assert_eq!(l["revoke_reason"], reason, "{path}: {v}");
            }
            if *path == tree {
                let missing = (asked > 0).then_some(json!(true));
                assert_eq!(v.get("keys_unavailable"), missing.as_ref(), "{v}");
                let subject = (asked == 0).then_some("alice");
                assert_eq!(leases[0]["subject"].as_str(), subject, "{v}");
            }
        }
    };
    let is_revoked = async || {
        let (status, v) = s.renew(&token).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
        assert_eq!(v["code"], "lease_revoked", "{v}");
    };
    // The first read may load an index key.
    s.admin(&tree, None).await;
    shown("laptop stolen", 0).await;
    d.lose_the_keys(fault);
    shown(REASON_KEY_UNAVAILABLE, 1).await;
    is_revoked().await;

    d.find_the_keys();
    s.admin(&tree, None).await;
    shown("laptop stolen", 0).await;

    // A reason that is not the lease's own is no key that is missing: the views refuse it. A
    // renewal does not read it.
    let moved = s.change(
        "UPDATE leases SET revoke_reason =
         (SELECT max(o.revoke_reason) FROM leases o WHERE o.id <> leases.id)",
    );
    assert_eq!(moved, 2);
    for path in [&one, &tree, &entry] {
        let (status, v) = s.admin(path, None).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{path}: {v}");
    }
    is_revoked().await;
    s.stop().await;
}

/// Approvals stored by a server without keys, with arguments that look like a sealed value or
/// are a whole one, are content for the server that has keys: they are listed, granted and
/// used, and the notifier tells of them and of their expiry.
#[tokio::test]
async fn clear_arguments_of_the_form_of_a_sealed_value_are_read_once_there_are_keys() {
    let whole = {
        let d = Deployment::default();
        let s = Server::start(&d, tempfile::tempdir().unwrap(), None).await;
        let (token, _) = s.root("alice").await;
        s.gated(&token, "alice/site").await;
        let sealed = s.stored("SELECT arguments FROM approvals");
        assert!(sealed.contains(SEALED_VALUE_V1), "{sealed}");
        s.stop().await;
        serde_json::from_str::<Value>(&sealed).unwrap()
    };
    let forms = [json!({"sealed": "attenuo-sealed-x"}), whole];

    let mut d = Deployment {
        values: Values::Clear,
        ..Deployment::default()
    };
    let closed = {
        let (_, gone) = receiver().await;
        gone.url("/hook")
    };
    let s = Server::start(&d, tempfile::tempdir().unwrap(), Some(&closed)).await;
    let (alice, _) = s.root("alice").await;
    let (bob, _) = s.root("bob").await;
    let of = |form: &Value| json!({"name": "delete_repo", "arguments": form});
    let mut asked = Vec::new();
    for form in &forms {
        for token in [&alice, &bob] {
            let v = s.call(token, of(form)).await;
            let id = v["error"]["data"]["approval_id"].as_str();
            asked.push(id.unwrap_or_else(|| panic!("{v}")).to_owned());
        }
    }
    let dir = s.stop().await;

    d.values = Values::SealedFromNow;
    let (got, hook) = receiver().await;
    let s = Server::start(&d, dir, Some(&hook.url("/hook"))).await;
    let stored = s.stored("SELECT group_concat(call_hash) FROM approvals");
    assert!(
        !stored.contains(attenuo_audit::seal::TAG_PREFIX),
        "{stored}"
    );
    let (status, list) = s.admin("/admin/approvals", None).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    for id in &asked {
        assert!(list.to_string().contains(id.as_str()), "{list}");
    }
    for (form, id) in forms.iter().zip([&asked[0], &asked[2]]) {
        let (_, v) = s.admin(&format!("/admin/approvals/{id}"), None).await;
        assert_eq!(&v["call"]["arguments"], form, "{v}");
        s.grant(id).await;
        let v = s.call(&alice, of(form)).await;
        assert!(v.get("result").is_some(), "{v}");
        let calls = s.upstream.recorded_calls();
        assert_eq!(&calls.last().unwrap().params["arguments"], form);
    }
    // Past the end of the other two.
    s.clock.advance(Duration::from_secs(24 * 3600));
    let notifier = s.state.tenants().default_tenant();
    notifier
        .approval_notifier
        .as_ref()
        .unwrap()
        .clock_advanced();
    let told = |kind: &str| -> Vec<String> {
        let got = got.lock().unwrap();
        let of = got.iter().filter(|v| v["type"] == kind);
        let mut ids: Vec<_> = of
            .map(|v| v["approval_id"].as_str().unwrap().to_owned())
            .collect();
        ids.sort();
        ids
    };
    for _ in 0..500 {
        if told("approval.expired").len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let sorted = |mut ids: Vec<String>| {
        ids.sort();
        ids
    };
    let left = vec![asked[1].clone(), asked[3].clone()];
    assert_eq!(told("approval.expired"), sorted(left));
    assert_eq!(told("approval.pending"), sorted(asked));
    s.stop().await;
}

/// With no keys a revocation is not refused for the text of its reason: a text of the form of a
/// sealed value is left out of the store.
#[tokio::test]
async fn a_revocation_without_keys_is_not_refused_for_its_reason() {
    let d = Deployment {
        values: Values::Clear,
        ..Deployment::default()
    };
    let s = Server::start(&d, tempfile::tempdir().unwrap(), None).await;
    let looks = json!({ "sealed": SEALED_VALUE_V1 }).to_string();
    for by_lease in [true, false] {
        let (_, lease) = s.root("alice").await;
        let (path, body) = if by_lease {
            let path = format!("/admin/leases/{lease}/revoke");
            (path, json!({ "reason": looks }))
        } else {
            let path = "/admin/leases/revoke".to_owned();
            (path, json!({ "user": "alice", "reason": looks }))
        };
        let (status, v) = s.admin(&path, Some(body)).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        let (_, v) = s.admin(&format!("/admin/leases/{lease}"), None).await;
        assert_eq!(v["active"], false, "{v}");
    }
    s.stop().await;
}
