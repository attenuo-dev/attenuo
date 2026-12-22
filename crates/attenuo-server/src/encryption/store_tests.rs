//! The whole server on a store whose values are sealed under a real key ring, with the fake
//! key service and a chain of key records that is a map (`ring_tests.rs`): a gated call, its
//! grant and its retry, the approval token, a revocation by user, the lease tree, both
//! notifiers across a restart, and an outage of the key service. No config reaches this:
//! `[encryption]` is refused at start.
//!
//! The ring keeps its keys in the store that uses it, so the two would hold each other and the
//! database would never close: the ring's side is a [`Weak`] here ([`KeysOf`]).

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

use attenuo_audit::seal::SEALED_VALUE_V1;
use attenuo_audit::value_seal::{TenantSealer, ValueSealing};
use attenuo_audit::{
    AuditError, KeyRow, KeyRowsIn, NewNotice, ServerStore, SetValuesSealed, SqliteLeaseStore,
};
use attenuo_core::{ManualClock, TenantId};
use attenuo_kms::{CacheConfig, KeyCache, WrapErrorKind};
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

/// What outlives a process: the key service, the chain and the time.
#[derive(Clone, Default)]
pub(crate) struct Deployment {
    kek: Arc<Kek>,
    chain: Arc<Chain>,
    clock: Arc<attenuo_kms::testing::ManualClock>,
}

impl Deployment {
    /// Nothing that needs a key works from now on: the key service fails with `fault`, and the
    /// keys in use are out of the cache.
    pub(crate) fn lose_the_keys(&self, fault: WrapErrorKind) {
        self.kek.fail_all(Some(fault));
        self.clock.advance(Duration::from_secs(7 * 24 * 3600));
    }

    /// The key service answers again.
    pub(crate) fn find_the_keys(&self) {
        self.kek.fail_all(None);
        self.clock.advance(Duration::from_secs(3600));
    }

    /// Seal every value of the next lease store this thread opens, also the platform's.
    pub(crate) fn seal_the_next_store(&self) {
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
            for t in [&TenantId::default_tenant(), &platform] {
                store
                    .set_values_sealed_at_for_tests(t, Some(OffsetDateTime::UNIX_EPOCH))
                    .unwrap();
            }
            let store = Arc::new(store.with_value_sealing(Arc::new(rings)));
            keys.0.set(Arc::downgrade(&store)).unwrap();
            store
        };
        crate::state::SHARE_FOR_TESTS.set(Some(Box::new(share)));
    }
}

struct Server {
    http: Spawned,
    state: Arc<AppState>,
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
    async fn start(d: &Deployment, dir: tempfile::TempDir, notify: Option<&str>) -> Self {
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
        d.seal_the_next_store();
        let (router, state) = crate::build_with_clock(&cfg, ManualClock::new()).unwrap();
        assert!(crate::state::SHARE_FOR_TESTS.take().is_none());
        Self {
            http: spawn_router(router).await.unwrap(),
            state,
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
    async fn stop(self) -> tempfile::TempDir {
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

    async fn admin(&self, path: &str, body: Option<Value>) -> (StatusCode, Value) {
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
    async fn root(&self, subject: &str) -> (String, String) {
        let (status, v) = self.mint(subject).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        let text = |k: &str| v[k].as_str().unwrap().to_owned();
        (text("access_token"), text("lease"))
    }

    async fn call(&self, token: &str, params: Value) -> Value {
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
    async fn gated(&self, token: &str, repo: &str) -> String {
        let v = self.delete(token, repo).await;
        assert_eq!(v["error"]["code"], -32008, "{v}");
        let id = &v["error"]["data"]["approval_id"];
        id.as_str().unwrap_or_else(|| panic!("{v}")).to_owned()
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
/// for now while the service is gone, and as a fault of the server for a withdrawn key.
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
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                crate::error::INTERNAL_DETAIL,
            ),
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
    let is_refused = |(status, v): (StatusCode, Value)| {
        assert_eq!((status, v["detail"].as_str().unwrap()), refused, "{v}");
    };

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
    is_refused(s.mint("bob").await);
    let leases = s.stored("SELECT CAST(count(*) AS TEXT) FROM leases");
    assert_eq!(leases, "1", "a lease of a refused token is stored");
    let user = json!({"user": "alice"});
    is_refused(s.admin("/admin/leases/revoke", Some(user)).await);
    let (_, v) = s.admin(&format!("/admin/leases/{lease}"), None).await;
    assert_eq!(v["active"], true, "{v}");
    assert_eq!(s.stored(records), before, "a refused change has a record");
    let path = format!("/admin/leases/{lease}/revoke");
    let (status, v) = s.admin(&path, Some(json!({"reason": "left"}))).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let reason = s.stored("SELECT coalesce(revoke_reason, 'none') FROM leases");
    assert_eq!(reason, "none");
    s.stop().await;
}
