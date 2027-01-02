//! The platform guard and a tenant's policy reload on the server (plan PR 9): the guard denies
//! at every tenant and at the default, over AuthZEN and in the records; a guard that does not
//! fit one tenant stops only that tenant; the guard reload and a tenant's policy reload refuse
//! what they must and change nothing then; a tenant's policy reload changes no other tenant.
//! Every secret is made at run time.

use std::sync::Arc;

use attenuo_audit::AuditSink as _;
use attenuo_core::{AgentId, Capability, CapabilitySet, OriginatingUser};
use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, StatusCode};
use axum::Extension;
use serde_json::{json, Value};
use tower::ServiceExt as _;

use crate::config::{Config, TenancySection};
use crate::error::ApiError;
use crate::operators::AdminIdentity;
use crate::state::AppState;
use crate::tenancy::admin_scope_tests::platform_records_of;
use crate::tenancy::meeting_for_tests::Meeting;
use crate::tenant::{TenantCtx, TenantState};

const PUBLIC: &str = "https://attenuo.example";

/// The guard most tests use: `push` is never allowed, and `delete_repo` (which every tenant
/// puts behind an approval) neither.
pub(crate) const GUARD: &str = "@id(\"no-push\")\n\
     forbid (principal, action, resource) when { resource.name == \"push\" };\n\
     @id(\"no-delete\")\n\
     forbid (principal, action, resource) when { resource.name == \"delete_repo\" };\n";

/// A guard that names an action: it validates only against a tenant whose catalog declares
/// `github/delete_repo`.
pub(crate) const GUARD_NAMES_ACTION: &str =
    "@id(\"no-delete\")\nforbid (principal, action == Action::\"github/delete_repo\", resource);\n";

/// The policy of `tenant`: a permit for its own calls, and an approval in front of
/// `delete_repo`.
fn policy(tenant: &str) -> String {
    format!(
        "@id(\"own\")\n\
         permit (principal, action, resource) when {{ context.attenuo_tenant == \"{tenant}\" }};\n\
         @id(\"ask\")\n@obligation(\"approval\")\n\
         forbid (principal, action, resource) when {{ resource.name == \"delete_repo\" && \
         !context.approval.present }};\n"
    )
}

pub(crate) fn sha256_hex(s: &str) -> String {
    use sha2::Digest as _;
    hex::encode(sha2::Sha256::digest(s.as_bytes()))
}

/// The sections of a tenant or the default; with `delete_repo` in its catalog when `declare`.
fn sections(tenant: &str, policy_path: &str, declare: bool) -> String {
    let catalog = if declare {
        "[policy.catalog.github.delete_repo]\nreadonly = false\n"
    } else {
        ""
    };
    format!(
        "[approvals]\nclient_id = \"approval-page\"\n\
         [policy]\npolicies_path = \"{policy_path}\"\nunknown_tools = \"allow\"\n{catalog}\
         [[agents]]\nid = \"coder\"\nsecret_sha256 = \"{}\"\n\
         [[upstreams]]\nname = \"github\"\nurl = \"https://mcp.example.com/github\"\n",
        sha256_hex(&format!("{tenant}-coder-pass")),
    )
}

/// The `[admin] token` of the fixture, made at run time.
pub(crate) fn admin_token() -> String {
    format!("guard-admin-{}", "0123456789".repeat(4))
}

pub(crate) struct Fixture {
    _tmp: tempfile::TempDir,
    pub(crate) config: Config,
    root: std::path::PathBuf,
}

impl Fixture {
    /// The default tenant and the tenants `alpha` and `beta`, each with its own permit;
    /// `delete_repo` declared everywhere but in beta's catalog. With `guard`, it is
    /// `[tenancy] guard_policies`.
    pub(crate) fn new(guard: Option<&str>) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let (tenants, keys) = (root.join("tenants"), root.join("keys"));
        std::fs::create_dir(&tenants).unwrap();
        std::fs::create_dir(&keys).unwrap();
        let default_policy = root.join("default.cedar");
        std::fs::write(&default_policy, policy("default")).unwrap();
        let mut config = Config::from_toml(&format!(
            "[server]\nlisten = \"127.0.0.1:0\"\npublic_url = \"{PUBLIC}\"\n\
             [issuer]\nissuer = \"{PUBLIC}\"\n\
             [admin]\nserve_on_main_listener = true\ntoken = \"{}\"\n{}",
            admin_token(),
            sections("default", &default_policy.display().to_string(), true)
        ))
        .unwrap();
        let guard_policies = guard.map(|text| {
            let path = root.join("guard.cedar");
            std::fs::write(&path, text).unwrap();
            path
        });
        config.tenancy = Some(TenancySection {
            enabled: true,
            directory: Some(tenants.clone()),
            egress_allow: vec!["mcp.example.com".into()],
            keys_directory: Some(keys),
            guard_policies,
            ..TenancySection::default()
        });
        for name in ["alpha", "beta"] {
            let dir = tenants.join(name);
            std::fs::create_dir(&dir).unwrap();
            std::fs::write(dir.join("policies.cedar"), policy(name)).unwrap();
            std::fs::write(
                dir.join(crate::tenancy::spec::TENANT_FILE),
                sections(name, "policies.cedar", name == "alpha"),
            )
            .unwrap();
        }
        Self {
            _tmp: tmp,
            config,
            root,
        }
    }

    /// The tenant `name` too, as alpha is.
    pub(crate) fn add_tenant(&self, name: &str) {
        std::fs::create_dir(self.root.join("tenants").join(name)).unwrap();
        std::fs::write(self.policy_file(name), policy(name)).unwrap();
        let text = sections(name, "policies.cedar", true);
        std::fs::write(self.tenant_file(name), text).unwrap();
    }

    pub(crate) fn server(&self) -> (axum::Router, Arc<AppState>) {
        let state = Arc::new(AppState::from_config_with_tenancy_for_tests(&self.config).unwrap());
        let mut plain = self.config.clone();
        plain.tenancy = None;
        let app = crate::router(Arc::clone(&state), plain.upstreams.clone(), &plain);
        (app, state)
    }

    pub(crate) fn guard_file(&self) -> std::path::PathBuf {
        self.root.join("guard.cedar")
    }

    pub(crate) fn policy_file(&self, tenant: &str) -> std::path::PathBuf {
        if tenant == "default" {
            return self.root.join("default.cedar");
        }
        self.root
            .join("tenants")
            .join(tenant)
            .join("policies.cedar")
    }

    pub(crate) fn tenant_file(&self, tenant: &str) -> std::path::PathBuf {
        self.root
            .join("tenants")
            .join(tenant)
            .join(crate::tenancy::spec::TENANT_FILE)
    }

    /// Set `[tenancy] max_policy_bytes`.
    fn with_max_policy_bytes(mut self, max: u64) -> Self {
        self.config.tenancy.as_mut().unwrap().max_policy_bytes = max;
        self
    }

    /// Set `[tenancy] max_policy_checks`.
    fn with_max_policy_checks(mut self, max: u64) -> Self {
        self.config.tenancy.as_mut().unwrap().max_policy_checks = max;
        self
    }
}

/// The state of a tenant's routes, as its first request builds it; `None` when it has none.
async fn built(state: &Arc<AppState>, name: &str) -> Option<Arc<TenantState>> {
    if name == "default" {
        return Some(Arc::clone(state.tenants().default_tenant()));
    }
    let id = attenuo_core::TenantId::parse(name).unwrap();
    crate::tenancy::routes::resolve(state, &id).await
}

pub(crate) async fn tenant(state: &Arc<AppState>, name: &str) -> Arc<TenantState> {
    built(state, name)
        .await
        .unwrap_or_else(|| panic!("`{name}` has routes"))
}

/// A root token of `t` for `alice` (every tool of `github`), registered as
/// `POST /admin/root-token` registers one.
pub(crate) fn mint_root(state: &AppState, t: &TenantState) -> String {
    let now = state.now();
    let keys = t.keys();
    let issued = keys
        .issuer
        .issue_root_with(
            OriginatingUser {
                subject: "alice".into(),
                issuer: "https://idp.example".into(),
                authenticated_at: now,
                attributes: Default::default(),
            },
            AgentId::new("planner"),
            CapabilitySet::from_iter([Capability::new("github", "*")]),
            None,
            now,
            &attenuo_token::IssueOptions::default(),
        )
        .unwrap();
    let unit = attenuo_audit::RecordedChanges::begin_change(&*t.stores.recorded);
    crate::routes::register_issued(
        t,
        &*unit,
        &keys.verifier,
        &issued.token,
        &issued.lease,
        None,
        issued.expires_at,
        now,
    )
    .map_err(|_| "register")
    .unwrap();
    let record = crate::routes::issuance_record(
        "token.root",
        &issued.chain,
        json!({}),
        crate::cert_binding::Binding::of(None),
        None,
        now,
    );
    crate::routes::commit_issuance(
        state,
        t,
        unit,
        vec![record],
        &issued.lease,
        issued.expires_at,
        now,
    )
    .unwrap();
    issued.token
}

/// The AuthZEN path of `tenant`.
fn evaluation(tenant: &str) -> String {
    if tenant == "default" {
        "/access/v1/evaluation".to_owned()
    } else {
        format!("/t/{tenant}/access/v1/evaluation")
    }
}

fn authzen_body(tool: &str) -> Value {
    json!({
        "subject": {"type": "agent", "id": ""},
        "action": {"name": tool},
        "resource": {"type": "tool", "id": format!("github/{tool}"),
                     "properties": {"server": "github"}},
        "context": {"input": {"repo": "alice/site"}},
    })
}

async fn post(app: &axum::Router, path: &str, token: &str, body: Value) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("POST")
        .uri(path)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 22)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// The AuthZEN decision of `tool` at `tenant` with `token`.
async fn decide(app: &axum::Router, tenant: &str, token: &str, tool: &str) -> Value {
    let (status, body) = post(app, &evaluation(tenant), token, authzen_body(tool)).await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    body
}

/// Whether the AuthZEN answer allows.
fn allows(answer: &Value) -> bool {
    answer["decision"].as_bool().unwrap()
}

/// Every record of `t`'s own chain.
fn records(t: &TenantState) -> Vec<attenuo_core::DecisionRecord> {
    t.stores
        .audit
        .range(1, 10_000)
        .unwrap()
        .into_iter()
        .map(|e| e.record)
        .collect()
}

/// The records of `t`'s chain for `tool`.
fn records_of(t: &TenantState, tool: &str) -> Vec<attenuo_core::DecisionRecord> {
    records(t).into_iter().filter(|r| r.tool == tool).collect()
}

/// The `arguments_digest` an admin record of `tool` with `args` has.
fn args_digest(tool: &str, args: Value) -> String {
    attenuo_core::ToolCall::new(crate::routes::AUDIT_SERVER, tool, args).arguments_digest()
}

async fn reload_guard(state: &Arc<AppState>) -> Result<Value, ApiError> {
    reload_guard_with(state, "").await
}

/// A guard reload with `body` (empty, or JSON).
async fn reload_guard_with(state: &Arc<AppState>, body: &str) -> Result<Value, ApiError> {
    crate::tenancy::guard::reload_guard(
        State(state.clone()),
        Extension(AdminIdentity::legacy()),
        crate::routes::extract::Body(axum::body::Bytes::from(body.to_owned())),
    )
    .await
    .map(|j| j.0)
}

async fn reload_tenant(state: &Arc<AppState>, tenant: &str) -> Result<Value, ApiError> {
    crate::tenancy::policy_reload::reload_tenant_policies(state, tenant, AdminIdentity::legacy())
        .await
}

async fn reload_default(state: &Arc<AppState>) -> Result<Value, ApiError> {
    crate::routes::admin::reload_policies(
        State(state.clone()),
        TenantCtx::of(Arc::clone(state.tenants().default_tenant())),
        Extension(AdminIdentity::legacy()),
    )
    .await
    .map(|j| j.0)
}

/// `GET /admin/policies/check`.
async fn check_default(state: &Arc<AppState>) -> Result<Value, ApiError> {
    let default = TenantCtx::of(Arc::clone(state.tenants().default_tenant()));
    let answer = crate::routes::policies::check_policies(State(state.clone()), default).await;
    answer.map(|j| j.0)
}

/// The names a tenants reload refused.
fn refused(answer: &Value) -> Vec<String> {
    answer["changes"]["refused"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["name"].as_str().unwrap().to_owned())
        .collect()
}

async fn reload_tenants(state: &Arc<AppState>) -> Value {
    crate::tenancy::admin::reload_tenants(State(state.clone()), Extension(AdminIdentity::legacy()))
        .await
        .unwrap()
        .0
}

/// A guard forbid denies a call each tenant's own set permits, and one the tenant puts
/// behind an approval, at every tenant and at the default: the AuthZEN answer and the record
/// name the guard's ids, each with the prefix `platform:`, and never the tenant's. What the
/// guard does not forbid is decided by the tenant's set as before.
#[tokio::test]
async fn a_guard_forbid_denies_what_every_tenant_permits() {
    // Without the guard, push is allowed and delete_repo asks for an approval.
    let f = Fixture::new(None);
    let (app, state) = f.server();
    for name in ["default", "alpha", "beta"] {
        let t = tenant(&state, name).await;
        let token = mint_root(&state, &t);
        let allowed = decide(&app, name, &token, "push").await;
        assert!(allows(&allowed), "{name}");
        let ask = decide(&app, name, &token, "delete_repo").await;
        assert!(ask["context"]["approval_id"].is_string(), "{name}: {ask}");
        // No guard: no `policy_source` anywhere.
        for answer in [&allowed, &ask] {
            assert!(answer["context"].get("policy_source").is_none(), "{answer}");
        }
        assert!(records(&t).iter().all(|r| r.policy_source.is_none()));
    }

    let f = Fixture::new(Some(GUARD));
    let (app, state) = f.server();
    for name in ["default", "alpha", "beta"] {
        let t = tenant(&state, name).await;
        let token = mint_root(&state, &t);
        let read = decide(&app, name, &token, "read_file").await;
        assert!(allows(&read), "{name}");
        assert!(read["context"].get("policy_source").is_none(), "{read}");
        assert!(records_of(&t, "read_file")[0].policy_source.is_none());
        for (tool, id) in [
            ("push", "platform:no-push"),
            ("delete_repo", "platform:no-delete"),
        ] {
            let answer = decide(&app, name, &token, tool).await;
            assert!(!allows(&answer), "{name} {tool}: {answer}");
            // The guard's provenance in its own member, set only by the guard.
            assert_eq!(
                answer["context"]["policy_source"], "platform",
                "{name}: {answer}"
            );
            assert_eq!(
                answer["context"]["reason"], "policy_deny",
                "{name}: {answer}"
            );
            assert_eq!(
                answer["context"]["policy_ids"],
                json!([id]),
                "{name}: {answer}"
            );
            assert!(
                answer["context"].get("approval_id").is_none(),
                "a hard deny"
            );
            let recorded = records_of(&t, tool);
            assert_eq!(recorded.len(), 1, "{name} {tool}");
            assert_eq!(recorded[0].reason, "policy_deny");
            assert_eq!(recorded[0].policy_ids, vec![id.to_owned()], "{name} {tool}");
            assert_eq!(
                recorded[0].policy_source.as_deref(),
                Some("platform"),
                "{name} {tool}"
            );
        }
        // The batch route decides each entry through the same guard.
        let (status, batch) = post(
            &app,
            &format!("{}s", evaluation(name)),
            &token,
            json!({"evaluations": [authzen_body("read_file"), authzen_body("push")]}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{batch}");
        let decisions: Vec<bool> = batch["evaluations"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["decision"].as_bool().unwrap())
            .collect();
        assert_eq!(decisions, vec![true, false], "{name}: {batch}");
        // Every engine that decides holds the guard in force, the same allocation.
        assert!(crate::tenant::same_guard(
            &t.pipeline.policy_snapshot(),
            &state.tenants().guard()
        ));
        assert!(t.pipeline.policy_snapshot().guard().is_some());
    }
}

/// A guard that does not validate against one tenant's schema stops only that tenant: at
/// start it is not loaded (`tenant_unknown`), the others and the default are served. A guard
/// reload to such a guard names the tenant it stops and keeps the others served; the tenant
/// is served again by a guard it fits.
#[tokio::test]
async fn a_guard_that_does_not_fit_a_tenant_stops_only_that_tenant() {
    let f = Fixture::new(Some(GUARD_NAMES_ACTION));
    let (app, state) = f.server();
    assert!(
        built(&state, "beta").await.is_none(),
        "beta does not declare the action"
    );
    for name in ["default", "alpha"] {
        let t = tenant(&state, name).await;
        let token = mint_root(&state, &t);
        let answer = decide(&app, name, &token, "delete_repo").await;
        assert_eq!(
            answer["context"]["policy_ids"],
            json!(["platform:no-delete"])
        );
        assert!(allows(&decide(&app, name, &token, "read_file").await));
    }
    let listing = reload_tenants(&state).await;
    assert!(refused(&listing).contains(&"beta".to_owned()), "{listing}");
    assert!(built(&state, "beta").await.is_none());

    // A guard every tenant fits: beta is loaded at the next tenants reload.
    std::fs::write(f.guard_file(), GUARD).unwrap();
    let answer = reload_guard(&state).await.unwrap();
    assert_eq!(answer["complete"], true, "{answer}");
    reload_tenants(&state).await;
    let beta = tenant(&state, "beta").await;
    let alpha = tenant(&state, "alpha").await;
    let token = mint_root(&state, &beta);
    assert_eq!(
        decide(&app, "beta", &token, "push").await["context"]["policy_ids"],
        json!(["platform:no-push"])
    );

    // Back to the guard beta does not fit: beta is stopped, named in the answer; alpha and
    // the default keep being served, with the new guard.
    std::fs::write(f.guard_file(), GUARD_NAMES_ACTION).unwrap();
    let answer = reload_guard(&state).await.unwrap();
    assert_eq!(answer["complete"], false, "{answer}");
    assert_eq!(answer["stopped"][0]["tenant"], "beta", "{answer}");
    assert_eq!(answer["stopped"].as_array().unwrap().len(), 1, "{answer}");
    assert!(built(&state, "beta").await.is_none(), "beta stopped");
    let (status, body) = post(&app, &evaluation("beta"), &token, authzen_body("read_file")).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["code"], "tenant_unknown");
    let again = tenant(&state, "alpha").await;
    assert!(
        !Arc::ptr_eq(&alpha, &again),
        "alpha is built again with the new guard"
    );
    let token = mint_root(&state, &again);
    let answer = decide(&app, "alpha", &token, "push").await;
    assert!(
        allows(&answer),
        "the new guard does not forbid push: {answer}"
    );
    let default = tenant(&state, "default").await;
    let token = mint_root(&state, &default);
    assert!(allows(&decide(&app, "default", &token, "push").await));
}

/// A policy file with a policy that is nested deeper than the bound.
fn too_deep() -> String {
    format!(
        "forbid (principal, action, resource) when {{ {}true{} }};\n",
        "(".repeat(900),
        ")".repeat(900)
    )
}

/// A guard reload refuses a `permit`, an `@obligation`, a template, a file above
/// `max_policy_bytes`, a policy nested too deeply, a file that does not parse and a guard that does not validate against
/// the default tenant's schema: each answers its code, is recorded as a `deny` in the default
/// chain, and leaves the guard in force (the same allocation) and every decision as it was. A
/// guard that loads is recorded with its digest and ids.
#[tokio::test]
async fn a_guard_reload_refuses_what_the_guard_may_not_hold() {
    let f = Fixture::new(Some(GUARD)).with_max_policy_bytes(4096);
    let (app, state) = f.server();
    let default = tenant(&state, "default").await;
    let token = mint_root(&state, &default);
    let before = state.tenants().guard_in_force();
    let alpha = tenant(&state, "alpha").await;

    let padded = format!("{}{GUARD}", "// padding\n".repeat(400));
    let cases: [(&str, String, &str); 7] = [
        ("nested too deeply", too_deep(), "guard_invalid"),
        (
            "permit",
            format!("{GUARD}@id(\"allow-all\")\npermit (principal, action, resource);\n"),
            "guard_invalid",
        ),
        (
            "obligation",
            "@id(\"ask\")\n@obligation(\"approval\")\nforbid (principal, action, resource);\n"
                .to_owned(),
            "guard_invalid",
        ),
        (
            "template",
            "@id(\"t\")\nforbid (principal == ?principal, action, resource);\n".to_owned(),
            "guard_invalid",
        ),
        ("too large", padded, "policy_too_large"),
        ("not cedar", "forbid (".to_owned(), "guard_invalid"),
        (
            "not the default's schema",
            "forbid (principal, action == Action::\"github/nowhere\", resource);\n".to_owned(),
            "guard_invalid",
        ),
    ];
    for (what, text, code) in cases {
        std::fs::write(f.guard_file(), &text).unwrap();
        let err = reload_guard(&state).await.unwrap_err();
        assert_eq!(err.stable_code(), code, "{what}: {}", err.detail);
        let after = state.tenants().guard_in_force();
        assert!(
            Arc::ptr_eq(
                after.guard.as_ref().unwrap(),
                before.guard.as_ref().unwrap()
            ),
            "{what}: the guard in force is unchanged"
        );
        assert!(crate::tenant::same_guard(
            &default.pipeline.policy_snapshot(),
            &before.guard
        ));
        let denied = platform_records_of(&state, crate::tenancy::guard::RELOAD_TOOL);
        let last = denied.last().unwrap();
        assert_eq!(last.decision, attenuo_core::Decision::Deny, "{what}");
        assert_eq!(last.reason, code, "{what}");
    }
    assert!(
        Arc::ptr_eq(&alpha, &tenant(&state, "alpha").await),
        "alpha kept its state"
    );
    let answer = decide(&app, "default", &token, "push").await;
    assert_eq!(answer["context"]["policy_ids"], json!(["platform:no-push"]));

    // The file cannot be read.
    std::fs::remove_file(f.guard_file()).unwrap();
    let err = reload_guard(&state).await.unwrap_err();
    assert_eq!(err.stable_code(), "guard_unreadable");
    assert_eq!(err.status, StatusCode::INTERNAL_SERVER_ERROR);

    // A guard that loads: recorded with the file's digest and the guard's ids.
    let text = "@id(\"no-read\")\nforbid (principal, action, resource) when { resource.name == \"read_file\" };\n";
    std::fs::write(f.guard_file(), text).unwrap();
    let answer = reload_guard(&state).await.unwrap();
    assert_eq!(answer["sha256"], sha256_hex(text), "{answer}");
    assert_eq!(answer["policy_ids"], json!(["platform:no-read"]));
    let allowed = platform_records_of(&state, crate::tenancy::guard::RELOAD_TOOL);
    let last = allowed.last().unwrap();
    assert_eq!(last.decision, attenuo_core::Decision::Allow);
    assert_eq!(answer["audit_id"], json!(last.id));
    let args = json!({
        "path": f.guard_file(),
        "sha256": sha256_hex(text),
        "policy_ids": ["platform:no-read"],
        "added": ["platform:no-read"],
        "removed": ["platform:no-delete", "platform:no-push"],
        "stopped": [],
        "not_checked": [],
    });
    assert_eq!(answer["added"], json!(["platform:no-read"]), "{answer}");
    assert_eq!(
        answer["removed"],
        json!(["platform:no-delete", "platform:no-push"]),
        "{answer}"
    );
    assert_eq!(
        last.arguments_digest,
        args_digest(crate::tenancy::guard::RELOAD_TOOL, args),
        "the record commits to the file's digest, the guard's ids and what it adds and removes"
    );
    assert_eq!(
        state.tenants().guard_in_force().sha256.as_deref(),
        Some(sha256_hex(text).as_str())
    );
    assert!(allows(&decide(&app, "default", &token, "push").await));
    let answer = decide(&app, "default", &token, "read_file").await;
    assert_eq!(answer["context"]["policy_ids"], json!(["platform:no-read"]));
}

/// Without `guard_policies` there is no guard: decisions are the tenant's alone, and a guard
/// reload is `reload_unavailable`.
#[tokio::test]
async fn without_a_guard_file_there_is_no_guard_to_reload() {
    let f = Fixture::new(None);
    let (_, state) = f.server();
    assert!(state.tenants().guard().is_none());
    let alpha = tenant(&state, "alpha").await;
    assert!(alpha.pipeline.policy_snapshot().guard().is_none());
    assert!(tenant(&state, "default")
        .await
        .pipeline
        .policy_snapshot()
        .guard()
        .is_none());
    let err = reload_guard(&state).await.unwrap_err();
    assert_eq!(err.stable_code(), "reload_unavailable");
    // With tenancy on the guard's prefix stays reserved in every set, guard or not.
    std::fs::write(
        f.policy_file("alpha"),
        format!(
            "{}@id(\"platform:x\")\npermit (principal, action, resource);\n",
            policy("alpha")
        ),
    )
    .unwrap();
    let err = reload_tenant(&state, "alpha").await.unwrap_err();
    assert_eq!(err.stable_code(), "policy_invalid", "{}", err.detail);
    std::fs::write(
        f.policy_file("default"),
        format!(
            "{}@id(\"platform:x\")\npermit (principal, action, resource);\n",
            policy("default")
        ),
    )
    .unwrap();
    let err = reload_default(&state).await.unwrap_err();
    assert_eq!(err.stable_code(), "policy_invalid", "{}", err.detail);
}

/// A tenant's policy reload changes that tenant only: its next decision follows its new file,
/// while another tenant whose file also changed on disk, and the default, keep the very state
/// and decisions they had. The record goes in the tenant's own chain, with the new file's
/// SHA-256 and the tenant's new digest; no other chain gets one.
#[tokio::test]
async fn a_tenants_policy_reload_changes_no_other_tenant() {
    let f = Fixture::new(Some(GUARD));
    let (app, state) = f.server();
    let (alpha, beta, default) = (
        tenant(&state, "alpha").await,
        tenant(&state, "beta").await,
        tenant(&state, "default").await,
    );
    let (a, b, d) = (
        mint_root(&state, &alpha),
        mint_root(&state, &beta),
        mint_root(&state, &default),
    );
    for (name, token) in [("alpha", &a), ("beta", &b), ("default", &d)] {
        assert!(
            allows(&decide(&app, name, token, "read_file").await),
            "{name}"
        );
    }
    let beta_records = records(&beta).len();
    let default_records = records(&default).len();
    let beta_spec = state.tenants().others().entries["beta"]
        .spec
        .clone()
        .unwrap();
    let first_digest = state.tenants().others().entries["alpha"]
        .spec
        .as_ref()
        .unwrap()
        .shown(state.tenant_file_key().unwrap())
        .digest();

    // Both tenants' files now forbid read_file; only alpha is reloaded.
    let forbid_read = |name: &str| {
        format!(
            "{}@id(\"no-read\")\nforbid (principal, action, resource) when {{ resource.name == \"read_file\" }};\n",
            policy(name)
        )
    };
    std::fs::write(f.policy_file("alpha"), forbid_read("alpha")).unwrap();
    std::fs::write(f.policy_file("beta"), forbid_read("beta")).unwrap();
    std::fs::write(f.policy_file("default"), forbid_read("default")).unwrap();
    let answer = reload_tenant(&state, "alpha").await.unwrap();
    assert_eq!(answer["changed"], true, "{answer}");
    assert_eq!(
        answer["sha256"],
        sha256_hex(&forbid_read("alpha")),
        "{answer}"
    );
    assert_eq!(answer["path"], "policies.cedar");
    assert_eq!(
        answer["policy_ids"],
        json!(["ask", "no-read", "own"]),
        "{answer}"
    );

    let after = tenant(&state, "alpha").await;
    assert!(!Arc::ptr_eq(&alpha, &after), "alpha is built again");
    let answer = decide(&app, "alpha", &a, "read_file").await;
    assert!(!allows(&answer));
    assert_eq!(answer["context"]["policy_ids"], json!(["no-read"]));
    assert_eq!(
        decide(&app, "alpha", &a, "push").await["context"]["policy_ids"],
        json!(["platform:no-push"]),
        "the guard stays with the new set"
    );

    // Beta and the default: the same state, the same decisions, no record of the reload.
    assert!(Arc::ptr_eq(&beta, &tenant(&state, "beta").await));
    assert!(Arc::ptr_eq(
        &beta_spec,
        state.tenants().others().entries["beta"]
            .spec
            .as_ref()
            .unwrap()
    ));
    assert!(Arc::ptr_eq(&default, &tenant(&state, "default").await));
    assert!(allows(&decide(&app, "beta", &b, "read_file").await));
    assert!(allows(&decide(&app, "default", &d, "read_file").await));
    for (t, n) in [(&beta, beta_records), (&default, default_records)] {
        let new: Vec<_> = records(t).into_iter().skip(n).collect();
        assert!(
            new.iter()
                .all(|r| r.tool != crate::tenancy::policy_reload::TOOL),
            "{new:?}"
        );
    }
    let recorded = records_of(&after, crate::tenancy::policy_reload::TOOL);
    assert_eq!(recorded.len(), 1);
    let r = &recorded[0];
    assert_eq!(r.decision, attenuo_core::Decision::Allow);
    assert_eq!(r.tenant.as_deref(), Some("alpha"));
    let spec = state.tenants().others().entries["alpha"]
        .spec
        .clone()
        .unwrap();
    let digest = spec.shown(state.tenant_file_key().unwrap()).digest();
    let args = json!({
        "tenant": "alpha",
        "path": "policies.cedar",
        "sha256": sha256_hex(&forbid_read("alpha")),
        "digest": digest,
        "previous_digest": first_digest,
        "changed": true,
        "policy_ids": ["ask", "no-read", "own"],
    });
    assert_ne!(digest, first_digest);
    assert_eq!(
        r.arguments_digest,
        args_digest(crate::tenancy::policy_reload::TOOL, args),
        "the record commits to the new file's digest and the tenant's new digest"
    );

    // A reload of the same file again changes nothing and builds nothing.
    let answer = reload_tenant(&state, "alpha").await.unwrap();
    assert_eq!(answer["changed"], false);
    assert!(Arc::ptr_eq(&after, &tenant(&state, "alpha").await));
}

/// `GET /admin/policies/check` reads the default tenant's file with the bound of a reload, and
/// tells the first issues of a file that does not parse.
#[tokio::test]
async fn the_check_of_the_policies_has_the_bounds_of_a_reload() {
    let f = Fixture::new(Some(GUARD)).with_max_policy_bytes(4096);
    let (_, state) = f.server();
    let good = policy("default");
    let padded = |n: usize| format!("{good}{}", " ".repeat(n - good.len()));
    std::fs::write(f.policy_file("default"), padded(4096)).unwrap();
    let check = check_default(&state).await.unwrap();
    assert_eq!(check["ok"], true, "{check}");
    assert_eq!(check["differs_from_loaded"], true, "{check}");
    std::fs::write(f.policy_file("default"), padded(4097)).unwrap();
    let e = check_default(&state).await.unwrap_err();
    assert_eq!(e.stable_code(), "policy_too_large", "{}", e.detail);
    assert_eq!(e.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(e.detail.contains("(4096)"), "{}", e.detail);
    let wrong = "permit (principal, action, resource) when { f() };\n".repeat(60);
    std::fs::write(f.policy_file("default"), wrong).unwrap();
    let check = check_default(&state).await.unwrap();
    assert_eq!(check["ok"], false, "{check}");
    let issues = check["issues"].as_array().unwrap();
    assert_eq!(issues.len(), 21, "{check}");
    assert_eq!(issues[20]["message"], "and 40 more", "{check}");
    std::fs::remove_file(f.policy_file("default")).unwrap();
    let e = check_default(&state).await.unwrap_err();
    assert_eq!(e.status, StatusCode::INTERNAL_SERVER_ERROR);
}

/// A tenant's policy reload that is refused keeps the engine in force, and its state: a file
/// that does not parse, a policy nested too deeply, a set that names a `platform:` id (in any case, as a template too),
/// a file above the tenant's `max_policy_bytes`, and a change of another file of the tenant.
/// Each is recorded as a `deny` in the tenant's chain. The default and unknown names are
/// `tenant_unknown`.
#[tokio::test]
async fn a_refused_tenant_policy_reload_keeps_the_engine_in_force() {
    let f = Fixture::new(Some(GUARD)).with_max_policy_bytes(2048);
    let (app, state) = f.server();
    let alpha = tenant(&state, "alpha").await;
    let token = mint_root(&state, &alpha);
    let spec = state.tenants().others().entries["alpha"]
        .spec
        .clone()
        .unwrap();
    let good = policy("alpha");
    let cases: [(&str, String, &str); 6] = [
        ("not cedar", "permit (".to_owned(), "policy_invalid"),
        ("nested too deeply", too_deep(), "policy_invalid"),
        (
            "a guard id",
            format!("{good}@id(\"platform:no-push\")\npermit (principal, action, resource);\n"),
            "policy_invalid",
        ),
        (
            "a guard id in another case",
            format!("{good}@id(\" Platform:x\")\nforbid (principal, action, resource) when {{ false }};\n"),
            "policy_invalid",
        ),
        (
            "a template with a guard id",
            format!("{good}@id(\"platform:t\")\npermit (principal == ?principal, action, resource);\n"),
            "policy_invalid",
        ),
        (
            "too large",
            format!("{}{good}", "// padding\n".repeat(300)),
            "policy_too_large",
        ),
    ];
    for (what, text, code) in cases {
        std::fs::write(f.policy_file("alpha"), &text).unwrap();
        let err = reload_tenant(&state, "alpha").await.unwrap_err();
        assert_eq!(err.stable_code(), code, "{what}: {}", err.detail);
        assert!(
            Arc::ptr_eq(
                &spec,
                state.tenants().others().entries["alpha"]
                    .spec
                    .as_ref()
                    .unwrap()
            ),
            "{what}: the spec in force is unchanged"
        );
        assert!(
            Arc::ptr_eq(&alpha, &tenant(&state, "alpha").await),
            "{what}"
        );
        assert!(
            allows(&decide(&app, "alpha", &token, "read_file").await),
            "{what}"
        );
        let last = records_of(&alpha, crate::tenancy::policy_reload::TOOL)
            .pop()
            .unwrap();
        assert_eq!(last.decision, attenuo_core::Decision::Deny, "{what}");
        assert_eq!(last.reason, code, "{what}");
    }

    // Another file of the tenant changed: a tenants reload's work, refused here.
    std::fs::write(f.policy_file("alpha"), &good).unwrap();
    let text = std::fs::read_to_string(f.tenant_file("alpha")).unwrap();
    std::fs::write(
        f.tenant_file("alpha"),
        format!("display_name = \"A\"\n{text}"),
    )
    .unwrap();
    let err = reload_tenant(&state, "alpha").await.unwrap_err();
    assert_eq!(err.stable_code(), "tenant_files_changed", "{}", err.detail);
    assert_eq!(err.status, StatusCode::CONFLICT);
    assert!(Arc::ptr_eq(
        &spec,
        state.tenants().others().entries["alpha"]
            .spec
            .as_ref()
            .unwrap()
    ));

    for name in ["default", "nobody", "Not A Name"] {
        let err = reload_tenant(&state, name).await.unwrap_err();
        assert_eq!(err.stable_code(), "tenant_unknown", "{name}");
    }
}

/// The default tenant's policy reload with tenancy on is bounded too: a file above
/// `max_policy_bytes` is refused before it is parsed, and so are a policy nested too deeply and
/// a `platform:` id; the engine in force stays.
#[tokio::test]
async fn the_default_tenants_policy_reload_is_bounded_with_tenancy_on() {
    let f = Fixture::new(Some(GUARD)).with_max_policy_bytes(2048);
    let (_, state) = f.server();
    let default = tenant(&state, "default").await;
    let engine = default.pipeline.policy_snapshot();
    let good = policy("default");
    for (text, code) in [
        (
            format!("{}{good}", "// padding\n".repeat(300)),
            "policy_too_large",
        ),
        (too_deep(), "policy_invalid"),
        (
            format!("{good}@id(\"PLATFORM:x\")\nforbid (principal, action, resource);\n"),
            "policy_invalid",
        ),
    ] {
        std::fs::write(f.policy_file("default"), &text).unwrap();
        let err = reload_default(&state).await.unwrap_err();
        assert_eq!(err.stable_code(), code, "{}", err.detail);
        assert!(Arc::ptr_eq(&engine, &default.pipeline.policy_snapshot()));
    }
    // A good file loads, and the engine keeps the guard in force.
    std::fs::write(f.policy_file("default"), &good).unwrap();
    reload_default(&state).await.unwrap();
    let now = default.pipeline.policy_snapshot();
    assert!(!Arc::ptr_eq(&engine, &now));
    assert!(crate::tenant::same_guard(&now, &state.tenants().guard()));
}

/// Policies that take more checks than `max_policy_checks` are refused wherever policies are
/// loaded, and what is in force stays: a tenant's reload, a tenants reload, the default
/// tenant's reload, the check of its file, and the guard's reload. A tenant's own `[limits]`
/// can lower the number for itself.
#[tokio::test]
async fn policies_that_take_too_many_checks_are_refused_everywhere() {
    const MAX: u64 = 2_000;
    let f = Fixture::new(Some(GUARD)).with_max_policy_checks(MAX);
    let (_, state) = f.server();
    let alpha = tenant(&state, "alpha").await;
    let default = tenant(&state, "default").await;
    let engine = default.pipeline.policy_snapshot();
    let guard = state.tenants().guard();
    let above = |detail: &str, max: u64| {
        let of = format!("checks, above max_policy_checks ({max})");
        assert!(detail.contains(&of), "{detail}");
    };
    let many = |of: &str| {
        let rule = "forbid (principal, action, resource) when { false };\n";
        format!("{}{}", policy(of), rule.repeat(400))
    };

    std::fs::write(f.policy_file("alpha"), many("alpha")).unwrap();
    let err = reload_tenant(&state, "alpha").await.unwrap_err();
    assert_eq!(err.stable_code(), "policy_invalid", "{}", err.detail);
    above(&err.detail, MAX);
    let answer = reload_tenants(&state).await;
    let changes = &answer["changes"]["refused"][0];
    assert_eq!(changes["name"], "alpha", "{answer}");
    above(&changes.to_string(), MAX);
    assert!(Arc::ptr_eq(&alpha, &tenant(&state, "alpha").await));

    std::fs::write(f.policy_file("default"), many("default")).unwrap();
    let err = reload_default(&state).await.unwrap_err();
    assert_eq!(err.stable_code(), "policy_invalid", "{}", err.detail);
    above(&err.detail, MAX);
    let check = check_default(&state).await.unwrap();
    assert_eq!(check["ok"], false, "{check}");
    above(&check["issues"].to_string(), MAX);
    assert!(Arc::ptr_eq(&engine, &default.pipeline.policy_snapshot()));

    std::fs::write(
        f.guard_file(),
        "forbid (principal, action, resource) when { false };\n".repeat(400),
    )
    .unwrap();
    let err = reload_guard(&state).await.unwrap_err();
    assert_eq!(err.stable_code(), "guard_invalid", "{}", err.detail);
    above(&err.detail, MAX);
    assert!(crate::tenant::same_guard(&engine, &guard));

    // The same policy file as at the start is too much under a bound of its own.
    std::fs::write(f.policy_file("alpha"), policy("alpha")).unwrap();
    let text = std::fs::read_to_string(f.tenant_file("alpha")).unwrap();
    std::fs::write(
        f.tenant_file("alpha"),
        format!("{text}\n[limits]\nmax_policy_checks = 3\n"),
    )
    .unwrap();
    let answer = reload_tenants(&state).await;
    above(&answer["changes"]["refused"][0].to_string(), 3);

    // A tenant sets no more than the platform gives it, and not none.
    for own in [0, MAX + 1] {
        std::fs::write(
            f.tenant_file("alpha"),
            format!("{text}\n[limits]\nmax_policy_checks = {own}\n"),
        )
        .unwrap();
        let answer = reload_tenants(&state).await;
        let refused = answer["changes"]["refused"][0].to_string();
        assert!(refused.contains("[limits] max_policy_checks"), "{answer}");
    }
}

/// What the platform sets for one tenant bounds that tenant's policies and the guard against
/// its schema: at a start, and at a reload of the guard.
#[tokio::test]
async fn the_checks_of_one_tenant_are_bounded_by_its_override() {
    let with = |max: u64, guard: &str| {
        let mut f = Fixture::new(Some(guard));
        let tenancy = f.config.tenancy.as_mut().unwrap();
        tenancy.overrides.insert(
            "alpha".into(),
            crate::config::TenantOverride {
                max_policy_checks: Some(max),
                ..Default::default()
            },
        );
        f
    };
    // Its own policies are above it.
    let f = with(3, GUARD);
    let (_, state) = f.server();
    assert!(built(&state, "alpha").await.is_none());
    assert!(built(&state, "beta").await.is_some());

    let f = with(2_000, GUARD);
    let (_, state) = f.server();
    assert!(built(&state, "alpha").await.is_some());
    let rule = "forbid (principal, action, resource) when { false };\n";
    std::fs::write(f.guard_file(), rule.repeat(400)).unwrap();
    let answer = reload_guard(&state).await.unwrap();
    let stopped = answer["stopped"].to_string();
    assert!(
        stopped.contains("alpha") && !stopped.contains("beta"),
        "{answer}"
    );
    assert!(built(&state, "alpha").await.is_none());
    assert!(built(&state, "beta").await.is_some());
}

/// A tenants reload checks every tenant with the guard in force: a tenant whose new files the
/// guard does not fit is refused and keeps what it had.
#[tokio::test]
async fn a_tenants_reload_refuses_a_tenant_the_guard_does_not_fit() {
    let f = Fixture::new(Some(GUARD_NAMES_ACTION));
    let (app, state) = f.server();
    let alpha = tenant(&state, "alpha").await;
    let token = mint_root(&state, &alpha);
    let spec = state.tenants().others().entries["alpha"]
        .spec
        .clone()
        .unwrap();
    // Alpha's catalog no longer declares the action the guard names.
    std::fs::write(
        f.tenant_file("alpha"),
        sections("alpha", "policies.cedar", false),
    )
    .unwrap();
    let answer = reload_tenants(&state).await;
    assert!(refused(&answer).contains(&"alpha".to_owned()), "{answer}");
    let alpha_refusal = answer["changes"]["refused"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "alpha")
        .unwrap()
        .clone();
    assert_eq!(alpha_refusal["kept_previous"], true, "{answer}");
    assert!(Arc::ptr_eq(
        &spec,
        state.tenants().others().entries["alpha"]
            .spec
            .as_ref()
            .unwrap()
    ));
    let answer = decide(&app, "alpha", &token, "delete_repo").await;
    assert_eq!(
        answer["context"]["policy_ids"],
        json!(["platform:no-delete"])
    );
}

/// A tenant whose policies ask for approvals names the client whose ID tokens decide them, or
/// accepts the agent's own, when clients reach the server from another host: at start, at a
/// tenants reload and at its own policy reload. Without it the tenant is refused, and what was
/// in force stays. A server that only its own host reaches warns.
#[tokio::test]
async fn a_tenant_that_asks_for_approvals_names_the_client_that_decides() {
    const SET: &str = "[approvals]\nclient_id = \"approval-page\"\n";
    const ACCEPTED: &str = "[approvals]\nallow_unset_client_id = true\n";
    const PLAIN: &str = "@id(\"own\")\npermit (principal, action, resource);\n";
    let edit = |f: &Fixture, from: &str, to: &str| {
        let text = std::fs::read_to_string(f.tenant_file("alpha")).unwrap();
        assert!(text.contains(from), "{text}");
        std::fs::write(f.tenant_file("alpha"), text.replacen(from, to, 1)).unwrap();
    };
    let reason = |answer: &Value| {
        let refused = answer["changes"]["refused"].as_array().unwrap();
        assert_eq!(refused.len(), 1, "{answer}");
        assert_eq!(refused[0]["name"], "alpha", "{answer}");
        assert_eq!(refused[0]["kept_previous"], true, "{answer}");
        refused[0]["reason"].as_str().unwrap().to_owned()
    };
    let logged = crate::tenancy::routes::routes_tests::proxy_tests::Logged::default();
    let _guard = tracing::subscriber::set_default(logged.subscriber());
    let warned = |from: usize| said(&logged, from, &["SR-64"])[0];
    let end = || logged.lines("").len();

    // At start: only that tenant is refused.
    let f = Fixture::new(None);
    edit(&f, SET, "");
    let (_, state) = f.server();
    assert!(state.tenants().others().entries["alpha"].spec.is_none());
    assert!(built(&state, "alpha").await.is_none());
    assert!(built(&state, "beta").await.is_some());

    // At a tenants reload, also when its policies are the ones that were known to build.
    let f = Fixture::new(None);
    let from = end();
    let (_, state) = f.server();
    let alpha = tenant(&state, "alpha").await;
    edit(&f, SET, "");
    let why = reason(&reload_tenants(&state).await);
    assert!(why.contains("[approvals] client_id"), "{why}");
    assert!(why.contains("allow_unset_client_id = true"), "{why}");
    assert!(!why.contains("attenuo.example"), "{why}");
    assert!(Arc::ptr_eq(&alpha, &tenant(&state, "alpha").await));
    // Accepted in its file: it loads, with the warning.
    let before = end();
    edit(&f, "[policy]\n", &format!("{ACCEPTED}[policy]\n"));
    let answer = reload_tenants(&state).await;
    assert_eq!(refused(&answer), Vec::<String>::new(), "{answer}");
    assert_eq!(warned(before), 1);

    // At its own policy reload: the file without such a policy loads, the one with it does not.
    std::fs::write(f.policy_file("alpha"), PLAIN).unwrap();
    edit(&f, ACCEPTED, "");
    let answer = reload_tenants(&state).await;
    assert_eq!(refused(&answer), Vec::<String>::new(), "{answer}");
    let alpha = tenant(&state, "alpha").await;
    std::fs::write(f.policy_file("alpha"), policy("alpha")).unwrap();
    for _ in 0..2 {
        let err = reload_tenant(&state, "alpha").await.unwrap_err();
        assert_eq!(err.stable_code(), "policy_invalid");
        assert!(
            err.detail.contains("[approvals] client_id"),
            "{}",
            err.detail
        );
        assert!(!err.detail.contains("attenuo.example"), "{}", err.detail);
    }
    assert!(Arc::ptr_eq(&alpha, &tenant(&state, "alpha").await));
    assert_eq!(warned(before), 1, "a refused reload logs none");
    assert_eq!(warned(from), 1 + 1, "the refused tenants reload names it");

    // Accepted, its own reload of such policies logs the warning once.
    edit(&f, "[policy]\n", &format!("{ACCEPTED}[policy]\n"));
    std::fs::write(f.policy_file("alpha"), PLAIN).unwrap();
    reload_tenants(&state).await;
    std::fs::write(f.policy_file("alpha"), policy("alpha")).unwrap();
    let before = end();
    let answer = reload_tenant(&state, "alpha").await.unwrap();
    assert_eq!(answer["changed"], true, "{answer}");
    assert_eq!(warned(before), 1);

    // Clients reach it from its own host only: a warning, also with an admin listener elsewhere.
    let mut f = Fixture::new(None);
    f.config.server.public_url = Some("https://localhost:8443".into());
    f.config.admin.listen = Some("0.0.0.0:0".parse().unwrap());
    f.config.admin.serve_on_main_listener = false;
    edit(&f, SET, "");
    let before = end();
    let (_, state) = f.server();
    assert!(built(&state, "alpha").await.is_some());
    assert_eq!(warned(before), 1);
}

/// No engine is built in the server's code but by `state::build_engine_for`, and only
/// `tenancy/guard.rs` puts a guard with an engine in force otherwise: so every engine that
/// decides (the pipeline, the list screen, AuthZEN, the proxy) is one built with the guard of
/// the registry. A new place that builds or re-guards an engine fails here until it is shown
/// to take the guard.
#[test]
fn every_engine_is_built_with_the_guard() {
    fn files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                files(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut all = Vec::new();
    files(&src, &mut all);
    let mut found: std::collections::BTreeMap<(String, &str), usize> = Default::default();
    // The ways to build an engine without the guard or the tenancy bounds: each site is listed
    // below with why it may.
    let mut unguarded: std::collections::BTreeMap<(String, &str), usize> = Default::default();
    for path in all {
        let rel = path
            .strip_prefix(&src)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if rel.ends_with("tests.rs") {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let code = match text.find("#[cfg(test)]\nmod ") {
            Some(at) => &text[..at],
            None => &text[..],
        };
        for way in [
            "PolicyEngineBuilder",
            ".with_guard(",
            ".with_platform_guard(",
            "cedar_policy::Authorizer",
            "is_authorized(",
        ] {
            let n = code.matches(way).count();
            if n > 0 {
                found.insert((rel.clone(), way), n);
            }
        }
        let lines: String = code
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        for way in [
            "build_engine(",
            "build_engine_for(",
            "PolicyInputs::read(",
            "with_policies_reloaded(",
            "guard: None",
            "PolicyBounds {",
            "PolicyBounds::of_caps(",
        ] {
            let n = lines.matches(way).count();
            if n > 0 {
                unguarded.insert((rel.clone(), way), n);
            }
        }
        // Bounds made by `Default` in any spelling (`PolicyBounds::default()`,
        // `Default::default()` given the type, `<PolicyBounds as Default>::default()`): the
        // bounds of tenancy off, with no guard. Counted by line.
        let defaulted = lines
            .lines()
            .filter(|l| {
                l.contains("PolicyBounds") && (l.contains("Default") || l.contains("::default"))
            })
            .count();
        if defaulted > 0 {
            unguarded.insert((rel.clone(), "PolicyBounds by Default"), defaulted);
        }
    }
    let want_unguarded: std::collections::BTreeMap<(String, &str), usize> = [
        // `build_engine` itself, the start's first build of the default engine without tenancy,
        // and `TenancyAtStart::prepare`, which with tenancy on builds it again with the guard
        // and the tenancy bounds: `AppState::install_tenancy` puts that one in force before the
        // state serves.
        (("state.rs".to_owned(), "build_engine("), 3),
        // The start's first build (tenancy off), and `PolicyBounds::of_default` without tenancy.
        (("state.rs".to_owned(), "PolicyBounds by Default"), 2),
        // `build_engine_for` itself.
        (("state.rs".to_owned(), "build_engine_for("), 1),
        // A tenant's build: `PolicyBounds::tenancy` with the registry's guard.
        (("tenancy/runtime.rs".to_owned(), "build_engine_for("), 1),
        // A tenant's policy reload: the guard in force (its bounds are counted below). Not
        // `build_engine_for`, which logs every build.
        (
            ("tenancy/policy_reload.rs".to_owned(), "PolicyInputs::read("),
            1,
        ),
        // The two checks that build an engine and drop it: a tenant's load, with the guard in
        // force, and `check_tenant`, with the guard about to be put in force.
        (("tenancy/spec.rs".to_owned(), "PolicyInputs::read("), 1),
        (("tenancy/guard.rs".to_owned(), "PolicyInputs::read("), 1),
        // `build_engine_for` itself, and `build_engine`.
        (("state.rs".to_owned(), "PolicyInputs::read("), 2),
        // The default tenant's policy reload: it compiles from the engine in force, which
        // keeps its guard and its reservation.
        (("routes/admin.rs".to_owned(), "with_policies_reloaded("), 1),
        // The struct, its impl, and `PolicyInputs::key`, which takes one apart. Every other
        // place makes one with `of_caps`, which takes the guard.
        (("state.rs".to_owned(), "PolicyBounds {"), 3),
        // `prepare`: the guard loaded at start.
        (("state.rs".to_owned(), "PolicyBounds::of_caps("), 1),
        // A tenant's load: the guard of the load's context (the guard in force).
        (("tenancy/spec.rs".to_owned(), "PolicyBounds::of_caps("), 1),
        // A tenant's policy reload: the guard in force.
        (
            (
                "tenancy/policy_reload.rs".to_owned(),
                "PolicyBounds::of_caps(",
            ),
            1,
        ),
        // `check_tenant`: the guard about to be put in force.
        (("tenancy/guard.rs".to_owned(), "PolicyBounds::of_caps("), 1),
    ]
    .into_iter()
    .collect();
    assert_eq!(
        unguarded, want_unguarded,
        "a new place builds an engine without the guard or the tenancy bounds: a tenant's \
         engine is built through state::build_engine_for with PolicyBounds::tenancy (or the \
         guard in force), never state::build_engine; list a new site here with why"
    );
    let want: std::collections::BTreeMap<(String, &str), usize> = [
        // build_engine_for: the one builder, which adds the guard of its bounds.
        (("state.rs".to_owned(), "PolicyEngineBuilder"), 2),
        (("state.rs".to_owned(), ".with_platform_guard("), 1),
        // The guard reload: the default tenant's engine with the new guard.
        (("tenancy/guard.rs".to_owned(), ".with_guard("), 1),
    ]
    .into_iter()
    .collect();
    assert_eq!(
        found, want,
        "a new place builds a policy engine or evaluates Cedar: build it through \
         state::build_engine_for with the registry's guard (PolicyBounds), and list it here"
    );
}

/// The guard reload is a platform admin route (`POST /admin/guard/reload`); a tenant's policy
/// reload is the tenant's own admin route (`POST /t/{tenant}/admin/policies/reload`), which
/// the platform admin reaches only after `POST /admin/tenants/{tenant}/access` (ADR-0039
/// section 4). Neither is reached with a tenant's agent token.
#[tokio::test]
async fn the_guard_reload_is_a_platform_route_and_the_policy_reload_a_tenant_route() {
    let f = Fixture::new(Some(GUARD));
    let (app, state) = f.server();
    let token = admin_token();
    let (status, body) = post(&app, "/admin/guard/reload", &token, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["policy_ids"],
        json!(["platform:no-delete", "platform:no-push"])
    );
    // The platform's token reaches no tenant before an access.
    let (status, body) = post(&app, "/t/alpha/admin/policies/reload", &token, json!({})).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["code"], "tenant_unknown");
    // The old platform path is gone.
    let (status, _) = post(
        &app,
        "/admin/tenants/alpha/policies/reload",
        &token,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, body) = post(
        &app,
        "/admin/tenants/alpha/access",
        &token,
        json!({"reason": "reload alpha's policies"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = post(&app, "/t/alpha/admin/policies/reload", &token, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["tenant"], "alpha");
    assert_eq!(body["changed"], false);
    let (status, body) = post(&app, "/t/nobody/admin/policies/reload", &token, json!({})).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["code"], "tenant_unknown");
    // A tenant's own agent token is no admin credential: on a tenant's path, the answer of a
    // tenant that does not exist.
    let alpha = tenant(&state, "alpha").await;
    let tenant_token = mint_root(&state, &alpha);
    let (status, body) = post(
        &app,
        "/t/alpha/admin/policies/reload",
        &tenant_token,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["code"], "tenant_unknown");
}

/// A takeover re-reads the guard from this node's disk, before the tenants: a node that takes
/// over enforces the guard file it holds now. (A failed takeover puts the guard back with the
/// other sets, `InForce::restore`; a single node never puts back, so that runs on a cluster
/// only.)
#[tokio::test]
async fn a_takeover_reads_the_guard_again() {
    let f = Fixture::new(Some(GUARD));
    let (app, state) = f.server();
    // Alpha is built, and decides, with the guard of the start first: the state the takeover's
    // guard reload must make stale.
    let alpha = tenant(&state, "alpha").await;
    let token = mint_root(&state, &alpha);
    assert!(allows(&decide(&app, "alpha", &token, "read_file").await));
    let text = "@id(\"no-read\")\nforbid (principal, action, resource) when { resource.name == \"read_file\" };\n";
    std::fs::write(f.guard_file(), text).unwrap();
    crate::takeover::reload_files(&state).await.unwrap();
    let after = state.tenants().guard_in_force();
    assert_eq!(after.sha256.as_deref(), Some(sha256_hex(text).as_str()));
    let again = tenant(&state, "alpha").await;
    assert!(
        !Arc::ptr_eq(&alpha, &again),
        "the state built before the takeover is built again with its guard"
    );
    let answer = decide(&app, "alpha", &token, "read_file").await;
    assert_eq!(answer["context"]["policy_ids"], json!(["platform:no-read"]));
    // The default tenant's engine too.
    let default = tenant(&state, "default").await;
    assert!(crate::tenant::same_guard(
        &default.pipeline.policy_snapshot(),
        &after.guard
    ));
}

/// A guard file that holds no policy (empty, white space or comments only) is refused unless
/// asked for: a reload without `{"allow_empty": true}` is `422 guard_invalid`, recorded, and the
/// guard in force stays; with it the guard is emptied, and the record lists the ids it removed.
/// At start such a file refuses the start without `[tenancy] guard_allow_empty = true`.
#[tokio::test]
async fn an_empty_guard_is_refused_unless_asked_for() {
    let f = Fixture::new(Some(GUARD));
    let (app, state) = f.server();
    let default = tenant(&state, "default").await;
    let token = mint_root(&state, &default);
    let before = state.tenants().guard_in_force();
    for text in ["", "  \n\t\n", "// nothing here\n// nor here\n"] {
        std::fs::write(f.guard_file(), text).unwrap();
        let err = reload_guard(&state).await.unwrap_err();
        assert_eq!(
            err.stable_code(),
            "guard_invalid",
            "{text:?}: {}",
            err.detail
        );
        assert!(err.detail.contains("allow_empty"), "{}", err.detail);
        assert!(Arc::ptr_eq(&state.tenants().guard_in_force(), &before));
        let last = platform_records_of(&state, crate::tenancy::guard::RELOAD_TOOL)
            .pop()
            .unwrap();
        assert_eq!(last.decision, attenuo_core::Decision::Deny);
        assert_eq!(last.reason, "guard_invalid");
    }
    assert_eq!(
        decide(&app, "default", &token, "push").await["context"]["policy_ids"],
        json!(["platform:no-push"])
    );
    // Asked for: the guard is emptied, and push is the tenant's to decide again.
    let answer = reload_guard_with(&state, r#"{"allow_empty": true}"#)
        .await
        .unwrap();
    assert_eq!(answer["policy_ids"], json!([]), "{answer}");
    assert_eq!(answer["added"], json!([]), "{answer}");
    assert_eq!(
        answer["removed"],
        json!(["platform:no-delete", "platform:no-push"]),
        "{answer}"
    );
    assert!(state.tenants().guard().is_some_and(|g| g.is_empty()));
    assert!(allows(&decide(&app, "default", &token, "push").await));
    // A body that is not the expected JSON is refused, before anything is read.
    let err = reload_guard_with(&state, r#"{"allow_everything": true}"#)
        .await
        .unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST, "{}", err.detail);

    // At start.
    std::fs::write(f.guard_file(), "// cut off\n").unwrap();
    let err = AppState::from_config_with_tenancy_for_tests(&f.config)
        .err()
        .expect("an empty guard refuses the start");
    assert!(format!("{err:#}").contains("holds no policy"), "{err:#}");
    let mut allowed = f.config.clone();
    allowed.tenancy.as_mut().unwrap().guard_allow_empty = true;
    let state = AppState::from_config_with_tenancy_for_tests(&allowed).unwrap();
    assert!(state.tenants().guard().is_some_and(|g| g.is_empty()));
}

/// The guard file is read only when the file it opens is outside the tenants directory, at
/// every read: a symbolic link made after the start, from the configured path into a tenant's
/// directory, is refused at a reload (`guard_unreadable`, the guard in force stays) and at the
/// start, and the cluster's digest of the file says so.
#[cfg(unix)]
#[tokio::test]
async fn a_guard_file_that_leads_into_the_tenants_directory_is_refused() {
    let f = Fixture::new(Some(GUARD));
    let (_, state) = f.server();
    let before = state.tenants().guard_in_force();
    let inside = f.root.join("tenants").join("alpha").join("guard.cedar");
    std::fs::write(&inside, GUARD).unwrap();
    std::fs::remove_file(f.guard_file()).unwrap();
    std::os::unix::fs::symlink(&inside, f.guard_file()).unwrap();
    let err = reload_guard(&state).await.unwrap_err();
    assert_eq!(err.stable_code(), "guard_unreadable", "{}", err.detail);
    assert!(err.detail.contains("tenants directory"), "{}", err.detail);
    assert!(Arc::ptr_eq(&state.tenants().guard_in_force(), &before));
    let tenancy = Arc::clone(state.tenancy().unwrap());
    assert!(crate::tenancy::guard::file_digest(&tenancy).is_err());
    // A directory link on the way in is the same.
    std::fs::remove_file(f.guard_file()).unwrap();
    let linked = f.root.join("linked");
    std::os::unix::fs::symlink(f.root.join("tenants").join("alpha"), &linked).unwrap();
    std::os::unix::fs::symlink(linked.join("guard.cedar"), f.guard_file()).unwrap();
    let err = reload_guard(&state).await.unwrap_err();
    assert_eq!(err.stable_code(), "guard_unreadable", "{}", err.detail);
    // A link to a file outside it is read.
    std::fs::remove_file(f.guard_file()).unwrap();
    let outside = f.root.join("elsewhere.cedar");
    std::fs::write(&outside, GUARD).unwrap();
    std::os::unix::fs::symlink(&outside, f.guard_file()).unwrap();
    reload_guard(&state).await.unwrap();
    assert_eq!(
        crate::tenancy::guard::file_digest(&tenancy).unwrap(),
        sha256_hex(GUARD)
    );
}

/// A guard path that names a FIFO (here through a symbolic link) is refused without being
/// opened: the reload answers `guard_unreadable` at once instead of waiting for a writer, the
/// guard in force stays, and the node's report of its files marks the guard `unreadable` and
/// still digests every tenant. The same holds for the default tenant's policy file.
#[cfg(unix)]
#[tokio::test]
async fn a_guard_path_that_names_a_fifo_is_refused_without_blocking() {
    let f = Fixture::new(Some(GUARD));
    let (_, state) = f.server();
    let before = state.tenants().guard_in_force();
    let fifo = f.root.join("guard.fifo");
    crate::test_mkfifo(&fifo);
    std::fs::remove_file(f.guard_file()).unwrap();
    std::os::unix::fs::symlink(&fifo, f.guard_file()).unwrap();
    let within = std::time::Duration::from_secs(10);
    // When a read does block (the rule broken), its thread has to end, so that the test fails
    // instead of hanging.
    let unblock = crate::test_end_fifo_reads;
    let Ok(answer) = tokio::time::timeout(within, reload_guard(&state)).await else {
        unblock(&fifo);
        panic!("the reload waited on the FIFO");
    };
    let err = answer.unwrap_err();
    assert_eq!(err.stable_code(), "guard_unreadable", "{}", err.detail);
    assert!(err.detail.contains("not a regular file"), "{}", err.detail);
    assert!(Arc::ptr_eq(&state.tenants().guard_in_force(), &before));
    let Ok(disk) = tokio::time::timeout(within, crate::cluster_status::on_disk(&state)).await
    else {
        unblock(&fifo);
        panic!("the report waited on the FIFO");
    };
    let disk = disk.unwrap();
    assert_eq!(
        disk.digests
            .0
            .get(crate::cluster_status::GUARD)
            .map(String::as_str),
        Some(crate::cluster_status::UNREADABLE)
    );
    assert!(disk.guard_error.is_some());
    for name in ["alpha", "beta"] {
        let key = format!("tenant:{name}");
        let digest = disk.digests.0.get(&key).unwrap_or_else(|| panic!("{key}"));
        assert_ne!(digest, crate::cluster_status::UNREADABLE, "{key}");
    }
    // The default tenant's policy file, read bounded with tenancy on.
    let reading = fifo.clone();
    let Ok(bounded) = tokio::time::timeout(
        within,
        tokio::task::spawn_blocking(move || crate::state::read_policy_bounded(&reading, 1024)),
    )
    .await
    else {
        unblock(&fifo);
        panic!("the bounded read waited on the FIFO");
    };
    let bounded = bounded.unwrap();
    assert!(bounded.is_err());
}

/// A takeover reads the guard file again; an emptied file is not taken in silence. With a
/// guard of rules in force and no `[tenancy] guard_allow_empty`, the takeover fails (fail
/// closed: on a single node, or a cluster with no digests in force yet, nothing would compare
/// it) and the rules stay in force. With an empty guard already in force, or with
/// `guard_allow_empty`, an empty file is taken.
#[tokio::test]
async fn a_takeover_does_not_take_an_emptied_guard_file() {
    let f = Fixture::new(Some(GUARD));
    let (_, state) = f.server();
    let before = state.tenants().guard_in_force();
    std::fs::write(f.guard_file(), "// emptied\n").unwrap();
    let err = crate::takeover::reload_files(&state).await.unwrap_err();
    assert!(err.contains("guard"), "{err}");
    assert!(Arc::ptr_eq(&state.tenants().guard_in_force(), &before));
    assert!(state.tenants().guard().is_some_and(|g| !g.is_empty()));
    // An empty guard put in force by an operator: a takeover keeps taking the empty file.
    reload_guard_with(&state, r#"{"allow_empty": true}"#)
        .await
        .unwrap();
    crate::takeover::reload_files(&state).await.unwrap();
    assert!(state.tenants().guard().is_some_and(|g| g.is_empty()));
    // `guard_allow_empty`: the takeover takes an emptied file over a guard of rules.
    let mut allowed = f.config.clone();
    allowed.tenancy.as_mut().unwrap().guard_allow_empty = true;
    std::fs::write(f.guard_file(), GUARD).unwrap();
    let state = Arc::new(AppState::from_config_with_tenancy_for_tests(&allowed).unwrap());
    assert!(state.tenants().guard().is_some_and(|g| !g.is_empty()));
    std::fs::write(f.guard_file(), "// emptied\n").unwrap();
    crate::takeover::reload_files(&state).await.unwrap();
    assert!(state.tenants().guard().is_some_and(|g| g.is_empty()));
}

/// A guard reload that lands while a tenant's state is built reaches the request that started
/// the build: the state built with the guard read before the reload is built once more, and
/// the request decides with the new guard.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_guard_reload_during_a_build_reaches_the_request_that_started_it() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let f = Fixture::new(Some(GUARD));
    let (app, state) = f.server();
    let alpha = tenant(&state, "alpha").await;
    let token = mint_root(&state, &alpha);
    // A first guard reload makes alpha's state stale: the next request builds it.
    let first = "@id(\"no-read\")\nforbid (principal, action, resource) when { resource.name == \"read_file\" };\n";
    std::fs::write(f.guard_file(), first).unwrap();
    reload_guard(&state).await.unwrap();
    let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
    let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
    let go_rx = std::sync::Mutex::new(go_rx);
    let entered_tx = std::sync::Mutex::new(entered_tx);
    let held = Arc::new(AtomicBool::new(false));
    let engines = Arc::new(AtomicUsize::new(0));
    let (h, e) = (Arc::clone(&held), Arc::clone(&engines));
    *state.tenants().build_hook.lock().unwrap() = Some(Arc::new(move |at: &str| {
        if at == "engine:alpha" {
            e.fetch_add(1, Ordering::SeqCst);
            // The first build only: it has read the first guard; hold it until the second
            // guard is in force.
            if !h.swap(true, Ordering::SeqCst) {
                let _ = entered_tx.lock().unwrap().send(());
                let _ = go_rx.lock().unwrap().recv();
            }
        }
    }));
    let request = {
        let (app, token) = (app.clone(), token.clone());
        tokio::spawn(async move { decide(&app, "alpha", &token, "read_file").await })
    };
    tokio::task::spawn_blocking(move || entered_rx.recv().unwrap())
        .await
        .unwrap();
    let second = "@id(\"no-read-2\")\nforbid (principal, action, resource) when { resource.name == \"read_file\" };\n";
    std::fs::write(f.guard_file(), second).unwrap();
    reload_guard(&state).await.unwrap();
    drop(go_tx);
    let answer = request.await.unwrap();
    assert_eq!(
        answer["context"]["policy_ids"],
        json!(["platform:no-read-2"]),
        "the request decided with the guard in force: {answer}"
    );
    assert_eq!(
        engines.load(Ordering::SeqCst),
        2,
        "built once more, no more"
    );
    let now = tenant(&state, "alpha").await;
    assert!(crate::tenant::same_guard(
        &now.pipeline.policy_snapshot(),
        &state.tenants().guard()
    ));
}

/// With tenancy on a tenant's policy ids are printable ASCII with no space at either end: an id
/// that reads as a guard id but is not one by its bytes (a zero-width space, a byte order mark,
/// a Cyrillic letter, a full-width colon) is refused by a tenant's policy reload and by the
/// default's, and the policy check reports what the reload would refuse.
#[tokio::test]
async fn look_alike_guard_ids_are_refused_and_the_check_says_so() {
    let f = Fixture::new(Some(GUARD));
    let (_, state) = f.server();
    for id in [
        "\u{200b}platform:no-push",
        "\u{feff}platform:no-push",
        "pl\u{0430}tform:no-push",
        "platform\u{ff1a}no-push",
    ] {
        for name in ["alpha", "default"] {
            std::fs::write(
                f.policy_file(name),
                format!(
                    "{}@id(\"{id}\")\nforbid (principal, action, resource) when {{ false }};\n",
                    policy(name)
                ),
            )
            .unwrap();
        }
        let err = reload_tenant(&state, "alpha").await.unwrap_err();
        assert_eq!(
            err.stable_code(),
            "policy_invalid",
            "{id:?}: {}",
            err.detail
        );
        assert!(err.detail.contains("printable ASCII"), "{}", err.detail);
        let check = check_default(&state).await.unwrap();
        assert_eq!(check["ok"], false, "{id:?}: {check}");
        assert!(
            check["issues"]
                .as_array()
                .unwrap()
                .iter()
                .any(|i| i["stage"] == "ids" && i["policy_id"] == id),
            "{check}"
        );
        let err = reload_default(&state).await.unwrap_err();
        assert_eq!(
            err.stable_code(),
            "policy_invalid",
            "{id:?}: {}",
            err.detail
        );
    }
    // The prefix itself, as before, is in the check too.
    std::fs::write(
        f.policy_file("default"),
        format!(
            "{}@id(\"Platform:x\")\nforbid (principal, action, resource) when {{ false }};\n",
            policy("default")
        ),
    )
    .unwrap();
    let check = check_default(&state).await.unwrap();
    assert_eq!(check["ok"], false, "{check}");
    // A clean file is clean.
    std::fs::write(f.policy_file("default"), policy("default")).unwrap();
    let check = check_default(&state).await.unwrap();
    assert_eq!(check["ok"], true, "{check}");
}

/// The warnings of a tenant's client lists and of its console roles go to the log at a start and
/// at a tenants reload. The tenant's own policy reload, which its admin can send at any time,
/// logs none of them.
#[tokio::test]
async fn a_tenants_policy_reload_logs_no_client_warnings() {
    let f = Fixture::new(None);
    // No `[[agents]]`: every exchange is refused, which the check warns of. And a console role
    // on a claim the platform does not list, which gives no role.
    let file = f.tenant_file("alpha");
    let text = std::fs::read_to_string(&file).unwrap();
    let agents = text.find("[[agents]]").unwrap();
    let after = text.find("[[upstreams]]").unwrap();
    let roles = "[[console_roles]]\nclaim = \"groups\"\nvalue = \"ops\"\nrole = \"admin\"\n\n";
    std::fs::write(
        &file,
        format!("{}{roles}{}", &text[..agents], &text[after..]),
    )
    .unwrap();
    let logged = crate::tenancy::routes::routes_tests::proxy_tests::Logged::default();
    let warned = || logged.lines("every token exchange will be rejected").len();
    let no_role = || logged.lines("console roles give no role").len();
    // The blocking pool logs where the caller does.
    let _guard = tracing::subscriber::set_default(logged.subscriber());
    let (_, state) = f.server();
    assert_eq!(warned(), 1, "a start");
    assert_eq!(no_role(), 1, "a start");
    for n in 1..=2 {
        let changed = format!("{}// change {n}\n", policy("alpha"));
        std::fs::write(f.policy_file("alpha"), changed).unwrap();
        let answer = reload_tenant(&state, "alpha").await.unwrap();
        assert_eq!(answer["changed"], true, "{answer}");
    }
    assert_eq!(warned(), 1, "the tenant's own reloads");
    assert_eq!(no_role(), 1, "the tenant's own reloads");
    reload_tenants(&state).await;
    assert_eq!(warned(), 2, "a tenants reload");
    assert_eq!(no_role(), 2, "a tenants reload");
}

/// What the log says of each part of `alpha` in [`alpha_with_warnings`]: of its policies, then of
/// its other sections.
const POLICY_WARNINGS: [&str; 3] = [
    "legacy_bare_actions = true is deprecated",
    "[policy] unknown_tools = \"allow\"",
    "policy validation warning",
];
const SECTION_WARNINGS: [&str; 5] = [
    "[[idps]] audience is no longer used",
    "[idps.id_jag_ceiling] does not apply to ID tokens",
    "copies `email` but not `email_verified`",
    "[upstreams.credential] allow_insecure_http = true",
    "[[token_brokers]]: no upstream uses this entry",
];

/// A policy file of `alpha` with one validation warning: it reads an attribute that the schema
/// does not have.
fn policy_with_a_warning(note: &str) -> String {
    format!(
        "{}@id(\"owned\")\npermit (principal, action, resource) when {{ resource has owner && \
         resource.owner == \"alice\" }};\n// {note}\n",
        policy("alpha")
    )
}

/// The fixture whose tenant `alpha` raises each of [`POLICY_WARNINGS`] and
/// [`SECTION_WARNINGS`] once.
fn alpha_with_warnings() -> Fixture {
    let f = Fixture::new(Some(GUARD));
    let file = f.tenant_file("alpha");
    let secret = file.with_file_name("a.secret");
    std::fs::write(&secret, "s".repeat(32)).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let text = std::fs::read_to_string(&file)
        .unwrap()
        .replacen("[policy]\n", "[policy]\nlegacy_bare_actions = true\n", 1)
        .replacen("https://mcp.example.com", "http://mcp.example.com", 1);
    let idp = "https://mcp.example.com/idp";
    let more = format!(
        "[upstreams.credential]\nkind = \"bearer\"\nsecret_path = \"a.secret\"\n\
         allow_insecure_http = true\n\
         [[idps]]\nissuer = \"{idp}\"\naudience = \"old\"\nattribute_claims = [\"email\"]\n\
         [idps.id_jag_ceiling]\nscopes = {{ \"s\" = [\"github:*\"] }}\n\
         [[actor_trust]]\nissuer = \"{idp}\"\njwks_url = \"{idp}/keys\"\naudience = \"attenuo\"\n\
         [[token_brokers]]\nname = \"corp\"\ntoken_url = \"https://mcp.example.com/token\"\n\
         grant = \"jwt_bearer\"\nassertion_audience = \"https://sso.example/corp\"\n\
         idp = \"{idp}\"\nclient_id = \"attenuo-proxy\"\n\
         client_auth = \"client_secret_basic\"\nclient_secret_path = \"a.secret\"\n"
    );
    std::fs::write(&file, text + &more).unwrap();
    std::fs::write(f.policy_file("alpha"), policy_with_a_warning("at first")).unwrap();
    f
}

/// Of the lines of `logged` after the first `from`, how many say each of `what`: of the default
/// tenant and of `beta`, which name themselves, none counts.
fn said(
    logged: &crate::tenancy::routes::routes_tests::proxy_tests::Logged,
    from: usize,
    what: &[&str],
) -> Vec<usize> {
    let lines = logged.lines("");
    let of_another = |l: &str| l.contains("tenant=\"beta\"") || l.contains("tenant=\"default\"");
    let of_alpha = || lines[from..].iter().filter(|l| !of_another(l));
    what.iter()
        .map(|w| of_alpha().filter(|l| l.contains(w)).count())
        .collect()
}

/// A tenant's own policy reload logs the warnings of what it builds once when it puts another
/// policy file in force, each with the tenant's name, and none when it changes nothing or is
/// refused. The answer has the policy warnings each time.
#[tokio::test]
async fn a_tenants_policy_reload_logs_its_warnings_only_for_a_change() {
    let f = alpha_with_warnings();
    let logged = crate::tenancy::routes::routes_tests::proxy_tests::Logged::default();
    // The blocking pool logs where the caller does.
    let _guard = tracing::subscriber::set_default(logged.subscriber());
    let (_, state) = f.server();
    assert_eq!(logged.lines("tenant refused"), Vec::<String>::new());
    let end = || logged.lines("").len();

    // Nothing changed: the one line of the reload itself, however often it is sent.
    let mut unchanged = Value::Null;
    for _ in 0..3 {
        let from = end();
        unchanged = reload_tenant(&state, "alpha").await.unwrap();
        assert_eq!(unchanged["changed"], false, "{unchanged}");
        let lines = logged.lines("").split_off(from);
        assert_eq!(lines.len(), 1, "{lines:#?}");
        assert!(lines[0].contains("tenant policies reloaded"), "{lines:#?}");
    }

    // Refused: none of them either, also of the sections that are checked before the policies.
    std::fs::write(f.policy_file("alpha"), "permit (").unwrap();
    let from = end();
    let refused = reload_tenant(&state, "alpha").await.unwrap_err();
    assert_eq!(refused.stable_code(), "policy_invalid");
    let lines = logged.lines("").split_off(from);
    assert_eq!(lines, Vec::<String>::new());
    // The file in force again, whose policies are not known to build after the refusal.
    std::fs::write(f.policy_file("alpha"), policy_with_a_warning("at first")).unwrap();
    let from = end();
    let back = reload_tenant(&state, "alpha").await.unwrap();
    assert_eq!(back["changed"], false, "{back}");
    assert_eq!(end() - from, 1, "{:#?}", logged.lines("").split_off(from));

    // Another file: each once, with the tenant's name.
    std::fs::write(f.policy_file("alpha"), policy_with_a_warning("changed")).unwrap();
    let from = end();
    let changed = reload_tenant(&state, "alpha").await.unwrap();
    assert_eq!(changed["changed"], true, "{changed}");
    assert_eq!(said(&logged, from, &POLICY_WARNINGS), [1; 3]);
    assert_eq!(said(&logged, from, &SECTION_WARNINGS), [1; 5]);
    let lines = logged.lines("").split_off(from);
    let warnings: Vec<_> = lines.iter().filter(|l| l.contains("WARN")).collect();
    assert_eq!(warnings.len(), 8, "{warnings:#?}");
    for line in warnings {
        assert!(line.contains("tenant=\"alpha\""), "{line}");
    }

    // The answer says the same of the policies, logged or not.
    let of_policies = unchanged["warnings"].as_array().unwrap();
    assert_eq!(of_policies.len(), 1, "{unchanged}");
    assert!(of_policies[0].as_str().unwrap().contains("owned"));
    assert_eq!(changed["warnings"], unchanged["warnings"]);
}

/// A start, a tenants reload, a guard reload, a takeover and the build of a tenant's state log
/// the warnings of what they build, whatever the tenant's own policy reload left out.
#[tokio::test]
async fn every_other_load_of_a_tenant_logs_its_warnings() {
    let f = alpha_with_warnings();
    let logged = crate::tenancy::routes::routes_tests::proxy_tests::Logged::default();
    let _guard = tracing::subscriber::set_default(logged.subscriber());
    let end = || logged.lines("").len();
    let (_, state) = f.server();
    assert_eq!(said(&logged, 0, &POLICY_WARNINGS), [1; 3], "a start");
    assert_eq!(said(&logged, 0, &SECTION_WARNINGS), [1; 5], "a start");
    // A quiet reload in between: what it knows of the policies hides no later change.
    reload_tenant(&state, "alpha").await.unwrap();

    std::fs::write(f.policy_file("alpha"), policy_with_a_warning("two")).unwrap();
    let from = end();
    reload_tenants(&state).await;
    assert_eq!(said(&logged, from, &POLICY_WARNINGS), [1; 3], "tenants");
    assert_eq!(said(&logged, from, &SECTION_WARNINGS), [1; 5], "tenants");

    // It checks the policies with the new guard, and nothing else of a tenant.
    std::fs::write(f.guard_file(), format!("{GUARD}// another\n")).unwrap();
    let from = end();
    reload_guard(&state).await.unwrap();
    assert_eq!(said(&logged, from, &POLICY_WARNINGS), [1; 3], "guard");

    std::fs::write(f.policy_file("alpha"), policy_with_a_warning("three")).unwrap();
    let from = end();
    crate::takeover::reload_files(&state).await.unwrap();
    assert_eq!(said(&logged, from, &POLICY_WARNINGS), [1; 3], "a takeover");
    assert_eq!(said(&logged, from, &SECTION_WARNINGS), [1; 5], "a takeover");

    // The state for its routes, once: a second request builds nothing.
    let from = end();
    for _ in 0..2 {
        tenant(&state, "alpha").await;
    }
    assert_eq!(said(&logged, from, &POLICY_WARNINGS), [1; 3], "a build");
}

/// A tenant's policy file that grows past `max_policy_bytes` while the tenant loads (after the
/// size check, before the load) is refused for its size, `policy_too_large`, not as invalid.
#[tokio::test]
async fn a_tenant_policy_file_that_grows_during_its_reload_is_too_large() {
    let f = Fixture::new(Some(GUARD)).with_max_policy_bytes(2048);
    let (_, state) = f.server();
    let alpha = tenant(&state, "alpha").await;
    let grown = format!("{}{}", "// padding\n".repeat(300), policy("alpha"));
    let path = f.policy_file("alpha");
    let ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let r = Arc::clone(&ran);
    *state.tenancy().unwrap().before_policy_load.lock().unwrap() =
        Some(Arc::new(move |tenant: &str| {
            if tenant == "alpha" {
                std::fs::write(&path, &grown).unwrap();
                r.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }));
    // A small change that passes the size check.
    std::fs::write(
        f.policy_file("alpha"),
        format!("{}// changed\n", policy("alpha")),
    )
    .unwrap();
    let err = reload_tenant(&state, "alpha").await.unwrap_err();
    assert!(ran.load(std::sync::atomic::Ordering::SeqCst));
    assert_eq!(err.stable_code(), "policy_too_large", "{}", err.detail);
    assert!(Arc::ptr_eq(&alpha, &tenant(&state, "alpha").await));
    let last = records_of(&alpha, crate::tenancy::policy_reload::TOOL)
        .pop()
        .unwrap();
    assert_eq!(last.reason, "policy_too_large");
}

/// A tenant's policy file that changes while the load reads it (after the size check, and with
/// nothing to see once the load has ended) is refused as changed files, not as invalid: also when
/// what is there then has the same bytes. The policies in force stay, and the next reload of the
/// same file passes.
#[tokio::test]
async fn a_policy_file_that_changes_while_it_is_loaded_is_told_as_changed() {
    use crate::tenancy::spec::AFTER_TENANT_FILE;
    use crate::tenancy::{paths::AFTER_SIZE, spec::AFTER_DIGEST, spec::BEFORE_FILE};
    use std::sync::atomic::{AtomicBool, Ordering};

    #[derive(Clone, Copy, Debug)]
    enum Change {
        /// Another file with the same bytes has its name once its size is known.
        Replaced,
        /// It gets a line more once its size is known.
        Grown,
        /// Its name is a link to another file with the same bytes once it was read.
        Led,
        /// The same before it is opened, when the load has found its place.
        LedBefore,
        /// It is gone while the load looks for its place, and back once the load has ended.
        Gone,
    }
    let f = Fixture::new(Some(GUARD));
    let (_, state) = f.server();
    let path = f.policy_file("alpha");
    let back = path.clone();
    *state.tenancy().unwrap().before_files_read.lock().unwrap() = Some(Arc::new(move |_: &str| {
        let gone = back.with_extension("gone");
        if gone.exists() {
            std::fs::rename(gone, &back).unwrap();
        }
    }));
    for (n, change) in [
        Change::Replaced,
        Change::Grown,
        Change::Led,
        Change::LedBefore,
        Change::Gone,
    ]
    .into_iter()
    .enumerate()
    {
        let alpha = tenant(&state, "alpha").await;
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, format!("{}// change {n}\n", policy("alpha"))).unwrap();
        let (ran, at) = (Arc::new(AtomicBool::new(false)), path.clone());
        let done = Arc::clone(&ran);
        let make = move || {
            if done.swap(true, Ordering::SeqCst) {
                return;
            }
            let new = at.with_extension(format!("{n}.new"));
            let text = std::fs::read(&at).unwrap();
            match change {
                Change::Replaced => {
                    std::fs::write(&new, text).unwrap();
                    std::fs::rename(&new, &at).unwrap();
                }
                Change::Grown => std::fs::write(&at, [&text[..], b"// more\n"].concat()).unwrap(),
                Change::Gone => std::fs::rename(&at, at.with_extension("gone")).unwrap(),
                Change::Led | Change::LedBefore => {
                    std::fs::write(&new, text).unwrap();
                    std::fs::remove_file(&at).unwrap();
                    std::os::unix::fs::symlink(&new, &at).unwrap();
                }
            }
        };
        // On the thread that loads, when the load comes to the policy file.
        let hook = move |tenant: &str| {
            if tenant != "alpha" {
                return;
            }
            let make = make.clone();
            if matches!(change, Change::Gone) {
                let make = make.clone();
                AFTER_TENANT_FILE.with(|h| *h.borrow_mut() = Some(Box::new(make)));
            }
            BEFORE_FILE.with(|h| {
                *h.borrow_mut() = Some(Box::new(move |name| {
                    if !name.ends_with(".cedar") {
                        return;
                    }
                    let at = match change {
                        Change::LedBefore => return make(),
                        Change::Gone => return,
                        Change::Led => &AFTER_DIGEST,
                        Change::Replaced | Change::Grown => &AFTER_SIZE,
                    };
                    let make = make.clone();
                    at.with(|h| *h.borrow_mut() = Some(Box::new(make)));
                }));
            });
        };
        *state.tenancy().unwrap().before_policy_load.lock().unwrap() = Some(Arc::new(hook));
        let err = reload_tenant(&state, "alpha").await.unwrap_err();
        *state.tenancy().unwrap().before_policy_load.lock().unwrap() = None;
        assert!(ran.load(Ordering::SeqCst), "{change:?}");
        assert_eq!(
            err.stable_code(),
            "tenant_files_changed",
            "{change:?}: {}",
            err.detail
        );
        assert!(
            Arc::ptr_eq(&alpha, &tenant(&state, "alpha").await),
            "{change:?}"
        );
        let last = records_of(&alpha, crate::tenancy::policy_reload::TOOL)
            .pop()
            .unwrap();
        assert_eq!(last.reason, "tenant_files_changed", "{change:?}");
        let again = reload_tenant(&state, "alpha").await;
        assert!(
            again.is_ok(),
            "{change:?}: {:?}",
            again.err().map(|e| e.detail)
        );
    }
}

/// A start with tenancy on goes through `TenancyAtStart::prepare`, which loads the guard and
/// checks each tenant with it and builds the default tenant's engine with the tenancy bounds,
/// and `AppState::install_tenancy`, which puts both in force: the one start path calls both,
/// guarded by the tenancy switch alone, and neither is test-only. So no start has tenancy on
/// without the guard, the reservation of its ids and the size bound.
/// `a_real_start_with_a_guard_file_has_the_guard_in_force` runs that path.
#[test]
fn a_start_with_tenancy_installs_the_platform_policy() {
    let src = include_str!("../state.rs");
    let code = &src[..src.find("\n#[cfg(test)]\nmod ").unwrap()];
    fn body_of<'a>(code: &'a str, sig: &str) -> &'a str {
        let at = code.find(sig).unwrap_or_else(|| panic!("no `{sig}`"));
        let rest = &code[at..];
        &rest[..rest.find("\n    }\n").unwrap()]
    }
    fn not_test_only(code: &str, sig: &str) {
        let at = code.find(sig).unwrap_or_else(|| panic!("no `{sig}`"));
        let attrs = &code[code[..at].rfind("\n\n").unwrap()..at];
        assert!(!attrs.contains("cfg(test)"), "{sig}: {attrs}");
    }
    // The start path: every constructor ends in `start`, which prepares tenancy when, and
    // only when, `Tenancy::from_config` says it is on, and then installs it.
    let start = body_of(code, "    fn start(");
    for step in [
        "let at_start = match tenancy.tenancy_of(config)? {\n            \
         Some(tenancy) => Some(TenancyAtStart::prepare(",
        "match at_start {\n            \
         Some(at_start) => state.install_tenancy(at_start),\n            \
         None => Ok(state),\n        }",
    ] {
        assert!(start.contains(step), "start: {step}");
    }
    not_test_only(code, "    fn start(");
    not_test_only(code, "    pub(crate) fn prepare(");
    not_test_only(code, "    pub(crate) fn install_tenancy(");
    let prepare = body_of(code, "    pub(crate) fn prepare(");
    for step in [
        "crate::tenancy::guard::load_at_start(&tenancy, now)?",
        ".scan(now, guard.guard.clone())",
        "PolicyBounds::of_caps(tenancy.caps(), guard.guard.clone())",
        "build_engine(config, &bounds)",
    ] {
        assert!(prepare.contains(step), "prepare: {step}");
    }
    let bounds = body_of(code, "    pub(crate) fn of_caps(");
    for field in [
        "max_bytes: Some(caps.max_policy_bytes)",
        "max_checks: Some(caps.max_policy_checks)",
        "            guard,\n",
        "reserve_platform_ids: true",
    ] {
        assert!(bounds.contains(field), "of_caps: {field}");
    }
    let install = body_of(code, "    pub(crate) fn install_tenancy(");
    for step in [
        ".swap(Arc::new(engine), &changing)",
        ".replace_guard(&changing, Arc::new(guard))",
    ] {
        assert!(install.contains(step), "install_tenancy: {step}");
    }
    // What the start reads is the config's `[tenancy]`; only a test's own resolver is added.
    let of = body_of(code, "    fn tenancy_of(");
    assert!(of.contains("crate::tenancy::Tenancy::from_config(config)?"));
    not_test_only(code, "    fn tenancy_of(");
    // The tests' constructor is that start, on a store it marked first.
    let tests = body_of(code, "    pub(crate) fn on_enabled_store_for_tests(");
    let tests: String = tests.split_whitespace().collect();
    // It gives no `[encryption]` start and no delegated keys of its own: the defaults are those
    // of a shipped server.
    assert!(tests.ends_with(
        "lethow=resolver.map_or(TenancyStart::Shipped,TenancyStart::WithResolver);\
         Self::start(&config,clock,storage,how.into())"
    ));
    // And the guard's load at start is not test-only either.
    let guard = include_str!("guard.rs");
    let at = guard.find("pub(crate) fn load_at_start(").unwrap();
    let attrs = &guard[guard[..at].rfind("\n\n").unwrap()..at];
    assert!(!attrs.contains("cfg"), "{attrs}");
}

/// Only the start that tests hold a server without tenancy against runs without the store's
/// tenancy rules (it is in no build but the library's own tests), and only the tests' own
/// constructor gives the egress rule another resolver: every other start is the shipped one.
#[test]
fn only_the_tests_constructors_start_without_the_store_rules() {
    let src = include_str!("../state.rs");
    let code = &src[..src.find("\n#[cfg(test)]\nmod ").unwrap()];
    let mut starts = std::collections::BTreeMap::<&str, std::collections::BTreeSet<&str>>::new();
    let mut within = "";
    for line in code.lines() {
        let line = line.trim();
        if line.starts_with("//") {
            continue;
        }
        if let Some((_, rest)) = line.split_once("fn ") {
            within = rest.split(['(', '<']).next().unwrap();
        }
        for (i, _) in line.match_indices("TenancyStart::") {
            let kind = line[i + "TenancyStart::".len()..]
                .split(|c: char| !c.is_alphanumeric())
                .next()
                .unwrap();
            starts.entry(kind).or_default().insert(within);
        }
    }
    let expected = [
        ("WithResolver", vec!["on_enabled_store_for_tests"]),
        (
            "Shipped",
            vec![
                "from_config_accepting_encryption_for_tests",
                "from_config_on_postgres_with_delegated_keys_for_tests",
                "from_config_with",
                "from_config_with_clock",
                "from_config_with_delegated_keys_for_tests",
                "on_enabled_store_for_tests",
            ],
        ),
        (
            "WithoutStoreRules",
            vec!["from_config_without_store_rules_for_tests"],
        ),
    ]
    .map(|(kind, fns)| (kind, fns.into_iter().collect()));
    assert_eq!(starts, expected.into_iter().collect());
}

/// A real start with `[tenancy] guard_policies` has the guard in force and denies what it
/// forbids, on the default tenant and on every tenant. The state comes from
/// `AppState::from_config`, not from a state built without tenancy first.
#[tokio::test]
async fn a_real_start_with_a_guard_file_has_the_guard_in_force() {
    let f = Fixture::new(Some(GUARD));
    let state = Arc::new(start_enabled(&f.root, &f.config).unwrap());
    let guard = state.tenants().guard().expect("the guard is in force");
    assert!(!guard.is_empty());
    let mut plain = f.config.clone();
    plain.tenancy = None;
    let app = crate::router(Arc::clone(&state), plain.upstreams.clone(), &plain);
    for name in ["default", "alpha", "beta"] {
        let t = tenant(&state, name).await;
        let token = mint_root(&state, &t);
        assert!(
            allows(&decide(&app, name, &token, "read_file").await),
            "{name}"
        );
        for (tool, id) in [
            ("push", "platform:no-push"),
            ("delete_repo", "platform:no-delete"),
        ] {
            let answer = decide(&app, name, &token, tool).await;
            assert!(!allows(&answer), "{name} {tool}: {answer}");
            assert_eq!(answer["context"]["policy_source"], "platform", "{answer}");
            let last = records_of(&t, tool).pop().unwrap();
            assert_eq!(last.policy_ids, vec![id.to_owned()], "{name} {tool}");
        }
    }
    // Without the guard file the same start has no guard.
    let f = Fixture::new(None);
    let state = start_enabled(&f.root, &f.config).unwrap();
    assert!(state.tenants().guard().is_none());
}

/// A start on a SQLite store of the fixture's own, enabled for tenancy
/// by the command before the first start (a start with tenancy on refuses a store that is not).
fn start_enabled(
    root: &std::path::Path,
    config: &Config,
) -> anyhow::Result<crate::state::AppState> {
    let mut config = config.clone();
    let dir = root.join("store");
    if dir.exists() {
        config.audit.sqlite_path = dir.join("audit.db").to_string_lossy().into_owned();
    } else {
        std::fs::create_dir(&dir).unwrap();
        crate::tenancy::platform::platform_tests::pending_sqlite_for_tests(&mut config, &dir);
    }
    crate::state::AppState::from_config(&config)
}

/// A tenant's policy reload whose `tenant.toml` is swapped between the reload's digest check
/// and its load (here by a hook, at that very point) gets `tenant_files_changed` and no
/// reason: the probe file, a URL at a literal address outside the list, is never judged
/// before the tenant.
#[tokio::test]
async fn a_tenant_file_swapped_in_during_a_policy_reload_gets_no_reason() {
    let f = Fixture::new(Some(GUARD));
    let (_, state) = f.server();
    let alpha = tenant(&state, "alpha").await;
    let probe = std::fs::read_to_string(f.tenant_file("alpha"))
        .unwrap()
        .replace("https://mcp.example.com/github", "https://10.9.9.9:8443/x");
    let path = f.tenant_file("alpha");
    *state.tenancy().unwrap().before_policy_load.lock().unwrap() =
        Some(Arc::new(move |tenant: &str| {
            if tenant == "alpha" {
                std::fs::write(&path, &probe).unwrap();
            }
        }));
    std::fs::write(
        f.policy_file("alpha"),
        format!("{}// changed\n", policy("alpha")),
    )
    .unwrap();
    let err = reload_tenant(&state, "alpha").await.unwrap_err();
    assert_eq!(err.stable_code(), "tenant_files_changed", "{}", err.detail);
    for said in ["10.9.9.9", "range", "listed", "own", "egress"] {
        assert!(!err.detail.contains(said), "{said}: {}", err.detail);
    }
    assert!(Arc::ptr_eq(&alpha, &tenant(&state, "alpha").await));
}

/// A policy file that changed again between the reload's first read and its load is not put in
/// force: the answer and the record would name another one.
#[tokio::test]
async fn a_policy_file_swapped_in_during_its_reload_is_not_put_in_force() {
    let f = Fixture::new(Some(GUARD));
    let (_, state) = f.server();
    let alpha = tenant(&state, "alpha").await;
    let path = f.policy_file("alpha");
    let next = |n: u32| format!("{}// change {n}\n", policy("alpha"));
    let swapped = next(2);
    *state.tenancy().unwrap().before_policy_load.lock().unwrap() =
        Some(Arc::new(move |tenant: &str| {
            if tenant == "alpha" {
                std::fs::write(&path, &swapped).unwrap();
            }
        }));
    std::fs::write(f.policy_file("alpha"), next(1)).unwrap();
    let err = reload_tenant(&state, "alpha").await.unwrap_err();
    assert_eq!(err.stable_code(), "tenant_files_changed", "{}", err.detail);
    assert!(Arc::ptr_eq(&alpha, &tenant(&state, "alpha").await));
}

/// A file other than `tenant.toml` swapped during a policy reload so that the load fails: the
/// reload checks the files again before it gives any reason, and answers
/// `tenant_files_changed`.
#[tokio::test]
async fn another_file_swapped_in_during_a_policy_reload_gets_no_reason() {
    let f = Fixture::new(Some(GUARD));
    let (_, state) = f.server();
    // alpha's upstream takes a credential from a file of its own.
    let dir = f.tenant_file("alpha").parent().unwrap().to_path_buf();
    std::fs::create_dir_all(dir.join("secrets")).unwrap();
    let secret = dir.join("secrets/up.secret");
    std::fs::write(&secret, format!("cred-{}\n", "a".repeat(32))).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let text = std::fs::read_to_string(f.tenant_file("alpha")).unwrap();
    std::fs::write(
        f.tenant_file("alpha"),
        format!(
            "{text}[upstreams.credential]\nkind = \"bearer\"\nsecret_path = \"secrets/up.secret\"\n"
        ),
    )
    .unwrap();
    let reloaded = reload_tenants(&state).await;
    assert!(refused(&reloaded).is_empty(), "{reloaded}");
    let alpha = tenant(&state, "alpha").await;
    let path = secret.clone();
    *state.tenancy().unwrap().before_policy_load.lock().unwrap() =
        Some(Arc::new(move |tenant: &str| {
            if tenant == "alpha" {
                std::fs::write(&path, "").unwrap();
            }
        }));
    std::fs::write(
        f.policy_file("alpha"),
        format!("{}// changed\n", policy("alpha")),
    )
    .unwrap();
    let err = reload_tenant(&state, "alpha").await.unwrap_err();
    assert_eq!(err.stable_code(), "tenant_files_changed", "{}", err.detail);
    assert!(Arc::ptr_eq(&alpha, &tenant(&state, "alpha").await));
}

/// A URL the egress rule refuses now (as when the platform's rule changed since the tenant
/// loaded) is answered on the tenant's policy reload as the one fixed text; the reason is in
/// the platform's log only.
#[tokio::test]
async fn a_policy_reload_answers_an_egress_refusal_with_the_fixed_text() {
    let f = Fixture::new(Some(GUARD));
    let (_, state) = f.server();
    let alpha = tenant(&state, "alpha").await;
    *state.tenancy().unwrap().before_policy_load.lock().unwrap() =
        Some(Arc::new(move |tenant: &str| {
            if tenant == "alpha" {
                crate::tenancy::spec::REFUSE_URLS_ONCE.with(|r| r.set(true));
            }
        }));
    std::fs::write(
        f.policy_file("alpha"),
        format!("{}// changed\n", policy("alpha")),
    )
    .unwrap();
    let err = reload_tenant(&state, "alpha").await.unwrap_err();
    assert_eq!(err.stable_code(), "policy_invalid", "{}", err.detail);
    assert!(
        err.detail.contains(crate::tenancy::egress::REFUSED),
        "{}",
        err.detail
    );
    assert!(!err.detail.contains("own listeners"), "{}", err.detail);
    assert!(Arc::ptr_eq(&alpha, &tenant(&state, "alpha").await));
}

/// Hold each read of files under the tenants reload's lock whose name contains `what` until the
/// answer is dropped, and give the reads whose name contains `limited` a limit of 300 ms (the
/// held ones block a thread, so the clock cannot be paused).
fn hold_reads(
    state: &Arc<AppState>,
    what: &'static str,
    limited: &str,
) -> std::sync::mpsc::Sender<()> {
    let (release, held) = std::sync::mpsc::channel::<()>();
    let held = std::sync::Mutex::new(held);
    let hook: crate::tenancy::TestHook = Arc::new(move |name: &str| {
        if name.contains(what) {
            let _ = held.lock().unwrap().recv();
        }
    });
    *state.tenancy().unwrap().before_files_read.lock().unwrap() = Some(hook);
    state
        .reload_reads
        .set_limit(limited, std::time::Duration::from_millis(300));
    release
}

/// `reload`, which has to answer although a read of it never ends.
async fn in_time<T>(reload: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(std::time::Duration::from_secs(20), reload)
        .await
        .expect("the reload waits for a read that does not end")
}

/// The display name in the files of `tenant` that are in force.
fn display_name(state: &AppState, tenant: &str) -> Option<String> {
    let others = state.tenants().others();
    let spec = others.entries[tenant].spec.as_ref().unwrap();
    spec.file.display_name.clone()
}

/// Give `tenant` a new display name in its file.
fn rename(f: &Fixture, tenant: &str, to: &str) {
    let text = std::fs::read_to_string(f.tenant_file(tenant)).unwrap();
    let sections = text
        .split_once("[approvals]")
        .map(|(_, rest)| format!("[approvals]{rest}"))
        .unwrap();
    std::fs::write(
        f.tenant_file(tenant),
        format!("display_name = \"{to}\"\n{sections}"),
    )
    .unwrap();
}

/// A tenant whose files do not answer is refused, named with why, and keeps what it had; the
/// others load what their files say; the lock is free after, so the next tenants reload, the
/// operators' and the guard's go on, and the tenant loads once its files answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_whose_files_hang_fails_alone_at_a_tenants_reload() {
    let f = Fixture::new(Some(GUARD));
    let (_, state) = f.server();
    let alpha = tenant(&state, "alpha").await;
    rename(&f, "alpha", "Alpha 2");
    rename(&f, "beta", "Beta 2");
    let release = hold_reads(&state, "tenant `alpha`", "the files of tenant `alpha`");

    let answer = in_time(reload_tenants(&state)).await;
    assert_eq!(refused(&answer), ["alpha"], "{answer}");
    let why = answer["changes"]["refused"][0]["reason"].as_str().unwrap();
    assert!(
        why.contains("tenant `alpha`: reading its files: not done within 0.3 s"),
        "{why}"
    );
    assert_eq!(display_name(&state, "alpha"), None, "it keeps what it had");
    assert_eq!(display_name(&state, "beta").as_deref(), Some("Beta 2"));
    let served = built(&state, "alpha").await.expect("it is still served");
    assert!(Arc::ptr_eq(&alpha, &served));

    // The lock is free while the read still hangs.
    let again = in_time(reload_tenants(&state)).await;
    assert_eq!(refused(&again), ["alpha"], "{again}");
    drop(in_time(crate::tenancy::lock_tenants_reload(&state)).await);
    drop(release);
    in_time(state.reload_reads.all_ended()).await;
    let answer = in_time(reload_tenants(&state)).await;
    assert!(refused(&answer).is_empty(), "{answer}");
    assert_eq!(display_name(&state, "alpha").as_deref(), Some("Alpha 2"));
}

/// The tenants whose files are not read before the limit for all of them are refused, each
/// named with that limit; the ones read before it load.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_files_of_all_the_tenants_have_a_limit_together() {
    let f = Fixture::new(None);
    let (_, state) = f.server();
    rename(&f, "alpha", "Alpha 2");
    rename(&f, "beta", "Beta 2");
    let _release = hold_reads(&state, "tenant `alpha`", "the files of every tenant");
    let answer = in_time(reload_tenants(&state)).await;
    assert_eq!(refused(&answer), ["alpha"], "{answer}");
    let why = answer["changes"]["refused"][0]["reason"].as_str().unwrap();
    assert!(
        why.contains("not done within 0.3 s, the limit for the files of all the tenants"),
        "{why}"
    );
    assert_eq!(display_name(&state, "beta").as_deref(), Some("Beta 2"));
}

/// A tenants directory that does not list its entries in time: the reload answers
/// `tenants_directory_unreadable`, every tenant stays as it was, and the lock is free after.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenants_directory_that_hangs_changes_nothing() {
    let f = Fixture::new(None);
    let (_, state) = f.server();
    let before = state.tenants().others();
    rename(&f, "alpha", "Alpha 2");
    let release = hold_reads(
        &state,
        crate::tenancy::reads::DIRECTORY,
        crate::tenancy::reads::DIRECTORY,
    );
    let reload = || {
        crate::tenancy::admin::reload_tenants(
            State(state.clone()),
            Extension(AdminIdentity::legacy()),
        )
    };
    let err = in_time(reload()).await.err().unwrap();
    assert_eq!(err.stable_code(), "tenants_directory_unreadable");
    assert!(
        Arc::ptr_eq(&before, &state.tenants().others()),
        "the tenants in force changed"
    );
    drop(release);
    in_time(state.reload_reads.all_ended()).await;
    let answer = in_time(reload_tenants(&state)).await;
    assert!(refused(&answer).is_empty(), "{answer}");
    assert_eq!(display_name(&state, "alpha").as_deref(), Some("Alpha 2"));
}

/// A guard file that does not answer: `guard_unreadable`, recorded as a `deny`, the guard in
/// force stays, and both locks the reload holds are free after.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_guard_file_that_hangs_changes_nothing_and_frees_both_locks() {
    let f = Fixture::new(Some(GUARD));
    let (_, state) = f.server();
    let before = state.tenants().guard_in_force();
    std::fs::write(f.guard_file(), GUARD_NAMES_ACTION).unwrap();
    let release = hold_reads(&state, "guard_policies", "guard_policies");

    let err = in_time(reload_guard(&state)).await.unwrap_err();
    assert_eq!(err.stable_code(), "guard_unreadable", "{}", err.detail);
    let last = platform_records_of(&state, crate::tenancy::guard::RELOAD_TOOL).pop();
    let last = last.expect("the refusal is recorded");
    assert_eq!(last.decision, attenuo_core::Decision::Deny);
    assert_eq!(last.reason, "guard_unreadable");
    assert!(Arc::ptr_eq(
        state.tenants().guard_in_force().guard.as_ref().unwrap(),
        before.guard.as_ref().unwrap()
    ));

    in_time(reload_default(&state)).await.unwrap();
    let answer = in_time(reload_tenants(&state)).await;
    assert!(refused(&answer).is_empty(), "{answer}");
    drop(release);
    in_time(state.reload_reads.all_ended()).await;
    let answer = in_time(reload_guard(&state)).await.unwrap();
    assert_eq!(answer["stopped"][0]["tenant"], "beta", "{answer}");
}

/// A guard reload checks each tenant with the new guard from its files: a tenant whose files
/// do not answer is named apart from those the guard does not fit, answers nothing until its
/// files do, and is then checked with the guard in force; the others have it at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_whose_files_hang_does_not_hold_a_guard_reload() {
    let f = Fixture::new(Some(GUARD));
    let (_, state) = f.server();
    std::fs::write(
        f.guard_file(),
        "@id(\"no-merge\")\nforbid (principal, action, resource) when { resource.name == \"merge\" };\n",
    )
    .unwrap();
    let release = hold_reads(&state, "tenant `alpha`", "the files of tenant `alpha`");
    let answer = in_time(reload_guard(&state)).await.unwrap();
    assert_eq!(answer["complete"], false, "{answer}");
    assert_eq!(answer["stopped"], json!([]), "{answer}");
    let not_checked = answer["not_checked"].as_array().unwrap();
    assert_eq!(not_checked.len(), 1, "{answer}");
    assert_eq!(not_checked[0]["tenant"], "alpha", "{answer}");
    let why = not_checked[0]["reason"].as_str().unwrap();
    assert!(why.contains("reading its files: not done within"), "{why}");
    let last = platform_records_of(&state, crate::tenancy::guard::RELOAD_TOOL).pop();
    let args = json!({
        "path": f.guard_file(),
        "sha256": answer["sha256"],
        "policy_ids": answer["policy_ids"],
        "added": answer["added"],
        "removed": answer["removed"],
        "stopped": [],
        "not_checked": ["alpha"],
    });
    assert_eq!(
        last.unwrap().arguments_digest,
        args_digest(crate::tenancy::guard::RELOAD_TOOL, args)
    );
    let guard = state.tenants().guard();
    let beta = tenant(&state, "beta").await;
    assert!(crate::tenant::same_guard(
        &beta.pipeline.policy_snapshot(),
        &guard
    ));
    drop(release);
    in_time(state.reload_reads.all_ended()).await;
    let answer = in_time(reload_guard(&state)).await.unwrap();
    assert_eq!(answer["complete"], true, "{answer}");
}

/// A tenant whose files changed since its tenants reload is not checked either: what the guard
/// would be checked with is not what the tenant is served from. It is served again, checked
/// with the guard in force, after a tenants reload.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_guard_reload_does_not_judge_files_that_changed() {
    let f = Fixture::new(Some(GUARD));
    let (_, state) = f.server();
    let changed = format!("{}// changed\n", policy("alpha"));
    std::fs::write(f.policy_file("alpha"), changed).unwrap();
    // Beta does not declare the action this guard names.
    std::fs::write(f.guard_file(), GUARD_NAMES_ACTION).unwrap();
    let answer = reload_guard(&state).await.unwrap();
    assert_eq!(answer["complete"], false, "{answer}");
    let names = |list: &str| -> Vec<Value> {
        let named = answer[list].as_array().unwrap();
        named.iter().map(|t| t["tenant"].clone()).collect()
    };
    assert_eq!(names("stopped"), [json!("beta")], "{answer}");
    assert_eq!(names("not_checked"), [json!("alpha")], "{answer}");
    assert!(built(&state, "alpha").await.is_none());
    reload_tenants(&state).await;
    assert!(built(&state, "alpha").await.is_some());
}

/// Each read of a tenant's policy reload has the limit: one that does not end answers
/// `503 tenant_files_not_read` with `Retry-After`, is recorded as a `deny` in the tenant's
/// chain, and leaves the tenant's engine and the lock as they were.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenants_policy_reload_whose_read_hangs_changes_nothing() {
    let f = Fixture::new(None);
    let (_, state) = f.server();
    let alpha = tenant(&state, "alpha").await;
    std::fs::write(
        f.policy_file("alpha"),
        format!("{}// changed\n", policy("alpha")),
    )
    .unwrap();
    // The reload reads the tenant's files three times: the size of the policy file, the
    // digests, and all of them to build the engine. When they do not load, it reads the digests
    // and the size once more before it says why.
    for held in 0..5 {
        if held == 3 {
            std::fs::write(f.policy_file("alpha"), "this is not a policy").unwrap();
        }
        let reads = std::sync::atomic::AtomicUsize::new(0);
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let wait = std::sync::Mutex::new(wait);
        let hook: crate::tenancy::TestHook = Arc::new(move |_: &str| {
            if reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == held {
                let _ = wait.lock().unwrap().recv();
            }
        });
        *state.tenancy().unwrap().before_files_read.lock().unwrap() = Some(hook);
        state
            .reload_reads
            .set_limit("tenant `alpha`", std::time::Duration::from_millis(300));
        let err = in_time(reload_tenant(&state, "alpha")).await.unwrap_err();
        assert_eq!(err.stable_code(), "tenant_files_not_read", "read {held}");
        assert_eq!(err.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(err.retry_after, Some(5));
        assert!(
            err.detail.contains("not done within 0.3 s") && err.detail.contains("are unchanged"),
            "{}",
            err.detail
        );
        let recorded = records_of(&alpha, crate::tenancy::policy_reload::TOOL);
        assert_eq!(recorded.len(), held + 1, "each refusal is recorded");
        let last = recorded.last().unwrap();
        assert_eq!(last.decision, attenuo_core::Decision::Deny);
        assert_eq!(last.reason, "tenant_files_not_read");
        assert!(Arc::ptr_eq(&alpha, &tenant(&state, "alpha").await));
        drop(release);
        in_time(state.reload_reads.all_ended()).await;
    }
    *state.tenancy().unwrap().before_files_read.lock().unwrap() = None;
    let err = reload_tenant(&state, "alpha").await.unwrap_err();
    assert_eq!(err.stable_code(), "policy_invalid", "{}", err.detail);
    let good = format!("{}// changed\n", policy("alpha"));
    std::fs::write(f.policy_file("alpha"), good).unwrap();
    in_time(reload_tenant(&state, "alpha")).await.unwrap();
}

/// The reads of one policy reload have a limit together: files that answer each read just in
/// time end the reload by it all the same, with what is in force unchanged, and the lock is
/// free. The time runs while a read does only, so a set that takes long to check is no reason.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_reads_of_a_tenants_policy_reload_have_a_limit_together() {
    let f = Fixture::new(None);
    let (_, state) = f.server();
    let alpha = tenant(&state, "alpha").await;
    let changed = format!("{}// changed\n", policy("alpha"));
    std::fs::write(f.policy_file("alpha"), changed).unwrap();
    let ms = std::time::Duration::from_millis;
    let (own, together) = (ms(5_000), ms(1_000));
    state.reload_reads.set_limits(&[
        ("the files of tenant `alpha`", own),
        ("every read of a policy reload", together),
    ]);
    let began = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = Arc::clone(&began);
    let slow: crate::tenancy::TestHook = Arc::new(move |_: &str| {
        count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        std::thread::sleep(ms(400));
    });
    *state.tenancy().unwrap().before_files_read.lock().unwrap() = Some(slow);
    let err = in_time(reload_tenant(&state, "alpha")).await.unwrap_err();
    assert_eq!(err.stable_code(), "tenant_files_not_read", "{}", err.detail);
    assert!(
        err.detail
            .contains("not done within 1 s, the limit for all the reads of one reload"),
        "{}",
        err.detail
    );
    assert!(began.load(std::sync::atomic::Ordering::SeqCst) <= 3);
    let recorded = records_of(&alpha, crate::tenancy::policy_reload::TOOL);
    let last = recorded.last().unwrap();
    assert_eq!(last.decision, attenuo_core::Decision::Deny);
    assert_eq!(last.reason, "tenant_files_not_read");
    assert!(Arc::ptr_eq(&alpha, &tenant(&state, "alpha").await));
    // The lock the operators reload takes, and the tenants reload.
    drop(in_time(crate::tenancy::lock_tenants_reload(&state)).await);

    *state.tenancy().unwrap().before_files_read.lock().unwrap() = None;
    in_time(state.reload_reads.all_ended()).await;
    before_checks(&state, move |_| std::thread::sleep(together * 2));
    let answer = in_time(reload_tenant(&state, "alpha")).await.unwrap();
    assert_eq!(answer["changed"], true, "{answer}");
    // A policy file that does not parse is read once more after the check.
    std::fs::write(f.policy_file("alpha"), "permit (").unwrap();
    let err = in_time(reload_tenant(&state, "alpha")).await.unwrap_err();
    assert_eq!(err.stable_code(), "policy_invalid", "{}", err.detail);
}

/// Run `hook` before each check of what a tenant's files gave.
fn before_checks(state: &AppState, hook: impl Fn(&str) + Send + Sync + 'static) {
    *state.tenancy().unwrap().before_files_check.lock().unwrap() = Some(Arc::new(hook));
}

/// The limits are of the reads: a tenant whose policies take longer to validate than its files
/// may take to be read, and than all the files may, is late for no reload, and neither are the
/// tenants that wait for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_check_that_takes_long_makes_no_tenant_late() {
    let f = Fixture::new(Some(
        "@id(\"none\")\nforbid (principal, action, resource) when { false };",
    ));
    let (_, state) = f.server();
    rename(&f, "alpha", "Alpha 2");
    rename(&f, "beta", "Beta 2");
    let limit = std::time::Duration::from_millis(500);
    state.reload_reads.set_limit("the files of", limit);
    before_checks(&state, move |_| std::thread::sleep(limit * 2));
    let answer = in_time(reload_tenants(&state)).await;
    assert!(refused(&answer).is_empty(), "{answer}");
    assert_eq!(display_name(&state, "alpha").as_deref(), Some("Alpha 2"));
    assert_eq!(display_name(&state, "beta").as_deref(), Some("Beta 2"));
    let answer = in_time(reload_guard(&state)).await.unwrap();
    assert_eq!(answer["complete"], true, "{answer}");
    std::fs::write(
        f.policy_file("alpha"),
        format!("{}// changed\n", policy("alpha")),
    )
    .unwrap();
    in_time(reload_tenant(&state, "alpha")).await.unwrap();
    // One that hangs is late all the same, and the other is checked after the time is up.
    let _release = hold_reads(&state, "tenant `alpha`", "the files of");
    let answer = in_time(reload_tenants(&state)).await;
    assert_eq!(refused(&answer), ["alpha"], "{answer}");
}

/// The names of `count` tenants, in order.
fn many(count: usize) -> Vec<String> {
    (0..count).map(|i| format!("t{i:03}")).collect()
}

/// At most [`READS_AT_ONCE`](crate::tenancy::reads::READS_AT_ONCE) tenants' files are read, or
/// held to be checked, at a time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn few_tenants_files_are_read_at_once() {
    use crate::tenancy::reads::{each, Total, READS_AT_ONCE};
    use std::sync::atomic::{AtomicUsize, Ordering};
    let f = Fixture::new(None);
    let (_, state) = f.server();
    let (reading, held, most_read, most_held) = (
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicUsize::new(0)),
    );
    let (r, h, mr, mh) = (
        Arc::clone(&reading),
        Arc::clone(&held),
        Arc::clone(&most_read),
        Arc::clone(&most_held),
    );
    let done = Arc::clone(&held);
    let read = move |_: &str| {
        mr.fetch_max(r.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
        mh.fetch_max(h.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
        std::thread::sleep(std::time::Duration::from_millis(50));
        r.fetch_sub(1, Ordering::SeqCst);
    };
    let check = move |_: &str, ()| {
        std::thread::sleep(std::time::Duration::from_millis(5));
        done.fetch_sub(1, Ordering::SeqCst);
    };
    let answers = in_time(each(&state, Total::start(&state), many(70), read, check)).await;
    assert_eq!(answers.len(), 70);
    assert!(answers.values().all(Result::is_ok));
    let most = most_read.load(Ordering::SeqCst);
    assert!((2..=READS_AT_ONCE).contains(&most), "{most} read at once");
    let most = most_held.load(Ordering::SeqCst);
    assert!(most <= READS_AT_ONCE, "{most} held at once");
}

/// The time for all the tenants' files stands still while what was read is checked: a tenant
/// whose read has to wait for the checks of the ones before it is read all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_time_of_all_stands_still_while_files_are_checked() {
    use crate::tenancy::reads::{each, Total, READS_AT_ONCE};
    let f = Fixture::new(None);
    let (_, state) = f.server();
    let limit = std::time::Duration::from_millis(500);
    state
        .reload_reads
        .set_limit("the files of every tenant", limit);
    let last = READS_AT_ONCE;
    let names = many(last + 1);
    let slow = names[..last].to_vec();
    let check = move |name: &str, ()| {
        if slow.iter().any(|n| n == name) {
            std::thread::sleep(limit * 5 / 4);
        }
    };
    let total = Total::start(&state);
    let answers = in_time(each(&state, total, names.clone(), |_| (), check)).await;
    assert_eq!(answers.len(), names.len());
    assert!(answers[&names[last]].is_ok(), "{:?}", answers[&names[last]]);
    assert!(answers.values().all(Result::is_ok));
}

/// The time for all the tenants' files begins with the list of the directory.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_list_of_the_directory_is_part_of_the_time_of_all() {
    let f = Fixture::new(None);
    let (_, state) = f.server();
    let ms = std::time::Duration::from_millis;
    state
        .reload_reads
        .set_limit("the files of every tenant", ms(1_000));
    let hook: crate::tenancy::TestHook = Arc::new(move |name: &str| {
        let takes = if name == crate::tenancy::reads::DIRECTORY {
            900
        } else {
            500
        };
        std::thread::sleep(ms(takes));
    });
    *state.tenancy().unwrap().before_files_read.lock().unwrap() = Some(hook);
    let answer = in_time(reload_tenants(&state)).await;
    assert_eq!(refused(&answer), ["alpha", "beta"], "{answer}");
}

/// Where the files of many tenants are slow, the ones a reading has no time for are the first
/// of the next: a tenant whose files are fine is read within a few reloads, wherever its name
/// comes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_tenants_left_out_come_first_the_next_time() {
    use crate::tenancy::reads::{each, Total};
    let ms = std::time::Duration::from_millis;
    let f = Fixture::new(None);
    let (_, state) = f.server();
    state.reload_reads.set_limits(&[
        ("the files of tenant `", ms(100)),
        ("the files of every tenant", ms(250)),
    ]);
    let mut names = many(60);
    names.push("zeta".into());
    let mut tries = 0;
    loop {
        tries += 1;
        let read = move |name: &str| {
            if name != "zeta" {
                std::thread::sleep(ms(400));
            }
        };
        let total = Total::start(&state);
        let answers = in_time(each(&state, total, names.clone(), read, |_, ()| ())).await;
        assert_eq!(answers.len(), 61);
        if answers["zeta"].is_ok() {
            break;
        }
        assert!(tries < 8, "never read: {:?}", answers["zeta"]);
        // The slow reads end before the next reload.
        tokio::time::sleep(ms(600)).await;
    }
    assert!(tries > 1, "the first reading had time for all");
}

/// A tenant whose reading or whose check panics is in the answer as refused, with a reason of
/// its own, and keeps what it had: it is not left out as if it had loaded. The others load.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_whose_read_or_check_panics_is_refused() {
    let f = Fixture::new(None);
    let (_, state) = f.server();
    let gamma = f.root.join("tenants/gamma");
    std::fs::create_dir(&gamma).unwrap();
    std::fs::write(gamma.join("policies.cedar"), policy("gamma")).unwrap();
    std::fs::write(
        gamma.join(crate::tenancy::spec::TENANT_FILE),
        sections("gamma", "policies.cedar", false),
    )
    .unwrap();
    assert!(refused(&reload_tenants(&state).await).is_empty());
    for tenant in ["alpha", "beta", "gamma"] {
        rename(&f, tenant, &format!("{tenant} 2"));
    }
    let of_alpha: crate::tenancy::TestHook = Arc::new(|name: &str| {
        assert!(!name.contains("tenant `alpha`"), "the read of alpha fails");
    });
    *state.tenancy().unwrap().before_files_read.lock().unwrap() = Some(of_alpha);
    before_checks(&state, |name| {
        assert!(!name.contains("tenant `beta`"), "the check of beta fails");
    });
    let answer = in_time(reload_tenants(&state)).await;
    assert_eq!(refused(&answer), ["alpha", "beta"], "{answer}");
    for of in answer["changes"]["refused"].as_array().unwrap() {
        let why = of["reason"].as_str().unwrap();
        assert!(why.contains("the server stopped it"), "{why}");
    }
    let named = ["alpha", "beta", "gamma"].map(|t| display_name(&state, t));
    assert_eq!(named, [None, None, Some("gamma 2".to_owned())]);
}

/// A tenant whose read was cut off by the time of all, before its own limit was up, is the
/// first of the next reading, also when no other tenant was left waiting.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_that_was_cut_off_comes_first_the_next_time() {
    use crate::tenancy::reads::{each, Total, READS_AT_ONCE};
    let f = Fixture::new(None);
    let (_, state) = f.server();
    let short = std::time::Duration::from_millis(500);
    state
        .reload_reads
        .set_limit("the files of every tenant", short);
    let names = many(READS_AT_ONCE + 1);
    // Every read of a name in `hangs` waits until the end; the ones that begin are noted.
    let (release, held) = std::sync::mpsc::channel::<()>();
    let held = Arc::new(std::sync::Mutex::new(held));
    let reading = async |hangs: Vec<String>| {
        let began = Arc::new(std::sync::Mutex::new(std::collections::BTreeSet::new()));
        let (noted, held) = (Arc::clone(&began), Arc::clone(&held));
        let read = move |name: &str| {
            noted.lock().unwrap().insert(name.to_owned());
            if hangs.iter().any(|n| n == name) {
                let _ = held.lock().unwrap().recv();
            }
        };
        let total = Total::start(&state);
        let answers = in_time(each(&state, total, names.clone(), read, |_, ()| ())).await;
        let late = answers.into_iter().filter(|(_, a)| a.is_err());
        let late: Vec<String> = late.map(|(name, _)| name).collect();
        let began = began.lock().unwrap().clone();
        (began, late)
    };
    let cut = names[3].clone();
    let (began, late) = reading(vec![cut.clone()]).await;
    assert_eq!((began.len(), late), (names.len(), vec![cut]));
    // One name more than are read at once: the one before the first goes without.
    let (began, _) = reading(names.clone()).await;
    let without: Vec<&String> = names.iter().filter(|n| !began.contains(*n)).collect();
    assert_eq!(without, [&names[2]]);
    drop(release);
}

/// The reads that hang of one tenant's routes do not add up over the tenants reloads: after any
/// number of them there is room to build the state of another tenant, and the first one is
/// built once its files answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_whose_files_hang_takes_no_route_from_another_over_many_reloads() {
    let f = Fixture::new(None);
    let (_, state) = f.server();
    let release = hold_reads(&state, "routes of `alpha`", "routes of `alpha`");
    let short = std::time::Duration::from_millis(10);
    state.reload_reads.set_limit("routes of `alpha`", short);
    // More than all the reads for routes that may hang, one for each reload.
    for i in 0..=crate::reload_reads::MAX_UNENDED_TENANTS {
        rename(&f, "beta", &format!("beta {i}"));
        let answer = in_time(reload_tenants(&state)).await;
        assert!(refused(&answer).is_empty(), "{answer}");
        assert!(in_time(built(&state, "alpha")).await.is_none());
        let beta = in_time(built(&state, "beta")).await;
        assert!(beta.is_some(), "no route of beta after {i} reloads");
    }
    drop(release);
    in_time(state.reload_reads.all_ended()).await;
    state.reload_reads.set_limits(&[]);
    in_time(reload_tenants(&state)).await;
    assert!(in_time(built(&state, "alpha")).await.is_some());
}

/// Four reads for a tenant's routes that never end keep it from being built, although its files
/// can be read again and were by a tenants reload. The log line of the build that failed says why
/// and what ends it.
#[tokio::test]
async fn the_log_says_why_a_tenant_whose_reads_never_ended_is_not_built() {
    let f = Fixture::new(None);
    let (_, state) = f.server();
    let logged = crate::tenancy::routes::routes_tests::proxy_tests::Logged::default();
    let _log = tracing::subscriber::set_default(logged.subscriber());
    let release = hold_reads(&state, "routes of `alpha`", "routes of `alpha`");
    let short = std::time::Duration::from_millis(10);
    state.reload_reads.set_limit("routes of `alpha`", short);
    let most = crate::reload_reads::MAX_UNENDED_FOR_ROUTES;
    for _ in 0..most {
        in_time(reload_tenants(&state)).await;
        assert!(in_time(built(&state, "alpha")).await.is_none());
    }
    // From here on every new read would end at once.
    *state.tenancy().unwrap().before_files_read.lock().unwrap() = None;
    let cause = "until one ends or the server restarts";
    assert!(logged.lines(cause).is_empty());
    let answer = in_time(reload_tenants(&state)).await;
    assert!(refused(&answer).is_empty(), "{answer}");
    assert!(in_time(built(&state, "alpha")).await.is_none());
    let lines = logged.lines(cause);
    assert_eq!(lines.len(), 1, "{lines:?}");
    for part in ["tenant=alpha", "routes cannot be built", "4 earlier reads"] {
        assert!(lines[0].contains(part), "{lines:?}");
    }
    drop(release);
    in_time(state.reload_reads.all_ended()).await;
    state.reload_reads.set_limits(&[]);
    in_time(reload_tenants(&state)).await;
    assert!(in_time(built(&state, "alpha")).await.is_some());
}

/// A request to a tenant whose files hang is answered `404 tenant_unknown` within the limit of
/// a tenant's read, on every route, and so are the next ones; the other tenants are served
/// meanwhile, and the tenant again once its files answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_to_a_tenant_whose_files_hang_is_answered() {
    let f = Fixture::new(None);
    let (app, state) = f.server();
    let release = hold_reads(&state, "routes of `alpha`", "routes of `alpha`");
    let ask = |method: &'static str, path: &'static str| {
        let request = Request::builder().method(method).uri(path);
        let request = request.body(Body::empty()).unwrap();
        let app = app.clone();
        async move {
            let answer = in_time(app.oneshot(request)).await.unwrap();
            let status = answer.status();
            let body = axum::body::to_bytes(answer.into_body(), 1 << 20).await;
            let body: Value = serde_json::from_slice(&body.unwrap()).unwrap_or_default();
            (status, body["code"].clone())
        }
    };
    let gone = (StatusCode::NOT_FOUND, json!("tenant_unknown"));
    let routes = [
        ("GET", "/t/alpha/.well-known/jwks.json"),
        ("POST", "/t/alpha/access/v1/evaluation"),
        ("POST", "/t/alpha/token"),
        ("POST", "/t/alpha/introspect"),
        ("POST", "/t/alpha/mcp/github"),
    ];
    // All at once, so that some wait for the build another began.
    let asked = routes.map(|(method, path)| (tokio::spawn(ask(method, path)), path));
    for (answer, path) in asked {
        assert_eq!(answer.await.unwrap(), gone, "{path}");
    }
    let (status, _) = ask("GET", "/t/beta/.well-known/jwks.json").await;
    assert_eq!(status, StatusCode::OK);
    drop(release);
    in_time(state.reload_reads.all_ended()).await;
    // Built again after its wait, or at once after a tenants reload.
    let answer = in_time(reload_tenants(&state)).await;
    assert!(refused(&answer).is_empty(), "{answer}");
    let (status, _) = ask("GET", "/t/alpha/.well-known/jwks.json").await;
    assert_eq!(status, StatusCode::OK);
}

/// The limit of a build is of its reads: one that takes longer to build is built.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_build_that_takes_long_is_built() {
    let f = Fixture::new(None);
    let (_, state) = f.server();
    let limit = std::time::Duration::from_millis(300);
    state.reload_reads.set_limit("routes of `alpha`", limit);
    *state.tenants().build_hook.lock().unwrap() = Some(Arc::new(move |at: &str| {
        if at == "checked:alpha" {
            std::thread::sleep(limit * 2);
        }
    }));
    assert!(in_time(built(&state, "alpha")).await.is_some());
}

/// Builds begun by every check of `state`'s tenants so far.
fn builds(state: &AppState) -> usize {
    let checks = &state.tenancy().unwrap().policy_checks;
    checks.builds.load(std::sync::atomic::Ordering::Relaxed)
}

/// Forget what `state` knows of its tenants' policies: the next pass builds them all.
fn forget(state: &AppState) {
    state.tenancy().unwrap().policy_checks.keep_only(|_| false);
}

/// `v` without what differs between two servers on the same files: times and record ids.
fn without_times_and_ids(mut v: Value) -> Value {
    fn clean(v: &mut Value) {
        match v {
            Value::Object(m) => {
                m.retain(|k, _| !k.ends_with("_at") && k != "audit_id");
                m.values_mut().for_each(clean);
            }
            Value::Array(a) => a.iter_mut().for_each(clean),
            _ => {}
        }
    }
    clean(&mut v);
    v
}

/// Tenants whose files did not change are not built again, at a tenants reload, a guard reload
/// or a takeover: the first pass with a guard builds them, and the next one with the same
/// guard only what changed since. A refused tenant is built, and refused, each time.
#[tokio::test]
async fn a_tenant_that_did_not_change_is_not_built_again() {
    let f = Fixture::new(Some(GUARD));
    let (_, state) = f.server();
    assert_eq!(builds(&state), 2, "the start builds both");
    reload_tenants(&state).await;
    reload_guard(&state).await.unwrap();
    crate::takeover::reload_files(&state).await.unwrap();
    assert_eq!(builds(&state), 2);

    // One tenant changes: it alone is built.
    std::fs::write(
        f.policy_file("alpha"),
        format!("{}// changed\n", policy("alpha")),
    )
    .unwrap();
    reload_tenants(&state).await;
    assert_eq!(builds(&state), 3);

    // Another guard: every tenant once in the takeover's two passes, not twice.
    std::fs::write(f.guard_file(), format!("{GUARD}// changed\n")).unwrap();
    crate::takeover::reload_files(&state).await.unwrap();
    assert_eq!(builds(&state), 5);

    // Policies that do not build are built, and refused, at every reload.
    std::fs::write(f.policy_file("beta"), "this is not a policy").unwrap();
    for n in 1..=2 {
        let answer = reload_tenants(&state).await;
        assert_eq!(refused(&answer), ["beta"], "{answer}");
        assert_eq!(builds(&state), 5 + n);
    }

    // Nothing is known of a refused tenant, and none of one that is gone.
    assert_eq!(known(&state), ["alpha"]);
    std::fs::write(f.policy_file("beta"), policy("beta")).unwrap();
    reload_tenants(&state).await;
    assert_eq!(known(&state), ["alpha", "beta"]);
    std::fs::remove_dir_all(f.policy_file("beta").parent().unwrap()).unwrap();
    reload_tenants(&state).await;
    assert_eq!(known(&state), ["alpha"]);
    // Refused for a cause that is not its policies: forgotten too, at a tenants reload and at
    // the tenant's own policy reload.
    let file = f.tenant_file("alpha");
    let text = std::fs::read_to_string(&file).unwrap();
    let broken = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let now = Arc::clone(&broken);
    let refuse_urls = move |_: &str| {
        crate::tenancy::spec::REFUSE_URLS_ONCE
            .with(|r| r.set(now.load(std::sync::atomic::Ordering::SeqCst)));
    };
    *state.tenancy().unwrap().before_policy_load.lock().unwrap() = Some(Arc::new(refuse_urls));
    let changed = format!("{}// again\n", policy("alpha"));
    std::fs::write(f.policy_file("alpha"), changed).unwrap();
    reload_tenant(&state, "alpha").await.unwrap_err();
    assert!(known(&state).is_empty());
    broken.store(false, std::sync::atomic::Ordering::SeqCst);
    reload_tenant(&state, "alpha").await.unwrap();
    assert_eq!(known(&state), ["alpha"]);
    // A guard reload that finds other files does not look at the policies: what is known stays,
    // and it is not what the other files are.
    std::fs::write(f.policy_file("alpha"), policy("alpha")).unwrap();
    let answer = reload_guard(&state).await.unwrap();
    assert_eq!(answer["not_checked"][0]["tenant"], "alpha", "{answer}");
    assert_eq!(known(&state), ["alpha"]);
    let before = builds(&state);
    reload_tenants(&state).await;
    assert_eq!(builds(&state), before + 1);
    // A guard that does not fit the policies is a refusal of them.
    std::fs::write(&file, sections("alpha", "policies.cedar", false)).unwrap();
    reload_tenants(&state).await;
    assert_eq!(known(&state), ["alpha"]);
    std::fs::write(f.guard_file(), GUARD_NAMES_ACTION).unwrap();
    let answer = reload_guard(&state).await.unwrap();
    assert_eq!(answer["stopped"][0]["tenant"], "alpha", "{answer}");
    assert!(known(&state).is_empty());
    std::fs::write(f.guard_file(), GUARD).unwrap();
    reload_guard(&state).await.unwrap();
    assert_eq!(known(&state), ["alpha"]);
    // Files a guard reload cannot read at all, and any refusal of the tenant's own reload.
    std::fs::write(&file, "not a tenant file").unwrap();
    let answer = reload_guard(&state).await.unwrap();
    assert_eq!(answer["not_checked"][0]["tenant"], "alpha", "{answer}");
    assert!(known(&state).is_empty());
    std::fs::write(&file, &text).unwrap();
    reload_tenants(&state).await;
    assert_eq!(known(&state), ["alpha"]);
    std::fs::write(&file, format!("{text}# another file than the policies\n")).unwrap();
    reload_tenant(&state, "alpha").await.unwrap_err();
    assert!(known(&state).is_empty());
    std::fs::write(&file, &text).unwrap();
    reload_tenants(&state).await;
    assert_eq!(known(&state), ["alpha"]);
    // Its own reload has nothing to reload: refused before anything is read.
    let none = text.replace("policies_path = \"policies.cedar\"\n", "");
    std::fs::write(&file, none).unwrap();
    reload_tenants(&state).await;
    assert_eq!(known(&state), ["alpha"]);
    reload_tenant(&state, "alpha").await.unwrap_err();
    assert!(known(&state).is_empty());
    std::fs::write(&file, &text).unwrap();
    reload_tenants(&state).await;
    assert_eq!(known(&state), ["alpha"]);
    // Its own reload, whose client goes away before the answer.
    let cut = tokio::time::timeout(std::time::Duration::ZERO, reload_tenant(&state, "alpha")).await;
    assert!(cut.is_err(), "the reload is cut off");
    assert!(known(&state).is_empty());
    reload_tenants(&state).await;
    assert_eq!(known(&state), ["alpha"]);
    // A load that refuses the tenant, in a reload that is cut off after it.
    std::fs::write(&file, "not a tenant file").unwrap();
    let scan = state.tenancy().unwrap().scan(state.now(), None).unwrap();
    assert!(scan.tenants["alpha"].is_err());
    assert!(known(&state).is_empty());
    std::fs::write(&file, &text).unwrap();
    reload_tenants(&state).await;
    assert_eq!(known(&state), ["alpha"]);
    // The load refuses the file, or the reload refuses the tenant after its load.
    let operator = format!(
        "[[operators]]\nname = \"op\"\ntoken_sha256 = \"{}\"\nrole = \"admin\"\n",
        sha256_hex(&admin_token())
    );
    for more in ["[server]\n", &operator] {
        std::fs::write(&file, format!("{text}\n{more}")).unwrap();
        let answer = reload_tenants(&state).await;
        assert_eq!(refused(&answer), ["alpha"], "{answer}");
        assert!(known(&state).is_empty(), "{more}");
        std::fs::write(&file, &text).unwrap();
        reload_tenants(&state).await;
        assert_eq!(known(&state), ["alpha"]);
    }
}

/// What a pass knows of a tenant's policies never puts a file in force: a policy file changed
/// after the last tenants reload checked it is not built from, whether the tenant's state is
/// built at its first request or a guard reload checks the tenant again.
#[tokio::test]
async fn a_file_changed_after_its_check_is_not_put_in_force() {
    let f = Fixture::new(Some(GUARD));
    let (app, state) = f.server();
    reload_tenants(&state).await;
    assert_eq!(
        builds(&state),
        2,
        "the reload checked alpha without a build"
    );
    let open = "permit (principal, action, resource);";
    std::fs::write(f.policy_file("alpha"), open).unwrap();
    assert!(built(&state, "alpha").await.is_none());
    let answer = reload_guard(&state).await.unwrap();
    assert_eq!(answer["not_checked"][0]["tenant"], "alpha", "{answer}");
    assert!(built(&state, "alpha").await.is_none());

    // The files that were checked are served again (a reload has a failed build tried at once),
    // and the new ones once a reload checked them, which builds them.
    std::fs::write(f.policy_file("alpha"), policy("alpha")).unwrap();
    reload_tenants(&state).await;
    let alpha = tenant(&state, "alpha").await;
    let token = mint_root(&state, &alpha);
    assert!(!allows(&decide(&app, "alpha", &token, "delete_repo").await));
    std::fs::write(f.policy_file("alpha"), open).unwrap();
    let before = builds(&state);
    assert_eq!(refused(&reload_tenants(&state).await), [] as [&str; 0]);
    assert_eq!(builds(&state), before + 1);
    assert!(built(&state, "alpha").await.is_some());
}

/// A reload that nobody waits for any more (a takeover that ran out of time) still checks its
/// tenants. The next one builds none of them again: not while the first has them in hand, and
/// not after it.
#[tokio::test]
async fn a_reload_that_ran_out_of_time_leaves_its_checks_to_the_next() {
    let f = Fixture::new(Some(GUARD));
    let (_, state) = f.server();
    for name in ["alpha", "beta"] {
        std::fs::write(f.policy_file(name), format!("{}// changed\n", policy(name))).unwrap();
    }
    forget(&state);
    let checks = &state.tenancy().unwrap().policy_checks;
    let (go, gate) = std::sync::mpsc::channel::<()>();
    let gate = std::sync::Mutex::new(gate);
    // The first pass stays in its first build until the gate opens.
    checks.on_build.set(move |_| {
        let _ = gate
            .lock()
            .unwrap()
            .recv_timeout(std::time::Duration::from_secs(20));
    });
    let cut = tokio::time::timeout(std::time::Duration::ZERO, reload_tenants(&state)).await;
    assert!(cut.is_err(), "the reload is cut off");
    let begun = async {
        while builds(&state) == 2 {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    };
    in_time(begun).await;
    let open = async {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        drop(go);
    };
    let (answer, ()) = tokio::join!(reload_tenants(&state), open);
    assert_eq!(checks.names(), ["alpha", "beta"]);
    assert_eq!(builds(&state), 4);
    assert_eq!(answer["changes"]["changed"], json!(["alpha", "beta"]));
    reload_tenants(&state).await;
    assert_eq!(builds(&state), 4);
}

/// A tenant's own policy reload whose client goes away while the tenant loads: the load goes
/// on, its policies build, and it refuses the tenant for a revocation list that is out of date
/// since. Nothing is known of the policies then.
#[tokio::test]
async fn a_refusal_that_nobody_waits_for_is_forgotten_too() {
    use crate::tenancy::routes::routes_tests::{listener_with_client_certificates, SiteCa};
    let mut f = Fixture::new(Some(GUARD));
    listener_with_client_certificates(&mut f.config, &f.root);
    let ca = SiteCa::new("client", None);
    let file = f.tenant_file("alpha");
    std::fs::write(file.with_file_name("ca.pem"), &ca.pem).unwrap();
    std::fs::write(file.with_file_name("ca.crl"), ca.crl()).unwrap();
    let text = std::fs::read_to_string(&file).unwrap();
    let agent = "[[agents]]\nid = \"mtls\"\ntls_client_ca_pem_path = \"ca.pem\"\n\
                 tls_client_auth_san_dns = \"mtls.agents\"\ntls_client_crl_paths = [\"ca.crl\"]\n";
    std::fs::write(&file, format!("{text}{agent}")).unwrap();
    let mut state = AppState::from_config_with_tenancy_for_tests(&f.config).unwrap();
    let clock = attenuo_core::ManualClock::new();
    state.clock = clock.clone();
    let state = Arc::new(state);
    let tenancy = state.tenancy().unwrap();
    assert_eq!(tenancy.policy_checks.names(), ["alpha", "beta"]);
    let changed = format!("{}// changed\n", policy("alpha"));
    std::fs::write(f.policy_file("alpha"), changed).unwrap();
    // The list is for one day.
    clock.advance(std::time::Duration::from_secs(2 * 86_400));
    let before = builds(&state);
    let holders = Arc::strong_count(tenancy);
    let (go, gate) = std::sync::mpsc::channel::<()>();
    let gate = std::sync::Mutex::new(gate);
    tenancy.policy_checks.on_build.set(move |_| {
        let _ = gate
            .lock()
            .unwrap()
            .recv_timeout(std::time::Duration::from_secs(20));
    });
    let mut reload = Box::pin(reload_tenant(&state, "alpha"));
    while builds(&state) == before {
        let step = std::time::Duration::from_millis(5);
        assert!(tokio::time::timeout(step, &mut reload).await.is_err());
    }
    drop(reload);
    assert_eq!(tenancy.policy_checks.names(), ["beta"]);
    drop(go);
    // The load lets go of the tenants when it ends.
    let end = async {
        while Arc::strong_count(tenancy) > holders {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(20), end)
        .await
        .expect("the load ends");
    assert_eq!(builds(&state), before + 1, "its policies were built");
    assert_eq!(tenancy.policy_checks.names(), ["beta"]);
    let err = reload_tenant(&state, "alpha").await.unwrap_err();
    assert!(err.detail.contains("ca.crl"), "{}", err.detail);
}

/// The tenants whose policies `state` knows to build.
fn known(state: &AppState) -> Vec<String> {
    state.tenancy().unwrap().policy_checks.names()
}

/// Hold every build of `state`'s checks until the answer is dropped.
fn hold_builds(state: &AppState) -> std::sync::mpsc::Sender<()> {
    let (go, gate) = std::sync::mpsc::channel::<()>();
    let gate = std::sync::Mutex::new(gate);
    let checks = &state.tenancy().unwrap().policy_checks;
    checks.on_build.set(move |_| {
        let _ = gate
            .lock()
            .unwrap()
            .recv_timeout(std::time::Duration::from_secs(20));
    });
    go
}

/// Poll `reload` until `begun`, then drop it, as when its caller goes away.
async fn cut_off<T>(reload: impl std::future::Future<Output = T>, begun: impl Fn() -> bool) {
    let mut reload = Box::pin(reload);
    let until_begun = async {
        while !begun() {
            let step = std::time::Duration::from_millis(5);
            assert!(tokio::time::timeout(step, &mut reload).await.is_err());
        }
    };
    in_time(until_begun).await;
}

/// Wait until only `holders` hold the tenants, as before the work that a test started.
async fn work_ended(state: &AppState, holders: usize) {
    let end = async {
        while Arc::strong_count(state.tenancy().unwrap()) > holders {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    };
    in_time(end).await;
}

/// A read that is late says nothing about the policies: what is known of them stands, at a
/// tenants reload and at a guard reload, whether the tenant's own limit is up, that of all the
/// tenants, or the files are not read at all since earlier reads hang. It stands for the bytes
/// it was made from alone, so files that changed meanwhile are built once they are read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_read_leaves_what_is_known_of_the_policies() {
    for limited in ["the files of tenant `alpha`", "the files of every tenant"] {
        let f = Fixture::new(Some(GUARD));
        let (_, state) = f.server();
        assert_eq!((known(&state).len(), builds(&state)), (2, 2));
        let release = hold_reads(&state, "tenant `alpha`", limited);
        let mut reasons = Vec::new();
        for _ in 0..=crate::reload_reads::MAX_UNENDED_OF_TENANT {
            let answer = in_time(reload_tenants(&state)).await;
            assert_eq!(refused(&answer), ["alpha"], "{answer}");
            let why = &answer["changes"]["refused"][0]["reason"];
            reasons.push(why.as_str().unwrap().to_owned());
            assert_eq!(known(&state), ["alpha", "beta"], "{answer}");
        }
        assert!(reasons[0].contains("not done within"), "{reasons:?}");
        let last = reasons.last().unwrap();
        assert!(last.contains("earlier reads have not ended"), "{last}");
        let answer = in_time(reload_guard(&state)).await.unwrap();
        assert_eq!(answer["not_checked"][0]["tenant"], "alpha", "{answer}");
        assert_eq!(answer["stopped"], json!([]), "{answer}");
        assert_eq!(known(&state), ["alpha", "beta"]);

        let changed = format!("{}// changed\n", policy("beta"));
        std::fs::write(f.policy_file("beta"), changed).unwrap();
        drop(release);
        in_time(state.reload_reads.all_ended()).await;
        state.reload_reads.set_limits(&[]);
        assert_eq!(builds(&state), 2, "{limited}");
        let answer = in_time(reload_tenants(&state)).await;
        assert!(refused(&answer).is_empty(), "{answer}");
        assert_eq!(builds(&state), 3, "beta alone");

        // Another guard, and other files of a tenant that is late with them.
        std::fs::write(f.guard_file(), format!("{GUARD}// changed\n")).unwrap();
        let changed = format!("{}// changed\n", policy("alpha"));
        std::fs::write(f.policy_file("alpha"), changed).unwrap();
        let release = hold_reads(&state, "tenant `alpha`", limited);
        let answer = in_time(reload_guard(&state)).await.unwrap();
        assert_eq!(answer["not_checked"][0]["tenant"], "alpha", "{answer}");
        assert_eq!(known(&state), ["alpha", "beta"]);
        assert_eq!(builds(&state), 4, "beta with the new guard");
        drop(release);
        in_time(state.reload_reads.all_ended()).await;
        state.reload_reads.set_limits(&[]);
        in_time(reload_tenants(&state)).await;
        assert_eq!(builds(&state), 5, "{limited}");
        assert!(in_time(built(&state, "alpha")).await.is_some());
    }
}

/// A read that ends after its reload gave it up decides then: files that are refused leave
/// nothing known, although nobody waits for the read any more. A tenant's own policy reload
/// forgets for a late read at once, as for every answer of it but a success.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_read_that_refuses_in_the_end_is_forgotten() {
    let f = Fixture::new(Some(GUARD));
    let (_, state) = f.server();
    let text = std::fs::read_to_string(f.tenant_file("alpha")).unwrap();
    for by_guard in [false, true] {
        let release = hold_reads(&state, "tenant `alpha`", "the files of tenant `alpha`");
        if by_guard {
            let answer = in_time(reload_guard(&state)).await.unwrap();
            assert_eq!(answer["not_checked"][0]["tenant"], "alpha", "{answer}");
        } else {
            let answer = in_time(reload_tenants(&state)).await;
            assert_eq!(refused(&answer), ["alpha"], "{answer}");
        }
        assert_eq!(known(&state), ["alpha", "beta"]);
        std::fs::write(f.tenant_file("alpha"), "not a tenant file").unwrap();
        drop(release);
        in_time(state.reload_reads.all_ended()).await;
        assert_eq!(known(&state), ["beta"], "by a guard reload: {by_guard}");
        std::fs::write(f.tenant_file("alpha"), &text).unwrap();
        in_time(reload_tenants(&state)).await;
        assert_eq!(known(&state), ["alpha", "beta"]);
    }

    let release = hold_reads(&state, "tenant `alpha`", "the files of tenant `alpha`");
    let err = in_time(reload_tenant(&state, "alpha")).await.unwrap_err();
    assert_eq!(err.stable_code(), "tenant_files_not_read", "{}", err.detail);
    assert_eq!(known(&state), ["beta"]);
    drop(release);
    in_time(state.reload_reads.all_ended()).await;
    in_time(reload_tenants(&state)).await;
    assert_eq!(known(&state), ["alpha", "beta"]);

    // Its own reload, cut off in the read of all its files, which another reload overtakes.
    let (reading, (go, gate)) = (Arc::default(), std::sync::mpsc::channel::<()>());
    let begun: Arc<std::sync::atomic::AtomicBool> = Arc::clone(&reading);
    let gate = std::sync::Mutex::new(gate);
    let hold = move |_: &str| {
        begun.store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = gate.lock().unwrap().recv();
    };
    *state.tenancy().unwrap().before_policy_load.lock().unwrap() = Some(Arc::new(hold));
    cut_off(reload_tenant(&state, "alpha"), || {
        reading.load(std::sync::atomic::Ordering::SeqCst)
    })
    .await;
    assert_eq!(known(&state), ["beta"]);
    in_time(reload_tenants(&state)).await;
    assert_eq!(known(&state), ["alpha", "beta"]);
    std::fs::write(f.tenant_file("alpha"), format!("{text}# changed\n")).unwrap();
    drop(go);
    in_time(state.reload_reads.all_ended()).await;
    assert_eq!(known(&state), ["beta"]);
}

/// A tenant whose read or whose check panics is no late one: nothing is known of it after, at a
/// tenants reload and at a guard reload, which names it in `not_checked`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_is_known_of_a_tenant_whose_read_or_check_panics() {
    let f = Fixture::new(Some(GUARD));
    let (_, state) = f.server();
    for by_guard in [false, true] {
        assert_eq!(known(&state), ["alpha", "beta"]);
        let of_alpha: crate::tenancy::TestHook = Arc::new(|name: &str| {
            assert!(!name.contains("tenant `alpha`"), "the read of alpha fails");
        });
        *state.tenancy().unwrap().before_files_read.lock().unwrap() = Some(of_alpha);
        before_checks(&state, |name| {
            assert!(!name.contains("tenant `beta`"), "the check of beta fails");
        });
        if by_guard {
            let answer = in_time(reload_guard(&state)).await.unwrap();
            assert_eq!(answer["stopped"], json!([]), "{answer}");
            let named = answer["not_checked"].as_array().unwrap();
            assert_eq!(named.len(), 2, "{answer}");
        } else {
            let answer = in_time(reload_tenants(&state)).await;
            assert_eq!(refused(&answer), ["alpha", "beta"], "{answer}");
        }
        assert!(known(&state).is_empty(), "by a guard reload: {by_guard}");
        *state.tenancy().unwrap().before_files_read.lock().unwrap() = None;
        before_checks(&state, |_| ());
        in_time(reload_tenants(&state)).await;
    }
}

/// A reload that is cut off while it checks goes on to its end. A guard reload leaves its
/// builds to the next one, and a tenants reload that refuses a tenant after its policies built
/// forgets them, although nobody waits for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_that_is_cut_off_goes_on_and_forgets_what_it_refuses() {
    let f = Fixture::new(Some(GUARD));
    let (_, state) = f.server();
    let holders = Arc::strong_count(state.tenancy().unwrap());
    std::fs::write(f.guard_file(), format!("{GUARD}// changed\n")).unwrap();
    let go = hold_builds(&state);
    cut_off(reload_guard(&state), || builds(&state) > 2).await;
    drop(go);
    work_ended(&state, holders).await;
    assert_eq!((known(&state).len(), builds(&state)), (2, 4));
    in_time(reload_guard(&state)).await.unwrap();
    in_time(reload_tenants(&state)).await;
    assert_eq!(builds(&state), 4);

    // Another policy, and an agent that is there twice: that is found after the policies.
    let changed = format!("{}// changed\n", policy("alpha"));
    std::fs::write(f.policy_file("alpha"), changed).unwrap();
    let text = std::fs::read_to_string(f.tenant_file("alpha")).unwrap();
    let at = text.find("[[agents]]").unwrap();
    let end = text.find("[[upstreams]]").unwrap();
    std::fs::write(f.tenant_file("alpha"), format!("{text}{}", &text[at..end])).unwrap();
    let go = hold_builds(&state);
    cut_off(reload_tenants(&state), || builds(&state) > 4).await;
    drop(go);
    work_ended(&state, holders).await;
    assert_eq!(builds(&state), 5, "its policies were built");
    assert_eq!(known(&state), ["beta"]);
}

/// Policies are built outside of the limits of the reads: builds that take longer than the
/// files may take, one tenant's and all of them, make no tenant late.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_build_of_policies_is_in_no_read() {
    let f = Fixture::new(Some(GUARD));
    let (_, state) = f.server();
    let limit = std::time::Duration::from_millis(500);
    state.reload_reads.set_limit("the files of", limit);
    let checks = &state.tenancy().unwrap().policy_checks;
    checks.on_build.set(move |_| std::thread::sleep(limit * 2));
    forget(&state);
    let answer = in_time(reload_tenants(&state)).await;
    assert!(refused(&answer).is_empty(), "{answer}");
    forget(&state);
    let answer = in_time(reload_guard(&state)).await.unwrap();
    assert_eq!(answer["complete"], true, "{answer}");
    let changed = format!("{}// changed\n", policy("alpha"));
    std::fs::write(f.policy_file("alpha"), changed).unwrap();
    in_time(reload_tenant(&state, "alpha")).await.unwrap();
    assert_eq!(builds(&state), 2 + 2 + 2 + 1);
}

/// A takeover whose tenants reload ran out of time, with files that changed, is tried again:
/// its guard reload comes first and finds files that no tenants reload put in force, and its
/// tenants reload still builds nothing that the first try built. What changed between the
/// tries is built.
#[tokio::test]
async fn a_takeover_tried_again_goes_on_from_the_checks_of_the_first_try() {
    let digest = |state: &AppState, name: &str| {
        let entries = &state.tenants().others().entries;
        entries[name].spec.as_ref().unwrap().files.clone()
    };
    for (between, more) in [("nothing", 0), ("one byte of a file", 1), ("the guard", 2)] {
        let f = Fixture::new(Some(GUARD));
        let (_, state) = f.server();
        let before = digest(&state, "alpha");
        for name in ["alpha", "beta"] {
            let text = format!("{}// changed 1\n", policy(name));
            std::fs::write(f.policy_file(name), text).unwrap();
        }
        std::fs::write(f.guard_file(), format!("{GUARD}// changed\n")).unwrap();
        forget(&state);
        let answer = reload_guard(&state).await.unwrap();
        assert_eq!(
            answer["not_checked"].as_array().unwrap().len(),
            2,
            "{answer}"
        );
        let cut = tokio::time::timeout(std::time::Duration::ZERO, reload_tenants(&state)).await;
        assert!(cut.is_err(), "the reload is cut off");
        let checks = &state.tenancy().unwrap().policy_checks;
        let ended = async {
            while checks.names() != ["alpha", "beta"] {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        };
        in_time(ended).await;
        assert_eq!(digest(&state, "alpha"), before, "not in force");
        assert_eq!(builds(&state), 4);
        match between {
            "one byte of a file" => {
                let text = format!("{}// changed 2\n", policy("alpha"));
                std::fs::write(f.policy_file("alpha"), text).unwrap();
            }
            "the guard" => {
                std::fs::write(f.guard_file(), format!("{GUARD}// changes\n")).unwrap();
            }
            _ => {}
        }
        crate::takeover::reload_files(&state).await.unwrap();
        assert_eq!(builds(&state), 4 + more, "{between}");
        assert_ne!(digest(&state, "alpha"), before, "in force");
        for name in ["alpha", "beta"] {
            assert!(built(&state, name).await.is_some(), "{between}: {name}");
        }
    }
}

/// Two servers on the same files, one that builds every tenant's policies at every pass and
/// one that does not: after any sequence of changed, broken, removed and added tenants and
/// guards they answer the same, refuse the same tenants for the same reasons, write the same
/// records, hold the same files in force, and decide the same.
#[tokio::test]
async fn reuse_and_a_build_of_everything_end_in_the_same_state() {
    const NAMES: [&str; 4] = ["alpha", "beta", "delta", "gamma"];
    /// What the records of the platform's reloads say.
    fn said(state: &AppState) -> Vec<(String, String, String)> {
        records(state.tenants().default_tenant())
            .into_iter()
            .filter(|r| r.tool.starts_with("admin."))
            .map(|r| (r.tool, r.arguments_digest, format!("{:?}", r.decision)))
            .collect()
    }
    let (mut reused, mut everything) = (0, 0);
    let mut seen = std::collections::BTreeSet::new();
    for seed in 1..=4_u64 {
        let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let mut pick = |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            usize::try_from(x % n as u64).unwrap()
        };
        let f = Fixture::new(Some(GUARD));
        let (app_a, a) = f.server();
        let (app_b, b) = f.server();
        for step in 0..12 {
            for _ in 0..=pick(2) {
                let name = NAMES[pick(4)];
                let dir = f.policy_file(name).parent().unwrap().to_owned();
                match pick(9) {
                    0 => drop(std::fs::remove_dir_all(&dir)),
                    1 => std::fs::write(f.guard_file(), GUARD).unwrap(),
                    2 => std::fs::write(f.guard_file(), GUARD_NAMES_ACTION).unwrap(),
                    3 => drop(std::fs::write(f.tenant_file(name), "not a tenant file")),
                    kind => {
                        std::fs::create_dir_all(&dir).unwrap();
                        let text = match kind {
                            4 => "this is not a policy".to_owned(),
                            5 => format!("{}// {step}\n", policy(name)),
                            6 => "permit (principal, action, resource);".to_owned(),
                            _ => policy(name),
                        };
                        std::fs::write(f.policy_file(name), text).unwrap();
                        let mut file = sections(name, "policies.cedar", pick(3) > 0);
                        file.push_str(match pick(4) {
                            0 => "[policy.catalog.github.push]\nsensitive = true\n",
                            1 => "[policy.user_attributes]\nteam = \"string\"\n",
                            2 => "[policy.user_attributes]\nteam = \"no type\"\n",
                            _ => "",
                        });
                        std::fs::write(f.tenant_file(name), file).unwrap();
                    }
                }
            }
            // 0: a tenants reload, 1: a guard reload, 2: both, 3: a takeover's reload.
            let what = pick(4);
            let mut answers = Vec::new();
            for state in [&a, &b] {
                if Arc::ptr_eq(state, &b) {
                    forget(state);
                }
                let mut said = Vec::new();
                if what == 3 {
                    said.push(json!(crate::takeover::reload_files(state).await.is_ok()));
                }
                if what == 1 || what == 2 {
                    let answer = reload_guard(state).await.unwrap();
                    for list in ["stopped", "not_checked"] {
                        for s in answer[list].as_array().unwrap() {
                            seen.insert((list, s["tenant"].as_str().unwrap().to_owned()));
                        }
                    }
                    said.push(without_times_and_ids(answer));
                    if Arc::ptr_eq(state, &b) {
                        forget(state);
                    }
                }
                if what == 0 || what == 2 {
                    let answer = reload_tenants(state).await;
                    for name in refused(&answer) {
                        seen.insert(("refused", name));
                    }
                    said.push(without_times_and_ids(answer));
                }
                answers.push(said);
            }
            assert_eq!(answers[0], answers[1], "seed {seed}, step {step}");
            for name in NAMES {
                let mut decided = Vec::new();
                for (state, app) in [(&a, &app_a), (&b, &app_b)] {
                    let Some(t) = built(state, name).await else {
                        decided.push(None);
                        continue;
                    };
                    let token = mint_root(state, &t);
                    let mut all = Vec::new();
                    for tool in ["push", "read_file", "delete_repo"] {
                        let answer = decide(app, name, &token, tool).await;
                        all.push((
                            answer["decision"].clone(),
                            answer["context"]["policy_ids"].clone(),
                        ));
                    }
                    let spec = state.tenants().others().entries[name].spec.clone();
                    decided.push(Some((spec.unwrap().files.clone(), all)));
                }
                assert_eq!(decided[0], decided[1], "seed {seed}, step {step}, {name}");
                seen.insert(("served", decided[0].is_some().to_string()));
            }
        }
        assert_eq!(said(&a), said(&b), "seed {seed}");
        reused += builds(&a);
        everything += builds(&b);
    }
    // The sequences had what they are for.
    for what in ["refused", "stopped", "not_checked"] {
        assert!(seen.iter().any(|(w, _)| *w == what), "{what}: {seen:?}");
    }
    for served in ["true", "false"] {
        assert!(seen.contains(&("served", served.to_owned())), "{seen:?}");
    }
    assert!(
        reused * 2 < everything,
        "{reused} builds against {everything}"
    );
}

/// Put another policy file of `tenant` on disk, its text with `mark` in a comment.
fn change_policy(f: &Fixture, tenant: &str, mark: &str) {
    let text = format!("{}// {mark}\n", policy(tenant));
    std::fs::write(f.policy_file(tenant), text).unwrap();
}

/// A policy reload of `tenant` in a task of its own.
fn sent(state: &Arc<AppState>, tenant: &str) -> tokio::task::JoinHandle<Result<Value, ApiError>> {
    let (state, tenant) = (Arc::clone(state), tenant.to_owned());
    tokio::spawn(async move { reload_tenant(&state, &tenant).await })
}

/// Wait until `done`, for 20 seconds at most.
async fn reached(what: &str, done: impl Fn() -> bool) {
    let wait = async {
        while !done() {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(20), wait)
        .await
        .unwrap_or_else(|_| panic!("not reached in time: {what}"));
}

/// The digest of the files of `tenant` that are in force.
fn digest_in_force(state: &AppState, tenant: &str) -> String {
    let others = state.tenants().others();
    let spec = others.entries[tenant].spec.as_ref().unwrap();
    spec.shown(state.tenant_file_key().unwrap()).digest()
}

/// The policy reload of a tenant passes while the one of another tenant waits for a file that
/// does not answer. Such a one is refused at its limit, with what is in force unchanged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenants_policy_reload_does_not_wait_for_another_tenants() {
    let f = Fixture::new(None);
    let (_, state) = f.server();
    state.tenancy().unwrap().reload.make_room_for(2);
    let alpha = tenant(&state, "alpha").await;
    change_policy(&f, "alpha", "changed");
    change_policy(&f, "beta", "changed");
    // Alpha's read ends when the test lets it go and not before: the reads may take ten times
    // what beta gets below for its answer. So a beta that waits for alpha gets none, however fast
    // the machine is, and one that does not has a minute on a slow one.
    let release = hold_reads(&state, "tenant `alpha`", "no read");
    let of_alpha = crate::reload_reads::of_tenant("alpha");
    let of_beta = std::time::Duration::from_secs(60);
    let long = of_beta * 10;
    let limits = [("tenant `", long), ("every read of a policy reload", long)];
    state.reload_reads.set_limits(&limits);
    let waits = sent(&state, "alpha");
    reached("alpha reads", || state.reload_reads.unended(&of_alpha) == 1).await;

    let answer = tokio::time::timeout(of_beta, reload_tenant(&state, "beta")).await;
    let answer = answer.expect("beta waits for alpha").unwrap();
    assert!(!waits.is_finished(), "alpha's read did not wait");
    assert_eq!(answer["changed"], true, "{answer}");
    assert_eq!(answer["digest"], digest_in_force(&state, "beta").as_str());
    drop(release);
    let answer = in_time(waits).await.unwrap().unwrap();
    assert_eq!(answer["changed"], true, "{answer}");

    // A read of alpha's that never ends, with a limit it reaches.
    let alpha_before = tenant(&state, "alpha").await;
    let before = digest_in_force(&state, "alpha");
    let recorded = |t: &TenantState| records_of(t, crate::tenancy::policy_reload::TOOL);
    assert_eq!(recorded(&alpha).len(), 1);
    change_policy(&f, "alpha", "changed again");
    let release = hold_reads(&state, "tenant `alpha`", &of_alpha);
    let err = in_time(reload_tenant(&state, "alpha")).await.unwrap_err();
    assert_eq!(err.stable_code(), "tenant_files_not_read", "{}", err.detail);
    assert_eq!(digest_in_force(&state, "alpha"), before);
    assert!(Arc::ptr_eq(&alpha_before, &tenant(&state, "alpha").await));
    let decided = recorded(&alpha);
    let of = |d| decided.iter().filter(|r| r.decision == d).count();
    assert_eq!(decided.len(), 2);
    assert_eq!(of(attenuo_core::Decision::Allow), 1);
    assert_eq!(of(attenuo_core::Decision::Deny), 1);
    assert!(state.tenancy().unwrap().reload.is_free());
    drop(release);
    in_time(state.reload_reads.all_ended()).await;
}

/// Two policy reloads of one tenant run one after the other: the second reads nothing until the
/// first is done.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_policy_reloads_of_one_tenant_run_one_after_the_other() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let f = Fixture::new(None);
    let (_, state) = f.server();
    let (release, held) = std::sync::mpsc::channel::<()>();
    let held = std::sync::Mutex::new(held);
    let reads = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&reads);
    let hook: crate::tenancy::TestHook = Arc::new(move |_: &str| {
        if count.fetch_add(1, Ordering::SeqCst) == 0 {
            let _ = held.lock().unwrap().recv();
        }
    });
    let tenancy = state.tenancy().unwrap();
    *tenancy.before_files_read.lock().unwrap() = Some(hook);
    change_policy(&f, "alpha", "changed");
    let first = sent(&state, "alpha");
    reached("the first reads", || reads.load(Ordering::SeqCst) == 1).await;
    let second = sent(&state, "alpha");
    reached("the second waits", || tenancy.reload.users_of("alpha") == 2).await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(reads.load(Ordering::SeqCst), 1, "the second reads too");
    drop(release);
    let first = in_time(first).await.unwrap().unwrap();
    let second = in_time(second).await.unwrap().unwrap();
    assert_eq!(
        (&first["changed"], &second["changed"]),
        (&json!(true), &json!(false))
    );
    assert_eq!(first["digest"], second["digest"]);
}

/// A tenants reload waits for the policy reload under way, and a policy reload that comes while
/// it waits runs after it, also one of another tenant.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_policy_reload_gets_in_before_a_tenants_reload_that_waits() {
    let f = Fixture::new(None);
    let (_, state) = f.server();
    let tenancy = state.tenancy().unwrap();
    tenancy.reload.make_room_for(2);
    let steps = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let note = |what: &'static str| -> crate::tenancy::TestHook {
        let steps = Arc::clone(&steps);
        Arc::new(move |name: &str| steps.lock().unwrap().push(format!("{what} {name}")))
    };
    let (release, held) = std::sync::mpsc::channel::<()>();
    let held = std::sync::Mutex::new(held);
    let loads = note("load");
    *tenancy.before_policy_load.lock().unwrap() = Some(Arc::new(move |name: &str| {
        loads(name);
        if name == "alpha" {
            let _ = held.lock().unwrap().recv();
        }
    }));
    let reads = note("read");
    *tenancy.before_files_read.lock().unwrap() = Some(Arc::new(move |name: &str| {
        if name == crate::tenancy::reads::DIRECTORY {
            reads(name);
        }
    }));
    *tenancy.before_keyring_lock.lock().unwrap() = Some(note("swap"));
    change_policy(&f, "alpha", "changed");
    change_policy(&f, "beta", "changed");
    rename(&f, "beta", "Beta 2");

    let alpha = sent(&state, "alpha");
    reached("alpha loads", || !steps.lock().unwrap().is_empty()).await;
    let tenants = tokio::spawn({
        let state = Arc::clone(&state);
        async move { reload_tenants(&state).await }
    });
    reached("the tenants reload waits", || tenancy.reload.users() == 2).await;
    let beta = sent(&state, "beta");
    reached("beta waits", || tenancy.reload.users() == 3).await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(*steps.lock().unwrap(), ["load alpha"]);
    drop(release);
    let changed = in_time(alpha).await.unwrap().unwrap();
    assert_eq!(changed["changed"], true, "{changed}");
    let answer = in_time(tenants).await.unwrap();
    assert!(refused(&answer).is_empty(), "{answer}");
    // The files that the tenants reload put in force, its new name of beta among them: before
    // it this reload answers `tenant_files_changed`.
    let after = in_time(beta).await.unwrap().unwrap();
    assert_eq!(after["changed"], false, "{after}");
    let directory = format!("read {}", crate::tenancy::reads::DIRECTORY);
    let swap = format!("swap {}", crate::tenancy::admin::RELOAD_TOOL);
    assert_eq!(
        *steps.lock().unwrap(),
        ["load alpha", &directory, &swap, "load beta"]
    );
}

/// Two tenants put new policies in force at the same moment, many times: each time both changes
/// are in force and in the digests of what the node enforces, and each chain has its record.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_tenants_that_reload_at_the_same_moment_both_change() {
    const ROUNDS: usize = 40;
    let f = Fixture::new(None);
    let (_, state) = f.server();
    state.tenancy().unwrap().reload.make_room_for(2);
    // The one that comes first takes its time, so the other comes while it swaps.
    let slow = std::time::Duration::from_millis(20);
    *state.tenancy().unwrap().before_policy_swap.lock().unwrap() =
        Some(Arc::new(move |_: &str| std::thread::sleep(slow)));
    for round in 0..ROUNDS {
        for name in ["alpha", "beta"] {
            change_policy(&f, name, &format!("round {round}"));
        }
        // Both at the last step before their record at the same time.
        let together = Meeting::default();
        before_checks(&state, move |_| together.wait());
        let both = [sent(&state, "alpha"), sent(&state, "beta")];
        for (name, answer) in ["alpha", "beta"].into_iter().zip(both) {
            let answer = tokio::time::timeout(Meeting::ANSWER_LIMIT, answer).await;
            let answer = answer.expect("in time").unwrap().unwrap();
            assert_eq!(answer["changed"], true, "{name}, {round}: {answer}");
            assert_eq!(
                answer["digest"],
                digest_in_force(&state, name).as_str(),
                "{name}, {round}: its change is lost"
            );
            let enforced = crate::cluster_status::in_memory(&state);
            assert_eq!(
                enforced.0.get(&format!("tenant:{name}")).map(|d| json!(d)),
                Some(answer["digest"].clone()),
                "{name}, {round}"
            );
        }
    }
    for name in ["alpha", "beta"] {
        let t = tenant(&state, name).await;
        let recorded = records_of(&t, crate::tenancy::policy_reload::TOOL);
        assert_eq!(recorded.len(), ROUNDS, "{name}");
        assert!(recorded
            .iter()
            .all(|r| r.decision == attenuo_core::Decision::Allow));
    }
}

/// A policy reload does not wait for the lock of the shares, under which the files of other
/// tenants' notifiers and sinks are read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_policy_reload_does_not_wait_for_the_lock_of_the_shares() {
    let f = Fixture::new(None);
    let (_, state) = f.server();
    change_policy(&f, "alpha", "changed");
    let (release, held) = std::sync::mpsc::channel::<()>();
    let (taken, is_taken) = tokio::sync::oneshot::channel();
    let holder = std::thread::spawn({
        let state = Arc::clone(&state);
        move || {
            let _shares = state.shares_lock.lock().unwrap();
            taken.send(()).unwrap();
            let _ = held.recv();
        }
    });
    is_taken.await.unwrap();
    let answer = in_time(reload_tenant(&state, "alpha")).await.unwrap();
    assert_eq!(answer["changed"], true, "{answer}");
    drop(release);
    holder.join().unwrap();
}

/// Count the checks of the tenants' files that begin, and hold each until the sender is dropped.
fn hold_checks(
    state: &AppState,
) -> (
    Arc<std::sync::atomic::AtomicUsize>,
    std::sync::mpsc::Sender<()>,
) {
    let (release, held) = std::sync::mpsc::channel::<()>();
    let held = std::sync::Mutex::new(held);
    let checks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = Arc::clone(&checks);
    before_checks(state, move |_| {
        count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let _ = held.lock().unwrap().recv();
    });
    (checks, release)
}

/// While as many tenants' policy reloads as there are places check their policies, the one of
/// another tenant reads nothing and has no part of the lock: a tenants reload that comes after
/// it runs when those under way end, and before it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_policy_reload_waits_for_a_place_while_as_many_others_are_under_way() {
    use std::sync::atomic::Ordering;
    let places = crate::tenancy::policy_checks::at_once();
    let f = Fixture::new(None);
    let names: Vec<String> = (0..places).map(|i| format!("t{i}")).collect();
    names.iter().for_each(|name| f.add_tenant(name));
    let (_, state) = f.server();
    let tenancy = state.tenancy().unwrap();
    names.iter().for_each(|n| change_policy(&f, n, "changed"));
    change_policy(&f, "beta", "changed");
    rename(&f, "beta", "Beta 2");
    let (checks, release) = hold_checks(&state);
    let under_way: Vec<_> = names.iter().map(|n| sent(&state, n)).collect();
    reached("all check", || checks.load(Ordering::SeqCst) == places).await;

    let steps = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let reads = Arc::clone(&steps);
    let beta_reads = crate::reload_reads::of_tenant("beta");
    *tenancy.before_files_read.lock().unwrap() = Some(Arc::new(move |name: &str| {
        if name == crate::tenancy::reads::DIRECTORY || name == beta_reads {
            reads.lock().unwrap().push(name.to_owned());
        }
    }));
    let beta = sent(&state, "beta");
    reached("beta waits", || {
        tenancy.reload.asked_for_places() == places + 1
    })
    .await;
    let tenants = tokio::spawn({
        let state = Arc::clone(&state);
        async move { reload_tenants(&state).await }
    });
    reached("the tenants reload waits", || {
        tenancy.reload.users() > places
    })
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(
        tenancy.reload.users(),
        places + 1,
        "beta has a part of the lock"
    );
    assert_eq!(checks.load(Ordering::SeqCst), places);
    assert!(steps.lock().unwrap().is_empty());
    drop(release);
    for one in under_way {
        let answer = in_time(one).await.unwrap().unwrap();
        assert_eq!(answer["changed"], true, "{answer}");
    }
    let answer = in_time(tenants).await.unwrap();
    assert!(refused(&answer).is_empty(), "{answer}");
    // The tenants reload put its files in force: before it, its new name refuses this reload.
    let after = in_time(beta).await.unwrap().unwrap();
    assert_eq!(after["changed"], false, "{after}");
    assert_eq!(steps.lock().unwrap()[0], crate::tenancy::reads::DIRECTORY);
    assert_eq!(tenancy.reload.free_places(), places);
}

/// A policy reload whose request goes away while its policies are checked keeps its place until
/// that check ends, and the next one of its tenant waits for that end: a tenant that sends
/// reloads and drops them has one check under way. A tenants reload takes the lock without
/// waiting for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_policy_reload_that_is_dropped_keeps_its_place_until_its_check_ends() {
    use std::sync::atomic::Ordering;
    let f = Fixture::new(None);
    let (_, state) = f.server();
    let reload = &state.tenancy().unwrap().reload;
    let places = reload.free_places();
    let before = digest_in_force(&state, "alpha");
    change_policy(&f, "alpha", "changed");
    let (checks, release) = hold_checks(&state);
    for round in 0..5 {
        let one = sent(&state, "alpha");
        if round == 0 {
            reached("it checks", || checks.load(Ordering::SeqCst) == 1).await;
        } else {
            reached("it waits", || reload.users_of("alpha") == 2).await;
        }
        one.abort();
        assert!(one.await.unwrap_err().is_cancelled());
        assert!(reload.is_free(), "a tenants reload waits for the check");
        assert_eq!(reload.free_places(), places - 1, "round {round}");
        assert_eq!(reload.users_of("alpha"), 1);
    }
    assert_eq!(checks.load(Ordering::SeqCst), 1);
    drop(release);
    reached("the check ends", || reload.free_places() == places).await;
    assert_eq!(digest_in_force(&state, "alpha"), before);
    let answer = in_time(reload_tenant(&state, "alpha")).await.unwrap();
    assert_eq!(answer["changed"], true, "{answer}");
}

/// A read that goes on when its reload is over, since it was late or its request went away, has
/// no place: it may never end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_read_left_behind_keeps_no_place() {
    let f = Fixture::new(None);
    let (_, state) = f.server();
    let reload = &state.tenancy().unwrap().reload;
    let places = reload.free_places();
    let of_alpha = crate::reload_reads::of_tenant("alpha");
    let release = hold_reads(&state, "tenant `alpha`", &of_alpha);
    let err = in_time(reload_tenant(&state, "alpha")).await.unwrap_err();
    assert_eq!(err.stable_code(), "tenant_files_not_read", "{}", err.detail);
    assert_eq!(state.reload_reads.unended(&of_alpha), 1);
    assert_eq!(
        (reload.free_places(), reload.users_of("alpha")),
        (places, 0)
    );

    let minute = std::time::Duration::from_secs(60);
    state.reload_reads.set_limit(&of_alpha, minute);
    let one = sent(&state, "alpha");
    reached("it reads", || state.reload_reads.unended(&of_alpha) == 2).await;
    one.abort();
    assert!(one.await.unwrap_err().is_cancelled());
    assert_eq!(state.reload_reads.unended(&of_alpha), 2);
    assert_eq!(
        (reload.free_places(), reload.users_of("alpha")),
        (places, 0)
    );
    drop(release);
    in_time(state.reload_reads.all_ended()).await;
}
