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
use crate::tenant::{TenantCtx, TenantState};

const PUBLIC: &str = "https://attenuo.example";

/// The guard most tests use: `push` is never allowed, and `delete_repo` (which every tenant
/// puts behind an approval) neither.
const GUARD: &str = "@id(\"no-push\")\n\
     forbid (principal, action, resource) when { resource.name == \"push\" };\n\
     @id(\"no-delete\")\n\
     forbid (principal, action, resource) when { resource.name == \"delete_repo\" };\n";

/// A guard that names an action: it validates only against a tenant whose catalog declares
/// `github/delete_repo`.
const GUARD_NAMES_ACTION: &str =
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

fn sha256_hex(s: &str) -> String {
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
        "[policy]\npolicies_path = \"{policy_path}\"\nunknown_tools = \"allow\"\n{catalog}\
         [[agents]]\nid = \"coder\"\nsecret_sha256 = \"{}\"\n\
         [[upstreams]]\nname = \"github\"\nurl = \"https://mcp.example.com/github\"\n",
        sha256_hex(&format!("{tenant}-coder-pass")),
    )
}

/// The `[admin] token` of the fixture, made at run time.
fn admin_token() -> String {
    format!("guard-admin-{}", "0123456789".repeat(4))
}

struct Fixture {
    _tmp: tempfile::TempDir,
    config: Config,
    root: std::path::PathBuf,
}

impl Fixture {
    /// The default tenant and the tenants `alpha` and `beta`, each with its own permit;
    /// `delete_repo` declared everywhere but in beta's catalog. With `guard`, it is
    /// `[tenancy] guard_policies`.
    fn new(guard: Option<&str>) -> Self {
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
             [admin]\ntoken = \"{}\"\n{}",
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

    fn server(&self) -> (axum::Router, Arc<AppState>) {
        let state = Arc::new(AppState::from_config_with_tenancy_for_tests(&self.config).unwrap());
        let mut plain = self.config.clone();
        plain.tenancy = None;
        let app = crate::router(Arc::clone(&state), plain.upstreams.clone(), &plain);
        (app, state)
    }

    fn guard_file(&self) -> std::path::PathBuf {
        self.root.join("guard.cedar")
    }

    fn policy_file(&self, tenant: &str) -> std::path::PathBuf {
        if tenant == "default" {
            return self.root.join("default.cedar");
        }
        self.root
            .join("tenants")
            .join(tenant)
            .join("policies.cedar")
    }

    fn tenant_file(&self, tenant: &str) -> std::path::PathBuf {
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
}

/// The state of a tenant's routes, as its first request builds it; `None` when it has none.
async fn built(state: &Arc<AppState>, name: &str) -> Option<Arc<TenantState>> {
    if name == "default" {
        return Some(Arc::clone(state.tenants().default_tenant()));
    }
    let id = attenuo_core::TenantId::parse(name).unwrap();
    crate::tenancy::routes::resolve(state, &id).await
}

async fn tenant(state: &Arc<AppState>, name: &str) -> Arc<TenantState> {
    built(state, name)
        .await
        .unwrap_or_else(|| panic!("`{name}` has routes"))
}

/// A root token of `t` for `alice` (every tool of `github`), registered as
/// `POST /admin/root-token` registers one.
fn mint_root(state: &AppState, t: &TenantState) -> String {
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
        .digest
        .clone();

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
    let args = json!({
        "tenant": "alpha",
        "path": "policies.cedar",
        "sha256": sha256_hex(&forbid_read("alpha")),
        "digest": spec.digest,
        "previous_digest": first_digest,
        "changed": true,
        "policy_ids": ["ask", "no-read", "own"],
    });
    assert_ne!(spec.digest, first_digest);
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
        // `build_engine` itself and the start's first build of the default engine, both
        // without tenancy: with tenancy on, `AppState::install_tenancy` builds it again with
        // the tenancy bounds before the state serves.
        (("state.rs".to_owned(), "build_engine("), 2),
        // `build_engine` (tenancy off), and `PolicyBounds::of_default` without tenancy.
        (("state.rs".to_owned(), "PolicyBounds by Default"), 2),
        // `build_engine_for` itself, `build_engine` (tenancy off) and `install_tenancy` (the
        // default tenant's engine with the guard loaded at start).
        (("state.rs".to_owned(), "build_engine_for("), 3),
        // A tenant's build: `PolicyBounds::tenancy` with the registry's guard.
        (("tenancy/runtime.rs".to_owned(), "build_engine_for("), 1),
        // A tenant's policy reload: the guard in force (counted above).
        (
            ("tenancy/policy_reload.rs".to_owned(), "build_engine_for("),
            1,
        ),
        // The two checks that build an engine and drop it: a tenant's load, with the guard in
        // force, and `check_tenant`, with the guard about to be put in force.
        (("tenancy/spec.rs".to_owned(), "PolicyInputs::read("), 1),
        (("tenancy/guard.rs".to_owned(), "PolicyInputs::read("), 1),
        // `build_engine_for` itself.
        (("state.rs".to_owned(), "PolicyInputs::read("), 1),
        // The default tenant's policy reload: it compiles from the engine in force, which
        // keeps its guard and its reservation.
        (("routes/admin.rs".to_owned(), "with_policies_reloaded("), 1),
        // The struct, its impl, `prepare` (the guard loaded at start), and `PolicyInputs::key`,
        // which takes one apart.
        (("state.rs".to_owned(), "PolicyBounds {"), 4),
        // A tenant's load: the guard of the load's context (the guard in force).
        (("tenancy/spec.rs".to_owned(), "PolicyBounds {"), 1),
        // A tenant's policy reload: the guard in force.
        (("tenancy/policy_reload.rs".to_owned(), "PolicyBounds {"), 1),
        // `check_tenant`: the guard about to be put in force.
        (("tenancy/guard.rs".to_owned(), "PolicyBounds {"), 1),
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
    // When a read does block (the rule broken), open and close the FIFO's other end so the
    // blocked thread ends and the test fails instead of hanging.
    let unblock = |fifo: &std::path::Path| {
        use std::os::unix::fs::OpenOptionsExt as _;
        let _ = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(rustix::fs::OFlags::NONBLOCK.bits().cast_signed())
            .open(fifo);
    };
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
    let default = tenant(&state, "default").await;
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
        let check = crate::routes::policies::check_policies(TenantCtx::of(Arc::clone(&default)))
            .await
            .unwrap()
            .0;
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
    let check = crate::routes::policies::check_policies(TenantCtx::of(Arc::clone(&default)))
        .await
        .unwrap()
        .0;
    assert_eq!(check["ok"], false, "{check}");
    // A clean file is clean.
    std::fs::write(f.policy_file("default"), policy("default")).unwrap();
    let check = crate::routes::policies::check_policies(TenantCtx::of(default))
        .await
        .unwrap()
        .0;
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
        "max_bytes: Some(tenancy.caps().max_policy_bytes)",
        "guard: guard.guard.clone()",
        "reserve_platform_ids: true",
        "build_engine_for(config, crate::tenant::DEFAULT_TENANT, &bounds)",
    ] {
        assert!(prepare.contains(step), "prepare: {step}");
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
    assert!(tests
        .ends_with("Self::start(&config,clock,storage,TenancyStart::Accepted(resolver),true,)"));
    // And the guard's load at start is not test-only either.
    let guard = include_str!("guard.rs");
    let at = guard.find("pub(crate) fn load_at_start(").unwrap();
    let attrs = &guard[guard[..at].rfind("\n\n").unwrap()..at];
    assert!(!attrs.contains("cfg"), "{attrs}");
}

/// Only the tests' own constructors accept `[tenancy] enabled = true`, and only the start that
/// tests hold a server without tenancy against runs without the store's tenancy rules (it is in
/// no build but the library's own tests): every other start is the shipped one.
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
        (
            "Accepted",
            vec![
                "from_config_accepting_tenancy_for_tests",
                "on_enabled_store_for_tests",
            ],
        ),
        (
            "Shipped",
            vec![
                "from_config_accepting_scim_for_tests",
                "from_config_on_postgres_accepting_scim_for_tests",
                "from_config_with",
                "from_config_with_clock",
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

/// Only the tests' own constructors pass `true` for `accept_scim`: every start that a config
/// reaches, on SQLite and on Postgres, refuses `[admin_ui.scim]`. Each call of
/// `AppState::start` writes `true` or `false` out, so this list holds all of them.
#[test]
fn only_the_tests_constructors_accept_the_scim_section() {
    let src = include_str!("../state.rs");
    let code = &src[..src.find("\n#[cfg(test)]\nmod ").unwrap()];
    let code: String = code
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .flat_map(|line| [line, "\n"])
        .collect();
    let mut starts = std::collections::BTreeMap::<&str, Vec<&str>>::new();
    assert!(!code.contains("AppState::start"));
    for (at, call) in code.match_indices("Self::start") {
        let call = [call, "("].concat();
        assert!(code[at..].starts_with(&call), "a start that is not called");
        let name = code[..at].rsplit_once("fn ").unwrap().1;
        let name = name.split(['(', '<']).next().unwrap();
        let mut open = 1;
        let args = &code[at + call.len()..];
        let end = args
            .find(|c: char| {
                open += i32::from(c == '(') - i32::from(c == ')');
                open == 0
            })
            .unwrap();
        let accepts = args[..end].trim_end().trim_end_matches(',');
        starts
            .entry(accepts.rsplit([',', '\n']).next().unwrap().trim())
            .or_default()
            .push(name);
    }
    let tests_only = vec![
        "from_config_accepting_scim_for_tests",
        "from_config_on_postgres_accepting_scim_for_tests",
        "on_enabled_store_for_tests",
    ];
    let real = vec![
        "from_config_on_configured_store",
        "from_config_on_configured_postgres",
        "from_config_with",
    ];
    assert_eq!(
        starts,
        [("true", tests_only.clone()), ("false", real)]
            .into_iter()
            .collect()
    );
    // And those that accept it are in no build that a server is released from.
    for name in tests_only {
        let at = code.find(&format!("fn {name}(")).unwrap();
        let attrs = &code[code[..at].rfind("}\n").unwrap()..at];
        assert!(
            attrs.contains("#[cfg(test)]")
                || attrs.contains("#[cfg(all(test, ")
                || attrs.contains("#[cfg(any(test, feature = \"testing\"))]"),
            "{name}: {attrs}"
        );
    }
}

/// A real start with `[tenancy] guard_policies` has the guard in force and denies what it
/// forbids, on the default tenant and on every tenant. The state comes from the start path of
/// `AppState::from_config` (`AppState::from_config_accepting_tenancy_for_tests` skips only the
/// refusal of `enabled = true`), not from a state built without tenancy first; the shipped
/// path still refuses the same config.
#[tokio::test]
async fn a_real_start_with_a_guard_file_has_the_guard_in_force() {
    let f = Fixture::new(Some(GUARD));
    let refused = AppState::from_config(&f.config).err().expect("refused");
    assert!(
        format!("{refused:#}").contains("[tenancy] enabled = true is not accepted yet"),
        "{refused:#}"
    );
    let state = Arc::new(seam_start(&f.root, &f.config).unwrap());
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
    let state = seam_start(&f.root, &f.config).unwrap();
    assert!(state.tenants().guard().is_none());
}

/// A start through the tests' seam on a SQLite store of the fixture's own, enabled for tenancy
/// by the command before the first start (a start with tenancy on refuses a store that is not).
fn seam_start(root: &std::path::Path, config: &Config) -> anyhow::Result<crate::state::AppState> {
    let mut config = config.clone();
    let dir = root.join("store");
    if dir.exists() {
        config.audit.sqlite_path = dir.join("audit.db").to_string_lossy().into_owned();
    } else {
        std::fs::create_dir(&dir).unwrap();
        crate::tenancy::platform::platform_tests::pending_sqlite_for_tests(&mut config, &dir);
    }
    crate::state::AppState::from_config_accepting_tenancy_for_tests(&config)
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
    let known = |state: &AppState| state.tenancy().unwrap().policy_checks.names();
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
    assert_eq!(answer["stopped"][0]["tenant"], "alpha", "{answer}");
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
    assert_eq!(answer["stopped"][0]["tenant"], "alpha", "{answer}");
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
    assert_eq!(answer["stopped"][0]["tenant"], "alpha", "{answer}");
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
    while builds(&state) == 2 {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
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
/// on, its policies build, and it refuses the tenant for a file that changed meanwhile. Nothing
/// is known of the policies then.
#[tokio::test]
async fn a_refusal_that_nobody_waits_for_is_forgotten_too() {
    let f = Fixture::new(Some(GUARD));
    let (_, state) = f.server();
    let tenancy = state.tenancy().unwrap();
    let changed = format!("{}// changed\n", policy("alpha"));
    std::fs::write(f.policy_file("alpha"), changed).unwrap();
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
    std::fs::write(f.policy_file("alpha"), "// changed again\n").unwrap();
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
}

/// A takeover whose tenants reload ran out of time, with files that changed, is tried again:
/// its guard reload comes first and finds files that no tenants reload put in force, and its
/// tenants reload still builds nothing that the first try built. What changed between the
/// tries is built.
#[tokio::test]
async fn a_takeover_tried_again_goes_on_from_the_checks_of_the_first_try() {
    let digest = |state: &AppState, name: &str| {
        let entries = &state.tenants().others().entries;
        entries[name].spec.as_ref().unwrap().digest.clone()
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
        assert_eq!(answer["stopped"].as_array().unwrap().len(), 2, "{answer}");
        let cut = tokio::time::timeout(std::time::Duration::ZERO, reload_tenants(&state)).await;
        assert!(cut.is_err(), "the reload is cut off");
        let checks = &state.tenancy().unwrap().policy_checks;
        while checks.names() != ["alpha", "beta"] {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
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
                    for s in answer["stopped"].as_array().unwrap() {
                        seen.insert(("stopped", s["tenant"].as_str().unwrap().to_owned()));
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
                    decided.push(Some((spec.unwrap().digest.clone(), all)));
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
    for what in ["refused", "stopped"] {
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
