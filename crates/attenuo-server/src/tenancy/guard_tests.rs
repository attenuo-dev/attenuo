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
    crate::tenancy::guard::reload_guard(State(state.clone()), Extension(AdminIdentity::legacy()))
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
        assert!(allows(&decide(&app, name, &token, "push").await), "{name}");
        let ask = decide(&app, name, &token, "delete_repo").await;
        assert!(ask["context"]["approval_id"].is_string(), "{name}: {ask}");
    }

    let f = Fixture::new(Some(GUARD));
    let (app, state) = f.server();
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

/// A guard reload refuses a `permit`, an `@obligation`, a template, a file above
/// `max_policy_bytes`, a file that does not parse and a guard that does not validate against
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
    let cases: [(&str, String, &str); 6] = [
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
        let denied = records_of(&default, crate::tenancy::guard::RELOAD_TOOL);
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
    let allowed = records_of(&default, crate::tenancy::guard::RELOAD_TOOL);
    let last = allowed.last().unwrap();
    assert_eq!(last.decision, attenuo_core::Decision::Allow);
    assert_eq!(answer["audit_id"], json!(last.id));
    let args = json!({
        "path": f.guard_file(),
        "sha256": sha256_hex(text),
        "policy_ids": ["platform:no-read"],
        "stopped": [],
    });
    assert_eq!(
        last.arguments_digest,
        args_digest(crate::tenancy::guard::RELOAD_TOOL, args),
        "the record commits to the file's digest and the guard's ids"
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
/// that does not parse, a set that names a `platform:` id (in any case, as a template too),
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
    let cases: [(&str, String, &str); 5] = [
        ("not cedar", "permit (".to_owned(), "policy_invalid"),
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
/// `max_policy_bytes` is refused before it is parsed, and a `platform:` id is refused; the
/// engine in force stays.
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
    }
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

/// Both reloads are platform admin routes on the main listener, mounted with tenancy on: the
/// guard reload at `POST /admin/guard/reload`, a tenant's policy reload at
/// `POST /admin/tenants/{tenant}/policies/reload`. No tenant admin route is mounted for it
/// (`/t/{tenant}/admin/...` is plan PR 10's): such a path is the tenant's catch-all.
#[tokio::test]
async fn the_reloads_are_platform_admin_routes() {
    let f = Fixture::new(Some(GUARD));
    let (app, state) = f.server();
    let token = admin_token();
    let (status, body) = post(&app, "/admin/guard/reload", &token, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["policy_ids"],
        json!(["platform:no-delete", "platform:no-push"])
    );
    let (status, body) = post(
        &app,
        "/admin/tenants/alpha/policies/reload",
        &token,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["tenant"], "alpha");
    assert_eq!(body["changed"], false);
    let (status, body) = post(
        &app,
        "/admin/tenants/nobody/policies/reload",
        &token,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["code"], "tenant_unknown");
    // A tenant's own token reaches no reload at a tenant path.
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
    let (status, _) = post(&app, "/t/alpha/admin/policies/reload", &token, json!({})).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// A takeover re-reads the guard from this node's disk, before the tenants: a node that takes
/// over enforces the guard file it holds now. (A failed takeover puts the guard back with the
/// other sets, `InForce::restore`; a single node never puts back, so that runs on a cluster
/// only.)
#[tokio::test]
async fn a_takeover_reads_the_guard_again() {
    let f = Fixture::new(Some(GUARD));
    let (app, state) = f.server();
    let text = "@id(\"no-read\")\nforbid (principal, action, resource) when { resource.name == \"read_file\" };\n";
    std::fs::write(f.guard_file(), text).unwrap();
    crate::takeover::reload_files(&state).await.unwrap();
    let after = state.tenants().guard_in_force();
    assert_eq!(after.sha256.as_deref(), Some(sha256_hex(text).as_str()));
    let alpha = tenant(&state, "alpha").await;
    let token = mint_root(&state, &alpha);
    let answer = decide(&app, "alpha", &token, "read_file").await;
    assert_eq!(answer["context"]["policy_ids"], json!(["platform:no-read"]));
}
