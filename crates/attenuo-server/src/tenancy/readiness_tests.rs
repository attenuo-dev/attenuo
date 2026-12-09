//! A tenant's readiness (`GET /t/{tenant}/admin/readyz`, and `ready` in `GET /admin/tenants`):
//! each tenant's answer is its own parts, never another tenant's, and is unknown to another
//! tenant's operators. Every secret is made at run time.

use super::*;

/// The bearer of `tenant`'s operator of `role`.
fn op_token(tenant: &str, role: &str) -> String {
    format!("{tenant}-{role}-op-pass")
}

/// Give `tenant`'s file an operator of each role.
fn tenant_operators(f: &Fixture, tenant: &str) {
    for role in ["viewer", "operator", "admin"] {
        f.edit_tenant(tenant, |t| {
            format!(
                "{t}[[operators]]\nname = \"{tenant}-{role}\"\ntoken_sha256 = \"{}\"\n\
                 role = \"{role}\"\n",
                crate::operators::token_sha256_hex(&op_token(tenant, role))
            )
        });
    }
}

/// The bearer of the platform's operator of `role`.
fn platform_token(role: &str) -> String {
    format!("platform-{role}-op-pass")
}

/// Give the platform an operator of each role.
fn platform_operators(f: &mut Fixture) {
    for (role, r) in [
        ("viewer", crate::operators::AdminRole::Viewer),
        ("admin", crate::operators::AdminRole::Admin),
    ] {
        f.config.admin.operators.push(crate::config::AdminOperator {
            name: format!("platform-{role}"),
            token_sha256: crate::operators::token_sha256_hex(&platform_token(role)),
            role: r,
            expires_at: None,
            scope: Some("platform".into()),
            tenant: None,
        });
    }
}

async fn get(app: &axum::Router, path: &str, token: &str) -> Answer {
    send(app, "GET", path, &[("authorization", &bearer(token))], None).await
}

/// The whole answer to `GET path` with `token`: status, headers and body.
async fn whole(
    app: &axum::Router,
    path: &str,
    token: &str,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let req = Request::builder()
        .uri(path)
        .header("authorization", bearer(token))
        .body(Body::empty())
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let (status, headers) = (res.status(), res.headers().clone());
    let body = axum::body::to_bytes(res.into_body(), 1 << 20)
        .await
        .unwrap()
        .to_vec();
    (status, headers, body)
}

/// Alpha with an approval notifier that could not start (held) and an export sink, beta with
/// neither, both with operators of every role; and the platform's operators.
async fn setup() -> (Fixture, axum::Router, Arc<AppState>, Arc<Hook>) {
    let hook = Hook::new().await;
    let mut f = fixture();
    tenant_notify(&f, "alpha", Some(&hook.url), None);
    tenant_export(&f, "alpha", &hook.url);
    tenant_operators(&f, "alpha");
    tenant_operators(&f, "beta");
    platform_operators(&mut f);
    crate::tenancy::workers::FAIL_NOTIFIER_STARTS.with(|n| n.set(1));
    let (app, state) = f.server();
    (f, app, state, hook)
}

/// Each tenant's readiness is its own parts, under its own path: alpha's held notifier makes
/// alpha `degraded` (still `200`), and beta, with no notifier or sink, `ready`. The body
/// names no tenant. `/readyz` stays as it was: one tenant's part never makes the node
/// unready, and its body names no tenant either. `GET /admin/tenants` shows each served
/// tenant's readiness, the tenant held with no keys `not_ready`, and none for a disabled one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_tenants_readyz_is_its_own_parts() {
    let (_f, app, state, _hook) = setup().await;
    let a = get(&app, "/t/alpha/admin/readyz", &op_token("alpha", "viewer")).await;
    assert_eq!(a.status, StatusCode::OK, "{:?}", a.json());
    assert_eq!(
        a.json(),
        json!({
            "status": "degraded",
            "checks": {
                "keys": "ok",
                "chain": "ok",
                "approval_notifier": "held",
                "lease_notifier": "off",
                "export": "ok",
                "checkpoint_lane": "off",
            },
        })
    );
    let b = get(&app, "/t/beta/admin/readyz", &op_token("beta", "viewer")).await;
    assert_eq!(b.status, StatusCode::OK, "{:?}", b.json());
    assert_eq!(
        b.json(),
        json!({
            "status": "ready",
            "checks": {
                "keys": "ok",
                "chain": "ok",
                "approval_notifier": "off",
                "lease_notifier": "off",
                "export": "off",
                "checkpoint_lane": "off",
            },
        })
    );
    for answer in [&a, &b] {
        let text = String::from_utf8_lossy(&answer.bytes);
        assert!(!text.contains("alpha") && !text.contains("beta"), "{text}");
    }
    let node = send(&app, "GET", "/readyz", &[], None).await;
    assert_eq!(node.status, StatusCode::OK, "{:?}", node.json());
    let text = String::from_utf8_lossy(&node.bytes);
    assert!(!text.contains("alpha") && !text.contains("held"), "{text}");

    let list = get(&app, "/admin/tenants", &platform_token("admin")).await;
    assert_eq!(list.status, StatusCode::OK);
    let ready = |name: &str| {
        list.json()["tenants"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == name)
            .unwrap_or_else(|| panic!("{name} listed"))["ready"]
            .clone()
    };
    assert_eq!(ready("alpha"), a.json());
    assert_eq!(ready("beta"), b.json());
    assert_eq!(ready("nokey")["status"], "not_ready");
    assert_eq!(ready("nokey")["checks"]["keys"], "nokey");
    assert_eq!(ready("nokey")["checks"]["chain"], "nokey");
    assert_eq!(ready("off"), Value::Null);
    // A tenant whose chain's head cannot be read is `not_ready`, and its route answers `503`
    // (`200` once the head reads). A tenant with no keys has no routes: its route is unknown.
    let alpha = crate::tenancy::readiness::of(&state, "alpha", Some(false));
    assert_eq!(alpha.json()["status"], "not_ready");
    assert_eq!(alpha.json()["checks"]["chain"], "degraded");
    let (code, body) = crate::tenancy::readiness::answer(&alpha);
    assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body.0, alpha.json());
    let served = crate::tenancy::readiness::of(&state, "alpha", Some(true));
    assert_eq!(crate::tenancy::readiness::answer(&served).0, StatusCode::OK);
    let nokey = get(&app, "/t/nokey/admin/readyz", &platform_token("admin")).await;
    assert_eq!(nokey.status, StatusCode::NOT_FOUND);
    assert_eq!(nokey.code(), "tenant_unknown");
}

/// Another tenant's viewer, operator and admin, alpha's own operators at beta's path, and the
/// platform's operators without a grant get the unknown tenant's whole answer (status,
/// headers and body) at a tenant's readiness. The platform's admin with a grant to alpha
/// sees alpha's parts, not the default tenant's or its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenants_readyz_is_unknown_to_another_tenants_operators() {
    let (_f, app, _state, _hook) = setup().await;
    let mut cases: Vec<(&str, String)> = Vec::new();
    for role in ["viewer", "operator", "admin"] {
        cases.push(("/t/alpha/admin/readyz", op_token("beta", role)));
        cases.push(("/t/beta/admin/readyz", op_token("alpha", role)));
    }
    cases.push(("/t/alpha/admin/readyz", platform_token("viewer")));
    cases.push(("/t/alpha/admin/readyz", platform_token("admin")));
    for (path, token) in cases {
        let got = whole(&app, path, &token).await;
        let want = whole(&app, "/t/nosuch/admin/readyz", &token).await;
        assert_eq!(got.0, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(got, want, "{path}");
        let body: Value = serde_json::from_slice(&got.2).unwrap();
        assert_eq!(body["code"], "tenant_unknown");
    }
    // With a grant to alpha, the platform's admin sees alpha's parts.
    let token = platform_token("admin");
    let granted = send(
        &app,
        "POST",
        "/admin/tenants/alpha/access",
        &[("authorization", &bearer(&token))],
        Some(json!({"reason": "support case 7"})),
    )
    .await;
    assert_eq!(granted.status, StatusCode::OK, "{:?}", granted.json());
    let a = get(&app, "/t/alpha/admin/readyz", &token).await;
    assert_eq!(a.status, StatusCode::OK, "{:?}", a.json());
    assert_eq!(a.json()["checks"]["approval_notifier"], "held");
    assert_eq!(a.json()["checks"]["export"], "ok");
    // Not beta's: the grant is alpha's only.
    let b = get(&app, "/t/beta/admin/readyz", &token).await;
    assert_eq!(b.status, StatusCode::NOT_FOUND);
}

/// With `[tenancy]` absent nothing of this is there: the tenant readiness path answers as any
/// unknown path, `/readyz` has the members it always had, and the metrics have no egress
/// series. With tenancy on the series is there, at zero.
#[tokio::test]
async fn without_tenancy_no_readiness_route_or_egress_metric_is_there() {
    let f = fixture();
    let mut plain = f.config.clone();
    plain.tenancy = None;
    let state = Arc::new(AppState::from_config(&plain).unwrap());
    let app = crate::router(Arc::clone(&state), plain.upstreams.clone(), &plain);
    let unknown = send(&app, "GET", "/no/such/path", &[], None).await;
    let a = send(&app, "GET", "/t/alpha/admin/readyz", &[], None).await;
    assert_eq!((a.status, &a.bytes), (unknown.status, &unknown.bytes));
    let node = send(&app, "GET", "/readyz", &[], None).await;
    assert_eq!(node.status, StatusCode::OK);
    let checks: Vec<String> = node.json()["checks"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    assert_eq!(checks, ["audit", "audit_append", "leases"]);
    assert!(!state
        .metrics
        .render()
        .contains("egress_own_listener_refused_total"));

    let (_, on) = f.server();
    let text = on.metrics.render();
    for stage in ["resolve", "target", "connect"] {
        assert!(
            text.contains(&format!(
                "attenuo_egress_own_listener_refused_total{{stage=\"{stage}\"}} 0"
            )),
            "{stage}"
        );
    }
}
