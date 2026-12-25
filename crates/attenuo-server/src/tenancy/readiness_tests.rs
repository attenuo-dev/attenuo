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
    let alpha =
        crate::tenancy::readiness::of(&state, "alpha", crate::tenancy::readiness::HeadRead::Failed);
    assert_eq!(alpha.json()["status"], "not_ready");
    assert_eq!(alpha.json()["checks"]["chain"], "degraded");
    let (code, body) = crate::tenancy::readiness::answer(&alpha);
    assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body.0, alpha.json());
    let served = crate::tenancy::readiness::of(
        &state,
        "alpha",
        crate::tenancy::readiness::HeadRead::Answered,
    );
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

/// `ready` of `name` in `GET /admin/tenants`, asked by the platform's admin.
async fn listed(app: &axum::Router, name: &str) -> Value {
    let list = get(app, "/admin/tenants", &platform_token("admin")).await;
    assert_eq!(list.status, StatusCode::OK, "{:?}", list.json());
    list.json()["tenants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == name)
        .unwrap_or_else(|| panic!("{name} listed"))["ready"]
        .clone()
}

/// Make every readiness read of `name`'s chain head fail, as a closed store does; the
/// other tenants' reads go on.
fn fail_head_reads(state: &AppState, name: &'static str) {
    *state.tenancy().unwrap().before_head_read.lock().unwrap() = Some(Arc::new(move |t: &str| {
        if t == name {
            Err("the store is closed".into())
        } else {
            Ok(())
        }
    }));
}

/// A tenant whose chain's head cannot be read is `not_ready` at its route, a `503` with the
/// whole body (which names no tenant), and in `GET /admin/tenants`; another tenant stays as it
/// was. Once the head reads again, the route answers `200`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_whose_chain_cannot_be_read_is_not_ready_at_its_route_and_in_the_list() {
    let (_f, app, state, _hook) = setup().await;
    fail_head_reads(&state, "alpha");
    let a = get(&app, "/t/alpha/admin/readyz", &op_token("alpha", "viewer")).await;
    assert_eq!(a.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        a.json(),
        json!({"status": "not_ready", "checks": {
            "keys": "ok", "chain": "degraded", "approval_notifier": "held",
            "lease_notifier": "off", "export": "ok", "checkpoint_lane": "off"}})
    );
    let alpha = listed(&app, "alpha").await;
    assert_eq!(alpha, a.json());
    assert_eq!(listed(&app, "beta").await["status"], "ready");
    let b = get(&app, "/t/beta/admin/readyz", &op_token("beta", "viewer")).await;
    assert_eq!(b.status, StatusCode::OK);
    *state.tenancy().unwrap().before_head_read.lock().unwrap() = None;
    let a = get(&app, "/t/alpha/admin/readyz", &op_token("alpha", "viewer")).await;
    assert_eq!(a.status, StatusCode::OK, "{:?}", a.json());
    assert_eq!(a.json()["checks"]["chain"], "ok");
}

/// A read of a chain head that stalls is bounded: the route answers `503` (`chain`
/// `degraded`) once the bound passes, and while that read has not ended no other read of the
/// tenant's head starts (the next request answers at once, and the store is asked once).
/// `GET /admin/tenants` answers in the meantime, the stalled tenant `not_ready` and the other
/// `ready`. Once the read ends, the tenant reads again. The stall is a hook that waits for the
/// test, so the bound always passes first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stalled_chain_head_read_is_bounded_and_not_repeated() {
    let (_f, app, state, _hook) = setup().await;
    let tenancy = state.tenancy().unwrap();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let released = Arc::new(std::sync::Mutex::new(released));
    let entered = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = Arc::clone(&entered);
    *tenancy.head_read_timeout.lock().unwrap() = Some(Duration::from_millis(200));
    *tenancy.before_head_read.lock().unwrap() = Some(Arc::new(move |t: &str| {
        if t == "alpha" {
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let _ = released.lock().unwrap().recv();
        }
        Ok(())
    }));
    let viewer = op_token("alpha", "viewer");
    let a = get(&app, "/t/alpha/admin/readyz", &viewer).await;
    assert_eq!(a.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(a.json()["checks"]["chain"], "degraded");
    let again = get(&app, "/t/alpha/admin/readyz", &viewer).await;
    assert_eq!(again.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(listed(&app, "alpha").await["status"], "not_ready");
    assert_eq!(listed(&app, "beta").await["status"], "ready");
    // The first read may reach the store only after its answer was given; it is the only one.
    until("the stalled read to reach the store", || {
        entered.load(std::sync::atomic::Ordering::SeqCst) > 0
    })
    .await;
    assert_eq!(entered.load(std::sync::atomic::Ordering::SeqCst), 1);
    release.send(()).unwrap();
    until("the stalled read to end", || {
        !tenancy.head_reads.lock().unwrap().contains_key("alpha")
    })
    .await;
    *tenancy.before_head_read.lock().unwrap() = None;
    let a = get(&app, "/t/alpha/admin/readyz", &viewer).await;
    assert_eq!(a.status, StatusCode::OK, "{:?}", a.json());
    assert_eq!(a.json()["checks"]["chain"], "ok");
}

/// `GET /admin/tenants` reads at most its cap of chain heads at once. With a cap of one, a
/// read of one tenant's head that waits for another tenant's read to start never sees it
/// start: the other waits for the place the first holds. The wait is bounded so the test
/// ends either way; with the cap it always passes, without it the second read starts at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_list_reads_at_most_its_cap_of_heads_at_once() {
    let (_f, app, state, _hook) = setup().await;
    let tenancy = state.tenancy().unwrap();
    *tenancy.head_reads_at_once.lock().unwrap() = Some(1);
    *tenancy.head_read_timeout.lock().unwrap() = Some(Duration::from_secs(60));
    // Each read here waits up to 2 seconds for another, one after another: the list's own
    // deadline is not what this test is about, so it is put out of the way.
    *tenancy.list_reads_deadline.lock().unwrap() = Some(Duration::from_secs(60));
    let inside = Arc::new(std::sync::Mutex::new((0usize, 0usize)));
    let started = Arc::new(std::sync::Condvar::new());
    let (seen, wake) = (Arc::clone(&inside), Arc::clone(&started));
    *tenancy.before_head_read.lock().unwrap() = Some(Arc::new(move |_: &str| {
        let mut g = seen.lock().unwrap();
        g.0 += 1;
        g.1 = g.1.max(g.0);
        wake.notify_all();
        // Wait for a second read to start, for at most a few seconds.
        let (mut g, _) = wake
            .wait_timeout_while(g, Duration::from_secs(2), |g| g.0 < 2)
            .unwrap();
        g.0 -= 1;
        Ok(())
    }));
    assert_eq!(listed(&app, "alpha").await["checks"]["chain"], "ok");
    assert_eq!(inside.lock().unwrap().1, 1, "two heads were read at once");
    // The same with the cap lifted: the reads overlap (the test's own check that it can tell).
    *tenancy.head_reads_at_once.lock().unwrap() = Some(8);
    assert_eq!(listed(&app, "alpha").await["checks"]["chain"], "ok");
    assert_eq!(inside.lock().unwrap().1, 2, "the reads did not overlap");
}

/// Two readiness probes of a healthy chain that overlap, and the platform's list overlapping
/// them, all answer the chain `ok`: a caller that comes while a read of the head runs waits
/// for that read and shares its result, rather than counting the chain as not answering. The
/// store is read once. The read is held by a hook until every caller has asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn overlapping_probes_of_a_healthy_chain_share_one_read() {
    let (_f, app, state, _hook) = setup().await;
    let tenancy = state.tenancy().unwrap();
    let entered = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (release, released) = std::sync::mpsc::channel::<()>();
    let released = Arc::new(std::sync::Mutex::new(released));
    let seen = Arc::clone(&entered);
    *tenancy.before_head_read.lock().unwrap() = Some(Arc::new(move |t: &str| {
        if t == "alpha" {
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let _ = released
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(1));
        }
        Ok(())
    }));
    let viewer = op_token("alpha", "viewer");
    let first = {
        let (app, viewer) = (app.clone(), viewer.clone());
        tokio::spawn(async move { get(&app, "/t/alpha/admin/readyz", &viewer).await })
    };
    until("the first read to reach the store", || {
        entered.load(std::sync::atomic::Ordering::SeqCst) == 1
    })
    .await;
    let second = {
        let (app, viewer) = (app.clone(), viewer.clone());
        tokio::spawn(async move { get(&app, "/t/alpha/admin/readyz", &viewer).await })
    };
    let list = {
        let app = app.clone();
        tokio::spawn(async move { listed(&app, "alpha").await })
    };
    // Let both callers reach the read in flight, then let it answer.
    tokio::time::sleep(Duration::from_millis(100)).await;
    release.send(()).unwrap();
    let (first, second, list) = (
        first.await.unwrap(),
        second.await.unwrap(),
        list.await.unwrap(),
    );
    for a in [&first, &second] {
        assert_eq!(a.status, StatusCode::OK, "{:?}", a.json());
        assert_eq!(a.json()["checks"]["chain"], "ok");
    }
    assert_eq!(list["checks"]["chain"], "ok", "{list}");
    assert_eq!(entered.load(std::sync::atomic::Ordering::SeqCst), 1);
    *tenancy.before_head_read.lock().unwrap() = None;
}

/// With every chain stalled, `GET /admin/tenants` still answers within its deadline, each
/// tenant whose head was not read shown `not_ready` with `chain` `not_read`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_list_answers_within_its_deadline_with_every_chain_stalled() {
    let (_f, app, state, _hook) = setup().await;
    let tenancy = state.tenancy().unwrap();
    *tenancy.head_read_timeout.lock().unwrap() = Some(Duration::from_secs(60));
    *tenancy.list_reads_deadline.lock().unwrap() = Some(Duration::from_millis(300));
    let release = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let released = Arc::clone(&release);
    *tenancy.before_head_read.lock().unwrap() = Some(Arc::new(move |_: &str| {
        let end = std::time::Instant::now() + Duration::from_secs(30);
        while !released.load(std::sync::atomic::Ordering::SeqCst) && std::time::Instant::now() < end
        {
            std::thread::sleep(Duration::from_millis(5));
        }
        Ok(())
    }));
    let started = std::time::Instant::now();
    let list = tokio::time::timeout(
        Duration::from_secs(10),
        get(&app, "/admin/tenants", &platform_token("admin")),
    )
    .await
    .expect("the list answered");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(list.status, StatusCode::OK);
    for name in ["alpha", "beta"] {
        let ready = list.json()["tenants"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == name)
            .unwrap()["ready"]
            .clone();
        assert_eq!(ready["status"], "not_ready", "{name}: {ready}");
        assert_eq!(ready["checks"]["chain"], "not_read", "{name}: {ready}");
    }
    release.store(true, std::sync::atomic::Ordering::SeqCst);
    until("the stalled reads to end", || {
        tenancy.head_reads.lock().unwrap().is_empty()
    })
    .await;
    *tenancy.before_head_read.lock().unwrap() = None;
}

/// The read of a chain head runs under the scope of the request that started it, both for a
/// tenant's own probe and for each tenant `GET /admin/tenants` reads: on Postgres a fenced
/// read with no scope is refused, so a read that lost it would show every tenant degraded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_head_read_runs_under_the_scope_of_the_request_that_started_it() {
    let (_f, _app, state, _hook) = setup().await;
    let tenancy = state.tenancy().unwrap();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let saw = Arc::clone(&seen);
    *tenancy.before_head_read.lock().unwrap() = Some(Arc::new(move |t: &str| {
        saw.lock()
            .unwrap()
            .push((t.to_owned(), crate::cluster::Scope::current()));
        Ok(())
    }));
    let scope = crate::cluster::Scope::Term { term: 7, epoch: 3 };
    // A tenant's probe.
    let id = attenuo_core::TenantId::parse("alpha").unwrap();
    let audit = state.stores_of(id).audit;
    let head = crate::cluster::scoped(
        Some(scope),
        crate::tenancy::readiness::read_head(&state, "alpha", audit),
    )
    .await;
    assert_eq!(head, crate::tenancy::readiness::HeadRead::Answered);
    assert_eq!(*seen.lock().unwrap(), [("alpha".to_owned(), Some(scope))]);
    seen.lock().unwrap().clear();
    // The platform's list: every tenant's read.
    let listed = crate::cluster::scoped(
        Some(scope),
        crate::tenancy::admin::list_tenants(axum::extract::State(Arc::clone(&state))),
    )
    .await
    .unwrap();
    let seen = seen.lock().unwrap().clone();
    assert!(seen.len() >= 2, "{seen:?} {:?}", listed.0);
    assert!(seen.iter().all(|(_, s)| *s == Some(scope)), "{seen:?}");
    *tenancy.before_head_read.lock().unwrap() = None;
}

/// The read of a chain head keeps the place of the request that started it, also when that
/// request is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_head_read_keeps_the_place_of_the_request_that_started_it() {
    let (_f, _app, state, _hook) = setup().await;
    let tenancy = state.tenancy().unwrap();
    let (began, mut begins) = tokio::sync::mpsc::unbounded_channel();
    let (go, wait) = std::sync::mpsc::channel::<()>();
    let wait = std::sync::Mutex::new(wait);
    *tenancy.before_head_read.lock().unwrap() = Some(Arc::new(move |_: &str| {
        began.send(()).unwrap();
        // Until the test lets it go: the sender dropped.
        let _ = wait.lock().unwrap().recv();
        Ok(())
    }));
    let audit = state
        .stores_of(attenuo_core::TenantId::parse("alpha").unwrap())
        .audit;
    let place = Arc::new(());
    let request = {
        let state = Arc::clone(&state);
        let read =
            async move { crate::tenancy::readiness::read_head(&state, "alpha", audit).await };
        tokio::spawn(crate::place::holding(Arc::clone(&place), read))
    };
    begins.recv().await.unwrap();
    request.abort();
    assert!(request.await.unwrap_err().is_cancelled());
    assert_eq!(Arc::strong_count(&place), 2);
    drop(go);
    let given_back = async {
        while Arc::strong_count(&place) > 1 {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    };
    let in_time = std::time::Duration::from_secs(20);
    tokio::time::timeout(in_time, given_back).await.unwrap();
    *tenancy.before_head_read.lock().unwrap() = None;
}

/// A head read whose task is dropped unrun (a runtime that shuts down drops at once what is
/// spawned then) answers its caller and leaves the reads in flight: the read is started once
/// the lock on them is released, so the guard that takes the lock again when dropped does not
/// wait on its own caller.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_head_read_dropped_unrun_by_a_runtime_that_shuts_down_answers() {
    type Audit = Arc<attenuo_audit::TenantScoped<dyn attenuo_audit::AuditStore>>;
    /// Reads alpha's head when dropped, polled once, and sends what it found.
    struct ReadOnDrop(
        Option<(
            Arc<AppState>,
            Audit,
            std::sync::mpsc::Sender<Option<HeadRead>>,
        )>,
    );
    impl Drop for ReadOnDrop {
        fn drop(&mut self) {
            let Some((state, audit, tx)) = self.0.take() else {
                return;
            };
            let mut read =
                std::pin::pin!(crate::tenancy::readiness::read_head(&state, "alpha", audit));
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            let found = match read.as_mut().poll(&mut cx) {
                std::task::Poll::Ready(r) => Some(r),
                std::task::Poll::Pending => None,
            };
            let _ = tx.send(found);
        }
    }
    use crate::tenancy::readiness::HeadRead;
    use std::future::Future as _;
    let (_f, _app, state, _hook) = setup().await;
    let audit = state
        .stores_of(attenuo_core::TenantId::parse("alpha").unwrap())
        .audit;
    let (tx, rx) = std::sync::mpsc::channel();
    let on_drop = ReadOnDrop(Some((Arc::clone(&state), audit, tx)));
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        // Dropped with the runtime, which by then spawns nothing.
        rt.spawn(async move {
            let _held = on_drop;
            std::future::pending::<()>().await;
        });
        drop(rt);
    });
    let found = tokio::task::spawn_blocking(move || rx.recv_timeout(Duration::from_secs(20)))
        .await
        .unwrap()
        .expect("the read answered, not stuck on the lock it holds");
    assert_eq!(found, Some(HeadRead::Failed));
    assert!(state
        .tenancy()
        .unwrap()
        .head_reads
        .lock()
        .unwrap()
        .is_empty());
}
