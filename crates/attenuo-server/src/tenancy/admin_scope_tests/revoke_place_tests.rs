//! The places kept for a tenant's revokes ([`crate::limits::revoke_place`]), on every router
//! that mounts them: the main listener, `[admin] listen`, and the console with an admin token,
//! with its writes and with the dry run alone. The console with sign-in is in
//! `console_oidc/flow_tests/tenant_views_tests/revoke_place_tests.rs`.
//!
//! A revoke that is under way here is one whose body has not ended: its handler waits for the
//! rest, with its place taken, until the test sends it.

use attenuo_audit::LeaseRegistry as _;
use attenuo_core::LeaseId;
use axum::response::Response;

use super::*;
use crate::limits::REVOKE_PLACES;

const BY_SELECTOR: &str = "/admin/leases/revoke";

/// The two routes that revoke leases inside a tenant, unprefixed.
const REVOKES: [&str; 2] = [BY_SELECTOR, "/admin/leases/{lease_id}/revoke"];

/// A new lease of `t`.
pub(crate) fn lease_of(state: &AppState, t: &TenantState) -> LeaseId {
    crate::tenancy::routes::routes_tests::mint_root(state, t).1
}

pub(crate) fn is_active(state: &AppState, t: &TenantState, lease: &LeaseId) -> bool {
    t.stores.leases.is_active(lease, state.now()).unwrap()
}

/// The path of `route` under `tenant`'s prefix and the body, to revoke `lease`.
pub(crate) fn revoke_of(tenant: &str, route: &str, lease: &LeaseId) -> (String, Value) {
    let path = format!(
        "/t/{tenant}{}",
        route.replace("{lease_id}", &lease.0.to_string())
    );
    let body = if route == BY_SELECTOR {
        json!({ "chain_id": lease.0, "reason": "test" })
    } else {
        json!({ "reason": "test" })
    };
    (path, body)
}

/// A server with alpha's admin share at 4 of its share of 32, and the listeners that serve the
/// tenants' admin routes. With `private`, the main listener is not one of them.
struct Server {
    state: Arc<AppState>,
    main: axum::Router,
    serving: Vec<(&'static str, axum::Router)>,
    /// The console without `allow_write`: the dry run is its only revoke.
    preview: axum::Router,
    alpha: Arc<TenantState>,
    f: Fixture,
}

impl Server {
    async fn new(private: bool) -> Self {
        let mut f = Fixture::new();
        f.config.limits.tenant_reloads_per_minute = 0;
        f.config.tenancy.as_mut().unwrap().max_in_flight = Some(32);
        let ([main, admin, console], state) = three_listeners(&mut f, private);
        let mut config = f.config.clone();
        config.admin_ui.allow_write = false;
        let preview = crate::admin_ui::router(Arc::clone(&state), &config);
        let mut serving = vec![("admin", admin), ("console", console)];
        if !private {
            serving.push(("main", main.clone()));
        }
        let alpha = tenant(&state, "alpha").await;
        assert_eq!(state.limits.admin_share_of("alpha"), Some((0, 4)));
        Self {
            state,
            main,
            serving,
            preview,
            alpha,
            f,
        }
    }

    /// Every listener that serves a revoke route of a tenant, the console without writes too.
    fn all(&self) -> Vec<(&'static str, &axum::Router)> {
        let serving = self.serving.iter().map(|(at, app)| (*at, app));
        serving.chain([("preview", &self.preview)]).collect()
    }

    fn lease(&self) -> LeaseId {
        lease_of(&self.state, &self.alpha)
    }

    fn active(&self, lease: &LeaseId) -> bool {
        is_active(&self.state, &self.alpha, lease)
    }

    /// How many of alpha's kept places and of its admin share are in use.
    fn in_use(&self) -> (usize, usize) {
        let limits = &self.state.limits;
        (
            limits.revokes_of("alpha").unwrap(),
            limits.admin_share_of("alpha").unwrap().0,
        )
    }

    /// [`shed_counts`] of its state.
    fn sheds(&self) -> [u64; 2] {
        shed_counts(&self.state)
    }
}

/// The requests refused for a limit: all, and alpha's.
fn shed_counts(state: &AppState) -> [u64; 2] {
    let text = state.metrics.render();
    [
        "attenuo_requests_shed_total ",
        "attenuo_tenant_requests_shed_total{tenant=\"alpha\"} ",
    ]
    .map(|line| {
        let of = text.lines().find_map(|l| l.strip_prefix(line)).unwrap();
        of.trim().parse().unwrap()
    })
}

/// `POST path` as `token`, with `body` as JSON.
fn revoke_request(path: &str, token: &str, body: Body) -> Request<Body> {
    Request::post(path)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(body)
        .unwrap()
}

async fn json_of(answer: Response) -> Value {
    let bytes = axum::body::to_bytes(answer.into_body(), 1 << 20)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap_or(Value::Null)
}

/// A revoke of `lease` whose handler runs: its body has not ended.
struct UnderWay {
    end: tokio::sync::mpsc::UnboundedSender<Result<Vec<u8>, std::io::Error>>,
    body: Value,
    answer: tokio::task::JoinHandle<Response>,
    lease: LeaseId,
}

impl UnderWay {
    /// Send it to `app`, and wait until alpha has given one place more to a revoke or to an
    /// admin call.
    async fn start(s: &Server, app: &axum::Router, route: &str) -> Self {
        let lease = s.lease();
        let (path, body) = revoke_of("alpha", route, &lease);
        let (end, mut parts) = tokio::sync::mpsc::unbounded_channel();
        let parts = futures_util::stream::poll_fn(move |cx| parts.poll_recv(cx));
        let token = tenant_op("alpha", "operator");
        let request = revoke_request(&path, &token, Body::from_stream(parts));
        let given = || {
            let [kept, admin, ..] = s.state.limits.given_of("alpha");
            kept + admin
        };
        let before = given();
        let app = app.clone();
        let answer = tokio::spawn(async move { app.oneshot(request).await.unwrap() });
        let wait = async {
            while given() == before {
                assert!(!answer.is_finished(), "{route}: answered with no place");
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(20), wait)
            .await
            .unwrap_or_else(|_| panic!("{route}: no place was taken"));
        assert_eq!(given(), before + 1, "{route}");
        Self {
            end,
            body,
            answer,
            lease,
        }
    }

    /// End its body: it revokes its lease.
    async fn finish(self, s: &Server) {
        assert!(s.active(&self.lease));
        self.end
            .send(Ok(self.body.to_string().into_bytes()))
            .unwrap();
        drop(self.end);
        let ended = tokio::time::timeout(std::time::Duration::from_secs(20), self.answer).await;
        let answer = ended.expect("the revoke never ends").unwrap();
        let status = answer.status();
        let body = json_of(answer).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(!s.active(&self.lease), "{body}");
    }
}

/// With alpha's admin share in use, both revoke routes revoke on every listener that serves
/// them, for an operator of the tenant and for a platform admin with access, and the console
/// without writes serves its dry run. Each takes one of the kept places and gives it back.
#[tokio::test]
async fn a_tenants_revoke_goes_through_while_its_admin_share_is_in_use() {
    for private in [true, false] {
        let s = Server::new(private).await;
        let platform = platform_op("admin");
        let (_, admin) = &s.serving[0];
        let (status, body) = access(admin, "alpha", &platform).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let share = s.state.limits.take_admin_share_of("alpha");
        assert_eq!(share.len(), 4);
        let before = s.sheds();
        for (at, app) in &s.serving {
            for route in REVOKES {
                for token in [&tenant_op("alpha", "operator"), &platform] {
                    let [kept, admin, ..] = s.state.limits.given_of("alpha");
                    let lease = s.lease();
                    let (path, body) = revoke_of("alpha", route, &lease);
                    let (status, body) = post(app, &path, token, body).await;
                    assert_eq!(status, StatusCode::OK, "{at} {route}: {body}");
                    assert!(!s.active(&lease), "{at} {route}: {body}");
                    let now = s.state.limits.given_of("alpha");
                    assert_eq!(now[..2], [kept + 1, admin], "{at} {route}");
                    assert_eq!(s.in_use(), (0, 4), "{at} {route}");
                }
            }
        }
        let [kept, ..] = s.state.limits.given_of("alpha");
        let lease = s.lease();
        let (path, body) = revoke_of("alpha", BY_SELECTOR, &lease);
        let path = format!("{path}?preview=true");
        let (status, body) = post(&s.preview, &path, &tenant_op("alpha", "operator"), body).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["matched_count"], 1, "{body}");
        assert!(s.active(&lease));
        assert_eq!(s.state.limits.given_of("alpha")[0], kept + 1);
        assert_eq!(s.sheds(), before);
        drop(share);
        assert_eq!(s.in_use(), (0, 0));
    }
}

/// With alpha's admin share in use and its kept places free, every other admin route of alpha is
/// `503 overloaded` on every listener, and takes none of the kept places: neither do the paths
/// on the main listener that only look like a revoke's.
#[tokio::test]
async fn no_other_admin_route_of_a_tenant_takes_a_place_kept_for_its_revokes() {
    for private in [true, false] {
        let s = Server::new(private).await;
        let share = s.state.limits.take_admin_share_of("alpha");
        let before = s.state.limits.given_of("alpha");
        let token = tenant_op("alpha", "admin");
        let others: Vec<_> = TENANT_ROUTES
            .iter()
            .filter(|(_, route)| !REVOKES.contains(route))
            .collect();
        assert_eq!(others.len(), TENANT_ROUTES.len() - REVOKES.len());
        for (at_listener, app) in s.all() {
            for (method, route) in &others {
                let path = at("alpha", route);
                let (status, body) = send(app, method, &path, Some(&token), Some(json!({}))).await;
                let what = format!("{at_listener} {method} {route}: {body}");
                assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{what}");
                assert_eq!(body["code"], "overloaded", "{what}");
            }
        }
        if !private {
            for path in [
                "/t/alpha/admin/leases/revoke/more",
                "/t/alpha/admin/leases/one/more/revoke",
                "/t/alpha/admin//leases/revoke",
            ] {
                let (status, body) = post(&s.main, path, &token, json!({})).await;
                assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{path}: {body}");
            }
        }
        assert_eq!(s.state.limits.given_of("alpha"), before);
        drop(share);
    }
}

/// A call the admin gate refuses, or one for no tenant served here, gets that answer and not
/// `503` while every place is in use, and takes no place of the tenant's, kept or shared, while
/// they are free.
#[tokio::test]
async fn a_revoke_the_gate_refuses_takes_no_place_of_the_tenant() {
    for private in [true, false] {
        let s = Server::new(private).await;
        let limits = &s.state.limits;
        let operator = tenant_op("alpha", "operator");
        let refused = [
            ("alpha", None, StatusCode::UNAUTHORIZED, "missing_token"),
            (
                "alpha",
                Some("wrong".to_owned()),
                StatusCode::NOT_FOUND,
                "tenant_unknown",
            ),
            (
                "alpha",
                Some(tenant_op("alpha", "viewer")),
                StatusCode::FORBIDDEN,
                "admin_role_insufficient",
            ),
            (
                "alpha",
                Some(tenant_op("beta", "admin")),
                StatusCode::NOT_FOUND,
                "tenant_unknown",
            ),
            // No access to the tenant was granted.
            (
                "alpha",
                Some(platform_op("admin")),
                StatusCode::NOT_FOUND,
                "tenant_unknown",
            ),
            (
                "nobody",
                Some(operator.clone()),
                StatusCode::NOT_FOUND,
                "tenant_unknown",
            ),
            (
                "%61lpha",
                Some(operator.clone()),
                StatusCode::NOT_FOUND,
                "tenant_unknown",
            ),
            (
                "default",
                Some(legacy()),
                StatusCode::NOT_FOUND,
                "tenant_unknown",
            ),
        ];
        let lease = s.lease();
        let before = limits.given_of("alpha");
        for full in [false, true] {
            let held = full.then(|| {
                (
                    limits.take_admin_share_of("alpha"),
                    limits.take_revokes_of("alpha"),
                )
            });
            let start = limits.given_of("alpha");
            let sheds = s.sheds();
            for (at, app) in s.all() {
                for route in REVOKES {
                    if at == "preview" && route != BY_SELECTOR {
                        continue;
                    }
                    for (name, token, status, code) in &refused {
                        let (path, body) = revoke_of(name, route, &lease);
                        let (got, body) =
                            send(app, "POST", &path, token.as_deref(), Some(body)).await;
                        let what = format!("{at} {path} {token:?} full={full}: {body}");
                        assert_eq!(got, *status, "{what}");
                        assert_eq!(body["code"], *code, "{what}");
                    }
                    // The console's own rule: a body that is not JSON.
                    if at == "console" || at == "preview" {
                        let (path, body) = revoke_of("alpha", route, &lease);
                        let request = Request::post(&path)
                            .header("authorization", format!("Bearer {operator}"))
                            .body(Body::from(body.to_string()))
                            .unwrap();
                        let answer = app.clone().oneshot(request).await.unwrap();
                        let what = format!("{at} {path} full={full}");
                        assert_eq!(
                            answer.status(),
                            StatusCode::UNSUPPORTED_MEDIA_TYPE,
                            "{what}"
                        );
                    }
                }
            }
            let now = limits.given_of("alpha");
            assert_eq!(now[..3], start[..3], "full={full}");
            assert_eq!(s.sheds(), sheds, "full={full}");
            assert!(s.active(&lease));
            drop(held);
        }
        assert_eq!(before[..3], [0; 3]);
        assert_eq!(s.in_use(), (0, 0));
    }
}

/// A revoke takes a kept place while one is free, then one of the admin share. With both in use
/// the next is `503 overloaded` on every listener, the answer of the cap, counted for the server
/// and for the tenant. The places are one set for all listeners. Another tenant's revokes and
/// the default tenant's go on. Once a revoke ends, the next goes through.
#[tokio::test]
async fn a_tenant_runs_at_most_its_kept_places_and_its_admin_share_of_revokes() {
    for private in [true, false] {
        let s = Server::new(private).await;
        let mut under_way = Vec::new();
        let listeners: Vec<_> = s.serving.iter().map(|(_, app)| app).collect();
        let mut turns = listeners.iter().cycle();
        for n in 1..=REVOKE_PLACES + 4 {
            let route = REVOKES[n % 2];
            under_way.push(UnderWay::start(&s, turns.next().unwrap(), route).await);
            assert_eq!(s.in_use(), (n.min(2), n.saturating_sub(2)));
        }
        // The body of the cap's own refusal.
        let cap = s.state.limits.take_global_cap();
        let (status, of_the_cap) = send(&s.main, "GET", "/admin/whoami", None, None).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        drop(cap);
        assert_eq!(of_the_cap["code"], "overloaded");

        let beta = tenant(&s.state, "beta").await;
        let token = tenant_op("alpha", "operator");
        for (at, app) in s.all() {
            for route in REVOKES {
                if at == "preview" && route != BY_SELECTOR {
                    continue;
                }
                let [all, of_alpha] = s.sheds();
                let lease = s.lease();
                let (path, body) = revoke_of("alpha", route, &lease);
                let request = revoke_request(&path, &token, Body::from(body.to_string()));
                let answer = app.clone().oneshot(request).await.unwrap();
                assert_eq!(
                    answer.status(),
                    StatusCode::SERVICE_UNAVAILABLE,
                    "{at} {route}"
                );
                assert_eq!(answer.headers()["retry-after"], "1", "{at} {route}");
                assert_eq!(json_of(answer).await, of_the_cap, "{at} {route}");
                assert!(s.active(&lease), "{at} {route}");
                assert_eq!(s.sheds(), [all + 1, of_alpha + 1], "{at} {route}");

                if at == "preview" {
                    continue;
                }
                let lease = lease_of(&s.state, &beta);
                let (path, body) = revoke_of("beta", route, &lease);
                let (status, body) = post(app, &path, &tenant_op("beta", "operator"), body).await;
                assert_eq!(status, StatusCode::OK, "{at} {route}: {body}");
                assert!(!is_active(&s.state, &beta, &lease), "{at} {route}");
            }
        }
        // The first two hold the kept places: one of them ends, and a revoke takes its place.
        under_way.remove(0).finish(&s).await;
        assert_eq!(s.in_use(), (1, 4));
        under_way.push(UnderWay::start(&s, listeners[0], BY_SELECTOR).await);
        assert_eq!(s.in_use(), (2, 4));
        for one in under_way {
            one.finish(&s).await;
        }
        assert_eq!(s.in_use(), (0, 0));
    }
}

/// With the kept places in use and the admin share free, a revoke takes one place of that
/// share, on every listener and both routes.
#[tokio::test]
async fn a_revoke_takes_a_place_of_the_admin_share_when_the_kept_ones_are_in_use() {
    for private in [true, false] {
        let s = Server::new(private).await;
        let kept = s.state.limits.take_revokes_of("alpha");
        assert_eq!(kept.len(), 2);
        for (at, app) in &s.serving {
            for route in REVOKES {
                let one = UnderWay::start(&s, app, route).await;
                assert_eq!(s.in_use(), (2, 1), "{at} {route}");
                one.finish(&s).await;
                assert_eq!(s.in_use(), (2, 0), "{at} {route}");
            }
        }
        drop(kept);
    }
}

/// A revoke gives its place back as its handler returns, before its answer is read, also when
/// it fails, and when the request is dropped while it runs.
#[tokio::test]
async fn a_revoke_gives_its_place_back_however_it_ends() {
    let s = Server::new(false).await;
    for (at, app) in &s.serving {
        for route in REVOKES {
            for kept_in_use in [false, true] {
                let kept = kept_in_use.then(|| s.state.limits.take_revokes_of("alpha"));
                let idle = s.in_use();
                let token = tenant_op("alpha", "operator");
                let what = format!("{at} {route}, the kept places in use: {kept_in_use}");

                let lease = s.lease();
                let (path, body) = revoke_of("alpha", route, &lease);
                let request = revoke_request(&path, &token, Body::from(body.to_string()));
                let answer = app.clone().oneshot(request).await.unwrap();
                assert_eq!(s.in_use(), idle, "{what}");
                assert_eq!(answer.status(), StatusCode::OK, "{what}");

                // A body the handler refuses.
                let request = revoke_request(&path, &token, Body::from("{"));
                let answer = app.clone().oneshot(request).await.unwrap();
                assert_eq!(s.in_use(), idle, "{what}");
                assert_eq!(answer.status(), StatusCode::BAD_REQUEST, "{what}");

                // A body that breaks off while the handler reads it.
                let one = UnderWay::start(&s, app, route).await;
                assert_ne!(s.in_use(), idle, "{what}");
                one.end.send(Err(std::io::Error::other("gone"))).unwrap();
                let answer = one.answer.await.unwrap();
                assert_eq!(s.in_use(), idle, "{what}");
                assert!(answer.status().is_client_error(), "{what}");
                assert!(s.active(&one.lease), "{what}");

                // A caller that goes away while the handler runs.
                let one = UnderWay::start(&s, app, route).await;
                assert_ne!(s.in_use(), idle, "{what}");
                one.answer.abort();
                assert!(one.answer.await.unwrap_err().is_cancelled());
                assert_eq!(s.in_use(), idle, "{what}");
                assert!(s.active(&one.lease), "{what}");
                drop(kept);
            }
        }
    }
    assert_eq!(s.in_use(), (0, 0));
}

/// A tenant disabled while a revoke of it runs, and served again, has the same set of kept
/// places, with the one the revoke holds, and no second one beside it.
#[tokio::test]
async fn a_tenant_served_again_has_the_kept_places_it_had() {
    let s = Server::new(false).await;
    let (_, admin) = &s.serving[0];
    let one = UnderWay::start(&s, admin, BY_SELECTOR).await;
    assert_eq!(s.in_use(), (1, 0));
    let file = s.f.tenant_file("alpha");
    let served = std::fs::read_to_string(&file).unwrap();
    for (text, shares) in [
        (format!("enabled = false\n{served}"), false),
        (served, true),
    ] {
        std::fs::write(&file, text).unwrap();
        let (status, body) = post(admin, "/admin/tenants/reload", &legacy(), json!({})).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let with = s.state.limits.tenants_with_shares();
        assert_eq!(with.contains(&"alpha".to_owned()), shares, "{with:?}");
    }
    assert_eq!(s.in_use(), (1, 0), "a second set of places");
    let kept = s.state.limits.take_revokes_of("alpha");
    assert_eq!(kept.len(), REVOKE_PLACES - 1);
    drop(kept);
    one.answer.abort();
    assert!(one.answer.await.unwrap_err().is_cancelled());
    assert_eq!(s.in_use(), (0, 0));
}

/// While alpha's state is built, at most eight requests to its revoke routes wait for it, and no
/// more than a quarter of the tenants' total (but always one), on all listeners together, whoever
/// sent them, and the next is `503 overloaded`. So they leave that total to the others: with more
/// requests sent for alpha than it has places, beta's revokes go through on every listener. A
/// full admin share or kept places in use do not keep a revoke from waiting, and one that waited
/// revokes. The places come back when the state is there, and when a caller goes away.
#[tokio::test]
async fn the_revokes_that_wait_for_a_tenants_state_are_few() {
    for (max_in_flight, total, may_wait) in [(64, 56, 8), (9, 8, 2), (4, 3, 1)] {
        few_revokes_wait(max_in_flight, total, may_wait).await;
    }
}

async fn few_revokes_wait(max_in_flight: u64, total: usize, may_wait: usize) {
    let mut f = Fixture::new();
    f.config.limits.max_in_flight = max_in_flight;
    let (listeners, state) = three_listeners(&mut f, false);
    let limits = &state.limits;
    assert_eq!(limits.tenants_in_flight_total(), total);
    let beta = tenant(&state, "beta").await;
    // A lease of alpha, whose state is to be built again after a change of its file.
    let alpha = tenant(&state, "alpha").await;
    let lease = lease_of(&state, &alpha);
    let file = f.tenant_file("alpha");
    let text = std::fs::read_to_string(&file).unwrap();
    std::fs::write(&file, format!("display_name = \"Alpha\"\n{text}")).unwrap();
    let reload = "/admin/tenants/reload";
    let (status, body) = post(&listeners[1], reload, &legacy(), json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // Alpha's build starts and does not end before the test says so.
    let (go, wait) = std::sync::mpsc::channel::<()>();
    let wait = std::sync::Mutex::new(wait);
    *state.tenants().build_hook.lock().unwrap() = Some(Arc::new(move |at: &str| {
        if at == "alpha" {
            let _ = wait.lock().unwrap().recv();
        }
    }));
    let held = (
        limits.take_admin_share_of("alpha"),
        limits.take_revokes_of("alpha"),
    );
    let send_one = |n: usize, token: Option<String>| {
        let (path, body) = revoke_of("alpha", REVOKES[n % 2], &lease);
        let app = listeners[n % 3].clone();
        tokio::spawn(async move { send(&app, "POST", &path, token.as_deref(), Some(body)).await })
    };
    let waiting = |n: usize| async move {
        let reached = async {
            while limits.revokes_waiting_of("alpha") != Some(n) {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(20), reached)
            .await
            .unwrap_or_else(|_| panic!("{n} never wait"));
    };
    let mut sent = Vec::new();
    for n in 0..may_wait {
        sent.push(send_one(n, None));
        waiting(n + 1).await;
    }
    let sheds = || shed_counts(&state);
    let [all, of_alpha] = sheds();
    // More than the total, all on the main listener, which alone counts in it.
    for (n, refused) in (1..).enumerate().take(total + 1) {
        let one = send_one(3 * n, None);
        let answer = tokio::time::timeout(std::time::Duration::from_secs(20), one).await;
        let (status, body) = answer.expect("more wait than may").unwrap();
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(body["code"], "overloaded", "{body}");
        assert_eq!(sheds(), [all + refused, of_alpha + refused]);
    }
    for app in &listeners {
        for route in REVOKES {
            let lease = lease_of(&state, &beta);
            let (path, body) = revoke_of("beta", route, &lease);
            let (status, body) = post(app, &path, &tenant_op("beta", "operator"), body).await;
            assert_eq!(status, StatusCode::OK, "{route}: {body}");
            assert!(!is_active(&state, &beta, &lease), "{route}");
        }
    }
    // A caller that goes away gives its place to the next, an operator's.
    let last = sent.pop().unwrap();
    last.abort();
    assert!(last.await.unwrap_err().is_cancelled());
    waiting(may_wait - 1).await;
    sent.push(send_one(1, Some(tenant_op("alpha", "operator"))));
    waiting(may_wait).await;

    drop(held);
    drop(go);
    let mut answers = Vec::new();
    for one in sent {
        answers.push(one.await.unwrap());
    }
    let alpha = tenant(&state, "alpha").await;
    let (status, body) = answers.pop().unwrap();
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!is_active(&state, &alpha, &lease), "{body}");
    for (status, body) in answers {
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    }
    assert_eq!(limits.revokes_waiting_of("alpha"), Some(0));
    // The state is there: nobody waits, and a revoke needs no such place.
    let full: Vec<_> = std::iter::from_fn(|| limits.revoke_waits("alpha").ok()).collect();
    assert_eq!(full.len(), may_wait);
    for (n, app) in listeners.iter().enumerate() {
        let lease = lease_of(&state, &alpha);
        let (path, body) = revoke_of("alpha", REVOKES[n % 2], &lease);
        let (status, body) = post(app, &path, &tenant_op("alpha", "operator"), body).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(!is_active(&state, &alpha, &lease), "{body}");
    }
}

/// A revoke that was let in while its tenant stops being served goes on without a place: it is
/// not refused for a share that is gone.
#[tokio::test]
async fn a_revoke_of_a_tenant_no_longer_served_goes_on_without_a_place() {
    let s = Server::new(false).await;
    let metrics = Arc::clone(&s.state.metrics);
    // Limits that serve no tenant.
    let none = Arc::new(crate::limits::Limits::new(&s.f.config.limits, metrics));
    let app = axum::Router::new()
        .route("/", axum::routing::post(|| async { "revoked" }))
        .layer(axum::middleware::from_fn_with_state(
            Arc::clone(&none),
            crate::limits::revoke_place,
        ));
    let mut request = Request::post("/").body(Body::empty()).unwrap();
    request
        .extensions_mut()
        .insert(crate::tenant::RoutedTenant(Arc::clone(&s.alpha)));
    let answer = app.oneshot(request).await.unwrap();
    assert_eq!(answer.status(), StatusCode::OK);
    assert!(none.tenants_with_shares().is_empty());
}

/// A request of a tenant whose client went away keeps every place it took (of the tenant's
/// share, the tenants' total and the global cap; of its admin share; of its revokes) until the
/// work it handed to the blocking pool has ended.
#[tokio::test]
async fn a_request_that_is_gone_keeps_its_places_until_its_work_ends() {
    use axum::middleware::from_fn_with_state;
    let s = Server::new(false).await;
    let limits = Arc::clone(&s.state.limits);
    let (0, cap) = limits.main_places() else {
        panic!("a request is under way");
    };
    let shed = || crate::limits::Shed {
        limits: Arc::clone(&limits),
        tenant_admin: true,
    };
    // Places in use: the tenants' total, the global cap, alpha's admin share, its revokes.
    let in_use = || {
        let (total, free) = limits.main_places();
        let (admin, _) = limits.admin_share_of("alpha").unwrap();
        (
            total,
            cap - free,
            admin,
            limits.revokes_of("alpha").unwrap(),
        )
    };
    let (began, mut work) = tokio::sync::mpsc::unbounded_channel();
    // The handler hands over its work and then waits for ever.
    let handler = axum::routing::post(move || {
        let began = began.clone();
        async move {
            began.send(crate::telemetry::Carry::capture()).unwrap();
            std::future::pending::<()>().await;
        }
    });
    let router = || {
        axum::Router::new()
            .route("/t/{tenant}/admin/leases/revoke", handler.clone())
            .fallback_service(handler.clone())
    };
    let by_shed = router().layer(from_fn_with_state(shed(), crate::limits::shed));
    let by_admin = router().layer(from_fn_with_state(
        Arc::clone(&limits),
        crate::limits::admin_place,
    ));
    let revoke = router().layer(from_fn_with_state(
        Arc::clone(&limits),
        crate::limits::revoke_place,
    ));
    let both = revoke
        .clone()
        .layer(from_fn_with_state(shed(), crate::limits::shed));
    let revokes = "/t/alpha/admin/leases/revoke";
    for (what, app, path, held) in [
        ("the main share", &by_shed, "/t/alpha/token", (1, 1, 0, 0)),
        (
            "the admin share",
            &by_shed,
            "/t/alpha/admin/audit",
            (1, 1, 1, 0),
        ),
        (
            "another listener",
            &by_admin,
            "/t/alpha/admin/audit",
            (0, 0, 1, 0),
        ),
        ("a revoke", &revoke, revokes, (0, 0, 0, 1)),
        ("a revoke on the main one", &both, revokes, (1, 1, 0, 1)),
    ] {
        let mut request = Request::post(path).body(Body::empty()).unwrap();
        request
            .extensions_mut()
            .insert(crate::tenant::RoutedTenant(Arc::clone(&s.alpha)));
        let sent = tokio::spawn(app.clone().oneshot(request));
        let carry = work.recv().await.unwrap();
        assert_eq!(in_use(), held, "{what}");
        sent.abort();
        assert!(sent.await.unwrap_err().is_cancelled(), "{what}");
        assert_eq!(in_use(), held, "{what}, gone");
        carry.run(|| assert_eq!(in_use(), held, "{what}, at work"));
        assert_eq!(in_use(), (0, 0, 0, 0), "{what}, over");
    }
}

/// On the main listener a tenant's revoke takes, from its arrival, one place of the tenants'
/// total and one of the global cap, and none of the tenant's shares before the gate; with either
/// in use it is `503`. On the other listeners it takes neither.
#[tokio::test]
async fn a_tenants_revoke_on_the_main_listener_counts_in_the_total_and_the_cap() {
    let s = Server::new(false).await;
    let limits = &s.state.limits;
    let (0, cap) = limits.main_places() else {
        panic!("a request is under way");
    };
    let token = tenant_op("alpha", "operator");
    for route in REVOKES {
        // Refused by the gate: one of the total alone.
        let [kept, admin, own, total] = limits.given_of("alpha");
        let (path, body) = revoke_of("alpha", route, &s.lease());
        let (status, _) = send(&s.main, "POST", &path, None, Some(body)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let now = limits.given_of("alpha");
        assert_eq!(now, [kept, admin, own, total + 1], "{route}");
        // Let in: a kept place too.
        let one = UnderWay::start(&s, &s.main, route).await;
        assert_eq!(limits.main_places(), (1, cap - 1), "{route}");
        let now = limits.given_of("alpha");
        assert_eq!(now, [kept + 1, admin, own, total + 2], "{route}");
        one.finish(&s).await;
        assert_eq!(limits.main_places(), (0, cap), "{route}");
    }
    for (at, app) in &s.serving {
        let on_main = *at == "main";
        for route in REVOKES {
            for whole in ["total", "cap"] {
                let total = (whole == "total").then(|| limits.take_tenants_total());
                let global = (whole == "cap").then(|| limits.take_global_cap());
                let lease = s.lease();
                let (path, body) = revoke_of("alpha", route, &lease);
                let (status, body) = post(app, &path, &token, body).await;
                let what = format!("{at} {route}, the {whole} in use: {body}");
                if on_main {
                    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{what}");
                    assert_eq!(body["code"], "overloaded", "{what}");
                } else {
                    assert_eq!(status, StatusCode::OK, "{what}");
                }
                assert_eq!(s.active(&lease), on_main, "{what}");
                drop((total, global));
            }
        }
    }
}

/// On a main listener that does not serve the admin routes a revoke's path is an unknown path,
/// and counts in the tenant's main share as any other: with that share in use it is `503`, else
/// `404`, and it takes nothing of the admins'.
#[tokio::test]
async fn a_main_listener_without_the_admin_routes_counts_a_revokes_path_in_the_main_share() {
    let s = Server::new(true).await;
    let limits = &s.state.limits;
    let token = tenant_op("alpha", "operator");
    let lease = s.lease();
    for route in REVOKES {
        let (path, body) = revoke_of("alpha", route, &lease);
        let [kept, admin, own, total] = limits.given_of("alpha");
        let (status, _) = post(&s.main, &path, &token, body.clone()).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{route}");
        let now = limits.given_of("alpha");
        assert_eq!(now, [kept, admin, own + 1, total + 1], "{route}");
        let held = limits.take_all_of("alpha");
        let (status, body) = post(&s.main, &path, &token, body).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{route}: {body}");
        drop(held);
    }
    assert!(s.active(&lease));
}

/// The default tenant's revokes take no place of any tenant's and none of the tenants' total,
/// and go through on every listener while alpha's places are all in use, on the main one with
/// the tenants' total in use too.
#[tokio::test]
async fn the_default_tenants_revokes_take_no_tenants_place() {
    let s = Server::new(false).await;
    let limits = &s.state.limits;
    let default = tenant(&s.state, "default").await;
    let held = (
        limits.take_admin_share_of("alpha"),
        limits.take_revokes_of("alpha"),
        limits.take_tenants_total(),
    );
    let before = limits.given_of("alpha");
    for (at, app) in &s.serving {
        for route in REVOKES {
            let lease = lease_of(&s.state, &default);
            let (path, body) = revoke_of("x", route, &lease);
            let path = path.trim_start_matches("/t/x");
            let (status, body) = post(app, path, &legacy(), body).await;
            assert_eq!(status, StatusCode::OK, "{at} {route}: {body}");
            assert!(!is_active(&s.state, &default, &lease), "{at} {route}");
        }
    }
    assert_eq!(limits.given_of("alpha"), before);
    let mut shares = limits.tenants_with_shares();
    shares.sort();
    assert_eq!(shares, ["alpha", "beta"]);
    drop(held);
}

/// Without tenancy a tenant's revoke path is an unknown path on every listener, no tenant has a
/// share, and the default tenant's revokes answer as ever.
#[tokio::test]
async fn without_tenancy_there_is_no_tenants_revoke() {
    for private in [true, false] {
        let mut f = Fixture::new();
        f.config.tenancy = None;
        f.config.admin.operators.clear();
        f.config.admin.listen = private.then(|| "127.0.0.1:0".parse().unwrap());
        f.config.admin.serve_on_main_listener = !private;
        f.config.admin_ui.allow_write = true;
        let state = Arc::new(AppState::from_config(&f.config).unwrap());
        let main = f.router(&state);
        let admin = crate::admin_router(Arc::clone(&state));
        let console = crate::admin_ui::router(Arc::clone(&state), &f.config);
        let default = tenant(&state, "default").await;
        for (at, app) in [("main", &main), ("admin", &admin), ("console", &console)] {
            for route in REVOKES {
                let lease = lease_of(&state, &default);
                let (path, body) = revoke_of("alpha", route, &lease);
                let (status, _) = post(app, &path, &legacy(), body.clone()).await;
                assert_eq!(status, StatusCode::NOT_FOUND, "{at} {route}");
                assert!(is_active(&state, &default, &lease), "{at} {route}");
                let path = path.trim_start_matches("/t/alpha");
                let (status, body) = post(app, path, &legacy(), body).await;
                let served = !(private && at == "main");
                let want = if served {
                    StatusCode::OK
                } else {
                    StatusCode::NOT_FOUND
                };
                assert_eq!(status, want, "{at} {route}: {body}");
                assert_eq!(is_active(&state, &default, &lease), !served, "{at} {route}");
            }
        }
        assert!(state.limits.tenants_with_shares().is_empty());
    }
}

/// The routes that pass the admin share before the gate are the two that carry
/// [`crate::limits::revoke_place`] after it, and each is a route the listeners mount.
#[test]
fn the_revoke_routes_are_the_mounted_ones() {
    let mounted: Vec<_> = TENANT_ROUTES
        .iter()
        .filter(|(_, route)| route.ends_with("/revoke"))
        .map(|(method, route)| {
            assert_eq!(*method, "POST");
            format!("/t/{{tenant}}{route}")
        })
        .collect();
    let mut named: Vec<_> = crate::limits::TENANT_REVOKE_ROUTES.to_vec();
    named.sort_unstable();
    let mut mounted: Vec<_> = mounted.iter().map(String::as_str).collect();
    mounted.sort_unstable();
    assert_eq!(named, mounted);
}
