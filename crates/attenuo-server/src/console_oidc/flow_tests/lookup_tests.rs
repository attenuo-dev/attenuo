//! The turns of the console's session look-ups ([`super::super::lookups`]), route by route: a
//! request whose cookie must be looked up waits for a turn or is answered `503 overloaded`, the
//! same for every cookie, while a request with no cookie to look up, and a sign-in or step-up
//! that is about to finish, go on.

use super::*;

/// Each kind of route whose gate looks a cookie up: the admin API's, a revoke, the console's
/// own, and another tenant's.
pub(super) const LOOKED_UP: &[(&str, &str)] = &[
    ("GET", "/admin/whoami"),
    ("GET", "/admin/audit"),
    ("POST", "/admin/leases/revoke"),
    ("POST", super::super::REVOKE_PATH),
    ("POST", super::super::STEP_UP_PATH),
    ("POST", "/admin/ui/logout"),
    ("GET", "/t/alpha/admin/audit"),
    ("POST", "/t/alpha/admin/leases/revoke"),
    ("POST", "/t/alpha/admin/leases/lse_none/revoke"),
];

/// The answer to `method path` with `cookie`: status, the headers but the date and
/// `Connection` (which a request with a body nobody read gets), and the body.
pub(super) async fn answer(
    h: &H,
    method: &str,
    path: &str,
    cookie: &str,
) -> (StatusCode, String, Value) {
    let mut req = h.session_req(method.parse().unwrap(), path, cookie);
    if method == "POST" {
        req = req.header("origin", &h.origin).json(&json!({}));
    }
    let r = req.send().await.unwrap();
    let mut headers: Vec<String> = r
        .headers()
        .iter()
        .filter(|(k, _)| ![header::DATE, header::CONNECTION].contains(*k))
        .map(|(k, v)| format!("{k}: {}", v.to_str().unwrap()))
        .collect();
    headers.sort();
    let status = r.status();
    (status, headers.join("\n"), r.json().await.unwrap())
}

pub(super) fn counted(h: &H, result: &str) -> u64 {
    let name = format!("attenuo_console_session_lookups_total{{result=\"{result}\"}} ");
    let text = h.state.metrics.render();
    let line = text.lines().find_map(|l| l.strip_prefix(&name));
    line.expect("the series is written").parse().unwrap()
}

/// With every turn and every place in the line taken, each route answers the same `503
/// overloaded`, for a live session and for a cookie of no session. A request with no cookie to
/// look up, with a token, or for a tenant that does not exist is answered as ever.
#[tokio::test]
async fn a_cookie_that_cannot_be_looked_up_is_overloaded_on_every_route() {
    let h = tenant_views_tests::start("alpha-op-of-the-look-up-tests").await;
    let session = h.sign_in().await;
    let made_up = h.made_cookie(super::super::random32());
    let taken = h.oidc.sessions().lookups().take_all(true);
    let before = counted(&h, "overloaded");
    let mut asked = 0;
    let mut first = None;
    for (method, path) in LOOKED_UP {
        for cookie in [&session, &made_up] {
            let got = answer(&h, method, path, cookie).await;
            asked += 1;
            assert_eq!(got.0, StatusCode::SERVICE_UNAVAILABLE, "{path}: {got:?}");
            assert_eq!(got.2["error"], "temporarily_unavailable", "{path}");
            assert_eq!(got.2["error_description"], "overloaded", "{path}");
            assert!(got.1.contains("retry-after: 1"), "{path}: {}", got.1);
            assert_eq!(first.get_or_insert_with(|| got.clone()), &got, "{path}");
        }
    }
    assert_eq!(counted(&h, "overloaded"), before + asked);
    assert_eq!(counted(&h, "none"), 0);

    // No look-up, so no turn.
    let r = client().get(h.url("/admin/whoami")).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let (status, _, _) = answer(&h, "GET", "/admin/whoami", "not-a-session-id").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = answer(&h, "GET", "/t/no-such-tenant/admin/audit", &session).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let r = client().get(h.url("/admin/whoami")).bearer_auth(ADMIN);
    assert_eq!(r.send().await.unwrap().status(), StatusCode::OK);
    assert_eq!(counted(&h, "overloaded"), before + asked);

    // The session was not touched by any of it.
    drop(taken);
    let live = counted(&h, "live");
    assert_eq!(h.whoami(&session).await.0, StatusCode::OK);
    assert_eq!(h.whoami(&made_up).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!((counted(&h, "live"), counted(&h, "none")), (live + 1, 1));
}

/// With every turn taken a look-up waits in the line, on each route, and goes on as soon as one
/// is given back.
#[tokio::test]
async fn a_look_up_waits_for_its_turn_on_every_route() {
    let h = tenant_views_tests::start("alpha-op-of-the-waiting-tests").await;
    let lookups = h.oidc.sessions().lookups().clone();
    let made_up = h.made_cookie(super::super::random32());
    let (turns, room) = lookups.free();
    for (method, path) in LOOKED_UP {
        let taken = lookups.take_all(false);
        let asked = answer(&h, method, path, &made_up);
        let released = async {
            while lookups.free().1 == room {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            assert_eq!(lookups.free(), (0, room - 1), "{path}");
            drop(taken);
        };
        let both = async { tokio::join!(asked, released) };
        let ((status, _, body), ()) = tokio::time::timeout(Duration::from_secs(20), both)
            .await
            .unwrap_or_else(|_| panic!("{method} {path} did not wait for a turn"));
        assert!(status.is_client_error(), "{path}: {status} {body}");
        assert_eq!(lookups.free(), (turns, room), "{path}");
    }
}

/// `path`, asked with `session` while every turn is taken: when it waits, `meanwhile` runs, and
/// then the turns are given back.
pub(super) async fn waited(
    h: &H,
    (method, path): (&str, &str),
    session: &str,
    meanwhile: impl FnOnce(),
) -> (StatusCode, Value) {
    let csrf = h.csrf(session).await;
    let lookups = h.oidc.sessions().lookups().clone();
    let room = lookups.free().1;
    let taken = lookups.take_all(false);
    let mut asked = h
        .session_req(method.parse().unwrap(), path, session)
        .header(super::super::CSRF_HEADER, csrf);
    if method == "POST" {
        asked = asked.header("origin", &h.origin).json(&json!({}));
    }
    let released = async {
        while lookups.free().1 == room {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        meanwhile();
        drop(taken);
    };
    let both = async { tokio::join!(asked.send(), released) };
    let (r, ()) = tokio::time::timeout(Duration::from_secs(20), both)
        .await
        .unwrap_or_else(|_| panic!("{method} {path} did not wait for a turn"));
    let r = r.unwrap();
    (r.status(), r.json().await.unwrap())
}

/// The clock is read again after a look-up that waited: a sign-in too old for a step-up route
/// by then needs a step-up, and a session that ended while the first look-up of a tenant's
/// route waited has ended for the second.
#[tokio::test]
async fn the_time_a_look_up_waited_counts() {
    let h = tenant_views_tests::start("alpha-op-of-the-clock-tests").await;
    h.idp.claims(|c| {
        c.insert("groups".into(), json!(["staff"]));
        c.insert("team".into(), json!(["alpha-ops"]));
    });
    let session = h.sign_in().await;
    // With no selector in its body the revoke is refused by its handler, so past the gate.
    let revoke = ("POST", "/admin/leases/revoke");
    let (status, body) = waited(&h, revoke, &session, || ()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let later = |seconds| h.clock.advance(Duration::from_secs(seconds));
    let (status, body) = waited(&h, revoke, &session, || later(301)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["code"], "step_up_required", "{body}");

    let audit = ("GET", "/t/alpha/admin/audit");
    // ManualClock also advances with real time. Leave a minute for the live request.
    // The paused-clock test in sessions.rs covers the last second of the idle window.
    let (status, body) = waited(&h, audit, &session, || later(14 * 60)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let none = counted(&h, "none");
    let (status, body) = waited(&h, audit, &session, || later(901)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["code"], "console_session_invalid", "{body}");
    assert_eq!(counted(&h, "none"), none + 1);

    // The same for one in use until its last minute, which ends with the time in its cookie.
    let session = h.sign_in().await;
    let ends_at = h.oidc.sign_ins.open_session(&session).unwrap().ends_at;
    loop {
        let left = u64::try_from(ends_at - h.state.now().unix_timestamp()).unwrap();
        later((left - 50).min(14 * 60));
        assert_eq!(h.whoami(&session).await.0, StatusCode::OK);
        if left <= 14 * 60 {
            break;
        }
    }
    let (status, body) = waited(&h, audit, &session, || later(51)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["code"], "console_session_invalid", "{body}");
}

/// The turns at the admin share of `alpha`, which the console's requests take.
fn turns_at_alpha(h: &H) -> super::super::lookups::AccountTurns {
    let new = |places| h.oidc.sessions().lookups().at_admin_share(places);
    h.state.limits.console_turns("alpha", new).unwrap()
}

/// One account has its part of a tenant's admin share at a time. Its next request waits for its
/// turn and goes on when one comes back, while another account, a token and a revoke are let in.
/// The turn is held for the whole request, as the place is.
#[tokio::test]
async fn an_account_takes_turns_at_a_tenants_admin_share() {
    let token = "alpha-op-of-the-admin-turn-tests";
    let h = tenant_views_tests::start(token).await;
    h.idp.claims(|c| {
        c.insert("team".into(), json!(["alpha-ops"]));
    });
    let session = h.sign_in().await;
    let page = "/t/alpha/admin/whoami";
    assert_eq!(answer(&h, "GET", page, &session).await.0, StatusCode::OK);
    let turns = turns_at_alpha(&h);
    let (places, room) = turns.free();
    let said = h.oidc.sign_ins.open_session(&session).unwrap();
    let asks = super::super::lookups::Asks {
        account: said.account,
        ..ANYONE
    };
    let mut held = Vec::new();
    for _ in 0..(places / 4).max(2) {
        held.push(turns.turn(asks).await.unwrap());
    }
    assert!(held.len() < places);
    let waits = answer(&h, "GET", page, &session);
    let meanwhile = async {
        while turns.free().1 == room {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        // The turns held here have no places, and nor has who waits.
        assert_eq!(h.state.limits.admin_share_of("alpha"), Some((0, places)));
        let cookies = &h.oidc.sign_ins;
        // One of this account whose time has passed waits for nothing.
        let ends_at = h.state.now().unix_timestamp();
        let over = cookies.session(&super::super::SessionCookie { ends_at, ..said });
        let (status, _, body) = answer(&h, "GET", page, &over).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        let account = cookies.session_account(&h.idp.issuer, "bob");
        let other = cookies.session(&super::super::SessionCookie { account, ..said });
        let (status, _, body) = answer(&h, "GET", page, &other).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        let r = client().get(h.url(page)).bearer_auth(token);
        assert_eq!(r.send().await.unwrap().status(), StatusCode::OK);
        let (status, _, body) = answer(&h, "POST", "/t/alpha/admin/leases/revoke", &session).await;
        assert!(status.is_client_error(), "{status} {body}");
        assert_eq!(turns.free().1, room - 1, "it still waits");
        drop(held);
    };
    let both = async { tokio::join!(waits, meanwhile) };
    let ((status, _, body), ()) = tokio::time::timeout(Duration::from_secs(20), both)
        .await
        .expect("it waits for a turn of its account");
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(turns.free(), (places, room));

    // While its handler waits for the body the request holds its turn and its place.
    let csrf = h.csrf(&session).await;
    let addr = h.console.addr;
    let mut asked = tokio::net::TcpStream::connect(addr).await.unwrap();
    let head = format!(
        "POST /t/alpha/admin/policies/evaluate HTTP/1.1\r\nhost: {addr}\r\norigin: {}\r\n\
         cookie: {}={session}\r\n{}: {csrf}\r\ncontent-type: application/json\r\n\
         content-length: 9\r\n\r\n",
        h.origin,
        super::super::SESSION_COOKIE,
        super::super::CSRF_HEADER,
    );
    tokio::io::AsyncWriteExt::write_all(&mut asked, head.as_bytes())
        .await
        .unwrap();
    let in_use = || {
        let (used, size) = h.state.limits.admin_share_of("alpha").unwrap();
        (used, size - turns.free().0)
    };
    until(|| in_use() == (1, 1)).await;
    drop(asked);
    until(|| in_use() == (0, 0)).await;
    assert_eq!(turns.free(), (places, room));
}

/// What each kind of caller gets at a tenant's routes, on the console and on a listener with no
/// sessions. A session that does not reach the tenant gets the whole answer of a tenant that
/// does not exist, and so does a cookie of no session.
#[tokio::test]
async fn the_answers_at_a_tenants_routes() {
    let token = "alpha-op-of-the-answer-tests";
    let h = tenant_views_tests::start(token).await;
    let stranger = h.sign_in().await;
    h.idp.claims(|c| {
        c.insert("team".into(), json!(["alpha-ops"]));
    });
    let session = h.sign_in().await;
    let said = h.oidc.sign_ins.open_session(&session).unwrap();
    let ends_at = h.state.now().unix_timestamp();
    let over = super::super::SessionCookie { ends_at, ..said };
    let over = h.oidc.sign_ins.session(&over);
    let none = h.made_cookie(super::super::random32());
    let routes = [
        ("GET", "/admin/whoami", (200, "")),
        ("GET", "/admin/audit", (403, "console_csrf_mismatch")),
        (
            "GET",
            "/admin/leases/lse_none",
            (403, "console_csrf_mismatch"),
        ),
        (
            "POST",
            "/admin/policies/evaluate",
            (403, "console_csrf_mismatch"),
        ),
        (
            "POST",
            "/admin/leases/revoke",
            (403, "console_csrf_mismatch"),
        ),
        (
            "POST",
            "/admin/leases/lse_none/revoke",
            (403, "console_csrf_mismatch"),
        ),
    ];
    let code = |v: &Value| v["code"].as_str().unwrap_or_default().to_owned();
    for (method, path, (status, with_role)) in routes {
        let (alpha, nobody) = (format!("/t/alpha{path}"), format!("/t/nobody{path}"));
        let unknown = answer(&h, method, &nobody, &session).await;
        assert_eq!(unknown.0, StatusCode::NOT_FOUND);
        assert_eq!(code(&unknown.2), "tenant_unknown");
        for (who, cookie) in [
            ("no role", stranger.as_str()),
            ("no session", &none),
            ("ended", &over),
            ("foreign", "v1.none-of-ours"),
        ] {
            let got = answer(&h, method, &alpha, cookie).await;
            assert_eq!(got, unknown, "{method} {path} {who}");
        }
        let got = answer(&h, method, &alpha, &session).await;
        assert_eq!(
            (got.0.as_u16(), code(&got.2).as_str()),
            (status, with_role),
            "{path}"
        );

        for (at, listener) in [("console", &h.console), ("admin", &h.admin)] {
            let ask = |bearer: Option<&str>, cookie: Option<&str>| {
                let mut r = client().request(method.parse().unwrap(), listener.url(&alpha));
                if method == "POST" {
                    r = r.header("origin", &h.origin).json(&json!({}));
                }
                if let Some(cookie) = cookie {
                    r = r.header(
                        "cookie",
                        format!("{}={cookie}", super::super::SESSION_COOKIE),
                    );
                }
                match bearer {
                    Some(token) => r.bearer_auth(token),
                    None => r,
                }
                .send()
            };
            let bare = ask(None, None).await.unwrap();
            assert_eq!(bare.status(), StatusCode::UNAUTHORIZED, "{at} {path}");
            let alone = ask(Some(token), None).await.unwrap();
            let beside = ask(Some(token), Some(&stranger)).await.unwrap();
            assert_eq!(alone.status(), beside.status(), "{at} {path}");
            assert!(
                ![401, 403, 503].contains(&alone.status().as_u16()),
                "{at} {path}"
            );
            if at == "admin" {
                let cookie = ask(None, Some(&session)).await.unwrap();
                assert_eq!(cookie.status(), StatusCode::UNAUTHORIZED, "{path}");
            }
        }
    }
}

/// A request that had to wait for its turn is looked up again after the wait, before it has a
/// place: a session revoked meanwhile is refused.
#[tokio::test]
async fn a_session_revoked_while_it_waits_for_a_turn_is_refused() {
    let h = tenant_views_tests::start("alpha-op-of-the-revoked-tests").await;
    h.idp.claims(|c| {
        c.insert("team".into(), json!(["alpha-ops"]));
    });
    let session = h.sign_in().await;
    let page = "/t/alpha/admin/whoami";
    assert_eq!(answer(&h, "GET", page, &session).await.0, StatusCode::OK);
    let turns = turns_at_alpha(&h);
    let (_, room) = turns.free();
    let taken = turns.take_all(false);
    let (got, ()) = tokio::join!(answer(&h, "GET", page, &session), async {
        until(|| turns.free().1 < room).await;
        let id = super::super::sha256(&session_id(&session));
        assert!(h.oidc.sessions().delete(id).await.unwrap());
        drop(taken);
    });
    assert_eq!(got.0, StatusCode::NOT_FOUND, "{got:?}");
    assert_eq!(got.2["code"], "tenant_unknown", "{got:?}");
}

/// A session that is revoked, or whose role there is taken away, while its request waits for
/// the tenant's state to be built is refused.
#[tokio::test]
async fn a_session_is_looked_up_again_after_a_wait_for_the_tenants_state() {
    for case in ["nothing", "revoked", "no role"] {
        let h = tenant_views_tests::start("alpha-op-of-the-build-tests").await;
        h.idp.claims(|c| {
            c.insert("team".into(), json!(["alpha-ops"]));
            c.insert("groups".into(), json!(["staff"]));
        });
        let session = h.sign_in().await;
        let (go, wait) = std::sync::mpsc::channel::<()>();
        let wait = std::sync::Mutex::new(wait);
        let builds = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = Arc::clone(&builds);
        *h.state.tenants().build_hook.lock().unwrap() = Some(Arc::new(move |at: &str| {
            if at == "alpha" && seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                let _ = wait.lock().unwrap().recv();
            }
        }));
        let live = counted(&h, "live");
        let page = "/t/alpha/admin/whoami";
        let (got, ()) = tokio::join!(answer(&h, "GET", page, &session), async {
            until(|| builds.load(std::sync::atomic::Ordering::SeqCst) == 1).await;
            assert_eq!(counted(&h, "live"), live + 1);
            match case {
                "revoked" => {
                    let id = super::super::sha256(&session_id(&session));
                    assert!(h.oidc.sessions().delete(id).await.unwrap());
                }
                "no role" => tenant_views_tests::take_alphas_role_away(&h).await,
                _ => {}
            }
            go.send(()).unwrap();
        });
        if case == "nothing" {
            assert_eq!(got.0, StatusCode::OK, "{case}: {got:?}");
            assert_eq!(counted(&h, "live"), live + 2);
        } else {
            assert_eq!(got.0, StatusCode::NOT_FOUND, "{case}: {got:?}");
            assert_eq!(got.2["code"], "tenant_unknown", "{case}: {got:?}");
        }
    }
}

/// Every admin route of a tenant but the revokes needs a place of its admin share, and a method
/// that a route does not serve needs none: it is answered as for any other segment, whoever asks.
#[tokio::test]
async fn a_method_that_is_not_served_takes_nothing_of_the_tenant() {
    let token = "alpha-op-of-the-method-tests";
    let h = tenant_views_tests::start(token).await;
    let stranger = h.sign_in().await;
    h.idp.claims(|c| {
        c.insert("team".into(), json!(["alpha-ops"]));
    });
    let session = h.sign_in().await;
    let ask = |method: &str, url: String, cookie: Option<&str>, bearer: bool| {
        let mut r = client().request(method.parse().unwrap(), url);
        if let Some(cookie) = cookie {
            r = r.header(
                "cookie",
                format!("{}={cookie}", super::super::SESSION_COOKIE),
            );
            r = r.header("origin", &h.origin);
        }
        if bearer {
            r = r.bearer_auth(token);
        }
        async move {
            let r = r.send().await.unwrap();
            let mut headers = r.headers().clone();
            headers.remove(header::DATE);
            (r.status(), headers, r.text().await.unwrap())
        }
    };
    let share = h.state.limits.take_admin_share_of("alpha");
    let source = include_str!("../../tenancy/admin_routes.rs");
    let routes = crate::operators::mounted_routes(&[source], false);
    let routes: Vec<_> = routes
        .iter()
        .filter_map(|(m, p)| Some((m.as_str(), p.strip_prefix("/t/{tenant}")?)))
        .collect();
    assert!(routes.len() > 10, "{routes:?}");
    for (method, path) in routes {
        let path: Vec<&str> = path
            .split('/')
            .map(|s| if s.starts_with('{') { "1" } else { s })
            .collect();
        let path = path.join("/");
        let revoke = path.ends_with("/revoke");
        for listener in [&h.console, &h.admin] {
            let full = ask(method, listener.url(&format!("/t/alpha{path}")), None, true).await;
            let busy = full.0 == StatusCode::SERVICE_UNAVAILABLE;
            assert_eq!(busy, !revoke, "{method} {path} {full:?}");
            for other in ["DELETE", "OPTIONS"] {
                let of = |segment: &str| listener.url(&format!("/t/{segment}{path}"));
                let any = ask(other, of("nobody"), None, false).await;
                assert_eq!(any.0, StatusCode::METHOD_NOT_ALLOWED, "{other} {path}");
                for cookie in [None, Some(&*session), Some(&*stranger)] {
                    let got = ask(other, of("alpha"), cookie, false).await;
                    assert_eq!(got, any, "{other} {path}");
                }
            }
        }
    }
    drop(share);
}

/// Wait until `done`, at most 20 seconds.
async fn until(done: impl Fn() -> bool) {
    let waited = async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), waited)
        .await
        .expect("it did not come");
}

/// Whether a session reaches the tenant of the path is known before the request takes anything
/// of the tenant: while the look-up waits it holds no turn and no place there, and a session
/// with no role there, or a cookie of no session, is answered as for an unknown tenant also when
/// the tenant has no turn and no place left. One that reaches it is looked up once in all.
#[tokio::test]
async fn a_session_that_does_not_reach_the_tenant_takes_nothing_of_it() {
    let h = tenant_views_tests::start("alpha-op-of-the-reach-tests").await;
    let stranger = h.sign_in().await;
    h.idp.claims(|c| {
        c.insert("team".into(), json!(["alpha-ops"]));
    });
    let session = h.sign_in().await;
    let page = "/t/alpha/admin/whoami";
    assert_eq!(h.whoami(&stranger).await.0, StatusCode::OK);
    // The first request of the tenant waits for its state to be built.
    assert_eq!(answer(&h, "GET", page, &session).await.0, StatusCode::OK);
    // One look-up for a request, a revoke too, and one more to write its use down.
    let revoke = "/t/alpha/admin/leases/revoke";
    for (later, lookups) in [(0, 1), (super::super::TOUCH_EVERY_SECONDS, 2), (0, 1)] {
        h.clock
            .advance(Duration::from_secs(later.try_into().unwrap()));
        let live = counted(&h, "live");
        assert_eq!(answer(&h, "GET", page, &session).await.0, StatusCode::OK);
        assert_eq!(counted(&h, "live"), live + lookups);
        let got = answer(&h, "POST", revoke, &session).await;
        assert_eq!(got.2["code"], "console_csrf_mismatch", "{got:?}");
        assert_eq!(counted(&h, "live"), live + lookups + 1);
    }

    let turns = turns_at_alpha(&h);
    let (free, places) = (turns.free(), turns.places());
    let lookups = h.oidc.sessions().lookups();
    for (cookie, status) in [
        (&session, StatusCode::OK),
        (&stranger, StatusCode::NOT_FOUND),
    ] {
        let line = lookups.free().1;
        let taken = lookups.take_all(false);
        let (got, ()) = tokio::join!(answer(&h, "GET", page, cookie), async {
            until(|| lookups.free().1 < line).await;
            assert_eq!(turns.free(), free);
            assert_eq!(h.state.limits.admin_share_of("alpha"), Some((0, places)));
            drop(taken);
        });
        assert_eq!(got.0, status, "{got:?}");
    }

    let unknown = answer(&h, "GET", "/t/nobody/admin/whoami", &stranger).await;
    assert_eq!(unknown.0, StatusCode::NOT_FOUND);
    let none = h.made_cookie(super::super::random32());
    let share = h.state.limits.take_admin_share_of("alpha");
    for turns_too in [false, true] {
        let taken = turns_too.then(|| turns.take_all(true));
        for cookie in [&stranger, &none] {
            for (method, path) in [
                ("GET", page),
                ("GET", "/t/alpha/admin/audit/verify"),
                ("POST", "/t/alpha/admin/policies/reload"),
            ] {
                let got = answer(&h, method, path, cookie).await;
                assert_eq!((got.0, &got.2), (unknown.0, &unknown.2), "{method} {path}");
            }
        }
        let got = answer(&h, "GET", page, &session).await;
        assert_eq!(got.0, StatusCode::SERVICE_UNAVAILABLE, "{got:?}");
        drop(taken);
    }
    drop(share);
    assert_eq!(answer(&h, "GET", page, &session).await.0, StatusCode::OK);
}

/// With no turn to have at a tenant's admin share a request of a session that reaches the tenant
/// gets the `503 overloaded` of a full share, after the one look-up that says so. Any other
/// cookie, and the platform's own routes, need none.
#[tokio::test]
async fn with_no_turn_at_the_admin_share_it_is_overloaded() {
    let token = "alpha-op-of-the-full-share-tests";
    let h = tenant_views_tests::start(token).await;
    h.idp.claims(|c| {
        c.insert("team".into(), json!(["alpha-ops"]));
    });
    let session = h.sign_in().await;
    let page = "/t/alpha/admin/whoami";
    let places = h.state.limits.take_admin_share_of("alpha");
    let full = answer(&h, "GET", page, &session).await;
    assert_eq!(full.0, StatusCode::SERVICE_UNAVAILABLE, "{full:?}");
    drop(places);
    let found = ["live", "none", "foreign", "overloaded"].map(|r| counted(&h, r));
    let taken = turns_at_alpha(&h).take_all(true);
    assert_eq!(answer(&h, "GET", page, &session).await, full);
    let now = ["live", "none", "foreign", "overloaded"].map(|r| counted(&h, r));
    assert_eq!(now, [found[0] + 1, found[1], found[2], found[3]]);
    // With a token beside the cookie the token counts.
    let r = h.session_req(reqwest::Method::GET, page, &session);
    let r = r.bearer_auth(token).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let (status, _, body) = answer(&h, "GET", page, "v1.none-of-ours").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(h.whoami(&session).await.0, StatusCode::OK);
    drop(taken);
    assert_eq!(answer(&h, "GET", page, &session).await.0, StatusCode::OK);
}

/// A sign-in and a step-up that wrote their session, and look whether the store kept it, need no
/// turn: with none to have they end as made, and are recorded so.
#[tokio::test]
async fn a_sign_in_that_is_about_to_finish_needs_no_turn() {
    let h = H::start().await;
    let lookups = h.oidc.sessions().lookups().clone();
    let taken = lookups.take_all(true);
    h.oidc.sessions().fail_after_commit("finish");
    let session = h.sign_in().await;
    drop(taken);

    let s = h.start_step_up(&session).await;
    let code = h.idp.authorize(&s.location);
    let taken = lookups.take_all(true);
    h.oidc.sessions().fail_after_commit("step_up");
    let query = [("code", code.as_str()), ("state", s.state.as_str())];
    let r = h.callback(&query, Some(&s.login_cookie)).await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER, "{:?}", r.text().await);
    drop(taken);
    assert_eq!(h.whoami(&session).await.0, StatusCode::OK);
}

/// A look-up that the store does not answer is counted as failed, and is no missing session.
#[tokio::test]
async fn a_look_up_the_store_fails_is_counted_as_failed() {
    let h = H::start().await;
    let session = h.sign_in().await;
    rusqlite::Connection::open(h.dir.path().join("audit.sqlite"))
        .unwrap()
        .execute_batch("ALTER TABLE console_sessions RENAME TO set_aside")
        .unwrap();
    let (status, body) = h.whoami(&session).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    let counts = ["live", "none", "overloaded", "failed"].map(|r| counted(&h, r));
    assert_eq!(counts, [0, 0, 0, 1]);
}
