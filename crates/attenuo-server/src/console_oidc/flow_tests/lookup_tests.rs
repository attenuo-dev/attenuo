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

    // While its look-up waits the request holds its turn, and its place.
    let lookups = h.oidc.sessions().lookups();
    let taken = lookups.take_all(false);
    let line = lookups.free().1;
    let asked = answer(&h, "GET", page, &session);
    let (got, ()) = tokio::join!(asked, async {
        while lookups.free().1 == line {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(turns.free().0, places - 1);
        drop(taken);
    });
    assert_eq!(got.0, StatusCode::OK);
    assert_eq!(turns.free(), (places, room));
}

/// With no turn to have at a tenant's admin share a request with a session's cookie gets the
/// `503 overloaded` of a full share, for every cookie that this server made, and nothing is
/// looked up. A cookie of another make, and the platform's own routes, need none.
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
    for cookie in [&session, &h.made_cookie(super::super::random32())] {
        assert_eq!(answer(&h, "GET", page, cookie).await, full);
    }
    let now = ["live", "none", "foreign", "overloaded"].map(|r| counted(&h, r));
    assert_eq!(now, found);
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
