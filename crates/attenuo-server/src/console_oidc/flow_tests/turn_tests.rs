//! Sign-ins in progress without a row in the store (ADR-0050): what a start writes, which login
//! cookies are refused before the provider is asked, one use, and the places and turns of the
//! callbacks.

use std::time::Instant;

use tower::ServiceExt;

use super::*;
use crate::console_oidc::{BROWSER_COOKIE, CALLBACK_PLACES, LOGIN_COOKIE, SESSION_COOKIE};

/// `GET /admin/ui/callback` of the sign-in `s` with `code`, from the client address `peer`.
fn callback_from(
    h: &H,
    peer: &str,
    s: &Started,
    code: &str,
) -> impl std::future::Future<Output = axum::response::Response> + Send + 'static {
    callback_with(h, peer, s, code, None)
}

/// [`callback_from`], of a browser that has this [`BROWSER_COOKIE`].
pub(super) fn callback_with(
    h: &H,
    peer: &str,
    s: &Started,
    code: &str,
    browser: Option<&str>,
) -> impl std::future::Future<Output = axum::response::Response> + Send + 'static {
    let mut cookies = format!("{LOGIN_COOKIE}={}", s.login_cookie);
    if let Some(value) = browser {
        cookies.push_str(&format!("; {BROWSER_COOKIE}={value}"));
    }
    let query = form_urlencoded::Serializer::new(String::new())
        .append_pair("code", code)
        .append_pair("state", &s.state)
        .finish();
    let mut request = axum::http::Request::get(format!("/admin/ui/callback?{query}"))
        .header("cookie", cookies)
        .header("x-forwarded-for", "203.0.113.9")
        .body(axum::body::Body::empty())
        .unwrap();
    let peer: std::net::SocketAddr = peer.parse().unwrap();
    request
        .extensions_mut()
        .insert(axum::extract::ConnectInfo(peer));
    let app = crate::admin_ui::router(h.state.clone(), &h.cfg);
    async move { app.oneshot(request).await.unwrap() }
}

/// What the metrics say of the callbacks at the open places: asking, waiting and refused.
fn callbacks(h: &H) -> (u64, u64, u64) {
    callbacks_of(h, "open")
}

/// What the metrics say of the callbacks at these places: asking, waiting and refused.
pub(super) fn callbacks_of(h: &H, places: &str) -> (u64, u64, u64) {
    let text = h.state.metrics.render();
    let of = |name: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(name)?.trim().parse().ok())
            .unwrap_or_else(|| panic!("{name} is not in the metrics"))
    };
    (
        of(&format!(
            "attenuo_console_sign_in_callbacks{{places=\"{places}\",state=\"asking\"}}"
        )),
        of(&format!(
            "attenuo_console_sign_in_callbacks{{places=\"{places}\",state=\"waiting\"}}"
        )),
        of(&format!(
            "attenuo_console_sign_ins_refused_total{{places=\"{places}\"}}"
        )),
    )
}

/// Wait until the callbacks that ask and that wait at the open places are these.
async fn callbacks_are(h: &H, asking: u64, waiting: u64) {
    callbacks_of_are(h, "open", asking, waiting).await;
}

/// Wait until the callbacks that ask and that wait at these places are so many.
pub(super) async fn callbacks_of_are(h: &H, places: &str, asking: u64, waiting: u64) {
    for _ in 0..3_000 {
        let now = callbacks_of(h, places);
        if (now.0, now.1) == (asking, waiting) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let now = callbacks_of(h, places);
    panic!("{places}: {now:?} and not {:?}", (asking, waiting));
}

pub(super) async fn code_of(r: axum::response::Response) -> String {
    let body = axum::body::to_bytes(r.into_body(), 1 << 16).await.unwrap();
    let v: Value = serde_json::from_slice(&body).unwrap();
    v["code"].as_str().unwrap().to_owned()
}

/// However many sign-ins and step-ups start, the store's file does not change, and every one of
/// them can be finished.
#[tokio::test]
async fn a_start_writes_nothing() {
    let h = H::start().await;
    let session = h.sign_in().await;
    let first = h.start_login().await;
    let file = rusqlite::Connection::open(&h.cfg.audit.sqlite_path).unwrap();
    let version = || -> i64 {
        // Changes with every commit of another connection.
        file.query_row("PRAGMA data_version", [], |r| r.get(0))
            .unwrap()
    };
    let before = version();
    for _ in 0..200 {
        h.start_login().await;
    }
    let up = h.start_step_up(&session).await;
    assert_eq!(version(), before, "a start wrote to the store");
    let code = h.idp.authorize(&first.location);
    let r = callback_from(&h, "192.0.2.1:1", &first, &code).await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    let code = h.idp.authorize(&up.location);
    let r = callback_from(&h, "192.0.2.1:1", &up, &code).await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    assert_ne!(version(), before);
}

/// A login cookie that is changed, too old, from the future, of another server or of another
/// client is refused before the provider is asked, and so is the `state` of another sign-in.
#[tokio::test]
async fn a_cookie_that_is_not_good_is_refused_before_the_provider_is_asked() {
    let h = H::start().await;
    let s = h.start_login().await;
    let code = h.idp.authorize(&s.location);
    let query = [("code", code.as_str()), ("state", s.state.as_str())];
    let mut changed = s.login_cookie.clone();
    let last = if changed.ends_with('A') { "E" } else { "A" };
    changed.replace_range(changed.len() - 1.., last);
    let now = h.state.now().unix_timestamp();
    let at = |started_at: i64| {
        h.oidc.sign_ins.start(&crate::console_oidc::SignInStart {
            started_at,
            counters: Default::default(),
            step_up: None,
        })
    };
    let mut refused = vec![("changed", changed, s.state.clone())];
    for (what, started_at) in [("old", now - 600), ("ahead", now + 120)] {
        let (cookie, values) = at(started_at);
        refused.push((what, cookie, values.state));
    }
    let other = H::start().await.start_login().await;
    refused.push(("another server's", other.login_cookie, other.state));
    for (what, cookie, state) in refused {
        let (st, c, _) = h
            .refused(&[("code", &code), ("state", &state)], Some(&cookie))
            .await;
        assert_eq!(
            (st, c.as_str()),
            (StatusCode::BAD_REQUEST, "console_login_state_invalid"),
            "{what}"
        );
    }
    assert_eq!(h.idp.token_calls(), 0);
    // Within the time the provider is asked.
    for (calls, started_at) in [(1, now - 540), (2, now + 60)] {
        let (cookie, values) = at(started_at);
        let (_, c, _) = h
            .refused(
                &[("code", "unknown"), ("state", &values.state)],
                Some(&cookie),
            )
            .await;
        assert_eq!(c, "console_login_code_refused");
        assert_eq!(h.idp.token_calls(), calls);
    }
    // And the sign-in the changed cookie was made from is as good as before.
    let r = h.callback(&query, Some(&s.login_cookie)).await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
}

/// The edges of the time a sign-in may take, which the clock of a server passes by itself.
#[test]
fn a_sign_in_has_ten_minutes_and_a_clock_may_be_a_minute_off() {
    let now = 1_800_000_000;
    let good = |started_at| crate::console_oidc::in_time(started_at, now);
    assert!(good(now) && good(now - 599) && good(now + 60));
    assert!(!good(now - 600) && !good(now + 61));
    assert!(!good(i64::MIN) && !good(i64::MAX));
}

/// Two callbacks of one sign-in give one session with a provider that takes a code twice: at
/// once, the second is refused and keeps the cookie; after the first, the store refuses it.
#[tokio::test]
async fn a_sign_in_is_used_once_whatever_the_provider_takes() {
    let h = H::start().await;
    h.idp.knobs(|k| k.reuse_codes = true);
    let s = h.start_login().await;
    let code = h.idp.authorize(&s.location);
    let hold = Arc::new(Hold::default());
    h.idp.knobs(|k| k.hold_token = Some(hold.clone()));
    let first = tokio::spawn(callback_from(&h, "192.0.2.1:1", &s, &code));
    hold.entered.notified().await;
    let second = callback_from(&h, "192.0.2.1:2", &s, &code).await;
    assert_eq!(second.status(), StatusCode::BAD_REQUEST);
    assert!(set_cookies(second.headers()).is_empty());
    assert_eq!(code_of(second).await, "console_login_state_invalid");
    assert_eq!(h.idp.token_calls(), 1);
    h.idp.knobs(|k| k.hold_token = None);
    hold.release.notify_one();
    assert_eq!(first.await.unwrap().status(), StatusCode::SEE_OTHER);
    // The provider gives an ID token for the code again, with the same nonce.
    let third = callback_from(&h, "192.0.2.1:3", &s, &code).await;
    assert_eq!(third.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        cookie_value(&set_cookies(third.headers()), LOGIN_COOKIE).as_deref(),
        Some("")
    );
    assert_eq!(code_of(third).await, "console_login_state_invalid");
    assert_eq!(h.idp.token_calls(), 2);
    assert_eq!(h.live().await, 1);
    let made: Vec<_> = h
        .records()
        .into_iter()
        .filter(|r| r.tool == "admin.console.login")
        .map(|r| r.decision)
        .collect();
    assert_eq!(
        made,
        [attenuo_core::Decision::Allow, attenuo_core::Decision::Deny]
    );
}

/// A callback that failed at the provider does not use its sign-in up: the browser that has the
/// cookie may come back with a code that is good.
#[tokio::test]
async fn a_failed_callback_does_not_use_the_sign_in_up() {
    let h = H::start().await;
    let s = h.start_login().await;
    let r = callback_from(&h, "192.0.2.1:1", &s, "unknown").await;
    assert_eq!(code_of(r).await, "console_login_code_refused");
    assert_eq!(h.used_sign_ins(), 0);
    let code = h.idp.authorize(&s.location);
    let r = callback_from(&h, "192.0.2.1:1", &s, &code).await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    assert_eq!(h.used_sign_ins(), 1);
}

/// With every place held by callbacks of one address and more of them waiting, the provider is
/// asked no more than the places allow, and the callback of another address has the next place.
/// Clients that go away while they wait leave no turn behind, and those that have a place go on.
#[tokio::test]
async fn an_address_that_sends_many_callbacks_holds_no_other_back() {
    let h = H::start().await;
    h.oidc.places.wait_for(Duration::from_secs(60));
    let hold = Arc::new(Hold::default());
    h.idp.knobs(|k| k.hold_token = Some(hold.clone()));
    let mut many = Vec::new();
    for _ in 0..CALLBACK_PLACES + 20 {
        let s = h.start_login().await;
        many.push(tokio::spawn(callback_from(
            &h,
            "198.51.100.7:1",
            &s,
            "unknown",
        )));
        tokio::task::yield_now().await;
    }
    let places = u64::try_from(CALLBACK_PLACES).unwrap();
    callbacks_are(&h, places, 20).await;
    assert_eq!(u64::from(h.idp.token_calls()), places);
    let s = h.start_login().await;
    let code = h.idp.authorize(&s.location);
    let other = tokio::spawn(callback_from(&h, "192.0.2.1:1", &s, &code));
    callbacks_are(&h, places, 21).await;
    // Two places come free: one goes to an older callback of the first address, one to this.
    h.idp.knobs(|k| k.hold_token = None);
    hold.release.notify_one();
    hold.release.notify_one();
    let r = tokio::time::timeout(Duration::from_secs(30), other)
        .await
        .expect("the other address had its turn")
        .unwrap();
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    assert!(cookie_value(&set_cookies(r.headers()), SESSION_COOKIE).is_some());
    // Every client goes away.
    for t in &many {
        t.abort();
    }
    for _ in 0..CALLBACK_PLACES {
        hold.release.notify_one();
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    callbacks_are(&h, 0, 0).await;
    assert_eq!(callbacks(&h).2, 0);
    h.sign_in().await;
}

/// A callback that gets no place in time is refused with a time to come back, and its sign-in
/// goes on when the page is loaded again. Here the provider asked for a pause.
#[tokio::test]
async fn without_a_place_the_sign_in_waits_for_a_reload() {
    let h = H::start().await;
    h.idp.knobs(|k| k.token_answer = Some((429, Some("13"))));
    let (st, c, _) = h.sign_in_refused().await;
    assert_eq!(
        (st, c.as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, "console_idp_unavailable")
    );
    h.idp.knobs(|k| k.token_answer = None);
    let s = h.start_login().await;
    let code = h.idp.authorize(&s.location);
    h.oidc.places.wait_for(Duration::from_secs(1));
    let r = callback_from(&h, "192.0.2.1:1", &s, &code).await;
    assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
    // What is left of the pause, and no less than an ordinary wait.
    let after = r.headers()["retry-after"].to_str().unwrap();
    assert!(
        (10..=13).contains(&after.parse::<u64>().unwrap()),
        "{after}"
    );
    assert!(
        set_cookies(r.headers()).is_empty(),
        "the login cookie stays"
    );
    assert_eq!(code_of(r).await, "console_sign_ins_full");
    assert_eq!(
        h.idp.token_calls(),
        1,
        "the provider was asked in its pause"
    );
    assert_eq!(callbacks(&h), (0, 0, 1));
    h.oidc.places.wait_for(Duration::from_secs(60));
    let r = callback_from(&h, "192.0.2.1:1", &s, &code).await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
}

/// A client that goes away while its callback waits leaves the sign-in as it was: the same page,
/// loaded again, ends it.
#[tokio::test]
async fn a_callback_that_went_away_while_it_waited_can_come_again() {
    let h = H::start().await;
    h.oidc.places.wait_for(Duration::from_secs(60));
    let hold = Arc::new(Hold::default());
    h.idp.knobs(|k| k.hold_token = Some(hold.clone()));
    let mut many = Vec::new();
    for _ in 0..CALLBACK_PLACES {
        let s = h.start_login().await;
        many.push(tokio::spawn(callback_from(
            &h,
            "198.51.100.7:1",
            &s,
            "unknown",
        )));
    }
    let places = u64::try_from(CALLBACK_PLACES).unwrap();
    callbacks_are(&h, places, 0).await;
    let s = h.start_login().await;
    let code = h.idp.authorize(&s.location);
    let gone = tokio::spawn(callback_from(&h, "192.0.2.1:1", &s, &code));
    callbacks_are(&h, places, 1).await;
    gone.abort();
    callbacks_are(&h, places, 0).await;
    h.idp.knobs(|k| k.hold_token = None);
    hold.release.notify_one();
    let r = callback_from(&h, "192.0.2.1:1", &s, &code).await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    for t in &many {
        t.abort();
    }
}

/// A place is for the time in which the provider is asked. A callback that then waits for the
/// store has given it back.
#[tokio::test]
async fn a_place_is_free_while_the_store_is_written() {
    let h = H::start().await;
    let s = h.start_login().await;
    let code = h.idp.authorize(&s.location);
    let hold = Arc::new(Hold::default());
    h.idp.knobs(|k| k.hold_token = Some(hold.clone()));
    let callback = tokio::spawn(callback_from(&h, "192.0.2.1:1", &s, &code));
    hold.entered.notified().await;
    callbacks_are(&h, 1, 0).await;
    let other = rusqlite::Connection::open(&h.cfg.audit.sqlite_path).unwrap();
    other.execute_batch("BEGIN IMMEDIATE").unwrap();
    let locked = Instant::now();
    hold.release.notify_one();
    // The store waits 5 seconds for another writer, so the callback runs that long after it gave
    // its place back, and is seen running unless this task did not run for as long.
    let (mut last, mut gap) = (Instant::now(), Duration::ZERO);
    while callbacks(&h).0 > 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
        gap = gap.max(last.elapsed());
        last = Instant::now();
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    gap = gap.max(last.elapsed());
    let ended = callback.is_finished();
    other.execute_batch("COMMIT").unwrap();
    let r = callback.await.unwrap();
    if gap < Duration::from_secs(2) {
        assert!(!ended, "the place was held until the callback ended");
    }
    if locked.elapsed() < Duration::from_secs(4) {
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
    }
}

/// `sign_in_calls_per_second` is the rate at which callbacks start to ask once the burst is
/// used up.
#[tokio::test]
async fn the_configured_rate_is_the_one_in_force() {
    // Less than when it is not set, so the time shows which of the two is in force.
    let h = H::start_with(|o| o.sign_in_calls_per_second = 1).await;
    h.oidc.places.wait_for(Duration::from_secs(60));
    let begin = Instant::now();
    let mut all = Vec::new();
    for i in 0..CALLBACK_PLACES + 3 {
        let s = h.start_login().await;
        all.push(callback_from(&h, &format!("192.0.2.{i}:1"), &s, "unknown"));
    }
    for r in futures_util::future::join_all(all).await {
        assert_eq!(code_of(r).await, "console_login_code_refused");
    }
    // Three more than the burst, one each second.
    let took = begin.elapsed();
    assert!(took >= Duration::from_millis(2_950), "{took:?}");
}

/// Sign-ins start at the counters of the last read, which is at most a second old. So one that
/// starts just after a revocation by another server is refused, and a second later one goes
/// through. A revocation by this server counts at once.
#[tokio::test]
async fn a_start_knows_the_counters_of_a_second_ago() {
    let h = H::start().await;
    h.sign_in().await;
    let read = Instant::now();
    h.oidc.sessions().forget_counters();
    h.start_login().await;
    rusqlite::Connection::open(&h.cfg.audit.sqlite_path)
        .unwrap()
        .execute(
            "INSERT INTO console_scim_state (id, change_counter, cancel_counter) VALUES (1, 0, 7) \
             ON CONFLICT (id) DO UPDATE SET cancel_counter = 7",
            [],
        )
        .unwrap();
    let s = h.start_login().await;
    // On a machine so slow that the second is over already, this start says nothing.
    if read.elapsed() < Duration::from_secs(1) {
        let code = h.idp.authorize(&s.location);
        let r = callback_from(&h, "192.0.2.1:1", &s, &code).await;
        assert_eq!(code_of(r).await, "console_login_state_invalid");
    }
    tokio::time::sleep(Duration::from_millis(1001)).await;
    h.sign_in().await;
    let now = h.state.now().unix_timestamp();
    h.oidc.sessions().revoke_all(now).await.unwrap();
    assert_eq!(h.live().await, 0);
    h.sign_in().await;
}
