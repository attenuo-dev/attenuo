//! The places kept for the callbacks of browsers that signed in here before, and of step-ups
//! (ADR-0050): whose they are, that a flood at the open places leaves them free, and that they
//! are no way around the bounds of the provider's calls.

use super::turn_tests::{callback_with, callbacks_of, callbacks_of_are, code_of};
use super::*;
use crate::console_oidc::places::{NoPlace, REFUSED_CODES_IN_A_ROW};
use crate::console_oidc::{
    code_refused, day_of, kept_place, BROWSER_COOKIE, CALLBACK_PLACES, KEPT_BURST, KEPT_PLACES,
    KEPT_PLACES_OF_TENANTS, KEPT_PLACES_PER_ACCOUNT, MAX_WAITING_KNOWN, SESSION_COOKIE,
};

/// The client address that everyone in a test has.
const PEER: &str = "198.51.100.7:1";

fn n(places: usize) -> u64 {
    u64::try_from(places).unwrap()
}

/// Wait until the provider was asked for `calls` codes in all.
async fn calls_are(h: &H, calls: usize) {
    let asked = async {
        while u64::from(h.idp.token_calls()) != n(calls) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let in_time = tokio::time::timeout(Duration::from_secs(20), asked).await;
    assert!(in_time.is_ok(), "{} calls", h.idp.token_calls());
}

impl H {
    /// The browser cookie of `subject`, made `days_ago`.
    fn browser_of(&self, subject: &str, tenants_only: bool, days_ago: i64) -> String {
        let account = self
            .oidc
            .sign_ins
            .account(&self.idp.issuer, subject, tenants_only);
        let today = day_of(self.state.now().unix_timestamp());
        self.oidc.sign_ins.browser(account, today - days_ago)
    }

    /// A callback with a code the provider does not know, in a task.
    async fn send(
        &self,
        browser: Option<&str>,
    ) -> tokio::task::JoinHandle<axum::response::Response> {
        let s = self.start_login().await;
        tokio::spawn(callback_with(self, PEER, &s, "unknown", browser))
    }

    /// Let the provider hold its answers, and the callbacks wait for as long as the test needs.
    fn hold(&self) -> Arc<Hold> {
        for places in [&self.oidc.places, &self.oidc.kept] {
            places.wait_for(Duration::from_secs(60));
        }
        let hold = Arc::new(Hold::default());
        self.idp.knobs(|k| k.hold_token = Some(hold.clone()));
        hold
    }

    /// Let the provider hold its answers, and take every open place, with 20 more waiting.
    async fn flood(
        &self,
    ) -> (
        Arc<Hold>,
        Vec<tokio::task::JoinHandle<axum::response::Response>>,
    ) {
        let hold = self.hold();
        let mut many = Vec::new();
        for _ in 0..CALLBACK_PLACES + 20 {
            many.push(self.send(None).await);
        }
        callbacks_of_are(self, "open", n(CALLBACK_PLACES), 20).await;
        (hold, many)
    }
}

/// A finished sign-in sets the cookie, of the account that signed in and of today; a step-up
/// sets none, and logout leaves it.
#[tokio::test]
async fn a_finished_sign_in_makes_the_browser_known() {
    let h = H::start().await;
    let s = h.start_login().await;
    assert!(cookie_value(&s.set_cookies, BROWSER_COOKIE).is_none());
    let code = h.idp.authorize(&s.location);
    let r = callback_with(&h, PEER, &s, &code, None).await;
    let set = set_cookies(r.headers());
    assert_cookie_flags(&set);
    let value = cookie_value(&set, BROWSER_COOKIE).unwrap();
    let sign_ins = &h.oidc.sign_ins;
    let want = h.browser_of("alice-0001", false, 0);
    assert_eq!(sign_ins.known(&value), sign_ins.known(&want));
    assert!(sign_ins.known(&value).is_some());
    let session = cookie_value(&set, SESSION_COOKIE).unwrap();
    let up = h.start_step_up(&session).await;
    assert!(cookie_value(&up.set_cookies, BROWSER_COOKIE).is_none());
    let code = h.idp.authorize(&up.location);
    let r = callback_with(&h, PEER, &up, &code, None).await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    let set = set_cookies(r.headers());
    assert!(cookie_value(&set, BROWSER_COOKIE).is_none());
    let csrf = h.csrf(&session).await;
    let r = h
        .session_req(reqwest::Method::POST, "/admin/ui/logout", &session)
        .header("origin", &h.origin)
        .header(super::super::CSRF_HEADER, &csrf)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert!(cookie_value(&set_cookies(r.headers()), BROWSER_COOKIE).is_none());
}

/// With every open place taken from the address that a known browser and a session share, both
/// end their sign-in at once.
#[tokio::test]
async fn a_known_browser_and_a_step_up_end_beside_a_flood() {
    let h = H::start().await;
    let session = h.sign_in().await;
    let (hold, many) = h.flood().await;
    calls_are(&h, 1 + CALLBACK_PLACES).await;
    h.idp.knobs(|k| k.hold_token = None);
    let s = h.start_login().await;
    let code = h.idp.authorize(&s.location);
    let known = h.browser_of("alice-0001", false, 0);
    let r = callback_with(&h, PEER, &s, &code, Some(&known)).await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    let up = h.start_step_up(&session).await;
    let code = h.idp.authorize(&up.location);
    // The browser cookie is not what a step-up is known by.
    let r = callback_with(&h, PEER, &up, &code, None).await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    let open = callbacks_of(&h, "open");
    assert_eq!(open, (n(CALLBACK_PLACES), 20, 0), "the flood went on");
    for t in &many {
        t.abort();
    }
    for _ in 0..CALLBACK_PLACES {
        hold.release.notify_one();
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    callbacks_of_are(&h, "open", 0, 0).await;
}

/// The provider has no more calls at once than the open and the kept places together, however
/// many known accounts come, and an account no more than its share of the kept ones.
#[tokio::test]
async fn the_provider_never_has_more_calls_than_the_places() {
    let h = H::start().await;
    let (_hold, mut all) = h.flood().await;
    let one = h.browser_of("one", false, 0);
    for _ in 0..KEPT_PLACES_PER_ACCOUNT + 2 {
        all.push(h.send(Some(&one)).await);
    }
    // It is one account, whether its roles came from tenants at that sign-in or not.
    let same = h.browser_of("one", true, 0);
    all.push(h.send(Some(&same)).await);
    callbacks_of_are(&h, "kept", n(KEPT_PLACES_PER_ACCOUNT), 3).await;
    for i in 0..KEPT_PLACES {
        let browser = h.browser_of(&format!("more-{i}"), false, 0);
        all.push(h.send(Some(&browser)).await);
    }
    let waiting = 3 + n(KEPT_PLACES_PER_ACCOUNT);
    callbacks_of_are(&h, "kept", n(KEPT_PLACES), waiting).await;
    callbacks_of_are(&h, "open", n(CALLBACK_PLACES), 20).await;
    calls_are(&h, 48).await;
    // Also when the rate would let one more start.
    tokio::time::sleep(Duration::from_millis(1_300)).await;
    callbacks_of_are(&h, "kept", n(KEPT_PLACES), waiting).await;
    assert_eq!(h.idp.token_calls(), 48);
    for t in &all {
        t.abort();
    }
}

/// Accounts of tenants have no more of the kept places together than theirs, so that an account
/// of the platform has one.
#[tokio::test]
async fn tenants_leave_kept_places_for_the_platform() {
    let h = H::start().await;
    h.hold();
    let mut all = Vec::new();
    for i in 0..KEPT_PLACES_OF_TENANTS + 4 {
        let browser = h.browser_of(&format!("tenant-{i}"), true, 0);
        all.push(h.send(Some(&browser)).await);
    }
    callbacks_of_are(&h, "kept", n(KEPT_PLACES_OF_TENANTS), 4).await;
    let platform = h.browser_of("platform", false, 0);
    all.push(h.send(Some(&platform)).await);
    callbacks_of_are(&h, "kept", n(KEPT_PLACES_OF_TENANTS) + 1, 4).await;
    for t in &all {
        t.abort();
    }
}

/// A provider that asks for a pause gets no more calls from the open places, and those of known
/// browsers still.
#[tokio::test]
async fn a_pause_of_the_open_places_leaves_the_kept_ones() {
    let h = H::start().await;
    h.oidc.places.wait_for(Duration::from_secs(60));
    h.idp.knobs(|k| k.token_answer = Some((429, Some("60"))));
    let known = h.browser_of("alice-0001", false, 0);
    // Asked from a kept place, it pauses the open ones as well.
    let r = h.send(Some(&known)).await.await.unwrap();
    assert_eq!(code_of(r).await, "console_idp_unavailable");
    h.idp.knobs(|k| k.token_answer = None);
    let stranger = h.send(None).await;
    callbacks_of_are(&h, "open", 0, 1).await;
    let s = h.start_login().await;
    let code = h.idp.authorize(&s.location);
    let r = callback_with(&h, PEER, &s, &code, Some(&known)).await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    assert_eq!(h.idp.token_calls(), 2);
    assert_eq!(callbacks_of(&h, "open"), (0, 1, 0));
    stranger.abort();
}

/// A cookie gives a kept place for 30 days, on a clock up to a day behind, and only as this
/// server made it.
#[tokio::test]
async fn a_browser_is_known_for_thirty_days() {
    let h = H::start().await;
    h.hold();
    let other = H::start().await;
    let mut changed = h.browser_of("a", false, 0);
    let last = if changed.ends_with('A') { "E" } else { "A" };
    changed.replace_range(changed.len() - 1.., last);
    let mut all = Vec::new();
    let mut want = (0, 0);
    for (what, browser, known) in [
        ("today", h.browser_of("a", false, 0), true),
        ("30 days", h.browser_of("b", false, 30), true),
        ("tomorrow", h.browser_of("c", false, -1), true),
        ("31 days", h.browser_of("d", false, 31), false),
        ("in two days", h.browser_of("e", false, -2), false),
        ("another server's", other.browser_of("f", false, 0), false),
        ("changed", changed, false),
        ("empty", String::new(), false),
    ] {
        all.push(h.send(Some(&browser)).await);
        if known {
            want.0 += 1;
        } else {
            want.1 += 1;
        }
        println!("{what}");
        callbacks_of_are(&h, "kept", want.0, 0).await;
        callbacks_of_are(&h, "open", want.1, 0).await;
    }
    for t in &all {
        t.abort();
    }
}

/// After three refused codes in a row the account of the cookie has no kept place, its session's
/// step-ups neither, and the log says so once. Another account keeps its own.
#[tokio::test]
async fn three_refused_codes_make_an_account_unknown() {
    #[derive(Clone, Default)]
    struct Buf(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Buf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let buf = Buf::default();
    let w = buf.clone();
    // The runtime of a test has one thread, so what a callback spawns writes here as well.
    let _log = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_writer(move || w.clone())
            .with_ansi(false)
            .finish(),
    );
    let h = H::start().await;
    let (alice, bob) = (
        h.browser_of("alice-0001", false, 0),
        h.browser_of("bob", false, 0),
    );
    let ask = |browser: &str, good: bool| {
        let browser = browser.to_owned();
        let h = &h;
        async move {
            let s = h.start_login().await;
            let code = if good {
                h.idp.authorize(&s.location)
            } else {
                "unknown".to_owned()
            };
            callback_with(h, PEER, &s, &code, Some(&browser)).await
        }
    };
    let warned = || {
        let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        text.lines()
            .filter(|l| l.contains(" WARN ") && l.contains("codes in a row"))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    // A good one between them begins the row again.
    for good in [false, false, true, false, false] {
        ask(&alice, good).await;
    }
    assert!(warned().is_empty(), "{:?}", warned());
    let session = h.sign_in().await;
    ask(&alice, false).await;
    let lines = warned();
    assert_eq!(lines.len(), 1, "{lines:?}");
    let tag = hex::encode(
        h.oidc
            .sign_ins
            .account(&h.idp.issuer, "alice-0001", false)
            .tag,
    );
    assert!(lines[0].contains(&format!("account={tag}")), "{lines:?}");
    assert!(!lines[0].contains("alice"), "{lines:?}");
    // The line of a finished sign-in has the same value beside the subject.
    let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    assert!(
        text.lines()
            .any(|l| l.contains(&format!("account={tag}")) && l.contains("sub=\"alice-0001\"")),
        "{text}"
    );
    h.hold();
    let mut all = vec![h.send(Some(&alice)).await];
    callbacks_of_are(&h, "open", 1, 0).await;
    let up = h.start_step_up(&session).await;
    // It goes by the account of its session, also beside the browser cookie of another one.
    let r = callback_with(&h, PEER, &up, "unknown", Some(&bob));
    all.push(tokio::spawn(r));
    callbacks_of_are(&h, "open", 2, 0).await;
    assert_eq!(callbacks_of(&h, "kept"), (0, 0, 0));
    all.push(h.send(Some(&bob)).await);
    callbacks_of_are(&h, "kept", 1, 0).await;
    for t in &all {
        t.abort();
    }
}

/// A known browser that finds the room of its places full is refused as another is, with its
/// login cookie kept, and counted there.
#[tokio::test]
async fn a_known_browser_without_a_place_comes_back_later() {
    let h = H::start().await;
    h.hold();
    let known = h.browser_of("a", false, 0);
    let mut all = Vec::new();
    for _ in 0..KEPT_PLACES_PER_ACCOUNT + MAX_WAITING_KNOWN {
        all.push(h.send(Some(&known)).await);
    }
    let full = (n(KEPT_PLACES_PER_ACCOUNT), n(MAX_WAITING_KNOWN));
    callbacks_of_are(&h, "kept", full.0, full.1).await;
    let r = h.send(Some(&known)).await.await.unwrap();
    assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(r.headers()["retry-after"], "10");
    assert!(set_cookies(r.headers()).is_empty());
    assert_eq!(code_of(r).await, "console_sign_ins_full");
    assert_eq!(callbacks_of(&h, "kept"), (full.0, full.1, 1));
    assert_eq!(callbacks_of(&h, "open"), (0, 0, 0));
    for t in &all {
        t.abort();
    }
}

/// The kept places start a burst of calls and then one a second, whatever `sign_in_calls_per_second`
/// says.
#[tokio::test]
async fn the_kept_places_have_a_rate_of_their_own() {
    let h = H::start_with(|o| o.sign_in_calls_per_second = 100).await;
    let begin = std::time::Instant::now();
    let mut all = Vec::new();
    for i in 0..KEPT_BURST + 2 {
        let browser = h.browser_of(&format!("account-{i}"), false, 0);
        all.push(h.send(Some(&browser)).await);
    }
    for t in all {
        assert_eq!(
            code_of(t.await.unwrap()).await,
            "console_login_code_refused"
        );
    }
    let took = begin.elapsed();
    assert!(took >= Duration::from_millis(1_900), "{took:?}");
}

/// Callbacks of an account that wait for a kept place are sent away once its third code was
/// refused, and use up none of the places' rate.
#[tokio::test]
async fn those_that_wait_when_an_account_becomes_unknown_get_no_kept_place() {
    let h = H::start().await;
    let hold = h.hold();
    let known = h.browser_of("a", false, 0);
    let mut all = Vec::new();
    for _ in 0..KEPT_PLACES_PER_ACCOUNT + 6 {
        all.push(h.send(Some(&known)).await);
    }
    callbacks_of_are(&h, "kept", n(KEPT_PLACES_PER_ACCOUNT), 6).await;
    // Two codes are refused, and the next two callbacks ask. With the third the others get none.
    for calls in [3, 4] {
        hold.release.notify_one();
        calls_are(&h, calls).await;
    }
    hold.release.notify_one();
    callbacks_of_are(&h, "kept", 1, 0).await;
    hold.release.notify_one();
    let mut codes = Vec::new();
    for t in all {
        let r = t.await.unwrap();
        let full = r.status() == StatusCode::SERVICE_UNAVAILABLE;
        if full {
            assert_eq!(r.headers()["retry-after"], "1");
            assert!(
                set_cookies(r.headers()).is_empty(),
                "the login cookie stays"
            );
        }
        let code = code_of(r).await;
        assert_eq!(full, code == "console_sign_ins_full", "{code}");
        codes.push(full);
    }
    assert_eq!(codes.iter().filter(|full| **full).count(), 4);
    assert_eq!(h.idp.token_calls(), 4);
    assert_eq!(h.oidc.kept.given(), 4);
}

/// One that was just given its place when the third code of the account was refused gives the
/// place back.
#[tokio::test]
async fn a_place_given_as_the_account_becomes_unknown_is_given_back() {
    let h = H::start().await;
    let account = h.oidc.sign_ins.account(&h.idp.issuer, "a", false);
    let first = kept_place(&h.oidc, &account).await.unwrap();
    let second = kept_place(&h.oidc, &account).await.unwrap();
    let third = kept_place(&h.oidc, &account);
    tokio::pin!(third);
    assert!(futures_util::poll!(&mut third).is_pending());
    // The place of the first goes to the third before that looks.
    drop(first);
    assert_eq!(h.oidc.kept.given(), 3);
    for _ in 0..REFUSED_CODES_IN_A_ROW {
        code_refused(&h.oidc, Some(account));
    }
    assert_eq!(third.await.unwrap_err(), NoPlace::now());
    assert_eq!(callbacks_of(&h, "kept"), (1, 0, 0));
    drop(second);
    assert_eq!(callbacks_of(&h, "kept"), (0, 0, 0));
}

/// A provider that refuses the console's own client says nothing of the account: it stays known.
#[tokio::test]
async fn a_refused_client_is_no_refused_code() {
    let h = H::start().await;
    let known = h.browser_of("a", false, 0);
    let client = Some("invalid_client");
    for error in [None, None, None, client, client, client] {
        h.idp.knobs(|k| {
            k.token_error = error;
            k.token_answer = error.is_none().then_some((401, None));
        });
        let r = h.send(Some(&known)).await.await.unwrap();
        assert_eq!(code_of(r).await, "console_login_code_refused");
    }
    h.idp.knobs(|k| *k = Knobs::default());
    h.hold();
    let waits = h.send(Some(&known)).await;
    callbacks_of_are(&h, "kept", 1, 0).await;
    waits.abort();
}
