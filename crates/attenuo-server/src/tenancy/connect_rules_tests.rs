//! More of the connect pages through a whole server: what ends a sign-in under way, where the pages
//! may ask, how much may wait, and what each page shows and says. The provider, the browser and the
//! server are those of the module above.

use std::sync::atomic::Ordering;

use attenuo_audit::{ConnectionChange, ConnectionCredential, ConnectionUser, NewConnectionId};

use super::super::user_exchange_tests::{give_new_entries, hold};
use super::*;

const OVER: &str = "This sign-in is over";

/// A sign-in of `browser` at alpha that is at the provider: the address it comes back to.
async fn under_way(bed: &Bed, browser: &mut Browser) -> String {
    let to = bed.begin(browser, "alpha", "company").await;
    bed.idp("company").sign_in(&to, json!({})).url()
}

// --- what ends a sign-in ----------------------------------------------------------------------

/// A sign-in that was at the provider when its tenant was disabled, or when the settings of its
/// entry changed, has ended for good, also when the tenant is served again or the settings are put
/// back before the browser comes back. No code is sent. A new sign-in ends well.
#[tokio::test]
async fn a_sign_in_does_not_outlive_its_tenant_or_its_settings() {
    let changed = "name = \"company\"\nscopes = [\"openid\"]\n";
    for (what, before, meanwhile) in [
        ("disabled", "", "enabled = false\n"),
        ("scopes", "name = \"company\"\n", changed),
    ] {
        // With a state built in between, and with none.
        for asked_between in [false, true] {
            let bed = Bed::new().await;
            let mut late = Browser::default();
            let url = under_way(&bed, &mut late).await;
            for (from, to) in [(before, meanwhile), (meanwhile, before)] {
                bed.f.edit_tenant("alpha", |t| t.replacen(from, to, 1));
                bed.reload().await;
                if asked_between {
                    bed.home(&mut Browser::default(), "alpha").await;
                }
            }
            let page = late.get(&bed.app, &url).await;
            assert_refused(&page, StatusCode::BAD_REQUEST, OVER);
            assert_eq!(bed.idp("company").asked(), 0, "{what}");
            assert_eq!(bed.sessions("alpha"), 0, "{what}");
            bed.sign_in(&mut late, "alpha", "company", json!({})).await;
        }
    }
}

/// A tenant that has no keys for a while loses its sessions and the sign-ins under way.
#[tokio::test]
async fn a_tenant_held_without_keys_ends_its_sessions_and_sign_ins() {
    let bed = Bed::new().await;
    let (mut browser, mut late) = (Browser::default(), Browser::default());
    bed.sign_in(&mut browser, "alpha", "company", json!({}))
        .await;
    let url = under_way(&bed, &mut late).await;
    let mut of_beta = Browser::default();
    bed.sign_in(&mut of_beta, "beta", "company", json!({}))
        .await;
    let asked = bed.idp("company").asked();
    hold(&bed.state, "alpha").await;
    assert_eq!(bed.sessions("alpha"), 0);
    bed.reload().await;
    assert!(!bed.is_in(&browser, "alpha").await);
    let page = late.get(&bed.app, &url).await;
    assert_refused(&page, StatusCode::BAD_REQUEST, OVER);
    assert_eq!(bed.idp("company").asked(), asked);
    assert!(bed.is_in(&of_beta, "beta").await);
}

/// When every tenant's keys are read again, and for a moment none has keys, the sessions and the
/// sign-ins under way stay.
#[tokio::test]
async fn new_keys_of_the_tenants_end_no_session() {
    let bed = Bed::new().await;
    let (mut browser, mut late) = (Browser::default(), Browser::default());
    bed.sign_in(&mut browser, "alpha", "company", json!({}))
        .await;
    let url = under_way(&bed, &mut late).await;
    let give = |s: &AppState| {
        give_new_entries(s, crate::tenancy::forget_unserved).unwrap();
        crate::tenancy::forget_unserved(s);
    };
    bed.state.blocking(give).await;
    assert!(bed.is_in(&browser, "alpha").await);
    late.get(&bed.app, &url).await.to();
    assert!(bed.is_in(&late, "alpha").await);
}

/// The cookie of a sign-in goes when it is refused, and that of a session that has ended goes with
/// the next page.
#[tokio::test]
async fn cookies_that_are_of_no_use_go() {
    let bed = Bed::new().await;
    let mut browser = Browser::default();
    let url = under_way(&bed, &mut browser).await;
    assert_eq!(browser.cookies.len(), 1);
    let page = browser.get(&bed.app, &format!("{url}&error=x")).await;
    assert_refused(&page, StatusCode::BAD_REQUEST, "with an error");
    assert!(browser.cookies.is_empty());

    bed.sign_in(&mut browser, "alpha", "company", json!({}))
        .await;
    bed.clock.advance(Duration::from_secs(900));
    let page = bed.home(&mut browser, "alpha").await;
    assert!(page.text.contains("Sign in with company"));
    assert!(browser.cookies.is_empty());
}

/// A form of a session that has ended does nothing, whatever ended it.
#[tokio::test]
async fn a_form_of_an_ended_session_is_refused() {
    let bed = Bed::new().await;
    let mut browser = Browser::default();
    bed.sign_in(&mut browser, "alpha", "company", json!({}))
        .await;
    let token = bed.home(&mut browser, "alpha").await.form_token();
    let old = browser.clone();
    bed.clock.advance(Duration::from_secs(900));
    let page = old.clone().sign_out(&bed.app, "alpha", &token).await;
    assert_refused(&page, StatusCode::FORBIDDEN, "not signed in any more");

    bed.sign_in(&mut browser, "alpha", "company", json!({}))
        .await;
    let token = bed.home(&mut browser, "alpha").await.form_token();
    let old = browser.clone();
    browser.sign_out(&bed.app, "alpha", &token).await.to();
    let page = old.clone().sign_out(&bed.app, "alpha", &token).await;
    assert_refused(&page, StatusCode::FORBIDDEN, "not signed in any more");
}

/// Another method than `GET`, `HEAD` too, begins no sign-in and ends none: the callback is there for
/// the `GET` after it. The answer names the one method there is.
#[tokio::test]
async fn only_get_does_something_for_a_sign_in() {
    let bed = Bed::new().await;
    let mut browser = Browser::default();
    let url = under_way(&bed, &mut browser).await;
    let discovered = bed.idp("partner").discovered.load(Ordering::SeqCst);
    let of_the_default = url.strip_prefix("/t/alpha").unwrap();
    for path in [
        url.as_str(),
        of_the_default,
        "/t/alpha/connect/sign-in?with=partner",
        "/connect/sign-in?with=partner",
    ] {
        for method in ["HEAD", "POST", "PUT", "DELETE", "OPTIONS"] {
            let page = browser
                .send(&bed.app, method, path, &[], String::new())
                .await;
            assert_eq!(page.status, StatusCode::METHOD_NOT_ALLOWED, "{path}");
            let allow: Vec<_> = page.headers.get_all(header::ALLOW).iter().collect();
            assert_eq!(allow, ["GET"], "{method} {path}");
            assert!(page.set_cookies().is_empty());
            assert_headers(&page, path);
        }
    }
    assert_eq!(bed.idp("company").asked(), 0);
    let after = bed.idp("partner").discovered.load(Ordering::SeqCst);
    assert_eq!(after, discovered);
    browser.get(&bed.app, &url).await.to();
    assert!(bed.is_in(&browser, "alpha").await);
}

// --- where the pages may ask, and how often ---------------------------------------------------

/// The token endpoint of the discovery document is an address outside the tenant's egress rule:
/// the code and the secret do not go there. The default tenant has no such rule.
#[tokio::test]
async fn a_code_goes_only_where_the_egress_rule_lets_it() {
    let bed = Bed::new().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.2:0").await.unwrap();
    let at = format!("http://{}/token", listener.local_addr().unwrap());
    let seen = Arc::new(AtomicUsize::new(0));
    let count = seen.clone();
    let elsewhere = axum::Router::new().fallback(move || async move {
        count.fetch_add(1, Ordering::SeqCst);
        StatusCode::OK
    });
    let _server = attenuo_proxy::testing::spawn_router_on(listener, elsewhere).await;
    bed.idp("company")
        .set(|k| k.discovery = json!({"token_endpoint": at}));
    let mut browser = Browser::default();
    let page = bed
        .come_back(&mut browser, "alpha", "company", json!({}))
        .await;
    assert_refused(&page, StatusCode::SERVICE_UNAVAILABLE, "cannot be reached");
    assert_eq!(seen.load(Ordering::SeqCst), 0);
    let mut browser = Browser::default();
    bed.come_back(&mut browser, "default", "company", json!({}))
        .await;
    assert_eq!(seen.load(Ordering::SeqCst), 1, "the address does answer");
}

/// A tenant is not built when a client of its pages was made outside its egress rule. Each entry
/// has two, that of the sign-in and that of the provider's keys, and all are counted.
#[tokio::test]
async fn a_client_outside_the_egress_rule_is_not_served() {
    let bed = Bed::new().await;
    let id = attenuo_core::TenantId::parse("alpha").unwrap();
    let (spec, keys) = bed.state.tenants().routable(&id).unwrap();
    let error = bed
        .state
        .blocking(move |app| {
            crate::idp::jwks::UNBOUND_FOR_TESTS.with(|u| u.set(true));
            let built = crate::tenancy::runtime::read_and_build(app, &spec, &keys);
            crate::idp::jwks::UNBOUND_FOR_TESTS.with(|u| u.set(false));
            built.map(drop)
        })
        .await
        .unwrap_err();
    // Beside those of the two `[[idps]]` entries. One is of the tool.
    let want = "7 key source(s) or token broker(s) of the tenant are not bound";
    assert!(format!("{error:#}").contains(want), "{error:#}");

    let shared = Arc::new(crate::connect::Connect::new(&bed.state.leadership));
    let egress = bed.state.tenancy().unwrap().egress().clone();
    let make = || {
        let config = &bed.f.config;
        let logins = crate::user_connection::Settings::of(config, |_| None).unwrap();
        let logins = Arc::new(logins);
        let pages = crate::connect::Pages::from_config(config, &id, "/t/alpha", &shared, logins);
        pages.unwrap().unwrap()
    };
    assert_eq!(make().bound_to(), [None; 5]);
    let bound = crate::idp::jwks::with_egress(&egress, "alpha", make);
    assert_eq!(bound.bound_to(), [Some("alpha"); 5]);
}

/// While the provider's discovery document is refused, more sign-ins do not ask for it again. Each
/// tenant asks for itself.
#[tokio::test]
async fn a_provider_without_a_good_document_is_asked_once() {
    let bed = Bed::new().await;
    let idp = bed.idp("company");
    idp.set(|k| k.discovery = json!({"issuer": "https://elsewhere.test"}));
    for (n, tenant) in ["alpha", "beta"].into_iter().enumerate() {
        for _ in 0..10 {
            let path = format!("{}/connect/sign-in?with=company", start(tenant));
            let page = Browser::default().get(&bed.app, &path).await;
            assert_refused(&page, StatusCode::SERVICE_UNAVAILABLE, "cannot be reached");
        }
        assert_eq!(idp.discovered.load(Ordering::SeqCst), n + 1);
    }
}

/// A slow provider gets sixteen codes of an entry, 32 more wait, and the ones after them are
/// refused at once and told when to try again.
#[tokio::test]
async fn only_so_many_codes_wait_for_a_slow_provider() {
    let bed = Bed::new().await;
    let mut browser = Browser::default();
    let url = under_way(&bed, &mut browser).await;
    let idp = bed.idp("company");
    let permits = Arc::new(Semaphore::new(0));
    idp.set(|k| k.hold = Some(permits.clone()));
    let all: Vec<_> = (0..60)
        .map(|n| {
            let (app, mut browser) = (bed.app.clone(), browser.clone());
            let url = url.replace("code=", &format!("code=made-up-{n}-"));
            tokio::spawn(async move { browser.get(&app, &url).await })
        })
        .collect();
    let refused = || all.iter().filter(|one| one.is_finished()).count();
    let began = std::time::Instant::now();
    while refused() < 12 || idp.asked() < 16 {
        assert!(began.elapsed().as_secs() < 4, "{}", refused());
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!((refused(), idp.asked()), (12, 16));
    permits.add_permits(100);
    let mut answers = BTreeMap::new();
    for one in all {
        let page = one.await.unwrap();
        if page.status == StatusCode::SERVICE_UNAVAILABLE {
            assert_refused(&page, page.status, "Too many people");
            assert_eq!(page.headers[header::RETRY_AFTER], "10");
        }
        *answers.entry(page.status.as_u16()).or_insert(0) += 1;
    }
    // The provider does not know the codes that were made up.
    assert_eq!(answers, [(400, 48), (503, 12)].into());
    assert_eq!(idp.asked(), 48);
}

/// 32 sign-ins of an entry wait for a provider that is slow with its discovery document, and the
/// ones after them are refused at once and told when to try again. Those of another tenant have
/// places of their own.
#[tokio::test]
async fn only_so_many_sign_ins_wait_for_the_discovery_document() {
    let bed = Bed::new().await;
    let permits = Arc::new(Semaphore::new(0));
    bed.idp("company")
        .set(|k| k.hold_discovery = Some(permits.clone()));
    let begin = |tenant: &'static str| {
        let app = bed.app.clone();
        let path = format!("{}/connect/sign-in?with=company", start(tenant));
        tokio::spawn(async move { Browser::default().get(&app, &path).await })
    };
    let all: Vec<_> = (0..40).map(|_| begin("alpha")).collect();
    let refused = || all.iter().filter(|one| one.is_finished()).count();
    let began = std::time::Instant::now();
    while refused() < 8 {
        assert!(began.elapsed().as_secs() < 4, "{}", refused());
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let of_beta = begin("beta");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(refused(), 8);
    assert!(!of_beta.is_finished());
    permits.add_permits(2);
    let mut onward = 0;
    for one in all {
        let page = one.await.unwrap();
        if page.status == StatusCode::SEE_OTHER {
            onward += 1;
            continue;
        }
        assert_refused(&page, StatusCode::SERVICE_UNAVAILABLE, "Too many people");
        assert_eq!(page.headers[header::RETRY_AFTER], "5");
    }
    assert_eq!(onward, 32);
    of_beta.await.unwrap().to();
    let discovered = bed.idp("company").discovered.load(Ordering::SeqCst);
    assert_eq!(discovered, 2);
}

/// A user who comes back when a queue is full keeps the sign-in: the code was not sent, and the same
/// address signs the user in when there is a place. Once a code may have been sent the sign-in is
/// over, also when the provider cannot be reached.
#[tokio::test]
async fn a_sign_in_that_met_a_full_queue_can_go_on() {
    let bed = Bed::new().await;
    let idp = bed.idp("company");
    let permits = Arc::new(Semaphore::new(0));
    for queue in ["codes", "discovery"] {
        let mut browser = Browser::default();
        let url = under_way(&bed, &mut browser).await;
        let asked = idp.asked();
        let others: Vec<_> = match queue {
            "codes" => {
                idp.set(|k| k.hold = Some(permits.clone()));
                let code = |n| url.replace("code=", &format!("code=made-up-{n}-"));
                (0..48).map(code).collect()
            }
            _ => {
                // The change of the other entry gives the tenant a new state, which has no document.
                let scopes = "name = \"partner\"\nscopes = [\"openid\"]\n";
                bed.f
                    .edit_tenant("alpha", |t| t.replacen("name = \"partner\"\n", scopes, 1));
                bed.reload().await;
                idp.set(|k| k.hold_discovery = Some(permits.clone()));
                let begin = "/t/alpha/connect/sign-in?with=company".to_owned();
                vec![begin; 32]
            }
        };
        let waiting: Vec<_> = others
            .into_iter()
            .map(|url| {
                let (app, mut browser) = (bed.app.clone(), browser.clone());
                tokio::spawn(async move { browser.get(&app, &url).await })
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(waiting.iter().all(|one| !one.is_finished()), "{queue}");
        let page = browser.get(&bed.app, &url).await;
        assert_refused(&page, StatusCode::SERVICE_UNAVAILABLE, "Too many people");
        let (seconds, sent) = if queue == "codes" {
            ("10", 16)
        } else {
            ("5", 0)
        };
        assert_eq!(page.headers[header::RETRY_AFTER], seconds);
        assert_eq!(page.headers.get_all(header::SET_COOKIE).iter().count(), 0);
        assert_eq!(idp.asked() - asked, sent, "{queue}");
        permits.add_permits(100);
        for one in waiting {
            one.await.unwrap();
        }
        idp.set(|k| (k.hold, k.hold_discovery) = (None, None));
        permits.forget_permits(100);
        browser.get(&bed.app, &url).await.to();
        assert!(bed.is_in(&browser, "alpha").await, "{queue}");
    }

    let nobody = attenuo_proxy::testing::refused_addr();
    bed.idp("partner")
        .set(|k| k.discovery = json!({"token_endpoint": nobody.url("/token")}));
    let mut browser = Browser::default();
    let page = bed
        .come_back(&mut browser, "alpha", "partner", json!({}))
        .await;
    assert_refused(&page, StatusCode::SERVICE_UNAVAILABLE, "cannot be reached");
    assert!(browser.cookies.is_empty());
}

/// The page for each answer of the token endpoint that is none about the code: a provider that asks
/// for less, fails or answers with a redirect cannot be reached now. One that refuses the client, or
/// answers with another status than `200`, did not confirm the sign-in.
#[tokio::test]
async fn each_answer_of_the_token_endpoint_has_its_page() {
    let bed = Bed::new().await;
    let idp = bed.idp("company");
    let not_now = (StatusCode::SERVICE_UNAVAILABLE, "cannot be reached now");
    let not_so = (StatusCode::BAD_REQUEST, "did not confirm the sign-in");
    for (status, (page_status, says)) in [
        (201, not_so),
        (401, not_so),
        (403, not_so),
        (302, not_now),
        (307, not_now),
        (500, not_now),
        (502, not_now),
        (503, not_now),
        (429, not_now),
    ] {
        idp.set(|k| k.answers = Some((status, None)));
        let mut browser = Browser::default();
        let asked = idp.asked();
        let page = bed
            .come_back(&mut browser, "alpha", "company", json!({}))
            .await;
        assert_refused(&page, page_status, says);
        let again = (page_status == not_now.0).then_some("5");
        let retry_after = page.headers.get(header::RETRY_AFTER);
        assert_eq!(retry_after.map(|v| v.to_str().unwrap()), again, "{status}");
        assert_eq!(idp.asked(), asked + 1, "{status}");
        assert!(browser.cookies.is_empty(), "{status}: the sign-in is over");
    }
}

/// A token endpoint that answers `429` gets no code of the entry for the time it names. A user who
/// waits for less than that is signed in, another one is told when to come back and keeps the
/// sign-in. Other entries and other tenants go on.
#[tokio::test]
async fn a_provider_that_asks_for_less_gets_no_code_for_that_time() {
    let bed = Bed::new().await;
    let idp = bed.idp("company");
    let (mut first, mut second) = (Browser::default(), Browser::default());
    let url = under_way(&bed, &mut first).await;
    idp.set(|k| k.answers = Some((429, Some("2"))));
    let began = std::time::Instant::now();
    bed.come_back(&mut second, "alpha", "company", json!({}))
        .await;
    idp.set(|k| k.answers = None);
    first.get(&bed.app, &url).await.to();
    assert!(began.elapsed() >= Duration::from_secs(2));
    assert!(bed.is_in(&first, "alpha").await);

    let mut third = Browser::default();
    let url = under_way(&bed, &mut third).await;
    idp.set(|k| k.answers = Some((429, Some("60"))));
    bed.come_back(&mut second, "alpha", "company", json!({}))
        .await;
    idp.set(|k| k.answers = None);
    let asked = idp.asked();
    let lane = bed.lane("alpha", "company");
    lane.wait_for(Duration::from_millis(100));
    for _ in 0..3 {
        let page = third.get(&bed.app, &url).await;
        assert_refused(&page, StatusCode::SERVICE_UNAVAILABLE, "Too many people");
        let seconds: u64 = page.headers[header::RETRY_AFTER]
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        assert!((30..=61).contains(&seconds), "{seconds}");
        assert_eq!(page.headers.get_all(header::SET_COOKIE).iter().count(), 0);
    }
    assert_eq!(idp.asked(), asked, "no code is sent");
    for (tenant, entry) in [("alpha", "partner"), ("beta", "company")] {
        bed.sign_in(&mut Browser::default(), tenant, entry, json!({}))
            .await;
    }
}

/// Codes from one address take every place and the whole room. A user at another address waits no
/// longer than one turn, and the newest of the first address makes room. The metrics of the
/// console's sign-in show none of it.
#[tokio::test]
async fn one_address_does_not_hold_up_another() {
    let bed = Bed::new().await;
    let idp = bed.idp("company");
    bed.lane("alpha", "company")
        .wait_for(Duration::from_secs(60));
    let mut browser = Browser {
        address: Some("192.0.2.1:1000".parse().unwrap()),
        ..Browser::default()
    };
    let url = under_way(&bed, &mut browser).await;
    let permits = Arc::new(Semaphore::new(0));
    idp.set(|k| k.hold = Some(permits.clone()));
    let all: Vec<_> = (0..48)
        .map(|n| {
            let (app, mut browser) = (bed.app.clone(), browser.clone());
            let url = url.replace("code=", &format!("code=made-up-{n}-"));
            tokio::spawn(async move { browser.get(&app, &url).await.status })
        })
        .collect();
    let refused = || all.iter().filter(|one| one.is_finished()).count();
    let begun = async |sent: usize, no_place: usize| {
        for _ in 0..1000 {
            if (idp.asked(), refused()) == (sent, no_place) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!((idp.asked(), refused()), (sent, no_place));
    };
    begun(16, 0).await;
    let mut other = Browser {
        address: Some("192.0.2.2:1000".parse().unwrap()),
        ..Browser::default()
    };
    let url = under_way(&bed, &mut other).await;
    let code = url.split_once("code=").unwrap().1.split('&').next();
    let code = code.unwrap().to_owned();
    let app = bed.app.clone();
    let other = tokio::spawn(async move {
        other.get(&app, &url).await.to();
        other
    });
    // The newest that waits gave way. Nothing is free yet.
    begun(16, 1).await;
    let console = format!("{:?}", bed.state.metrics.sign_in_callbacks(false));
    let none = crate::metrics::SignInCallbacks::default();
    assert_eq!(console, format!("{none:?}"));
    permits.add_permits(2);
    begun(18, 3).await;
    let sent: Vec<String> = idp
        .asked
        .lock()
        .unwrap()
        .iter()
        .map(|a| a.0.clone())
        .collect();
    assert!(sent[16..].contains(&code), "one turn each");
    permits.add_permits(100);
    assert!(bed.is_in(&other.await.unwrap(), "alpha").await);
    for one in all {
        one.await.unwrap();
    }
    let console = format!("{:?}", bed.state.metrics.sign_in_callbacks(false));
    assert_eq!(console, format!("{none:?}"));
}

/// A tenant whose sessions are all in the middle of something takes no more. The page says so, and
/// not that the sign-in was wrong.
#[tokio::test]
async fn a_tenant_with_no_room_for_a_session_says_so() {
    let bed = Bed::new().await;
    let now = bed.state.now().unix_timestamp();
    let (term, _) = bed.state.leadership.serving().unwrap();
    let sessions = &bed.state.connect.as_ref().unwrap().sessions;
    let mut browser = Browser::default();
    // The first request builds the tenant's state, which ends the sessions of other settings.
    bed.home(&mut browser, "alpha").await;
    sessions.fill("alpha", term, now, now + 600);
    let page = bed
        .come_back(&mut browser, "alpha", "company", json!({}))
        .await;
    assert_refused(&page, StatusCode::SERVICE_UNAVAILABLE, "Too many people");
    assert_eq!(page.headers[header::RETRY_AFTER], "5");
    assert!(browser.cookies.is_empty());
}

/// A provider that gives each of its clients another `sub` can be used when the user is told apart
/// by `oid`.
#[tokio::test]
async fn pairwise_subjects_do_not_matter_with_oid() {
    let bed = Bed::with(|f| {
        f.config.idps[0].user_key_claim = Some(attenuo_token::UserKeyClaim::Oid);
        f.config.idps[0].attribute_claims.push("oid".into());
    })
    .await;
    bed.idp("company")
        .set(|k| k.discovery = json!({"subject_types_supported": ["pairwise"]}));
    let mut browser = Browser::default();
    let more = json!({"oid": "object-7"});
    bed.sign_in(&mut browser, "default", "company", more).await;
}

// --- what a request may be --------------------------------------------------------------------

/// The query of a start has at most 8 KiB.
#[tokio::test]
async fn the_start_of_a_sign_in_takes_so_much() {
    let bed = Bed::new().await;
    let get = |length: usize| {
        let query = "with=company&x=".to_owned();
        let query = format!("{query}{}", "x".repeat(length - query.len()));
        let app = bed.app.clone();
        async move {
            let path = format!("/connect/sign-in?{query}");
            Browser::default().get(&app, &path).await
        }
    };
    get(8192).await.to();
    assert_refused(&get(8193).await, StatusCode::BAD_REQUEST, "too long");
}

/// Every `Sec-Fetch-Site` of a form has to be `same-origin`, not only the first.
#[tokio::test]
async fn each_sec_fetch_site_counts() {
    let bed = Bed::new().await;
    let mut browser = Browser::default();
    bed.sign_in(&mut browser, "alpha", "company", json!({}))
        .await;
    let token = bed.home(&mut browser, "alpha").await.form_token();
    for sites in [["same-origin", "cross-site"], ["cross-site", "same-origin"]] {
        let headers = [
            ("origin", PUBLIC),
            ("content-type", "application/x-www-form-urlencoded"),
            ("sec-fetch-site", sites[0]),
            ("sec-fetch-site", sites[1]),
        ];
        let (path, form) = ("/t/alpha/connect/sign-out", format!("csrf={token}"));
        let page = browser.send(&bed.app, "POST", path, &headers, form).await;
        assert_refused(&page, StatusCode::FORBIDDEN, "was not sent from a page");
        assert!(bed.is_in(&browser, "alpha").await);
    }
}

/// A form that does not arrive in time is `408`, and one that breaks off is not.
#[tokio::test]
async fn a_form_that_comes_too_slowly_is_a_408() {
    let bed = Bed::with(|f| f.config.limits.request_body_timeout_seconds = 1).await;
    let mut browser = Browser::default();
    bed.sign_in(&mut browser, "default", "company", json!({}))
        .await;
    type Chunk = Result<axum::body::Bytes, std::io::Error>;
    let slow = Body::from_stream(futures_util::stream::pending::<Chunk>());
    let broken: Chunk = Err(std::io::Error::other("gone"));
    let broken = Body::from_stream(futures_util::stream::iter([broken]));
    for (body, status) in [
        (slow, StatusCode::REQUEST_TIMEOUT),
        (broken, StatusCode::PAYLOAD_TOO_LARGE),
    ] {
        let form = "application/x-www-form-urlencoded";
        let request = Request::builder()
            .method("POST")
            .uri("/connect/sign-out")
            .header(header::ORIGIN, PUBLIC)
            .header(header::CONTENT_TYPE, form)
            .header(header::COOKIE, browser.cookie_header())
            .body(body)
            .unwrap();
        let answer = bed.app.clone().oneshot(request);
        let answer = tokio::time::timeout(Duration::from_secs(10), answer).await;
        assert_eq!(answer.unwrap().unwrap().status(), status);
        assert!(bed.is_in(&browser, "default").await);
    }
}

// --- what the pages show and say --------------------------------------------------------------

/// Keep a connection of the user `1001` of the first provider to the tool `wiki`.
fn connect_the_wiki(bed: &Bed, tenant: &attenuo_core::TenantId) -> ConnectionUser {
    let user = ConnectionUser::new(bed.idp("company").issuer.as_str(), "1001").unwrap();
    let kind = attenuo_audit::user_connections::CredentialKind::RefreshToken;
    let value = zeroize::Zeroizing::new("refresh-value".to_owned());
    let credential = ConnectionCredential::new(kind, value, serde_json::Map::new()).unwrap();
    let store = bed.state.unscoped_leases();
    let _ = store
        .put_user_connection(
            tenant,
            NewConnectionId::random().unwrap(),
            "wiki",
            &user,
            &credential,
            bed.state.now(),
        )
        .unwrap();
    user
}

/// Each tool has the state of the user's connection there, and a provider that no upstream uses is
/// not on the page.
#[tokio::test]
async fn the_list_shows_the_state_of_each_tool() {
    let bed = Bed::with(|f| {
        for name in ["wiki", "unused"] {
            let mut more = f.config.upstream_providers[0].clone();
            more.name = name.into();
            f.config.upstream_providers.push(more);
        }
        let mut wiki = f.config.upstreams[0].clone();
        wiki.name = "pages".into();
        wiki.credential.as_mut().unwrap().provider = Some("wiki".into());
        f.config.upstreams.push(wiki);
    })
    .await;
    let mut browser = Browser::default();
    bed.sign_in(&mut browser, "default", "company", json!({}))
        .await;
    let tenant = attenuo_core::TenantId::default_tenant();
    let user = connect_the_wiki(&bed, &tenant);
    let row = |tool: &str, used_for: &str, state: &str| {
        format!("<tr><td>{tool}</td><td>{used_for}</td><td>{state}</td><td></td><td>")
    };
    let page = bed.home(&mut browser, "default").await;
    assert!(page.text.contains(&row("wiki", "pages", "connected")));
    assert!(page
        .text
        .contains(&row("tracker", "github", "not connected")));
    assert!(!page.text.contains("unused"), "{}", page.text);

    let store = bed.state.unscoped_leases();
    let kept = store.user_connection(&tenant, "wiki", &user).unwrap();
    let marked = store.mark_connection_sign_in_needed(&tenant, &kept.unwrap().at, bed.state.now());
    assert!(matches!(marked, Ok(ConnectionChange::Done(_))));
    let page = bed.home(&mut browser, "default").await;
    let needed = row("wiki", "pages", "a new sign-in is needed");
    assert!(page.text.contains(&needed), "{}", page.text);
}

/// When the connections cannot be read the page says so, with `503` and when to try again. It does
/// not say that a tool is not connected. The user can still sign out.
#[tokio::test]
async fn a_list_that_cannot_be_read_is_a_503() {
    let bed = Bed::new().await;
    let mut browser = Browser::default();
    bed.sign_in(&mut browser, "alpha", "company", json!({}))
        .await;
    connect_the_wiki(&bed, &attenuo_core::TenantId::parse("alpha").unwrap());
    bed.deployment
        .lose_the_keys(attenuo_kms::WrapErrorKind::Unavailable);
    let page = bed.home(&mut browser, "alpha").await;
    assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(page.headers[header::RETRY_AFTER], "5");
    assert!(page.text.contains("cannot be shown now"), "{}", page.text);
    assert!(!page.text.contains("not connected"), "{}", page.text);
    browser
        .sign_out(&bed.app, "alpha", &page.form_token())
        .await
        .to();
    assert_eq!(bed.sessions("alpha"), 0);
}

/// Each line about a provider names the tenant, and two tenants with one provider do not take
/// lines from each other.
#[tokio::test]
async fn the_lines_about_a_provider_name_the_tenant() {
    let logged = Logged::default();
    let _guard = tracing::subscriber::set_default(logged.subscriber());
    let pairwise = json!({"subject_types_supported": ["pairwise"]});
    for (what, claims, discovery) in [
        (
            "ID token cannot be used",
            json!({"nonce": "x", "aud": "other"}),
            json!({}),
        ),
        ("claim that names the user", json!({}), json!({})),
        ("another `sub` for one user", json!({}), pairwise),
    ] {
        let bed = Bed::with(|f| {
            if what.starts_with("claim") {
                for tenant in ["alpha", "beta"] {
                    let oid = "[[idps]]\nuser_key_claim = \"oid\"\nattribute_claims = [\"oid\"]\n";
                    f.edit_tenant(tenant, |t| t.replacen("[[idps]]\n", oid, 1));
                }
            }
        })
        .await;
        bed.idp("company").set(|k| k.discovery = discovery.clone());
        for tenant in ["alpha", "beta", "alpha"] {
            let mut browser = Browser::default();
            let path = format!("{}/connect/sign-in?with=company", start(tenant));
            let page = browser.get(&bed.app, &path).await;
            if page.status == StatusCode::SEE_OTHER {
                let back = bed.idp("company").sign_in(page.to(), claims.clone());
                let page = browser.get(&bed.app, &back.url()).await;
                assert!(!page.status.is_redirection(), "{what}");
            }
        }
        let lines = logged.lines(what);
        assert_eq!(lines.len(), 2, "{what}: {lines:?}");
        for (line, tenant) in lines.iter().zip(["alpha", "beta"]) {
            assert!(line.contains(&format!("tenant={tenant} ")), "{line}");
        }
    }
}

/// Two reasons at one provider, and two providers of one tenant, do not take lines from each other.
#[tokio::test]
async fn the_lines_about_two_providers_or_two_reasons_are_apart() {
    let logged = Logged::default();
    let _guard = tracing::subscriber::set_default(logged.subscriber());
    let bed = Bed::new().await;
    let another = json!({"aud": "other"});
    let over = json!({"exp": 1_000});
    for (entry, claims) in [
        ("company", &another),
        ("company", &another),
        ("company", &over),
        ("partner", &another),
    ] {
        let page = bed
            .come_back(&mut Browser::default(), "alpha", entry, claims.clone())
            .await;
        assert_refused(&page, StatusCode::BAD_REQUEST, "could not be checked");
    }
    let lines = logged.lines("ID token cannot be used");
    let want = [
        ("company", "credential_audience_mismatch"),
        ("company", "expired"),
        ("partner", "credential_audience_mismatch"),
    ];
    assert_eq!(lines.len(), want.len(), "{lines:?}");
    for (line, (entry, reason)) in lines.iter().zip(want) {
        assert!(line.contains(&format!("entry={entry} ")), "{line}");
        assert!(line.contains(&format!("reason=\"{reason}\"")), "{line}");
    }
}
