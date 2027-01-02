//! The CSRF token, the cookies, the checks of the discovery document, the
//! authorization URL and the log lines.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use axum::http::StatusCode;
use axum::{Json, Router};
use serde_json::json;
use tokio::sync::Semaphore;

use super::*;
use crate::console_oidc::csrf_token_of;

const ISSUER: &str = "https://id.example/realms/main";
/// The value of a session cookie: the bytes 0 to 31 in base64url.
const SECRET: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
fn client(issuer: &str) -> Arc<OidcClient> {
    client_of(Flow::Console, issuer)
}

/// A client of the connect pages of `tenant`.
fn pages_client(tenant: &str, issuer: &str) -> Arc<OidcClient> {
    let tenant = tenant.into();
    client_of(Flow::Connect { tenant }, issuer)
}

fn client_of(flow: Flow, issuer: &str) -> Arc<OidcClient> {
    static LOG: LogLimit = LogLimit::new(Duration::from_secs(60));
    Arc::new(OidcClient::new(
        flow,
        &LOG,
        Registration {
            issuer: issuer.into(),
            client_id: "attenuo-console".into(),
            redirect_uri: "https://console.example/admin/ui/callback".into(),
            scopes: vec!["openid".into(), "email".into()],
        },
        Zeroizing::new("not a secret".into()),
        jwks::fetch_client(Duration::from_secs(10), &[]).unwrap(),
    ))
}

fn endpoints(base: &str) -> Discovery {
    Discovery {
        authorization_endpoint: format!("{base}/authorize"),
        token_endpoint: format!("{base}/token"),
        end_session_endpoint: None,
        names_itself: false,
        pairwise_only: false,
    }
}

/// The CSRF token of a session is this one: with another label or encoding, the page of a live
/// session would hold a token that is refused after an update of the server. The expected value
/// was worked out apart from this code.
#[test]
fn the_csrf_token_of_a_session_is_fixed() {
    let id = URL_SAFE_NO_PAD.decode(SECRET).unwrap().try_into().unwrap();
    assert_eq!(
        csrf_token_of(&id),
        "zWLZwtRb7ECxIPctYO8CI3mjNJz4ad5c8VCxZ2LGwYw"
    );
}

/// A cookie that is there twice reads as absent, in one header or in two, with one value or
/// with two.
#[test]
fn a_cookie_that_is_there_twice_is_refused() {
    let read = |lines: &[&'static str]| {
        let mut headers = HeaderMap::new();
        for line in lines {
            headers.append(header::COOKIE, HeaderValue::from_static(line));
        }
        cookie(&headers, "__Host-a").map(str::to_owned)
    };
    assert_eq!(read(&["__Host-a=1"]).as_deref(), Some("1"));
    assert_eq!(
        read(&["b=2; __Host-a=1", "__Host-ab=3"]).as_deref(),
        Some("1")
    );
    for twice in [
        &["__Host-a=1; __Host-a=2"][..],
        &["__Host-a=1; __Host-a=1"],
        &["__Host-a=1; b=2; __Host-a="],
        &["__Host-a=1", "__Host-a=2"],
        &["__Host-a=1", "b=2; __Host-a=1"],
    ] {
        assert_eq!(read(twice), None, "{twice:?}");
    }
    assert_eq!(read(&["b=2"]), None);
    assert_eq!(read(&[]), None);
}

/// The text of `Set-Cookie`, for a cookie that is set and for one that is removed.
#[test]
fn cookies_are_host_wide_secure_and_out_of_reach_of_scripts() {
    assert_eq!(
        set_cookie("__Host-a", SECRET, "Lax"),
        format!("__Host-a={SECRET}; HttpOnly; Secure; SameSite=Lax; Path=/").as_str()
    );
    assert_eq!(
        clear_cookie("__Host-a", "Strict"),
        "__Host-a=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0"
    );
}

/// Only a document that names the configured issuer, to the letter, gives endpoints.
#[test]
fn a_discovery_document_of_another_issuer_is_refused() {
    let c = client(ISSUER);
    let doc = |issuer: Value| {
        json!({
            "issuer": issuer,
            "authorization_endpoint": "https://id.example/authorize",
            "token_endpoint": "https://id.example/token",
        })
    };
    assert_eq!(
        c.read_discovery(&doc(json!(ISSUER))),
        Ok(endpoints("https://id.example"))
    );
    for other in [
        json!("https://other.example/realms/main"),
        json!(format!("{ISSUER}/")),
        json!("https://id.example/realms/Main"),
        json!(""),
        json!([ISSUER]),
        Value::Null,
    ] {
        let refused = c.read_discovery(&doc(other.clone())).unwrap_err();
        assert!(refused.contains("a different issuer"), "{other}: {refused}");
    }
}

/// No endpoint a discovery document names carries user info.
#[test]
fn a_discovered_endpoint_with_user_info_is_refused() {
    let c = client(ISSUER);
    for key in [
        "authorization_endpoint",
        "token_endpoint",
        "end_session_endpoint",
    ] {
        let mut doc = json!({
            "issuer": ISSUER,
            "authorization_endpoint": "https://id.example/authorize",
            "token_endpoint": "https://id.example/token",
            "end_session_endpoint": "https://id.example/logout",
        });
        assert!(c.read_discovery(&doc).is_ok());
        doc[key] = json!("https://u:s3cret@id.example/x");
        let refused = c.read_discovery(&doc).unwrap_err();
        assert!(
            refused.starts_with(key) && refused.contains("carries user info"),
            "{refused}"
        );
        assert!(!refused.contains("s3cret"), "{refused}");
    }
}

/// The parameters of a sign-in, in their order, and those a caller adds after them.
#[test]
fn the_authorization_url_is_fixed() {
    let c = client(ISSUER);
    let mut d = endpoints("https://id.example");
    d.authorization_endpoint.push_str("?ui=dark");
    let nonce = "m5NLix-efQTUecYg3yB9SEE9FSHQH8R4fKYcGfvX1co";
    let verifier = "GzoyURZWAVlQlv-XMwdJdbf2MWzuH1ojBHDgem9fSB0";
    let plain = "https://id.example/authorize?ui=dark&response_type=code\
         &client_id=attenuo-console\
         &redirect_uri=https%3A%2F%2Fconsole.example%2Fadmin%2Fui%2Fcallback\
         &scope=openid+email&state=st&nonce=m5NLix-efQTUecYg3yB9SEE9FSHQH8R4fKYcGfvX1co\
         &code_challenge=EepjtwT-WFU84UMrXw_63-bgSwyQkHj25PGz2AdmySM\
         &code_challenge_method=S256";
    let url = |more: &[(&str, &str)]| c.authorization_url(&d, "st", nonce, verifier, more);
    assert_eq!(url(&[]).as_deref(), Ok(plain));
    assert_eq!(
        url(&[("prompt", "login"), ("acr_values", "a b")]),
        Ok(format!("{plain}&prompt=login&acr_values=a+b"))
    );
}

/// The lines about a provider that fails keep their target and their text, and have neither the
/// code nor the client secret in them. The answer is `CodeRefused` when the token endpoint
/// refuses the code and `Unavailable` when nothing answers.
#[tokio::test]
async fn the_log_lines_keep_their_target_and_text() {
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
    // Refuses a code at `/a/token`, and gives no ID token anywhere else.
    let idp = attenuo_proxy::testing::spawn_router(Router::new().fallback(
        |uri: axum::http::Uri| async move {
            if uri.path() == "/a/token" {
                let error = json!({ "error": "invalid_grant" });
                (StatusCode::BAD_REQUEST, Json(error))
            } else {
                (StatusCode::OK, Json(json!({})))
            }
        },
    ))
    .await
    .unwrap();
    let c = client(&idp.url(""));
    let refused = attenuo_proxy::testing::refused_addr();
    let nobody = refused.url("");
    let gone = client(&nobody);
    let buf = Buf::default();
    let w = buf.clone();
    let sub = tracing_subscriber::fmt()
        .with_writer(move || w.clone())
        .with_ansi(false)
        .finish();
    // The test runtime has one thread.
    let guard = tracing::subscriber::set_default(sub);
    for path in ["/a", "/b"] {
        assert_eq!(
            c.redeem(&endpoints(&idp.url(path)), "the-code", "v").await,
            Err(ProviderFault::CodeRefused)
        );
    }
    assert_eq!(
        gone.redeem(&endpoints(&nobody), "the-code", "v").await,
        Err(ProviderFault::Unavailable)
    );
    assert_eq!(gone.discovery().await, Err(ProviderFault::Unavailable));
    drop(guard);
    let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    let lines: Vec<&str> = text
        .lines()
        .filter(|l| l.contains("console sign-in"))
        .collect();
    assert_eq!(lines.len(), 4, "{text}");
    let warned = format!("issuer={nobody:?} detail=");
    for (line, (level, message, fields)) in lines.iter().zip([
        (
            "INFO",
            "the token endpoint refused the code",
            "status=400 Bad Request error=\"invalid_grant\"",
        ),
        ("INFO", "the token endpoint answered no id_token", ""),
        ("WARN", "the token endpoint failed", warned.as_str()),
        ("WARN", "the provider's discovery failed", warned.as_str()),
    ]) {
        let want =
            format!(" {level} attenuo_server::console_oidc: console sign-in: {message} {fields}");
        assert!(line.contains(want.trim_end()), "{line}");
    }
    assert!(!text.contains("the-code"), "{text}");
    assert!(!text.contains("not+a+secret") && !text.contains("not a secret"));
}

/// A provider that counts the fetches of its discovery document, holds each one while `held`
/// is set, and answers with the document or, while `broken`, with 503.
#[derive(Clone, Default)]
struct Provider {
    issuer: Arc<Mutex<String>>,
    fetches: Arc<AtomicU32>,
    broken: Arc<AtomicBool>,
    held: Arc<Mutex<Option<Arc<Semaphore>>>>,
}

impl Provider {
    async fn start() -> (Self, attenuo_proxy::testing::Spawned) {
        let me = Self::default();
        let served = me.clone();
        let app = Router::new().fallback(move || served.clone().answer());
        let running = attenuo_proxy::testing::spawn_router(app).await.unwrap();
        *me.issuer.lock().unwrap() = running.url("");
        (me, running)
    }

    async fn answer(self) -> (StatusCode, Json<Value>) {
        self.fetches.fetch_add(1, Ordering::SeqCst);
        let held = self.held.lock().unwrap().clone();
        if let Some(held) = held {
            held.acquire().await.unwrap().forget();
        }
        if self.broken.load(Ordering::SeqCst) {
            return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({})));
        }
        let issuer = self.issuer.lock().unwrap().clone();
        let doc = json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/authorize"),
            "token_endpoint": format!("{issuer}/token"),
        });
        (StatusCode::OK, Json(doc))
    }

    fn client(&self) -> Arc<OidcClient> {
        client(&self.issuer.lock().unwrap())
    }

    fn fetches(&self) -> u32 {
        self.fetches.load(Ordering::SeqCst)
    }

    /// Hold the answers from now on; a permit lets one go.
    fn hold(&self) -> Arc<Semaphore> {
        let held = Arc::new(Semaphore::new(0));
        *self.held.lock().unwrap() = Some(held.clone());
        held
    }

    async fn reached(&self, fetches: u32) {
        let wait = async {
            while self.fetches() < fetches {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(20), wait)
            .await
            .expect("the provider was not asked");
    }
}

/// Make the fetch that ended last one that ended `age` ago.
fn age_last_fetch(c: &OidcClient, age: Duration) {
    let mut last = c.discovery.lock().unwrap();
    let (outcome, _) = last.as_ref().unwrap().peek().unwrap().clone();
    let at = Instant::now().checked_sub(age).unwrap();
    let aged = std::future::ready((outcome, at)).boxed().shared();
    assert!(aged.clone().now_or_never().is_some());
    *last = Some(aged);
}

/// Many who need the document at once make one fetch, and all get its outcome: the document,
/// and as well a failure.
#[tokio::test]
async fn all_who_need_the_document_at_once_wait_for_one_fetch() {
    for broken in [false, true] {
        let (idp, _running) = Provider::start().await;
        idp.broken.store(broken, Ordering::SeqCst);
        let held = idp.hold();
        let c = idp.client();
        let mut asking = tokio::task::JoinSet::new();
        for _ in 0..50 {
            let c = c.clone();
            asking.spawn(async move { c.discovery().await.map(|_| ()) });
        }
        idp.reached(1).await;
        // Every permit there could be a use for, so that more fetches would all be answered.
        held.add_permits(1000);
        let mut answers = 0;
        while let Some(answer) = asking.join_next().await {
            assert_eq!(answer.unwrap().is_err(), broken);
            answers += 1;
        }
        assert_eq!((answers, idp.fetches()), (50, 1), "broken: {broken}");
    }
}

/// A failed fetch is the answer for 5 seconds, and then the provider is asked again; the
/// document is the answer for 300.
#[tokio::test]
async fn a_failed_fetch_stands_for_5_seconds_and_a_document_for_300() {
    let (idp, _running) = Provider::start().await;
    let c = idp.client();
    idp.broken.store(true, Ordering::SeqCst);
    let gone = Err(ProviderFault::Unavailable);
    assert_eq!(c.discovery().await, gone);
    // The provider is back; within the 5 seconds it is not asked.
    idp.broken.store(false, Ordering::SeqCst);
    age_last_fetch(&c, Duration::from_secs(4));
    for _ in 0..3 {
        assert_eq!(c.discovery().await, gone);
    }
    assert_eq!(idp.fetches(), 1);
    age_last_fetch(&c, Duration::from_secs(5));
    assert!(c.discovery().await.is_ok());
    assert_eq!(idp.fetches(), 2);
    // The provider is gone again; the document is used until it is 300 seconds old.
    idp.broken.store(true, Ordering::SeqCst);
    age_last_fetch(&c, Duration::from_secs(290));
    assert!(c.discovery().await.is_ok());
    assert_eq!(idp.fetches(), 2);
    age_last_fetch(&c, Duration::from_secs(300));
    assert_eq!(c.discovery().await, gone);
    assert_eq!(idp.fetches(), 3);
}

/// The fetch goes on when the one who started it goes away: the next one waits for that
/// fetch and starts no other, and it comes to its end with nobody waiting.
#[tokio::test]
async fn a_fetch_outlives_the_request_that_started_it() {
    let (idp, _running) = Provider::start().await;
    let held = idp.hold();
    let c = idp.client();
    for _ in 0..5 {
        let asked = tokio::time::timeout(Duration::from_millis(50), c.discovery()).await;
        assert!(
            asked.is_err(),
            "answered while the provider held its answer"
        );
        idp.reached(1).await;
    }
    held.add_permits(1000);
    // The fetch holds the client until it ends.
    let ended = async {
        while Arc::strong_count(&c) > 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), ended)
        .await
        .expect("the fetch did not go on with nobody waiting");
    assert!(c.discovery().await.is_ok());
    assert_eq!(idp.fetches(), 1);
}

/// A fetch that ended while nobody waited, longer ago than its outcome stands, is not the
/// answer: the provider is asked again.
#[tokio::test]
async fn an_outcome_nobody_waited_for_is_not_used_past_its_time() {
    let (idp, _running) = Provider::start().await;
    let c = idp.client();
    let old = Instant::now().checked_sub(Duration::from_secs(6)).unwrap();
    let unread = async move { (Err(ProviderFault::Unavailable), old) };
    *c.discovery.lock().unwrap() = Some(unread.boxed().shared());
    assert!(c.discovery().await.is_ok());
    assert_eq!(idp.fetches(), 1);
}

/// A fetch whose task stopped with no outcome is a failed one: nobody waits for it forever,
/// and the provider is asked again after 5 seconds.
#[tokio::test]
async fn a_fetch_that_stopped_counts_as_failed() {
    let (idp, _running) = Provider::start().await;
    let _held = idp.hold();
    let c = idp.client();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let starting = c.clone();
    rt.spawn(async move { starting.discovery().await.map(|_| ()) });
    idp.reached(1).await;
    rt.shutdown_background();
    let answer = tokio::time::timeout(Duration::from_secs(20), c.discovery())
        .await
        .expect("waited for a fetch that no longer runs");
    assert_eq!(answer, Err(ProviderFault::Unavailable));
    *idp.held.lock().unwrap() = None;
    assert_eq!(c.discovery().await, Err(ProviderFault::Unavailable));
    assert_eq!(idp.fetches(), 1);
    age_last_fetch(&c, Duration::from_secs(5));
    assert!(c.discovery().await.is_ok());
}

/// An answer that asks for less, or that says the endpoint failed, gives a pause: its own
/// `Retry-After` in seconds within bounds, or ours. One about the code gives none.
#[test]
fn the_pause_an_answer_asks_for() {
    let of = |status: u16, after: Option<&'static str>| {
        let mut headers = HeaderMap::new();
        if let Some(after) = after {
            headers.insert(header::RETRY_AFTER, HeaderValue::from_static(after));
        }
        pause_of(StatusCode::from_u16(status).unwrap(), &headers).map(|d| d.as_secs())
    };
    for (status, after, want) in [
        (429, None, Some(5)),
        (429, Some("17"), Some(17)),
        (429, Some("0"), Some(1)),
        (429, Some("86400"), Some(60)),
        (429, Some("99999999999999999999999"), Some(5)),
        (429, Some("-3"), Some(5)),
        (429, Some("Wed, 21 Oct 2026 07:28:00 GMT"), Some(5)),
        (500, None, Some(1)),
        (503, None, Some(1)),
        (503, Some("9"), Some(9)),
        (200, Some("9"), None),
        (400, Some("9"), None),
        (401, None, None),
    ] {
        assert_eq!(of(status, after), want, "{status} {after:?}");
    }
}

/// On the connect pages 32 wait for the discovery document, and one more is refused at once. A
/// place is free again when the one who waits goes away, when the document is there, and when the
/// fetch failed. An answer that is there takes none. The console's client refuses nobody.
#[tokio::test]
async fn only_so_many_wait_for_the_discovery_document_of_the_pages() {
    let (idp, _running) = Provider::start().await;
    let held = idp.hold();
    let issuer = idp.issuer.lock().unwrap().clone();
    let ask = |c: &Arc<OidcClient>| {
        let one = |_| {
            let c = c.clone();
            tokio::spawn(async move { c.discovery().await.map(|_| ()) })
        };
        (0..40).map(one).collect::<Vec<_>>()
    };
    for broken in [false, true] {
        idp.broken.store(broken, Ordering::SeqCst);
        let c = pages_client("acme", &issuer);
        let free = || c.waiting.as_ref().unwrap().available_permits();
        let before = idp.fetches();
        for round in ["go away", "wait", "another fetch"] {
            let all = ask(&c);
            // The provider does not answer yet.
            let refused = async {
                while all.iter().filter(|a| a.is_finished()).count() < 8 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                idp.reached(before + 1).await;
                tokio::time::sleep(Duration::from_millis(50)).await;
                all.iter().filter(|a| a.is_finished()).count()
            };
            let refused = tokio::time::timeout(Duration::from_secs(20), refused).await;
            assert_eq!(refused, Ok(8), "broken: {broken}, {round}");
            if round == "go away" {
                all.iter().for_each(|a| a.abort());
                for one in all {
                    let _ = one.await;
                }
                assert_eq!(free(), DISCOVERY_WAITING);
                continue;
            }
            held.add_permits(1);
            let (mut waited, mut turned_away) = (0, 0);
            for one in all {
                match one.await.unwrap() {
                    Err(ProviderFault::TooManyWaiting) => turned_away += 1,
                    answer => {
                        let want = if broken {
                            Err(ProviderFault::Unavailable)
                        } else {
                            Ok(())
                        };
                        assert_eq!(answer, want);
                        waited += 1;
                    }
                }
            }
            assert_eq!((waited, turned_away), (32, 8), "broken: {broken}, {round}");
            assert_eq!(free(), DISCOVERY_WAITING);
            let waiting = c.waiting.as_ref().unwrap();
            let places = (0..DISCOVERY_WAITING).map(|_| waiting.try_acquire().unwrap());
            let places: Vec<_> = places.collect();
            assert_eq!(c.discovery().await.is_err(), broken);
            drop(places);
            age_last_fetch(&c, Duration::from_secs(300));
        }
        assert_eq!(idp.fetches() - before, 2, "broken: {broken}");
    }
    idp.broken.store(false, Ordering::SeqCst);
    let c = idp.client();
    let all = ask(&c);
    held.add_permits(1);
    for one in all {
        assert_eq!(one.await.unwrap(), Ok(()));
    }
}

/// A client made under a tenant's egress rule asks for the discovery document only where the rule
/// lets it: a literal address, which no resolver sees, is refused before a request.
#[tokio::test]
async fn the_discovery_address_is_under_the_egress_rule() {
    use crate::tenancy::egress::{Egress, EgressAllow};
    let (idp, _running) = Provider::start().await;
    for (allowed, asked) in [("idp.example", 0), ("127.0.0.1/32", 1)] {
        let egress = Egress::new(EgressAllow::parse(&[allowed.to_owned()]).unwrap());
        let c = jwks::with_egress(&egress, "acme", || idp.client());
        assert_eq!(c.bound_to(), Some("acme"));
        assert_eq!(c.discovery().await.is_ok(), asked == 1, "{allowed}");
        assert_eq!(idp.fetches(), asked, "{allowed}");
    }
}

/// The lines of the pages have a target of their own and name the tenant. Two tenants with one
/// provider do not take lines from each other, and nor do two providers of one tenant.
#[tokio::test]
async fn the_lines_of_the_pages_name_the_tenant() {
    let logged = crate::tenancy::routes::routes_tests::proxy_tests::Logged::default();
    let _guard = tracing::subscriber::set_default(logged.subscriber());
    let refused = attenuo_proxy::testing::refused_addr();
    let (nobody, second) = (refused.url("/first"), refused.url("/second"));
    for (tenant, issuer) in [
        ("alpha", &nobody),
        ("beta", &nobody),
        ("alpha", &nobody),
        ("alpha", &second),
    ] {
        let c = pages_client(tenant, issuer);
        assert_eq!(c.discovery().await, Err(ProviderFault::Unavailable));
    }
    let message = "sign-in on the connect pages: the provider's discovery failed";
    let lines = logged.lines(message);
    assert_eq!(lines.len(), 3, "{lines:?}");
    let want = [("alpha", &nobody), ("beta", &nobody), ("alpha", &second)];
    for (line, (tenant, issuer)) in lines.iter().zip(want) {
        assert!(line.contains(" WARN attenuo_server::connect: "), "{line}");
        assert!(line.contains(&format!("tenant={tenant} ")), "{line}");
        assert!(line.contains(&format!("issuer={issuer:?} ")), "{line}");
    }
    assert_eq!(logged.lines("console").len(), 0);
}
