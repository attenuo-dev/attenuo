//! The Google Cloud access token of a cloud signer (`cloud::gcp::token`), against a fake
//! metadata server over real HTTP on loopback. The tokens are made at run time. All log lines of
//! the process, at every level, go to one buffer that the tests search for tokens.

#[path = "../../attenuo-audit/tests/common/without_bounds.rs"]
mod without_bounds;

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::time::{Duration, Instant, SystemTime};

use attenuo_server::cloud::gcp::token::{
    CredentialErrorKind, CredentialStatus, TokenProvider, TokenSettings,
};

static LOGS: Mutex<Vec<u8>> = Mutex::new(Vec::new());

struct Logs;

impl std::io::Write for Logs {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        LOGS.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Keep every log line of the process, the refresh threads' included.
fn capture_logs() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(|| Logs)
            .init();
    });
}

fn logs() -> String {
    String::from_utf8_lossy(&LOGS.lock().unwrap()).into_owned()
}

/// A value no other test has, made at run time.
fn unique(what: &str) -> String {
    static N: AtomicUsize = AtomicUsize::new(0);
    let n = N.fetch_add(1, Ordering::SeqCst);
    format!("{what}.{}x{n}x", std::process::id())
}

/// `(status line, header lines, body)`.
type Reply = (String, String, String);

const FLAVOR: &str = "Metadata-Flavor: Google\r\n";

/// A metadata server on loopback: request `n` (from 1) for the token is answered by
/// `answers(n)`. As the real one, it refuses a request without `Metadata-Flavor: Google`.
struct Fake {
    addr: SocketAddr,
    /// The request line of each request, and when it came.
    got: Arc<Mutex<Vec<(String, SystemTime)>>>,
}

impl Fake {
    fn start(answers: impl Fn(usize) -> Reply + Send + Sync + 'static) -> Self {
        capture_logs();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let got: Arc<Mutex<Vec<(String, SystemTime)>>> = Arc::default();
        let (g, answers) = (Arc::clone(&got), Arc::new(answers));
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let (g, answers) = (Arc::clone(&g), Arc::clone(&answers));
                std::thread::spawn(move || {
                    let Some(head) = read_head(&mut stream) else {
                        return;
                    };
                    let n = {
                        let mut g = g.lock().unwrap();
                        let line = head.lines().next().unwrap_or_default().to_owned();
                        g.push((line, SystemTime::now()));
                        g.len()
                    };
                    let asked_as_it_must = head
                        .lines()
                        .any(|l| l.eq_ignore_ascii_case("metadata-flavor: google"));
                    let (status, headers, body) = if asked_as_it_must {
                        answers(n)
                    } else {
                        let body = "Missing Metadata-Flavor:Google header.";
                        ("403 Forbidden".into(), FLAVOR.into(), body.into())
                    };
                    let _ = stream.write_all(
                        format!(
                            "HTTP/1.1 {status}\r\n{headers}content-length: {}\r\n\
                             connection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    );
                });
            }
        });
        Self { addr, got }
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn count(&self) -> usize {
        self.got.lock().unwrap().len()
    }
}

/// The request line and headers of a request without a body.
fn read_head(stream: &mut TcpStream) -> Option<String> {
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = stream.read(&mut buf).ok()?;
        if n == 0 {
            return None;
        }
        raw.extend_from_slice(&buf[..n]);
        let text = String::from_utf8_lossy(&raw);
        if let Some((head, _)) = text.split_once("\r\n\r\n") {
            return Some(head.to_owned());
        }
    }
}

fn body(token: &str, expires_in: u64) -> String {
    serde_json::json!({
        "access_token": token,
        "expires_in": expires_in,
        "token_type": "Bearer",
    })
    .to_string()
}

fn ok(token: &str, expires_in: u64) -> Reply {
    ("200 OK".into(), FLAVOR.into(), body(token, expires_in))
}

fn unavailable() -> Reply {
    let status = "503 Service Unavailable";
    (status.into(), FLAVOR.into(), "text-of-the-answer".into())
}

fn settings() -> TokenSettings {
    TokenSettings {
        section: "[issuer.gcp_kms]",
        timeout: Duration::from_secs(5),
    }
}

fn connect(fake: &Fake) -> Arc<TokenProvider> {
    TokenProvider::connect_at_for_tests(&settings(), &fake.url())
        .unwrap_or_else(|e| panic!("{e:#}"))
}

/// Why `server` gives no provider: `Display` and `Debug` of the error, for token searches.
fn refused(server: &str) -> String {
    let e = TokenProvider::connect_at_for_tests(&settings(), server).expect_err("a provider");
    format!("{e:#} {e:?}")
}

fn wait_until(what: &str, f: impl Fn() -> bool) {
    let started = Instant::now();
    while !f() {
        assert!(started.elapsed() < Duration::from_secs(20), "never: {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Past the shortest time between two refreshes (1 s).
const PAUSE: Duration = Duration::from_millis(1100);

#[tokio::test(flavor = "multi_thread")]
async fn the_token_is_read_and_refreshed_before_it_expires() {
    const LIFETIME: Duration = Duration::from_secs(6);
    let token = unique("a");
    let t = token.clone();
    let fake = Fake::start(move |n| ok(&format!("{t}n{n}"), LIFETIME.as_secs()));
    let p = connect(&fake);
    assert_eq!(p.source(), "metadata");
    let first = p.credentials().await.unwrap();
    assert_eq!(first.as_str(), format!("{token}n1"));
    wait_until("the second token is in use", || {
        futures_now(p.credentials()).as_str() != first.as_str()
    });
    let second = p.credentials().await.unwrap();
    assert_eq!(second.as_str(), format!("{token}n2"));
    let got = fake.got.lock().unwrap().clone();
    for (line, _) in &got {
        assert_eq!(
            line,
            "GET /computeMetadata/v1/instance/service-accounts/default/token HTTP/1.1"
        );
    }
    let after = got[1].1.duration_since(got[0].1).unwrap();
    assert!(after > LIFETIME / 2 && after < LIFETIME, "{after:?}");
    // The one Google Cloud refused is not handed out again.
    let same = p.refresh(&first).await.unwrap();
    assert!(Arc::ptr_eq(&same, &second));
}

/// The outcome of a call that has its answer in memory.
fn futures_now<T, E: std::fmt::Debug>(call: impl std::future::Future<Output = Result<T, E>>) -> T {
    let mut call = std::pin::pin!(call);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match call.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(answer) => answer.unwrap(),
        std::task::Poll::Pending => panic!("a valid token was not at hand"),
    }
}

/// The metadata server keeps a token until shortly before it expires (here 2 s, there about
/// 5 minutes), and until then answers with it again and with fewer seconds left.
#[test]
fn the_same_token_with_less_time_left_is_no_failure_and_no_loop() {
    let (kept, next) = (unique("kept"), unique("next"));
    let (k, n) = (kept.clone(), next.clone());
    let expires = Instant::now() + Duration::from_secs(9);
    let fake =
        Fake::start(
            move |_| match expires.saturating_duration_since(Instant::now()).as_secs() {
                left @ 2.. => ok(&k, left),
                _ => ok(&n, 3600),
            },
        );
    let p = connect(&fake);
    let first = futures_now(p.credentials());
    assert_eq!(first.as_str(), kept);
    let started = Instant::now();
    loop {
        // There is a valid token at every moment, and the status never says otherwise.
        let now = futures_now(p.credentials());
        assert_ne!(p.status(), CredentialStatus::Failing);
        if now.as_str() == next {
            break;
        }
        // The same token is the same value, so a caller can tell that it got no other.
        assert!(Arc::ptr_eq(&now, &first));
        assert!(started.elapsed() < Duration::from_secs(9), "no new token");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(p.status(), CredentialStatus::Ok);
    let got = fake.got.lock().unwrap().clone();
    assert!((3..=5).contains(&got.len()), "{} requests", got.len());
    for two in got.windows(2) {
        let between = two[1].1.duration_since(two[0].1).unwrap();
        assert!(between > Duration::from_millis(990), "{between:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_token_that_the_server_hands_out_again_is_the_same_value() {
    let token = unique("again");
    let t = token.clone();
    let fake = Fake::start(move |n| ok(&t, 3600 - n as u64));
    let p = connect(&fake);
    let old = p.credentials().await.unwrap();
    tokio::time::sleep(PAUSE).await;
    for requests in [2, 3] {
        let same = p.refresh(&old).await.unwrap();
        assert!(Arc::ptr_eq(&same, &old), "it looks like another token");
        assert_eq!(fake.count(), requests);
        tokio::time::sleep(PAUSE).await;
    }
    assert_eq!(p.status(), CredentialStatus::Ok);
}

#[tokio::test(flavor = "multi_thread")]
async fn failed_refreshes_show_as_expiring_then_failing() {
    let token = unique("b");
    let t = token.clone();
    let up = Arc::new(AtomicBool::new(false));
    let u = Arc::clone(&up);
    let fake = Fake::start(move |n| match n {
        1 => ok(&t, 4),
        _ if u.load(Ordering::SeqCst) => ok(&format!("{t}again"), 3600),
        _ => unavailable(),
    });
    let p = connect(&fake);
    assert_eq!(p.status().as_str(), "expiring");
    wait_until("a failed refresh", || fake.count() >= 2);
    assert_eq!(p.credentials().await.unwrap().as_str(), token);
    assert_eq!(p.status(), CredentialStatus::Expiring);
    wait_until("the token expires", || {
        p.status() == CredentialStatus::Failing
    });
    let e = p.credentials().await.unwrap_err();
    assert_eq!(e.kind, CredentialErrorKind::Unavailable);
    let text = format!("{e} {e:?}");
    assert!(
        text.contains("the metadata server answered HTTP 503"),
        "{text}"
    );
    assert!(!text.contains("text-of-the-answer"), "{text}");
    up.store(true, Ordering::SeqCst);
    wait_until("it recovers", || p.status() == CredentialStatus::Ok);
    let c = p.credentials().await.unwrap();
    assert_eq!(c.as_str(), format!("{token}again"));
}

#[test]
fn a_name_in_place_of_the_address_is_refused_before_anything_is_sent() {
    let fake = Fake::start(|_| ok("made-up", 3600));
    let port = fake.addr.port();
    for server in [
        format!("http://localhost:{port}"),
        "http://metadata.google.internal".into(),
        "https://metadata.google.internal".into(),
        format!("https://127.0.0.1:{port}"),
        "http://10.0.0.1".into(),
        format!("{}/computeMetadata", fake.url()),
    ] {
        let e = refused(&server);
        assert!(
            e.starts_with("[issuer.gcp_kms] the metadata server's URL"),
            "{server}: {e}"
        );
    }
    assert_eq!(fake.count(), 0);
}

/// Only the metadata server's own answers are taken, and nothing of another one is shown.
#[test]
fn an_answer_that_is_not_the_metadata_servers_is_refused_and_not_quoted() {
    let marker = unique("marker");
    let good = body(&marker, 3600);
    let ok = "200 OK";
    for (status, headers, body, why) in [
        // A token, but nothing says that the metadata server gave it.
        (ok, "", good.clone(), "Metadata-Flavor: Google header"),
        (
            ok,
            "Metadata-Flavor: Other\r\n",
            good.clone(),
            "Metadata-Flavor: Google header",
        ),
        (ok, FLAVOR, marker.clone(), "not with a JSON object"),
        (ok, FLAVOR, format!("[{good}]"), "not with a JSON object"),
        // The JSON parser's own message quotes this one.
        (
            ok,
            FLAVOR,
            good.replace("3600", &format!("\"{marker}\"")),
            "not with a JSON object",
        ),
        (ok, FLAVOR, good.replace("Bearer", "MAC"), "token_type"),
        (ok, FLAVOR, " ".repeat(65 * 1024), "larger than"),
        ("404 Not Found", FLAVOR, good.clone(), "HTTP 404"),
        ("403 Forbidden", FLAVOR, good.clone(), "HTTP 403"),
    ] {
        let (s, h) = (status.to_owned(), headers.to_owned());
        let fake = Fake::start(move |_| (s.clone(), h.clone(), body.clone()));
        let e = refused(&fake.url());
        assert!(
            e.contains("[issuer.gcp_kms] credentials (metadata): the metadata server"),
            "{e}"
        );
        assert!(e.contains(why), "{why}: {e}");
        assert!(!e.contains(&marker), "{e}");
        assert_eq!(fake.count(), 1, "{why}");
    }
    assert!(!logs().contains(&marker));
}

/// The server counts the seconds left when it answers, so a slow answer has fewer of them.
#[test]
fn the_seconds_left_count_from_the_request() {
    let fake = Fake::start(|_| {
        std::thread::sleep(Duration::from_millis(1500));
        ok("made-up", 1)
    });
    let e = refused(&fake.url());
    assert!(e.contains("already expired"), "{e}");
}

#[test]
fn a_redirect_is_not_followed() {
    let other = Fake::start(|_| ok("made-up", 3600));
    let to = format!("{FLAVOR}location: {}/elsewhere\r\n", other.url());
    let fake = Fake::start(move |_| ("302 Found".into(), to.clone(), String::new()));
    let e = refused(&fake.url());
    assert!(e.contains("a redirect to http://127.0.0.1:"), "{e}");
    assert!(!e.contains("elsewhere"), "{e}");
    assert_eq!((fake.count(), other.count()), (1, 0));
}

/// What the other tests rest on: the fake answers as the real server does to a request without
/// the header. And the start tries again what may pass.
#[test]
fn the_fake_refuses_a_request_without_the_header() {
    let fake = Fake::start(|n| {
        if n < 4 {
            unavailable()
        } else {
            ok("made-up", 3600)
        }
    });
    let rt = tokio::runtime::Runtime::new().unwrap();
    let status = rt.block_on(async {
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        client.get(fake.url()).send().await.unwrap().status()
    });
    assert_eq!(status, 403);
    connect(&fake);
    assert_eq!(fake.count(), 4);
}

/// No token in any log line at any level, in an error, or in `Debug` of what holds one, over
/// good and failed refreshes and one that gives the same token again.
#[test]
fn no_token_reaches_a_log_line_or_debug_output() {
    let tokens = [unique("one"), unique("two")];
    let [one, two] = tokens.clone();
    let fake = Fake::start(move |n| match n {
        1 => ok(&one, 6),
        2 => ok(&one, 3),
        3 => unavailable(),
        _ => ok(&two, 3600),
    });
    let mut s = settings();
    s.section = "[test.secrets]";
    let p = TokenProvider::connect_at_for_tests(&s, &fake.url()).unwrap();
    let mut shown = format!("{p:?} {:?}", futures_now(p.credentials()));
    wait_until("a good refresh after a failed one", || {
        p.status() == CredentialStatus::Ok
    });
    shown += &format!("{p:?} {:?} {s:?}", futures_now(p.credentials()));
    assert_eq!(fake.count(), 4);
    let logs = logs();
    // The lines the search is about are there.
    for line in [
        "[test.secrets]: a refresh gave the cloud credentials in use once more",
        "[test.secrets]: refreshing the cloud credentials failed",
        "[test.secrets]: the cloud credentials were refreshed",
    ] {
        assert!(logs.contains(line), "no log line with {line:?}");
    }
    assert!(shown.contains("AccessToken"), "{shown}");
    for token in tokens {
        assert!(!logs.contains(&token), "a log line holds a token");
        assert!(!shown.contains(&token), "Debug shows a token");
    }
}
