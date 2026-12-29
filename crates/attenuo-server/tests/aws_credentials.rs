//! The credential provider of the cloud signers (`cloud::aws::creds`) and its HTTP client
//! (`cloud::http`), against a fake STS and a fake container endpoint over real HTTP on
//! loopback. Every token, key and ARN is made at run time. All log lines of the process, at
//! every level, go to one buffer that the tests search for secrets.

#[path = "../../attenuo-audit/tests/common/without_bounds.rs"]
mod without_bounds;

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::time::{Duration, Instant, SystemTime};

use attenuo_server::cloud::aws::creds::{
    CredentialErrorKind, CredentialProvider, CredentialSettings, CredentialSource, CredentialStatus,
};
use attenuo_server::cloud::http::{secret_header, Client, Endpoint, HttpError};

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
    format!("{what}{}x{n}x", std::process::id())
}

/// One request as received.
#[derive(Clone, Debug)]
struct Got {
    /// `POST / HTTP/1.1`.
    line: String,
    headers: Vec<(String, String)>,
    body: String,
    at: SystemTime,
}

impl Got {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    fn form(&self, name: &str) -> Option<String> {
        form_urlencoded::parse(self.body.as_bytes())
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.into_owned())
    }
}

/// `(status line, extra header lines, body)`.
type Reply = (String, String, String);
type Answers = Box<dyn Fn(usize, &Got) -> Reply + Send + Sync>;

/// An HTTP server on loopback: request `n` (from 1) is answered by `answers(n, request)`.
struct Fake {
    addr: SocketAddr,
    got: Arc<Mutex<Vec<Got>>>,
    /// The most requests being answered at once.
    together: Arc<AtomicUsize>,
}

impl Fake {
    fn start(answers: impl Fn(usize, &Got) -> Reply + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let got: Arc<Mutex<Vec<Got>>> = Arc::default();
        let (now, together) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let answers: Arc<Answers> = Arc::new(Box::new(answers));
        let (g, t) = (Arc::clone(&got), Arc::clone(&together));
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let (g, t, now, answers) = (
                    Arc::clone(&g),
                    Arc::clone(&t),
                    Arc::clone(&now),
                    Arc::clone(&answers),
                );
                std::thread::spawn(move || {
                    let Some(req) = read_request(&mut stream) else {
                        return;
                    };
                    let n = {
                        let mut g = g.lock().unwrap();
                        g.push(req.clone());
                        g.len()
                    };
                    t.fetch_max(now.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                    let (status, headers, body) = answers(n, &req);
                    now.fetch_sub(1, Ordering::SeqCst);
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
        Self {
            addr,
            got,
            together,
        }
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn got(&self) -> Vec<Got> {
        self.got.lock().unwrap().clone()
    }

    fn count(&self) -> usize {
        self.got.lock().unwrap().len()
    }
}

fn read_request(stream: &mut TcpStream) -> Option<Got> {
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
        let text = String::from_utf8_lossy(&raw).into_owned();
        let Some((head, body)) = text.split_once("\r\n\r\n") else {
            continue;
        };
        let mut lines = head.lines();
        let line = lines.next()?.to_owned();
        let headers: Vec<(String, String)> = lines
            .filter_map(|l| l.split_once(": "))
            .map(|(k, v)| (k.to_ascii_lowercase(), v.to_owned()))
            .collect();
        let got = Got {
            line,
            headers,
            body: body.to_owned(),
            at: SystemTime::now(),
        };
        let len: usize = got
            .header("content-length")
            .map_or(0, |l| l.parse().unwrap());
        if got.body.len() >= len {
            return Some(got);
        }
    }
}

fn ok(body: String) -> Reply {
    ("200 OK".into(), String::new(), body)
}

fn error(status: &str, code: &str) -> Reply {
    let body = format!(
        "<ErrorResponse><Error><Type>Sender</Type><Code>{code}</Code>\
         <Message>text-of-the-answer</Message></Error></ErrorResponse>"
    );
    (status.into(), String::new(), body)
}

fn in_(lifetime: Duration) -> String {
    time::OffsetDateTime::from(SystemTime::now() + lifetime)
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap()
}

/// What STS answers with credentials named after `tag`.
fn sts(tag: &str, lifetime: Duration) -> Reply {
    ok(format!(
        "<AssumeRoleWithWebIdentityResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\">\n\
         <AssumeRoleWithWebIdentityResult><SubjectFromWebIdentityToken>sub\
         </SubjectFromWebIdentityToken><Credentials>\n\
         <SessionToken>session{tag}</SessionToken>\n\
         <SecretAccessKey>secret{tag}</SecretAccessKey>\n\
         <Expiration>{}</Expiration>\n<AccessKeyId>ID{tag}</AccessKeyId>\n\
         </Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>\n",
        in_(lifetime)
    ))
}

fn container(tag: &str, lifetime: Duration) -> Reply {
    ok(serde_json::json!({
        "AccessKeyId": format!("ID{tag}"),
        "SecretAccessKey": format!("secret{tag}"),
        "Token": format!("session{tag}"),
        "Expiration": in_(lifetime),
        "AccountId": "other members are read over",
    })
    .to_string())
}

/// Write a file only its owner can read.
fn secret_file(path: &Path, text: &str) {
    std::fs::write(path, text).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

struct Dir {
    dir: tempfile::TempDir,
}

impl Dir {
    fn new() -> Self {
        capture_logs();
        Self {
            dir: tempfile::tempdir().unwrap(),
        }
    }

    fn file(&self, name: &str, text: &str) -> PathBuf {
        let path = self.dir.path().join(name);
        secret_file(&path, text);
        path
    }
}

fn role_arn() -> String {
    format!("arn:aws:iam::{}:role/attenuo-test", "0".repeat(12))
}

fn settings(source: CredentialSource) -> CredentialSettings {
    CredentialSettings {
        section: "[issuer.aws_kms]",
        source,
        timeout: Duration::from_secs(5),
    }
}

fn web_identity(sts_endpoint: String, token: &Path) -> CredentialSettings {
    settings(CredentialSource::WebIdentity {
        sts_endpoint,
        role_arn: role_arn(),
        web_identity_token_path: token.to_owned(),
        ca_pem_path: None,
    })
}

fn container_at(credentials_url: String, token: Option<&Path>) -> CredentialSettings {
    settings(CredentialSource::Container {
        credentials_url,
        authorization_token_path: token.map(Path::to_owned),
        ca_pem_path: None,
    })
}

fn connect(s: &CredentialSettings) -> Arc<CredentialProvider> {
    CredentialProvider::connect(s).unwrap_or_else(|e| panic!("{e:#}"))
}

/// Why `s` gives no provider: `Display` and `Debug` of the error, for secret searches.
fn refused(s: &CredentialSettings) -> String {
    let e = CredentialProvider::connect(s).expect_err("a provider");
    format!("{e:#} {e:?}")
}

fn wait_until(what: &str, f: impl Fn() -> bool) {
    let started = Instant::now();
    while !f() {
        assert!(started.elapsed() < Duration::from_secs(20), "never: {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

const HOUR: Duration = Duration::from_secs(3600);
/// Past the shortest time between two refreshes (1 s).
const PAUSE: Duration = Duration::from_millis(1100);

#[tokio::test(flavor = "multi_thread")]
async fn web_identity_posts_the_token_in_the_form_body() {
    let dir = Dir::new();
    let tag = unique("a");
    let t = tag.clone();
    let fake = Fake::start(move |_, _| sts(&t, HOUR));
    let token = unique("token+/=&");
    let path = dir.file("token", &format!("{token}\n"));
    // Called inside a runtime, as a server's start is.
    let p = connect(&web_identity(fake.url(), &path));
    let c = p.credentials().await.unwrap();
    assert_eq!(c.access_key_id, format!("ID{tag}"));
    assert_eq!(c.secret_access_key, format!("secret{tag}"));
    assert_eq!(c.session_token, Some(format!("session{tag}")));
    assert_eq!(
        (p.status(), p.source()),
        (CredentialStatus::Ok, "web_identity")
    );

    let got = fake.got();
    assert_eq!(got.len(), 1, "one request serves every caller");
    let r = &got[0];
    assert_eq!(r.line, "POST / HTTP/1.1");
    assert_eq!(
        r.header("content-type"),
        Some("application/x-www-form-urlencoded; charset=utf-8")
    );
    for name in ["authorization", "x-amz-security-token", "x-amz-date"] {
        assert_eq!(r.header(name), None, "{name}");
    }
    let mut form: Vec<(String, String)> = form_urlencoded::parse(r.body.as_bytes())
        .into_owned()
        .collect();
    form.sort();
    let want = [
        ("Action", "AssumeRoleWithWebIdentity".to_owned()),
        ("RoleArn", role_arn()),
        ("RoleSessionName", "attenuo".to_owned()),
        ("Version", "2011-06-15".to_owned()),
        ("WebIdentityToken", token),
    ];
    let want: Vec<(String, String)> = want.map(|(k, v)| (k.to_owned(), v)).to_vec();
    assert_eq!(form, want);
}

#[test]
fn a_refresh_comes_before_expiry_and_reads_the_token_file_again() {
    const LIFETIME: Duration = Duration::from_secs(6);
    for (kind, reply) in [
        ("sts", sts as fn(&str, Duration) -> Reply),
        ("container", container),
    ] {
        let dir = Dir::new();
        let tag = unique("b");
        let t = tag.clone();
        let fake = Fake::start(move |n, _| reply(&format!("{t}n{n}"), LIFETIME));
        let (one, two) = (unique("token"), unique("token"));
        let path = dir.file("token", &one);
        let p = connect(&match kind {
            "sts" => web_identity(fake.url(), &path),
            _ => container_at(format!("{}/v1/credentials", fake.url()), Some(&path)),
        });
        // The platform rotates the token.
        dir.file("token", &two);
        wait_until("a second request", || fake.count() >= 2);
        let got = fake.got();
        let sent = |r: &Got| match kind {
            "sts" => r.form("WebIdentityToken"),
            _ => r.header("authorization").map(str::to_owned),
        };
        assert_eq!(sent(&got[0]), Some(one), "{kind}");
        assert_eq!(sent(&got[1]), Some(two), "{kind}");
        // At two thirds: before the first credentials expired, and not much sooner.
        let after = got[1].at.duration_since(got[0].at).unwrap();
        assert!(after < LIFETIME, "{kind}: {after:?}");
        assert!(after > LIFETIME / 2, "{kind}: {after:?}");
        let rt = tokio::runtime::Runtime::new().unwrap();
        wait_until("the new credentials are in use", || {
            let c = rt.block_on(p.credentials()).unwrap();
            c.access_key_id != format!("ID{tag}n1")
        });
        assert_ne!(p.status(), CredentialStatus::Failing);
        // The thread ends with the provider: nothing is asked for afterwards.
        drop(p);
        std::thread::sleep(Duration::from_millis(100));
        let count = fake.count();
        std::thread::sleep(LIFETIME);
        assert_eq!(fake.count(), count, "{kind}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_callers_share_one_refresh() {
    let dir = Dir::new();
    let tag = unique("c");
    let t = tag.clone();
    let fake = Fake::start(move |n, _| {
        if n > 1 {
            std::thread::sleep(Duration::from_millis(300));
        }
        sts(&format!("{t}n{n}"), HOUR)
    });
    let p = connect(&web_identity(fake.url(), &dir.file("token", &unique("t"))));
    let old = p.credentials().await.unwrap();
    // AWS refused credentials received a moment ago: asking for others is no use.
    let same = p.refresh(&old).await.unwrap();
    assert!(Arc::ptr_eq(&same, &old));
    assert_eq!(fake.count(), 1);

    tokio::time::sleep(PAUSE).await;
    let calls: Vec<_> = (0..32)
        .map(|_| {
            let (p, old) = (Arc::clone(&p), Arc::clone(&old));
            tokio::spawn(async move { p.refresh(&old).await.unwrap() })
        })
        .collect();
    // The old credentials are still valid, and handed out without waiting.
    let started = Instant::now();
    p.credentials().await.unwrap();
    assert!(started.elapsed() < Duration::from_millis(250));
    for call in calls {
        let c = call.await.unwrap();
        assert_eq!(c.access_key_id, format!("ID{tag}n2"));
    }
    // A caller that was refused the old ones later gets the new ones at once.
    let c = p.refresh(&old).await.unwrap();
    assert_eq!(c.access_key_id, format!("ID{tag}n2"));
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(fake.count(), 2, "one refresh for all callers");
    assert_eq!(fake.together.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn failed_refreshes_show_as_expiring_then_failing() {
    let dir = Dir::new();
    let tag = unique("d");
    let t = tag.clone();
    let up = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let u = Arc::clone(&up);
    let fake = Fake::start(move |n, _| match n {
        1 => sts(&t, Duration::from_secs(4)),
        _ if u.load(Ordering::SeqCst) => sts(&format!("{t}again"), HOUR),
        _ => error("503 Service Unavailable", "ServiceUnavailable"),
    });
    let p = connect(&web_identity(fake.url(), &dir.file("token", &unique("t"))));
    assert_eq!(p.status().as_str(), "expiring");
    wait_until("a failed refresh", || fake.count() >= 2);
    // The refresh failed; the credentials are still valid and still used.
    let c = p.credentials().await.unwrap();
    assert_eq!(c.access_key_id, format!("ID{tag}"));
    assert_eq!(p.status(), CredentialStatus::Expiring);
    wait_until("the credentials expire", || {
        p.status() == CredentialStatus::Failing
    });
    assert_eq!(p.status().as_str(), "failing");
    let e = p.credentials().await.unwrap_err();
    assert_eq!(e.kind, CredentialErrorKind::Unavailable);
    let text = format!("{e} {e:?}");
    assert!(
        text.contains("STS answered HTTP 503 (ServiceUnavailable)"),
        "{text}"
    );
    assert!(!text.contains("text-of-the-answer"), "{text}");
    // Right after a failure, callers fail at once and ask nothing.
    let count = fake.count();
    for _ in 0..20 {
        p.credentials().await.unwrap_err();
    }
    assert!(fake.count() <= count + 1, "{} requests", fake.count());

    up.store(true, Ordering::SeqCst);
    wait_until("it recovers", || p.status() == CredentialStatus::Ok);
    let c = p.credentials().await.unwrap();
    assert_eq!(c.access_key_id, format!("ID{tag}again"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_refresh_leaves_long_lived_credentials_ok() {
    let dir = Dir::new();
    let tag = unique("e");
    let t = tag.clone();
    let fake = Fake::start(move |n, _| match n {
        1 => sts(&t, HOUR),
        _ => error("400 Bad Request", "ExpiredTokenException"),
    });
    let token = unique("t");
    let p = connect(&web_identity(fake.url(), &dir.file("token", &token)));
    let old = p.credentials().await.unwrap();
    tokio::time::sleep(PAUSE).await;
    let e = p.refresh(&old).await.unwrap_err();
    assert_eq!(e.kind, CredentialErrorKind::Denied);
    assert!(e.detail.contains("ExpiredTokenException"), "{e}");
    assert!(!format!("{e} {e:?}").contains(&token));
    assert_eq!(p.status(), CredentialStatus::Ok);
    assert!(Arc::ptr_eq(&p.credentials().await.unwrap(), &old));
}

#[test]
fn the_start_tries_again_only_what_may_pass() {
    let dir = Dir::new();
    let path = dir.file("token", &unique("t"));
    let tag = unique("f");
    let fake = Fake::start(move |n, _| match n {
        1 | 2 => error("500 Internal Server Error", "InternalFailure"),
        _ => sts(&tag, HOUR),
    });
    connect(&web_identity(fake.url(), &path));
    assert_eq!(fake.count(), 3);

    let fake = Fake::start(|_, _| error("500 Internal Server Error", "InternalFailure"));
    let e = refused(&web_identity(fake.url(), &path));
    assert!(
        e.contains("[issuer.aws_kms] credentials (web_identity): STS"),
        "{e}"
    );
    assert_eq!(fake.count(), 3);

    let fake = Fake::start(|_, _| error("403 Forbidden", "AccessDenied"));
    let e = refused(&web_identity(fake.url(), &path));
    assert!(e.contains("HTTP 403 (AccessDenied)"), "{e}");
    assert_eq!(fake.count(), 1);

    // A 400 is about the token or the role, but for these codes.
    for (code, requests) in [
        ("IDPCommunicationError", 3),
        ("Throttling", 3),
        ("ThrottlingException", 3),
        ("RequestLimitExceeded", 3),
        ("InvalidIdentityToken", 1),
        ("ExpiredTokenException", 1),
    ] {
        let fake = Fake::start(move |_, _| error("400 Bad Request", code));
        let e = refused(&web_identity(fake.url(), &path));
        assert!(e.contains(&format!("HTTP 400 ({code})")), "{e}");
        assert_eq!(fake.count(), requests, "{code}");
    }
}

/// Credentials that live for less than 1 s: callers get them while they are valid and an error
/// after, and together drive no more than one request a second.
#[tokio::test(flavor = "multi_thread")]
async fn credentials_that_live_shortly_do_not_let_callers_ask_more_often() {
    let dir = Dir::new();
    let tag = unique("short");
    let fake = Fake::start(move |n, _| {
        let lifetime = if n == 1 { 1000 } else { 300 };
        sts(&format!("{tag}n{n}"), Duration::from_millis(lifetime))
    });
    let p = connect(&web_identity(fake.url(), &dir.file("token", &unique("t"))));
    let started = Instant::now();
    let mut expired = 0;
    while started.elapsed() < Duration::from_secs(4) {
        if let Err(e) = p.credentials().await {
            assert_eq!(e.kind, CredentialErrorKind::Expired, "{e}");
            expired += 1;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(expired > 0);
    let got = fake.got();
    assert!(got.len() >= 3, "{} requests", got.len());
    for two in got.windows(2) {
        let between = two[1].at.duration_since(two[0].at).unwrap();
        assert!(between > Duration::from_millis(990), "{between:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_caller_that_goes_away_leaves_the_provider_working() {
    let dir = Dir::new();
    let tag = unique("gone");
    let t = tag.clone();
    let fake = Fake::start(move |n, _| {
        if n > 1 {
            std::thread::sleep(Duration::from_millis(400));
        }
        sts(&format!("{t}n{n}"), HOUR)
    });
    let p = connect(&web_identity(fake.url(), &dir.file("token", &unique("t"))));
    let old = p.credentials().await.unwrap();
    tokio::time::sleep(PAUSE).await;
    let gone = tokio::time::timeout(Duration::from_millis(100), p.refresh(&old)).await;
    assert!(gone.is_err(), "it did not wait for the refresh");
    // The next caller shares the refresh that the first one asked for.
    let c = p.refresh(&old).await.unwrap();
    assert_eq!(c.access_key_id, format!("ID{tag}n2"));
    assert_eq!(fake.count(), 2);
    tokio::time::sleep(PAUSE).await;
    let c = p.refresh(&c).await.unwrap();
    assert_eq!(c.access_key_id, format!("ID{tag}n3"));
}

/// `connect` blocks, and a runtime of one thread has no way to move other work off it.
#[tokio::test(flavor = "current_thread")]
async fn connect_works_inside_a_runtime_of_one_thread() {
    let dir = Dir::new();
    let tag = unique("one");
    let t = tag.clone();
    let fake = Fake::start(move |_, _| sts(&t, HOUR));
    let p = connect(&web_identity(fake.url(), &dir.file("token", &unique("t"))));
    let c = p.credentials().await.unwrap();
    assert_eq!(c.access_key_id, format!("ID{tag}"));
}

/// A provider dropped while it waits for an answer: the request is given up at once, and no
/// log line says that credentials were refreshed.
#[test]
fn a_provider_dropped_during_a_refresh_ends_it() {
    let dir = Dir::new();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let tag = unique("dropped");
    let (asked_tx, asked) = std::sync::mpsc::channel();
    let (ended_tx, ended) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let answer = |stream: &mut TcpStream, lifetime| {
            let (status, _, body) = sts(&tag, lifetime);
            let _ = stream.write_all(
                format!(
                    "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            );
        };
        let (mut first, _) = listener.accept().unwrap();
        read_request(&mut first).unwrap();
        // Refreshed after 2 s.
        answer(&mut first, Duration::from_secs(3));
        let (mut second, _) = listener.accept().unwrap();
        read_request(&mut second).unwrap();
        asked_tx.send(()).unwrap();
        // The client closes the connection, or this side answers after all.
        second
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let closed = matches!(second.read(&mut [0; 16]), Ok(0));
        if !closed {
            answer(&mut second, HOUR);
        }
        ended_tx.send(closed).unwrap();
    });
    let mut s = web_identity(url, &dir.file("token", &unique("t")));
    s.section = "[test.dropped]";
    let p = connect(&s);
    asked.recv_timeout(Duration::from_secs(10)).unwrap();
    drop(p);
    let closed = ended.recv_timeout(Duration::from_secs(10)).unwrap();
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        !logs().contains("[test.dropped]"),
        "a log line of a provider that is gone"
    );
    assert!(closed, "the request went on");
}

#[test]
fn the_container_source_sends_the_token_as_the_authorization_header() {
    let dir = Dir::new();
    let tag = unique("g");
    let t = tag.clone();
    let fake = Fake::start(move |_, _| container(&t, HOUR));
    let token = format!("Basic {}", unique("t"));
    let path = dir.file("token", &format!("{token}\n"));
    let p = connect(&container_at(
        format!("{}/v1/credentials", fake.url()),
        Some(&path),
    ));
    let rt = tokio::runtime::Runtime::new().unwrap();
    let c = rt.block_on(p.credentials()).unwrap();
    assert_eq!(c.session_token, Some(format!("session{tag}")));
    let r = &fake.got()[0];
    assert_eq!(r.line, "GET /v1/credentials HTTP/1.1");
    assert_eq!(r.header("authorization"), Some(token.as_str()));
    // Without a token file (ECS) there is no header.
    connect(&container_at(format!("{}/v2/x", fake.url()), None));
    assert_eq!(fake.got()[1].header("authorization"), None);
}

#[test]
fn an_answer_that_is_not_credentials_is_refused_and_not_quoted() {
    let dir = Dir::new();
    let path = dir.file("token", &unique("t"));
    let marker = unique("marker");
    let good = |id: &str, secret: &str, token: &str, at: &str| {
        format!(
            "{{\"AccessKeyId\":{id},\"SecretAccessKey\":{secret},\"Token\":{token},\
             \"Expiration\":{at}}}"
        )
    };
    let quoted = format!("\"{marker}\"");
    let later = format!("\"{}\"", in_(HOUR));
    let past = format!("\"{}\"", "2001-01-01T00:00:00Z");
    let all = good(&quoted, &quoted, &quoted, &later);
    for body in [
        marker.clone(),
        format!("[{quoted}]"),
        // The values in order, as an array.
        format!("[{quoted},{quoted},{quoted},{later}]"),
        // The JSON parser's own message quotes this one.
        quoted.clone(),
        good(&quoted, &format!("[{quoted}]"), &quoted, &later),
        good(&quoted, &quoted, &quoted, "5"),
        good(&quoted, &quoted, &quoted, &quoted),
        good(&quoted, &quoted, &quoted, &past),
        good(&quoted, &format!("\"{marker} x\""), &quoted, &later),
        all.replace("\"Token\"", "\"SessionToken\""),
        // A member given twice.
        all.replacen('{', &format!("{{\"SecretAccessKey\":{quoted},"), 1),
        " ".repeat(65 * 1024),
    ] {
        let fake = Fake::start(move |_, _| ok(body.clone()));
        let e = refused(&container_at(fake.url(), Some(&path)));
        assert!(e.contains("the credentials URL"), "{e}");
        assert!(!e.contains(&marker), "{e}");
        assert_eq!(fake.count(), 1);
    }
    let m = marker.clone();
    let fake = Fake::start(move |_, _| ok(format!("<a>{m}</a>")));
    let e = refused(&web_identity(fake.url(), &path));
    assert!(e.contains("STS answered, but"), "{e}");
    assert!(!e.contains(&marker) && !logs().contains(&marker), "{e}");
}

#[test]
fn a_redirect_is_not_followed() {
    let dir = Dir::new();
    let token = unique("t");
    let path = dir.file("token", &token);
    for status in [
        "307 Temporary Redirect",
        "302 Found",
        "308 Permanent Redirect",
    ] {
        let tag = unique("h");
        let other = Fake::start(move |_, _| sts(&tag, HOUR));
        let to = format!("location: {}/elsewhere\r\n", other.url());
        let fake = Fake::start(move |_, _| (status.into(), to.clone(), String::new()));
        for s in [
            web_identity(fake.url(), &path),
            container_at(fake.url(), Some(&path)),
        ] {
            let e = refused(&s);
            assert!(e.contains("a redirect to http://127.0.0.1:"), "{e}");
            assert!(!e.contains("elsewhere") && !e.contains(&token), "{e}");
        }
        assert_eq!(fake.count(), 2);
        assert_eq!(other.count(), 0, "{status}: the redirect was followed");
    }
}

#[test]
fn plain_http_is_refused_off_the_literal_addresses_before_anything_is_read() {
    let tag = unique("i");
    let fake = Fake::start(move |_, _| sts(&tag, HOUR));
    // No token file: the refusal comes before it would be read.
    let none = Path::new("/nonexistent/token");
    let by_name = format!("http://localhost:{}", fake.addr.port());
    for (s, key) in [
        (web_identity(by_name.clone(), none), "sts_endpoint"),
        // The container addresses are for the container source only.
        (
            web_identity("http://169.254.170.23".into(), none),
            "sts_endpoint",
        ),
        (
            web_identity("http://sts.example.com".into(), none),
            "sts_endpoint",
        ),
        (container_at(by_name, Some(none)), "credentials_url"),
        (
            container_at("http://169.254.169.254/x".into(), Some(none)),
            "credentials_url",
        ),
        (
            container_at("http://10.0.0.1/x".into(), Some(none)),
            "credentials_url",
        ),
    ] {
        let e = refused(&s);
        assert!(
            e.contains(&format!("[issuer.aws_kms] {key} is plain http://")),
            "{e}"
        );
    }
    assert_eq!(fake.count(), 0);
    let with_path = web_identity(format!("{}/sts", fake.url()), none);
    assert!(refused(&with_path).contains("no path"));
    let mut bad_role = web_identity(fake.url(), none);
    if let CredentialSource::WebIdentity { role_arn, .. } = &mut bad_role.source {
        *role_arn = "attenuo".into();
    }
    assert!(refused(&bad_role).contains("role_arn"));
}

#[test]
fn the_static_source_reads_two_files_and_never_expires() {
    let dir = Dir::new();
    let (id, secret) = (unique("ID"), unique("s/+="));
    let id_path = dir.file("id", &format!("{id}\n"));
    let secret_path = dir.file("secret", &format!("{secret}\r\n"));
    let s = settings(CredentialSource::Static {
        access_key_id_path: id_path.clone(),
        secret_access_key_path: secret_path.clone(),
    });
    let p = connect(&s);
    let rt = tokio::runtime::Runtime::new().unwrap();
    let c = rt.block_on(p.credentials()).unwrap();
    assert_eq!((&c.access_key_id, &c.secret_access_key), (&id, &secret));
    assert_eq!(c.session_token, None);
    assert_eq!(p.status(), CredentialStatus::Ok);
    assert!(logs().contains("credentials = \"static\": a long-lived access key"));
    // The files are read again when AWS refuses the key.
    let next = unique("s");
    dir.file("secret", &next);
    std::thread::sleep(PAUSE);
    let c = rt.block_on(p.refresh(&c)).unwrap();
    assert_eq!(c.secret_access_key, next);

    for (text, why) in [("", "one line"), ("a\nb", "one line"), (" a", "one line")] {
        dir.file("secret", text);
        let e = refused(&s);
        assert!(
            e.contains("secret_access_key_path") && e.contains(why),
            "{e}"
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        dir.file("secret", &secret);
        std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let e = refused(&s);
        assert!(e.contains("secret_access_key_path"), "{e}");
        assert!(!e.contains(&secret), "{e}");
    }
}

/// No token, secret, session token or path of a container's URL in any log line at any level,
/// nor in `Debug` of what
/// holds one, over good and failed refreshes of both sources that use the network.
#[test]
fn no_secret_reaches_a_log_line_or_debug_output() {
    let dir = Dir::new();
    let mut secrets = Vec::new();
    let mut shown = String::new();
    let rt = tokio::runtime::Runtime::new().unwrap();
    for reply in [sts as fn(&str, Duration) -> Reply, container] {
        let tag = unique("j");
        let t = tag.clone();
        let fake = Fake::start(move |n, _| match n {
            1 => reply(&format!("{t}n1"), Duration::from_secs(3)),
            2 => error("500 Internal Server Error", "InternalFailure"),
            _ => reply(&format!("{t}n3"), HOUR),
        });
        let token = unique("token");
        let path = dir.file("token", &token);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        let s = match &secrets[..] {
            [] => web_identity(fake.url(), &path),
            _ => {
                let url_path = unique("path");
                let s = container_at(format!("{}/{url_path}", fake.url()), Some(&path));
                secrets.push(url_path);
                s
            }
        };
        shown += &format!("{s:?}");
        assert!(shown.contains(&fake.url()), "{shown}");
        let p = connect(&s);
        shown += &format!("{p:?} {:?}", rt.block_on(p.credentials()));
        wait_until("a good refresh after a failed one", || {
            p.status() == CredentialStatus::Ok
        });
        shown += &format!("{p:?} {:?}", rt.block_on(p.credentials()));
        assert_eq!(fake.count(), 3);
        secrets.push(token);
        for n in [1, 3] {
            secrets.push(format!("secret{tag}n{n}"));
            secrets.push(format!("session{tag}n{n}"));
        }
    }
    let logs = logs();
    // The lines the search is about are there.
    for line in [
        "the cloud credentials were refreshed",
        "refreshing the cloud credentials failed",
        "web_identity_token_path",
        "authorization_token_path",
    ] {
        assert!(logs.contains(line), "no log line with {line:?}");
    }
    assert!(shown.contains("AwsCredentials"), "{shown}");
    for s in secrets {
        assert!(!logs.contains(&s), "a log line holds {s}");
        assert!(!shown.contains(&s), "Debug shows {s}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_sends_to_its_own_endpoint_only() {
    capture_logs();
    let (own, other) = (
        Fake::start(|_, _| ok("{}".into())),
        Fake::start(|_, _| ok("{}".into())),
    );
    let c = Client::new(
        Endpoint::parse(&own.url(), &[]).unwrap(),
        Duration::from_secs(5),
        None,
    )
    .unwrap();
    let token = unique("bearer");
    let authorized =
        |r: reqwest::RequestBuilder| r.header("authorization", secret_header(&token).unwrap());
    let r = authorized(c.request(reqwest::Method::GET, "/v1/x").unwrap());
    let a = c.send(r, 100).await.unwrap();
    assert_eq!((a.status, a.body.as_slice()), (200, &b"{}"[..]));
    // A request built for another port of the same host, by another client.
    let r = authorized(reqwest::Client::new().get(other.url()));
    let e = c.send(r, 100).await.unwrap_err();
    assert_eq!(e, HttpError::WrongOrigin(own.url()));
    assert_eq!((own.count(), other.count()), (1, 0));
    assert!(!format!("{e} {e:?} {c:?} {a:?}").contains(&token));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_slow_or_large_answer_is_cut_off() {
    capture_logs();
    let fake = Fake::start(|n, _| {
        if n == 1 {
            std::thread::sleep(Duration::from_secs(2));
        }
        ok("x".repeat(1000))
    });
    let endpoint = Endpoint::parse(&fake.url(), &[]).unwrap();
    let c = Client::new(endpoint, Duration::from_millis(300), None).unwrap();
    let get = || c.request(reqwest::Method::GET, "/").unwrap();
    let e = c.send(get(), 1000).await.unwrap_err();
    assert!(e == HttpError::Timeout && e.is_transient(), "{e:?}");
    let e = c.send(get(), 999).await.unwrap_err();
    assert!(e == HttpError::TooLarge(999) && !e.is_transient(), "{e:?}");
    assert_eq!(c.send(get(), 1000).await.unwrap().body.len(), 1000);
}

/// `ca_pem_path` is the only trust for its endpoint: a server with a certificate of that CA is
/// asked, and without the file, or with another CA, no request reaches it.
#[tokio::test(flavor = "multi_thread")]
async fn an_https_endpoint_is_trusted_through_ca_pem_path() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let dir = Dir::new();
    let ca = |name: &str| {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        let cert = params.self_signed(&key).unwrap();
        (cert.pem(), rcgen::Issuer::new(params, key))
    };
    let (pem, issuer) = ca("one");
    let (other_pem, _) = ca("two");
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()])
        .unwrap()
        .signed_by(&key, &issuer)
        .unwrap();
    // Post-quantum only: whoever connects here has to offer it (ADR-0048).
    let provider = attenuo_tls::provider(attenuo_tls::KeyExchange::RequirePostQuantum);
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}", listener.local_addr().unwrap());
    let asked = Arc::new(AtomicUsize::new(0));
    let (a, tag) = (Arc::clone(&asked), unique("k"));
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let Ok(mut tls) = acceptor.accept(tcp).await else {
                continue;
            };
            let mut buf = vec![0; 16 * 1024];
            let _ = tls.read(&mut buf).await;
            a.fetch_add(1, Ordering::SeqCst);
            let body = sts(&tag, HOUR).2;
            let answer = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = tls.write_all(answer.as_bytes()).await;
            let _ = tls.shutdown().await;
        }
    });
    let with_ca = |ca: Option<PathBuf>| {
        let mut s = web_identity(url.clone(), &dir.file("token", "t"));
        if let CredentialSource::WebIdentity { ca_pem_path, .. } = &mut s.source {
            *ca_pem_path = ca;
        }
        s
    };
    for ca in [None, Some(dir.file("other.pem", &other_pem))] {
        let e = refused(&with_ca(ca));
        assert!(e.contains("certificate"), "{e}");
    }
    assert_eq!(asked.load(Ordering::SeqCst), 0);
    connect(&with_ca(Some(dir.file("ca.pem", &pem))));
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    let counted = attenuo_tls::outgoing_key_exchanges()
        .any(|(to, group, n)| to == "key_service" && group == "x25519mlkem768" && n > 0);
    assert!(counted);
    let e = refused(&with_ca(Some(dir.dir.path().join("none.pem"))));
    assert!(e.contains("ca_pem_path"), "{e}");
}
