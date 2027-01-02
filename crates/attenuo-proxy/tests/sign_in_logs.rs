//! ADR-0046 section 8: no log line of a request that waits for a sign-in holds the address of
//! the page, the `elicitationId`, the text, the user or the session id, at the most verbose level
//! of every crate, and there is one line per upstream and place. In its own test binary: a
//! subscriber set for one test does not see the events of callsites that tests on other threads
//! registered first.

mod user_source;

use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use axum::response::IntoResponse;
use reqwest::Method;
use user_source::sign_in::{call, initialize, opens_urls, people, Noticed, Site};
use user_source::SESSION;

/// A `MakeWriter` that appends every log line to a shared buffer.
#[derive(Clone, Default)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

// One thread, so the proxy, the upstream and the client log where the subscriber is set.
#[tokio::test(flavor = "current_thread")]
async fn no_log_line_holds_a_link_or_names_the_user() {
    let logs = LogBuf::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let site = Site::new(Noticed::First, people(), false).await;
    site.source.sign_in("alice");
    let answer = site.post(None, &initialize(opens_urls())).await;
    assert_eq!(answer.session.as_deref(), Some(SESSION));
    site.source.end_sign_in("alice");
    logs.0.lock().unwrap().clear();

    for noticed in [
        Noticed::First,
        Noticed::WithTheCredential,
        Noticed::ByTheUpstream,
    ] {
        site.source.notice(noticed);
        let refuse = noticed == Noticed::ByTheUpstream;
        site.upstream
            .script(move |_| refuse.then(|| StatusCode::UNAUTHORIZED.into_response()));
        for id in 0..3 {
            let answer = site.post(Some(SESSION), &call(id, "read_it")).await;
            assert_eq!(answer.body["error"]["code"], -32042, "{answer:?}");
        }
        let answer = site.send(Method::GET, Some(SESSION), None).await;
        assert_eq!(answer.status, StatusCode::FORBIDDEN);
    }

    let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    let ids = site.source.link_ids();
    assert_eq!(ids.len(), 12);
    for id in &ids {
        assert!(!text.contains(id.as_str()), "an elicitation id was logged");
    }
    let lines: Vec<&str> = text
        .lines()
        .filter(|l| l.contains("has to sign in") && l.contains(" WARN "))
        .collect();
    assert_eq!(lines.len(), 3, "{lines:#?}");
    // The client of this test logs too, and names the session it sends: only attenuo's lines.
    for line in text.lines().filter(|l| l.contains(" attenuo_proxy")) {
        for hidden in ["attenuo.example", "so that your agents", SESSION] {
            assert!(!line.contains(hidden), "{hidden}: {line}");
        }
        // The span of the request names its user; the line itself does not.
        let (_, own) = line.split_once(" attenuo_proxy").unwrap();
        if own.contains("has to sign in") {
            assert!(own.contains("upstream_sign_in_required") && !own.contains("alice"));
        }
    }
}
