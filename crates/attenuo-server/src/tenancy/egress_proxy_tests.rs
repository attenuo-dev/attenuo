//! No tenant client takes a proxy from the environment: the key fetch, upstream, notifier
//! and export sink clients each connect to their target with `HTTP_PROXY`, `HTTPS_PROXY` and
//! `ALL_PROXY` naming a listener that counts its connections, and that listener sees none.
//!
//! The proxy variables are process-wide, so the checks run in a process of their own: the
//! test runs this test binary again for itself alone (`--exact`, one test thread), with
//! [`CHILD`] set. That process sets the variables before it builds any client, and no other
//! test runs in it; the test in the parent only waits for it and reads its result.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::tenancy::egress::{Egress, EgressAllow};

/// Set in the process that runs the checks.
const CHILD: &str = "ATTENUO_TEST_PROXY_ENV_CHILD";

/// The proxy variables reqwest reads, in both letter cases.
const PROXY_VARS: [&str; 6] = [
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
];

/// A listener that counts its connections: it drops each one at once (a proxy that answers
/// nothing), or, with `answer`, reads one request and answers it with 200 and `{"keys":[]}`.
async fn counting(answer: bool) -> (std::net::SocketAddr, Arc<AtomicUsize>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            // Counted before the connection is answered or closed, so a client that has its
            // answer, or its error, finds the count raised.
            count.fetch_add(1, Ordering::SeqCst);
            if !answer {
                continue;
            }
            tokio::spawn(async move {
                read_request(&mut s).await;
                let body = br#"{"keys":[]}"#;
                let head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
                     connection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(head.as_bytes()).await;
                let _ = s.write_all(body).await;
                let _ = s.shutdown().await;
            });
        }
    });
    (addr, seen)
}

/// Read one request's head and its `content-length` body.
async fn read_request(s: &mut tokio::net::TcpStream) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let end = loop {
        match s.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
    let len: usize = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0);
    while buf.len() < end + len {
        match s.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
}

/// The test's name as the test binary knows it.
fn test_name() -> String {
    let module = module_path!();
    let module = module.split_once("::").map_or(module, |(_, rest)| rest);
    format!("{module}::no_tenant_client_takes_a_proxy_from_the_environment")
}

#[tokio::test]
async fn no_tenant_client_takes_a_proxy_from_the_environment() {
    if std::env::var_os(CHILD).is_none() {
        let mut child = std::process::Command::new(std::env::current_exe().unwrap());
        child
            .args([
                test_name().as_str(),
                "--exact",
                "--test-threads=1",
                "--nocapture",
            ])
            .env(CHILD, "1");
        let out = child.output().unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.status.success(), "the checks failed:\n{text}");
        // The run must have been this test, not an empty filter.
        assert!(text.contains("1 passed"), "the checks did not run:\n{text}");
        return;
    }
    let (proxy, via_proxy) = counting(false).await;
    let (target, reached) = counting(true).await;
    // This process runs this test alone, so nothing else reads the environment now.
    for v in PROXY_VARS {
        std::env::set_var(v, format!("http://{proxy}"));
    }
    for v in ["NO_PROXY", "no_proxy", "REQUEST_METHOD"] {
        std::env::remove_var(v);
    }
    let url = format!("http://{target}/hook");
    let parsed = reqwest::Url::parse(&url).unwrap();
    let timeout = Duration::from_secs(10);

    // The control: a client built as reqwest builds one by default goes to the proxy, so the
    // variables are read and a client that ignores them is told apart.
    let _ = attenuo_tls::http_client_builder(attenuo_tls::Peer::Other)
        .timeout(timeout)
        .build()
        .unwrap()
        .get(&url)
        .send()
        .await;
    assert_eq!(
        via_proxy.load(Ordering::SeqCst),
        1,
        "the control did not use the proxy"
    );
    assert_eq!(reached.load(Ordering::SeqCst), 0);

    let egress = Egress::new(EgressAllow::parse(&["127.0.0.0/8".to_owned()]).unwrap());
    let mut want_reached = 0;
    let mut sent = |kind: &str| {
        want_reached += 1;
        assert_eq!(
            via_proxy.load(Ordering::SeqCst),
            1,
            "{kind}: went to the proxy"
        );
        assert_eq!(
            reached.load(Ordering::SeqCst),
            want_reached,
            "{kind}: did not reach its target"
        );
    };

    // A key fetch: the client every key source of the tenant's state uses.
    let client = crate::idp::jwks::with_egress(&egress, "alpha", || {
        crate::idp::jwks::fetch_client(timeout, &[])
    })
    .unwrap();
    crate::idp::jwks::fetch_json(&client, &url, 1 << 16)
        .await
        .unwrap();
    sent("key fetch");

    // The tenant's upstreams.
    let bound = egress.for_urls("alpha", [&parsed]).unwrap();
    let client = crate::tenancy::proxy::upstream_client(&bound, timeout).unwrap();
    let resp = client.get(&url).send().await.unwrap();
    assert!(resp.status().is_success());
    sent("upstream");

    // A notifier.
    let w = crate::notify::WebhookNotify::for_tenant(
        crate::notify::NoticeStream::Approvals,
        "alpha",
        &url,
        zeroize::Zeroizing::new(vec![b's'; crate::config::NOTIFY_SECRET_MIN_LEN]),
        timeout,
        egress.clone(),
    )
    .unwrap();
    let notice = crate::notify::Notice {
        kind: crate::notify::NoticeKind::Pending,
        about: "a".into(),
        event_id: "e".into(),
        body: b"{}".to_vec(),
        row: None,
        attempts: 0,
    };
    crate::sink::Deliver::deliver(&w, &notice).await.unwrap();
    sent("notifier");

    // An export sink.
    let t = crate::audit_export::http::Transport::new(crate::audit_export::http::TransportParts {
        sink: "siem".into(),
        url: url.clone(),
        host: target.ip().to_string(),
        format: crate::audit_export::config::ExportFormat::Webhook,
        token: None,
        hmac_key: None,
        roots: Vec::new(),
        identity_pem: None,
        timeout,
        egress: Some((egress.clone(), "alpha".to_owned())),
    })
    .unwrap();
    let batch = crate::audit_export::http::Batch {
        body: b"{\"seq\":1}\n".to_vec(),
        first_seq: 1,
        last_seq: 1,
        records: 1,
    };
    t.send(&batch, 1_700_000_000).await.unwrap();
    sent("export sink");
}
