//! `cloud::http` over plain `http://`, or to a loopback host, never goes through a proxy named
//! by the environment: the proxy would read the bearer token, or reach another host's
//! loopback. A test binary of its own, with one test, since it sets
//! the process's environment.

use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use attenuo_server::cloud::gcp::token::{TokenProvider, TokenSettings};
use attenuo_server::cloud::http::{secret_header, Client, Endpoint};

/// A server that answers 200 to everything, and how many requests it had.
fn server() -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let count = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&count);
    std::thread::spawn(move || {
        while let Ok((mut stream, _)) = listener.accept() {
            c.fetch_add(1, Ordering::SeqCst);
            let _ = stream.read(&mut [0; 4096]);
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
        }
    });
    (url, count)
}

#[test]
fn requests_in_plain_http_or_to_loopback_do_not_use_the_environments_proxy() {
    let (proxy, proxied) = server();
    let (url, direct) = server();
    for name in ["NO_PROXY", "no_proxy"] {
        std::env::remove_var(name);
    }
    for name in [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        std::env::set_var(name, &proxy);
    }
    let rt = tokio::runtime::Runtime::new().unwrap();
    // The environment is in effect: a client without the rule goes to the proxy.
    rt.block_on(
        attenuo_tls::http_client_builder(attenuo_tls::Peer::Other)
            .build()
            .unwrap()
            .get(&url)
            .send(),
    )
    .unwrap();
    let count = || {
        (
            proxied.load(Ordering::SeqCst),
            direct.load(Ordering::SeqCst),
        )
    };
    assert_eq!(count(), (1, 0));

    let endpoint = Endpoint::parse(&url, &[]).unwrap();
    let client = Client::new(endpoint, Duration::from_secs(5), None).unwrap();
    let request = client
        .request(reqwest::Method::GET, "/")
        .unwrap()
        .header("authorization", secret_header("made-up").unwrap());
    assert_eq!(rt.block_on(client.send(request, 10)).unwrap().status, 200);
    assert_eq!(count(), (1, 1));

    // `https://`: the fakes speak no TLS, so each request fails, at the one it was sent to.
    let port = url.rsplit(':').next().unwrap();
    let send = |url: String| {
        let endpoint = Endpoint::parse(&url, &[]).unwrap();
        let client = Client::new(endpoint, Duration::from_secs(5), None).unwrap();
        let request = client.request(reqwest::Method::GET, "/").unwrap();
        rt.block_on(client.send(request, 10)).unwrap_err();
    };
    send(format!("https://127.0.0.1:{port}"));
    assert_eq!(count(), (1, 2));
    send(format!("https://localhost:{port}"));
    assert_eq!(count(), (1, 3));
    // The environment is in effect for `https://` too: another host goes through the proxy.
    send("https://kms.test".into());
    assert_eq!(count(), (2, 3));

    // The access token of Google Cloud, over plain `http://`. The fake's empty answer holds
    // none; it is the metadata server that was asked.
    let settings = TokenSettings {
        section: "[test]",
        timeout: Duration::from_secs(5),
    };
    let e = TokenProvider::connect_at_for_tests(&settings, &url).unwrap_err();
    assert!(
        e.to_string().contains("the metadata server answered"),
        "{e}"
    );
    assert_eq!(count(), (2, 4));
}
