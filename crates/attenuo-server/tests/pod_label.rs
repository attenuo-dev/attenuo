//! `[store] pod_label`'s client to the Kubernetes API server: it trusts the cluster CA it is
//! given and no other, follows no redirect (the service account token goes to the API server
//! only), and never goes through a forward proxy from the environment.
//!
//! That the built-in public roots are off with a cluster CA is not shown by a request here:
//! it would need a server with a public certificate, so the network. The code turns them off
//! in `Labeller::new` (`tls_built_in_root_certs(false)`); the test that another CA is refused
//! shows that the client trusts the given CA and not any CA.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use attenuo_server::pod_label::{Labeller, Target};
use common::tls::{Ca, TlsKeyServer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const POD: &str = "/api/v1/namespaces/ns1/pods/attenuo-1";

fn token(dir: &std::path::Path) -> std::path::PathBuf {
    let path = dir.join("token");
    std::fs::write(&path, format!("sa-{}", uuid::Uuid::new_v4().simple())).unwrap();
    path
}

fn target(api: String, dir: &std::path::Path, ca: Option<std::path::PathBuf>) -> Target {
    Target {
        api,
        namespace: "ns1".into(),
        pod: "attenuo-1".into(),
        token_path: token(dir),
        ca_path: ca,
    }
}

/// A plain HTTP server that answers every request with `answer` and counts the requests.
async fn plain(answer: String) -> (String, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut tcp, _)) = listener.accept().await else {
                return;
            };
            let (h, answer) = (h.clone(), answer.clone());
            tokio::spawn(async move {
                let mut req = Vec::new();
                let mut buf = [0u8; 1024];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") && req.len() < 16 * 1024 {
                    match tcp.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => req.extend_from_slice(&buf[..n]),
                    }
                }
                h.fetch_add(1, Ordering::SeqCst);
                let _ = tcp.write_all(answer.as_bytes()).await;
                let _ = tcp.shutdown().await;
            });
        }
    });
    (format!("http://{addr}"), hits)
}

fn ok() -> String {
    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".into()
}

/// With the cluster CA the patch goes through; a server whose certificate another CA made
/// is refused, before any request is sent.
#[tokio::test]
async fn the_labeller_trusts_the_cluster_ca_only() {
    let dir = tempfile::tempdir().unwrap();
    let cluster = Ca::new("cluster CA");
    let ca_file = cluster.write(dir.path(), "ca.crt");
    let api = TlsKeyServer::start(&cluster).await;
    api.serve(POD, serde_json::json!({}));
    let l = Labeller::new(target(api.url(""), dir.path(), Some(ca_file.clone()))).unwrap();
    l.set(true).await.unwrap();
    assert_eq!(api.hits(POD), 1);
    assert!(common::connected_to("kubernetes"));

    let other = TlsKeyServer::start(&Ca::new("another CA")).await;
    other.serve(POD, serde_json::json!({}));
    let l = Labeller::new(target(other.url(""), dir.path(), Some(ca_file))).unwrap();
    let e = l.set(true).await.unwrap_err().to_string();
    assert!(e.to_lowercase().contains("certificate"), "{e}");
    assert_eq!(other.hits(POD), 0);
}

/// A redirect from the API server is not followed: the token never reaches the place it
/// names, and the patch is an error with the status.
#[tokio::test]
async fn the_labeller_follows_no_redirect() {
    let dir = tempfile::tempdir().unwrap();
    let (elsewhere, elsewhere_hits) = plain(ok()).await;
    let (api, api_hits) = plain(format!(
        "HTTP/1.1 307 Temporary Redirect\r\nLocation: {elsewhere}{POD}\r\nContent-Length: 0\r\n\
         Connection: close\r\n\r\n"
    ))
    .await;
    let l = Labeller::new(target(api, dir.path(), None)).unwrap();
    let e = l.set(true).await.unwrap_err().to_string();
    assert!(e.contains("307"), "{e}");
    assert_eq!(api_hits.load(Ordering::SeqCst), 1);
    assert_eq!(elsewhere_hits.load(Ordering::SeqCst), 0);
}

/// A forward proxy set in the environment is not used: the patch goes to the API server
/// directly. (The only test in this binary that sets the proxy variables; every client the
/// others build is a labeller too, which ignores them.)
#[tokio::test]
async fn the_labeller_goes_through_no_proxy() {
    let dir = tempfile::tempdir().unwrap();
    let (proxy, proxy_hits) = plain(ok()).await;
    let (api, api_hits) = plain(ok()).await;
    for var in [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
    ] {
        std::env::set_var(var, &proxy);
    }
    for var in ["NO_PROXY", "no_proxy"] {
        std::env::remove_var(var);
    }
    let l = Labeller::new(target(api, dir.path(), None)).unwrap();
    l.set(true).await.unwrap();
    assert_eq!(api_hits.load(Ordering::SeqCst), 1);
    assert_eq!(proxy_hits.load(Ordering::SeqCst), 0);
}
