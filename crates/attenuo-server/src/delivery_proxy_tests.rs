//! What the server delivers reaches a loopback host directly, whatever `HTTP_PROXY`,
//! `HTTPS_PROXY` and `ALL_PROXY` say, and any other host through the proxy they name: the
//! audit sink and what reads it back, the notices of approvals and leases, traces, and the
//! requests to a cloud key service.
//!
//! As `crate::idp::fetch_proxy_tests`, each test runs in a process of its own and compares the
//! requests that arrived at a server on `127.0.0.1` and at the proxy. The webhooks and the
//! collector on loopback answer a redirect to the proxy's own address, where a client that
//! follows it would be seen.

use std::time::{Duration, Instant};

use attenuo_audit::Checkpoint;
use serde_json::json;

use crate::cloud::http::{Client, Endpoint};
use crate::config::SinkSection;
use crate::idp::fetch_proxy_tests::{alone, proxy, Server};
use crate::metrics::Metrics;
use crate::notify::{Notice, NoticeKind, NoticeStream, WebhookNotify};
use crate::sink::reference::{from_config, Ask};
use crate::sink::{CheckpointSink, Deliver as _};

const TIMEOUT: Duration = Duration::from_secs(10);

/// A server that redirects each request for `/hook` or `/v1/traces` to the server `proxy`.
async fn redirecting(proxy: &Server) -> Server {
    let to = json!(proxy.url("/followed"));
    Server::start(|_| vec![("/hook", to.clone()), ("/v1/traces", to.clone())]).await
}

/// Waits until `n` requests have arrived at either of `servers`.
async fn arrived(n: usize, servers: [&Server; 2]) {
    let end = Instant::now() + Duration::from_secs(30);
    while servers.iter().map(|s| s.count()).sum::<usize>() < n {
        assert!(Instant::now() < end, "a request is missing");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

fn checkpoint(tenant: Option<&str>) -> Checkpoint {
    Checkpoint {
        seq: 7,
        head_hash: "0".repeat(64),
        at: "2026-10-23T00:00:00Z".into(),
        kid: "k1".into(),
        signature: "sig".into(),
        tenant: tenant.map(Into::into),
    }
}

/// `[audit.sink]` with `keys`. A delivery that fails is not tried again while a test runs.
fn sink_section(keys: &str) -> SinkSection {
    let keys = format!("{keys}\ninitial_backoff_ms = 600000\nmax_backoff_seconds = 600");
    toml::from_str(&keys).unwrap()
}

fn s3(endpoint: &str) -> SinkSection {
    sink_section(&format!(
        "kind = \"s3\"\nendpoint = \"{endpoint}\"\nbucket = \"b\"\naccess_key_id = \"id\"\n\
         secret_access_key = \"made-up\""
    ))
}

fn webhook(url: &str, reference_url: &str) -> SinkSection {
    sink_section(&format!(
        "kind = \"webhook\"\nurl = \"{url}\"\nreference_url = \"{reference_url}\"\n\
         bearer_token = \"made-up\""
    ))
}

/// The requests at `endpoint` and at `proxy` for a checkpoint of the default chain and one of
/// a tenant's, whose deliverer has a client of its own.
async fn delivered(cfg: &SinkSection, endpoint: &Server, proxy: &Server) -> [Vec<String>; 2] {
    let sink = CheckpointSink::start(cfg, None, Metrics::new()).unwrap();
    for tenant in [None, Some("acme")] {
        sink.handle().push(&checkpoint(tenant));
    }
    arrived(2, [endpoint, proxy]).await;
    let seen = [endpoint.seen(), proxy.seen()];
    sink.shutdown(Duration::ZERO);
    seen
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_audit_sink_on_loopback_is_reached_directly() {
    if !alone(
        module_path!(),
        "an_audit_sink_on_loopback_is_reached_directly",
    ) {
        return;
    }
    let proxy = proxy().await;
    let here = redirecting(&proxy).await;
    for host in ["127.0.0.1", "localhost"] {
        // `localhost` is a name to the rule for plain http.
        let start = |mut cfg: SinkSection| {
            cfg.allow_insecure_http = host == "localhost";
            cfg
        };
        let url = format!("http://{host}:{}/hook", here.port);
        let [direct, proxied] = delivered(&start(webhook(&url, &url)), &here, &proxy).await;
        assert_eq!(direct, ["POST /hook"; 2], "{host}");
        assert_eq!(proxied, [""; 0], "{host}");

        let url = format!("http://{host}:{}", here.port);
        let [direct, proxied] = delivered(&start(s3(&url)), &here, &proxy).await;
        assert_eq!(direct.len(), 2, "{host}");
        for put in direct {
            assert!(put.starts_with("PUT /b/attenuo/checkpoints/"), "{put}");
        }
        assert_eq!(proxied, [""; 0], "{host}");
    }
    for cfg in [
        webhook("https://sink.test/hook", &here.url("/hook")),
        s3("https://sink.test"),
    ] {
        let [direct, proxied] = delivered(&cfg, &here, &proxy).await;
        assert_eq!(direct, [""; 0]);
        assert_eq!(proxied, ["CONNECT sink.test:443"; 2]);
    }
}

/// What reads the newest checkpoints back, by its own URL: a webhook's `reference_url` can
/// name another host than its `url`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_audit_sink_on_loopback_is_read_back_directly() {
    if !alone(
        module_path!(),
        "an_audit_sink_on_loopback_is_read_back_directly",
    ) {
        return;
    }
    let proxy = proxy().await;
    let here = redirecting(&proxy).await;
    let read = |cfg: SinkSection| {
        let reader = from_config(&cfg).unwrap().unwrap();
        reader.newest(0).unwrap_err();
        let ask = Ask {
            tenant: Some("acme"),
            hint: 0,
        };
        reader.newest_of(&[ask], Instant::now() + TIMEOUT);
        [here.seen(), proxy.seen()]
    };
    let [direct, proxied] = read(webhook("https://sink.test/", &here.url("/hook")));
    assert_eq!(direct, ["GET /hook", "GET /hook?tenant=acme"]);
    assert_eq!(proxied, [""; 0]);
    let [direct, proxied] = read(s3(&here.url("")));
    assert_eq!(direct.len(), 2);
    for get in direct {
        assert!(get.starts_with("GET /b?"), "{get}");
    }
    assert_eq!(proxied, [""; 0]);

    for cfg in [
        webhook(&here.url("/hook"), "https://sink.test/newest"),
        s3("https://sink.test"),
    ] {
        let [direct, proxied] = read(cfg);
        assert_eq!(direct, [""; 0]);
        assert_eq!(proxied, ["CONNECT sink.test:443"; 2]);
    }
}

#[tokio::test]
async fn a_webhook_on_loopback_is_reached_directly() {
    if !alone(module_path!(), "a_webhook_on_loopback_is_reached_directly") {
        return;
    }
    let proxy = proxy().await;
    let here = redirecting(&proxy).await;
    let notice = Notice {
        kind: NoticeKind::Pending,
        about: "a".into(),
        event_id: "e".into(),
        body: b"{}".to_vec(),
        row: None,
        attempts: 0,
    };
    let local = format!("http://localhost:{}/hook", here.port);
    for (stream, url) in [
        (NoticeStream::Approvals, here.url("/hook")),
        (NoticeStream::Leases, local),
    ] {
        let to =
            |url: &str| WebhookNotify::new_for(stream, url, &[], vec![b'x'; 32], TIMEOUT).unwrap();
        to(&url).deliver(&notice).await.unwrap_err();
        assert_eq!(here.seen(), ["POST /hook"], "{url}");
        assert_eq!(proxy.seen(), [""; 0], "{url}");
        to("https://hooks.test/")
            .deliver(&notice)
            .await
            .unwrap_err();
        assert_eq!(here.seen(), [""; 0]);
        assert_eq!(proxy.seen(), ["CONNECT hooks.test:443"]);
    }
}

#[cfg(feature = "otel")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_collector_on_loopback_is_reached_directly() {
    use crate::telemetry::{otlp_exporter, tracer_provider, TelemetrySection};
    use opentelemetry::trace::{Tracer as _, TracerProvider as _};

    if !alone(
        module_path!(),
        "a_collector_on_loopback_is_reached_directly",
    ) {
        return;
    }
    let proxy = proxy().await;
    let here = redirecting(&proxy).await;
    let export = |endpoint: String| {
        let mut section = TelemetrySection {
            enabled: true,
            otlp_endpoint: endpoint,
            ..Default::default()
        };
        section.traces.sample_ratio = 1.0;
        let settings = section.resolve_with(&|_| None).unwrap().unwrap();
        let rt = tokio::runtime::Handle::current();
        let exporter = otlp_exporter(&settings, rt.clone()).unwrap();
        let provider = tracer_provider(&settings, exporter, std::sync::Arc::default(), rt);
        drop(provider.tracer("test").start("span"));
        tokio::task::spawn_blocking(move || provider.force_flush())
    };
    for host in ["127.0.0.1", "localhost"] {
        let _ = export(format!("http://{host}:{}", here.port))
            .await
            .unwrap();
        assert_eq!(here.seen(), ["POST /v1/traces"], "{host}");
        assert_eq!(proxy.seen(), [""; 0], "{host}");
    }
    let _ = export("https://collector.test".into()).await.unwrap();
    assert_eq!(here.seen(), [""; 0]);
    // The exporter tries a failed connection again.
    let mut proxied = proxy.seen();
    proxied.dedup();
    assert_eq!(proxied, ["CONNECT collector.test:443"]);
}

#[tokio::test]
async fn a_cloud_key_service_on_loopback_is_reached_directly() {
    if !alone(
        module_path!(),
        "a_cloud_key_service_on_loopback_is_reached_directly",
    ) {
        return;
    }
    let proxy = proxy().await;
    let here = redirecting(&proxy).await;
    // An address that nothing has (RFC 5737), in the place of a metadata server's.
    let metadata = "192.0.2.1";
    let send = |url: String| async move {
        let endpoint = Endpoint::parse(&url, &[metadata.parse().unwrap()]).unwrap();
        let timeout = Duration::from_millis(if url.contains(metadata) { 200 } else { 10_000 });
        let client = Client::new(endpoint, timeout, None).unwrap();
        let request = client.request(reqwest::Method::GET, "/").unwrap();
        client.send(request, 10).await
    };
    assert_eq!(send(here.url("")).await.unwrap().status, 502);
    assert_eq!(here.seen(), ["GET /"]);
    for host in ["127.0.0.1", "localhost"] {
        let url = format!("https://{host}:{}", here.port);
        assert!(send(url).await.is_err());
        assert_eq!(here.seen(), ["TLS"], "{host}");
    }
    assert!(send(format!("http://{metadata}")).await.is_err());
    assert_eq!(proxy.seen(), [""; 0]);
    assert!(send("https://kms.test".into()).await.is_err());
    assert_eq!(proxy.seen(), ["CONNECT kms.test:443"]);
}
