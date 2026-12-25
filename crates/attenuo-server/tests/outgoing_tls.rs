//! `[outgoing_tls] key_exchange = "require_post_quantum"` through a whole server: what it
//! connects to has to know `X25519MLKEM768`, and the metric says to whom it connected.
//!
//! The setting is the process's, and is set once. So one test here builds servers, and the other
//! starts the binary.

// Configs are built field by field from `Config::default()`, as in the other server tests.
#![allow(clippy::field_reassign_with_default)]

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use attenuo_proxy::testing::{spawn_router, Spawned};
use attenuo_proxy::UpstreamConfig;
use attenuo_server::config::KeyExchange;
use attenuo_server::notify::{LeaseRevocation, Notice, NoticeStream, WebhookNotify};
use attenuo_server::pod_label::{Labeller, Target};
use attenuo_server::sink::Deliver;
use attenuo_server::{AppState, Config};
use common::tls::{Ca, TlsKeyServer};
use rustls::crypto::aws_lc_rs::kx_group::{SECP256R1, SECP384R1, X25519};
use serde_json::{json, Value};

const ADMIN: &str = "outgoing-tls-test-admin-token-0123456789abcdef";

/// A TLS server without `X25519MLKEM768`, and how many clients connected to it. No handshake
/// with this server may go through.
async fn older(ca: &Ca) -> (String, Arc<AtomicUsize>) {
    let (cert, key) = ca.leaf(&["127.0.0.1"]);
    let provider = rustls::crypto::CryptoProvider {
        kx_groups: vec![X25519, SECP256R1, SECP384R1],
        ..rustls::crypto::aws_lc_rs::default_provider()
    };
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert],
            rustls::pki_types::PrivateKeyDer::Pkcs8(key.into()),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}", listener.local_addr().unwrap());
    let refused = Arc::new(AtomicUsize::new(0));
    let count = refused.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            // Before the client hears of the refusal, after which the test reads the count.
            count.fetch_add(1, Ordering::SeqCst);
            let e = acceptor.accept(tcp).await.expect_err("a handshake");
            assert!(e.to_string().contains("NoKxGroupsInCommon"), "{e}");
        }
    });
    (url, refused)
}

/// Every series of the metric that is not 0, as `(to, key_exchange, count)`.
fn connections(state: &AppState) -> Vec<(String, String, u64)> {
    let text = state.metrics.render();
    text.lines()
        .filter_map(|l| l.strip_prefix("attenuo_outgoing_tls_key_exchanges_total{to=\""))
        .map(|l| {
            let (to, rest) = l.split_once("\",key_exchange=\"").unwrap();
            let (group, n) = rest.split_once("\"} ").unwrap();
            (to.to_owned(), group.to_owned(), n.parse().unwrap())
        })
        .filter(|(_, _, n)| *n > 0)
        .collect()
}

/// A call of a tool of `server`, whose upstream cannot be used.
async fn call(attenuo: &Spawned, token: &str, server: &str) {
    let answer = reqwest::Client::new()
        .post(attenuo.url(&format!("/mcp/{server}")))
        .bearer_auth(token)
        .header("accept", "application/json, text/event-stream")
        .json(
            &json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "t", "version": "0"}}}),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(answer.status(), 502, "{server}");
}

fn webhook(url: &str) -> WebhookNotify {
    let secret = vec![7; 32];
    let timeout = Duration::from_secs(5);
    WebhookNotify::new_for(NoticeStream::Leases, url, &[], secret, timeout).unwrap()
}

/// An export to the collector at `url`: whether it was taken.
#[cfg(feature = "otel")]
async fn export(url: &str) -> bool {
    use attenuo_server::telemetry;
    use opentelemetry_sdk::trace::SpanExporter;
    let section = telemetry::TelemetrySection {
        enabled: true,
        otlp_endpoint: url.to_owned(),
        ..Default::default()
    };
    let settings = section.resolve_with(&|_| None).unwrap().unwrap();
    let exporter = telemetry::otlp_exporter(&settings, tokio::runtime::Handle::current()).unwrap();
    exporter.export(Vec::new()).await.is_ok()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_that_requires_it_connects_to_no_older_peer() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Ca::new("outgoing test CA");
    let ca_file = ca.write(dir.path(), "ca.pem");
    let newer = TlsKeyServer::start(&ca).await;
    let (old, refused) = older(&ca).await;

    let policy = dir.path().join("policies.cedar");
    std::fs::write(
        &policy,
        "@id(\"all\")\npermit(principal, action, resource);\n",
    )
    .unwrap();
    let mut cfg = Config::default();
    cfg.audit.sqlite_path = dir.path().join("audit.sqlite").display().to_string();
    cfg.policy.policies_path = Some(policy);
    cfg.admin.token = Some(ADMIN.into());
    cfg.dev.allow_root_mint = true;
    cfg.outgoing_tls.key_exchange = KeyExchange::RequirePostQuantum;
    cfg.upstreams = vec![
        UpstreamConfig::new("newer", newer.url("/mcp")),
        UpstreamConfig::new("older", format!("{old}/mcp")),
    ];
    let (router, state) = attenuo_server::build(&cfg).unwrap();
    let attenuo = spawn_router(router).await.unwrap();
    assert_eq!(connections(&state), []);

    // An upstream. The one that knows the group has a certificate of a CA that is not trusted,
    // which is seen after the key exchange.
    let minted: Value = reqwest::Client::new()
        .post(attenuo.url("/admin/root-token"))
        .bearer_auth(ADMIN)
        .json(
            &json!({"subject": "alice", "issuer": "https://idp.example", "agent": "planner",
                      "capabilities": ["newer:*", "older:*"]}),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let token = minted["access_token"].as_str().unwrap();
    call(&attenuo, token, "older").await;
    assert!(refused.swap(0, Ordering::SeqCst) > 0);
    assert_eq!(connections(&state), []);
    call(&attenuo, token, "newer").await;
    let mut to = vec!["upstream"];
    let seen = |to: &[&str]| {
        let all = connections(&state);
        let post_quantum = all.iter().all(|(_, group, _)| group == "x25519mlkem768");
        assert!(post_quantum, "{all:?}");
        let names: Vec<_> = all.iter().map(|(name, ..)| name.as_str()).collect();
        assert_eq!(names, to);
    };
    seen(&to);

    // A webhook.
    let notice = Notice::lease_revoked(&LeaseRevocation {
        lease_ids: vec![attenuo_core::LeaseId("l-1".into())],
        chain_ids: vec![attenuo_core::LeaseId("l-1".into())],
        truncated: false,
        selector: None,
        revoked: 1,
        reason: "test".into(),
        revoked_at: time::OffsetDateTime::now_utc(),
        by: "admin".into(),
        by_subject: "urn:attenuo:admin".into(),
        audit_record_id: None,
        nonce: uuid::Uuid::new_v4(),
    });
    webhook(&old).deliver(&notice).await.unwrap_err();
    assert!(refused.swap(0, Ordering::SeqCst) > 0);
    seen(&to);
    webhook(&newer.url("/hook"))
        .deliver(&notice)
        .await
        .unwrap_err();
    to.push("webhook");
    seen(&to);

    // The Kubernetes API.
    let token_path = dir.path().join("token");
    std::fs::write(&token_path, "t").unwrap();
    let labeller = |api: String| {
        let target = Target {
            api,
            namespace: "ns1".into(),
            pod: "attenuo-1".into(),
            token_path: token_path.clone(),
            ca_path: Some(ca_file.clone()),
        };
        Labeller::new(target).unwrap()
    };
    labeller(old.clone()).set(true).await.unwrap_err();
    assert!(refused.swap(0, Ordering::SeqCst) > 0);
    seen(&to);
    newer.serve("/api/v1/namespaces/ns1/pods/attenuo-1", json!({}));
    labeller(newer.url("")).set(true).await.unwrap();
    to.push("kubernetes");
    seen(&to);

    // The collector of the traces.
    #[cfg(feature = "otel")]
    {
        assert!(!export(&old).await);
        assert!(refused.swap(0, Ordering::SeqCst) > 0);
        seen(&to);
        assert!(!export(&newer.url("")).await);
        to.push("telemetry");
        seen(&to);
    }

    // A takeover sees it, though this server has no `[server.tls]`.
    let cluster: Value = reqwest::Client::new()
        .get(attenuo.url("/admin/cluster"))
        .bearer_auth(ADMIN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let digest = cluster["in_memory"]["digests"]["tls"].as_str().unwrap();
    assert_eq!(digest.len(), 64, "{cluster}");

    // Another server in this process cannot have another setting: it would not hold.
    cfg.outgoing_tls.key_exchange = KeyExchange::PreferPostQuantum;
    cfg.audit.sqlite_path = dir.path().join("second.sqlite").display().to_string();
    let e = attenuo_server::build(&cfg).err().unwrap().to_string();
    assert!(e.contains("[outgoing_tls] key_exchange"), "{e}");
    let clock = attenuo_core::clock::system_clock();
    let leads = attenuo_server::cluster::Leadership::single();
    let e = AppState::from_config_with_leadership(&cfg, clock, leads);
    let e = e.err().unwrap().to_string();
    assert!(e.contains("[outgoing_tls] key_exchange"), "{e}");
}

/// The binary puts the setting in force before its first client, which is the span exporter's:
/// one made before would keep the default, and the start would fail.
#[cfg(feature = "otel")]
#[test]
fn the_binary_starts_with_it_and_with_telemetry() {
    use std::io::{BufRead, BufReader, Read};
    use std::process::{Command, Stdio};

    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    let text = "[server]\nlisten = \"127.0.0.1:0\"\n\
                [outgoing_tls]\nkey_exchange = \"require_post_quantum\"\n\
                [telemetry]\nenabled = true\notlp_endpoint = \"https://127.0.0.1:1\"\n";
    let audit = dir.path().join("audit.sqlite");
    let text = format!("{text}[audit]\nsqlite_path = \"{}\"\n", audit.display());
    std::fs::write(&config, text).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_attenuo-server"));
    for (name, _) in std::env::vars_os() {
        let upper = name.to_string_lossy().to_ascii_uppercase();
        if upper.starts_with("ATTENUO_") || upper.starts_with("OTEL_") {
            cmd.env_remove(name);
        }
    }
    let mut server = cmd
        .arg("--config")
        .arg(&config)
        .env("RUST_LOG", "info")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The log ends when the server listens, or when it could not start.
    let mut log = String::new();
    let mut lines = BufReader::new(server.stdout.take().unwrap()).lines();
    let listens = lines.by_ref().map_while(Result::ok).any(|line| {
        log.push_str(&line);
        log.push('\n');
        line.contains("attenuo server listening")
    });
    let _ = server.kill();
    server.wait().unwrap();
    let mut errors = String::new();
    let mut stderr = server.stderr.take().unwrap();
    stderr.read_to_string(&mut errors).unwrap();
    assert!(listens, "{log}{errors}");
}
