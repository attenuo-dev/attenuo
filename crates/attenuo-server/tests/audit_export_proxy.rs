//! `[[audit.export]]` ignores the proxy variables of the environment (ADR-0036): with
//! `HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY` pointing at a second server, and `NO_PROXY`
//! unset, every batch still goes straight to the collector and nothing reaches the proxy.
//!
//! The only test of this binary, so the variables it sets race with no other test.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use attenuo_core::{Decision, DecisionRecord, RecordKind, ToolCall};
use attenuo_proxy::testing::spawn_router;
use attenuo_server::audit_export::config::{ExportFormat, ExportSinkConfig};
use attenuo_server::Config;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::post;
use axum::Router;
use serde_json::{json, Value};

use common::wait_for;

fn record(i: usize) -> DecisionRecord {
    let call = ToolCall::new("attenuo", "admin.test", json!({ "i": i }));
    DecisionRecord {
        id: uuid::Uuid::new_v4(),
        at: time::OffsetDateTime::now_utc(),
        kind: RecordKind::Admin,
        chain_id: None,
        decision: Decision::Allow,
        reason: "admin_action".into(),
        originating_subject: "urn:attenuo:admin".into(),
        agents: Vec::new(),
        chain_depth: 0,
        chain_digest: attenuo_core::digest::sha256_json(&Value::Null),
        leases: Vec::new(),
        server: "attenuo".into(),
        tool: call.tool.clone(),
        arguments_digest: call.arguments_digest(),
        session_id: None,
        policy_ids: Vec::new(),
        policy_source: None,
        dpop_bound: false,
        cert_bound: false,
        decision_id: None,
        result: None,
        labels: None,
        approval: None,
        budget: None,
        usage: None,
        search: None,
        id_jag_ceiling: None,
        upstream_credential: None,
        single_writer: None,
        tenant: None,
        tenancy: None,
        access: None,
        encryption: None,
    }
}

#[tokio::test]
async fn the_proxy_variables_of_the_environment_are_not_used() {
    // The proxy: anything it is sent is counted, and answered 200 so that a sink that used
    // it would take its batch as delivered.
    let proxied = Arc::new(AtomicUsize::new(0));
    let p = proxied.clone();
    let proxy = spawn_router(Router::new().fallback(move || {
        let p = p.clone();
        async move {
            p.fetch_add(1, Ordering::SeqCst);
            StatusCode::OK
        }
    }))
    .await
    .unwrap();
    let got: Arc<Mutex<Vec<Bytes>>> = Arc::default();
    let collector = spawn_router(
        Router::new()
            .route(
                "/ingest",
                post(
                    |State(g): State<Arc<Mutex<Vec<Bytes>>>>, body: Bytes| async move {
                        g.lock().unwrap().push(body);
                        StatusCode::OK
                    },
                ),
            )
            .with_state(got.clone()),
    )
    .await
    .unwrap();

    let proxy_url = proxy.url("");
    for var in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ] {
        std::env::set_var(var, &proxy_url);
    }
    for var in ["NO_PROXY", "no_proxy"] {
        std::env::remove_var(var);
    }

    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.audit.sqlite_path = dir
        .path()
        .join("audit.sqlite")
        .to_string_lossy()
        .into_owned();
    let mut s = ExportSinkConfig::new("siem", ExportFormat::Webhook, collector.url("/ingest"));
    s.poll_interval_ms = 10;
    s.initial_backoff_ms = 5;
    s.max_backoff_seconds = 1;
    cfg.audit.export = vec![s];
    let (_router, state) = attenuo_server::build(&cfg).unwrap();
    for i in 0..3 {
        state.unscoped_audit().append(record(i)).unwrap();
    }
    let head = state.unscoped_audit().export_head().unwrap();
    let lines = || -> usize {
        got.lock()
            .unwrap()
            .iter()
            .map(|b| std::str::from_utf8(b).unwrap().lines().count())
            .sum()
    };
    wait_for(|| lines() as u64 >= head).await;
    assert_eq!(
        proxied.load(Ordering::SeqCst),
        0,
        "nothing went through the proxy"
    );
}
