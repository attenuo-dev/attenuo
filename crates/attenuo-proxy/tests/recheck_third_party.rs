//! The lease re-check after the append with an authorizer that does not re-check after its
//! own append (ADR-0037 section 11, `Authorizer::rechecks_after_append` false, the default):
//! the proxy checks the chain itself, through `Authorizer::recheck_allowed`, before it
//! forwards an allowed call or answers the gateway's `200`.

use std::sync::Arc;

use attenuo_core::{Capability, Decision};
use attenuo_proxy::jsonrpc::{CODE_DENIED, CODE_UNAUTHORIZED};
use attenuo_proxy::testing::{spawn_router, test_chain, FakeMcpServer, Spawned, StaticAuthorizer};
use attenuo_proxy::{router, ExtAuthzRoute, ProxyConfig, UpstreamConfig};
use serde_json::{json, Value};

const BEARER: &str = "t";
const GATEWAY_SECRET: &str = "gateway-test-secret";

struct Setup {
    upstream: FakeMcpServer,
    _upstream_task: Spawned,
    proxy: Spawned,
    authorizer: Arc<StaticAuthorizer>,
    client: reqwest::Client,
}

async fn setup() -> Setup {
    let upstream = FakeMcpServer::new(&["read_file"]);
    let upstream_task = upstream.spawn().await.unwrap();
    let chain = test_chain("user:a", "agent:a", [Capability::new("s", "*")]);
    let authorizer = Arc::new(StaticAuthorizer::new().with_chain(BEARER, chain));
    let config = ProxyConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        vec![UpstreamConfig::new("s", upstream_task.url("/mcp"))],
    )
    .with_ext_authz(vec![ExtAuthzRoute {
        server: "s".into(),
        secret_sha256: attenuo_core::digest::sha256_bytes(GATEWAY_SECRET.as_bytes()),
        dpop_url: None,
    }]);
    let proxy = spawn_router(router(config, authorizer.clone()))
        .await
        .unwrap();
    Setup {
        upstream,
        _upstream_task: upstream_task,
        proxy,
        authorizer,
        client: reqwest::Client::new(),
    }
}

fn call(id: u64) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
           "params": {"name": "read_file", "arguments": {}}})
}

impl Setup {
    async fn post(&self, body: Value) -> Value {
        self.client
            .post(self.proxy.url("/mcp/s"))
            .bearer_auth(BEARER)
            .header("accept", "application/json, text/event-stream")
            .json(&body)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
    }

    /// The deny record `reply` names in `data.decision_id`.
    fn named_deny(&self, reply: &Value) -> attenuo_core::DecisionRecord {
        let id = reply["error"]["data"]["decision_id"]
            .as_str()
            .unwrap_or_else(|| panic!("no decision id: {reply}"));
        assert_ne!(id, uuid::Uuid::nil().to_string(), "{reply}");
        let record = self
            .authorizer
            .decisions()
            .into_iter()
            .find(|r| r.id.to_string() == id)
            .unwrap_or_else(|| panic!("{id} names no record"));
        assert_eq!(record.decision, Decision::Deny);
        record
    }
}

/// A lease revoked after the authorizer allowed the call (and before the forward) stops the
/// call: the answer is the lease denial and the upstream never sees it.
#[tokio::test]
async fn a_third_party_allow_is_rechecked_before_the_forward() {
    let s = setup().await;
    // Live chain: forwarded.
    let body = s.post(call(1)).await;
    assert!(body.get("result").is_some(), "{body}");
    assert_eq!(s.upstream.recorded_calls().len(), 1);

    s.authorizer.revoke_after_next_allow(BEARER);
    let body = s.post(call(2)).await;
    assert_eq!(body["error"]["code"], json!(CODE_DENIED), "{body}");
    assert_eq!(body["error"]["data"]["reason"], "lease_revoked", "{body}");
    // The authorizer's own record of the call is an allow: the re-check ran after it.
    let decisions = s.authorizer.decisions();
    assert_eq!(decisions[1].decision, Decision::Allow);
    assert_eq!(s.named_deny(&body).reason, "lease_revoked");
    assert_eq!(
        s.upstream.recorded_calls().len(),
        1,
        "the stopped call reached the upstream"
    );
}

/// A batch `[call, ping]`: the allowed call is stopped and the `ping` refused, nothing of
/// the batch is forwarded.
#[tokio::test]
async fn a_third_party_batch_is_rechecked_before_the_forward() {
    let s = setup().await;
    s.authorizer.revoke_after_next_allow(BEARER);
    let body = s
        .post(json!([call(1), {"jsonrpc": "2.0", "id": 2, "method": "ping"}]))
        .await;
    let replies = body.as_array().unwrap_or_else(|| panic!("{body}"));
    assert_eq!(replies.len(), 2, "{body}");
    let by_id = |id: u64| replies.iter().find(|r| r["id"] == json!(id)).unwrap();
    assert_eq!(by_id(1)["error"]["code"], json!(CODE_DENIED), "{body}");
    assert_eq!(by_id(1)["error"]["data"]["reason"], "lease_revoked");
    assert_eq!(
        by_id(2)["error"]["code"],
        json!(CODE_UNAUTHORIZED),
        "{body}"
    );
    assert_eq!(s.named_deny(by_id(2)).tool, "ping");
    assert!(
        s.upstream.recorded_methods().is_empty(),
        "{:?}",
        s.upstream.recorded_methods()
    );
}

/// The gateway route: no `200` for a call whose lease was revoked after its allow.
#[tokio::test]
async fn a_third_party_allow_gets_no_gateway_200_after_a_revocation() {
    let s = setup().await;
    let decide = || async {
        s.client
            .post(s.proxy.url("/ext-authz/v1/mcp/s"))
            .bearer_auth(BEARER)
            .header("x-attenuo-gateway-secret", GATEWAY_SECRET)
            .header("x-envoy-auth-partial-body", "false")
            .body(call(1).to_string())
            .send()
            .await
            .unwrap()
    };
    assert_eq!(decide().await.status(), 200, "a live chain is allowed");
    s.authorizer.revoke_after_next_allow(BEARER);
    let resp = decide().await;
    assert_ne!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["error"]["data"]["reason"], "lease_revoked", "{body}");
    s.named_deny(&body);
}

/// An authorizer that answers fewer denials than calls: the call is still stopped, and its
/// answer names a lease refusal record the proxy wrote, never a nil id. When that record
/// cannot be written either, the answer names no id at all.
#[tokio::test]
async fn too_few_recheck_denials_still_name_a_real_record() {
    let s = setup().await;
    s.authorizer.answer_no_recheck_denials(true);
    s.authorizer.revoke_after_next_allow(BEARER);
    let resp = s
        .client
        .post(s.proxy.url("/mcp/s"))
        .bearer_auth(BEARER)
        .header("accept", "application/json, text/event-stream")
        .json(&call(1))
        .send()
        .await
        .unwrap();
    let header = resp
        .headers()
        .get(attenuo_proxy::DECISION_ID_HEADER)
        .map(|h| h.to_str().unwrap().to_owned());
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["error"]["code"], json!(CODE_DENIED), "{body}");
    let record = s.named_deny(&body);
    assert_eq!(header, Some(record.id.to_string()));
    assert!(s.upstream.recorded_calls().is_empty());
}

/// The same when the lease refusal record cannot be written either: the call is still
/// stopped, and its answer names no id at all, nil or otherwise. With no record to name, a
/// single call is answered `401`, as a lease refused before the decision is: only the proxy
/// sends `401`, so a client can trust it says the lease is gone.
#[tokio::test]
async fn too_few_recheck_denials_and_no_record_name_no_id() {
    let s = setup().await;
    s.authorizer.answer_no_recheck_denials(true);
    s.authorizer.fail_rejections(true);
    s.authorizer.revoke_after_next_allow(BEARER);
    let resp = s
        .client
        .post(s.proxy.url("/mcp/s"))
        .bearer_auth(BEARER)
        .header("accept", "application/json, text/event-stream")
        .json(&call(1))
        .send()
        .await
        .unwrap();
    assert!(
        resp.headers()
            .get(attenuo_proxy::DECISION_ID_HEADER)
            .is_none(),
        "{:?}",
        resp.headers()
    );
    assert_eq!(resp.status(), 401);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["error"]["code"], json!(CODE_UNAUTHORIZED), "{body}");
    // The authorizer gave no denial to take the reason from.
    assert_eq!(body["error"]["data"]["reason"], "lease_error", "{body}");
    assert!(body["error"]["data"].get("decision_id").is_none(), "{body}");
    assert!(s.upstream.recorded_calls().is_empty());
}

/// The gateway route answers the same unnamed stop `401` too.
#[tokio::test]
async fn too_few_recheck_denials_and_no_record_are_a_gateway_401() {
    let s = setup().await;
    s.authorizer.answer_no_recheck_denials(true);
    s.authorizer.fail_rejections(true);
    s.authorizer.revoke_after_next_allow(BEARER);
    let resp = s
        .client
        .post(s.proxy.url("/ext-authz/v1/mcp/s"))
        .bearer_auth(BEARER)
        .header("x-attenuo-gateway-secret", GATEWAY_SECRET)
        .header("x-envoy-auth-partial-body", "false")
        .body(call(1).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
    assert!(resp
        .headers()
        .get(attenuo_proxy::DECISION_ID_HEADER)
        .is_none());
}
