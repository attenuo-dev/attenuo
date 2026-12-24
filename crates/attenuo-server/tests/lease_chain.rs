//! Every place that takes a token holds its chain to the chain its leases were issued for
//! (`Pipeline::check_leases`, `LeaseStatus::first_hop_not_issued`).
//!
//! The tokens refused here are signed with the server's own key ([`sign_chain`]) and name live
//! leases, so the signature and the state of the leases both pass and the binding alone
//! decides. The honest tokens beside them, from every path that mints one, pass everywhere.
//! The tenants' routes are tested in the library (`tenancy/routes_tests.rs`), and the unsigned
//! chains of a policy enforcement point in `e2e.rs`.

mod common;

use std::collections::BTreeMap;

use attenuo_audit::{LeaseRegistry, LeaseTree};
use attenuo_core::{
    AgentId, Capability, CapabilitySet, DelegationChain, LeaseId, ManualClock, ToolCall,
};
use attenuo_policy::{authzen, ArgType, ToolAttrs};
use attenuo_proxy::testing::{spawn_router, FakeMcpServer, Spawned};
use attenuo_proxy::{ExtAuthzRoute, UpstreamConfig};
use attenuo_server::{AppState, Config};
use reqwest::{Method, StatusCode};
use serde_json::{json, Value};
use std::sync::Arc;

use common::signed_chain::sign_chain;
use common::{agent_configs, sha256_hex};

const ADMIN: &str = "lease-chain-test-admin";
const GATEWAY_SECRET: &str = "gateway-secret-for-github";
const REASON: &str = "chain_not_issued";
const TOOLS: &[&str] = &["read_file", "create_issue", "delete_repo"];

const POLICY: &str = r#"
@id("allow")
permit(principal, action, resource);

@id("ask_before_delete")
@obligation("approval")
forbid(principal, action == Action::"github/delete_repo", resource)
unless { context.approval.present };
"#;

fn secret(id: &str) -> String {
    format!("{id}-secret")
}

struct Harness {
    upstream: FakeMcpServer,
    _upstream_task: Spawned,
    server: Spawned,
    state: Arc<AppState>,
    clock: Arc<ManualClock>,
    client: reqwest::Client,
    _dir: tempfile::TempDir,
}

#[derive(Clone)]
struct Minted {
    token: String,
    chain: DelegationChain,
}

impl Minted {
    fn lease(&self) -> &LeaseId {
        &self.chain.hops.last().unwrap().lease
    }
}

/// What a route answered: the status and the whole body.
struct Answer {
    status: StatusCode,
    text: String,
}

impl Answer {
    fn json(&self) -> Value {
        // A JSON body, or the `data:` line of an SSE answer.
        serde_json::from_str(&self.text)
            .ok()
            .or_else(|| {
                self.text
                    .lines()
                    .find_map(|l| l.strip_prefix("data:"))
                    .and_then(|d| serde_json::from_str(d.trim()).ok())
            })
            .unwrap_or(Value::Null)
    }
}

impl Harness {
    async fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let policy = dir.path().join("policies.cedar");
        std::fs::write(&policy, POLICY).unwrap();
        let upstream = FakeMcpServer::new(TOOLS);
        let upstream_task = upstream.spawn().await.unwrap();
        let mut cfg = Config::default();
        cfg.issuer.issuer = "https://attenuo.test".into();
        cfg.issuer.audience = "attenuo-test".into();
        cfg.issuer.private_key_pem_path = Some(dir.path().join("issuer.pem"));
        cfg.policy.policies_path = Some(policy);
        let repo = || ToolAttrs::new().with_input("repo", ArgType::String);
        cfg.policy.catalog = BTreeMap::from([(
            "github".to_string(),
            BTreeMap::from([
                ("read_file".to_string(), repo().readonly(true)),
                ("create_issue".to_string(), repo()),
                ("delete_repo".to_string(), repo().destructive(true)),
            ]),
        )]);
        cfg.audit.sqlite_path = dir.path().join("a.sqlite").to_string_lossy().into_owned();
        cfg.upstreams = vec![UpstreamConfig::new("github", upstream_task.url("/mcp"))];
        cfg.admin.token = Some(ADMIN.into());
        cfg.dev.allow_root_mint = true;
        cfg.agents = agent_configs(&["coder", "tester"], secret);
        cfg.ext_authz = vec![ExtAuthzRoute {
            server: "github".into(),
            secret_sha256: sha256_hex(GATEWAY_SECRET),
            dpop_url: None,
        }];
        let clock = ManualClock::new();
        let (router, state) = attenuo_server::build_with_clock(&cfg, clock.clone()).unwrap();
        Self {
            upstream,
            _upstream_task: upstream_task,
            server: spawn_router(router).await.unwrap(),
            state,
            clock,
            client: reqwest::Client::new(),
            _dir: dir,
        }
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        token: &str,
        headers: &[(&str, &str)],
        body: Option<Value>,
    ) -> Answer {
        let mut req = self
            .client
            .request(method, self.server.url(path))
            .header("accept", "application/json, text/event-stream")
            .bearer_auth(token);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        if let Some(b) = body {
            req = req.json(&b);
        }
        let resp = req.send().await.unwrap();
        Answer {
            status: resp.status(),
            text: resp.text().await.unwrap(),
        }
    }

    fn chain_of(&self, token: &str) -> DelegationChain {
        self.state
            .tenants()
            .default_tenant()
            .keys()
            .verifier
            .verify(token, self.state.now())
            .expect("a token the server's key signed")
            .chain
    }

    /// `POST /admin/root-token`: `subject`'s planner with every tool of `github`.
    async fn root(&self, subject: &str) -> Minted {
        let body = json!({"subject": subject, "issuer": "https://idp.example",
                          "agent": "planner", "capabilities": ["github:*"]});
        let a = self
            .send(Method::POST, "/admin/root-token", ADMIN, &[], Some(body))
            .await;
        assert_eq!(a.status, StatusCode::OK, "{}", a.text);
        self.minted(&a.json())
    }

    fn minted(&self, v: &Value) -> Minted {
        let token = v["access_token"].as_str().unwrap().to_owned();
        let chain = self.chain_of(&token);
        Minted { token, chain }
    }

    fn exchange_body(token: &str, actor: &str, tool: &str) -> Value {
        json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": token,
            "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
            "client_id": actor,
            "client_secret": secret(actor),
            "actor": actor,
            "authorization_details": [{"type": "attenuo_capabilities",
                                       "capabilities": [{"server": "github", "tool": tool}]}],
        })
    }

    async fn try_exchange(&self, token: &str, actor: &str, tool: &str) -> Answer {
        let resp = self
            .client
            .post(self.server.url("/token"))
            .json(&Self::exchange_body(token, actor, tool))
            .send()
            .await
            .unwrap();
        Answer {
            status: resp.status(),
            text: resp.text().await.unwrap(),
        }
    }

    async fn exchange(&self, parent: &Minted, actor: &str, tool: &str) -> Minted {
        let a = self.try_exchange(&parent.token, actor, tool).await;
        assert_eq!(a.status, StatusCode::OK, "{}", a.text);
        self.minted(&a.json())
    }

    /// `chain` in a token signed with the server's key. The verifier takes it: what is refused
    /// afterwards is refused by the lease store's record alone.
    fn signed(&self, chain: &DelegationChain, like: &Minted) -> String {
        let keys = self.state.tenants().default_tenant().keys();
        let token = sign_chain(&keys.issuer, &like.token, chain);
        assert_eq!(&self.chain_of(&token), chain);
        token
    }

    fn records(&self) -> Vec<attenuo_core::DecisionRecord> {
        self.state
            .unscoped_audit()
            .range(1, 100_000)
            .unwrap()
            .into_iter()
            .map(|e| e.record)
            .collect()
    }

    async fn call(&self, token: &str, tool: &str) -> Answer {
        self.send(
            Method::POST,
            "/mcp/github",
            token,
            &[],
            Some(rpc("tools/call", tool)),
        )
        .await
    }

    /// The value of the series `series` on the metrics page.
    fn metric(&self, series: &str) -> usize {
        let text = self.state.metrics.render();
        text.lines()
            .find_map(|l| l.strip_prefix(series)?.trim().parse().ok())
            .unwrap_or_else(|| panic!("no {series} in {text}"))
    }

    fn leases(&self) -> &dyn attenuo_audit::TenantLeaseStore {
        &*self.state.tenants().default_tenant().stores.leases
    }
}

fn rpc(method: &str, tool: &str) -> Value {
    let params = match method {
        "tools/call" => json!({"name": tool, "arguments": {"repo": "acme/site"}}),
        _ => json!({}),
    };
    json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
}

/// An AuthZEN body of a token's caller.
fn evaluation() -> Value {
    json!({
        "subject": {"type": "agent", "id": ""},
        "resource": {"type": "tool", "id": "github/read_file",
                     "properties": {"server": "github"}},
        "action": {"name": "read_file"},
        "context": {"input": {"repo": "acme/site"}},
    })
}

/// Chains the server did not issue for the live leases they name, by what differs from
/// `coder`, a chain of two hops it did issue; `other` is the chain of another user's run.
fn not_issued(
    coder: &DelegationChain,
    other: &DelegationChain,
) -> Vec<(&'static str, DelegationChain)> {
    let every_tool = || CapabilitySet::from_iter([Capability::new("github", "*")]);
    let edit = |f: &dyn Fn(&mut DelegationChain)| {
        let mut chain = coder.clone();
        f(&mut chain);
        chain
    };
    vec![
        (
            "another grant",
            edit(&|c| c.hops[1].capabilities = every_tool()),
        ),
        (
            "another agent",
            edit(&|c| c.hops[1].agent = AgentId::new("tester")),
        ),
        (
            "another user",
            edit(&|c| c.originating_user.subject = "mallory".into()),
        ),
        (
            "another attribute of the user",
            edit(&|c| {
                c.originating_user
                    .attributes
                    .insert("mfa".into(), json!(true));
            }),
        ),
        (
            "another agent on the first hop",
            edit(&|c| c.hops[0].agent = AgentId::new("operator")),
        ),
        (
            "a later expiry",
            edit(&|c| {
                for h in &mut c.hops {
                    h.expires_at += time::Duration::days(1);
                }
            }),
        ),
        (
            "another run's lease on the last hop",
            edit(&|c| c.hops[1].lease = other.hops[1].lease.clone()),
        ),
        (
            "the last hop's lease on the first",
            edit(&|c| {
                c.hops[0].lease = c.hops[1].lease.clone();
                c.hops.pop();
            }),
        ),
        (
            "a hop more, on another run's lease",
            edit(&|c| {
                let mut hop = c.hops[1].clone();
                hop.agent = AgentId::new("tester");
                hop.lease = other.hops[1].lease.clone();
                c.hops.push(hop);
            }),
        ),
    ]
}

/// No answer says which hop differs, or names a lease.
fn tells_nothing(a: &Answer, chain: &DelegationChain, what: &str) {
    let text = a.text.to_lowercase();
    assert!(!text.contains("hop"), "{what}: {}", a.text);
    for lease in chain.leases() {
        assert!(!a.text.contains(&lease.0), "{what}: {}", a.text);
    }
}

/// Another user, another agent, another grant, other times or another lease, signed with the
/// server's own key on live leases: refused with `chain_not_issued` on every route that takes
/// a token, with a `deny` record wherever a lease refusal has one, and nothing reaches the
/// upstream. The honest token of the same leases passes before and after.
#[tokio::test]
async fn a_signed_chain_its_leases_were_not_issued_for_is_refused_on_every_route() {
    let h = Harness::start().await;
    let alice = h.root("alice").await;
    let coder = h.exchange(&alice, "coder", "read_file").await;
    let bob = h.root("bob").await;
    let bobs = h.exchange(&bob, "coder", "create_issue").await;
    assert!(h.call(&coder.token, "read_file").await.json()["error"].is_null());
    // The same chain, signed again: what the helper makes is refused for its chain alone.
    let again = h.signed(&coder.chain, &coder);
    assert!(h.call(&again, "read_file").await.json()["error"].is_null());

    // An approval of the honest run, to look at with the other tokens.
    let asked = h.call(&alice.token, "delete_repo").await.json();
    let approval = asked["error"]["data"]["approval_id"]
        .as_str()
        .unwrap_or_else(|| panic!("an approval is asked for: {asked}"))
        .to_owned();
    let poll = format!("/approvals/{approval}");
    let a = h.send(Method::GET, &poll, &alice.token, &[], None).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.text);

    let gateway = [
        ("x-attenuo-gateway-secret", GATEWAY_SECRET),
        ("x-envoy-auth-partial-body", "false"),
    ];
    let adapter = "/ext-authz/v1/mcp/github";
    for (what, chain) in not_issued(&coder.chain, &bobs.chain) {
        let token = h.signed(&chain, &coder);
        let calls = h.upstream.recorded_requests().len();
        let live: Vec<_> = chain.leases().into_iter().cloned().collect();

        // The proxy: every method, with and without a message.
        for method in ["tools/call", "initialize", "tools/list", "ping"] {
            let what = format!("{what}: {method}");
            let before = h.records().len();
            let a = h
                .send(
                    Method::POST,
                    "/mcp/github",
                    &token,
                    &[],
                    Some(rpc(method, "read_file")),
                )
                .await;
            let v = a.json();
            assert_eq!(v["error"]["data"]["reason"], REASON, "{what}: {}", a.text);
            tells_nothing(&a, &chain, &what);
            if method == "tools/call" {
                let records = h.records();
                assert_eq!(records.len(), before + 1, "{what}");
                let r = records.last().unwrap();
                assert_eq!(r.reason, REASON, "{what}");
                assert_eq!(r.decision, attenuo_core::Decision::Deny, "{what}");
            }
        }
        for method in [Method::GET, Method::DELETE] {
            let what = format!("{what}: {method}");
            let session = [("mcp-session-id", "s1")];
            let a = h.send(method, "/mcp/github", &token, &session, None).await;
            assert!(!a.status.is_success(), "{what}: {} {}", a.status, a.text);
            assert!(a.text.contains(REASON), "{what}: {} {}", a.status, a.text);
            tells_nothing(&a, &chain, &what);
        }

        // AuthZEN: one evaluation, a batch, an action search.
        let a = h
            .send(
                Method::POST,
                "/access/v1/evaluation",
                &token,
                &[],
                Some(evaluation()),
            )
            .await;
        let v = a.json();
        assert_eq!(v["decision"], false, "{what}: {v}");
        assert_eq!(v["context"]["reason"], REASON, "{what}: {v}");
        tells_nothing(&a, &chain, what);
        let mut batch = evaluation();
        batch["evaluations"] = json!([{}, {}]);
        let a = h
            .send(
                Method::POST,
                "/access/v1/evaluations",
                &token,
                &[],
                Some(batch),
            )
            .await;
        for answer in a.json()["evaluations"].as_array().unwrap() {
            assert_eq!(answer["decision"], false, "{what}: {}", a.text);
            assert_eq!(answer["context"]["reason"], REASON, "{what}: {}", a.text);
        }
        tells_nothing(&a, &chain, what);
        let mut search = evaluation();
        search["resource"] = json!({"type": "mcp_server", "id": "github"});
        search.as_object_mut().unwrap().remove("action");
        let a = h
            .send(
                Method::POST,
                "/access/v1/search/action",
                &token,
                &[],
                Some(search),
            )
            .await;
        assert_eq!(a.status, StatusCode::OK, "{what}: {}", a.text);
        assert_eq!(a.json()["results"], json!([]), "{what}: {}", a.text);

        // The external authorization adapter, with a call and without one.
        let a = h
            .send(
                Method::POST,
                adapter,
                &token,
                &gateway,
                Some(rpc("tools/call", "read_file")),
            )
            .await;
        assert!(!a.status.is_success(), "{what}: {} {}", a.status, a.text);
        assert_eq!(a.json()["error"]["data"]["reason"], REASON, "{}", a.text);
        tells_nothing(&a, &chain, what);
        let a = h.send(Method::GET, adapter, &token, &gateway, None).await;
        assert!(!a.status.is_success(), "{what}: {} {}", a.status, a.text);
        assert!(a.text.contains(REASON), "{what}: {}", a.text);
        tells_nothing(&a, &chain, what);

        // An exchange and a renewal: refused, recorded, and nothing is issued or extended.
        let count = h.records().len();
        let a = h.try_exchange(&token, "tester", "read_file").await;
        assert_eq!(a.status, StatusCode::BAD_REQUEST, "{what}: {}", a.text);
        assert_eq!(a.json()["error"], "invalid_grant", "{what}: {}", a.text);
        assert_eq!(a.json()["code"], REASON, "{what}: {}", a.text);
        tells_nothing(&a, &chain, what);
        let expiry = |l: &LeaseId| {
            LeaseTree::get(h.state.unscoped_leases().as_ref(), l)
                .unwrap()
                .unwrap()
                .expires_at
        };
        let before: Vec<_> = live.iter().map(expiry).collect();
        h.clock.advance(std::time::Duration::from_millis(50));
        let a = h
            .send(Method::POST, "/token/renew", &token, &[], None)
            .await;
        assert_eq!(a.status, StatusCode::BAD_REQUEST, "{what}: {}", a.text);
        assert_eq!(a.json()["error"], "invalid_grant", "{what}: {}", a.text);
        assert_eq!(a.json()["code"], REASON, "{what}: {}", a.text);
        tells_nothing(&a, &chain, what);
        assert_eq!(live.iter().map(expiry).collect::<Vec<_>>(), before);
        let refused: Vec<_> = h.records().split_off(count);
        let seen: Vec<_> = refused
            .iter()
            .map(|r| (r.tool.as_str(), r.reason.as_str()))
            .collect();
        assert_eq!(
            seen,
            [("token.exchange", REASON), ("lease.renew", REASON)],
            "{what}"
        );
        // The record of the renewal says that no ancestor lease refused.
        let last = &chain.hops.last().unwrap().lease;
        let args = json!({"lease": last, "ancestor": false, "dpop_bound": false});
        assert_eq!(
            refused[1].arguments_digest,
            ToolCall::new("attenuo", "lease.renew", args).arguments_digest(),
            "{what}"
        );

        // An approval of the run whose lease the chain names is not shown to it.
        let a = h.send(Method::GET, &poll, &token, &[], None).await;
        assert_eq!(a.status, StatusCode::NOT_FOUND, "{what}: {}", a.text);
        assert_eq!(a.json()["error"], "not_found", "{what}: {}", a.text);

        assert_eq!(h.upstream.recorded_requests().len(), calls, "{what}");
    }

    // The leases are as live as before for the chains they were issued for.
    assert!(h.call(&coder.token, "read_file").await.json()["error"].is_null());
    let a = h.send(Method::GET, &poll, &alice.token, &[], None).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.text);
    // Counted under its own label, a refusal whose record is bounded by a window included.
    let recorded = h.records().iter().filter(|r| r.reason == REASON).count();
    let counted =
        h.metric("attenuo_decisions_total{decision=\"deny\",reason=\"chain_not_issued\"}");
    assert!(recorded > 0 && counted >= recorded, "{counted} {recorded}");
}

/// A granted approval names the run, the lease and the call. A token on the same lease with a
/// wider grant cannot take it; the honest token can, once.
#[tokio::test]
async fn a_granted_approval_is_taken_only_by_the_chain_that_was_issued() {
    let h = Harness::start().await;
    let alice = h.root("alice").await;
    let asked = h.call(&alice.token, "delete_repo").await.json();
    let approval = asked["error"]["data"]["approval_id"].as_str().unwrap();
    let a = h
        .send(
            Method::POST,
            &format!("/admin/approvals/{approval}"),
            ADMIN,
            &[],
            Some(json!({"decision": "grant"})),
        )
        .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.text);
    // The approval token names the run of the chain and its last lease, no chain of its own.
    let v = a.json();
    let signed = v["approval_token"].as_str().unwrap();
    let keys = h.state.tenants().default_tenant().keys();
    let claims = keys
        .verifier
        .verify_approval(signed, h.state.now())
        .unwrap();
    assert_eq!(claims.chain_id, alice.chain.hops[0].lease.0);
    assert_eq!(claims.lease, alice.lease().0);

    let mut chain = alice.chain.clone();
    chain.originating_user.subject = "mallory".into();
    let token = h.signed(&chain, &alice);
    let v = h.call(&token, "delete_repo").await.json();
    assert_eq!(v["error"]["data"]["reason"], REASON, "{v}");
    let v = h.call(&alice.token, "delete_repo").await.json();
    assert!(v["error"].is_null(), "the approval was still there: {v}");
}

/// The state of a lease is told before the comparison is made: a revoked, an expired and an
/// unknown lease keep their codes, whatever chain names them.
#[tokio::test]
async fn a_dead_lease_keeps_its_own_reason() {
    let h = Harness::start().await;
    let alice = h.root("alice").await;
    let coder = h.exchange(&alice, "coder", "read_file").await;
    let mut chain = coder.chain.clone();
    chain.hops[1].agent = AgentId::new("tester");
    let reason = |token: String| {
        let h = &h;
        async move {
            let v = h.call(&token, "read_file").await.json();
            let call = v["error"]["data"]["reason"].as_str().unwrap().to_owned();
            let a = h
                .send(Method::POST, "/token/renew", &token, &[], None)
                .await;
            let e = h.try_exchange(&token, "tester", "read_file").await;
            (
                call,
                a.json()["code"].as_str().unwrap().to_owned(),
                e.json()["code"].as_str().unwrap().to_owned(),
            )
        }
    };
    let same = |r: &str| (r.to_owned(), r.to_owned(), r.to_owned());
    assert_eq!(reason(h.signed(&chain, &coder)).await, same(REASON));

    let mut unknown = chain.clone();
    unknown.hops[1].lease = LeaseId::new("never-issued");
    assert_eq!(
        reason(h.signed(&unknown, &coder)).await,
        same("lease_unknown")
    );

    let token = h.signed(&chain, &coder);
    h.leases()
        .revoke(coder.lease(), "test", h.state.now())
        .unwrap();
    assert_eq!(reason(token).await, same("lease_revoked"));

    // An expired lease of its own is what a renewal repairs, for the chain it was issued for:
    // the renewal compares the chain although the lease has lapsed.
    let bob = h.root("bob").await;
    let own = h.exchange(&bob, "coder", "read_file").await;
    let mut chain = own.chain.clone();
    chain.hops[1].agent = AgentId::new("tester");
    let token = h.signed(&chain, &own);
    let past = h.state.now() - time::Duration::seconds(1);
    h.leases().renew(own.lease(), past, past).unwrap();
    assert_eq!(
        reason(token).await,
        (
            "lease_expired".into(),
            REASON.into(),
            "lease_expired".into()
        )
    );
    let a = h
        .send(Method::POST, "/token/renew", &own.token, &[], None)
        .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.text);
    assert!(h.call(&own.token, "read_file").await.json()["error"].is_null());
}

/// A lease that is live and was never bound vouches for no chain. The server binds every lease
/// before it hands the token out, so only a store that something else wrote holds one.
#[tokio::test]
async fn a_live_lease_without_a_binding_vouches_for_no_chain() {
    let h = Harness::start().await;
    let alice = h.root("alice").await;
    let mut chain = alice.chain.clone();
    chain.hops[0].lease = LeaseId::new("registered-alone");
    let far = h.state.now() + time::Duration::hours(1);
    h.leases()
        .register(&chain.hops[0].lease, None, far)
        .unwrap();
    let token = h.signed(&chain, &alice);
    let v = h.call(&token, "read_file").await.json();
    assert_eq!(v["error"]["data"]["reason"], REASON, "{v}");
    // Bound to this chain, it does.
    h.leases()
        .bind(&chain.hops[0].lease, &chain.digest())
        .unwrap();
    assert!(h.call(&token, "read_file").await.json()["error"].is_null());
}

/// A token that was checked and allowed a moment ago is compared again on the next request:
/// the cache of verified tokens keeps no answer of the lease store.
#[tokio::test]
async fn a_cached_token_is_compared_on_every_request() {
    let h = Harness::start().await;
    let alice = h.root("alice").await;
    let mut chain = alice.chain.clone();
    chain.hops[0].agent = AgentId::new("operator");
    let token = h.signed(&chain, &alice);
    for _ in 0..3 {
        let v = h.call(&token, "read_file").await.json();
        assert_eq!(v["error"]["data"]["reason"], REASON, "{v}");
        assert!(h.call(&alice.token, "read_file").await.json()["error"].is_null());
    }
}

/// The two routes of this harness that mint, a root token and an exchange (two deep), bind each
/// new lease to exactly the chain the token carries. A renewal mints no token and leaves the
/// binding as it was, and the token it was made with passes afterwards.
#[tokio::test]
async fn every_minted_token_carries_the_chain_its_lease_is_bound_to() {
    let h = Harness::start().await;
    let root = h.root("alice").await;
    let coder = h.exchange(&root, "coder", "read_file").await;
    let tester = h.exchange(&coder, "tester", "read_file").await;
    let bindings = |m: &Minted| -> Vec<Option<String>> {
        m.chain
            .leases()
            .into_iter()
            .map(|l| LeaseRegistry::binding(h.leases(), l).unwrap())
            .collect()
    };
    for m in [&root, &coder, &tester] {
        let expected: Vec<_> = m.chain.prefix_digests().into_iter().map(Some).collect();
        assert_eq!(bindings(m), expected);
        assert_eq!(
            expected.last().unwrap().as_ref(),
            Some(&m.chain.digest()),
            "the last hop's lease is bound to the whole chain"
        );
        assert!(h.call(&m.token, "read_file").await.json()["error"].is_null());
    }
    let before = bindings(&tester);
    h.clock.advance(std::time::Duration::from_secs(5));
    let a = h
        .send(Method::POST, "/token/renew", &tester.token, &[], None)
        .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.text);
    assert!(a.json().get("access_token").is_none(), "{}", a.text);
    assert_eq!(bindings(&tester), before);
    assert!(h.call(&tester.token, "read_file").await.json()["error"].is_null());

    // The unsigned form of the chain, as an enforcement point sends it, is the same chain.
    let call = ToolCall::new("github", "read_file", json!({"repo": "acme/site"}));
    let body = serde_json::to_value(authzen::to_request(&tester.chain, &call)).unwrap();
    let sent: DelegationChain =
        serde_json::from_value(body["subject"]["properties"]["chain"].clone()).unwrap();
    assert_eq!(sent.prefix_digests(), tester.chain.prefix_digests());
}
