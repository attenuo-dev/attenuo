//! A request that was under way while its tenant's state was replaced. Whoever sent it, and what
//! it may do, was checked on the old state, so nothing is issued, decided or changed for it:
//! not when its body came slowly, nor when the reload ended just before the step would commit.
//! Both are tested on every route that reads a body and on every step that commits.

use std::sync::atomic::{AtomicUsize, Ordering};

use attenuo_audit::{ApprovalStore as _, LeaseTree as _};
use futures_util::StreamExt as _;

use super::proxy_tests::FakeIdp;
use super::*;

/// The headers of a request, by name.
type Headers<'a> = Vec<(&'a str, &'a str)>;

/// Send `body` in two parts, the second only once `meanwhile` has run: the request is past its
/// headers then, and waits for the rest of its body.
pub(crate) async fn send_held(
    app: &axum::Router,
    path: &str,
    headers: &[(&str, &str)],
    body: &Value,
    meanwhile: impl std::future::Future<Output = ()>,
) -> (StatusCode, Value) {
    let (asked, was_asked) = tokio::sync::oneshot::channel::<()>();
    let (go, wait) = tokio::sync::oneshot::channel::<()>();
    let text = body.to_string();
    let rest = text.as_bytes()[1..].to_vec();
    let first = futures_util::stream::once(async move {
        let _ = asked.send(());
        Ok::<_, std::io::Error>(b"{".to_vec())
    });
    let last = futures_util::stream::once(async move {
        let _ = wait.await;
        Ok(rest)
    });
    let mut req = Request::builder().method("POST").uri(path);
    for (k, v) in headers
        .iter()
        .chain(&[("content-type", "application/json")])
    {
        req = req.header(*k, *v);
    }
    let req = req.body(Body::from_stream(first.chain(last))).unwrap();
    let answer = app.clone().oneshot(req);
    let (answer, ()) = tokio::join!(answer, async {
        was_asked.await.expect("the body is read");
        meanwhile.await;
        go.send(()).unwrap();
    });
    let answer = answer.unwrap();
    let status = answer.status();
    let bytes = axum::body::to_bytes(answer.into_body(), 1 << 22)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// The one answer to a request whose tenant was reloaded meanwhile.
pub(crate) fn assert_replaced(what: &str, (status, body): &(StatusCode, Value)) {
    assert_eq!(
        *status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{what}: {status} {body}"
    );
    assert_eq!(body["error"], "temporarily_unavailable", "{what}: {body}");
    assert_eq!(body["code"], "tenant_changed", "{what}: {body}");
}

/// A server whose tenant `alpha` trusts a fake provider and gives `coder` a root grant, and
/// that provider.
async fn served() -> (Fixture, axum::Router, Arc<AppState>, FakeIdp) {
    let idp = FakeIdp::start().await;
    let mut f = Fixture::new();
    if let Some(t) = f.config.tenancy.as_mut() {
        t.egress_allow.push("127.0.0.1/32".into());
    }
    f.edit_tenant("alpha", |t| {
        let t = t.replace(
            "[[idps]]\nissuer = \"https://idp.example\"\njwks_url = \"https://idp.example/jwks\"\n",
            &format!(
                "[[idps]]\nissuer = \"{0}\"\njwks_url = \"{0}/jwks\"\n\
                 allowed_algs = [\"EdDSA\", \"ES256\"]\n",
                idp.issuer
            ),
        );
        format!(
            "{t}[[root_grants]]\nissuer = \"{}\"\nagent = \"coder\"\n\
             capabilities = [\"github:*\"]\n",
            idp.issuer
        )
    });
    let (app, state) = f.server();
    (f, app, state, idp)
}

/// Change the tenant file of `alpha` in a way that changes no rule, `n` telling the changes
/// apart: a tenants reload then replaces the tenant's state.
fn touch(f: &Fixture, n: usize) {
    f.edit_tenant("alpha", |t| format!("{t}# change {n}\n"));
}

/// Replace the state of `alpha` once, as a step named `step` is about to commit; the counter
/// says how often such a step came so far.
fn reload_before(
    state: &Arc<AppState>,
    f: &Fixture,
    step: &'static str,
    n: usize,
) -> Arc<AtomicUsize> {
    let came = Arc::new(AtomicUsize::new(0));
    let (counter, app) = (Arc::clone(&came), Arc::downgrade(state));
    touch(f, n);
    let hook = move |at: &str| {
        if at != step || counter.fetch_add(1, Ordering::SeqCst) > 0 {
            return;
        }
        let app = app.upgrade().unwrap();
        // On a thread and a runtime of its own: the step runs on a thread of this one's.
        std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(reload(&app));
        })
        .join()
        .unwrap();
    };
    *state.tenants().commit_hook.lock().unwrap() = Some(Arc::new(hook));
    came
}

/// An approval of `delete_repo` that `token` asks for at `alpha`.
async fn asked(app: &axum::Router, token: &str) -> String {
    let answer = decide(app, "alpha", token, "delete_repo").await;
    answer["context"]["approval_id"]
        .as_str()
        .unwrap_or_else(|| panic!("an approval: {answer}"))
        .to_owned()
}

fn id_token_body(id_token: &str) -> Value {
    let mut body = exchange_body(id_token, &secret("alpha", "coder"));
    body["subject_token_type"] = json!("urn:ietf:params:oauth:token-type:id_token");
    body
}

/// The body of a request to each of the tenant's own routes that read one: sent slowly, across a
/// tenants reload that replaced the tenant's state, it is refused; sent again, it works. So a
/// refused ID token was not used up.
#[tokio::test]
async fn a_body_that_came_across_a_reload_is_refused() {
    let (f, app, state, idp) = served().await;
    let alpha = tenant(&state, "alpha").await;
    let (root, _) = mint_root_of(&state, &alpha, None, &idp.issuer);
    let approval = asked(&app, &root).await;
    let hop0 = idp.id_token("coder", state.now());
    let approver = bearer(&idp.id_token("planner", state.now()));
    let root = bearer(&root);
    let search = json!({"subject": {"type": "agent", "id": ""},
                        "resource": {"type": "tool", "id": "github"}});
    let requests: [(&str, String, Headers<'_>, Value); 4] = [
        (
            "an exchange",
            "/t/alpha/token".into(),
            vec![],
            exchange_body(&root["Bearer ".len()..], &secret("alpha", "coder")),
        ),
        (
            "an ID token",
            "/t/alpha/token".into(),
            vec![],
            id_token_body(&hop0),
        ),
        (
            "an action search",
            "/t/alpha/access/v1/search/action".into(),
            vec![("authorization", &root)],
            search,
        ),
        (
            "an approval",
            format!("/t/alpha/approvals/{approval}"),
            vec![("authorization", &approver)],
            json!({"decision": "grant"}),
        ),
    ];
    for (n, (what, path, headers, body)) in requests.iter().enumerate() {
        let _served = tenant(&state, "alpha").await;
        touch(&f, n);
        let held = send_held(&app, path, headers, body, reload(&state)).await;
        assert_replaced(what, &held);
        let again = send(&app, "POST", path, headers, Some(body.clone())).await;
        assert_eq!(again.status, StatusCode::OK, "{what}: {:?}", again.json());
    }
}

/// A body sent slowly across a reload that left the tenant's state as it was is answered as
/// any other, and one across a reload that disabled the tenant as a request to a tenant that is
/// not served.
#[tokio::test]
async fn a_held_body_is_judged_by_the_state_in_force_after_it() {
    let (f, app, state, idp) = served().await;
    let alpha = tenant(&state, "alpha").await;
    let (root, _) = mint_root_of(&state, &alpha, None, &idp.issuer);
    let body = exchange_body(&root, &secret("alpha", "coder"));
    let same = send_held(&app, "/t/alpha/token", &[], &body, reload(&state)).await;
    assert_eq!(same.0, StatusCode::OK, "{}", same.1);
    f.edit_tenant("alpha", |t| format!("enabled = false\n{t}"));
    let (status, off) = send_held(&app, "/t/alpha/token", &[], &body, reload(&state)).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{off}");
    assert_eq!(off["code"], "tenant_unknown", "{off}");
}

/// A reload that ends after the body was read, just before a step commits: an exchange, a root
/// token for an ID token and a renewal are refused, and nothing is registered, extended or
/// used up. The same request then works.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_token_is_not_issued_from_a_state_that_was_replaced() {
    let (f, app, state, idp) = served().await;
    let alpha = tenant(&state, "alpha").await;
    let (root, lease) = mint_root_of(&state, &alpha, None, &idp.issuer);
    let leases = Arc::clone(&alpha.stores.leases);
    let hop0 = idp.id_token("coder", state.now());
    let bearer_root = bearer(&root);
    let requests: [(&'static str, &str, Headers<'_>, Option<Value>); 3] = [
        (
            "exchange",
            "/t/alpha/token",
            vec![],
            Some(exchange_body(&root, &secret("alpha", "coder"))),
        ),
        (
            "intake",
            "/t/alpha/token",
            vec![],
            Some(id_token_body(&hop0)),
        ),
        (
            "renew",
            "/t/alpha/token/renew",
            vec![("authorization", &bearer_root)],
            None,
        ),
    ];
    let ends = |l: &LeaseId| leases.expires_at(l).unwrap().unwrap();
    for (n, (step, path, headers, body)) in requests.into_iter().enumerate() {
        let _served = tenant(&state, "alpha").await;
        let (records, end) = (issued(&alpha), ends(&lease));
        let came = reload_before(&state, &f, step, n);
        let a = send(&app, "POST", path, &headers, body.clone()).await;
        assert_replaced(step, &(a.status, a.json()));
        assert_eq!(came.load(Ordering::SeqCst), 1, "{step}");
        assert_eq!(issued(&alpha), records, "{step}: nothing is recorded");
        assert_eq!(ends(&lease), end, "{step}: the lease ends when it did");
        let again = send(&app, "POST", path, &headers, body).await;
        assert_eq!(again.status, StatusCode::OK, "{step}: {:?}", again.json());
        assert_eq!(issued(&alpha), records + 1, "{step}");
    }
}

/// How many records of issued and renewed tokens the chain of `t` holds.
fn issued(t: &TenantState) -> usize {
    ["token.exchange", "token.root", "lease.renew"]
        .iter()
        .map(|tool| records_of(t, tool).len())
        .sum()
}

/// The same for the user's decision of an approval: refused before the ID token is used up
/// (`id_token`), and before the decision is written (`decide`). The approval stays pending.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_approval_is_not_decided_on_a_state_that_was_replaced() {
    let (f, app, state, idp) = served().await;
    let alpha = tenant(&state, "alpha").await;
    let (root, _) = mint_root_of(&state, &alpha, None, &idp.issuer);
    let id = asked(&app, &root).await;
    let path = format!("/t/alpha/approvals/{id}");
    let grant = || Some(json!({"decision": "grant"}));
    let stored = || {
        let a = alpha.stores.leases.approval(&id).unwrap().unwrap();
        a.state
    };
    let now = state.now();
    let first = bearer(&idp.id_token("planner", now));
    let auth = [("authorization", first.as_str())];
    let _hook = reload_before(&state, &f, "id_token", 0);
    let a = send(&app, "POST", &path, &auth, grant()).await;
    assert_replaced("the ID token", &(a.status, a.json()));
    assert_eq!(stored(), attenuo_audit::ApprovalState::Pending);

    let _served = tenant(&state, "alpha").await;
    let _hook = reload_before(&state, &f, "decide", 1);
    let a = send(&app, "POST", &path, &auth, grant()).await;
    assert_replaced("the decision", &(a.status, a.json()));
    assert_eq!(stored(), attenuo_audit::ApprovalState::Pending);

    // The first refusal did not use the ID token up, so the second request got to the decision;
    // that one did use it.
    let a = send(&app, "POST", &path, &auth, grant()).await;
    assert_eq!(a.code(), "replayed", "{:?}", a.json());
    let earlier = now - time::Duration::seconds(30);
    let other = bearer(&idp.id_token("planner", earlier));
    let auth = [("authorization", other.as_str())];
    let a = send(&app, "POST", &path, &auth, grant()).await;
    assert_eq!(a.status, StatusCode::OK, "{:?}", a.json());
    assert_eq!(stored(), attenuo_audit::ApprovalState::Granted);
}
