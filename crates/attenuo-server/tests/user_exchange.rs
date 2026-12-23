//! ADR-0046 through a whole server: an upstream with `[upstreams.credential] kind =
//! "user_exchange"` gets the token that its broker made for exactly the user and the agents of
//! the call. The bed is in [`exchange_bed`].

mod common;
mod exchange_bed;
mod fake_vault;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use attenuo_core::Clock;
use attenuo_proxy::testing::refused_addr;
use attenuo_token::{ApprovalGrant, Issuer, IssuerConfig};
use axum::body::Body;
use axum::response::{IntoResponse, Response};
use common::wait_for;
use exchange_bed::{
    audience, call_of, issuer_pem, log_lines, part, result, scope, write_secret, Answer, Bed, Says,
    AUDIENCE, PATIENCE,
};
use fake_vault::{FakeVault, Mode};
use futures_util::future::join_all;
use reqwest::Method;
use serde_json::{json, Value};

const UNAVAILABLE: &str = "upstream_credential_unavailable";
const REFUSED: &str = "upstream_user_refused";

/// The way of one call: the statement, the request to the broker, the token at the upstream,
/// the record and the metric. A server with a shared credential next to it stays as it was.
#[tokio::test]
async fn a_call_carries_the_token_the_broker_made_for_its_user_and_agents() {
    let bed = Bed::new().await;
    let run = bed.run("alice", &["planner", "coder"]).await;
    // Nothing is fetched before the first call.
    assert_eq!(bed.broker.count(), 0);

    let answer = bed.call(&run, "jira").await;
    assert_eq!(answer.status, 200, "{answer:?}");
    assert_eq!(answer.json()["result"]["content"][0]["text"], json!("done"));
    assert_eq!(bed.call(&run, "crm").await.status, 200);
    // The second call to the same upstream uses the same token.
    assert_eq!(bed.call(&run, "jira").await.status, 200);
    assert_eq!(bed.check_upstreams(), 3);

    let asked = bed.broker.asked_about("alice");
    assert_eq!(asked.len(), 2);
    for (asked, realm) in asked.iter().zip(["corp", "second"]) {
        assert_eq!(asked.made_for.realm, realm);
        assert_eq!(asked.kid, bed.state.startup_kid);
        let claims = asked.claims.as_object().unwrap();
        let mut names: Vec<_> = claims.keys().map(String::as_str).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            ["act", "aud", "exp", "iat", "iss", "jti", "sub", "sub_id"]
        );
        assert_eq!(claims["aud"], json!(audience(realm)));
        assert_eq!(claims["sub"], json!("alice"));
        assert_eq!(
            claims["sub_id"],
            json!({"format": "iss_sub", "iss": "https://idp.test", "sub": "alice"})
        );
        // The last agent is outermost, and the one the user started is innermost.
        assert_eq!(
            claims["act"],
            json!({"sub": "coder", "act": {"sub": "planner"}})
        );
    }
    // What each grant sends.
    let names = |i: usize| {
        let mut names: Vec<_> = asked[i].form.keys().cloned().collect();
        names.sort_unstable();
        names
    };
    assert_eq!(names(0), ["assertion", "grant_type", "scope"]);
    assert_eq!(
        names(1),
        [
            "client_id",
            "client_secret",
            "grant_type",
            "requested_token_type",
            "scope",
            "subject_token",
            "subject_token_type"
        ]
    );

    // The shared credential, beside it.
    assert_eq!(bed.call(&run, "ops").await.status, 200);
    let ops = bed.upstream("ops").seen();
    assert_eq!(ops.len(), 1);
    assert!(ops[0].token.as_deref().unwrap().starts_with("shared-"));
    assert_eq!(bed.broker.count(), 2);

    let decisions = bed.decisions().await;
    let allowed = decisions.iter().filter(|r| r["decision"] == "allow");
    let kinds: Vec<_> = allowed.map(|r| r["upstream_credential"].clone()).collect();
    assert_eq!(
        kinds,
        ["user_exchange", "user_exchange", "user_exchange", "bearer"],
        "{decisions:?}"
    );

    assert_eq!(bed.counted("jira", "fetched"), 1);
    assert_eq!(bed.counted("crm", "fetched"), 1);
    // An upstream that asked for nothing is there at 0, and one with a shared secret is not.
    assert_eq!(bed.counted("wiki", "fetched"), 0);
    let metrics = bed.state.metrics.render();
    assert!(!metrics.contains("upstream_user_tokens_total{upstream=\"ops\""));
    // A start with these settings says that they may change.
    assert!(!log_lines(&["WARN", "is experimental", "token_brokers"]).is_empty());
    bed.finish().await;
}

/// Many users and agents, two brokers of one provider and three upstreams, all at once. Each
/// call carries the token that was made for exactly its user, its agents and its upstream, and
/// each answer reaches the run it is for. The names of two users are those of agents.
#[tokio::test]
async fn in_a_mixed_run_each_call_carries_exactly_its_own_token() {
    const ROUNDS: usize = 4;
    let bed = Bed::new().await;
    let users = [
        "alice", "bob", "carol", "dave", "alic", "alice2", "Alice", "erin", "planner", "coder",
    ];
    let mut runs = Vec::new();
    for user in users {
        runs.push(bed.run(user, &["planner"]).await);
        runs.push(bed.run(user, &["planner", "coder"]).await);
    }
    for name in ["jira", "wiki", "crm"] {
        // The upstream knows its caller by the token alone, as a real one does.
        let broker = bed.broker.clone();
        bed.upstream(name).script(move |seen| {
            let made = broker.made.lock().unwrap();
            let made_for = &made[seen.token.as_deref().unwrap()];
            let who = format!("{} {:?} {}", made_for.user, made_for.agents, made_for.scope);
            Some(result(&seen.body["id"], &who))
        });
    }
    let calls = (0..ROUNDS).flat_map(|_| {
        ["jira", "wiki", "crm"]
            .into_iter()
            .flat_map(|name| runs.iter().map(move |run| (run, name)))
    });
    let answers = join_all(calls.map(|(run, name)| {
        let bed = &bed;
        async move { (run, name, bed.call(run, name).await) }
    }))
    .await;
    assert_eq!(answers.len(), ROUNDS * 3 * runs.len());
    for (run, name, answer) in &answers {
        assert_eq!(answer.status, 200, "{answer:?}");
        assert_eq!(
            answer.json()["result"]["content"][0]["text"],
            json!(format!("{} {:?} {}", run.user, run.agents, scope(name)))
        );
    }
    assert_eq!(bed.check_upstreams(), answers.len());
    // One token for each user, list of agents and upstream, whoever asked first.
    let made = bed.broker.made.lock().unwrap().len();
    assert_eq!((made, bed.broker.count()), (3 * runs.len(), 3 * runs.len()));
    for name in ["jira", "wiki", "crm"] {
        assert_eq!(bed.counted(name, "fetched"), runs.len() as u64);
    }
    bed.finish().await;
}

/// The broker learns of nothing that is not forwarded: a call that the policy denies, a batch
/// of such calls, a run it does not serve, and a run without the capability.
#[tokio::test]
async fn the_broker_is_not_asked_for_what_is_not_forwarded() {
    let bed = Bed::new().await;
    let run = bed.run("alice", &["planner"]).await;
    let denied = || call_of(&run, "jira", "delete_all");
    let answer = bed.post(&run, "jira", &denied()).await;
    assert_eq!(answer.json()["error"]["code"], -32003, "{answer:?}");
    let answer = bed.post(&run, "jira", &json!([denied(), denied()])).await;
    let answers = answer.json();
    assert_eq!(answers.as_array().unwrap().len(), 2, "{answers}");
    assert!(answers
        .as_array()
        .unwrap()
        .iter()
        .all(|a| a["error"]["code"] == -32003));

    // Allowed by the policy, and not by the capabilities of the run.
    let elsewhere = bed
        .run_for(
            "https://idp.test",
            "alice",
            &["planner"],
            json!({}),
            "ops:*",
        )
        .await;
    let (status, code, reason, _) = bed.call(&elsewhere, "jira").await.failure();
    assert_eq!(
        (status, code, reason.as_str()),
        (403, -32003, "capability_denied")
    );
    assert_eq!(bed.call(&elsewhere, "ops").await.status, 200);
    assert!(bed.upstream("jira").seen().is_empty());

    // The same name at another provider is another person.
    let namesake = bed
        .run_at("https://other-idp.test", "alice", &["planner"], json!({}))
        .await;
    for name in ["jira", "crm"] {
        for method in [Method::POST, Method::GET, Method::DELETE] {
            let request =
                bed.request(&namesake, name, method)
                    .json(&call_of(&namesake, name, "read_file"));
            let answer = bed.read(request.send().await.unwrap()).await;
            assert_eq!(
                answer.failure(),
                (403, -32003, "upstream_user_not_eligible".to_owned(), None)
            );
        }
        assert!(bed.upstream(name).seen().is_empty());
    }
    // The shared credential is for everybody the policy lets through.
    assert_eq!(bed.call(&namesake, "ops").await.status, 200);

    assert_eq!(bed.broker.count(), 0);
    let decisions = bed.decisions().await;
    let not_eligible = decisions
        .iter()
        .filter(|r| r["decision"] == "deny" && r["reason"] == "upstream_user_not_eligible");
    assert!(not_eligible.count() > 0, "{decisions:?}");
    bed.finish().await;
}

/// A run revoked while the broker still thinks: nothing reaches the upstream, not for the call
/// that caused the request nor for one that waited for it, nor for a listen stream. The other
/// users and upstreams go on meanwhile.
#[tokio::test]
async fn a_run_revoked_while_the_broker_thinks_sends_nothing() {
    let bed = Arc::new(Bed::new().await);
    let run = bed.run("alice", &["planner"]).await;
    let gate = bed.broker.hold("alice");
    let mut waiting = Vec::new();
    for method in [Method::POST, Method::POST, Method::GET] {
        let (bed, run) = (bed.clone(), run.clone());
        waiting.push(tokio::spawn(async move {
            let request = bed.request(&run, "jira", method.clone());
            let request = match method {
                Method::POST => request.json(&call_of(&run, "jira", "read_file")),
                _ => request,
            };
            bed.read(request.send().await.unwrap()).await
        }));
    }
    wait_for(|| bed.broker.asked_about("alice").len() == 1).await;
    // Both calls are decided, so both wait for the one answer.
    for _ in 0..600 {
        if bed.decisions().await.len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    let other = bed.run("bob", &["planner"]).await;
    assert_eq!(bed.call(&other, "jira").await.status, 200);
    assert_eq!(bed.call(&run, "ops").await.status, 200);

    let hops = part(&run.token, 1)["chain"]["hops"].clone();
    let lease = hops[0]["lease"]
        .as_str()
        .unwrap_or_else(|| panic!("{hops}"));
    let revoked = bed
        .admin(
            Method::POST,
            &format!("/admin/leases/{lease}/revoke"),
            &json!({}),
        )
        .await;
    assert_eq!(revoked.status, 200, "{revoked:?}");
    gate.add_permits(10);
    for answer in join_all(waiting).await {
        let answer = answer.unwrap();
        assert!(answer.text.contains("lease_revoked"), "{answer:?}");
        assert!(!answer.text.contains("done"), "{answer:?}");
    }
    // Only bob's call.
    assert_eq!(bed.upstream("jira").seen().len(), 1);
    assert_eq!(bed.broker.asked_about("alice").len(), 1);
    // Each of the two allowed calls has a record that takes it back.
    let decisions = bed.decisions().await;
    let stopped = decisions
        .iter()
        .filter(|r| r["decision"] == "deny" && r["reason"] == "lease_revoked");
    assert!(stopped.count() >= 2, "{decisions:?}");
    Arc::into_inner(bed).unwrap().finish().await;
}

/// The upstream refuses a token: the agent gets the answer of a refused shared secret, the call
/// went out once, the token is not used again, and the next call says when to come back. Another
/// user and another list of agents are not affected.
#[tokio::test]
async fn a_token_the_upstream_refuses_is_not_sent_again() {
    let bed = Bed::new().await;
    let run = bed.run("alice", &["planner"]).await;
    let through_coder = bed.run("alice", &["planner", "coder"]).await;
    let bob = bed.run("bob", &["planner"]).await;
    let broker = bed.broker.clone();
    bed.upstream("jira").script(move |seen| {
        let made = broker.made.lock().unwrap();
        let made_for = &made[seen.token.as_deref().unwrap()];
        (made_for.user == "alice" && made_for.agents.len() == 1).then(|| {
            let challenge = [("www-authenticate", "Bearer error=\"invalid_token\"")];
            (
                axum::http::StatusCode::UNAUTHORIZED,
                challenge,
                "marker-body",
            )
                .into_response()
        })
    });
    let answer = bed.call(&run, "jira").await;
    assert_eq!(
        answer.failure(),
        (502, -32005, "upstream_auth_refused".to_owned(), None)
    );
    assert!(!answer.headers.contains_key("www-authenticate"));
    assert!(!answer.text.contains("marker-body"));
    assert_eq!(bed.upstream("jira").seen().len(), 1);

    let (status, code, reason, retry_after) = bed.call(&run, "jira").await.failure();
    assert_eq!((status, code, reason.as_str()), (503, -32006, UNAVAILABLE));
    assert!(matches!(retry_after, Some(1..=10)), "{retry_after:?}");
    assert_eq!(bed.upstream("jira").seen().len(), 1);
    assert_eq!(bed.broker.count(), 1);
    assert_eq!(bed.counted("jira", "from_memory_refusal"), 1);

    for other in [&through_coder, &bob] {
        assert_eq!(bed.call(other, "jira").await.status, 200);
    }
    bed.finish().await;
}

/// An answer that carries a token of its user is withheld: the one a call was sent with, one
/// that is no longer sent, and one of another agent of the user. In a body, a header and an
/// event of a stream.
#[tokio::test]
async fn an_answer_with_any_token_of_the_user_is_withheld() {
    let bed = Bed::new().await;
    let planner = bed.run("alice", &["planner"]).await;
    let coder = bed.run("alice", &["planner", "coder"]).await;
    // One that the upstream refused, so it is searched for and not sent.
    let refused = bed.upstream("wiki");
    refused.script(|_| Some(axum::http::StatusCode::UNAUTHORIZED.into_response()));
    bed.call(&planner, "wiki").await;
    let old = bed.broker.token_of("alice", &["planner"], scope("wiki"));
    // One that is in use.
    assert_eq!(bed.call(&planner, "jira").await.status, 200);
    let live = bed.broker.token_of("alice", &["planner"], scope("jira"));

    for (name, token) in [("wiki", old), ("jira", live)] {
        for place in ["body", "header", "event", "own"] {
            let token = token.clone();
            bed.upstream(name).script(move |seen| {
                let sent = seen.token.clone().unwrap();
                assert_ne!(sent, token);
                let id = &seen.body["id"];
                Some(match place {
                    "body" => result(id, &format!("before {token} after")),
                    "header" => {
                        let mut answer = result(id, "done");
                        let value = token.parse().unwrap();
                        answer.headers_mut().insert("mcp-session-id", value);
                        answer
                    }
                    "own" => result(id, &sent),
                    _ => {
                        let text = json!({"jsonrpc": "2.0", "id": id,
                                          "result": {"content": [{"type": "text", "text": token}]}});
                        events(Body::from(format!("data: {text}\n\n")))
                    }
                })
            });
            let answer = bed.call(&coder, name).await;
            assert!(
                answer.text.contains("upstream_invalid_response"),
                "{name} {place}: {}",
                answer.status
            );
        }
    }
    let metrics = bed.state.metrics.render();
    assert!(
        metrics.contains("attenuo_proxy_upstream_credential_echoes_total 8\n"),
        "{metrics}"
    );
    bed.finish().await;
}

/// A stream of server-sent events.
fn events(body: Body) -> Response {
    let mut answer = body.into_response();
    let kind = "text/event-stream".parse().unwrap();
    answer.headers_mut().insert("content-type", kind);
    answer
}

/// A listen stream ends when the token it was opened with does: with no error event, no record,
/// and a metric that says why.
#[tokio::test]
async fn a_listen_stream_ends_with_its_token() {
    let bed = Bed::new().await;
    let run = bed.run("alice", &["planner"]).await;
    let life = Says::Token {
        expires_in: Some(40),
    };
    bed.broker.says("alice", life);
    bed.upstream("jira").script(|seen| {
        (seen.method == Method::GET).then(|| {
            events(Body::from_stream(futures_util::stream::pending::<
                Result<Vec<u8>, std::io::Error>,
            >()))
        })
    });
    let stream = bed.request(&run, "jira", Method::GET).send().await.unwrap();
    assert_eq!(stream.status(), 200);
    assert_eq!(bed.upstream("jira").seen().len(), 1);
    bed.clock.advance(Duration::from_secs(41));
    let ended = tokio::time::timeout(PATIENCE, bed.read(stream)).await;
    let ended = ended.expect("the stream ends with its token");
    assert_eq!(ended.text, "", "an event at the end");
    let metrics = bed.state.metrics.render();
    let cause = "proxy_streams_ended_total{cause=\"upstream_credential_expired\"} 1\n";
    assert!(metrics.contains(cause), "{metrics}");
    let records = bed.records().await;
    assert!(
        !records.iter().any(|r| r["tool"] == "stream.end"),
        "{records:?}"
    );
    // The statement for the next token is dated by the server's clock.
    let other = bed.run("bob", &["planner"]).await;
    bed.clock.advance(Duration::from_secs(60));
    assert_eq!(bed.call(&other, "jira").await.status, 200);
    bed.finish().await;
}

/// Each failure of the broker as the agent sees it (ADR-0046 section 5), and that a second call
/// is answered from memory. What the broker wrote is in the log, and never in an answer.
#[tokio::test]
async fn each_failure_of_the_broker_has_its_code_and_none_of_its_text() {
    let bed = Bed::new().await;
    let error = |code: &str| {
        json!({"error": code, "error_description": format!("marker-{code} for the log")})
            .to_string()
    };
    let token = |change: Value| {
        let mut answer = json!({"access_token": "a".repeat(40), "token_type": "Bearer",
                                "expires_in": 300, "marker-answer": "marker-answer"});
        for (name, value) in change.as_object().unwrap() {
            answer[name] = value.clone();
        }
        answer.to_string()
    };
    let refused = (502, -32005, REFUSED);
    let unusable = (502, -32005, UNAVAILABLE);
    let busy = (503, -32006, UNAVAILABLE);
    let quoting = |what: &str| {
        json!({"error": "invalid_grant", "error_description": format!("marker-quote {what}")})
            .to_string()
    };
    let cases = [
        (400, None, error("invalid_grant"), refused, "user_refused"),
        (403, None, error("access_denied"), refused, "user_refused"),
        (400, None, quoting("ASSERTION"), refused, "user_refused"),
        (400, None, quoting("SECRET"), refused, "user_refused"),
        (401, None, error("invalid_client"), unusable, "unusable"),
        (
            401,
            None,
            error("unauthorized_client"),
            unusable,
            "unusable",
        ),
        (400, None, error("invalid_scope"), unusable, "unusable"),
        (
            302,
            None,
            "marker-redirect".to_owned(),
            unusable,
            "unusable",
        ),
        (
            200,
            None,
            token(json!({"token_type": "DPoP"})),
            unusable,
            "unusable",
        ),
        (
            200,
            None,
            token(json!({"expires_in": 29})),
            unusable,
            "unusable",
        ),
        (
            200,
            None,
            token(json!({"access_token": "marker with a space"})),
            unusable,
            "unusable",
        ),
        (200, None, "marker-no-json".to_owned(), unusable, "unusable"),
        (500, None, error("server_error"), busy, "busy"),
        (
            503,
            Some("20"),
            error("temporarily_unavailable"),
            busy,
            "busy",
        ),
        (429, Some("7"), "marker-slow-down".to_owned(), busy, "busy"),
    ];
    let mut outcomes: HashMap<&str, u64> = HashMap::new();
    for (i, (status, retry_after, body, expected, outcome)) in cases.into_iter().enumerate() {
        let user = format!("user-{i}");
        bed.broker
            .says(&user, Says::Raw(status, retry_after, body.clone()));
        let run = bed.run(&user, &["planner"]).await;
        let mut waits = Vec::new();
        for _ in 0..2 {
            let answer = bed.call(&run, "jira").await;
            let (status, code, reason, wait) = answer.failure();
            assert_eq!(
                (status, code, reason.as_str()),
                expected,
                "{body}: {answer:?}"
            );
            assert_eq!(wait.is_some(), status == 503, "{body}: {answer:?}");
            assert!(!format!("{answer:?}").contains("marker"), "{answer:?}");
            assert!(!answer.headers.contains_key("www-authenticate"));
            assert!(answer.headers.contains_key("x-attenuo-decision-id"));
            waits.extend(wait);
        }
        if retry_after == Some("20") {
            assert!(waits.iter().all(|w| (18..=20).contains(w)), "{waits:?}");
        }
        assert_eq!(bed.broker.asked_about(&user).len(), 1, "{body}");
        *outcomes.entry(outcome).or_default() += 1;
    }
    // The broker answered each time, so it is not paused for a user it serves.
    let run = bed.run("alice", &["planner"]).await;
    assert_eq!(bed.call(&run, "jira").await.status, 200);
    assert_eq!(bed.upstream("jira").seen().len(), 1);

    for (outcome, n) in outcomes {
        assert_eq!(bed.counted("jira", outcome), n, "{outcome}");
    }
    assert_eq!(bed.counted("jira", "from_memory_refusal"), 15);
    // The operator can read why, once for each kind.
    for (level, marker) in [
        ("WARN", "marker-invalid_grant"),
        ("ERROR", "marker-invalid_client"),
    ] {
        assert_eq!(log_lines(&[level, "corp", marker]).len(), 1, "{marker}");
    }
    let records = serde_json::to_string(&bed.records().await).unwrap();
    assert!(!records.contains("marker"), "{records}");
    bed.finish().await;
}

/// A broker that is not there: `503`, and the next user is not made to wait for it. The other
/// broker and the shared credential go on.
#[tokio::test]
async fn a_broker_that_is_not_there_stops_only_its_own_upstreams() {
    let nobody = refused_addr();
    let bed = Bed::with(|c| c.corp_url = Some(nobody.url("/token"))).await;
    let alice = bed.run("alice", &["planner"]).await;
    let bob = bed.run("bob", &["planner"]).await;
    for (run, name) in [(&alice, "jira"), (&bob, "wiki")] {
        let (status, code, reason, wait) = bed.call(run, name).await.failure();
        assert_eq!((status, code, reason.as_str()), (503, -32006, UNAVAILABLE));
        assert!(wait.is_some());
    }
    assert_eq!(bed.counted("jira", "no_answer"), 1);
    assert_eq!(bed.counted("wiki", "broker_paused"), 1);
    assert_eq!(bed.call(&alice, "crm").await.status, 200);
    assert_eq!(bed.call(&alice, "ops").await.status, 200);
    bed.finish().await;
}

/// The broker of the tests, which knows attenuo by its published keys, takes a statement and
/// neither an agent's token nor an approval token, though the same key signed them.
#[tokio::test]
async fn no_other_token_of_attenuo_passes_for_a_statement() {
    let bed = Bed::new().await;
    let run = bed.run("alice", &["planner", "coder"]).await;
    let pem = std::fs::read_to_string(bed.dir.path().join("issuer.pem")).unwrap();
    let issuer = Issuer::from_pem(
        IssuerConfig {
            issuer: "https://attenuo.test".into(),
            audience: AUDIENCE.into(),
            max_depth: 4,
            default_ttl: time::Duration::minutes(1),
        },
        &pem,
    )
    .unwrap();
    let now = bed.clock.now_utc();
    let approval = issuer
        .issue_approval(&ApprovalGrant {
            approval_id: &uuid::Uuid::new_v4().to_string(),
            approver: "alice",
            by: "user",
            chain_id: "lease-0",
            lease: "lease-1",
            call_hash: &"ab".repeat(32),
            granted_at: now,
            expires_at: now + time::Duration::seconds(60),
            jkt: None,
            x5t_s256: None,
        })
        .unwrap();
    for token in [&run.token, &approval] {
        for realm in ["corp", "second"] {
            let wrong = bed.broker.check(realm, token).await;
            // The key is one of the published ones, and still.
            assert!(
                !wrong.iter().any(|w| w == "kid" || w == "signature"),
                "{wrong:?}"
            );
            for rule in ["typ", "aud"] {
                assert!(wrong.iter().any(|w| w == rule), "{wrong:?}");
            }
        }
    }
    // A statement for one broker is none for the other.
    assert_eq!(bed.call(&run, "jira").await.status, 200);
    let statement = bed.broker.statements.lock().unwrap()[0].clone();
    assert_eq!(bed.broker.check("corp", &statement).await, [""; 0]);
    assert_eq!(bed.broker.check("second", &statement).await, ["aud"]);
    bed.finish().await;
}

/// After a keys reload the next statement is signed by the new key, and tokens in memory stay
/// good.
#[tokio::test]
async fn a_keys_reload_counts_from_the_next_statement() {
    let bed = Bed::new().await;
    let key = bed.dir.path().join("issuer.pem");
    let run = bed.run("alice", &["planner"]).await;
    assert_eq!(bed.call(&run, "jira").await.status, 200);
    let first = bed.broker.asked_about("alice")[0].kid.clone();
    assert_eq!(first, bed.state.startup_kid);

    // The old key goes away for good, so nothing it signs would verify.
    write_secret(&key, &issuer_pem());
    let body = json!({"allow_drop_current": true, "allow_drop_audit_key": true});
    let reloaded = bed.admin(Method::POST, "/admin/keys/reload", &body).await;
    assert_eq!(reloaded.status, 200, "{reloaded:?}");
    let run = bed.run("bob", &["planner"]).await;
    assert_eq!(bed.call(&run, "jira").await.status, 200);
    let second = bed.broker.asked_about("bob")[0].kid.clone();
    assert_ne!(first, second);
    // Alice's token does not depend on the key.
    let run = bed.run("alice", &["planner"]).await;
    assert_eq!(bed.call(&run, "jira").await.status, 200);
    assert_eq!(bed.broker.asked_about("alice").len(), 1);
    bed.finish().await;
}

/// `user_key_claim = "oid"`: the statement names the user by the `oid` of the ID token and by
/// nothing else, and a run without one is refused rather than named by its `sub`.
#[tokio::test]
async fn a_user_known_by_oid_is_never_named_by_sub() {
    let bed = Bed::with(|c| {
        c.idp = "attribute_claims = [\"oid\"]\nuser_key_claim = \"oid\"\n".to_owned();
    })
    .await;
    let idp = "https://idp.test";
    let run = bed
        .run_at(idp, "marker-sub", &["planner"], json!({"oid": "oid-1"}))
        .await;
    let answer = bed.call_as(&run, "jira", "oid-1").await;
    assert_eq!(answer.status, 200, "{answer:?}");
    let asked = bed.broker.asked_about("oid-1");
    assert_eq!(asked.len(), 1);
    assert!(asked[0].claims.get("sub_id").is_none());
    assert!(!asked[0].claims.to_string().contains("marker-sub"));

    let run = bed.run("oid-1", &["planner"]).await;
    let (status, code, reason, _) = bed.call(&run, "jira").await.failure();
    assert_eq!(
        (status, code, reason.as_str()),
        (403, -32003, "upstream_user_not_eligible")
    );
    assert_eq!(bed.broker.count(), 1);
    bed.finish().await;
}

/// A call whose token cannot be had was allowed: it is charged, and it uses up its approval, as
/// one to an upstream that is down (ADR-0046 section 4).
#[tokio::test]
async fn a_call_without_a_token_costs_its_charge_and_its_approval() {
    let bed = Bed::with(|c| {
        c.crm = Some("{ server = \"crm\", tool = \"*\", limits = { calls = 2 } }".to_owned());
    })
    .await;
    let run = bed.run("alice", &["planner"]).await;
    let no = json!({"error": "access_denied"}).to_string();
    bed.broker.says("alice", Says::Raw(400, None, no));
    for _ in 0..2 {
        assert_eq!(bed.call(&run, "crm").await.failure().2, REFUSED);
    }
    let answer = bed.call(&run, "crm").await;
    assert_eq!(answer.json()["error"]["data"]["reason"], "budget_exhausted");

    let run = bed.run("alice", &["planner"]).await;
    let call = call_of(&run, "crm", "delete_all");
    let asks = |answer: Answer| {
        let error = &answer.json()["error"];
        assert_eq!(error["code"], -32008, "{answer:?}");
        error["data"]["approval_id"].as_str().unwrap().to_owned()
    };
    let approval = asks(bed.post(&run, "crm", &call).await);
    let granted = bed
        .admin(
            Method::POST,
            &format!("/admin/approvals/{approval}"),
            &json!({"decision": "grant"}),
        )
        .await;
    assert_eq!(granted.status, 200, "{granted:?}");
    assert_eq!(bed.post(&run, "crm", &call).await.failure().2, REFUSED);
    assert_ne!(asks(bed.post(&run, "crm", &call).await), approval);
    assert!(bed.upstream("crm").seen().is_empty());
    bed.finish().await;
}

/// The issuer key in Vault signs the statement too. When Vault gives no signature the call gets
/// `signer_unavailable` with a time, the broker is not asked, and the broker is not blamed.
#[tokio::test]
async fn with_the_key_in_vault_a_call_waits_for_its_signature_or_says_when_to_come_back() {
    let vault = FakeVault::start("transit", "attenuo-issuer");
    let secret = tempfile::tempdir().unwrap();
    let token = secret.path().join("vault-token");
    write_secret(&token, &vault.token());
    let kid = Issuer::public_key_id(vault.public_key(1));
    let bed = Bed::with(|c| {
        c.issuer = Some(format!(
            "[issuer.vault]\naddress = {:?}\nkey = \"attenuo-issuer\"\ntoken_path = {token:?}\n\
             key_version = 1\nexpected_kids = [{kid:?}]\ntimeout_ms = 1000\nmax_attempts = 1\n",
            vault.address()
        ));
    })
    .await;
    let mut runs = Vec::new();
    for user in ["alice", "bob"] {
        runs.push(bed.run(user, &["planner"]).await);
    }
    assert_eq!(bed.call(&runs[0], "jira").await.status, 200);
    assert_eq!(bed.broker.asked_about("alice")[0].kid, kid);

    // Vault says that it is asked too often.
    vault.set_mode(Mode::FailOnly(fake_vault::Asks::Tokens, 429));
    let unavailable = |answer: Answer| {
        let (status, code, reason, wait) = answer.failure();
        assert_eq!(
            (status, code, reason.as_str()),
            (503, -32006, "signer_unavailable")
        );
        assert!(matches!(wait, Some(1..=10)), "{wait:?}");
    };
    unavailable(bed.call(&runs[1], "jira").await);
    // And then it is gone. The key that rests is not the only one that gets an answer.
    vault.set_mode(Mode::Down);
    unavailable(bed.call(&runs[1], "crm").await);
    unavailable(bed.call(&runs[1], "jira").await);
    assert_eq!(bed.broker.asked_about("bob").len(), 0);
    assert_eq!(bed.counted("jira", "signer_unavailable"), 1);
    assert_eq!(bed.counted("crm", "signer_unavailable"), 1);
    // The token in memory needs no signature.
    vault.set_mode(Mode::Normal);
    assert_eq!(bed.call(&runs[0], "jira").await.status, 200);
    assert_eq!(bed.upstream("jira").seen().len(), 2);
    bed.finish().await;
}
