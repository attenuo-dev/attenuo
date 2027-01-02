//! ADR-0046 section 8, through real sockets: what an agent gets when its user has to sign in for
//! an upstream first. The source is in memory (`user_source::sign_in`).

mod user_source;

use std::collections::BTreeSet;
use std::sync::Mutex;

use attenuo_core::{Decision, DecisionRecord, DelegationChain, ToolCall};
use attenuo_proxy::session::session_tag;
use attenuo_proxy::testing::StaticAuthorizer;
use attenuo_proxy::{
    ApprovalTicket, AuthDecision, AuthError, Authenticated, Authorizer, RequestAuth,
    CODE_URL_ELICITATION_REQUIRED,
};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use reqwest::Method;
use serde_json::{json, Value};
use time::OffsetDateTime;
use user_source::sign_in::{
    call, initialize, opens_urls, page_of, people, Answer, Noticed, Site, ALICE_AGAIN,
    OTHER_SERVER, SERVER, TEXT,
};
use user_source::{json_answer, results, SESSION};

const REASON: &str = "upstream_sign_in_required";
const EVERYWHERE: [Noticed; 3] = [
    Noticed::First,
    Noticed::WithTheCredential,
    Noticed::ByTheUpstream,
];

type People = Site<StaticAuthorizer>;

async fn site(noticed: Noticed) -> People {
    let site = Site::new(noticed, people(), false).await;
    if noticed == Noticed::ByTheUpstream {
        refuse_everything(&site);
    }
    site
}

fn refuse_everything(site: &People) {
    let refuse = |_: &user_source::Seen| Some(StatusCode::UNAUTHORIZED.into_response());
    site.upstream.script(refuse);
}

/// Open the session [`SESSION`] for Alice, whose client has these capabilities, and end her
/// sign-in again.
async fn open_session(site: &People, capabilities: Value) {
    site.source.sign_in("alice");
    site.upstream.script(|_| None);
    let answer = site.post(None, &initialize(capabilities)).await;
    assert_eq!(answer.session.as_deref(), Some(SESSION), "{answer:?}");
    site.source.end_sign_in("alice");
}

fn denies(site: &People) -> Vec<DecisionRecord> {
    let mut records = site.authorizer.decisions();
    records.retain(|r| r.decision == Decision::Deny);
    records
}

/// `error` is the one for a client that opens URLs, with the link of Alice.
fn assert_opens_page(site: &People, error: &Value) {
    assert_eq!(error["code"], CODE_URL_ELICITATION_REQUIRED, "{error}");
    let data = &error["data"];
    let id = data["elicitations"][0]["elicitationId"].as_str().unwrap();
    assert_eq!(site.source.link_of(id).as_deref(), Some("alice"));
    let page = json!([{"mode": "url", "elicitationId": id, "url": page_of(id), "message": TEXT}]);
    assert_eq!(data["elicitations"], page);
    assert_eq!(
        (&data["code"], &data["reason"]),
        (&json!(REASON), &json!(REASON))
    );
    assert_eq!(data.get("url"), None);
}

/// `error` is the plain one, with the address of Alice's link in `data.url` and in the text.
fn assert_plain(site: &People, error: &Value) {
    assert_eq!(error["code"], -32005, "{error}");
    let data = &error["data"];
    let url = data["url"].as_str().unwrap();
    let id = url.split_once("?e=").unwrap().1;
    assert_eq!(url, page_of(id));
    assert_eq!(site.source.link_of(id).as_deref(), Some("alice"));
    let message = format!("attenuo: sign-in required: {TEXT} Open {url}");
    assert_eq!(error["message"], message);
    assert_eq!(
        (&data["code"], &data["reason"]),
        (&json!(REASON), &json!(REASON))
    );
    assert_eq!(data.get("elicitations"), None);
}

/// The first request of a user without a sign-in is `initialize`. Its answer has the page for a
/// client that opens URLs, and the address in the text for any other, whether the upstream may
/// ask for elicitation itself or not. Nothing is sent, and one record says why.
#[tokio::test]
async fn initialize_is_answered_as_its_client_can_show_it() {
    for allow_elicitation in [false, true] {
        for (capabilities, opens) in [
            (opens_urls(), true),
            (json!({"elicitation": {"url": {}}}), true),
            (json!({"elicitation": {}}), false),
            (json!({"elicitation": {"form": {}}}), false),
            (json!({"elicitation": {"url": null}}), false),
            (json!({"elicitation": {"url": true}}), false),
            (json!({"url": {}}), false),
            (json!({}), false),
        ] {
            let site = Site::new(Noticed::First, people(), allow_elicitation).await;
            let answer = site.post(None, &initialize(capabilities)).await;
            assert_eq!(answer.status, StatusCode::OK);
            assert_eq!(answer.session, None);
            assert_eq!(answer.body["id"], "init");
            if opens {
                assert_opens_page(&site, &answer.body["error"]);
            } else {
                assert_plain(&site, &answer.body["error"]);
            }
            let records = site.authorizer.decisions();
            assert_eq!(records.len(), 1, "{records:?}");
            assert_eq!(
                (records[0].reason.as_str(), records[0].tool.as_str()),
                (REASON, "http.POST")
            );
            let id = records[0].id.to_string();
            assert_eq!(answer.body["error"]["data"]["decision_id"], id);
            assert_eq!(answer.decision_ids, Some(id));
            assert!(site.upstream.seen().is_empty(), "something was sent");
        }
    }
}

/// An `initialize` in a batch says nothing of the client: it opens no session.
#[tokio::test]
async fn initialize_in_a_batch_says_nothing_of_the_client() {
    let site = site(Noticed::First).await;
    let answer = site.post(None, &json!([initialize(opens_urls())])).await;
    assert_plain(&site, &answer.body[0]["error"]);
}

/// What the client said at `initialize` holds for its session, wherever the missing sign-in is
/// noticed, and ends with the session. Another user's session with the same words is not read.
#[tokio::test]
async fn a_session_remembers_whether_its_client_opens_urls() {
    for noticed in EVERYWHERE {
        for (capabilities, opens) in [(opens_urls(), true), (json!({"elicitation": {}}), false)] {
            let site = site(noticed).await;
            open_session(&site, capabilities).await;
            if noticed == Noticed::ByTheUpstream {
                refuse_everything(&site);
            }
            let answer = site.post(Some(SESSION), &call(1, "read_it")).await;
            assert_eq!(answer.status, StatusCode::OK, "{noticed:?}: {answer:?}");
            assert_eq!(answer.session.as_deref(), Some(SESSION));
            assert_eq!(answer.body["id"], 1);
            if opens {
                assert_opens_page(&site, &answer.body["error"]);
            } else {
                assert_plain(&site, &answer.body["error"]);
            }
            // The same client without its session.
            let answer = site.post(None, &call(2, "read_it")).await;
            assert_plain(&site, &answer.body["error"]);
        }
    }
    // The same id again, for a client that opens no URLs.
    let site = site(Noticed::First).await;
    open_session(&site, opens_urls()).await;
    site.source.sign_in("alice");
    let ended = site.send(Method::DELETE, Some(SESSION), None).await;
    assert_eq!(ended.status, StatusCode::OK);
    open_session(&site, json!({})).await;
    let answer = site.post(Some(SESSION), &call(1, "read_it")).await;
    assert_plain(&site, &answer.body["error"]);
}

/// An upstream without session ids: only `initialize` itself can say that its client opens URLs.
#[tokio::test]
async fn without_a_session_the_address_is_in_the_text() {
    let site = site(Noticed::First).await;
    site.source.sign_in("alice");
    let no_session = |seen: &user_source::Seen| {
        let mut answer = results(&seen.body);
        answer.headers_mut().remove("mcp-session-id");
        Some(answer)
    };
    site.upstream.script(no_session);
    let answer = site.post(None, &initialize(opens_urls())).await;
    assert_eq!((answer.status, answer.session), (StatusCode::OK, None));
    site.source.end_sign_in("alice");
    let answer = site.post(None, &call(1, "read_it")).await;
    assert_plain(&site, &answer.body["error"]);
    let answer = site.post(None, &initialize(opens_urls())).await;
    assert_opens_page(&site, &answer.body["error"]);
}

/// A sign-in with no page to open: the plain error and no address, for every client.
#[tokio::test]
async fn without_a_page_the_answer_has_no_address() {
    let site = site(Noticed::First).await;
    site.source.without_page();
    let answer = site.post(None, &initialize(opens_urls())).await;
    let error = &answer.body["error"];
    assert_eq!(
        (answer.status, &error["code"]),
        (StatusCode::OK, &json!(-32005))
    );
    assert_eq!(
        error["message"],
        format!("attenuo: sign-in required: {TEXT}")
    );
    let data = error["data"].as_object().unwrap();
    // In any order: how a JSON object keeps its members depends on the features of the build.
    let members: BTreeSet<&str> = data.keys().map(String::as_str).collect();
    assert_eq!(members, BTreeSet::from(["code", "decision_id", "reason"]));
}

/// The four kinds of message of a batch: an allowed call, a denied one, a notification and a
/// request without a decision.
fn mixed_batch() -> Value {
    json!([
        call(1, "read_it"),
        call("two", "drop_it"),
        {"jsonrpc": "2.0", "method": "notifications/progress", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
    ])
}

/// The answers in a batch's answer, by the JSON of their id.
fn by_id(answer: &Answer) -> std::collections::BTreeMap<String, Value> {
    assert_eq!(answer.status, StatusCode::OK, "{answer:?}");
    let items = answer.body.as_array().unwrap();
    let each = items
        .iter()
        .map(|m| (m["id"].to_string(), m["error"].clone()));
    let map: std::collections::BTreeMap<_, _> = each.collect();
    assert_eq!(map.len(), items.len(), "an id twice: {items:?}");
    map
}

/// Noticed before the decision: every request of a batch gets the error with its own id, nothing
/// is decided, and one record stands for the batch.
#[tokio::test]
async fn a_batch_is_answered_before_anything_is_decided() {
    let site = site(Noticed::First).await;
    open_session(&site, opens_urls()).await;
    let (sent, before) = (
        site.upstream.seen().len(),
        site.authorizer.decisions().len(),
    );
    let answer = site.post(Some(SESSION), &mixed_batch()).await;
    let errors = by_id(&answer);
    assert_eq!(errors.keys().collect::<Vec<_>>(), ["\"two\"", "1", "3"]);
    let records = site.authorizer.decisions().split_off(before);
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(
        (records[0].reason.as_str(), records[0].decision_id),
        (REASON, None)
    );
    let id = records[0].id.to_string();
    for error in errors.values() {
        assert_opens_page(&site, error);
        assert_eq!(error["data"]["decision_id"], id);
    }
    assert_eq!(answer.decision_ids, Some(id));
    assert_eq!(site.upstream.seen().len(), sent);
    assert!(
        site.source.memory.asked().len() <= 1,
        "a credential was asked for"
    );

    // The ids are free: the same batch passes after the sign-in.
    site.source.sign_in("alice");
    let answer = site.post(Some(SESSION), &mixed_batch()).await;
    let after = by_id(&answer);
    assert_eq!((&after["1"], &after["3"]), (&Value::Null, &Value::Null));
    assert_eq!(after["\"two\""]["data"]["reason"], "capability_denied");
}

/// An answer the proxy has before the question stays: a malformed message, an id used twice.
#[tokio::test]
async fn an_answer_from_before_the_question_is_kept() {
    let site = site(Noticed::First).await;
    let batch = json!([
        {"id": 9, "method": "ping"},
        call(1, "read_it"),
        call(1, "read_it"),
        {"jsonrpc": "2.0", "method": "notifications/progress", "params": {}},
    ]);
    let answer = site.post(None, &batch).await;
    let items = answer.body.as_array().unwrap();
    let codes: Vec<&Value> = items.iter().map(|m| &m["error"]["data"]["code"]).collect();
    assert_eq!(codes, ["malformed_message", "invalid_request", REASON]);
    assert_plain(&site, &items[2]["error"]);
}

/// Noticed with the credential: the denied call keeps its denial, each request that was to be
/// sent gets the error, and each allowed call has a follow-up record that names its allow.
#[tokio::test]
async fn a_batch_that_was_decided_keeps_its_answers_and_records_each_stop() {
    let site = site(Noticed::WithTheCredential).await;
    open_session(&site, opens_urls()).await;
    let (sent, before) = (
        site.upstream.seen().len(),
        site.authorizer.decisions().len(),
    );
    let answer = site.post(Some(SESSION), &mixed_batch()).await;
    let errors = by_id(&answer);
    assert_eq!(errors["\"two\""]["code"], -32003);
    assert_eq!(errors["\"two\""]["data"]["reason"], "capability_denied");
    assert_opens_page(&site, &errors["1"]);
    assert_opens_page(&site, &errors["3"]);

    let records = site.authorizer.decisions().split_off(before);
    let [allow, deny, stop] = &records[..] else {
        panic!("{records:?}");
    };
    assert_eq!(
        (&allow.decision, allow.tool.as_str()),
        (&Decision::Allow, "read_it")
    );
    assert_eq!(
        (&stop.decision, stop.reason.as_str()),
        (&Decision::Deny, REASON)
    );
    assert_eq!(
        (stop.decision_id, stop.tool.as_str()),
        (Some(allow.id), "read_it")
    );
    // The answer names the record that stops the call. An undecided request has none.
    assert_eq!(errors["1"]["data"]["decision_id"], stop.id.to_string());
    assert_eq!(errors["3"]["data"].get("decision_id"), None);
    assert_eq!(
        answer.decision_ids,
        Some(format!("{},{}", stop.id, deny.id))
    );
    assert_eq!(site.upstream.seen().len(), sent, "something was sent");

    site.source.sign_in("alice");
    let answer = site.post(Some(SESSION), &mixed_batch()).await;
    assert_eq!(by_id(&answer)["1"], Value::Null, "{answer:?}");
}

/// Two allowed calls get a record each, and one of a single request is answered as an object.
#[tokio::test]
async fn each_allowed_call_has_its_own_follow_up_record() {
    let site = site(Noticed::WithTheCredential).await;
    for body in [
        call(1, "read_it"),
        json!([call(1, "read_it"), call(2, "read_that")]),
    ] {
        let before = site.authorizer.decisions().len();
        let answer = site.post(None, &body).await;
        let calls = body.as_array().map_or(1, Vec::len);
        let records = site.authorizer.decisions().split_off(before);
        assert_eq!(records.len(), 2 * calls);
        let (allows, stops) = records.split_at(calls);
        for (n, (allow, stop)) in allows.iter().zip(stops).enumerate() {
            assert_eq!(stop.decision_id, Some(allow.id));
            assert_eq!(stop.tool, allow.tool);
            let one = answer.body.get(n).unwrap_or(&answer.body);
            assert_eq!(one["error"]["data"]["decision_id"], stop.id.to_string());
        }
        assert_eq!(answer.body.is_array(), body.is_array());
    }
}

/// The upstream refuses the sign-in: the source answers for a request, a batch and a `GET`. The
/// calls were sent, once, so their allows stay without a follow-up record.
#[tokio::test]
async fn a_sign_in_the_upstream_refuses_leaves_no_follow_up_record() {
    let site = site(Noticed::ByTheUpstream).await;
    open_session(&site, opens_urls()).await;
    refuse_everything(&site);
    let (sent, before) = (
        site.upstream.seen().len(),
        site.authorizer.decisions().len(),
    );

    let single = site.post(Some(SESSION), &call(7, "read_it")).await;
    assert_eq!(
        (single.status, &single.body["id"]),
        (StatusCode::OK, &json!(7))
    );
    assert_opens_page(&site, &single.body["error"]);
    let allow = site.authorizer.decisions().split_off(before).remove(0);
    assert_eq!(single.decision_ids, Some(allow.id.to_string()));

    let batch = site.post(Some(SESSION), &mixed_batch()).await;
    let errors = by_id(&batch);
    assert_eq!(errors["\"two\""]["data"]["reason"], "capability_denied");
    assert_opens_page(&site, &errors["1"]);
    assert_opens_page(&site, &errors["3"]);
    assert_eq!(batch.decision_ids.unwrap().split(',').count(), 2);

    for method in [Method::GET, Method::DELETE] {
        let answer = site.send(method, Some(SESSION), None).await;
        assert_eq!(answer.status, StatusCode::FORBIDDEN, "{answer:?}");
        assert_plain(&site, &answer.body["error"]);
        assert_eq!(answer.decision_ids, None);
    }
    let records = site.authorizer.decisions().split_off(before);
    let kinds: Vec<_> = records.iter().map(|r| (&r.decision, &*r.reason)).collect();
    let allow = (&Decision::Allow, StaticAuthorizer::REASON_ALLOW);
    let deny = (&Decision::Deny, "capability_denied");
    assert_eq!(kinds, [allow, allow, deny]);
    assert_eq!(site.upstream.seen().len(), sent + 4, "each was sent once");
    assert_eq!(site.source.memory.refused_tokens().len(), 4);
}

/// A `407` that reaches the proxy as an answer is a refused credential like a `401`.
#[tokio::test]
async fn a_407_can_ask_for_a_sign_in_too() {
    let site = site(Noticed::ByTheUpstream).await;
    open_session(&site, opens_urls()).await;
    let refuse = |_: &user_source::Seen| {
        let status = StatusCode::PROXY_AUTHENTICATION_REQUIRED;
        Some(status.into_response())
    };
    site.upstream.script(refuse);
    let answer = site.post(Some(SESSION), &call(1, "read_it")).await;
    assert_opens_page(&site, &answer.body["error"]);
    let answer = site.send(Method::GET, Some(SESSION), None).await;
    assert_eq!(answer.status, StatusCode::FORBIDDEN);
    assert_plain(&site, &answer.body["error"]);
}

/// The id of a call that the upstream refused with a `401` stays awaited in its session, since
/// the call was sent and may still be answered there. A new id passes after the sign-in.
#[tokio::test]
async fn after_a_401_in_a_session_a_call_needs_a_new_id() {
    let site = site(Noticed::ByTheUpstream).await;
    open_session(&site, opens_urls()).await;
    refuse_everything(&site);
    let answer = site.post(Some(SESSION), &call(1, "read_it")).await;
    assert_opens_page(&site, &answer.body["error"]);
    site.source.sign_in("alice");
    site.upstream.script(|_| None);
    let answer = site.post(Some(SESSION), &call(1, "read_it")).await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{answer:?}");
    let answer = site.post(Some(SESSION), &call(2, "read_it")).await;
    assert_eq!(answer.body["result"], json!({}), "{answer:?}");
}

/// A source that has sign-ins and gives none for a `401`: the answer is that of any other.
#[tokio::test]
async fn a_refusal_that_no_sign_in_helps_is_answered_as_before() {
    let site = site(Noticed::First).await;
    site.source.sign_in("alice");
    refuse_everything(&site);
    let answer = site.post(None, &call(1, "read_it")).await;
    assert_eq!(answer.status, StatusCode::BAD_GATEWAY);
    assert_eq!(
        answer.body["error"]["data"]["reason"],
        "upstream_auth_refused"
    );
}

/// A `GET`, a `DELETE` and a `POST` of notifications have no request to answer: `403`, with the
/// plain error also for a client that opens URLs. The `DELETE` leaves the session open.
#[tokio::test]
async fn what_can_have_no_answer_gets_403() {
    let notification = json!({"jsonrpc": "2.0", "method": "notifications/progress", "params": {}});
    for noticed in [Noticed::First, Noticed::WithTheCredential] {
        let site = site(noticed).await;
        open_session(&site, opens_urls()).await;
        let sent = site.upstream.seen().len();
        for (method, body, tool) in [
            (Method::GET, None, "http.GET"),
            (Method::DELETE, None, "http.DELETE"),
            (Method::POST, Some(notification.clone()), "http.POST"),
            (Method::POST, Some(json!([notification])), "http.POST"),
        ] {
            site.next_window();
            let before = denies(&site).len();
            let answer = site.send(method, Some(SESSION), body.as_ref()).await;
            assert_eq!(answer.status, StatusCode::FORBIDDEN, "{answer:?}");
            assert_eq!(answer.body["id"], Value::Null);
            assert_plain(&site, &answer.body["error"]);
            let records = denies(&site).split_off(before);
            // Nothing was allowed, so with the credential there is nothing to take back.
            let expected = usize::from(noticed == Noticed::First);
            assert_eq!(records.len(), expected, "{noticed:?} {tool}");
            assert_eq!(
                answer.decision_ids,
                records.first().map(|r| r.id.to_string())
            );
            assert!(records.iter().all(|r| r.reason == REASON && r.tool == tool));
        }
        assert_eq!(site.upstream.seen().len(), sent, "something was sent");
        site.source.sign_in("alice");
        let answer = site.post(Some(SESSION), &call(1, "read_it")).await;
        assert_eq!(answer.body["result"], json!({}), "{answer:?}");
    }
}

/// A client can repeat a request that its user has to sign in for at no cost. The first one of a
/// run at an upstream in the record window is recorded, whatever its method, and the later ones
/// get the same answer with the id of that record. Another run has a record of its own, that of
/// another user and a second one of the same user, and so has the same run at another upstream.
#[tokio::test]
async fn the_records_of_the_question_are_bounded() {
    let site = site(Noticed::First).await;
    open_session(&site, opens_urls()).await;
    let mut ids = Vec::new();
    for _ in 0..2 {
        for n in 0..5 {
            let answer = site.post(Some(SESSION), &call(n, "read_it")).await;
            assert_eq!(answer.status, StatusCode::OK);
            assert_eq!(answer.body["id"], n);
            let error = &answer.body["error"];
            assert_opens_page(&site, error);
            assert_eq!(
                error["data"]["decision_id"].as_str(),
                answer.decision_ids.as_deref()
            );
            ids.extend(answer.decision_ids);
            let answer = site.send(Method::GET, Some(SESSION), None).await;
            assert_eq!(answer.status, StatusCode::FORBIDDEN);
            assert_plain(&site, &answer.body["error"]);
            ids.extend(answer.decision_ids);
        }
        site.next_window();
    }
    let records = denies(&site);
    let recorded: Vec<_> = records.iter().map(|r| r.id.to_string()).collect();
    assert_eq!(recorded.len(), 2, "{records:?}");
    assert_eq!(ids[..10], vec![recorded[0].clone(); 10]);
    assert_eq!(ids[10..], vec![recorded[1].clone(); 10]);
    assert!(records
        .iter()
        .all(|r| r.reason == REASON && r.tool == "http.POST"));

    let first = site.post(None, &call(1, "read_it")).await.decision_ids;
    let body = call(1, "read_it");
    let bob = site.send_as("bob", Method::POST, None, Some(&body)).await;
    let again = site.send_as(ALICE_AGAIN, Method::POST, None, Some(&body));
    let again = again.await;
    let elsewhere = site.send_to(OTHER_SERVER, "alice", Method::POST, None, Some(&body));
    let elsewhere = elsewhere.await;
    let records = denies(&site).split_off(2);
    let recorded: Vec<_> = records.iter().map(|r| Some(r.id.to_string())).collect();
    let told = [first.clone(), bob.decision_ids, again.decision_ids];
    assert_eq!(recorded[..3], told);
    assert_eq!(recorded[3..], [elsewhere.decision_ids]);
    let servers: Vec<_> = records.iter().map(|r| r.server.as_str()).collect();
    assert_eq!(servers, [SERVER, SERVER, SERVER, OTHER_SERVER]);
    // Another client of the same run is told no new id, and a later one is not recorded either.
    assert_eq!(
        site.post(None, &initialize(opens_urls()))
            .await
            .decision_ids,
        first
    );
    assert_eq!(denies(&site).len(), 6);
}

/// A record that cannot be written opens no window, and the request is refused all the same,
/// with no id.
#[tokio::test]
async fn a_record_of_the_question_that_is_not_written_opens_no_window() {
    let site = site(Noticed::First).await;
    site.authorizer.fail_rejections(true);
    for n in 0..2 {
        let answer = site.post(None, &initialize(opens_urls())).await;
        assert_eq!(
            (answer.status, answer.decision_ids.as_ref()),
            (StatusCode::OK, None)
        );
        assert_opens_page(&site, &answer.body["error"]);
        assert_eq!(answer.body["error"]["data"].get("decision_id"), None);
        assert_eq!(site.authorizer.rejection_attempts(), n + 1);
    }
    let notification = json!({"jsonrpc": "2.0", "method": "notifications/progress", "params": {}});
    let answer = site.post(None, &notification).await;
    assert_eq!(
        (answer.status, answer.decision_ids),
        (StatusCode::FORBIDDEN, None)
    );
    assert!(site.upstream.seen().is_empty(), "something was sent");
    site.authorizer.fail_rejections(false);
    let answer = site.post(None, &initialize(opens_urls())).await;
    let records = denies(&site);
    assert_eq!(records.len(), 1);
    assert_eq!(answer.decision_ids, Some(records[0].id.to_string()));
}

/// People whose calls cost one of `calls`, and `read_gated` also one of `approvals`.
struct Metered {
    people: StaticAuthorizer,
    calls: Mutex<usize>,
    approvals: Mutex<usize>,
}

#[async_trait::async_trait]
impl Authorizer for Metered {
    async fn authenticate(
        &self,
        bearer: &str,
        now: OffsetDateTime,
    ) -> Result<DelegationChain, AuthError> {
        self.people.authenticate(bearer, now).await
    }
    async fn check_active(
        &self,
        chain: &DelegationChain,
        now: OffsetDateTime,
    ) -> Result<(), AuthError> {
        self.people.check_active(chain, now).await
    }
    fn knows_tool(&self, _server: &str, _tool: &str) -> bool {
        true
    }
    async fn authorize(
        &self,
        chain: &DelegationChain,
        call: &ToolCall,
        now: OffsetDateTime,
    ) -> AuthDecision {
        let decision = self.people.authorize(chain, call, now).await;
        let (mut calls, mut approvals) =
            (self.calls.lock().unwrap(), self.approvals.lock().unwrap());
        if call.tool == "read_gated" {
            if *approvals == 0 {
                let ticket = ApprovalTicket {
                    approval_id: decision.decision_id,
                    expires_at: now + time::Duration::minutes(2),
                };
                return AuthDecision::deny("approval_required", decision.decision_id)
                    .with_approval(Some(ticket));
            }
            *approvals -= 1;
        }
        *calls -= 1;
        decision
    }
    async fn record_rejection(
        &self,
        chain: &DelegationChain,
        call: &ToolCall,
        reason: &str,
        now: OffsetDateTime,
    ) -> uuid::Uuid {
        let people = &self.people;
        people.record_rejection(chain, call, reason, now).await
    }
}

/// An authorizer that does not write the follow-up records itself has a `deny` record of each
/// stopped call all the same, and the answer names it.
#[tokio::test]
async fn an_authorizer_without_follow_up_records_has_a_deny_of_each_call() {
    let metered = Metered {
        people: people(),
        calls: Mutex::new(5),
        approvals: Mutex::new(0),
    };
    let site = Site::new(Noticed::WithTheCredential, metered, false).await;
    let batch = json!([call(1, "read_it"), call(2, "read_that")]);
    let answer = site.post(None, &batch).await;
    let mut records = site.authorizer.people.decisions();
    let denies = records.split_off(2);
    assert!(records.iter().all(|r| r.decision == Decision::Allow));
    assert_eq!(denies.len(), 2, "{denies:?}");
    for ((deny, tool), error) in denies
        .iter()
        .zip(["read_it", "read_that"])
        .zip(answer.body.as_array().unwrap())
    {
        assert_eq!(
            (&deny.decision, &*deny.reason, &*deny.tool),
            (&Decision::Deny, REASON, tool)
        );
        let named = &error["error"]["data"]["decision_id"];
        assert_eq!(named, &json!(deny.id.to_string()));
    }
}

/// An approved call of a user who has not signed in costs nothing: the approval is still there,
/// and the same call passes once after the sign-in.
#[tokio::test]
async fn an_approved_call_keeps_its_approval_until_the_user_has_signed_in() {
    let metered = Metered {
        people: people(),
        calls: Mutex::new(5),
        approvals: Mutex::new(1),
    };
    let site = Site::new(Noticed::First, metered, false).await;
    let left = || {
        let a = &site.authorizer;
        (*a.calls.lock().unwrap(), *a.approvals.lock().unwrap())
    };
    let gated = call(1, "read_gated");
    for _ in 0..3 {
        let answer = site.post(None, &gated).await;
        assert_eq!(answer.body["error"]["data"]["reason"], REASON);
        assert_eq!(left(), (5, 1), "something was counted");
    }
    site.source.sign_in("alice");
    assert_eq!(site.post(None, &gated).await.body["result"], json!({}));
    assert_eq!(left(), (4, 0));
    let again = site.post(None, &gated).await;
    assert_eq!(again.body["error"]["data"]["reason"], "approval_required");
}

/// A token whose lease is gone gets the answer of its lease and no link, also when it was
/// revoked while the source looked.
#[tokio::test]
async fn a_revoked_run_gets_no_link() {
    for during in [false, true] {
        let site = site(Noticed::First).await;
        site.source.hold(during);
        let ping = json!({"jsonrpc": "2.0", "id": 1, "method": "ping"});
        let revoke = async {
            if during {
                site.source.asked(1).await;
                site.authorizer.revoke("alice");
                site.source.hold(false);
            }
        };
        if !during {
            site.authorizer.revoke("alice");
        }
        let (answer, ()) = tokio::join!(site.post(None, &ping), revoke);
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{answer:?}");
        assert_eq!(answer.body["error"]["data"]["reason"], "lease_revoked");
        let reasons: Vec<_> = denies(&site).into_iter().map(|r| r.reason).collect();
        assert_eq!(reasons, ["lease_revoked"]);
    }
}

/// Of a `GET` and a `DELETE` too, wherever the source asks for the sign-in: the lease ended
/// before the source looked, while it looked, or while its credential was awaited. The answer
/// and the one record are those of the lease.
#[tokio::test]
async fn a_revoked_run_gets_no_link_for_a_get_or_a_delete() {
    for (noticed, while_looking) in [
        (Noticed::First, true),
        (Noticed::Both, true),
        (Noticed::WithTheCredential, false),
    ] {
        for (method, tool) in [(Method::GET, "http.GET"), (Method::DELETE, "http.DELETE")] {
            let site = site(noticed).await;
            open_session(&site, opens_urls()).await;
            let (sent, before) = (site.upstream.seen().len(), denies(&site).len());
            // The first of each was for the `initialize`.
            let source = &site.source;
            let revoke = async {
                if while_looking {
                    source.asked(2).await;
                } else {
                    source.credential_asked(2).await;
                }
                site.authorizer.revoke("alice");
                source.hold(false);
                source.hold_credential(false);
            };
            source.hold(while_looking);
            source.hold_credential(!while_looking);
            let request = site.send(method, Some(SESSION), None);
            let (answer, ()) = tokio::join!(request, revoke);
            let what = format!("{noticed:?} {tool}: {answer:?}");
            assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{what}");
            let data = &answer.body["error"]["data"];
            assert_eq!(data["reason"], "lease_revoked", "{what}");
            let records = denies(&site).split_off(before);
            assert_eq!(records.len(), 1, "{what} {records:?}");
            assert_eq!(
                (&*records[0].reason, &*records[0].tool),
                ("lease_revoked", tool)
            );
            assert_eq!(data["decision_id"], records[0].id.to_string());
            assert_eq!(site.upstream.seen().len(), sent, "something was sent");
        }
    }
}

/// A run revoked while a credential is awaited, when the source then asks for a sign-in: every
/// answer and every record is that of the lease, as with a credential at hand.
#[tokio::test]
async fn a_run_revoked_while_the_credential_is_awaited_gets_no_link() {
    let list = json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"});
    let note = json!({"jsonrpc": "2.0", "method": "notifications/progress", "params": {}});
    for (body, status, stopped) in [
        (call(1, "read_it"), StatusCode::OK, 1),
        (mixed_batch(), StatusCode::OK, 1),
        (list, StatusCode::UNAUTHORIZED, 0),
        (note, StatusCode::UNAUTHORIZED, 0),
    ] {
        let site = site(Noticed::WithTheCredential).await;
        site.source.hold_credential(true);
        let revoke = async {
            site.source.credential_asked(1).await;
            site.authorizer.revoke("alice");
            site.source.hold_credential(false);
        };
        let (answer, ()) = tokio::join!(site.post(None, &body), revoke);
        assert_eq!(answer.status, status, "{answer:?}");
        let whole = std::slice::from_ref(&answer.body);
        let answers = answer.body.as_array().map_or(whole, Vec::as_slice);
        let reasons: Vec<_> = answers
            .iter()
            .filter(|m| m["id"] != "two")
            .map(|m| &m["error"]["data"]["reason"])
            .collect();
        assert!(!reasons.is_empty());
        assert!(reasons.iter().all(|r| *r == "lease_revoked"), "{answer:?}");
        let mut records = denies(&site);
        records.retain(|r| r.reason != "capability_denied");
        assert!(!records.is_empty());
        assert!(
            records.iter().all(|r| r.reason == "lease_revoked"),
            "{records:?}"
        );
        // An allowed call has its follow-up record, which names the allow.
        let follow_ups = records.iter().filter(|r| r.decision_id.is_some());
        assert_eq!(follow_ups.count(), stopped, "{records:?}");
        assert!(site.source.link_ids().is_empty() || !answer.body.to_string().contains("?e="));
        assert!(site.upstream.seen().is_empty(), "something was sent");
    }
}

/// A run revoked while the source looks sends nothing, also when its lease was checked before
/// the question, as it is for a batch that uses an id twice.
#[tokio::test]
async fn a_lease_revoked_during_the_question_stops_the_request() {
    let site = site(Noticed::First).await;
    site.source.sign_in("alice");
    // The credential is at hand, so nothing else waits.
    let ping = |id: u64| json!({"jsonrpc": "2.0", "id": id, "method": "ping"});
    assert_eq!(site.post(None, &ping(1)).await.status, StatusCode::OK);
    site.source.hold(true);
    let revoke = async {
        site.source.asked(2).await;
        site.authorizer.revoke("alice");
        site.source.hold(false);
    };
    let batch = json!([ping(1), ping(1)]);
    let (answer, ()) = tokio::join!(site.post(None, &batch), revoke);
    assert_eq!(
        answer.body[1]["error"]["data"]["reason"], "lease_revoked",
        "{answer:?}"
    );
    assert_eq!(site.upstream.seen().len(), 1, "sent after the revocation");
}

/// What the proxy refuses before the question stays as it is, and the source is not asked: an
/// unknown session, a body that is no JSON-RPC, a single id that cannot be used.
#[tokio::test]
async fn a_request_refused_before_the_question_is_not_asked_about() {
    let site = site(Noticed::First).await;
    let answer = site.post(Some("never-assigned"), &call(1, "read_it")).await;
    assert_eq!(answer.status, StatusCode::NOT_FOUND);
    let answer = site.post(None, &json!({"id": 1, "method": "ping"})).await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    let long = "i".repeat(100_000);
    let answer = site.post(None, &call(long, "read_it")).await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    // A batch of which nothing is left to decide.
    let malformed = json!([{"id": 1, "method": "ping"}, {"id": 2, "method": "ping"}]);
    let answer = site.post(None, &malformed).await;
    assert_eq!(answer.body.as_array().map(Vec::len), Some(2), "{answer:?}");
    assert_eq!(site.source.questions(), 0);
    assert!(denies(&site).is_empty());
    // One whose lease was found dead for the id used twice.
    site.authorizer.revoke("alice");
    let twice = json!([call(1, "read_it"), call(1, "read_it")]);
    let answer = site.post(None, &twice).await;
    let items = answer.body.as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert!(items
        .iter()
        .all(|m| m["error"]["data"]["reason"] == "lease_revoked"));
    assert_eq!(site.source.questions(), 0);
}

/// A source that does not say that it has sign-ins is not asked whether one is needed.
#[tokio::test]
async fn a_source_that_names_no_sign_ins_is_not_asked() {
    let site = Site::silent(Noticed::First, people()).await;
    let answer = site.post(None, &initialize(opens_urls())).await;
    assert_eq!(answer.session.as_deref(), Some(SESSION), "{answer:?}");
    let answer = site.post(Some(SESSION), &call(1, "read_it")).await;
    assert_eq!(answer.body["result"], json!({}), "{answer:?}");
    let answer = site.send(Method::DELETE, Some(SESSION), None).await;
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(site.source.questions(), 0);
}

/// The record of a request that waits for a sign-in has the tag of its session, when it has
/// one, and never the id.
#[tokio::test]
async fn the_record_of_the_question_names_the_session_by_its_tag() {
    let site = site(Noticed::First).await;
    open_session(&site, opens_urls()).await;
    site.post(Some(SESSION), &call(1, "read_it")).await;
    site.next_window();
    site.send(Method::GET, Some(SESSION), None).await;
    site.next_window();
    site.post(None, &call(1, "read_it")).await;
    let sessions: Vec<_> = denies(&site).into_iter().map(|r| r.session_id).collect();
    let tag = Some(session_tag(SESSION));
    assert_eq!(sessions, [tag.clone(), tag, None]);
}

/// Alice and Bob with tokens that are bound: to a key in the first, to a certificate in the
/// second.
struct Bound(StaticAuthorizer);

#[async_trait::async_trait]
impl Authorizer for Bound {
    async fn authenticate(
        &self,
        bearer: &str,
        now: OffsetDateTime,
    ) -> Result<DelegationChain, AuthError> {
        self.0.authenticate(bearer, now).await
    }
    async fn authenticate_request(
        &self,
        req: &RequestAuth<'_>,
        now: OffsetDateTime,
    ) -> Result<Authenticated, AuthError> {
        let mut who = self.0.authenticate_request(req, now).await?;
        who.dpop_bound = req.token == "alice";
        who.cert_bound = req.token == "bob";
        Ok(who)
    }
    async fn check_active(
        &self,
        chain: &DelegationChain,
        now: OffsetDateTime,
    ) -> Result<(), AuthError> {
        self.0.check_active(chain, now).await
    }
    async fn authorize(
        &self,
        chain: &DelegationChain,
        call: &ToolCall,
        now: OffsetDateTime,
    ) -> AuthDecision {
        self.0.authorize(chain, call, now).await
    }
    async fn record_rejection(
        &self,
        chain: &DelegationChain,
        call: &ToolCall,
        reason: &str,
        now: OffsetDateTime,
    ) -> uuid::Uuid {
        self.0.record_rejection(chain, call, reason, now).await
    }
}

/// The record of a request that waits for a sign-in says how its token was bound.
#[tokio::test]
async fn the_record_of_the_question_says_how_the_token_was_bound() {
    let site = Site::new(Noticed::First, Bound(people()), false).await;
    for (user, bound) in [("alice", (true, false)), ("bob", (false, true))] {
        for (method, body) in [
            (Method::POST, Some(call(1, "read_it"))),
            (Method::GET, None),
        ] {
            site.send_as(user, method.clone(), None, body.as_ref())
                .await;
            let record = site.authorizer.0.decisions().pop().unwrap();
            assert_eq!(record.reason, REASON);
            assert_eq!(
                (record.dpop_bound, record.cert_bound),
                bound,
                "{user} {method}"
            );
        }
    }
}

/// An upstream's own `-32042` is judged by `allow_elicitation`, for a source with sign-ins too.
/// Its refusal is recorded under another reason than the proxy's own error.
#[tokio::test]
async fn an_upstreams_own_url_elicitation_is_still_judged() {
    const THEIRS: &str = "https://upstream.example/page";
    for allowed in [false, true] {
        let site = Site::new(Noticed::First, people(), allowed).await;
        site.source.sign_in("alice");
        site.upstream.script(|seen| {
            let id = &seen.body["id"];
            let data = json!({"elicitations": [{"mode": "url", "elicitationId": "theirs",
                                                "url": THEIRS, "message": "m"}]});
            let error = json!({"code": -32042, "message": "m", "data": data});
            Some(json_answer(
                &json!({"jsonrpc": "2.0", "id": id, "error": error}).to_string(),
            ))
        });
        let theirs = site.post(None, &call(1, "read_it")).await;
        let error = &theirs.body["error"];
        site.source.end_sign_in("alice");
        let ours = site.post(None, &initialize(opens_urls())).await;
        assert_opens_page(&site, &ours.body["error"]);
        let reasons: Vec<_> = denies(&site).into_iter().map(|r| r.reason).collect();
        if allowed {
            assert_eq!(error["code"], -32042);
            assert_eq!(error["data"]["elicitations"][0]["url"], THEIRS);
            assert_eq!(
                error["data"].get("reason"),
                None,
                "taken for the proxy's own"
            );
            assert_eq!(reasons, [REASON]);
        } else {
            assert_eq!(error["data"]["reason"], "upstream_request_refused");
            assert!(!theirs.body.to_string().contains(THEIRS));
            assert_eq!(reasons, ["upstream_request_refused", REASON]);
        }
    }
}

/// Two users at once, wherever it is noticed: each answer has a link of its own user.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_answer_has_the_link_of_its_own_user() {
    for noticed in EVERYWHERE {
        let site = site(noticed).await;
        let one = |n: usize| {
            let site = &site;
            async move {
                let user = ["alice", "bob"][n % 2];
                let body = call(n as u64, "read_it");
                let answer = site.send_as(user, Method::POST, None, Some(&body)).await;
                let url = answer.body["error"]["data"]["url"]
                    .as_str()
                    .unwrap()
                    .to_owned();
                let id = url.split_once("?e=").unwrap().1;
                assert_eq!(site.source.link_of(id).as_deref(), Some(user));
                id.to_owned()
            }
        };
        let ids = futures_util::future::join_all((0..200).map(one)).await;
        let distinct: std::collections::HashSet<_> = ids.iter().collect();
        assert_eq!(distinct.len(), 200, "{noticed:?} at {SERVER}: a link twice");
    }
}
