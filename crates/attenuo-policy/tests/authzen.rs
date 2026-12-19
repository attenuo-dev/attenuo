//! AuthZEN mapping: request and response round-trips, wire format, and serving an AuthZEN
//! request through the engine.

use attenuo_core::{
    AgentId, Capability, CapabilitySet, Decision, DelegationChain, LeaseId, OriginatingUser,
    ToolCall,
};
use attenuo_policy::authzen::{
    from_outcome, name_mismatch, to_chain_and_call, to_outcome, to_request, EvaluationRequest,
    EvaluationResponse,
};
use attenuo_policy::{
    ArgType, Outcome, PolicyEngineBuilder, PolicyError, ToolAttrs, ToolCatalog, REASON_POLICY_ALLOW,
};
use serde_json::json;
use time::macros::datetime;
use time::{Duration, OffsetDateTime};

fn now() -> OffsetDateTime {
    datetime!(2026-10-22 21:00 UTC)
}

fn chain() -> DelegationChain {
    let user = OriginatingUser {
        subject: "alice".into(),
        issuer: "https://idp.example".into(),
        authenticated_at: now() - Duration::minutes(5),
        attributes: [("mfa".to_string(), json!(true))].into_iter().collect(),
    };
    DelegationChain::root(
        user,
        AgentId::new("coder"),
        CapabilitySet::from_iter([Capability::new("github", "*")]),
        now(),
        Duration::hours(1),
        LeaseId::new("l1"),
    )
    .unwrap()
}

fn call() -> ToolCall {
    ToolCall::new(
        "github",
        "create_issue",
        json!({"repo": "acme/api", "title": "x"}),
    )
    .with_session("s1")
}

#[test]
fn request_round_trips_through_json() {
    let (chain, call) = (chain(), call());
    let req = to_request(&chain, &call);
    assert_eq!(req.subject.r#type, "agent");
    assert_eq!(req.subject.id, "coder");
    assert_eq!(req.action.name, "create_issue");
    assert_eq!(req.resource.r#type, "tool");
    assert_eq!(req.resource.id, "github/create_issue");

    let wire = serde_json::to_value(&req).unwrap();
    // AuthZEN field names, not Rust ones.
    assert_eq!(wire["subject"]["type"], "agent");
    assert_eq!(wire["resource"]["type"], "tool");
    assert_eq!(wire["action"]["properties"]["server"], "github");
    assert_eq!(wire["context"]["input"]["repo"], "acme/api");
    assert_eq!(wire["context"]["session_id"], "s1");

    let back: EvaluationRequest = serde_json::from_value(wire).unwrap();
    assert_eq!(back, req);
    let (chain2, call2) = to_chain_and_call(&back).unwrap();
    assert_eq!(chain2, chain);
    assert_eq!(call2, call);
    assert_eq!(chain2.digest(), chain.digest());
}

#[test]
fn request_without_chain_or_with_wrong_subject_is_rejected() {
    let mut req = to_request(&chain(), &call());
    req.subject.properties = None;
    assert!(matches!(
        to_chain_and_call(&req),
        Err(PolicyError::Parse(_))
    ));

    let mut req = to_request(&chain(), &call());
    req.subject.id = "someone-else".into();
    assert!(matches!(
        to_chain_and_call(&req),
        Err(PolicyError::Parse(_))
    ));

    let mut req = to_request(&chain(), &call());
    req.subject.r#type = "user".into();
    assert!(matches!(
        to_chain_and_call(&req),
        Err(PolicyError::Parse(_))
    ));
}

/// Anything but an object would be decided as a call with no arguments, while the enforcement
/// point forwards what the agent sent.
#[test]
fn input_that_is_not_an_object_is_rejected() {
    for input in [json!([{"repo": "alice/private"}]), json!("alice/private")] {
        let mut req = to_request(&chain(), &call());
        req.context = Some(json!({ "input": input }));
        assert!(matches!(
            to_chain_and_call(&req),
            Err(PolicyError::Parse(_))
        ));
    }
    let mut req = to_request(&chain(), &call());
    req.context = Some(json!({ "input": null }));
    assert!(to_chain_and_call(&req).unwrap().1.arguments.is_empty());
}

/// The members that name the server or the tool must agree: the call is decided on one
/// server and one tool, and a request that names two must not be decided on either.
#[test]
fn names_of_the_server_and_tool_that_disagree_are_refused() {
    let base = || to_request(&chain(), &call());
    // As `to_request` writes it, every member names github/create_issue.
    assert_eq!(name_mismatch(&base()), None);

    let refused = |req: &EvaluationRequest, why: &str| {
        assert_eq!(name_mismatch(req), Some(why));
        match to_chain_and_call(req) {
            Err(PolicyError::Parse(m)) => assert_eq!(m, format!("authzen: {why}")),
            other => panic!("{why}: {other:?}"),
        }
    };
    let mut req = base();
    req.resource.properties = Some(json!({"server": "jira", "tool": "create_issue"}));
    refused(
        &req,
        "action.properties.server and resource.properties.server name different servers",
    );
    let mut req = base();
    req.resource.properties = Some(json!({"server": "github", "tool": "delete_repo"}));
    refused(&req, "resource.properties.tool is not action.name");
    let id_refused =
        "resource.id is neither <server>/<tool> nor <server> for the names the request gives";
    for id in [
        "github/delete_repo",
        "jira/create_issue",
        "githubx/create_issue",
        "jira",
    ] {
        let mut req = base();
        req.resource.id = id.into();
        refused(&req, id_refused);
    }
    // Without a `server` member, a `resource.id` with a `/` must end in the tool.
    let mut req = base();
    req.action.properties = None;
    req.resource.properties = None;
    req.resource.id = "github/delete_repo".into();
    refused(&req, "resource.id names another tool than action.name");
    // A member that is there and not a string.
    let mut req = base();
    req.action.properties = Some(json!({"server": 7}));
    refused(&req, "action.properties.server is not a string");
    let mut req = base();
    req.resource.properties = Some(json!({"server": ["github"]}));
    refused(&req, "resource.properties.server is not a string");
    let mut req = base();
    req.resource.properties = Some(json!({"tool": false}));
    refused(&req, "resource.properties.tool is not a string");
}

/// Members that are absent, `null`, or an empty `resource.id` name nothing; the server alone
/// is a `resource.id` that agrees (what an action search answers with).
#[test]
fn absent_names_agree_with_the_rest() {
    let base = || to_request(&chain(), &call());
    let mut req = base();
    req.resource.properties = None;
    assert_eq!(name_mismatch(&req), None);
    let mut req = base();
    req.action.properties = Some(json!({"server": null}));
    req.resource.properties = Some(json!({"tool": null}));
    assert_eq!(name_mismatch(&req), None);
    let mut req = base();
    req.resource.id = String::new();
    assert_eq!(name_mismatch(&req), None);
    let mut req = base();
    req.resource.id = "github".into();
    assert_eq!(name_mismatch(&req), None);
    let (_, call) = to_chain_and_call(&req).unwrap();
    assert_eq!(
        (call.server.as_str(), call.tool.as_str()),
        ("github", "create_issue")
    );
    // Only `resource.properties.server`: the action's server is not needed.
    let mut req = base();
    req.action.properties = None;
    assert_eq!(name_mismatch(&req), None);
}

/// Every combination of the five members that name the server or the tool (each absent,
/// `null`, a string, or not a string) goes through the check ([`name_mismatch`]) and the
/// decision's reading ([`to_chain_and_call`]), and the two agree: a request the check refuses is
/// not decided, and one it passes is decided on the server and tool every present member names,
/// or refused only when no member names a server.
#[test]
fn the_check_and_the_decision_read_the_same_names() {
    use serde_json::{Map, Value};
    let wire = serde_json::to_value(to_request(&chain(), &call())).unwrap();
    // `None` leaves the member out.
    let names = |strings: &[&str]| -> Vec<Option<Value>> {
        [
            None,
            Some(Value::Null),
            Some(json!(7)),
            Some(json!({"x": 1})),
        ]
        .into_iter()
        .chain(strings.iter().map(|s| Some(json!(s))))
        .collect()
    };
    let tools = names(&["create_issue", "delete_repo", ""]);
    let servers = names(&["github", "jira", ""]);
    let ids = names(&[
        "github/create_issue",
        "github",
        "jira/create_issue",
        "github/delete_repo",
        "/create_issue",
        "githubx/create_issue",
        "",
    ]);
    let put = |obj: &mut Map<String, Value>, key: &str, v: &Option<Value>| match v {
        Some(v) => {
            obj.insert(key.into(), v.clone());
        }
        None => {
            obj.remove(key);
        }
    };
    fn s(v: &Option<Value>) -> Option<&str> {
        v.as_ref().and_then(Value::as_str)
    }
    let (mut cases, mut decided, mut refused) = (0, 0, 0);
    for name in &tools {
        for action_server in &servers {
            for id in &ids {
                for resource_server in &servers {
                    for resource_tool in &tools {
                        let mut w = wire.clone();
                        put(w["action"].as_object_mut().unwrap(), "name", name);
                        let mut props = Map::new();
                        put(&mut props, "server", action_server);
                        w["action"]["properties"] = Value::Object(props);
                        put(w["resource"].as_object_mut().unwrap(), "id", id);
                        let mut props = Map::new();
                        put(&mut props, "server", resource_server);
                        put(&mut props, "tool", resource_tool);
                        w["resource"]["properties"] = Value::Object(props);
                        cases += 1;
                        let Ok(req) = serde_json::from_value::<EvaluationRequest>(w.clone()) else {
                            // `action.name` and `resource.id` are required strings: such a
                            // request is neither checked nor decided.
                            assert!(
                                !name.as_ref().is_some_and(Value::is_string)
                                    || !id.as_ref().is_some_and(Value::is_string),
                                "{w}"
                            );
                            continue;
                        };
                        let check = name_mismatch(&req);
                        let decision = to_chain_and_call(&req);
                        if let Some(why) = check {
                            match &decision {
                                Err(PolicyError::Parse(m)) => {
                                    assert_eq!(m, &format!("authzen: {why}"), "{w}")
                                }
                                other => panic!("checked {why:?} but decided {other:?}: {w}"),
                            }
                            refused += 1;
                            continue;
                        }
                        let tool = s(name).unwrap();
                        let id = s(id).unwrap();
                        let server_members = [s(action_server), s(resource_server)];
                        let via_id = id.strip_suffix(&format!("/{tool}"));
                        match decision {
                            Ok((_, call)) => {
                                decided += 1;
                                assert_eq!(call.tool, tool, "{w}");
                                if let Some(t) = s(resource_tool) {
                                    assert_eq!(t, call.tool, "{w}");
                                }
                                for m in server_members.into_iter().flatten() {
                                    assert_eq!(m, call.server, "{w}");
                                }
                                if !id.is_empty() {
                                    assert!(
                                        id == call.server
                                            || id == format!("{}/{}", call.server, call.tool),
                                        "{w}"
                                    );
                                }
                            }
                            Err(PolicyError::Parse(m)) => {
                                assert_eq!(m, "authzen: cannot determine the server", "{w}");
                                assert!(
                                    server_members.iter().all(Option::is_none) && via_id.is_none(),
                                    "a member names the server, yet none was decided on: {w}"
                                );
                                refused += 1;
                            }
                            Err(e) => panic!("{e:?}: {w}"),
                        }
                    }
                }
            }
        }
    }
    assert_eq!(cases, 7 * 7 * 11 * 7 * 7);
    assert!(decided > 100 && refused > 100, "{decided} {refused}");
}

#[test]
fn server_falls_back_to_resource_id() {
    let mut req = to_request(&chain(), &call());
    req.action.properties = None;
    req.resource.properties = None;
    let (_, call) = to_chain_and_call(&req).unwrap();
    assert_eq!(call.server, "github");
    assert_eq!(call.tool, "create_issue");
}

#[test]
fn outcome_round_trips_through_response() {
    let outcome = Outcome {
        decision: Decision::Deny,
        reason: "policy_deny".into(),
        policy_ids: vec!["forbid_deep_chains".into()],
        diagnostics: vec!["note".into()],
        policy_source: None,
    };
    let resp = from_outcome(&outcome);
    assert!(!resp.decision);
    let wire = serde_json::to_value(&resp).unwrap();
    assert_eq!(wire["decision"], false);
    assert_eq!(wire["context"]["reason"], "policy_deny");
    assert_eq!(wire["context"]["policy_ids"][0], "forbid_deep_chains");
    // No `policy_source` member without one: the context is as it was before the guard.
    assert!(wire["context"].get("policy_source").is_none(), "{wire}");
    let back: EvaluationResponse = serde_json::from_value(wire).unwrap();
    assert_eq!(to_outcome(&back), outcome);
    // A guard deny carries it, both ways.
    let guarded = Outcome {
        policy_source: Some("platform".into()),
        ..outcome.clone()
    };
    let wire = serde_json::to_value(from_outcome(&guarded)).unwrap();
    assert_eq!(wire["context"]["policy_source"], "platform");
    let back: EvaluationResponse = serde_json::from_value(wire).unwrap();
    assert_eq!(to_outcome(&back), guarded);

    // A bare response still maps to a sane outcome.
    let bare: EvaluationResponse = serde_json::from_value(json!({"decision": true})).unwrap();
    let o = to_outcome(&bare);
    assert_eq!(o.decision, Decision::Allow);
    assert!(o.reason.is_empty() && o.policy_ids.is_empty());
}

#[test]
fn engine_serves_authzen_requests() {
    let engine = PolicyEngineBuilder::new()
        .with_catalog(ToolCatalog::new().with(
            "github",
            "create_issue",
            ToolAttrs::new().with_input("repo", ArgType::String),
        ))
        .with_policies_str(
            r#"@id("acme") permit(principal, action == Action::"github/create_issue", resource)
               when { context.input has repo && context.input.repo like "acme/*" };"#,
        )
        .build()
        .unwrap();
    let req = to_request(&chain(), &call());
    let resp = engine.evaluate(&req, now()).unwrap();
    assert!(resp.decision);
    let ctx = resp.context.unwrap();
    assert_eq!(ctx["reason"], REASON_POLICY_ALLOW);
    assert_eq!(ctx["policy_ids"], json!(["acme"]));

    let direct = engine.authorize(&chain(), &call(), now());
    assert_eq!(direct.decision, Decision::Allow);
}
