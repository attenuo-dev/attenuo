//! A call with an argument name, or a member name at any depth of its arguments, over
//! `MAX_ARGUMENT_NAME_BYTES` is refused before the capability stage (`argument_name_too_long`).

use attenuo_core::{
    AgentId, Capability, CapabilitySet, Decision, DelegationChain, LeaseId, OriginatingUser,
    ToolCall,
};
use attenuo_policy::{
    PolicyEngine, PolicyEngineBuilder, ToolAttrs, ToolCatalog, UnknownTools,
    MAX_ARGUMENT_NAME_BYTES, MAX_NAME_BYTES, REASON_ARGUMENT_CONTROL_CHARACTER,
    REASON_ARGUMENT_NAME_TOO_LONG, REASON_CAPABILITY_DENIED, REASON_INVALID_NAME,
    REASON_POLICY_ALLOW,
};
use serde_json::{json, Value};
use time::macros::datetime;
use time::{Duration, OffsetDateTime};

fn now() -> OffsetDateTime {
    datetime!(2026-12-25 12:00 UTC)
}

fn engine() -> PolicyEngine {
    PolicyEngineBuilder::new()
        .with_catalog(ToolCatalog::new().with(
            "ops",
            "deploy",
            ToolAttrs::new().allow_control_characters("raw"),
        ))
        .with_unknown_tools(UnknownTools::Allow)
        .with_policies_str("permit(principal, action, resource);")
        .build()
        .unwrap()
}

fn reason(server: &str, tool: &str, arguments: Value) -> String {
    let user = OriginatingUser {
        subject: "alice".into(),
        issuer: "https://idp.example".into(),
        authenticated_at: now(),
        attributes: Default::default(),
    };
    let chain = DelegationChain::root(
        user,
        AgentId::new("deployer"),
        CapabilitySet::from_iter([Capability::new("ops", "*")]),
        now(),
        Duration::hours(1),
        LeaseId::new("l1"),
    )
    .unwrap();
    let out = engine().authorize(&chain, &ToolCall::new(server, tool, arguments), now());
    assert_eq!(
        out.decision == Decision::Allow,
        out.reason == REASON_POLICY_ALLOW
    );
    out.reason
}

#[test]
fn a_long_name_is_refused_at_any_depth_and_one_at_the_bound_is_not() {
    let (fits, long) = (
        "n".repeat(MAX_ARGUMENT_NAME_BYTES),
        "n".repeat(MAX_ARGUMENT_NAME_BYTES + 1),
    );
    for (name, want) in [
        (fits, REASON_POLICY_ALLOW),
        (long, REASON_ARGUMENT_NAME_TOO_LONG),
    ] {
        for arguments in [
            json!({ name.clone(): 1 }),
            json!({ "a": { name.clone(): null } }),
            json!({ "a": 1, "b": [[{ "k": { name.clone(): [] } }]] }),
        ] {
            assert_eq!(reason("ops", "deploy", arguments), want);
        }
        // In a tool the catalog does not know, too.
        assert_eq!(reason("ops", "other", json!({ name: 1 })), want);
    }
    // A value may be of any length.
    let text = "x".repeat(100_000);
    assert_eq!(
        reason("ops", "deploy", json!({ "a": text, "b": [text] })),
        REASON_POLICY_ALLOW
    );
}

#[test]
fn the_check_comes_after_the_server_and_tool_names_and_before_the_rest() {
    let long = "n".repeat(MAX_ARGUMENT_NAME_BYTES + 1);
    // The capabilities do not cover this server.
    assert_eq!(
        reason("files", "deploy", json!({ "a": 1 })),
        REASON_CAPABILITY_DENIED
    );
    assert_eq!(
        reason("files", "deploy", json!({ long.clone(): 1 })),
        REASON_ARGUMENT_NAME_TOO_LONG
    );
    assert_eq!(
        reason("ops", "deploy", json!({ "a": "b\u{0}" })),
        REASON_ARGUMENT_CONTROL_CHARACTER
    );
    assert_eq!(
        reason("ops", "deploy", json!({ "a": "b\u{0}", long.clone(): 1 })),
        REASON_ARGUMENT_NAME_TOO_LONG
    );
    // An input that may carry control characters has no exemption for its member names.
    assert_eq!(
        reason("ops", "deploy", json!({ "raw": { long.clone(): 1 } })),
        REASON_ARGUMENT_NAME_TOO_LONG
    );
    assert_eq!(
        reason("o/ps", "deploy", json!({ long: 1 })),
        REASON_INVALID_NAME
    );
}

/// Whatever name a policy or the catalog can hold, a call can use.
#[test]
fn every_name_a_schema_can_hold_is_under_the_bound() {
    const { assert!(MAX_NAME_BYTES <= MAX_ARGUMENT_NAME_BYTES) };
}
