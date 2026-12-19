//! A call whose arguments hold a control character is refused before the capability stage
//! (`argument_control_character`): every stage compares values as they are, so `"prod"` with
//! U+0000 after it is another value to a constraint or a policy than to a reader that stops
//! at the U+0000.

use attenuo_core::{
    AgentId, ArgConstraint, Capability, CapabilitySet, Decision, DelegationChain, LeaseId,
    OriginatingUser, ToolCall,
};
use attenuo_policy::{
    ArgType, PolicyEngine, PolicyEngineBuilder, ToolAttrs, ToolCatalog, UnknownTools,
    REASON_ARGUMENT_CONTROL_CHARACTER, REASON_CAPABILITY_DENIED, REASON_POLICY_ALLOW,
};
use serde_json::{json, Value};
use time::macros::datetime;
use time::{Duration, OffsetDateTime};

fn now() -> OffsetDateTime {
    datetime!(2026-12-19 12:00 UTC)
}

fn chain(caps: Vec<Capability>) -> DelegationChain {
    DelegationChain::root(
        OriginatingUser {
            subject: "alice".into(),
            issuer: "https://idp.example".into(),
            authenticated_at: now() - Duration::minutes(5),
            attributes: Default::default(),
        },
        AgentId::new("deployer"),
        CapabilitySet::from_iter(caps),
        now(),
        Duration::hours(1),
        LeaseId::new("l1"),
    )
    .unwrap()
}

fn wide() -> DelegationChain {
    chain(vec![Capability::new("ops", "*")])
}

/// A policy that forbids deploys to `prod`, and permits everything else.
const POLICIES: &str = r#"
permit(principal, action, resource);
forbid(principal, action == Action::"ops/deploy", resource)
when { context.input has env && context.input.env == "prod" };
"#;

fn engine(attrs: ToolAttrs) -> PolicyEngine {
    PolicyEngineBuilder::new()
        .with_catalog(ToolCatalog::new().with("ops", "deploy", attrs).with(
            "ops",
            "type_keys",
            ToolAttrs::new().allow_control_characters("keys"),
        ))
        .with_policies_str(POLICIES)
        .build()
        .unwrap()
}

fn decide(e: &PolicyEngine, c: &DelegationChain, tool: &str, args: Value) -> (Decision, String) {
    let out = e.authorize(c, &ToolCall::new("ops", tool, args), now());
    (out.decision, out.reason)
}

#[test]
fn a_value_with_a_control_character_is_refused_whether_or_not_the_input_is_declared() {
    let declared = engine(ToolAttrs::new().with_input("env", ArgType::String));
    let undeclared = engine(ToolAttrs::new());
    for e in [&declared, &undeclared] {
        // Without the check, the forbid does not fire for these and the permit allows them.
        for env in [
            "prod\u{0}",
            "prod\u{1b}",
            "prod\u{7f}",
            "prod\u{85}",
            "\u{8}prod",
        ] {
            assert_eq!(
                decide(e, &wide(), "deploy", json!({ "env": env })),
                (
                    Decision::Deny,
                    REASON_ARGUMENT_CONTROL_CHARACTER.to_string()
                ),
                "{env:?}"
            );
        }
        // At any depth, in a value or a member name.
        for args in [
            json!({"env": "dev", "opts": {"tags": ["a", "b\u{0}"]}}),
            json!({"env": "dev", "opts": [{"k\u{1}": 1}]}),
            json!({"env\u{0}": "prod"}),
        ] {
            assert_eq!(
                decide(e, &wide(), "deploy", args.clone()).1,
                REASON_ARGUMENT_CONTROL_CHARACTER,
                "{args}"
            );
        }
        // Tab, line feed, carriage return and format characters are ordinary text.
        assert_eq!(
            decide(
                e,
                &wide(),
                "deploy",
                json!({"env": "dev", "note": "a\tb\r\nc \u{202e}"})
            ),
            (Decision::Allow, REASON_POLICY_ALLOW.to_string())
        );
        assert_eq!(
            decide(e, &wide(), "deploy", json!({"env": "prod"})).0,
            Decision::Deny
        );
    }
}

#[test]
fn the_check_comes_before_the_capability_stage_and_for_tools_not_in_the_catalog() {
    let e = engine(ToolAttrs::new());
    // A capability whose prefix the value matches does not let it through.
    let prefix = chain(vec![Capability::new("ops", "deploy")
        .with_constraint("env", ArgConstraint::Prefix("prod".into()))]);
    assert_eq!(
        decide(&e, &prefix, "deploy", json!({"env": "prod\u{0}x"})).1,
        REASON_ARGUMENT_CONTROL_CHARACTER
    );
    // One that refuses the call anyway: the earlier reason is the one given.
    let other = chain(vec![Capability::new("ops", "status")]);
    assert_eq!(
        decide(&e, &other, "deploy", json!({"env": "\u{0}"})).1,
        REASON_ARGUMENT_CONTROL_CHARACTER
    );
    assert_eq!(
        decide(&e, &other, "deploy", json!({"env": "dev"})).1,
        REASON_CAPABILITY_DENIED
    );
    // A tool the catalog does not know, evaluated as sensitive: still refused.
    let sensitive = PolicyEngineBuilder::new()
        .with_unknown_tools(UnknownTools::Sensitive)
        .with_policies_str("permit(principal, action, resource);")
        .build()
        .unwrap();
    assert_eq!(
        decide(&sensitive, &wide(), "unlisted", json!({"q": "a\u{0}"})).1,
        REASON_ARGUMENT_CONTROL_CHARACTER
    );
    assert_eq!(
        decide(&sensitive, &wide(), "unlisted", json!({"q": "a"})).0,
        Decision::Allow
    );
}

#[test]
fn an_input_the_catalog_names_may_carry_them() {
    let e = engine(ToolAttrs::new());
    assert_eq!(
        decide(
            &e,
            &wide(),
            "type_keys",
            json!({"keys": ["\u{3}", "ls\r", "\u{1b}[A"]})
        ),
        (Decision::Allow, REASON_POLICY_ALLOW.to_string())
    );
    // Only that input, only its values, and only for that tool.
    for (tool, args) in [
        ("type_keys", json!({"keys": "x", "window": "\u{1b}"})),
        ("type_keys", json!({"keys": {"k\u{1b}": "x"}})),
        ("deploy", json!({"keys": "\u{3}"})),
    ] {
        assert_eq!(
            decide(&e, &wide(), tool, args.clone()).1,
            REASON_ARGUMENT_CONTROL_CHARACTER,
            "{tool} {args}"
        );
    }
}

#[test]
fn the_catalog_key_reads_one_name_or_a_list_and_is_checked() {
    let one: ToolAttrs =
        serde_json::from_value(json!({"allow_control_characters": "keys"})).unwrap();
    assert_eq!(one.allow_control_characters, ["keys"]);
    let many: ToolAttrs =
        serde_json::from_value(json!({"allow_control_characters": ["keys", "text"]})).unwrap();
    assert_eq!(many.allow_control_characters, ["keys", "text"]);
    // Not written when empty, so an entry without it serializes as before.
    let plain = serde_json::to_value(ToolAttrs::new()).unwrap();
    assert!(plain.get("allow_control_characters").is_none(), "{plain}");
    for (attrs, problem) in [
        (
            ToolAttrs::new().allow_control_characters(""),
            "names no input",
        ),
        (
            ToolAttrs::new()
                .allow_control_characters("keys")
                .allow_control_characters("keys"),
            "names input \"keys\" twice",
        ),
    ] {
        let err = ToolCatalog::new()
            .with("ops", "type_keys", attrs)
            .validate()
            .unwrap_err();
        assert!(
            err.contains("`allow_control_characters`") && err.contains(problem),
            "{err}"
        );
    }
    assert!(ToolCatalog::new()
        .with(
            "ops",
            "type_keys",
            ToolAttrs::new().allow_control_characters("keys")
        )
        .validate()
        .is_ok());
}

#[test]
fn the_reason_detail_never_holds_the_character() {
    let e = engine(ToolAttrs::new());
    let out = e.authorize(
        &wide(),
        &ToolCall::new("ops", "deploy", json!({"e\u{0}nv": "prod\u{1b}"})),
        now(),
    );
    assert_eq!(out.reason, REASON_ARGUMENT_CONTROL_CHARACTER);
    let details = format!("{:?}", out.diagnostics);
    assert!(details.contains("U+0000"), "{details}");
    for d in &out.diagnostics {
        assert!(!d.chars().any(char::is_control), "{d:?}");
    }
}
