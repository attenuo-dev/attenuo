//! The bound on what the policies of one decision may cost (`policy_cost_exceeded`): calls over
//! it are denied whatever the policies say, with the platform guard, after a reload and in every
//! engine, and the policies the repository ships and shows stay far under it at the largest call.

use std::sync::Arc;

use attenuo_core::{
    AgentId, Capability, CapabilitySet, Decision, DelegationChain, LeaseId, OriginatingUser,
    ToolCall,
};
use attenuo_policy::bench_support::policy_cost;
use attenuo_policy::{
    ArgType, CallLabels, Guard, Outcome, PolicyEngine, PolicyEngineBuilder, SessionLabels,
    ToolAttrs, ToolCatalog, MAX_POLICY_COST, REASON_APPROVAL_REQUIRED, REASON_INPUT_TYPE_MISMATCH,
    REASON_POLICY_ALLOW, REASON_POLICY_COST_EXCEEDED,
};
use serde_json::{json, Value};
use time::macros::datetime;
use time::{Duration, OffsetDateTime};

/// The largest body a route takes by default.
const BODY: usize = 4 << 20;

const PERMIT: &str = "permit(principal, action, resource);\n";

fn now() -> OffsetDateTime {
    datetime!(2026-12-25 12:00 UTC)
}

fn set(of: ArgType) -> ArgType {
    ArgType::Set(Box::new(of))
}

fn builder(policies: &str) -> PolicyEngineBuilder {
    let copy = || {
        ToolAttrs::new()
            .with_input("x", ArgType::String)
            .with_input("y", ArgType::String)
            .with_input("l", set(ArgType::Long))
            .with_input("m", set(ArgType::Long))
    };
    PolicyEngineBuilder::new()
        .with_catalog(ToolCatalog::new().with("files", "write", copy()).with(
            "files",
            "read",
            copy(),
        ))
        .with_policies_str(policies)
}

fn engine(policies: &str) -> PolicyEngine {
    builder(policies).build().unwrap()
}

fn chain() -> DelegationChain {
    let user = OriginatingUser {
        subject: "alice".into(),
        issuer: "https://idp.example".into(),
        authenticated_at: now(),
        attributes: Default::default(),
    };
    DelegationChain::root(
        user,
        AgentId::new("writer"),
        CapabilitySet::from_iter([Capability::new("*", "*")]),
        now(),
        Duration::hours(1),
        LeaseId::new("l1"),
    )
    .unwrap()
}

fn write(arguments: Value) -> ToolCall {
    ToolCall::new("files", "write", arguments)
}

fn decide(engine: &PolicyEngine, call: &ToolCall) -> Outcome {
    engine.authorize(&chain(), call, now())
}

fn forbid_like(pattern: &str) -> String {
    format!(
        "forbid(principal, action, resource) when {{ context.input has x && context.input.x \
         like \"{pattern}\" }};\n"
    )
}

/// Many copies of a policy, told apart by a number in it.
fn many(n: usize, policy: impl Fn(usize) -> String) -> String {
    (0..n).map(policy).collect()
}

fn assert_over(what: &str, policies: &str, arguments: Value) {
    let engine = engine(&format!("{PERMIT}{policies}"));
    let call = write(arguments);
    let cost = policy_cost(&engine, &chain(), &call);
    assert!(cost > MAX_POLICY_COST, "{what}: {cost}");
    let out = decide(&engine, &call);
    assert_eq!(out.decision, Decision::Deny, "{what}");
    assert_eq!(out.reason, REASON_POLICY_COST_EXCEEDED, "{what}");
    assert!(out.policy_ids.is_empty(), "{what}");
    // The figure and the bound, nothing of the call or the policies.
    let said = format!(
        "the policies would cost {cost} units on a call of this size, more than \
         {MAX_POLICY_COST}"
    );
    assert_eq!(out.diagnostics, [said], "{what}");
}

#[test]
fn a_call_whose_policies_cost_too_much_is_denied() {
    let run = |n: usize| "a".repeat(n);
    let one = |n: usize| forbid_like(&format!("*{}b*", run(n)));
    assert_over("a long run", &one(19_800), json!({"x": run(100_000)}));
    assert_over("1,024 in 1 MiB", &one(1_024), json!({"x": run(1 << 20)}));
    assert_over("256 in 4 MiB", &one(256), json!({"x": run(BODY)}));
    let phrases = many(40, |i| forbid_like(&format!("*phrase {i}*")));
    assert_over("40 phrases in 4 MiB", &phrases, json!({"x": run(BODY)}));
    let prefixes = many(100, |i| forbid_like(&format!("p{i}*")));
    assert_over("100 prefixes in 4 MiB", &prefixes, json!({"x": run(BODY)}));

    let numbers: Vec<i64> = (100_000..350_000).collect();
    for compared in [
        "context.input.l.containsAll(context.input.m)",
        "context.input.l.containsAny(context.input.m)",
        "context.input.l == context.input.m",
    ] {
        let policies = many(20, |_| {
            format!(
                "forbid(principal, action, resource) when {{ context.input has l && \
                 context.input has m && {compared} }};\n"
            )
        });
        assert_over(compared, &policies, json!({"l": numbers, "m": numbers}));
    }
}

/// The bound itself passes, one unit more does not.
#[test]
fn the_bound_is_exact() {
    // Weight 1,000 for `x`: a run of 994, the start of it, and the copy.
    let engine = engine(&format!(
        "{PERMIT}{}{}",
        forbid_like(&format!("*{}b*", "a".repeat(994))),
        "forbid(principal, action, resource) when { context.input has y && context.input.y like \
         \"\" };"
    ));
    let cost = |x: usize, y: usize| {
        let call = write(json!({"x": "c".repeat(x), "y": "c".repeat(y)}));
        (
            policy_cost(&engine, &chain(), &call),
            decide(&engine, &call).reason,
        )
    };
    let (base, _) = cost(1, 1);
    assert_eq!(cost(2, 1).0, base + 1_000);
    assert_eq!(cost(1, 2).0, base + 2);
    let left = (MAX_POLICY_COST - base) as usize;
    assert_eq!(left % 2, 0, "{left}");
    let (x, y) = (1 + left / 1_000, 1 + left % 1_000 / 2);
    assert_eq!(cost(x, y), (MAX_POLICY_COST, REASON_POLICY_ALLOW.into()));
    let over = (MAX_POLICY_COST + 2, REASON_POLICY_COST_EXCEEDED.into());
    assert_eq!(cost(x, y + 1), over);
}

/// The cost is that of the tool called and of the arguments read: a large argument that no
/// policy reads from end to end, and policies about another tool, cost nothing.
#[test]
fn what_no_policy_reads_costs_nothing() {
    let read_only = format!("*{}b*", "a".repeat(256));
    let policies = format!(
        "{PERMIT}forbid(principal, action == Action::\"files/read\", resource) when {{ \
         context.input has x && context.input.x like \"{read_only}\" }};"
    );
    let engine = engine(&policies);
    let large = json!({"x": "a".repeat(BODY)});
    assert_eq!(
        decide(&engine, &write(large.clone())).reason,
        REASON_POLICY_ALLOW
    );
    let read = |arguments| decide(&engine, &ToolCall::new("files", "read", arguments)).reason;
    assert_eq!(read(large), REASON_POLICY_COST_EXCEEDED);
    assert_eq!(read(json!({"y": "a".repeat(BODY)})), REASON_POLICY_ALLOW);
    // The declared types come first.
    assert_eq!(
        read(json!({"x": ["a".repeat(BODY)]})),
        REASON_INPUT_TYPE_MISMATCH
    );
}

/// A policy set that asks for an approval may be evaluated twice, and counts so.
#[test]
fn an_approval_makes_the_other_policies_count_twice() {
    let half = many(20, |i| forbid_like(&format!("*phrase {i}*")));
    let ask = "@id(\"ask\") @obligation(\"approval\") forbid(principal, action, resource);";
    let call = write(json!({"x": "a".repeat(BODY)}));
    let once = engine(&format!("{PERMIT}{half}"));
    assert_eq!(decide(&once, &call).reason, REASON_POLICY_ALLOW);
    let twice = engine(&format!("{PERMIT}{half}{ask}"));
    assert_eq!(decide(&twice, &call).reason, REASON_POLICY_COST_EXCEEDED);
    let small = write(json!({"x": "a"}));
    assert_eq!(decide(&twice, &small).reason, REASON_APPROVAL_REQUIRED);
}

/// The guard counts with the policy set, and a reload of the set or a change of the guard is
/// counted anew.
#[test]
fn the_guard_and_every_reload_count() {
    let half = |word: &str| many(20, |i| forbid_like(&format!("*{word} {i}*")));
    let guard = |text: &str| Some(Arc::new(Guard::parse(text).unwrap()));
    let call = write(json!({"x": "a".repeat(BODY)}));
    let reason = |engine: &PolicyEngine| decide(engine, &call).reason;

    let alone = engine(&format!("{PERMIT}{}", half("set")));
    assert_eq!(reason(&alone), REASON_POLICY_ALLOW);
    let guarded = alone.with_guard(guard(&half("guard"))).unwrap();
    assert_eq!(reason(&guarded), REASON_POLICY_COST_EXCEEDED);
    assert_eq!(
        reason(&guarded.with_guard(None).unwrap()),
        REASON_POLICY_ALLOW
    );
    let built = builder(&format!("{PERMIT}{}", half("set")))
        .with_platform_guard(Arc::new(Guard::parse(&half("guard")).unwrap()))
        .build()
        .unwrap();
    assert_eq!(reason(&built), REASON_POLICY_COST_EXCEEDED);

    let lighter = guarded.with_policies_reloaded(PERMIT).unwrap();
    assert_eq!(reason(&lighter), REASON_POLICY_ALLOW);
    let mut heavier = lighter;
    let text = format!("{PERMIT}{}", half("set"));
    heavier.reload_policies_str(&text).unwrap();
    assert_eq!(reason(&heavier), REASON_POLICY_COST_EXCEEDED);
    // The guard alone can be over it too.
    let guard_alone = engine(PERMIT)
        .with_guard(guard(&(half("one") + &half("two"))))
        .unwrap();
    assert_eq!(reason(&guard_alone), REASON_POLICY_COST_EXCEEDED);
}

/// What a request holds beside the arguments is measured, so a comparison of it costs more in a
/// run that read from more sources.
#[test]
fn the_rest_of_the_request_is_measured() {
    let policies = many(4_000, |_| {
        "forbid(principal, action, resource) when { context.session.tainted_by == \
         context.untrusted_args };\n"
            .to_owned()
    });
    let engine = engine(&format!("{PERMIT}{policies}"));
    let call = write(json!({"x": "a"}));
    let labelled = |sources: usize| {
        let sources = (0..sources).map(|i| format!("{i:0>100}"));
        let labels = CallLabels {
            session: SessionLabels::from_sources(sources),
            ..CallLabels::default()
        };
        let out = engine.authorize_labelled(&chain(), &call, &labels, now());
        out.reason
    };
    assert_eq!(labelled(1), REASON_POLICY_ALLOW);
    assert_eq!(labelled(1_000), REASON_POLICY_COST_EXCEEDED);
}

#[test]
fn the_heaviest_policy_is_named() {
    let of = |engine: &PolicyEngine| {
        let heaviest = engine.heaviest_policy();
        heaviest.map(|h| (h.policy_id, h.units_per_byte))
    };
    let engine = engine(PERMIT);
    assert_eq!(of(&engine), None);
    let one = format!("{PERMIT}@id(\"scan\") {}", forbid_like("*phrase*"));
    let one = engine.with_policies_reloaded(&one).unwrap();
    assert_eq!(of(&one), Some(("scan".into(), 7)));
    let guard = format!("@id(\"guard_scan\") {}", forbid_like("*aaaaaaaa*"));
    let guarded = one
        .with_guard(Some(Arc::new(Guard::parse(&guard).unwrap())))
        .unwrap();
    assert_eq!(of(&guarded), Some(("platform:guard_scan".into(), 14)));
}

/// Long lists of addresses that policies write cost what they are, not what an argument of their
/// size would, so they leave a call its room.
#[test]
fn long_lists_of_addresses_leave_a_call_its_room() {
    let blocked = |p: usize| {
        let ips = (0..1_000).map(|i| format!("ip(\"10.{p}.{}.{}\")", i / 250, i % 250));
        format!(
            "forbid(principal, action, resource) when {{ [{}].contains(ip(\"192.0.2.1\")) }};\n",
            ips.collect::<Vec<_>>().join(", ")
        )
    };
    // With an approval the others count twice.
    let ask = "@id(\"ask\") @obligation(\"approval\") forbid(principal, action, resource) \
               when { context.input has x };\n";
    let policies: String = (0..30).map(blocked).collect();
    let engine = engine(&format!("{PERMIT}{ask}{policies}"));
    let call = write(json!({}));
    let cost = policy_cost(&engine, &chain(), &call);
    assert!(cost < MAX_POLICY_COST / 4, "{cost}");
    let outcome = engine.authorize(&chain(), &call, now());
    assert_eq!(outcome.reason, REASON_POLICY_ALLOW, "{outcome:?}");
    assert_eq!(engine.policy_cost_warning(), None);
}

/// The warning is for the policies that one call reads: those of its action and those of all.
#[test]
fn the_warning_adds_up_what_one_call_can_meet() {
    let one = |scope: &str| {
        let run = "a".repeat(9_000);
        format!("forbid(principal, {scope}, resource) when {{ \"{run}\" like \"*{run}b*\" }};\n")
    };
    let told = |scopes: &[(&str, usize)]| {
        let text = scopes.iter().map(|(scope, n)| one(scope).repeat(*n));
        engine(&format!("{PERMIT}{}", text.collect::<String>())).policy_cost_warning()
    };
    let (read, write) = (
        "action == Action::\"files/read\"",
        "action == Action::\"files/write\"",
    );
    assert_eq!(told(&[(read, 5), (write, 5)]), None);
    assert!(told(&[(read, 7)]).is_some());
    assert!(told(&[(read, 4), ("action", 3), (write, 1)]).is_some());
    let any_tool = "action in Action::\"invoke\"";
    assert!(told(&[(read, 4), (any_tool, 3)]).is_some());
    let both = "action in [Action::\"files/read\", Action::\"files/write\"]";
    assert!(told(&[(both, 4), (read, 3)]).is_some());
}

/// When what every call costs is more than half of the bound, the engine and the lint say so,
/// and the policies load.
#[test]
fn what_every_call_costs_is_told_when_it_is_much() {
    let text = |n: usize| {
        let one = format!(
            "forbid(principal, action, resource) when {{ \"{}\" like \"*{}b*\" }};\n",
            "a".repeat(9_000),
            "a".repeat(9_000)
        );
        format!("{PERMIT}{}", one.repeat(n))
    };
    let told = |n: usize| {
        let engine = engine(&text(n));
        let schema = engine.schema_text().to_owned();
        let report = attenuo_policy::lint(&text(n), &schema);
        let issues = report.issues.iter().filter(|i| i.stage == "cost");
        let issues: Vec<_> = issues.map(|i| (i.severity, i.message.clone())).collect();
        let warning = engine.policy_cost_warning();
        let expected = warning
            .clone()
            .map(|m| (attenuo_policy::LintSeverity::Warning, m));
        assert_eq!(issues, Vec::from_iter(expected));
        assert!(!report.has_errors(), "{report:?}");
        warning
    };
    // One is about 81,600,000 units.
    assert_eq!(told(6), None);
    let warning = told(7).unwrap();
    assert!(warning.contains(" 571"), "{warning}");
    assert!(warning.contains("`policy_cost_exceeded`"), "{warning}");
}
