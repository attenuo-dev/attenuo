//! The platform guard (ADR-0039 section 5): a forbid-only set evaluated apart from a tenant's
//! policy set, before it, with the same request; its ids carry the `platform:` prefix; it is
//! validated against each schema it is put with; a tenant's set may not use the prefix.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use attenuo_core::{
    AgentId, Capability, CapabilitySet, DelegationChain, LeaseId, OriginatingUser, ToolCall,
};
use attenuo_policy::testing::TestFile;
use attenuo_policy::{
    is_platform_id, tenant_policy_id_problem, ArgType, Guard, ListScreen, PolicyEngine,
    PolicyEngineBuilder, PolicyError, ToolAttrs, ToolCatalog, HIDE_POLICY, PLATFORM_POLICY_PREFIX,
    POLICY_SOURCE_PLATFORM,
};
use serde_json::json;
use time::macros::datetime;
use time::{Duration, OffsetDateTime};

fn now() -> OffsetDateTime {
    datetime!(2026-12-07 09:00 UTC)
}

fn chain() -> DelegationChain {
    DelegationChain::root(
        OriginatingUser {
            subject: "alice".into(),
            issuer: "https://idp.example".into(),
            authenticated_at: now() - Duration::minutes(1),
            attributes: BTreeMap::new(),
        },
        AgentId::new("coder"),
        CapabilitySet::from_iter([Capability::new("github", "*"), Capability::new("bank", "*")]),
        now(),
        Duration::hours(1),
        LeaseId::new("l1"),
    )
    .unwrap()
}

fn catalog() -> ToolCatalog {
    ToolCatalog::new()
        .with(
            "github",
            "read_file",
            ToolAttrs::new()
                .readonly(true)
                .with_input("path", ArgType::String),
        )
        .with(
            "github",
            "delete_repo",
            ToolAttrs::new().with_input("repo", ArgType::String),
        )
        .with(
            "bank",
            "pay",
            ToolAttrs::new().with_input("amount", ArgType::Long),
        )
}

const PERMIT_ALL: &str = r#"@id("tenant_permits_all") permit(principal, action, resource);"#;

const NO_DELETE: &str = r#"@id("no_delete")
forbid(principal, action, resource) when { resource == Tool::"github/delete_repo" };"#;

fn guard(text: &str) -> Arc<Guard> {
    Arc::new(Guard::parse(text).unwrap())
}

fn engine(policies: &str, guard: Option<Arc<Guard>>) -> PolicyEngine {
    let mut b = PolicyEngineBuilder::new()
        .with_catalog(catalog())
        .with_policies_str(policies);
    if let Some(g) = guard {
        b = b.with_platform_guard(g);
    }
    b.build().unwrap()
}

fn call(server: &str, tool: &str, args: serde_json::Value) -> ToolCall {
    ToolCall::new(server, tool, args)
}

/// A forbid of the guard denies a call the tenant's set permits, names only the guard's
/// policies, and holds after a reload of the tenant's set. The guard is held apart from the
/// tenant's set: the tenant's ids do not list it, and a reload of the set does not drop it.
#[test]
fn a_guard_forbid_denies_a_call_the_tenant_permits() {
    let plain = engine(PERMIT_ALL, None);
    let delete = call("github", "delete_repo", json!({"repo": "acme/api"}));
    assert!(plain
        .authorize(&chain(), &delete, now())
        .decision
        .is_allow());

    let guarded = engine(PERMIT_ALL, Some(guard(NO_DELETE)));
    let out = guarded.authorize(&chain(), &delete, now());
    assert!(!out.decision.is_allow());
    assert_eq!(out.reason, "policy_deny");
    assert_eq!(out.policy_ids, ["platform:no_delete"]);
    assert!(out.diagnostics.is_empty(), "{:?}", out.diagnostics);
    // A call the guard does not forbid is decided by the tenant's set, as without a guard.
    let read = call("github", "read_file", json!({"path": "README.md"}));
    assert_eq!(
        guarded.authorize(&chain(), &read, now()),
        plain.authorize(&chain(), &read, now())
    );
    // Apart: the tenant's set does not hold the guard, and the guard is listed on its own.
    assert_eq!(guarded.policy_ids(), ["tenant_permits_all"]);
    assert!(guarded
        .policy_texts()
        .iter()
        .all(|(id, _)| !id.starts_with(PLATFORM_POLICY_PREFIX)));
    assert_eq!(
        guarded.guard().map(|g| g.policy_ids()),
        Some(vec!["platform:no_delete".to_string()])
    );
    // A reload of the tenant's set keeps the guard.
    let reloaded = guarded.with_policies_reloaded(PERMIT_ALL).unwrap();
    let out = reloaded.authorize(&chain(), &delete, now());
    assert_eq!(
        (out.reason.as_str(), out.policy_ids.as_slice()),
        ("policy_deny", ["platform:no_delete".to_string()].as_slice())
    );
    assert_eq!(reloaded.policy_ids(), ["tenant_permits_all"]);
}

/// When both the guard and the tenant forbid, the answer is the guard's alone: a tenant
/// forbid that asks for approval cannot turn a guard deny into `approval_required`.
#[test]
fn a_guard_deny_is_hard_whatever_the_tenant_forbids() {
    let tenant = r#"@id("ask") @obligation("approval")
        forbid(principal, action, resource) when { resource == Tool::"github/delete_repo" };
        @id("tenant_permits_all") permit(principal, action, resource);
        @id("tenant_no_pay") forbid(principal, action == Action::"bank/pay", resource);"#;
    let plain = engine(tenant, None);
    let delete = call("github", "delete_repo", json!({"repo": "acme/api"}));
    assert_eq!(
        plain.authorize(&chain(), &delete, now()).reason,
        "approval_required"
    );
    let guarded = engine(tenant, Some(guard(NO_DELETE)));
    let out = guarded.authorize(&chain(), &delete, now());
    assert_eq!(out.reason, "policy_deny");
    assert_eq!(out.policy_ids, ["platform:no_delete"]);

    let pay_guard = guard(
        r#"@id("no_pay") forbid(principal, action, resource) when { resource in Server::"bank" };"#,
    );
    let guarded = engine(tenant, Some(pay_guard));
    let out = guarded.authorize(&chain(), &call("bank", "pay", json!({"amount": 5})), now());
    assert_eq!(out.reason, "policy_deny");
    assert_eq!(out.policy_ids, ["platform:no_pay"]);
}

#[test]
fn a_guard_permit_is_refused_at_load() {
    let err = Guard::parse(
        r#"@id("no_delete") forbid(principal, action, resource) when { resource == Tool::"github/delete_repo" };
           @id("let_all") permit(principal, action, resource);"#,
    )
    .unwrap_err();
    assert!(matches!(err, PolicyError::Validation(_)), "{err}");
    assert!(
        err.to_string().contains("[let_all] a permit is refused"),
        "{err}"
    );
}

#[test]
fn a_guard_obligation_is_refused_at_load() {
    for value in ["approval", "anything"] {
        let err = Guard::parse(&format!(
            r#"@id("ask") @obligation("{value}") forbid(principal, action, resource);"#
        ))
        .unwrap_err();
        assert!(matches!(err, PolicyError::Obligation(_)), "{err}");
        assert!(
            err.to_string().contains("[ask] `@obligation` is refused"),
            "{err}"
        );
    }
}

#[test]
fn a_guard_template_is_refused_at_load() {
    let err =
        Guard::parse(r#"@id("t") forbid(principal == ?principal, action, resource);"#).unwrap_err();
    assert!(matches!(err, PolicyError::Validation(_)), "{err}");
    assert!(
        err.to_string().contains("[t] a template is refused"),
        "{err}"
    );
    // And text that does not parse, and two policies with one id.
    assert!(matches!(
        Guard::parse("forbid(").unwrap_err(),
        PolicyError::Parse(_)
    ));
    assert!(matches!(
        Guard::parse(
            r#"@id("x") forbid(principal, action, resource); @id("x") forbid(principal, action, resource);"#
        )
        .unwrap_err(),
        PolicyError::Parse(_)
    ));
}

/// A guard policy that raises an evaluation error denies the call (`policy_error`), though the
/// tenant permits it: Cedar skips a policy that errors, and a skipped forbid is a silent grant.
#[test]
fn a_guard_error_denies() {
    // The sum overflows a Cedar long for every positive amount: an evaluation error.
    let overflow = guard(
        r#"@id("big") forbid(principal, action, resource)
           when { context.input has amount && context.input.amount + 9223372036854775807 > 0 };"#,
    );
    let guarded = engine(PERMIT_ALL, Some(overflow));
    let out = guarded.authorize(&chain(), &call("bank", "pay", json!({"amount": 5})), now());
    assert!(!out.decision.is_allow());
    assert_eq!(out.reason, "policy_error");
    assert!(
        out.diagnostics.iter().any(|d| d.contains("platform:big")),
        "{:?}",
        out.diagnostics
    );
    // A call it does not error on goes on to the tenant's set.
    let out = guarded.authorize(&chain(), &call("bank", "pay", json!({})), now());
    assert_eq!(out.reason, "policy_allow");
    assert_eq!(out.policy_ids, ["tenant_permits_all"]);
}

/// The guard is validated against each schema it is put with: one that names an action only
/// one tenant's catalog declares loads there and is refused for the other tenant.
#[test]
fn a_guard_that_does_not_validate_against_a_schema_is_refused_for_it() {
    let names_action = guard(
        r#"@id("no_delete") forbid(principal, action == Action::"github/delete_repo", resource);"#,
    );
    let a = engine(PERMIT_ALL, None);
    assert!(a.check_guard(&names_action).is_ok());
    assert!(a.with_guard(Some(Arc::clone(&names_action))).is_ok());

    let b = PolicyEngineBuilder::new()
        .with_catalog(ToolCatalog::new().with("github", "read_file", ToolAttrs::new()))
        .with_policies_str(PERMIT_ALL)
        .build()
        .unwrap();
    let err = b.check_guard(&names_action).unwrap_err();
    assert!(matches!(err, PolicyError::Validation(_)), "{err}");
    assert!(
        err.to_string()
            .contains("platform guard does not validate against this schema"),
        "{err}"
    );
    assert!(b.with_guard(Some(Arc::clone(&names_action))).is_err());
    let err = PolicyEngineBuilder::new()
        .with_catalog(ToolCatalog::new().with("github", "read_file", ToolAttrs::new()))
        .with_policies_str(PERMIT_ALL)
        .with_platform_guard(names_action)
        .build()
        .unwrap_err();
    assert!(matches!(err, PolicyError::Validation(_)), "{err}");
    // An attribute no schema declares.
    let unknown_attr = guard(r#"forbid(principal, action, resource) when { resource.risky };"#);
    assert!(a.check_guard(&unknown_attr).is_err());
}

/// A tenant's set may not use the guard's prefix: on a policy, a template, in any case, after
/// white space; with ids reserved at build, at reload and when a guard is put with an engine.
/// Without a guard and without the reservation (tenancy off), such an id loads as before.
#[test]
fn a_tenant_set_may_not_name_a_guard_policy() {
    for text in [
        r#"@id("platform:no_delete") permit(principal, action, resource);"#,
        r#"@id("Platform:x") forbid(principal, action, resource);"#,
        r#"@id(" platform:x") forbid(principal, action, resource);"#,
        r#"@id("platform:t") permit(principal == ?principal, action, resource);"#,
    ] {
        let reserved = PolicyEngineBuilder::new()
            .with_catalog(catalog())
            .with_policies_str(text)
            .with_platform_ids_reserved(true)
            .build()
            .unwrap_err();
        assert!(matches!(reserved, PolicyError::Parse(_)), "{reserved}");
        assert!(reserved.to_string().contains("is reserved"), "{reserved}");
        let guarded = PolicyEngineBuilder::new()
            .with_catalog(catalog())
            .with_policies_str(text)
            .with_platform_guard(guard(NO_DELETE))
            .build()
            .unwrap_err();
        assert!(guarded.to_string().contains("is reserved"), "{guarded}");
        // Tenancy off: unchanged.
        let open = engine(text, None);
        assert!(!open.platform_ids_reserved());
        // A guard is not put with a set that holds one.
        assert!(open.with_guard(Some(guard(NO_DELETE))).is_err());
        assert!(open.check_guard(&guard(NO_DELETE)).is_err());
        // A reload of a reserving engine refuses it too.
        let reserving = engine(PERMIT_ALL, Some(guard(NO_DELETE)));
        assert!(reserving.with_policies_reloaded(text).is_err());
        let reserving = engine(PERMIT_ALL, None).with_guard(None).unwrap();
        assert!(reserving.with_policies_reloaded(text).is_ok());
    }
    assert!(is_platform_id("platform:x"));
    assert!(is_platform_id("PLATFORM:x"));
    assert!(!is_platform_id("platformx"));
    assert!(!is_platform_id("my_platform:x"));
}

/// An id that reads as a guard id but is not one by its bytes is refused too, with tenancy on:
/// a zero-width space or a byte order mark before it, a Cyrillic `а` in it, a full-width
/// colon. With tenancy on a tenant's ids are printable ASCII with no space at either end, so
/// none of them passes; tenancy off, they load as before.
#[test]
fn a_tenant_set_may_not_use_a_look_alike_of_a_guard_id() {
    for id in [
        "\u{200b}platform:no_delete",
        "\u{feff}platform:no_delete",
        "pl\u{0430}tform:no_delete",
        "platform\u{ff1a}no_delete",
        "tab\tinside",
        "trailing ",
    ] {
        let text = format!(r#"@id("{id}") permit(principal, action, resource);"#);
        let refused = PolicyEngineBuilder::new()
            .with_catalog(catalog())
            .with_policies_str(&text)
            .with_platform_ids_reserved(true)
            .build()
            .unwrap_err();
        assert!(
            matches!(refused, PolicyError::Parse(_)),
            "{id:?}: {refused}"
        );
        assert!(tenant_policy_id_problem(id).is_some(), "{id:?}");
        let reserving = engine(PERMIT_ALL, Some(guard(NO_DELETE)));
        assert!(reserving.with_policies_reloaded(&text).is_err(), "{id:?}");
        // Tenancy off: unchanged.
        assert!(!engine(&text, None).platform_ids_reserved());
    }
    for id in ["own", "no-push", "a b", "x.y/z:1", "policy0"] {
        assert_eq!(tenant_policy_id_problem(id), None, "{id:?}");
    }
}

/// The guard's provenance is its own field: `policy_source` is `"platform"` on a deny of the
/// guard (a forbid or an error), in the outcome and in the AuthZEN context, and absent on every
/// other outcome, a tenant's own deny with an id that starts with `platform` included.
#[test]
fn only_a_guard_deny_carries_the_platform_source() {
    let tenant = r#"@id("tenant_permits_all") permit(principal, action, resource);
        @id("platformish") forbid(principal, action == Action::"bank/pay", resource);"#;
    let guarded = engine(tenant, Some(guard(NO_DELETE)));
    let delete = call("github", "delete_repo", json!({"repo": "acme/api"}));
    let out = guarded.authorize(&chain(), &delete, now());
    assert_eq!(out.policy_source.as_deref(), Some(POLICY_SOURCE_PLATFORM));
    assert!(out.by_platform_guard());
    let wire = serde_json::to_value(attenuo_policy::authzen::from_outcome(&out)).unwrap();
    assert_eq!(wire["context"]["policy_source"], "platform", "{wire}");
    for c in [
        call("github", "read_file", json!({"path": "README.md"})),
        call("bank", "pay", json!({"amount": 5})),
        call("github", "nowhere", json!({})),
    ] {
        let out = guarded.authorize(&chain(), &c, now());
        assert_eq!(out.policy_source, None, "{}: {out:?}", c.tool);
        let wire = serde_json::to_value(attenuo_policy::authzen::from_outcome(&out)).unwrap();
        assert!(wire["context"].get("policy_source").is_none(), "{wire}");
    }
    // A guard error is the guard's too.
    let overflow = guard(
        r#"@id("big") forbid(principal, action, resource)
           when { context.input has amount && context.input.amount + 9223372036854775807 > 0 };"#,
    );
    let out = engine(PERMIT_ALL, Some(overflow)).authorize(
        &chain(),
        &call("bank", "pay", json!({"amount": 5})),
        now(),
    );
    assert_eq!(out.reason, "policy_error");
    assert!(out.by_platform_guard());
    // Without a guard nothing has it.
    let plain = engine(tenant, None);
    for c in [delete, call("bank", "pay", json!({"amount": 5}))] {
        assert_eq!(plain.authorize(&chain(), &c, now()).policy_source, None);
    }
}

/// A tenant policy that raises an error next to a guard forbid that applies: the answer is the
/// guard's `policy_deny`, with the guard's ids only, and not the tenant's `policy_error`. The
/// guard decides first, so nothing of the tenant's set is in the outcome.
#[test]
fn a_guard_forbid_wins_over_a_tenant_policy_that_errors() {
    let tenant = r#"@id("tenant_permits_all") permit(principal, action, resource);
        @id("tenant_overflows") forbid(principal, action, resource)
           when { context.input has repo && 9223372036854775807 + 1 > 0 };"#;
    let delete = call("github", "delete_repo", json!({"repo": "acme/api"}));
    let plain = engine(tenant, None);
    let out = plain.authorize(&chain(), &delete, now());
    assert_eq!(out.reason, "policy_error", "{out:?}");
    let guarded = engine(tenant, Some(guard(NO_DELETE)));
    let out = guarded.authorize(&chain(), &delete, now());
    assert_eq!(out.reason, "policy_deny", "{out:?}");
    assert_eq!(out.policy_ids, ["platform:no_delete"]);
    assert!(out.diagnostics.is_empty(), "{:?}", out.diagnostics);
    assert!(out.by_platform_guard());
}

/// What the guard reads is computed for the call as if a tenant policy read it: run usage,
/// per-user windows, argument taint and the argument names the case check covers.
#[test]
fn what_the_guard_reads_is_computed_for_the_call() {
    let tenant_reads_nothing = engine(PERMIT_ALL, None);
    assert!(!tenant_reads_nothing.tracks_usage());
    assert!(tenant_reads_nothing.user_window_kinds().is_empty());
    assert!(!tenant_reads_nothing.reads_arg_taint());

    let reads = guard(
        r#"@id("usage") forbid(principal, action, resource) when { context.usage.calls > 100 };
           @id("day") forbid(principal, action, resource) when { context.usage.user_window.day.calls > 1000 };
           @id("taint") forbid(principal, action, resource) when { context.args_contain_untrusted };
           @id("repo") forbid(principal, action == Action::"github/delete_repo", resource)
             when { context.input has repo && context.input.repo like "secret/*" };"#,
    );
    let guarded = tenant_reads_nothing.with_guard(Some(reads)).unwrap();
    assert!(guarded.tracks_usage());
    assert_eq!(guarded.usage_tracking_reasons(), ["policy"]);
    assert_eq!(guarded.user_window_kinds(), [attenuo_core::WindowKind::Day]);
    assert!(guarded.reads_arg_taint());
    // `Repo` differs only in case from the `repo` the guard reads (the catalog declares only
    // `path` for this tool).
    let sneaky = call("github", "read_file", json!({"Repo": "secret/x"}));
    assert_eq!(
        tenant_reads_nothing
            .authorize(&chain(), &sneaky, now())
            .reason,
        "policy_allow"
    );
    assert_eq!(
        guarded.authorize(&chain(), &sneaky, now()).reason,
        "argument_case_mismatch"
    );
    // And without a guard again, back to the tenant's reads.
    let none = guarded.with_guard(None).unwrap();
    assert!(!none.tracks_usage());
}

/// The list screen evaluates the guard too: a tool every call of which the guard forbids is
/// hidden, and a tool it forbids only for some arguments stays listed.
#[test]
fn the_list_screen_hides_what_the_guard_forbids() {
    let guarded = engine(
        PERMIT_ALL,
        Some(guard(
            r#"@id("no_delete") forbid(principal, action, resource) when { resource == Tool::"github/delete_repo" };
               @id("no_etc") forbid(principal, action, resource)
                 when { context.input has path && context.input.path like "/etc/*" };"#,
        )),
    );
    let tools = vec!["read_file".to_string(), "delete_repo".to_string()];
    assert_eq!(
        guarded.screen_tools(&chain(), "github", &tools),
        [ListScreen::Keep, ListScreen::Hide(HIDE_POLICY)]
    );
    assert_eq!(
        guarded.screen_tools_uncached(&chain(), "github", &tools),
        [ListScreen::Keep, ListScreen::Hide(HIDE_POLICY)]
    );
    let plain = engine(PERMIT_ALL, None);
    assert_eq!(
        plain.screen_tools(&chain(), "github", &tools),
        [ListScreen::Keep, ListScreen::Keep]
    );
}

/// A guard policy that errors for every call of a tool (whatever its arguments) hides that
/// tool, as a call of it is denied with `policy_error`: the screen fails closed on a guard
/// error. A tool the erroring policy does not reach stays listed.
#[test]
fn the_list_screen_hides_a_tool_whose_guard_evaluation_errors() {
    let guarded = engine(
        PERMIT_ALL,
        Some(guard(
            r#"@id("overflow") forbid(principal, action, resource)
                 when { resource == Tool::"github/delete_repo" && 9223372036854775807 + 1 > 0 };"#,
        )),
    );
    let delete = call("github", "delete_repo", json!({"repo": "acme/api"}));
    assert_eq!(
        guarded.authorize(&chain(), &delete, now()).reason,
        "policy_error"
    );
    let tools = vec!["read_file".to_string(), "delete_repo".to_string()];
    assert_eq!(
        guarded.screen_tools_uncached(&chain(), "github", &tools),
        [ListScreen::Keep, ListScreen::Hide(HIDE_POLICY)]
    );
    assert_eq!(
        guarded.screen_tools(&chain(), "github", &tools),
        [ListScreen::Keep, ListScreen::Hide(HIDE_POLICY)]
    );
}

/// The AuthZEN evaluation of the engine goes through the guard.
#[test]
fn an_authzen_evaluation_goes_through_the_guard() {
    let guarded = engine(PERMIT_ALL, Some(guard(NO_DELETE)));
    let req = attenuo_policy::authzen::to_request(
        &chain(),
        &call("github", "delete_repo", json!({"repo": "acme/api"})),
    );
    let resp = guarded.evaluate(&req, now()).unwrap();
    assert!(!resp.decision);
    let plain = engine(PERMIT_ALL, None);
    assert!(plain.evaluate(&req, now()).unwrap().decision);
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Single-tenant decisions are byte for byte the same with a guard that forbids nothing they
/// ask, or an empty one: every case of the shipped policy suites (`config/policies/*_test.yaml`)
/// gives the same decision, reason, policy ids and diagnostics, and still passes.
#[test]
fn single_tenant_decisions_are_unchanged_by_a_guard_that_does_not_apply() {
    let dir = repo_root().join("config/policies");
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.to_string_lossy().ends_with("_test.yaml"))
        .collect();
    files.sort();
    assert!(files.len() >= 5, "{files:?}");
    let never = guard(
        r#"@id("never") forbid(principal, action, resource)
           when { context.attenuo_tenant == "a-tenant-that-is-not-here" };"#,
    );
    let empty = guard("");
    assert!(empty.is_empty());
    let mut cases = 0;
    for file in files {
        let suite = TestFile::load(&file).unwrap();
        let engine = suite.build_engine().unwrap();
        let before = serde_json::to_string(&suite.run_with(&engine)).unwrap();
        for g in [&never, &empty] {
            let guarded = engine.with_guard(Some(Arc::clone(g))).unwrap();
            let report = suite.run_with(&guarded);
            assert!(
                report.cases.iter().all(|c| c.passed),
                "{}: {report:?}",
                file.display()
            );
            assert_eq!(
                serde_json::to_string(&report).unwrap(),
                before,
                "{}",
                file.display()
            );
            cases += report.cases.len();
        }
    }
    assert!(cases > 50, "{cases}");
}

/// Every place the engine evaluates a Cedar set goes through the guard: the only calls of
/// `is_authorized` and `is_authorized_partial` in the crate's code are in the functions listed
/// here, each of which evaluates the guard first or is reached only after it did. A new place
/// that evaluates a set fails this test until it is listed, after it was made to consult the
/// guard.
#[test]
fn every_cedar_evaluation_in_the_crate_consults_the_guard() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    // (file, enclosing function, how many calls in it)
    let allowed: &[(&str, &str, usize)] = &[
        // The guard alone, before the tenant's set.
        ("lib.rs", "guard_denies", 1),
        // The tenant's set, after `guard_denies` returned `None`.
        ("lib.rs", "evaluate_prepared", 1),
        // The relaxed set, called only from `evaluate_prepared` after the guard.
        ("lib.rs", "deny_or_ask", 1),
        // The list screen: the guard, then the tenant's set.
        ("screen.rs", "screen_denied", 2),
    ];
    let mut found: BTreeMap<(String, String), usize> = BTreeMap::new();
    for entry in std::fs::read_dir(&src).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|e| e != "rs") {
            continue;
        }
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let text = std::fs::read_to_string(&path).unwrap();
        // Unit tests may evaluate sets of their own.
        let code = match text.find("#[cfg(test)]\nmod ") {
            Some(at) => &text[..at],
            None => &text[..],
        };
        for (at, _) in code.match_indices(".is_authorized") {
            let before = &code[..at];
            let f = before.rfind("fn ").expect("inside a function");
            let fname: String = before[f + 3..]
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            *found.entry((name.clone(), fname)).or_default() += 1;
        }
    }
    let want: BTreeMap<(String, String), usize> = allowed
        .iter()
        .map(|(f, n, c)| (((*f).to_owned(), (*n).to_owned()), *c))
        .collect();
    assert_eq!(found, want);
    // And the order inside the two that evaluate both.
    let lib = std::fs::read_to_string(src.join("lib.rs")).unwrap();
    let body = &lib[lib.find("fn evaluate_prepared(").unwrap()..];
    let body = &body[..body.find("\n    }\n").unwrap()];
    assert!(
        body.find("self.guard_denies(prepared)").unwrap() < body.find(".is_authorized(").unwrap(),
        "evaluate_prepared consults the guard before the tenant's set"
    );
    assert_eq!(lib.matches("self.deny_or_ask(").count(), 1);
    let screen = std::fs::read_to_string(src.join("screen.rs")).unwrap();
    let body = &screen[screen.find("fn screen_denied(").unwrap()..];
    assert!(
        body.find("&guard.policies").unwrap() < body.find("without_approval").unwrap(),
        "screen_denied consults the guard before the tenant's set"
    );
}
