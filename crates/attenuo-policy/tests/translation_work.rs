//! What the engine builds in memory for one decision follows the size of the arguments: a value
//! that is taken costs the same whatever the name it stands under. Counted in bytes asked of the
//! allocator, not in time.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use attenuo_core::{
    AgentId, Capability, CapabilitySet, DelegationChain, LeaseId, OriginatingUser, ToolCall,
};
use attenuo_policy::{
    ArgType, PolicyEngine, PolicyEngineBuilder, ToolAttrs, ToolCatalog, MAX_NAME_BYTES,
    REASON_POLICY_ALLOW,
};
use serde_json::{json, Map, Value};
use time::macros::datetime;
use time::{Duration, OffsetDateTime};

thread_local! {
    static ASKED: Cell<u64> = const { Cell::new(0) };
}

/// The system allocator, with a count of the bytes each thread asked for.
struct Counting;

fn count(bytes: usize) {
    // Not counted while the thread ends.
    let _ = ASKED.try_with(|asked| asked.set(asked.get() + bytes as u64));
}

// SAFETY: every call goes to `System` with the arguments it came with.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(layout.size());
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        count(layout.size());
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        count(size.saturating_sub(layout.size()));
        unsafe { System.realloc(ptr, layout, size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// The default of `[proxy] max_request_body_bytes`.
const BODY: usize = 4 * 1024 * 1024;

fn now() -> OffsetDateTime {
    datetime!(2026-12-25 12:00 UTC)
}

fn chain(attributes: Value) -> DelegationChain {
    DelegationChain::root(
        OriginatingUser {
            subject: "alice".into(),
            issuer: "https://idp.example".into(),
            authenticated_at: now(),
            attributes: serde_json::from_value(attributes).unwrap(),
        },
        AgentId::new("planner"),
        CapabilitySet::from_iter([Capability::new("ops", "*")]),
        now(),
        Duration::hours(1),
        LeaseId::new("l1"),
    )
    .unwrap()
}

/// An engine that allows every call, to a tool whose input `declared` is a set of decimals.
fn engine(declared: &str) -> PolicyEngine {
    let decimals = ArgType::Set(Box::new(ArgType::Decimal));
    PolicyEngineBuilder::new()
        .with_catalog(ToolCatalog::new().with(
            "ops",
            "import",
            ToolAttrs::new().with_input(declared, decimals),
        ))
        .with_policies_str("permit(principal, action, resource);")
        .build()
        .unwrap()
}

/// The bytes asked for by one decision, which allows the call.
fn asked(engine: &PolicyEngine, chain: &DelegationChain, arguments: Value) -> u64 {
    let call = ToolCall::new("ops", "import", arguments);
    let before = ASKED.with(Cell::get);
    let outcome = engine.authorize(chain, &call, now());
    let after = ASKED.with(Cell::get);
    assert_eq!(outcome.reason, REASON_POLICY_ALLOW, "{outcome:?}");
    after - before
}

/// The longest name the catalog can declare (its quotes count), near the longest a call may use.
fn long_name() -> String {
    "n".repeat(MAX_NAME_BYTES - 2)
}

/// The most that a longer name may add: the name is copied into the request and into Cedar's
/// context, a fixed number of times.
const FOR_ONE_NAME: u64 = 64 * MAX_NAME_BYTES as u64;

#[test]
fn a_value_costs_the_same_under_a_long_name_and_a_short_one() {
    let chain = chain(json!({}));
    // As many numbers as the body holds. A sixteenth of it for the others: the test is slow
    // without optimisation, and what a name adds for each element shows at any number of them.
    let numbers = json!(vec![1; BODY / 2]);
    let part = BODY / 16;
    let decimals = json!(vec![0.5; part / 4]);
    let pairs = json!(vec![json!([1]); part / 4]);
    let records = json!(vec![json!({"k": 1}); part / 8]);
    let members: Map<String, Value> = (0..part / 12)
        .map(|i| (format!("{i:07}"), json!(1)))
        .collect();
    for (kind, value, declared) in [
        ("numbers", numbers, false),
        ("decimals of a declared set", decimals, true),
        ("arrays in an array", pairs, false),
        ("records in an array", records, false),
        ("members of a record", Value::Object(members), false),
    ] {
        let of = |name: String| {
            let engine = engine(if declared { &name } else { "other" });
            asked(&engine, &chain, json!({ name: value }))
        };
        let (short, long) = (of("n".into()), of(long_name()));
        assert!(
            long <= short + FOR_ONE_NAME,
            "{kind}: {long} bytes under a long name, {short} under a short one"
        );
    }
}

/// The same for the names inside: each level of a nested value adds what its own name takes.
#[test]
fn a_value_costs_the_same_at_the_end_of_a_long_path() {
    let (engine, chain) = (engine("other"), chain(json!({})));
    let numbers = vec![1; BODY / 32];
    let nested = |name: &str| {
        (0..32).fold(json!(numbers), |inner, _| {
            Value::Object(Map::from_iter([(name.to_owned(), inner)]))
        })
    };
    let short = asked(&engine, &chain, json!({ "a": nested("n") }));
    let long = asked(&engine, &chain, json!({ "a": nested(&long_name()) }));
    assert!(
        long <= short + 32 * FOR_ONE_NAME,
        "{long} bytes at the end of a long path, {short} of a short one"
    );
}

/// The user's attributes are translated in the same way. Their names have no bound here.
#[test]
fn a_user_attribute_costs_the_same_under_a_long_name_and_a_short_one() {
    let engine = engine("other");
    let of = |name: String| {
        let chain = chain(json!({ name: vec![1; 100_000] }));
        asked(&engine, &chain, json!({}))
    };
    let (short, long) = (of("n".into()), of(long_name()));
    assert!(
        long <= short + FOR_ONE_NAME,
        "{long} bytes under a long name, {short} under a short one"
    );
}
