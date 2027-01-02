//! What a request body holds in memory until it is decided, for each unit it is counted as
//! ([`attenuo_proxy::request_body`]): the number the config reference gives for `[limits]
//! max_body_values` rests on it.

use std::collections::BTreeMap;

use attenuo_policy::{ArgType, ToolAttrs};
use attenuo_proxy::request_body::{Values, FREE_UNITS};
use tower::ServiceExt as _;

use super::*;
use crate::test_memory::measure;

const ADMIN: &str = "test-admin-token";
/// The most bytes that a body may hold for each of its units.
const MOST_A_UNIT: u64 = 1_200;

/// A server that allows `github/read_file`, and a token of a run for it.
async fn server() -> (tempfile::TempDir, Arc<AppState>, TenantCtx, HeaderMap) {
    let dir = tempfile::tempdir().unwrap();
    let policy = dir.path().join("policies.cedar");
    std::fs::write(
        &policy,
        "@id(\"reads\")\npermit(principal, action == Action::\"github/read_file\", resource);",
    )
    .unwrap();
    let mut cfg = crate::config::Config::default();
    cfg.issuer.private_key_pem_path = Some(dir.path().join("keys/issuer.pem"));
    cfg.policy.policies_path = Some(policy);
    cfg.policy.catalog = BTreeMap::from([(
        "github".to_owned(),
        BTreeMap::from([(
            "read_file".to_owned(),
            ToolAttrs::new()
                .with_input("repo", ArgType::String)
                .readonly(true),
        )]),
    )]);
    cfg.audit.sqlite_path = ":memory:".into();
    cfg.admin.token = Some(ADMIN.into());
    cfg.dev.allow_root_mint = true;
    let (router, state) = crate::build(&cfg).unwrap();
    let body = json!({
        "subject": "alice",
        "issuer": "https://idp.example",
        "agent": "planner",
        "capabilities": ["github:read_file"],
    });
    let request = Request::post("/admin/root-token")
        .header("authorization", format!("Bearer {ADMIN}"))
        .header("content-type", "application/json")
        .body(axum::body::Body::from(body.to_string()))
        .unwrap();
    let answer = router.oneshot(request).await.unwrap();
    assert_eq!(answer.status(), StatusCode::OK);
    let answer = axum::body::to_bytes(answer.into_body(), 1 << 20)
        .await
        .unwrap();
    let answer: Value = serde_json::from_slice(&answer).unwrap();
    let bearer = format!("Bearer {}", answer["access_token"].as_str().unwrap());
    let headers = HeaderMap::from_iter([(header::AUTHORIZATION, bearer.parse().unwrap())]);
    let tenant = TenantCtx::of(state.tenants().default_tenant().clone());
    (dir, state, tenant, headers)
}

/// The units of `body`, and the most bytes it holds while it is read and decided, its own
/// included. Every evaluation of it is allowed.
async fn cost(
    (state, tenant, headers): (&Arc<AppState>, &TenantCtx, &HeaderMap),
    body: String,
    entries: usize,
) -> (u64, u64) {
    let body = Bytes::from(body);
    let mut values = Values::of(headers);
    values.read(&body);
    let units = values.units(body.len());
    let peps = PepKeys::fetch(state, tenant, headers, &body, true, None).await;
    let waits = Arc::new(());
    let asker = Asker(Arc::downgrade(&waits));
    let bearer = bearer_auth(state, tenant, headers, None, EVALUATIONS_PATH).unwrap();
    let (answer, peak, _) = measure(|| {
        let batch = read_batch(state, &body)?;
        evaluate_batch(state, tenant, headers, batch, bearer, &peps, &asker)
    });
    let answer = answer.unwrap();
    let all = match answer["evaluations"].as_array() {
        Some(all) => all.clone(),
        None => vec![answer],
    };
    assert_eq!(all.len(), entries.max(1));
    for one in &all {
        assert_eq!(one["decision"], true, "{one}");
    }
    (units, peak + body.len() as u64)
}

/// An evaluation of `input`, or, with `entries`, a batch of them that has it as its default.
fn body(input: &str, entries: usize) -> String {
    let list = match entries {
        0 => String::new(),
        n => format!(",\"evaluations\":[{}]", vec!["{}"; n].join(",")),
    };
    format!(
        "{{\"subject\":{{\"type\":\"agent\",\"id\":\"\"}},\"action\":{{\"name\":\"read_file\"}},\
         \"resource\":{{\"type\":\"tool\",\"id\":\"github/read_file\",\
         \"properties\":{{\"server\":\"github\"}}}},\
         \"context\":{{\"input\":{{\"repo\":\"x\",\"z\":{input}}}}}{list}}}"
    )
}

fn list(of: &str, n: usize) -> String {
    format!("[{}]", vec![of; n].join(","))
}

/// The dearest shapes that were found, each for what it is counted as.
#[tokio::test]
async fn a_body_holds_no_more_than_its_units_say() {
    let (_dir, state, tenant, headers) = server().await;
    let on = (&state, &tenant, &headers);
    let nested = |open: &str, end: &str| {
        let deep = 100;
        format!("{}0{}", open.repeat(deep), end.repeat(deep))
    };
    let shapes = [
        ("numbers", list("0", 20_000)),
        ("lists of one", list("[0]", 10_000)),
        ("lists in each other", list(&nested("[", "]"), 200)),
        ("objects of one", list("{\"a\":0}", 5_000)),
        ("objects of one, no integer", list("{\"a\":0.5}", 5_000)),
        ("objects in each other", list(&nested("{\"a\":", "}"), 100)),
        ("objects of a list", list("{\"a\":[0]}", 5_000)),
        ("texts", list("\"a\"", 20_000)),
        ("one text", format!("\"{}\"", "ab cd ".repeat(400_000))),
        (
            "one text, escaped",
            format!("\"{}\"", "\\u00e9".repeat(400_000)),
        ),
    ];
    let mut dear = Vec::new();
    for (name, input) in shapes {
        let (units, held) = cost(on, body(&input, 0), 0).await;
        println!("{name}: {units} units, {} bytes each", held / units);
        if held > units * MOST_A_UNIT {
            dear.push((name, held / units));
        }
    }
    assert!(dear.is_empty(), "{dear:?}");
}

/// What is held beside a call while its arguments are made ready to be looked up in what the run
/// has read: the texts of an argument, the JSON in them, and the forms they are compared in. No
/// more than the config reference says for each core, however long the argument is. A call that is
/// short enough to go without a turn holds no more than a short body may.
#[test]
fn the_texts_of_an_argument_are_compared_in_bounded_memory() {
    const MOST: u64 = 70 * 1024 * 1024;
    const SHORT: u64 = FREE_UNITS * MOST_A_UNIT;
    let json = |of: &str, n: usize| json!(format!("[{}]", vec![of; n].join(",")));
    let shapes = [
        ("JSON in a text, lists", json("[0]", 1_000_000)),
        ("JSON in a text, texts", json("\"a\"", 1_200_000)),
        ("JSON in a text, texts of nothing", json("\"\"", 1_200_000)),
        (
            "JSON in a text, texts that grow",
            json("\"\u{fdfa}\"", 500_000),
        ),
        ("texts", json!(vec!["a b"; 100_000])),
        ("one text", json!("ab cd ".repeat(600_000))),
        ("one text that grows", json!("\u{fdfa}".repeat(600_000))),
        (
            "one that is read in two ways",
            json!("\u{fdfa}\u{200b}".repeat(300_000)),
        ),
    ];
    let mut dear = Vec::new();
    for (name, input) in shapes {
        let (_, peak, _) = measure(|| attenuo_core::fingerprint::fingerprints_up_to(&input, 2_000));
        println!("{name}: {} MiB", peak >> 20);
        if peak > MOST {
            dear.push((name, peak));
        }
    }
    let short = crate::authz::SHORT_TEXTS;
    for (name, input) in [
        ("JSON in a text, texts", json("\"a\"", short / 4 - 1)),
        ("one text that grows", json!("\u{fdfa}".repeat(short / 3))),
        ("texts that grow", json!(vec!["\u{fdfa}"; short / 3])),
    ] {
        let (_, peak, _) = measure(|| attenuo_core::fingerprint::fingerprints_up_to(&input, 8_000));
        println!("short, {name}: {} KiB", peak >> 10);
        if peak > SHORT {
            dear.push((name, peak));
        }
    }
    assert!(dear.is_empty(), "{dear:?}");
}

/// The entries of a batch share its defaults: what is kept of each allowed one until the answer
/// does not grow with them.
#[tokio::test]
async fn a_batch_does_not_hold_its_defaults_for_each_entry() {
    let (_dir, state, tenant, headers) = server().await;
    let on = (&state, &tenant, &headers);
    let input = list("[0]", 10_000);
    let (_, one) = cost(on, body(&input, 1), 1).await;
    let (units, all) = cost(on, body(&input, 64), 64).await;
    println!("one entry {one}, 64 entries {all}, {} a unit", all / units);
    assert!(all < one + one / 4, "{one} {all}");
}

/// Entries under one chain keep it once, and each is checked under its own.
#[test]
fn entries_under_one_chain_keep_it_once() {
    let now = time::OffsetDateTime::now_utc();
    let chain = |lease: &str| {
        DelegationChain::root(
            attenuo_core::OriginatingUser {
                subject: "alice".into(),
                issuer: "idp".into(),
                authenticated_at: now,
                attributes: Default::default(),
            },
            attenuo_core::AgentId::new("planner"),
            attenuo_core::CapabilitySet::from_iter([attenuo_core::Capability::new(
                "github",
                "read_file",
            )]),
            now,
            time::Duration::hours(1),
            attenuo_core::LeaseId::new(lease),
        )
        .unwrap()
    };
    let (one, other) = (chain("l1"), chain("l2"));
    let mut kept = Vec::new();
    for (i, chain) in [&one, &other, &one, &other].into_iter().enumerate() {
        let allowed = Allowed {
            chain: chain.clone(),
            call: ToolCall::new("github", "read_file", json!({})),
            decision_id: uuid::Uuid::new_v4(),
            pep_authenticated: false,
        };
        let allowed = allowed.keep(&kept);
        assert_eq!(*allowed.chain, *chain);
        kept.push((i, allowed));
    }
    assert!(Arc::ptr_eq(&kept[0].1.chain, &kept[2].1.chain));
    assert!(Arc::ptr_eq(&kept[1].1.chain, &kept[3].1.chain));
}
