//! What the body of a token request holds in memory until it is answered, for each unit it is
//! counted as ([`attenuo_proxy::request_body`]), as `authzen_cost_tests.rs` has it for the
//! AuthZEN routes. Here anyone can be the caller.

use attenuo_proxy::request_body::{Values, FREE_UNITS};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use futures_util::FutureExt as _;
use sha2::Digest as _;

use super::*;
use crate::clientauth::FetchedKey;
use crate::config::AgentConfig;
use crate::test_memory::measure;

/// The most bytes that a body may hold for each of its units.
const MOST_A_UNIT: u64 = 1_200;
/// The secret of the agent `coder`.
const SECRET: &str = "not-a-secret-of-anyone";

fn server() -> (tempfile::TempDir, Arc<AppState>, TenantCtx) {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = crate::config::Config::default();
    cfg.issuer.private_key_pem_path = Some(dir.path().join("keys/issuer.pem"));
    cfg.audit.sqlite_path = ":memory:".into();
    cfg.agents = vec![AgentConfig::with_secret_sha256(
        "coder",
        hex::encode(sha2::Sha256::digest(SECRET.as_bytes())),
    )];
    let (_, state) = crate::build(&cfg).unwrap();
    let tenant = TenantCtx::of(state.tenants().default_tenant().clone());
    (dir, state, tenant)
}

/// The units of `body`, and the most bytes it holds while it is read and answered, its own
/// included, and what is wrong with it: the steps of [`exchange`] for it, on one thread. The actor token is kept, as it is
/// while a key for it is fetched.
fn cost(
    (state, tenant): (&Arc<AppState>, &TenantCtx),
    form: bool,
    body: String,
) -> (u64, u64, String) {
    let body = Bytes::from(body);
    let of = match form {
        true => "application/x-www-form-urlencoded",
        false => "application/json",
    };
    let headers = HeaderMap::from_iter([(header::CONTENT_TYPE, of.parse().unwrap())]);
    let mut values = Values::of(&headers);
    values.read(&body);
    let now = state.now();
    let clients = tenant.clients.snapshot();
    let (answer, peak, _) = measure(|| {
        let mut value = parse_body(&headers, &body)?;
        let actor = take_actor_token(&mut value, state.actor_auth)?;
        let read = actor.as_deref().map(attenuo_token::jose::unverified);
        if let Some(token) = &actor {
            let verified = tenant.actor_trust.verify(token, now).now_or_never();
            assert!(matches!(verified, Some(Err(_))), "{verified:?}");
        }
        let keys = (&clients.agents, &FetchedKey::none(), None);
        let answer = exchange_sync(state, tenant, &headers, value, None, keys, None, now);
        drop(read);
        answer
    });
    let wrong = answer.expect_err("the subject token is none").detail;
    (values.units(body.len()), peak + body.len() as u64, wrong)
}

/// A token exchange with `more`, as a form or as JSON.
fn body(form: bool, more: &str) -> String {
    let given = [
        (
            "grant_type",
            "urn:ietf:params:oauth:grant-type:token-exchange",
        ),
        ("subject_token_type", "urn:ietf:params:oauth:token-type:jwt"),
        ("subject_token", "x.y.z"),
        ("actor", "coder"),
        ("client_id", "coder"),
        ("client_secret", SECRET),
    ];
    match form {
        true => {
            given
                .iter()
                .map(|(k, v)| format!("{k}={v}&"))
                .collect::<String>()
                + more
        }
        false => {
            let given: String = given
                .iter()
                .map(|(k, v)| format!("\"{k}\":\"{v}\","))
                .collect();
            format!("{{{given}{more}}}")
        }
    }
}

/// What `of` gives for each number below `n`, with `by` between them.
fn each(n: usize, of: impl Fn(usize) -> String, by: &str) -> String {
    (0..n).map(of).collect::<Vec<_>>().join(by)
}

fn details(n: usize, capability: impl Fn(usize) -> String) -> String {
    format!(
        "\"authorization_details\":[{{\"type\":\"{AUTHORIZATION_DETAILS_TYPE}\",\
         \"capabilities\":[{}]}}]",
        each(n, capability, ",")
    )
}

/// A JWT that nobody signed, its header and its claims as large as they may be.
fn token(claims: &str, n: usize) -> String {
    let part = |of: &str, n: usize| {
        URL_SAFE_NO_PAD.encode(format!("{{\"a\":[{}]}}", vec![of; n].join(",")))
    };
    format!("{}.{}.eA", part("{\"\":0}", 65), part(claims, n))
}

#[test]
fn the_body_of_a_token_request_holds_no_more_than_its_units_say() {
    let (_dir, state, tenant) = server();
    let on = (&state, &tenant);
    let n = 20_000;
    let words = |name: &str, word: &str, by: &str| format!("{name}={}", vec![word; n].join(by));
    let shapes = [
        ("form, words of may_act", true, words("may_act", "a", "+")),
        (
            "form, may_act, white",
            true,
            words("may_act", "a", "\u{3000}"),
        ),
        (
            "form, words of scope",
            true,
            format!("scope={}", each(n, |i| format!("a:{i}"), "+")),
        ),
        (
            "form, resources",
            true,
            words("resource", "a", "&resource="),
        ),
        (
            "form, one field",
            true,
            format!("a={}", "b".repeat(2_000_000)),
        ),
        (
            "capabilities",
            false,
            details(n / 4, |i| format!("{{\"server\":\"a\",\"tool\":\"{i}\"}}")),
        ),
        (
            "constraints",
            false,
            details(n / 8, |i| {
                format!(
                    "{{\"server\":\"a\",\"tool\":\"{i}\",\"constraints\":\
                     {{\"c\":{{\"op\":\"equals\",\"value\":0}}}}}}"
                )
            }),
        ),
        ("no capabilities", false, details(n, |_| "\"a:b\"".into())),
        (
            "resources",
            false,
            format!("\"resource\":[{}]", vec!["\"a\""; n].join(",")),
        ),
        (
            "may_act",
            false,
            format!("\"may_act\":[{}]", vec!["\"a\""; n].join(",")),
        ),
        (
            "another member",
            false,
            format!("\"a\":[{}]", vec!["{\"a\":0}"; n / 3].join(",")),
        ),
    ];
    let mut dear = Vec::new();
    for (name, form, more) in shapes {
        let one = details(1, |_| "{\"server\":\"a\",\"tool\":\"b\"}".into());
        let more = match (
            more.contains("capabilities") || more.contains("scope="),
            form,
        ) {
            (true, _) => more,
            (_, true) => more + "&scope=a:b",
            (_, false) => format!("{more},{one}"),
        };
        let (units, held, wrong) = cost(on, form, body(form, &more));
        // Each goes as far as the subject token, which is none, or the check of its resources.
        let far = wrong.contains("malformed token") || wrong.contains("without `resource`");
        assert!(far || name == "no capabilities", "{name}: {wrong}");
        println!(
            "{name}: {units} units, {} bytes each, {wrong}",
            held / units
        );
        if held > units * MOST_A_UNIT {
            dear.push((name, held / units));
        }
    }
    assert!(dear.is_empty(), "{dear:?}");
}

/// The JSON in a token is text for the count. What is held of it is bounded, so that a short body
/// with the dearest tokens stays within what a free body may hold.
#[test]
fn the_tokens_of_a_short_body_hold_no_more_than_a_free_body_may() {
    let (_dir, state, tenant) = server();
    for (name, claims, n) in [
        ("objects", "{\"\":0}", 660),
        ("lists", "[0]", 990),
        ("lists of nothing", "[]", 990),
        ("texts", "\"a\"", 1_990),
    ] {
        let token = token(claims, n);
        attenuo_token::jose::unverified(&token).expect("as large as it may be");
        let more = format!(
            "\"actor_token\":\"{token}\",\
             \"actor_token_type\":\"{ACTOR_TOKEN_TYPE}\",\
             \"client_assertion\":\"{token}\",\
             \"client_assertion_type\":\"{}\"",
            clientauth::CLIENT_ASSERTION_TYPE
        );
        let body = body(false, &more).replace("x.y.z", &token);
        let (units, held, _) = cost((&state, &tenant), false, body);
        println!("tokens of {name}: {units} units, {held} bytes");
        assert!(
            units <= FREE_UNITS && held <= FREE_UNITS * MOST_A_UNIT,
            "{name}: {held}"
        );
    }
    let many = token("{\"\":0}", 700);
    let why = attenuo_token::jose::unverified(&many).unwrap_err();
    assert_eq!(why.what, "payload has too many JSON values");
}

/// A form has no more values than it is counted as, whatever its fields are made of.
#[test]
fn a_form_is_counted_as_no_less_than_what_is_made_of_it() {
    fn made(v: &Value) -> usize {
        1 + match v {
            Value::Array(all) => all.iter().map(made).sum(),
            Value::Object(all) => all.values().map(|v| 1 + made(v)).sum(),
            _ => 0,
        }
    }
    let of_form = HeaderMap::from_iter([(
        header::CONTENT_TYPE,
        "application/x-www-form-urlencoded".parse().unwrap(),
    )]);
    for name in ["may_act", "authorization_details", "other"] {
        for field in [
            "a b\tc\u{a0}d\u{1680}e\u{2003}f\u{2028}g\u{3000}h".to_owned(),
            "[[],[1,{\"a\":{\"b\":\"c d\"}}],{}]".to_owned(),
            " {\"a\":[0,0]}".to_owned(),
            vec!["x"; 500].join("  "),
        ] {
            let encoded: String = field.bytes().map(|b| format!("%{b:02x}")).collect();
            for field in [field.replace(' ', "+"), encoded] {
                let form = Bytes::from(format!("{name}={field}&resource=a&resource=b"));
                let Ok(value) = form_to_json(&form) else {
                    continue;
                };
                let mut values = Values::of(&of_form);
                values.read(&form);
                assert!(values.count() >= made(&value), "{form:?}: {value}");
            }
        }
    }
}
