//! RFC 8707 resources in delegation tokens (ADR-0032): carried in `aud` after the audience,
//! kept or narrowed by an exchange, never widened, and refused by a verifier that reads `aud`
//! as a string only.

use std::collections::BTreeMap;

use attenuo_core::{AgentId, Capability, CapabilitySet, OriginatingUser};
use attenuo_token::{
    Claims, ExchangeRequest, IssueOptions, IssuedToken, Issuer, IssuerConfig, TokenError,
    MAX_RESOURCES,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{json, Value};
use time::macros::datetime;
use time::{Duration, OffsetDateTime};

const AUD: &str = "attenuo";
const GITHUB: &str = "https://attenuo.example/mcp/github";
const FILES: &str = "https://attenuo.example/mcp/files";

fn t0() -> OffsetDateTime {
    datetime!(2026-11-29 12:00 UTC)
}

fn issuer() -> Issuer {
    Issuer::generate(IssuerConfig {
        issuer: "https://attenuo.example".into(),
        audience: AUD.into(),
        max_depth: 4,
        default_ttl: Duration::minutes(10),
    })
}

fn user() -> OriginatingUser {
    OriginatingUser {
        subject: "user:alice".into(),
        issuer: "https://idp.example".into(),
        authenticated_at: datetime!(2026-11-29 11:00 UTC),
        attributes: BTreeMap::new(),
    }
}

fn caps() -> CapabilitySet {
    CapabilitySet::from_iter([
        Capability::new("github", "*"),
        Capability::new("files", "*"),
    ])
}

fn with(resources: &[&str]) -> IssueOptions {
    IssueOptions {
        resources: resources.iter().map(|r| (*r).to_owned()).collect(),
        ..IssueOptions::default()
    }
}

fn root(issuer: &Issuer, resources: &[&str]) -> Result<IssuedToken, TokenError> {
    issuer.issue_root_with(
        user(),
        AgentId::new("planner"),
        caps(),
        None,
        t0(),
        &with(resources),
    )
}

fn payload(token: &str) -> Value {
    let part = token.split('.').nth(1).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
}

fn claims(issuer: &Issuer, token: &str) -> Claims {
    issuer
        .verifier()
        .verify_ignoring_resources(token, t0())
        .unwrap()
        .claims
}

fn exchange(
    issuer: &Issuer,
    parent: &str,
    actor: &str,
    resources: &[&str],
) -> Result<IssuedToken, TokenError> {
    issuer.exchange_with(
        parent,
        AgentId::new(actor),
        CapabilitySet::from_iter([Capability::new("github", "read_file")]),
        None,
        t0(),
        &with(resources),
    )
}

#[test]
fn a_token_without_resources_has_a_string_aud_as_before_adr0032() {
    let issuer = issuer();
    let t = root(&issuer, &[]).unwrap();
    assert_eq!(payload(&t.token)["aud"], json!(AUD));
    assert!(t.resources.is_empty());
    let c = claims(&issuer, &t.token);
    assert_eq!(c.aud, AUD);
    assert!(!c.is_resource_bound());
    assert!(c.is_bound_to(GITHUB) && c.is_bound_to("anything"));
}

#[test]
fn resources_follow_the_audience_in_aud_sorted_and_once_adr0032() {
    let issuer = issuer();
    let one = root(&issuer, &[GITHUB]).unwrap();
    assert_eq!(payload(&one.token)["aud"], json!([AUD, GITHUB]));
    let c = claims(&issuer, &one.token);
    assert_eq!(c.aud, AUD);
    assert_eq!(c.resources, [GITHUB]);
    assert!(c.is_bound_to(GITHUB) && !c.is_bound_to(FILES));

    let two = root(&issuer, &[GITHUB, FILES, GITHUB]).unwrap();
    assert_eq!(payload(&two.token)["aud"], json!([AUD, FILES, GITHUB]));
    assert_eq!(two.resources, [FILES, GITHUB]);
    let c = claims(&issuer, &two.token);
    assert!(c.is_bound_to(GITHUB) && c.is_bound_to(FILES));
    assert!(!c.is_bound_to("https://attenuo.example/mcp/other"));
}

#[test]
fn the_token_format_refuses_some_resources_adr0032() {
    let issuer = issuer();
    let too_many: Vec<String> = (0..=MAX_RESOURCES)
        .map(|i| format!("https://r.example/{i}"))
        .collect();
    let too_many: Vec<&str> = too_many.iter().map(String::as_str).collect();
    let long = format!("https://r.example/{}", "a".repeat(2048));
    for bad in [&[""][..], &[AUD], &too_many, &[long.as_str()]] {
        assert!(
            matches!(root(&issuer, bad), Err(TokenError::InvalidResource(_))),
            "{:?}",
            bad.first()
        );
    }
}

#[test]
fn an_exchange_keeps_or_narrows_the_resources_and_never_widens_adr0032() {
    let issuer = issuer();
    let both = root(&issuer, &[GITHUB, FILES]).unwrap();
    // No `resource`: the parent's.
    let kept = exchange(&issuer, &both.token, "coder", &[]).unwrap();
    assert_eq!(claims(&issuer, &kept.token).resources, [FILES, GITHUB]);
    // One of the parent's: narrowed.
    let narrow = exchange(&issuer, &both.token, "reviewer", &[GITHUB]).unwrap();
    assert_eq!(claims(&issuer, &narrow.token).resources, [GITHUB]);
    // From the narrowed child, the other one is a widening.
    let err = exchange(&issuer, &narrow.token, "tester", &[FILES]).unwrap_err();
    assert!(
        matches!(&err, TokenError::ResourceNotInParent(r) if r == FILES),
        "{err}"
    );
    let err = exchange(&issuer, &narrow.token, "tester", &[GITHUB, FILES]).unwrap_err();
    assert!(matches!(err, TokenError::ResourceNotInParent(_)), "{err}");
    // A child of the narrowed child with no `resource` stays bound.
    let grandchild = exchange(&issuer, &narrow.token, "tester", &[]).unwrap();
    assert_eq!(claims(&issuer, &grandchild.token).resources, [GITHUB]);
}

#[test]
fn an_unbound_parent_may_have_a_bound_child_adr0032() {
    let issuer = issuer();
    let open = root(&issuer, &[]).unwrap();
    let child = exchange(&issuer, &open.token, "coder", &[FILES]).unwrap();
    assert_eq!(claims(&issuer, &child.token).resources, [FILES]);
    let unbound = exchange(&issuer, &open.token, "reviewer", &[]).unwrap();
    assert!(claims(&issuer, &unbound.token).resources.is_empty());
    assert_eq!(payload(&unbound.token)["aud"], json!(AUD));
}

#[test]
fn an_exchange_request_carries_its_resources_adr0032() {
    let issuer = issuer();
    let both = root(&issuer, &[GITHUB, FILES]).unwrap();
    let req = ExchangeRequest::from_json(json!({
        "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
        "subject_token": both.token,
        "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
        "actor": "coder",
        "authorization_details": [{"type": "attenuo_capabilities",
            "capabilities": [{"server": "github", "tool": "read_file"}]}],
        "resource": GITHUB,
    }))
    .unwrap();
    let resp = req.execute(&issuer, t0()).unwrap();
    assert_eq!(claims(&issuer, &resp.access_token).resources, [GITHUB]);
}

/// A verifier that reads `aud` as a string only, as every attenuo release before resource
/// indicators does, refuses a bound token rather than accept it without the binding.
#[test]
fn a_string_only_verifier_refuses_a_bound_token_adr0032() {
    #[derive(serde::Deserialize)]
    #[allow(dead_code)]
    struct OldClaims {
        aud: String,
    }
    let issuer = issuer();
    let bound = root(&issuer, &[GITHUB]).unwrap();
    let open = root(&issuer, &[]).unwrap();
    let old = |token: &str| serde_json::from_value::<OldClaims>(payload(token));
    assert!(old(&bound.token).is_err());
    assert!(old(&open.token).is_ok());
}

/// `aud` arrays that no issuer writes are refused: one member, empty, unsorted, a repeated
/// resource, or the audience among the resources.
#[test]
fn aud_arrays_are_read_strictly_adr0032() {
    let issuer = issuer();
    let t = root(&issuer, &[GITHUB]).unwrap();
    let base = payload(&t.token);
    let read = |aud: Value| {
        let mut p = base.clone();
        p["aud"] = aud;
        serde_json::from_value::<Claims>(p)
    };
    assert!(read(json!([AUD, FILES, GITHUB])).is_ok());
    for bad in [
        // One member: a token bound to no resource has a string `aud`.
        json!([AUD]),
        json!([]),
        json!([AUD, GITHUB, FILES]),
        json!([AUD, GITHUB, GITHUB]),
        json!([AUD, AUD]),
        json!([AUD, ""]),
        json!([AUD, 3]),
    ] {
        assert!(read(bad.clone()).is_err(), "{bad}");
    }
    // A string `aud` and a bound token's array serialize back as they came.
    let c = read(json!([AUD, FILES, GITHUB])).unwrap();
    assert_eq!(
        serde_json::to_value(&c).unwrap()["aud"],
        json!([AUD, FILES, GITHUB])
    );
}

/// `verify` refuses a bound token: a caller that does not say which endpoint it is at must not
/// accept one as if it were unbound. `verify_for` holds it to the named resource, exactly;
/// `verify_ignoring_resources` is the explicit opt-out. An unbound token passes all three.
#[test]
fn verify_enforces_resources_unless_told_not_to_adr0032() {
    let issuer = issuer();
    let v = issuer.verifier();
    let bound = root(&issuer, &[GITHUB]).unwrap().token;
    let open = root(&issuer, &[]).unwrap().token;
    assert!(matches!(
        v.verify(&bound, t0()),
        Err(TokenError::ResourceBound(None))
    ));
    assert!(v.verify_for(&bound, GITHUB, t0()).is_ok());
    for other in [
        FILES,
        "https://attenuo.example/mcp/github/",
        "https://ATTENUO.example/mcp/github",
    ] {
        assert!(
            matches!(v.verify_for(&bound, other, t0()), Err(TokenError::ResourceBound(Some(r))) if r == other),
            "{other}"
        );
    }
    assert!(v.verify_ignoring_resources(&bound, t0()).is_ok());
    assert!(v.verify(&open, t0()).is_ok());
    assert!(v.verify_for(&open, FILES, t0()).is_ok());
    assert!(v.verify_ignoring_resources(&open, t0()).is_ok());
}
