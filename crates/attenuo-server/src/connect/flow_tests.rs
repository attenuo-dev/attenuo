//! The cookie of a flow and the verifier made from it. The flow as a whole is tested through a
//! server (`tenancy/connect_flow_tests.rs`).

use super::*;

#[test]
fn a_flow_has_a_cookie_of_its_own_in_each_tenant() {
    let (one, other) = (sha256(b"one"), sha256(b"other"));
    let name = cookie_name("acme", &one);
    let id = "7692c3ad3540bb80";
    assert_eq!(name, format!("__Host-attenuo-connect-to.acme.{id}"));
    assert!(name.starts_with(&cookie_prefix("acme")));
    assert_ne!(name, cookie_name("acme", &other));
    assert_ne!(name, cookie_name("globex", &one));
    // The cookies of no tenant begin as those of another.
    assert!(!cookie_name("acme-2", &one).starts_with(&cookie_prefix("acme")));
}

#[test]
fn the_verifier_comes_from_the_whole_cookie() {
    let made = |value: &str| verifier(value).expose().to_owned();
    // RFC 7636 section 4.1: 43 to 128 characters.
    assert_eq!(made("value").len(), 43);
    assert_eq!(made("value"), made("value"));
    assert_ne!(made("value"), made("valuf"));
    // It is not what another label gives.
    assert_ne!(made("value"), derived_value(b"another\0", "value"));
}

#[test]
fn a_cookie_says_when_its_flow_ends() {
    let value = [&1_800_000_600_i64.to_be_bytes()[..], &[7; 32]].concat();
    assert_eq!(ends_by_cookie(&value), Some(1_800_000_600));
    assert_eq!(ends_by_cookie(&value[..39]), None);
    assert_eq!(ends_by_cookie(&[&value[..], &[0]].concat()), None);
    assert_eq!(ends_by_cookie(&[]), None);
}
