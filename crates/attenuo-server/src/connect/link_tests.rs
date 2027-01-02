//! The note of a link: what it is bound to, and what each byte of it does.

use attenuo_audit::ConnectionUser;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;

use super::*;

const NOW: i64 = 1_800_000_000;
const TERM: u64 = 3;
const ALICE: (&str, &str) = ("https://idp.test", "1001");

fn user((issuer, key): (&str, &str)) -> ConnectionUser {
    ConnectionUser::new(issuer, key).unwrap()
}

/// A link for Alice at the tool `tracker` of `acme`.
fn alices(key: &LinkKey) -> String {
    key.make(TERM, NOW, "acme", "tracker", ALICE)
}

/// What Alice's own page says of `e` at `NOW`.
fn at_alice(key: &LinkKey, e: &str) -> Option<Whose> {
    key.check(TERM, NOW, "acme", "tracker", e, &user(ALICE))
}

/// The note, signed anew with the outer tag of `tenant` and `provider`.
fn signed(key: &LinkKey, tenant: &str, provider: &str, before: &[u8]) -> String {
    let tag = outer_tag(&key.0.in_term(TERM), tenant, provider, before);
    b64(&[before, &tag].concat())
}

#[test]
fn a_link_has_76_characters_and_is_its_users() {
    let key = LinkKey::new();
    let e = alices(&key);
    assert_eq!(e.len(), E_CHARS);
    assert_eq!(at_alice(&key, &e), Some(Whose::Theirs));
    // It works as often as it is opened, and no two are the same.
    assert_eq!(at_alice(&key, &e), Some(Whose::Theirs));
    assert_ne!(alices(&key), e);
    // Nobody is named in it.
    let note = URL_SAFE_NO_PAD.decode(&e).unwrap();
    assert_eq!((note.len(), note[0]), (NOTE_BYTES, FORMAT));
    for name in ["1001", "idp", "acme", "tracker"] {
        let mut parts = note.windows(name.len());
        assert!(!parts.any(|part| part == name.as_bytes()), "{name}");
    }
}

#[test]
fn a_link_is_another_users_when_the_issuer_or_the_key_differs() {
    let key = LinkKey::new();
    let e = alices(&key);
    for other in [
        ("https://idp.test", "1002"),
        ("https://other.test", "1001"),
        ("https://idp.test1", "001"),
        ("https://idp.test/", "1001"),
    ] {
        let whose = key.check(TERM, NOW, "acme", "tracker", &e, &user(other));
        assert_eq!(whose, Some(Whose::Another), "{other:?}");
    }
}

#[test]
fn a_link_is_good_at_its_tool_of_its_tenant_in_its_term_and_process_only() {
    let key = LinkKey::new();
    let e = alices(&key);
    let check = |key: &LinkKey, term, tenant: &str, provider: &str| {
        key.check(term, NOW, tenant, provider, &e, &user(ALICE))
    };
    assert_eq!(check(&key, TERM, "acme", "tracker"), Some(Whose::Theirs));
    assert_eq!(check(&key, TERM, "globex", "tracker"), None);
    assert_eq!(check(&key, TERM, "acme", "wiki"), None);
    assert_eq!(check(&key, TERM, "acmet", "racker"), None);
    assert_eq!(check(&key, TERM + 1, "acme", "tracker"), None);
    assert_eq!(check(&key, TERM - 1, "acme", "tracker"), None);
    assert_eq!(check(&LinkKey::new(), TERM, "acme", "tracker"), None);
}

#[test]
fn a_link_ends_after_fifteen_minutes() {
    let key = LinkKey::new();
    let e = alices(&key);
    let at = |now| key.check(TERM, now, "acme", "tracker", &e, &user(ALICE));
    assert_eq!(at(NOW + LINK_SECONDS - 1), Some(Whose::Theirs));
    assert_eq!(at(NOW + LINK_SECONDS), None);
    // The clock went back, by a minute and by more.
    assert_eq!(at(NOW - 60), Some(Whose::Theirs));
    assert_eq!(at(NOW - 61), None);
}

/// Each bit of each byte counts, and so does each character of the text.
#[test]
fn a_changed_link_is_none() {
    let key = LinkKey::new();
    let e = alices(&key);
    let note = URL_SAFE_NO_PAD.decode(&e).unwrap();
    for at in 0..note.len() {
        for bit in 0..8 {
            let mut other = note.clone();
            other[at] ^= 1 << bit;
            assert_eq!(at_alice(&key, &b64(&other)), None, "byte {at}, bit {bit}");
        }
    }
    for other in [
        String::new(),
        e[..E_CHARS - 1].to_owned(),
        format!("{e}A"),
        format!("{e}="),
        format!("{e}&"),
        "A".repeat(E_CHARS),
        b64(&note[1..]),
        b64(&[&note[..], &[0]].concat()),
        STANDARD_WITH_OTHER_SIGNS.to_owned(),
    ] {
        assert_eq!(at_alice(&key, &other), None, "{other}");
    }
}

/// Of the length of a note, in the alphabet that base64url does not have.
const STANDARD_WITH_OTHER_SIGNS: &str =
    "++++////++++////++++////++++////++++////++++////++++////++++////++++////++++";

/// What only the user's tag holds: with an outer tag made anew, a changed part is still found, and
/// the format and the time are looked at too.
#[test]
fn the_users_tag_covers_the_tenant_the_tool_the_random_bytes_and_the_time() {
    let key = LinkKey::new();
    let note = URL_SAFE_NO_PAD.decode(alices(&key)).unwrap();
    let before = &note[..NOTE_BYTES - TAG];
    let again = signed(&key, "acme", "tracker", before);
    assert_eq!(at_alice(&key, &again), Some(Whose::Theirs));

    let with = |at: usize, byte: u8| {
        let mut other = before.to_vec();
        other[at] = byte;
        at_alice(&key, &signed(&key, "acme", "tracker", &other))
    };
    assert_eq!(with(0, 2), None, "another format");
    assert_eq!(with(1, !before[1]), Some(Whose::Another), "a random byte");
    // One second earlier: still good, and not what the user's tag says.
    let last = 1 + RANDOM + 7;
    assert_eq!(with(last, before[last] ^ 1), Some(Whose::Another));
    assert_eq!(with(1 + RANDOM, 1), None, "far in the future");
    assert_eq!(with(1 + RANDOM, 0x80), None, "far in the past");

    for (tenant, provider) in [("globex", "tracker"), ("acme", "wiki")] {
        let e = signed(&key, tenant, provider, before);
        let whose = key.check(TERM, NOW, tenant, provider, &e, &user(ALICE));
        assert_eq!(whose, Some(Whose::Another), "{tenant} {provider}");
    }
}

/// Neither tag is the other one, and they have keys of one term.
#[test]
fn the_two_tags_have_labels_of_their_own() {
    let key = LinkKey::new().0.in_term(TERM);
    let one = tag(&key, &json!({"form": USER_TAG, "tenant": "acme"}));
    let other = tag(&key, &json!({"form": OUTER_TAG, "tenant": "acme"}));
    assert_ne!(one, other);
}
