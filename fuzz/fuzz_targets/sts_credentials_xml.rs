//! The strict extractor of the credentials in an STS answer (`cloud::aws::xml`, ADR-0041), on
//! the raw input and on answers built from it.
//!
//! Properties beyond "no panic":
//!
//! 1. A document that is accepted is at most 64 KiB, holds no `&` and no `<!`, and holds the
//!    start tag of each of the four elements, and of the three around them, exactly once. Each
//!    value is a part of the document, not empty, with no whitespace, control character, `<`
//!    or `&` in it.
//! 2. An answer with four plain values reads back exactly those, whatever their order, the
//!    whitespace around them, and other elements beside them. The same answer with an element
//!    given twice, left out or put in another place, with the four values split over two
//!    parents, with a second parent that is empty, or with a `DOCTYPE` before it, is refused.
//! 3. A refusal is a fixed text: `Err` holds a `&'static str`.
#![no_main]

use arbitrary::Arbitrary;
use attenuo_server::cloud::aws::xml::{sts_credentials, MAX_DOCUMENT};
use libfuzzer_sys::fuzz_target;

const NAMES: [&str; 4] = [
    "AccessKeyId",
    "SecretAccessKey",
    "SessionToken",
    "Expiration",
];

/// The elements around them.
const PARENTS: [&str; 3] = [
    "AssumeRoleWithWebIdentityResponse",
    "AssumeRoleWithWebIdentityResult",
    "Credentials",
];

#[derive(Arbitrary, Debug)]
struct Input {
    raw: Vec<u8>,
    values: [Vec<u8>; 4],
    /// Which element is first, and which is changed.
    first: u8,
    changed: u8,
    /// Text of another element of the answer.
    other: Vec<u8>,
    space: u8,
    /// Raw text put into the answer at a place of its own choosing.
    splice: (u16, String),
}

/// Property 1.
fn check(document: &[u8]) {
    let Ok(c) = sts_credentials(document) else {
        return;
    };
    assert!(document.len() <= MAX_DOCUMENT);
    let text = std::str::from_utf8(document).unwrap();
    assert!(!text.contains('&') && !text.contains("<!"));
    for name in NAMES.into_iter().chain(PARENTS) {
        // A `<` cannot be anywhere but at the start of a tag, so this counts start tags.
        let starts = text
            .match_indices(&format!("<{name}"))
            .filter(|(at, m)| text[at + m.len()..].starts_with([' ', '\t', '\r', '\n', '>', '/']))
            .count();
        assert_eq!(starts, 1, "{name}");
    }
    for value in [
        c.access_key_id,
        c.secret_access_key,
        c.session_token,
        c.expiration,
    ] {
        assert!(!value.is_empty() && text.contains(value));
        assert!(!value
            .contains(|c: char| { c.is_whitespace() || c.is_control() || matches!(c, '<' | '&') }));
    }
}

/// A value of printable ASCII without `<` and `&`, never empty.
fn plain(bytes: &[u8]) -> String {
    let s: String = bytes
        .iter()
        .take(512)
        .map(|b| char::from(b'!' + b % 94))
        .filter(|c| !matches!(c, '<' | '&'))
        .collect();
    format!("v{s}")
}

fn answer(credentials: &str, other: &str) -> String {
    format!(
        "<AssumeRoleWithWebIdentityResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\">\
         <AssumeRoleWithWebIdentityResult><Audience>{other}</Audience>\
         <Credentials>{credentials}</Credentials></AssumeRoleWithWebIdentityResult>\
         </AssumeRoleWithWebIdentityResponse>"
    )
}

fuzz_target!(|input: Input| {
    check(&input.raw);

    // 2.
    let space = [" ", "\n", "\r\n\t", ""][usize::from(input.space % 4)];
    let values = input.values.each_ref().map(|v| plain(v));
    let element = |i: usize| {
        let name = NAMES[i];
        format!("<{name}>{space}{}{space}</{name}>{space}", values[i])
    };
    let first = usize::from(input.first % 4);
    let order: Vec<usize> = (0..4).map(|i| (first + i) % 4).collect();
    let all: String = order.iter().map(|i| element(*i)).collect();
    let other = plain(&input.other);
    let good = answer(&all, &other);
    let c = sts_credentials(good.as_bytes()).expect("a plain answer");
    assert_eq!(
        [
            c.access_key_id,
            c.secret_access_key,
            c.session_token,
            c.expiration
        ],
        values.each_ref().map(String::as_str)
    );
    check(good.as_bytes());

    let changed = element(usize::from(input.changed % 4));
    for bad in [
        answer(&format!("{all}{changed}"), &other),
        answer(&all.replacen(&changed, "", 1), &other),
        answer(&all, &format!("{other}{changed}")),
        format!("<!DOCTYPE a>{good}"),
        good.replacen("<Credentials>", "<Credentials/><Credentials>", 1),
        good.replacen(&changed, &format!("</Credentials><Credentials>{changed}"), 1),
        good.replacen(
            &changed,
            &format!(
                "</Credentials></AssumeRoleWithWebIdentityResult>\
                 <AssumeRoleWithWebIdentityResult><Credentials>{changed}"
            ),
            1,
        ),
    ] {
        assert!(sts_credentials(bad.as_bytes()).is_err(), "{bad}");
    }

    // The answer with anything put anywhere.
    let mut spliced = good;
    let at = usize::from(input.splice.0) % (spliced.len() + 1);
    spliced.insert_str(at, &input.splice.1);
    check(spliced.as_bytes());
});
