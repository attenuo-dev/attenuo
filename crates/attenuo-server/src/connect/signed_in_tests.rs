//! The cookie of a sign-in that is not finished, and the query of a callback.

use super::*;

const NOW: i64 = 1_800_000_000;
/// The mark of each entry.
const MARK: Mark = [4; 32];

/// The sign-in of `value`, for a tenant whose entries all have [`MARK`].
fn open(key: &hmac::Key, tenant: &str, value: &str) -> Option<Unfinished> {
    Unfinished::open(key, tenant, |_| Some(MARK), value)
}

fn link() -> Link {
    Link::of("tracker", &"e".repeat(E_CHARS)).unwrap()
}

fn sign_in() -> Unfinished {
    Unfinished {
        random: [1; 32],
        ends_at: NOW + SIGN_IN_SECONDS,
        entry: "company".into(),
        settings: [2; 32],
        link: Some(link()),
    }
}

/// The cookie gives back what was put into it, with a link and without.
#[test]
fn a_cookie_holds_a_sign_in() {
    let key = Key::new().in_term(1);
    let bare = Unfinished {
        link: None,
        ..sign_in()
    };
    for sign_in in [sign_in(), bare] {
        let value = sign_in.seal(&key, "acme", &MARK);
        assert!(open(&key, "acme", &value) == Some(sign_in));
    }
}

/// Every single byte of the cookie is under the checksum, each part of it and the checksum
/// itself: one that is changed, taken away or added is refused.
#[test]
fn a_cookie_with_one_changed_byte_is_refused() {
    let key = Key::new().in_term(1);
    let bytes = decode(&sign_in().seal(&key, "acme", &MARK)).unwrap();
    for i in 0..bytes.len() {
        for bit in [1, 0x80] {
            let mut changed = bytes.clone();
            changed[i] ^= bit;
            let value = b64(&changed);
            assert!(open(&key, "acme", &value).is_none(), "byte {i}");
        }
        assert!(open(&key, "acme", &b64(&bytes[..i])).is_none());
    }
    let longer = [&bytes[..], &[0]].concat();
    assert!(open(&key, "acme", &b64(&longer)).is_none());
}

/// Each part is under the checksum by itself: two sign-ins that differ in one part have different
/// checksums, and the checksum of one does not fit the other.
#[test]
fn each_part_is_under_the_checksum() {
    let key = Key::new().in_term(1);
    let split = |s: &Unfinished| {
        let bytes = decode(&s.seal(&key, "acme", &MARK)).unwrap();
        let (body, tag) = bytes.split_at(bytes.len() - 32);
        (body.to_vec(), tag.to_vec())
    };
    let (_, tag) = split(&sign_in());
    let with = |change: fn(&mut Unfinished)| {
        let mut other = sign_in();
        change(&mut other);
        other
    };
    let changed = [
        ("random", with(|s| s.random[31] ^= 1)),
        ("ends_at", with(|s| s.ends_at += 1)),
        ("entry", with(|s| s.entry = "partner".into())),
        ("settings", with(|s| s.settings[0] ^= 1)),
        (
            "provider",
            with(|s| s.link.as_mut().unwrap().provider = "wiki".into()),
        ),
        (
            "e",
            with(|s| s.link.as_mut().unwrap().e.replace_range(..1, "f")),
        ),
        ("link", with(|s| s.link = None)),
    ];
    for (part, other) in changed {
        let (body, own) = split(&other);
        assert_ne!(own, tag, "{part}");
        let value = b64(&[body, tag.clone()].concat());
        assert!(open(&key, "acme", &value).is_none(), "{part}");
    }
}

/// The checksum is of one tenant, one term of the leader and one process.
#[test]
fn a_cookie_is_of_one_tenant_term_and_process() {
    let process = Key::new();
    let key = process.in_term(1);
    let value = sign_in().seal(&key, "acme", &MARK);
    assert!(open(&key, "acme", &value).is_some());
    assert!(open(&key, "globex", &value).is_none());
    assert!(open(&process.in_term(2), "acme", &value).is_none());
    assert!(open(&Key::new().in_term(1), "acme", &value).is_none());
}

/// The checksum is under the mark of the entry, all 32 bytes of it: with another one the cookie is
/// refused, and so is the cookie of an entry that is not there.
#[test]
fn a_cookie_is_under_the_mark_of_its_entry() {
    let key = Key::new().in_term(1);
    let value = sign_in().seal(&key, "acme", &MARK);
    let with = |mark: Option<Mark>| {
        let mark_of = |entry: &str| mark.filter(|_| entry == "company");
        Unfinished::open(&key, "acme", mark_of, &value)
    };
    assert!(with(Some(MARK)).is_some());
    assert!(with(None).is_none());
    for i in 0..32 {
        let mut other = MARK;
        other[i] ^= 1;
        assert!(with(Some(other)).is_none(), "byte {i}");
    }
}

/// A sign-in is under way until its end, and not when its end is further off than one that begins
/// now, but for a minute.
#[test]
fn a_sign_in_has_an_end_that_can_be() {
    for (from_now, under_way) in [
        (-1, false),
        (0, false),
        (1, true),
        (SIGN_IN_SECONDS + 60, true),
        (SIGN_IN_SECONDS + 61, false),
    ] {
        let sign_in = Unfinished {
            ends_at: NOW + from_now,
            ..sign_in()
        };
        assert_eq!(sign_in.is_under_way(NOW), under_way, "{from_now}");
    }
}

/// `state`, the nonce and the verifier are three values that the cookie does not hold, and they
/// are others for each sign-in.
#[test]
fn the_cookie_does_not_hold_its_secrets() {
    let key = Key::new().in_term(1);
    let of = |s: &Unfinished| {
        let secrets = s.secrets(&key);
        [secrets.state, secrets.nonce, secrets.verifier.to_string()]
    };
    let first = of(&sign_in());
    let second = of(&Unfinished {
        random: [3; 32],
        ..sign_in()
    });
    let mut all: Vec<&String> = first.iter().chain(&second).collect();
    all.sort();
    all.dedup();
    assert_eq!(all.len(), 6);
    let value = sign_in().seal(&key, "acme", &MARK);
    let bytes = decode(&value).unwrap();
    for secret in &first {
        assert_eq!(secret.len(), 43);
        let raw = decode(secret).unwrap();
        assert!(!value.contains(secret));
        assert!(!bytes.windows(raw.len()).any(|w| w == raw));
    }
}

/// A fifth sign-in in a browser removes the cookie of the one that ends first, and each that is
/// over or cannot be read. Those of another tenant stay.
#[test]
fn a_browser_has_four_sign_ins() {
    let key = Key::new().in_term(1);
    let cookies = |tenant: &str, ends: &[i64]| -> Vec<(String, String)> {
        let one = |(n, ends_at): (u8, &i64)| {
            let sign_in = Unfinished {
                random: [n; 32],
                ends_at: *ends_at,
                ..sign_in()
            };
            let name = cookie_name(tenant, &sign_in.secrets(&key).state);
            (name, sign_in.seal(&key, tenant, &MARK))
        };
        (0..).zip(ends).map(one).collect()
    };
    let headers = |cookies: &[(String, String)]| {
        let all: Vec<String> = cookies.iter().map(|(n, v)| format!("{n}={v}")).collect();
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, all.join("; ").parse().unwrap());
        headers
    };
    let to_clear = |cookies: &[(String, String)]| {
        let prefix = cookie_prefix("acme");
        cookies_to_clear(
            &headers(cookies),
            &prefix,
            NOW,
            SIGN_IN_SECONDS,
            ends_by_cookie,
        )
    };
    let three = cookies("acme", &[NOW + 3, NOW + 1, NOW + 2]);
    assert!(to_clear(&three).is_empty());

    let mut four = cookies("acme", &[NOW + 3, NOW + 1, NOW + 2, NOW + 600]);
    let first_to_end = four[1].0.clone();
    assert_eq!(to_clear(&four), [first_to_end]);

    // Over, not a cookie of ours, and later than a sign-in can end.
    four[0].1 = cookies("acme", &[NOW])[0].1.clone();
    four[1].1 = "x".into();
    four[2].1 = cookies("acme", &[NOW + SIGN_IN_SECONDS + 1])[0].1.clone();
    let mut gone = to_clear(&four);
    gone.sort();
    let mut want: Vec<String> = four[..3].iter().map(|(name, _)| name.clone()).collect();
    want.sort();
    assert_eq!(gone, want);

    let others = cookies("acme-2", &[NOW + 1, NOW + 2, NOW + 3, NOW + 4, NOW + 5]);
    assert!(to_clear(&others).is_empty());
}

/// The link of a user is taken in one form only, so nothing of it needs encoding.
#[test]
fn a_link_has_one_form() {
    let e = "e".repeat(E_CHARS);
    assert!(Link::of("tracker", &e).is_some());
    for (provider, e) in [
        ("", e.as_str()),
        ("tra/cker", &e),
        ("tracker?", &e),
        ("//elsewhere.test", &e),
        ("tracker", ""),
        ("tracker", &e[1..]),
        ("tracker", &format!("{e}e")),
        ("tracker", &format!("{}&", &e[1..])),
        ("tracker", &format!("{}=", &e[1..])),
        ("tracker", &format!("{}\u{fc}", &e[2..])),
    ] {
        assert!(Link::of(provider, e).is_none(), "{provider} {e}");
    }
}

/// The query of a callback: at most 8 KiB, a code of at most 4 KiB, each parameter once.
#[test]
fn the_query_of_a_callback() {
    let read = |query: &str| Answer::of(query).map(|a| (a.state, a.code, a.iss, a.error));
    let some = |s: &str| Some(s.to_owned());
    assert_eq!(
        read("state=s&code=c&iss=https%3A%2F%2Fidp.test&else=1"),
        Ok(("s".into(), some("c"), some("https://idp.test"), false))
    );
    assert_eq!(read("state=s&error=x"), Ok(("s".into(), None, None, true)));
    // A code of no characters is none.
    assert_eq!(read("state=s&code="), Ok(("s".into(), None, None, false)));
    let code = |n: usize| format!("state=s&code={}", "c".repeat(n));
    assert!(read(&code(MAX_CODE)).is_ok());
    assert_eq!(read(&code(MAX_CODE + 1)), Err(Refusal::BadRequest));
    let long = |n: usize| {
        let query = "state=s&code=c&x=".to_owned();
        let more = "x".repeat(n - query.len());
        query + &more
    };
    assert!(read(&long(MAX_QUERY)).is_ok());
    assert_eq!(read(&long(MAX_QUERY + 1)), Err(Refusal::BadRequest));
    for twice in [
        "state=s&state=s",
        "state=s&code=c&code=d",
        "state=s&iss=a&iss=a",
    ] {
        assert_eq!(read(twice), Err(Refusal::BadRequest), "{twice}");
    }
    for none in ["", "code=c", "state=&code=c"] {
        assert_eq!(read(none), Err(Refusal::SignInOver), "{none}");
    }
}
