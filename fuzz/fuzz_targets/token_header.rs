//! The header and the signature of a token (ADR-0047), under a verifier that trusts an Ed25519
//! key and a P-256 key.
//!
//! The claims stay good. The header is built from members with edge values, some of them twice,
//! and the token is signed over it by either key or its signature is changed after. The target
//! works out from the header alone whether the token is good, and the verifier must agree.
#![no_main]

use std::sync::OnceLock;

use arbitrary::{Arbitrary, Result, Unstructured};
use attenuo_fuzz::{edge_string, json_value, AUD, ISS, MAX_DEPTH};
use attenuo_token::testing::other_s;
use attenuo_token::Verifier;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use libfuzzer_sys::fuzz_target;
use serde_json::{json, Value};

#[derive(Debug, Clone, Copy, PartialEq)]
enum Spelling {
    Good,
    Padded,
    OtherS,
    Short,
    Long,
    Flipped(u8, u8),
}

#[derive(Debug)]
struct Input {
    p256: bool,
    /// Members in order; a name may come twice.
    header: Vec<(&'static str, Value)>,
    spelling: Spelling,
}

const NAMES: &[&str] = &[
    "alg", "typ", "kid", "crit", "jwk", "jku", "x5c", "x5u", "b64", "cty",
];

fn kids() -> [String; 2] {
    attenuo_fuzz::public_jwks().map(|jwk| jwk["kid"].as_str().expect("a kid").to_owned())
}

impl<'a> Arbitrary<'a> for Input {
    fn arbitrary(u: &mut Unstructured<'a>) -> Result<Self> {
        let p256: bool = u.arbitrary()?;
        let kids = kids();
        let mut header = Vec::new();
        if u.ratio(7u8, 8u8)? {
            header.push(("alg", json!(if p256 { "ES256" } else { "EdDSA" })));
        }
        if u.ratio(7u8, 8u8)? {
            header.push(("typ", json!("attenuo+jwt")));
        }
        if u.arbitrary()? {
            header.push(("kid", json!(kids[usize::from(p256)])));
        }
        for _ in 0..u.int_in_range(0usize..=3)? {
            let name = *u.choose(NAMES)?;
            let value = match u.int_in_range(0u8..=3)? {
                0 => json_value(u, 2)?,
                1 => json!(edge_string(u)?),
                2 => json!(*u.choose(&[
                    "EdDSA",
                    "ES256",
                    "none",
                    "HS256",
                    "ES384",
                    "attenuo+jwt"
                ])?),
                _ => json!(u.choose(&kids)?),
            };
            // Over a member that is there, or beside it.
            match header.iter_mut().find(|(n, _)| *n == name) {
                Some(member) if u.ratio(3u8, 4u8)? => member.1 = value,
                _ => header.push((name, value)),
            }
        }
        let spelling = match u.int_in_range(0u8..=9)? {
            0 => Spelling::Padded,
            1 => Spelling::OtherS,
            2 => Spelling::Short,
            3 => Spelling::Long,
            4 => Spelling::Flipped(u.int_in_range(0u8..=63)?, u.int_in_range(1u8..=255)?),
            _ => Spelling::Good,
        };
        Ok(Self {
            p256,
            header,
            spelling,
        })
    }
}

/// Whether a token signed by the right key over this header is good.
fn header_is_good(p256: bool, header: &[(&str, Value)]) -> bool {
    let all = |name: &str| -> Vec<&Value> {
        let of_name = header.iter().filter(|(n, _)| *n == name);
        of_name.map(|(_, v)| v).collect()
    };
    let kid = &kids()[usize::from(p256)];
    all("alg") == [&json!(if p256 { "ES256" } else { "EdDSA" })]
        && all("typ") == [&json!("attenuo+jwt")]
        && all("crit").is_empty()
        && match all("kid")[..] {
            [] | [Value::Null] => true,
            [named] => named == kid,
            _ => false,
        }
}

fuzz_target!(|input: Input| {
    static VERIFIER: OnceLock<Verifier> = OnceLock::new();
    let f = attenuo_fuzz::fixture();
    let verifier = VERIFIER.get_or_init(|| {
        let jwks = json!({ "keys": attenuo_fuzz::public_jwks() });
        Verifier::from_jwks(ISS, AUD, MAX_DEPTH, &jwks).expect("a JWKS")
    });

    let members: Vec<String> = input
        .header
        .iter()
        .map(|(name, value)| format!("\"{name}\":{value}"))
        .collect();
    let header = format!("{{{}}}", members.join(","));
    let message = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(&header),
        URL_SAFE_NO_PAD.encode(f.claims.to_string())
    );
    let mut signature = if input.p256 {
        attenuo_fuzz::es256_key().sign(message.as_bytes())
    } else {
        f.pair.sign(message.as_bytes()).as_ref().to_vec()
    };
    match input.spelling {
        Spelling::OtherS if input.p256 => signature = other_s(&signature),
        Spelling::Short => drop(signature.pop()),
        Spelling::Long => signature.push(0),
        Spelling::Flipped(at, bits) => signature[usize::from(at)] ^= bits,
        _ => {}
    }
    let mut signature = URL_SAFE_NO_PAD.encode(signature);
    if input.spelling == Spelling::Padded {
        signature.push_str("==");
    }
    let unchanged = match input.spelling {
        Spelling::Good => true,
        Spelling::OtherS => !input.p256,
        _ => false,
    };

    let token = format!("{message}.{signature}");
    // The JSON parser stops at 128 arrays and objects inside each other.
    let readable = serde_json::from_str::<Value>(&header).is_ok();
    let accepted = verifier.verify(&token, f.now).is_ok();
    assert_eq!(
        accepted,
        unchanged && readable && header_is_good(input.p256, &input.header),
        "{header}"
    );
});
