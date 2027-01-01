//! The SPIFFE bundle reads (`client_spiffe.rs`, ADR-0028), through the `fuzzing` feature of
//! attenuo-server, which wraps the server's own functions: `spiffe_bundle` (what a fetched
//! bundle document goes through before it is put in force: `client_spiffe::parse` and the
//! roots as trust anchors). It runs on the raw input, and on documents built from it: a fixed
//! P-256 CA certificate and a fixed leaf certificate, with the bytes, the order of the keys, the
//! `use` members, the number of `x5c` members and the SPIFFE members varied.
//!
//! Properties beyond "no panic":
//!
//! 1. A document the read accepts is a JSON object with at most 64 keys, holds 1 to 16
//!    distinct roots, and each root is the standard base64 decoding of the single `x5c` member
//!    of one of its `x509-svid` keys. A refusal never quotes the input.
//! 2. The fixed CA certificate in an `x509-svid` key is accepted, with the `spiffe_sequence`
//!    and `spiffe_refresh_hint` it is given. Keys of another `use`, or without one, change
//!    nothing; nor does the order of the keys, or a root listed twice. The fixed leaf
//!    certificate (not a CA), two certificates in one `x5c`, base64url or whitespace in it, or
//!    no `x509-svid` key at all, refuse the whole document. A CA certificate with flipped bytes
//!    is refused or kept as its own SHA-256.
#![no_main]

use arbitrary::Arbitrary;
use attenuo_server::fuzzing::spiffe_bundle;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use libfuzzer_sys::fuzz_target;
use serde_json::{json, Value};

/// A P-256 CA certificate (`basicConstraints` critical `CA:TRUE`), made with `openssl req
/// -x509 -addext basicConstraints=critical,CA:TRUE`.
const ROOT: &str = concat!(
    "MIIB9zCCAZygAwIBAgIUOeKDrpWeCQ7tHW5FcvTjImex5eQwCgYIKoZIzj0EAwIwNzEUMBIGA1UECgwL",
    "ZXhhbXBsZS5vcmcxHzAdBgNVBAMMFmV4YW1wbGUub3JnIFNQSVJFIHJvb3QwHhcNMjYxMTI5MTEzODM2",
    "WhcNMzYxMTI2MTEzODM2WjA3MRQwEgYDVQQKDAtleGFtcGxlLm9yZzEfMB0GA1UEAwwWZXhhbXBsZS5v",
    "cmcgU1BJUkUgcm9vdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABOJdYX8P074O72GUwQoA9s/lETm5",
    "f+quEPTCulS5zL3H8uFKfwNezLou/ZVouod4PgEHVIGkTmXrId0S4gPaj5+jgYUwgYIwHQYDVR0OBBYE",
    "FFoQUZb19ZXPz4P8UkEw1UZzVX6jMB8GA1UdIwQYMBaAFFoQUZb19ZXPz4P8UkEw1UZzVX6jMA8GA1Ud",
    "EwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMB8GA1UdEQQYMBaGFHNwaWZmZTovL2V4YW1wbGUub3Jn",
    "MAoGCCqGSM49BAMCA0kAMEYCIQC8vvByd+RS8KbV722DPeDgJoGtOxox8B/IW7D7NvTaMQIhAIP+mK/4",
    "LGfAYQGegli0aYEldsViRb9n8w7FWe3SOLTL",
);

/// A P-256 client certificate (`basicConstraints` `CA:FALSE`), as in `client_x5c.rs`.
const LEAF: &str = concat!(
    "MIIBijCCATGgAwIBAgIUequ70Pxcz3FA6tTWgU/cJv9+KJkwCgYIKoZIzj0EAwIwEjEQMA4GA1UEAwwH",
    "cGxhbm5lcjAeFw0yNjExMjkwOTE3NDFaFw0zNjExMjYwOTE3NDFaMBIxEDAOBgNVBAMMB3BsYW5uZXIw",
    "WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATR9vgupuk7UyF6Vl9sv/3j80kI723I7lAMGJ2BYr4VPc/0",
    "YuTlfvlxemPCRzCeiDSlnvVD6qlSDRGdbE6VqAATo2UwYzAdBgNVHQ4EFgQUWzwoIc5YAovKk5ED+JCr",
    "UBNyRr8wHwYDVR0jBBgwFoAUWzwoIc5YAovKk5ED+JCrUBNyRr8wDAYDVR0TAQH/BAIwADATBgNVHSUE",
    "DDAKBggrBgEFBQcDAjAKBggqhkjOPQQDAgNHADBEAiBhk8Gn4w5qrFBoSVyOA1aVggK74jCoA+8kypIB",
    "bopaOQIgXz0k2+LdnP5ZAED+0mJ12DLSFIoqRNf8OZ107wl3WL0=",
);

#[derive(Arbitrary, Debug)]
struct Input {
    raw: String,
    /// Byte flips of the fixed root: (position, xor).
    flips: Vec<(u16, u8)>,
    /// Keys of other uses put around the root: `None` for a key without `use`.
    others: Vec<Option<String>>,
    /// Where the root goes among them.
    at: u8,
    twice: bool,
    sequence: Option<u64>,
    hint: Option<u64>,
    whitespace_at: Option<u16>,
}

fn sha256(b: &[u8]) -> [u8; 32] {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b)
        .as_ref()
        .try_into()
        .unwrap()
}

fn key(x5c: Value) -> Value {
    json!({"use": "x509-svid", "kty": "EC", "crv": "P-256", "x5c": x5c})
}

fn doc(keys: Vec<Value>, sequence: Option<u64>, hint: Option<u64>) -> String {
    let mut d = json!({ "keys": keys });
    if let Some(s) = sequence {
        d["spiffe_sequence"] = s.into();
    }
    if let Some(h) = hint {
        d["spiffe_refresh_hint"] = h.into();
    }
    d.to_string()
}

/// Property 1 for `text`.
fn check(text: &str) {
    match spiffe_bundle(text) {
        Ok((roots, _, _, _)) => {
            let d: Value = serde_json::from_str(text).unwrap();
            let keys = d["keys"].as_array().unwrap();
            assert!(keys.len() <= 64);
            assert!((1..=16).contains(&roots.len()));
            let x509: Vec<[u8; 32]> = keys
                .iter()
                .filter(|k| k["use"] == "x509-svid")
                .map(|k| {
                    let list = k["x5c"].as_array().unwrap();
                    assert_eq!(list.len(), 1);
                    sha256(&STANDARD.decode(list[0].as_str().unwrap()).unwrap())
                })
                .collect();
            for (i, r) in roots.iter().enumerate() {
                assert!(x509.contains(r));
                assert!(!roots[..i].contains(r), "a root kept twice");
            }
        }
        Err(e) => {
            if text.len() >= 24 {
                assert!(!e.contains(text), "{e}");
            }
        }
    }
}

fuzz_target!(|input: Input| {
    // 1, on the raw text.
    check(&input.raw);

    // 2. The fixed root.
    let der = STANDARD.decode(ROOT).unwrap();
    let alone = spiffe_bundle(&doc(vec![key(json!([ROOT]))], input.sequence, input.hint))
        .expect("the fixed root");
    assert_eq!(alone.0, vec![sha256(&der)]);
    assert_eq!((alone.2, alone.3), (input.sequence, input.hint));

    let mut keys: Vec<Value> = input
        .others
        .iter()
        .take(16)
        .map(|u| match u {
            Some(u) => json!({"use": u, "kty": "OKP", "x": "AA", "x5c": [LEAF, LEAF]}),
            None => json!({"kty": "EC", "x5c": [LEAF]}),
        })
        .collect();
    let at = usize::from(input.at) % (keys.len() + 1);
    let others_x509 = input
        .others
        .iter()
        .take(16)
        .any(|u| u.as_deref() == Some("x509-svid"));
    keys.insert(at, key(json!([ROOT])));
    if input.twice {
        keys.push(key(json!([ROOT])));
    }
    let text = doc(keys.clone(), input.sequence, input.hint);
    match spiffe_bundle(&text) {
        Ok(got) => {
            assert!(!others_x509);
            assert_eq!(got.1, alone.1, "the order and other uses change nothing");
        }
        Err(_) => assert!(others_x509, "only an x509-svid key can refuse"),
    }
    check(&text);

    // Refused whole.
    for bad in [
        key(json!([LEAF])),
        key(json!([ROOT, ROOT])),
        key(json!([])),
        key(json!(ROOT)),
        key(json!([URL_SAFE_NO_PAD.encode(&der)])),
    ] {
        let mut k = vec![key(json!([ROOT]))];
        k.insert(at.min(1), bad);
        assert!(spiffe_bundle(&doc(k, None, None)).is_err());
    }
    if let Some(at) = input.whitespace_at {
        let at = usize::from(at) % (ROOT.len() + 1);
        let spaced = format!("{} {}", &ROOT[..at], &ROOT[at..]);
        assert!(spiffe_bundle(&doc(vec![key(json!([spaced]))], None, None)).is_err());
    }
    assert!(spiffe_bundle(&doc(
        vec![json!({"use": "jwt-svid", "x5c": [ROOT]})],
        None,
        None
    ))
    .is_err());

    let mut flipped = der.clone();
    for (at, xor) in input.flips.iter().take(8) {
        let at = usize::from(*at) % flipped.len();
        flipped[at] ^= xor;
    }
    let text = doc(vec![key(json!([STANDARD.encode(&flipped)]))], None, None);
    if let Ok(got) = spiffe_bundle(&text) {
        assert_eq!(got.0, vec![sha256(&flipped)]);
    }
    check(&text);
});
