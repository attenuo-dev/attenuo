//! The `x5c` reads of a client's JWK Set (`client_x5c.rs`, ADR-0026), through the `fuzzing`
//! feature of attenuo-server, which wraps the server's own functions: `x5c_jwks` (the whole
//! `jwks` check of an entry with `tls_client_cert_from_jwks`, so `client_x5c::parse` on each
//! key), `x5c_jwks_off` (the same check without the setting) and `x5c_spki_is_jwk` (the
//! comparison of a certificate's `SubjectPublicKeyInfo` with a JWK). Each runs on the raw
//! input, and on inputs built from it: a fixed self-signed P-256 certificate and its JWK, with
//! the encoding, the certificate's bytes, the extra certificates and `x5t#S256` varied; and
//! key skeletons for Ed25519, P-256 and RSA.
//!
//! Properties beyond "no panic":
//!
//! 1. A set the check accepts with the setting is also accepted without it, with the same
//!    number of keys and no certificate. Each certificate it registers is the SHA-256 of the
//!    standard base64 decoding of that key's first `x5c` member, which is at most 16 KiB, and
//!    every `x5c` holds 1 to 4 strings. A refusal never quotes the input: text placed in
//!    `x5c` or `x5t#S256` between two markers never comes back in it.
//! 2. The fixed certificate and its JWK register that certificate. Written in base64url (when
//!    that differs), with whitespace, with a wrong `x5t#S256`, or with five certificates, it is
//!    refused. A certificate with flipped bytes is refused or registers its own SHA-256.
//! 3. `x5c_spki_is_jwk` is true for a key skeleton and the JWK of the same key, and false for
//!    the JWK of another key of the same type.
#![no_main]

use arbitrary::Arbitrary;
use attenuo_server::fuzzing::{x5c_jwks, x5c_jwks_off, x5c_spki_is_jwk};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use libfuzzer_sys::fuzz_target;
use serde_json::{json, Value};

/// A P-256 self-signed client certificate (the identity providers guide's `openssl` recipe).
const CERT: &str = concat!(
    "MIIBijCCATGgAwIBAgIUequ70Pxcz3FA6tTWgU/cJv9+KJkwCgYIKoZIzj0EAwIwEjEQMA4GA1UEAwwH",
    "cGxhbm5lcjAeFw0yNjExMjkwOTE3NDFaFw0zNjExMjYwOTE3NDFaMBIxEDAOBgNVBAMMB3BsYW5uZXIw",
    "WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATR9vgupuk7UyF6Vl9sv/3j80kI723I7lAMGJ2BYr4VPc/0",
    "YuTlfvlxemPCRzCeiDSlnvVD6qlSDRGdbE6VqAATo2UwYzAdBgNVHQ4EFgQUWzwoIc5YAovKk5ED+JCr",
    "UBNyRr8wHwYDVR0jBBgwFoAUWzwoIc5YAovKk5ED+JCrUBNyRr8wDAYDVR0TAQH/BAIwADATBgNVHSUE",
    "DDAKBggrBgEFBQcDAjAKBggqhkjOPQQDAgNHADBEAiBhk8Gn4w5qrFBoSVyOA1aVggK74jCoA+8kypIB",
    "bopaOQIgXz0k2+LdnP5ZAED+0mJ12DLSFIoqRNf8OZ107wl3WL0=",
);
const X: &str = "0fb4LqbpO1MhelZfbL_94_NJCO9tyO5QDBidgWK-FT0";
const Y: &str = "z_Ri5OV--XF6Y8JHMJ6INKWe9UPqqVINEZ1sTpWoABM";

#[derive(Arbitrary, Debug)]
struct Input {
    raw: String,
    raw_spki: Vec<u8>,
    /// Byte flips of the fixed certificate: (position, xor).
    flips: Vec<(u16, u8)>,
    /// Extra certificates after the first, from the raw bytes.
    extra: Vec<Vec<u8>>,
    x5t: X5t,
    whitespace_at: Option<u16>,
    /// Key bytes for the skeletons.
    key: [u8; 32],
    other: [u8; 32],
    rsa_n: Vec<u8>,
    rsa_e: Vec<u8>,
}

#[derive(Arbitrary, Debug)]
enum X5t {
    Absent,
    Right,
    Wrong([u8; 32]),
}

fn sha256(b: &[u8]) -> [u8; 32] {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b)
        .as_ref()
        .try_into()
        .unwrap()
}

fn set(key: Value) -> String {
    json!({ "keys": [key] }).to_string()
}

fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = contents.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes: Vec<u8> = len
            .to_be_bytes()
            .into_iter()
            .skip_while(|b| *b == 0)
            .collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
    out.extend_from_slice(contents);
    out
}

/// A `SubjectPublicKeyInfo` of `algorithm` (OID and parameters, already DER) and `key`.
fn spki(algorithm: &[u8], key: &[u8]) -> Vec<u8> {
    let mut bits = vec![0];
    bits.extend_from_slice(key);
    let mut body = tlv(0x30, algorithm);
    body.extend(tlv(0x03, &bits));
    tlv(0x30, &body)
}

/// Property 1 for `text`.
fn check_set(text: &str) {
    let on = x5c_jwks(text);
    let off = x5c_jwks_off(text);
    match &on {
        Ok(certs) => {
            let off = off.expect("accepted with the setting, refused without it");
            assert_eq!(off.len(), certs.len());
            assert!(off.iter().all(Option::is_none));
            let doc: Value = serde_json::from_str(text).unwrap();
            let keys = doc["keys"].as_array().unwrap();
            // Every key was kept: an inline set refuses, never skips.
            assert_eq!(keys.len(), certs.len());
            for (key, cert) in keys.iter().zip(certs) {
                match (key.get("x5c"), cert) {
                    (None, None) => {}
                    (Some(Value::Array(list)), Some(sha)) => {
                        assert!((1..=4).contains(&list.len()));
                        let der = STANDARD.decode(list[0].as_str().unwrap()).unwrap();
                        assert!(der.len() <= 16 * 1024);
                        assert_eq!(&sha256(&der), sha);
                        for item in list {
                            assert!(STANDARD.decode(item.as_str().unwrap()).is_ok());
                        }
                    }
                    (x5c, cert) => panic!("x5c {x5c:?} registered {cert:?}"),
                }
            }
        }
        Err(_) => {}
    }
}

/// Wraps text placed in `x5c` or `x5t#S256`. No refusal of the check holds a `~`, so a
/// refusal that holds this came from the input.
const MARK: &str = "~mark~";

/// Property 1, a refusal never quotes the input: `raw`, between two [`MARK`]s, in each place
/// of the fixed JWK that the `x5c` read takes text from. Each is refused (`~` is not base64),
/// and the refusal holds no [`MARK`].
fn check_no_echo(jwk: &Value, raw: &str) {
    let probe = Value::from(format!("{MARK}{raw}{MARK}"));
    let mut sets = Vec::new();
    for x5c in [
        json!([probe.clone()]),
        json!([CERT, probe.clone()]),
        probe.clone(),
        json!([{ "c": probe.clone() }]),
    ] {
        let mut k = jwk.clone();
        k["x5c"] = x5c;
        sets.push(set(k));
    }
    let mut k = jwk.clone();
    k["x5c"] = json!([CERT]);
    k["x5t#S256"] = probe;
    sets.push(set(k));
    for text in sets {
        let e = x5c_jwks(&text).expect_err("a marked x5c or x5t#S256 is refused");
        assert!(!e.contains(MARK), "{e}");
    }
}

fuzz_target!(|input: Input| {
    // 1, on the raw text.
    check_set(&input.raw);
    let _ = x5c_spki_is_jwk(&input.raw_spki, &input.raw);

    // 2. The fixed certificate.
    let der = STANDARD.decode(CERT).unwrap();
    let jwk = json!({"kty": "EC", "crv": "P-256", "x": X, "y": Y, "alg": "ES256"});
    check_no_echo(&jwk, &input.raw);
    let with = |x5c: Value, x5t: Option<String>| {
        let mut k = jwk.clone();
        k["x5c"] = x5c;
        if let Some(t) = x5t {
            k["x5t#S256"] = t.into();
        }
        set(k)
    };
    assert_eq!(
        x5c_jwks(&with(json!([CERT]), None)),
        Ok(vec![Some(sha256(&der))])
    );
    let x5t = match &input.x5t {
        X5t::Absent => None,
        X5t::Right => Some(URL_SAFE_NO_PAD.encode(sha256(&der))),
        X5t::Wrong(w) => Some(URL_SAFE_NO_PAD.encode(w)),
    };
    let wrong_x5t = matches!(&input.x5t, X5t::Wrong(w) if *w != sha256(&der));
    let text = with(json!([CERT]), x5t.clone());
    assert_eq!(x5c_jwks(&text).is_err(), wrong_x5t);
    check_set(&text);

    let url_safe = URL_SAFE_NO_PAD.encode(&der);
    if url_safe != CERT {
        assert!(x5c_jwks(&with(json!([url_safe]), None)).is_err());
    }
    if let Some(at) = input.whitespace_at {
        let at = usize::from(at) % (CERT.len() + 1);
        let spaced = format!("{} {}", &CERT[..at], &CERT[at..]);
        assert!(x5c_jwks(&with(json!([spaced]), None)).is_err());
    }
    assert!(x5c_jwks(&with(json!([CERT, CERT, CERT, CERT, CERT]), None)).is_err());

    let mut flipped = der.clone();
    for (at, xor) in input.flips.iter().take(8) {
        let at = usize::from(*at) % flipped.len();
        flipped[at] ^= xor;
    }
    let mut list = vec![Value::from(STANDARD.encode(&flipped))];
    list.extend(
        input
            .extra
            .iter()
            .take(4)
            .map(|e| Value::from(STANDARD.encode(e))),
    );
    let text = with(Value::Array(list), None);
    if let Ok(certs) = x5c_jwks(&text) {
        assert_eq!(certs, vec![Some(sha256(&flipped))]);
    }
    check_set(&text);

    // 3. Key skeletons.
    let (key, other) = (input.key, input.other);
    let ed = spki(&tlv(0x06, &[0x2b, 0x65, 0x70]), &key);
    let ed_jwk = |k: &[u8]| {
        json!({"kty": "OKP", "crv": "Ed25519", "x": URL_SAFE_NO_PAD.encode(k)}).to_string()
    };
    assert_eq!(x5c_spki_is_jwk(&ed, &ed_jwk(&key)), Some(true));
    if key != other {
        assert_eq!(x5c_spki_is_jwk(&ed, &ed_jwk(&other)), Some(false));
    }
    let mut ec_alg = tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]);
    ec_alg.extend(tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]));
    let point = [&[0x04][..], &key, &other].concat();
    let ec = spki(&ec_alg, &point);
    let ec_jwk = |x: &[u8], y: &[u8]| {
        json!({"kty": "EC", "crv": "P-256", "x": URL_SAFE_NO_PAD.encode(x),
               "y": URL_SAFE_NO_PAD.encode(y)})
        .to_string()
    };
    assert_eq!(x5c_spki_is_jwk(&ec, &ec_jwk(&key, &other)), Some(true));
    if key != other {
        assert_eq!(x5c_spki_is_jwk(&ec, &ec_jwk(&other, &key)), Some(false));
    }
    let (n, e) = (&input.rsa_n, &input.rsa_e);
    let mut rsa_alg = tlv(
        0x06,
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01],
    );
    rsa_alg.extend(tlv(0x05, &[]));
    let rsa = spki(&rsa_alg, &tlv(0x30, &[tlv(0x02, n), tlv(0x02, e)].concat()));
    let rsa_jwk = |n: &[u8], e: &[u8]| {
        json!({"kty": "RSA", "n": URL_SAFE_NO_PAD.encode(n), "e": URL_SAFE_NO_PAD.encode(e)})
            .to_string()
    };
    if let Some(same) = x5c_spki_is_jwk(&rsa, &rsa_jwk(n, e)) {
        assert!(same, "an RSA key and its own JWK");
    }
    let strip = |b: &[u8]| {
        b.iter()
            .skip_while(|x| **x == 0)
            .copied()
            .collect::<Vec<u8>>()
    };
    let mut n2 = strip(n);
    if let Some(last) = n2.last_mut() {
        *last ^= 1;
        if let Some(same) = x5c_spki_is_jwk(&rsa, &rsa_jwk(&n2, e)) {
            assert!(!same, "an RSA key and another modulus");
        }
    }
});
