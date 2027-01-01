//! Signature checks and the reader of key files, each with the one form of key it takes.
//!
//! `aws-lc-rs` tells the form of a public key by its length and first byte: it takes a
//! SubjectPublicKeyInfo where raw bytes are meant, and a P-256 point in its compressed and hybrid
//! forms. attenuo names a key by a hash of its bytes, so each key has one form here, which the
//! types of the arguments give. No other shipped code of attenuo's own gives the library a key to
//! check a signature with, or a key file.

use aws_lc_rs::signature::{
    Ed25519KeyPair, ParsedPublicKey, UnparsedPublicKey, ECDSA_P256_SHA256_FIXED, ED25519,
};

use crate::error::TokenError;

/// Length of an uncompressed P-256 point: `04`, then the coordinates of 32 bytes each.
pub(crate) const P256_POINT_LEN: usize = 65;

/// Whether `signature` (64 bytes) is the Ed25519 signature of `message` under `public`, the raw
/// 32 bytes of the key.
///
/// Some signatures verify for any message under a key of small order. A key that comes from
/// outside goes through [`is_weak_ed25519_key`](crate::is_weak_ed25519_key) first.
#[must_use]
pub fn verify_ed25519(public: &[u8; 32], message: &[u8], signature: &[u8]) -> bool {
    UnparsedPublicKey::new(&ED25519, public)
        .verify(message, signature)
        .is_ok()
}

/// Whether `signature` (`R` and `S`, 32 bytes each) is the `ES256` signature of `message` under
/// `point`. The higher of the two forms of `S` passes too: see
/// [`VerifyingKey::verify`](crate::VerifyingKey::verify).
pub(crate) fn verify_p256(point: &[u8; P256_POINT_LEN], message: &[u8], signature: &[u8]) -> bool {
    is_uncompressed(point)
        && UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
            .verify(message, signature)
            .is_ok()
}

/// Whether `point` is an uncompressed point on P-256.
pub(crate) fn is_on_p256(point: &[u8; P256_POINT_LEN]) -> bool {
    is_uncompressed(point) && ParsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point).is_ok()
}

/// The hybrid form has the same length and begins with `06` or `07`.
fn is_uncompressed(point: &[u8; P256_POINT_LEN]) -> bool {
    point[0] == 4
}

/// The key pair of a PKCS#8 document that holds an Ed25519 key.
///
/// It takes version 1 (RFC 5208), which `openssl genpkey` writes, and version 2 (RFC 5958), which
/// has the public key too and is refused when that is not the private key's. Early writers of
/// version 2 put the public key under another tag (`a1` for `81`). Released versions of attenuo
/// read such a file, so it is read here: `aws-lc-rs` refuses it, and takes a version 2 without a
/// public key and bytes after the end, which are refused here.
pub(crate) fn ed25519_from_pkcs8(der: &[u8]) -> Result<Ed25519KeyPair, TokenError> {
    let refused = |why: &str| TokenError::Key(format!("invalid Ed25519 PKCS#8 key: {why}"));
    let (seed, public) = read_pkcs8(der).map_err(refused)?;
    let pair = Ed25519KeyPair::from_seed_unchecked(seed)
        .map_err(|_| refused("the library refuses the private key"))?;
    match public {
        Some(public) if public != aws_lc_rs::signature::KeyPair::public_key(&pair).as_ref() => {
            Err(refused("its public key is not that of its private key"))
        }
        _ => Ok(pair),
    }
}

/// The private and, from a version 2, the public key of a PKCS#8 document of an Ed25519 key.
fn read_pkcs8(der: &[u8]) -> Result<(&[u8; 32], Option<&[u8; 32]>), &'static str> {
    const ED25519: [u8; 5] = [0x06, 0x03, 0x2b, 0x65, 0x70];
    const FORM: &str = "it is not a PKCS#8 document of version 1 or 2";
    let mut input = der;
    let mut body = take(&mut input, 0x30).ok_or(FORM)?;
    let version = take(&mut body, 0x02).ok_or(FORM)?;
    let algorithm = take(&mut body, 0x30).ok_or(FORM)?;
    if algorithm != ED25519 {
        return Err("it is a key of another algorithm");
    }
    let mut private = take(&mut body, 0x04).ok_or(FORM)?;
    let seed = take(&mut private, 0x04)
        .and_then(|seed| seed.try_into().ok())
        .ok_or(FORM)?;
    // Attributes, which say nothing about the key.
    if body.first() == Some(&0xa0) {
        take(&mut body, 0xa0).ok_or(FORM)?;
    }
    let public = match version {
        [0] => None,
        [1] => {
            let bits = if body.first() == Some(&0xa1) {
                let mut old = take(&mut body, 0xa1).ok_or(FORM)?;
                take(&mut old, 0x03).filter(|_| old.is_empty())
            } else {
                take(&mut body, 0x81)
            };
            // The first byte says how many bits of the last one are not used.
            let key = bits.and_then(|bits| bits.strip_prefix(&[0]));
            Some(key.and_then(|key| key.try_into().ok()).ok_or(FORM)?)
        }
        _ => return Err(FORM),
    };
    if !(private.is_empty() && body.is_empty() && input.is_empty()) {
        return Err(FORM);
    }
    Ok((seed, public))
}

/// Take a DER element with `tag` from the front of `input`, and return its contents. `None` for
/// another tag, and for a length that is wrong, not in its shortest form or over 65,535.
fn take<'a>(input: &mut &'a [u8], tag: u8) -> Option<&'a [u8]> {
    let rest = input.strip_prefix(&[tag])?;
    let (length, rest) = match rest {
        [n, rest @ ..] if *n < 0x80 => (usize::from(*n), rest),
        [0x81, n, rest @ ..] if *n >= 0x80 => (usize::from(*n), rest),
        [0x82, high, low, rest @ ..] if *high > 0 => {
            (usize::from(u16::from_be_bytes([*high, *low])), rest)
        }
        _ => return None,
    };
    let (contents, rest) = rest.split_at_checked(length)?;
    *input = rest;
    Some(contents)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::Es256Key;
    use aws_lc_rs::signature::KeyPair as _;

    fn is_refused(der: &[u8]) -> bool {
        matches!(ed25519_from_pkcs8(der), Err(TokenError::Key(_)))
    }

    /// `tag`, the length of `contents` in its shortest form, `contents`.
    fn element(tag: u8, contents: &[u8]) -> Vec<u8> {
        let [high, low] = u16::try_from(contents.len()).unwrap().to_be_bytes();
        let length = match (high, low) {
            (0, 0..=0x7f) => vec![low],
            (0, _) => vec![0x81, low],
            _ => vec![0x82, high, low],
        };
        [&[tag], &length[..], contents].concat()
    }

    /// A PKCS#8 document of `parts` after the version and the algorithm.
    fn document(version: u8, parts: &[&[u8]]) -> Vec<u8> {
        let start = [2, 1, version, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70];
        element(0x30, &[&start[..], &parts.concat()].concat())
    }

    #[test]
    fn a_p256_key_has_one_form() {
        let key = Es256Key::generate();
        let point: [u8; P256_POINT_LEN] = key.point().try_into().unwrap();
        let signature = key.sign(b"message");
        assert!(is_on_p256(&point));
        assert!(verify_p256(&point, b"message", &signature));
        assert!(!verify_p256(&point, b"massage", &signature));
        // The hybrid form of the same point: as long, with the parity of `y` in the first byte.
        let mut hybrid = point;
        hybrid[0] = 6 + (point[64] & 1);
        assert!(
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &hybrid)
                .verify(b"message", &signature)
                .is_ok(),
            "the library now refuses the form itself; the check is still kept"
        );
        assert!(!is_on_p256(&hybrid));
        assert!(!verify_p256(&hybrid, b"message", &signature));
        let mut off = point;
        off[64] ^= 1;
        assert!(!is_on_p256(&off));
        assert!(!verify_p256(&off, b"message", &signature));
    }

    #[test]
    fn a_key_file_has_a_form_that_released_versions_read() {
        let seed = [7; 32];
        let own = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        let private = element(4, &element(4, &seed));
        let bits = [&[0][..], own.public_key().as_ref()].concat();
        let public = element(0x81, &bits);
        let old = element(0xa1, &element(3, &bits));
        let short = element(0xa0, b"a name");
        // Its length takes two and three bytes.
        let long = [element(0xa0, &[5; 200]), element(0xa0, &[5; 300])];
        for (form, der) in [
            ("1", document(0, &[&private])),
            ("1, attributes", document(0, &[&private, &short])),
            ("1, 200 bytes of them", document(0, &[&private, &long[0]])),
            ("1, 300 bytes of them", document(0, &[&private, &long[1]])),
            ("2", document(1, &[&private, &public])),
            ("2, attributes", document(1, &[&private, &short, &public])),
            ("2, older tag", document(1, &[&private, &old])),
            ("2, both", document(1, &[&private, &short, &old])),
        ] {
            let pair = ed25519_from_pkcs8(&der).unwrap_or_else(|e| panic!("{form}: {e}"));
            assert_eq!(pair.public_key().as_ref(), &bits[1..], "{form}");
            for end in 0..der.len() {
                assert!(is_refused(&der[..end]), "{form}, cut at {end}");
            }
            assert!(is_refused(&[&der[..], &[0]].concat()), "{form}, and a byte");
        }

        let other = Ed25519KeyPair::from_seed_unchecked(&[8; 32]).unwrap();
        let other = [&[0][..], other.public_key().as_ref()].concat();
        let unused = [&[1][..], &bits[1..]].concat();
        for (form, der) in [
            ("no version 2", document(1, &[&private])),
            (
                "a version 1 with a public key",
                document(0, &[&private, &public]),
            ),
            ("no version 3", document(2, &[&private, &public])),
            (
                "two public keys",
                document(1, &[&private, &public, &public]),
            ),
            (
                "another public key",
                document(1, &[&private, &element(0x81, &other)]),
            ),
            ("the same, older tag", {
                document(1, &[&private, &element(0xa1, &element(3, &other))])
            }),
            (
                "unused bits",
                document(1, &[&private, &element(0x81, &unused)]),
            ),
            (
                "a short public key",
                document(1, &[&private, &element(0x81, &bits[..32])]),
            ),
            ("a byte in the older tag", {
                let more = [element(3, &bits), vec![0]].concat();
                document(1, &[&private, &element(0xa1, &more)])
            }),
            (
                "a short private key",
                document(0, &[&element(4, &element(4, &seed[1..]))]),
            ),
            ("a byte in the private key", {
                let more = [element(4, &seed), vec![0]].concat();
                document(0, &[&element(4, &more)])
            }),
            (
                "a private key not wrapped",
                document(0, &[&element(4, &seed)]),
            ),
            ("nothing", Vec::new()),
        ] {
            assert!(is_refused(&der), "{form}");
        }
        // A length that is not in its shortest form.
        let mut der = document(0, &[&private]);
        der.insert(1, 0x81);
        assert!(is_refused(&der));
        der.splice(1..2, [0x82, 0]);
        assert!(is_refused(&der));
        // A P-256 key says what is wrong with it.
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let p256 = aws_lc_rs::signature::EcdsaKeyPair::generate_pkcs8(
            &aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            &rng,
        );
        let refusal = ed25519_from_pkcs8(p256.unwrap().as_ref()).unwrap_err();
        assert!(
            refusal.to_string().contains("another algorithm"),
            "{refusal}"
        );
    }
}
