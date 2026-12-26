//! What an external signer of a P-256 key is given and what it answers (ADR-0047 section 3): the
//! SHA-256 digest of the message, and a signature in the form its key service has. This module is
//! the one place that makes the 64 bytes of a JWS of such an answer.
//!
//! A JWS holds `R` and `S`, 32 bytes each (RFC 7518 section 3.4). Some services answer that, and
//! some a DER sequence of the two numbers. Both are read strictly, so that one signature has one
//! spelling in each, and `S` is always made the lower of its two values. Reading says nothing of
//! whether the signature verifies: the issuer checks that afterwards, with the public key.

use ring::digest::{digest, SHA256};

/// The SHA-256 digest of a message, which a signer of a P-256 key signs.
///
/// It is a type of its own, so that a digest is never signed as a message, nor a message taken
/// for a digest: it can only be computed here, from the message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sha256Digest([u8; 32]);

impl Sha256Digest {
    /// The digest of `message`.
    pub fn of(message: &[u8]) -> Self {
        let mut bytes = [0; 32];
        bytes.copy_from_slice(digest(&SHA256, message).as_ref());
        Self(bytes)
    }

    /// The 32 bytes, for the request to the key service.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// A P-256 signature as a key service gave it, in the form the backend knows its service to use.
/// It is read as that form and no other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EcdsaSignature {
    /// A DER sequence of two integers, `R` and `S` (RFC 3279 section 2.2.3).
    Der(Vec<u8>),
    /// `R` and `S`, 32 bytes each.
    Fixed(Vec<u8>),
}

/// The order of P-256, big-endian.
const ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

/// The highest `S` attenuo writes and accepts: `(n - 1) / 2`, where `n` is the order of P-256.
pub(crate) const HALF_ORDER: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8,
];

impl EcdsaSignature {
    /// The signature as a JWS holds it: `R` and the lower `S`, 32 bytes each.
    ///
    /// `None` when it is not written in its form exactly. [`EcdsaSignature::Der`] is one sequence
    /// of two positive integers, each in its shortest form, with nothing after them.
    /// [`EcdsaSignature::Fixed`] is 64 bytes. In both each number is from 1 to `n - 1`, where `n`
    /// is the order of P-256. No input panics.
    pub fn to_jws(&self) -> Option<[u8; 64]> {
        let (r, s) = match self {
            Self::Der(der) => read_der(der)?,
            Self::Fixed(raw) => {
                let raw: &[u8; 64] = raw.as_slice().try_into().ok()?;
                let (r, s) = raw.split_at(32);
                (r.try_into().ok()?, s.try_into().ok()?)
            }
        };
        if !in_range(&r) || !in_range(&s) {
            return None;
        }
        let mut out = [0; 64];
        out[..32].copy_from_slice(&r);
        out[32..].copy_from_slice(&lower(s));
        Some(out)
    }
}

/// Whether `number` is from 1 to `n - 1`.
fn in_range(number: &[u8; 32]) -> bool {
    *number != [0; 32] && *number < ORDER
}

/// The lower of `s` and `n - s`. A signature is valid with either. `s` is below `n`.
fn lower(s: [u8; 32]) -> [u8; 32] {
    if s <= HALF_ORDER {
        return s;
    }
    let mut out = [0; 32];
    let mut borrow = false;
    for i in (0..32).rev() {
        let (byte, first) = ORDER[i].overflowing_sub(s[i]);
        let (byte, second) = byte.overflowing_sub(u8::from(borrow));
        out[i] = byte;
        borrow = first || second;
    }
    out
}

/// The two numbers of a DER sequence that holds them and nothing else.
fn read_der(der: &[u8]) -> Option<([u8; 32], [u8; 32])> {
    // The numbers take at most 70 bytes, so every length here is one byte below 0x80. A longer
    // form of a length does not match the bytes that are there, or fails as a number.
    let [0x30, len, body @ ..] = der else {
        return None;
    };
    if usize::from(*len) != body.len() {
        return None;
    }
    let (r, rest) = read_integer(body)?;
    let (s, rest) = read_integer(rest)?;
    rest.is_empty().then_some((r, s))
}

/// The positive integer `bytes` begins with, in its shortest form and of at most 32 bytes, and
/// what is after it.
fn read_integer(bytes: &[u8]) -> Option<([u8; 32], &[u8])> {
    let [0x02, len, rest @ ..] = bytes else {
        return None;
    };
    let (value, rest) = rest.split_at_checked(usize::from(*len))?;
    let digits = match value {
        // A zero in front only where the number would be read as a negative one without it.
        [0, digits @ ..] if digits.first().is_some_and(|first| *first >= 0x80) => digits,
        [1..=0x7f, ..] => value,
        _ => return None,
    };
    let mut out = [0; 32];
    out.get_mut(32usize.checked_sub(digits.len())?..)?
        .copy_from_slice(digits);
    Some((out, rest))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{der, other_s, Es256Key, P256_ORDER};
    use serde_json::Value;

    /// A number below 256 as 32 bytes.
    fn small(n: u8) -> [u8; 32] {
        let mut out = [0; 32];
        out[31] = n;
        out
    }

    /// `n - 1`.
    fn highest() -> [u8; 32] {
        let mut out = P256_ORDER;
        out[31] -= 1;
        out
    }

    fn fixed(r: [u8; 32], s: [u8; 32]) -> Vec<u8> {
        [r, s].concat()
    }

    fn read(der: &[u8]) -> Option<Vec<u8>> {
        EcdsaSignature::Der(der.to_vec())
            .to_jws()
            .map(|s| s.to_vec())
    }

    #[test]
    fn a_digest_is_the_sha_256_of_the_message() {
        // FIPS 180-2, appendix B.1.
        let abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let hex: String = Sha256Digest::of(b"abc")
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(hex, abc);
    }

    #[test]
    fn the_order_is_the_one_of_the_tests() {
        assert_eq!(ORDER, P256_ORDER);
    }

    /// Both forms of one signature give the same bytes, with the lower `S`, whichever `S` the
    /// service answered with; and they verify.
    #[test]
    fn both_forms_give_one_signature_with_the_lower_s() {
        for i in 0..200u32 {
            let key = Es256Key::generate();
            let message = i.to_be_bytes();
            let low = key.sign(&message);
            for given in [low.clone(), other_s(&low)] {
                assert_eq!(read(&der(&given)).unwrap(), low);
                let got = EcdsaSignature::Fixed(given).to_jws().unwrap();
                assert_eq!(got.to_vec(), low);
                assert!(key.public().verify(&message, &got));
            }
        }
    }

    /// The edges of the range of `R` and `S`, and of the half of it.
    #[test]
    fn each_number_is_from_one_to_the_order_less_one() {
        let mut above_half = HALF_ORDER;
        above_half[31] += 1;
        for (r, s, low) in [
            (small(1), small(1), small(1)),
            (highest(), HALF_ORDER, HALF_ORDER),
            // The next one is `n - half`, which is `half + 1`.
            (small(1), above_half, HALF_ORDER),
            (small(0x80), highest(), small(1)),
        ] {
            let expected = fixed(r, low);
            assert_eq!(read(&der(&fixed(r, s))), Some(expected.clone()));
            let got = EcdsaSignature::Fixed(fixed(r, s)).to_jws();
            assert_eq!(got.map(|s| s.to_vec()), Some(expected));
        }
        for (r, s) in [
            (small(0), small(1)),
            (small(1), small(0)),
            (P256_ORDER, small(1)),
            (small(1), P256_ORDER),
            ([0xff; 32], small(1)),
            (small(1), [0xff; 32]),
        ] {
            assert_eq!(EcdsaSignature::Fixed(fixed(r, s)).to_jws(), None);
            assert_eq!(read(&der(&fixed(r, s))), None, "{r:?} {s:?}");
        }
    }

    #[test]
    fn a_fixed_signature_has_64_bytes() {
        for len in 0..200 {
            let got = EcdsaSignature::Fixed(vec![1; len]).to_jws();
            assert_eq!(got.is_some(), len == 64, "{len}");
        }
        // Neither form is taken for the other.
        let signature = Es256Key::generate().sign(b"m");
        assert_eq!(read(&signature), None);
        assert_eq!(EcdsaSignature::Fixed(der(&signature)).to_jws(), None);
    }

    /// Each of these says 1 and 1, or 1 and 0x80, in another way than DER does, or something
    /// else.
    #[test]
    fn a_der_signature_has_one_spelling() {
        let one = &[2, 1, 1][..];
        let seq = |body: &[u8]| [&[0x30, u8::try_from(body.len()).unwrap()], body].concat();
        assert_eq!(
            read(&seq(&[one, one].concat())),
            Some(fixed(small(1), small(1)))
        );
        let sign_byte = seq(&[one, &[2, 2, 0, 0x80]].concat());
        assert_eq!(read(&sign_byte), Some(fixed(small(1), small(0x80))));
        let pair = [one, one].concat();
        let long = [&[2, 33][..], &[1; 33], one].concat();
        let padded = [&[2, 33, 0][..], &[0x7f; 32], one].concat();
        for (name, der) in [
            ("nothing", vec![]),
            ("a tag alone", vec![0x30]),
            ("an empty sequence", seq(&[])),
            ("another tag", [&[0x31, 6][..], &pair].concat()),
            (
                "a constructed context tag",
                [&[0xa0, 6][..], &pair].concat(),
            ),
            ("one integer", seq(one)),
            ("three integers", seq(&[one, one, one].concat())),
            (
                "a byte after the sequence",
                [&seq(&pair)[..], &[0]].concat(),
            ),
            (
                "a byte in the sequence after the integers",
                seq(&[&pair[..], &[0]].concat()),
            ),
            ("a byte missing", seq(&pair)[..7].to_vec()),
            ("a length one short", [&[0x30, 5][..], &pair].concat()),
            ("a length one long", [&[0x30, 7][..], &pair].concat()),
            (
                "a length in two bytes",
                [&[0x30, 0x81, 6][..], &pair].concat(),
            ),
            (
                "a length in three bytes",
                [&[0x30, 0x82, 0, 6][..], &pair].concat(),
            ),
            (
                "no fixed length",
                [&[0x30, 0x80][..], &pair, &[0, 0]].concat(),
            ),
            (
                "an integer's length in two bytes",
                seq(&[&[2, 0x81, 1, 1], one].concat()),
            ),
            ("an integer past the end", seq(&[one, &[2, 2, 1]].concat())),
            ("an integer without a length", seq(&[one, &[2]].concat())),
            ("an integer of no bytes", seq(&[one, &[2, 0]].concat())),
            ("another kind of number", seq(&[&[10, 1, 1], one].concat())),
            ("zero", seq(&[one, &[2, 1, 0]].concat())),
            ("two bytes of zero", seq(&[one, &[2, 2, 0, 0]].concat())),
            ("a negative number", seq(&[one, &[2, 1, 0x80]].concat())),
            ("minus one", seq(&[&[2, 1, 0xff], one].concat())),
            (
                "a zero that is not needed",
                seq(&[one, &[2, 2, 0, 1]].concat()),
            ),
            (
                "two zeros in front",
                seq(&[one, &[2, 3, 0, 0, 0x80]].concat()),
            ),
            ("a zero before 32 bytes that need none", seq(&padded)),
            ("a number of 33 bytes", seq(&long)),
        ] {
            assert_eq!(read(&der), None, "{name}");
        }
    }

    /// Whatever the bytes are, what is read is written back as the same bytes, but for the
    /// lower `S`. So no two texts give one pair of numbers. The bytes are good signatures with a
    /// byte changed, taken out or put in at each place.
    #[test]
    fn what_is_read_is_the_one_spelling_of_it() {
        let mut taken = 0;
        let check = |bytes: &[u8]| {
            let Some(got) = read(bytes) else { return 0 };
            let other = der(&other_s(&got));
            assert!(bytes == der(&got) || bytes == other, "{bytes:?}");
            assert!(got[32..] <= HALF_ORDER[..]);
            1
        };
        for i in 0..40u8 {
            let good = der(&Es256Key::generate().sign(&[i]));
            assert_eq!(check(&good), 1);
            for at in 0..good.len() {
                let mut without = good.clone();
                without.remove(at);
                taken += check(&without) + check(&good[..at]);
                for byte in [0, 1, 2, 0x20, 0x21, 0x30, 0x7f, 0x80, 0x81, 0xff] {
                    let (mut changed, mut longer) = (good.clone(), good.clone());
                    changed[at] = byte;
                    longer.insert(at, byte);
                    taken += check(&changed) + check(&longer);
                }
            }
        }
        // Changed digits of `R` and `S` are other numbers, so many of these are read.
        assert!(taken > 10_000, "{taken}");
    }

    /// Every signature that project Wycheproof calls valid is read, in both forms, and comes out
    /// as one that verifies; its other `S` as the same. What is read of the others verifies no
    /// more than they do.
    #[test]
    fn the_wycheproof_signatures_are_read() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/es256-tokens/wycheproof/ecdsa_secp256r1_sha256_p1363_test.json");
        let file: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let hex = |text: &Value| -> Vec<u8> {
            let text = text.as_str().unwrap();
            (0..text.len() / 2)
                .map(|i| u8::from_str_radix(&text[2 * i..][..2], 16).unwrap())
                .collect()
        };
        let mut valid = 0;
        for group in file["testGroups"].as_array().unwrap() {
            let point = hex(&group["publicKey"]["uncompressed"]);
            let key = crate::VerifyingKey::from_p256_point(&point).unwrap();
            for test in group["tests"].as_array().unwrap() {
                let (message, signature) = (hex(&test["msg"]), hex(&test["sig"]));
                let is_valid = test["result"] == "valid";
                valid += u32::from(is_valid);
                let got = EcdsaSignature::Fixed(signature.clone()).to_jws();
                let verifies = got.is_some_and(|s| key.verify(&message, &s));
                assert_eq!(verifies, is_valid, "tcId {}", test["tcId"]);
                if signature.len() == 64 {
                    let of_der = read(&der(&signature));
                    assert_eq!(of_der, got.map(|s| s.to_vec()), "tcId {}", test["tcId"]);
                }
            }
        }
        assert_eq!(valid, 173);
    }
}
