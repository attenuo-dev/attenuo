//! The public keys that tokens are checked with, each with its one algorithm (ADR-0047).
//!
//! A [`VerifyingKey`] is an Ed25519 key or a P-256 key. Its kind fixes its algorithm: Ed25519
//! means `EdDSA`, P-256 means `ES256`. Nothing pairs them in another way, so the `alg` of a
//! token's header can only make the token fail, never choose how it is checked.
//!
//! [`VerifyingKey::from_jwk`] reads one key of a JWKS, and
//! [`Verifier::from_jwks`](crate::Verifier::from_jwks) a whole one; [`VerifyingKey::to_jwk`]
//! writes one. An issuer signs with a P-256 key only when an external signer holds it
//! ([`crate::signer`]).

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ring::agreement;
use ring::rand::SystemRandom;
use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_FIXED};
use serde_json::{json, Map, Value};

use crate::error::TokenError;
use crate::es256::HALF_ORDER;
use crate::keys::{kid_of_spki, pem_decode, pem_encode, PublicKey};

/// The signature algorithm of a [`VerifyingKey`], fixed by the kind of the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KeyAlgorithm {
    /// Ed25519 (RFC 8037).
    EdDsa,
    /// ECDSA over P-256 with SHA-256 (RFC 7518 section 3.4).
    Es256,
}

impl KeyAlgorithm {
    /// The JOSE name: what `alg` holds in the header of a token that such a key signed.
    pub const fn name(self) -> &'static str {
        match self {
            Self::EdDsa => "EdDSA",
            Self::Es256 => "ES256",
        }
    }
}

impl std::fmt::Display for KeyAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// DER prefix of a SubjectPublicKeyInfo for a P-256 key with an uncompressed point (RFC 5480):
/// a 91-byte structure whose last 65 bytes are the point.
const SPKI_P256_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// Length of an uncompressed P-256 point: `04`, then the coordinates of 32 bytes each.
const P256_POINT_LEN: usize = 65;

/// A public key that verifies tokens, with the one algorithm its kind has.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifyingKey(Kind);

#[derive(Clone, PartialEq, Eq)]
enum Kind {
    Ed25519(PublicKey),
    /// The uncompressed point, checked to be on the curve.
    P256([u8; P256_POINT_LEN]),
}

impl std::fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifyingKey")
            .field("algorithm", &self.algorithm())
            .field("kid", &self.kid())
            .finish()
    }
}

impl VerifyingKey {
    pub(crate) fn ed25519(key: PublicKey) -> Self {
        Self(Kind::Ed25519(key))
    }

    /// The Ed25519 key, when it is one: the only kind that signs an audit log or certifies a
    /// delegated key.
    pub(crate) fn as_ed25519(&self) -> Option<&PublicKey> {
        match &self.0 {
            Kind::Ed25519(key) => Some(key),
            Kind::P256(_) => None,
        }
    }

    /// The key of the raw 32 bytes of an Ed25519 public key.
    ///
    /// # Errors
    ///
    /// [`TokenError::Key`] when the key is weak ([`crate::is_weak_ed25519_key`]).
    pub fn from_ed25519(raw: [u8; 32]) -> Result<Self, TokenError> {
        PublicKey::from_raw(raw).map(Self::ed25519)
    }

    /// The P-256 key of an uncompressed point: `04`, then `x` and `y` of 32 bytes each.
    ///
    /// # Errors
    ///
    /// [`TokenError::Key`] when `point` has another form or is not on the curve.
    pub fn from_p256_point(point: &[u8]) -> Result<Self, TokenError> {
        let point: [u8; P256_POINT_LEN] =
            point.try_into().ok().filter(is_on_p256).ok_or_else(|| {
                TokenError::Key("the P-256 public key is not a point on the curve".into())
            })?;
        Ok(Self(Kind::P256(point)))
    }

    /// The key of a `PUBLIC KEY` PEM (SubjectPublicKeyInfo): Ed25519, or P-256 with an
    /// uncompressed point.
    ///
    /// # Errors
    ///
    /// [`TokenError::Key`] when `pem` has no `PUBLIC KEY` block, its body is not base64, it
    /// holds a key of another kind, a weak Ed25519 key ([`crate::is_weak_ed25519_key`]) or a
    /// point that is not on the curve.
    pub fn from_public_pem(pem: &str) -> Result<Self, TokenError> {
        let der = pem_decode(pem, "PUBLIC KEY")?;
        match der.strip_prefix(&SPKI_P256_PREFIX) {
            Some(point) => Self::from_p256_point(point),
            None => PublicKey::from_spki_der(&der).map(Self::ed25519),
        }
    }

    /// Read one key of a JWKS. `Ok(None)` for a key of a kind that signs no token (an RSA key,
    /// another curve, something that is not an object): a reader skips it, so that a kind added
    /// later does not break it.
    ///
    /// | Key | `kty` | `crv` | `alg`, if there | `use`, if there | Coordinates |
    /// |---|---|---|---|---|---|
    /// | Ed25519 | `OKP` | `Ed25519` | `EdDSA` | `sig` | `x`, 32 bytes |
    /// | P-256 | `EC` | `P-256` | `ES256` | `sig` | `x` and `y`, 32 bytes each |
    ///
    /// Other members are not read, `kid` among them: it names the key and is not part of it.
    ///
    /// # Errors
    ///
    /// [`TokenError::Key`] for a key of one of the two kinds that cannot be used: `alg` or `use`
    /// says something else, a coordinate is missing, is not base64url without padding or is not
    /// 32 bytes, the point is not on the curve, or the Ed25519 key is weak
    /// ([`crate::is_weak_ed25519_key`]).
    pub fn from_jwk(jwk: &Value) -> Result<Option<Self>, TokenError> {
        let Some(jwk) = jwk.as_object() else {
            return Ok(None);
        };
        let text = |name: &str| jwk.get(name).and_then(Value::as_str);
        let algorithm = match (text("kty"), text("crv")) {
            (Some("OKP"), Some("Ed25519")) => KeyAlgorithm::EdDsa,
            (Some("EC"), Some("P-256")) => KeyAlgorithm::Es256,
            _ => return Ok(None),
        };
        for (name, expected) in [("alg", algorithm.name()), ("use", "sig")] {
            if jwk.get(name).is_some_and(|v| v != expected) {
                return Err(TokenError::Key(format!(
                    "the JWK's `{name}` is not `{expected}`"
                )));
            }
        }
        let x = coordinate(jwk, "x")?;
        match algorithm {
            KeyAlgorithm::EdDsa => PublicKey::from_raw(x).map(Self::ed25519),
            KeyAlgorithm::Es256 => {
                let y = coordinate(jwk, "y")?;
                Self::from_p256_point(&[&[0x04][..], &x, &y].concat())
            }
        }
        .map(Some)
    }

    /// The key as an entry of a JWKS, with the members in the table of [`VerifyingKey::from_jwk`]
    /// and its [`VerifyingKey::kid`].
    pub fn to_jwk(&self) -> Value {
        let (alg, kid) = (self.algorithm().name(), self.kid());
        match &self.0 {
            Kind::Ed25519(key) => json!({
                "kty": "OKP",
                "crv": "Ed25519",
                "alg": alg,
                "use": "sig",
                "kid": kid,
                "x": URL_SAFE_NO_PAD.encode(key.raw()),
            }),
            Kind::P256(point) => json!({
                "kty": "EC",
                "crv": "P-256",
                "alg": alg,
                "use": "sig",
                "kid": kid,
                "x": URL_SAFE_NO_PAD.encode(&point[1..33]),
                "y": URL_SAFE_NO_PAD.encode(&point[33..]),
            }),
        }
    }

    /// The algorithm of the key's signatures.
    pub fn algorithm(&self) -> KeyAlgorithm {
        match self.0 {
            Kind::Ed25519(_) => KeyAlgorithm::EdDsa,
            Kind::P256(_) => KeyAlgorithm::Es256,
        }
    }

    /// The `kid` attenuo gives the key: base64url (no padding) of the first 16 bytes of SHA-256
    /// over its SubjectPublicKeyInfo DER, for a P-256 key the form with the uncompressed point.
    pub fn kid(&self) -> String {
        match &self.0 {
            Kind::Ed25519(key) => key.kid(),
            Kind::P256(point) => kid_of_spki(&p256_spki(point)),
        }
    }

    /// The key as a `PUBLIC KEY` PEM (SubjectPublicKeyInfo).
    pub fn to_public_pem(&self) -> String {
        match &self.0 {
            Kind::Ed25519(key) => key.to_pem(),
            Kind::P256(point) => pem_encode(&p256_spki(point), "PUBLIC KEY"),
        }
    }

    /// Whether `signature` is this key's signature over `message`, by the key's own algorithm.
    ///
    /// An `ES256` signature is `R` and `S`, 32 bytes each. One whose `S` is in the upper half of
    /// its range is refused, although RFC 7518 allows it: whoever sees a signature can compute
    /// that second form of it, and a token has one form only.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        match &self.0 {
            Kind::Ed25519(key) => key.verify(message, signature),
            Kind::P256(point) => {
                // `ring` refuses any other length, and an `R` or `S` that is zero or not below
                // the order.
                signature.get(32..).is_some_and(|s| *s <= HALF_ORDER[..])
                    && UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
                        .verify(message, signature)
                        .is_ok()
            }
        }
    }

    /// [`VerifyingKey::verify`] for a signature in base64url without padding. Another spelling
    /// of the same bytes (padding, unused bits that are not zero) is refused.
    pub(crate) fn verify_b64(&self, message: &[u8], signature: &str) -> bool {
        URL_SAFE_NO_PAD
            .decode(signature)
            .is_ok_and(|signature| self.verify(message, &signature))
    }
}

/// A member of a JWK that holds 32 bytes in base64url without padding.
fn coordinate(jwk: &Map<String, Value>, name: &str) -> Result<[u8; 32], TokenError> {
    jwk.get(name)
        .and_then(Value::as_str)
        .and_then(|text| URL_SAFE_NO_PAD.decode(text).ok())
        .and_then(|raw| raw.try_into().ok())
        .ok_or_else(|| {
            TokenError::Key(format!(
                "the JWK's `{name}` is not 32 bytes in base64url without padding"
            ))
        })
}

fn p256_spki(point: &[u8; P256_POINT_LEN]) -> Vec<u8> {
    [&SPKI_P256_PREFIX[..], point].concat()
}

/// Whether `point` is an uncompressed point on P-256. `ring` checks a public key when it uses
/// it and has no call that only checks, so this runs a key agreement with it and drops the
/// result. It also fails when the system has no random numbers, which refuses the key.
fn is_on_p256(point: &[u8; P256_POINT_LEN]) -> bool {
    agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, &SystemRandom::new())
        .and_then(|own| {
            let peer = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, point);
            agreement::agree_ephemeral(own, &peer, |_| ())
        })
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::SigningKey;
    use crate::testing::{other_s, Es256Key, P256_ORDER};
    use serde_json::json;

    fn hex(text: &Value) -> Vec<u8> {
        let text = text.as_str().unwrap().as_bytes();
        text.chunks(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    /// The vectors of project Wycheproof for `ES256`. Every signature they call valid passes,
    /// but for those with the higher `S`; every other one fails.
    #[test]
    fn the_wycheproof_signatures_get_their_verdicts() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/es256-tokens/wycheproof/ecdsa_secp256r1_sha256_p1363_test.json");
        let file: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let (mut valid, mut high) = (0, 0);
        for group in file["testGroups"].as_array().unwrap() {
            let key =
                VerifyingKey::from_p256_point(&hex(&group["publicKey"]["uncompressed"])).unwrap();
            let pem = group["publicKeyPem"].as_str().unwrap();
            assert_eq!(key, VerifyingKey::from_public_pem(pem).unwrap());
            for test in group["tests"].as_array().unwrap() {
                let signature = hex(&test["sig"]);
                let is_valid = test["result"] == "valid";
                let is_high = signature.len() == 64 && signature[32..] > HALF_ORDER[..];
                valid += usize::from(is_valid);
                high += usize::from(is_valid && is_high);
                assert_eq!(
                    key.verify(&hex(&test["msg"]), &signature),
                    is_valid && !is_high,
                    "tcId {}",
                    test["tcId"]
                );
                if is_valid && is_high {
                    let low = other_s(&signature);
                    assert!(key.verify(&hex(&test["msg"]), &low), "{}", test["tcId"]);
                }
            }
        }
        assert_eq!(valid, 173);
        assert!(high > 50, "{high} with the higher S");
    }

    #[test]
    fn half_the_order_is_the_highest_s() {
        // 2 * half + 1 = n
        let mut double = [0; 32];
        let mut carry = 1;
        for i in (0..32).rev() {
            let word = u16::from(HALF_ORDER[i]) * 2 + carry;
            double[i] = word.to_le_bytes()[0];
            carry = word >> 8;
        }
        assert_eq!(double, P256_ORDER);
    }

    #[test]
    fn a_signature_has_one_form() {
        let key = Es256Key::generate();
        let public = key.public();
        let signature = key.sign(b"message");
        assert!(public.verify(b"message", &signature));
        assert!(!public.verify(b"messagf", &signature));
        assert!(!public.verify(b"message", &other_s(&signature)));
        assert!(!Es256Key::generate().public().verify(b"message", &signature));
        for len in 0..64 {
            assert!(!public.verify(b"message", &signature[..len]), "{len}");
        }
        assert!(!public.verify(b"message", &[&signature[..], &[0]].concat()));
        let text = URL_SAFE_NO_PAD.encode(&signature);
        assert!(public.verify_b64(b"message", &text));
        assert!(!public.verify_b64(b"message", &format!("{text}==")));
        assert!(!public.verify_b64(b"message", &format!("{text}!")));
    }

    #[test]
    fn a_public_pem_comes_back_as_the_same_key() {
        let ed = VerifyingKey::ed25519(SigningKey::generate().unwrap().public_key());
        let ec = Es256Key::generate().public();
        for (key, algorithm, name) in [
            (ed, KeyAlgorithm::EdDsa, "EdDSA"),
            (ec, KeyAlgorithm::Es256, "ES256"),
        ] {
            assert_eq!(key.algorithm(), algorithm);
            assert_eq!(key.algorithm().to_string(), name);
            let pem = key.to_public_pem();
            let read = VerifyingKey::from_public_pem(&pem).unwrap();
            assert_eq!(read, key);
            assert_eq!(read.kid(), key.kid());
            assert_eq!(key.kid().len(), 22);
            let jwk = key.to_jwk();
            assert_eq!(VerifyingKey::from_jwk(&jwk).unwrap(), Some(read));
            assert_eq!(
                (&jwk["kid"], &jwk["use"]),
                (&json!(key.kid()), &json!("sig"))
            );
        }
    }

    /// The `kid` of a fixed key, computed with Python's `hashlib` from
    /// the `publicKeyDer` of the file: the key of the first group of the Wycheproof file.
    #[test]
    fn the_kid_is_the_digest_of_the_spki() {
        let x = "KSexBRK64-3c_kZ4KBKLrSkDJpkZ9whgacjE32xzKDg";
        let y = "x3h5ZOqsAOWSH7FJimD0YGdms9loUAFVjRqXTnNBUT4";
        let jwk = json!({"kty": "EC", "crv": "P-256", "x": x, "y": y});
        let key = VerifyingKey::from_jwk(&jwk).unwrap().unwrap();
        assert_eq!(key.kid(), "pWJ-GGWZax4UbshK-X1RiA");
    }

    #[test]
    fn a_public_pem_of_another_shape_is_refused() {
        let point = Es256Key::generate().point().to_vec();
        let mut off_curve = point.clone();
        off_curve[64] ^= 1;
        let with = |point: &[u8]| [&SPKI_P256_PREFIX[..], point].concat();
        let compressed = [&[2 + (point[64] & 1)], &point[1..33]].concat();
        for (name, der) in [
            ("off the curve", with(&off_curve)),
            ("one byte short", with(&point[..64])),
            ("one byte more", with(&[&point[..], &[0]].concat())),
            ("a compressed point", with(&compressed)),
            ("infinity", with(&[0])),
            ("nothing", vec![]),
        ] {
            let pem = pem_encode(&der, "PUBLIC KEY");
            let got = VerifyingKey::from_public_pem(&pem);
            assert!(matches!(got, Err(TokenError::Key(_))), "{name}: {got:?}");
        }
        let private = pem_encode(&with(&point), "PRIVATE KEY");
        assert!(VerifyingKey::from_public_pem(&private).is_err());
    }

    /// A key of another kind is skipped, one of these two kinds that cannot be used says why.
    #[test]
    fn a_jwk_is_a_key_or_skipped_or_says_what_is_wrong() {
        for other in [
            json!({"kty": "RSA", "n": "AQAB", "e": "AQAB"}),
            json!({"kty": "EC", "crv": "P-384"}),
            json!({"kty": "OKP", "crv": "X25519"}),
            json!({"kty": "EC"}),
            json!({"kty": 1, "crv": "P-256"}),
            json!([]),
            json!(null),
        ] {
            assert!(VerifyingKey::from_jwk(&other).unwrap().is_none(), "{other}");
        }
        let point = Es256Key::generate().point().to_vec();
        let good = json!({"kty": "EC", "crv": "P-256",
            "x": URL_SAFE_NO_PAD.encode(&point[1..33]), "y": URL_SAFE_NO_PAD.encode(&point[33..])});
        assert!(VerifyingKey::from_jwk(&good).unwrap().is_some());
        for (member, value, says) in [
            ("alg", json!("EdDSA"), "`alg` is not `ES256`"),
            ("alg", json!(null), "`alg` is not `ES256`"),
            ("use", json!("enc"), "`use` is not `sig`"),
            ("x", json!("AAAA"), "`x` is not 32 bytes"),
            ("y", json!(null), "`y` is not 32 bytes"),
            ("y", good["x"].clone(), "not a point on the curve"),
        ] {
            let mut jwk = good.clone();
            jwk[member] = value;
            let error = VerifyingKey::from_jwk(&jwk).unwrap_err().to_string();
            assert!(error.contains(says), "{member}: {error}");
        }
    }
}
