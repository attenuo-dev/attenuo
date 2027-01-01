//! Ed25519 key handling: generation, PEM import/export, and detached signatures.
//!
//! Tokens are signed with EdDSA (Ed25519); the same key signs the originating-user block. The
//! keys that verify tokens, P-256 ones among them, are in [`crate::verifying_key`]. Private keys
//! are stored and exchanged as PKCS#8 (`PRIVATE KEY` PEM), public keys as SubjectPublicKeyInfo
//! (`PUBLIC KEY` PEM), which is what `openssl genpkey -algorithm ed25519` and `openssl pkey
//! -pubout` produce.

use aws_lc_rs::hmac;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use zeroize::Zeroizing;

use crate::error::TokenError;
use crate::primitives::{ed25519_from_pkcs8, verify_ed25519};

/// DER prefix of a SubjectPublicKeyInfo for an Ed25519 key (RFC 8410 §4): a 44-byte structure
/// whose last 32 bytes are the raw public key.
const SPKI_ED25519_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// An Ed25519 signing key together with its PKCS#8 encoding. Both are overwritten when the
/// key is dropped, `pair` by the library.
pub(crate) struct SigningKey {
    pkcs8_der: Zeroizing<Vec<u8>>,
    pair: Ed25519KeyPair,
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKey").finish_non_exhaustive()
    }
}

impl SigningKey {
    /// Generate a fresh random key pair.
    pub(crate) fn generate() -> Result<Self, TokenError> {
        let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
            .map_err(|_| TokenError::Key("failed to generate Ed25519 key".into()))?;
        Self::from_pkcs8_der(Zeroizing::new(doc.as_ref().to_vec()))
    }

    /// Parse a PKCS#8 `PRIVATE KEY` PEM (v1 or v2).
    pub(crate) fn from_pem(pem: &str) -> Result<Self, TokenError> {
        Self::from_pkcs8_der(Zeroizing::new(pem_decode(pem, "PRIVATE KEY")?))
    }

    fn from_pkcs8_der(pkcs8_der: Zeroizing<Vec<u8>>) -> Result<Self, TokenError> {
        let pair = ed25519_from_pkcs8(&pkcs8_der)?;
        Ok(Self { pkcs8_der, pair })
    }

    /// The PKCS#8 DER document.
    #[cfg(test)]
    pub(crate) fn pkcs8_der(&self) -> &[u8] {
        &self.pkcs8_der
    }

    /// PKCS#8 `PRIVATE KEY` PEM. Handle with care: this is the issuer's secret.
    pub(crate) fn private_pem(&self) -> String {
        pem_encode(&self.pkcs8_der, "PRIVATE KEY")
    }

    /// A secret of this key for `label`: HMAC-SHA256 of the label, keyed by the key's 32-byte
    /// seed. The same for every PKCS#8 form of the key.
    pub(crate) fn secret_for(&self, label: &str) -> Zeroizing<[u8; 32]> {
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.seed()[..]);
        let tag = hmac::sign(&key, label.as_bytes());
        let mut secret = Zeroizing::new([0u8; 32]);
        secret.copy_from_slice(tag.as_ref());
        secret
    }

    /// The 32-byte seed (RFC 8410 section 7: an OCTET STRING in the `privateKey` one), which
    /// follows the algorithm identifier in both versions of PKCS#8.
    fn seed(&self) -> Zeroizing<[u8; 32]> {
        /// The OID of Ed25519, then the headers of the two OCTET STRINGs.
        const BEFORE: [u8; 9] = [0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];
        let at = self
            .pkcs8_der
            .windows(BEFORE.len())
            .position(|w| w == BEFORE)
            .map(|i| i + BEFORE.len());
        let mut seed = Zeroizing::new([0u8; 32]);
        // `from_pkcs8_der` parsed the key, so it has this form.
        let raw = at.and_then(|i| self.pkcs8_der.get(i..i + 32));
        seed.copy_from_slice(raw.expect("a parsed Ed25519 key has a seed"));
        seed
    }

    /// The public half.
    pub(crate) fn public_key(&self) -> PublicKey {
        let mut raw = [0u8; 32];
        raw.copy_from_slice(self.pair.public_key().as_ref());
        PublicKey { raw }
    }

    /// Detached Ed25519 signature over `message`, base64url (no padding).
    pub(crate) fn sign_detached(&self, message: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(self.pair.sign(message).as_ref())
    }

    /// Ed25519 signature over `message`, the 64 raw bytes.
    pub(crate) fn sign_raw(&self, message: &[u8]) -> Vec<u8> {
        self.pair.sign(message).as_ref().to_vec()
    }
}

/// The y coordinates (little-endian, sign bit clear) of the eight points of small order on
/// Ed25519: 0 (order 4, both signs), 1 (the identity), p - 1 (order 2), and the two values of
/// the four points of order 8.
const SMALL_ORDER_Y: [[u8; 32]; 5] = [
    [0; 32],
    {
        let mut y = [0; 32];
        y[0] = 1;
        y
    },
    {
        let mut y = [0xff; 32];
        y[0] = 0xec;
        y[31] = 0x7f;
        y
    },
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x05,
    ],
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0x7a,
    ],
];

/// Whether `raw` is an Ed25519 public key no honest signer has: a point of small order (any
/// of the eight, with either sign bit), or a y coordinate that is not reduced (y at least
/// p = 2^255 - 19, the non-canonical encodings). Under such a key some signatures verify for
/// every message: with the identity point, `R` = the identity and `s` = 0 is one. So every key the
/// issuer takes from outside the process goes through this check first.
///
/// The library does not replace it: `aws-lc-rs` refuses a y that is not reduced, but takes the
/// points of small order, the identity among them. `ring`, which earlier builds used, takes both
/// kinds, so this check is also what gives every build the same answer.
pub fn is_weak_ed25519_key(raw: &[u8; 32]) -> bool {
    let mut y = *raw;
    y[31] &= 0x7f;
    // y >= p: y[31] is 0x7f, y[1..31] are all 0xff and y[0] >= 0xed.
    let not_reduced = y[31] == 0x7f && y[1..31].iter().all(|&b| b == 0xff) && y[0] >= 0xed;
    not_reduced || SMALL_ORDER_Y.contains(&y)
}

/// An Ed25519 public key (raw 32 bytes).
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct PublicKey {
    raw: [u8; 32],
}

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PublicKey({})", URL_SAFE_NO_PAD.encode(self.raw))
    }
}

impl PublicKey {
    /// The key of the raw 32 bytes.
    ///
    /// # Errors
    ///
    /// [`TokenError::Key`] when the bytes are not the canonical encoding of an Ed25519 point
    /// (y at least p) or encode a point of small order ([`is_weak_ed25519_key`]).
    pub(crate) fn from_raw(raw: [u8; 32]) -> Result<Self, TokenError> {
        if is_weak_ed25519_key(&raw) {
            return Err(TokenError::Key(
                "the Ed25519 public key is a point of small order or is not canonically \
                 encoded; no private key stands behind it, and some signatures verify under it \
                 for any message"
                    .into(),
            ));
        }
        Ok(Self { raw })
    }

    /// The `kid` of the raw 32 bytes, without checking them.
    pub(crate) fn kid_of_raw(raw: [u8; 32]) -> String {
        Self { raw }.kid()
    }

    /// Parse a SubjectPublicKeyInfo `PUBLIC KEY` PEM holding an Ed25519 key.
    pub(crate) fn from_pem(pem: &str) -> Result<Self, TokenError> {
        Self::from_spki_der(&pem_decode(pem, "PUBLIC KEY")?)
    }

    /// Parse the SubjectPublicKeyInfo DER of an Ed25519 key.
    pub(crate) fn from_spki_der(der: &[u8]) -> Result<Self, TokenError> {
        der.strip_prefix(&SPKI_ED25519_PREFIX)
            .and_then(|raw| raw.try_into().ok())
            .ok_or_else(|| TokenError::Key("public key is not an Ed25519 SPKI".into()))
            .and_then(Self::from_raw)
    }

    fn spki_der(&self) -> Vec<u8> {
        let mut der = SPKI_ED25519_PREFIX.to_vec();
        der.extend_from_slice(&self.raw);
        der
    }

    /// SubjectPublicKeyInfo `PUBLIC KEY` PEM.
    pub(crate) fn to_pem(&self) -> String {
        pem_encode(&self.spki_der(), "PUBLIC KEY")
    }

    /// Key id (`kid`): base64url (no padding) of the first 16 bytes of SHA-256 over the
    /// SubjectPublicKeyInfo DER.
    pub(crate) fn kid(&self) -> String {
        kid_of_spki(&self.spki_der())
    }

    /// Raw 32-byte key.
    pub(crate) fn raw(&self) -> &[u8] {
        &self.raw
    }

    /// [`PublicKey::raw`], as an array.
    pub(crate) fn to_raw(&self) -> [u8; 32] {
        self.raw
    }

    /// Verify a detached signature produced by [`SigningKey::sign_detached`].
    pub(crate) fn verify_detached(&self, message: &[u8], signature_b64: &str) -> bool {
        URL_SAFE_NO_PAD
            .decode(signature_b64)
            .is_ok_and(|sig| self.verify(message, &sig))
    }

    /// Verify a raw 64-byte Ed25519 signature.
    pub(crate) fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        verify_ed25519(&self.raw, message, signature)
    }
}

/// The `kid` of the key with this SubjectPublicKeyInfo DER.
pub(crate) fn kid_of_spki(der: &[u8]) -> String {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, der);
    URL_SAFE_NO_PAD.encode(&digest.as_ref()[..16])
}

pub(crate) fn pem_encode(der: &[u8], label: &str) -> String {
    let b64 = STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 is ascii"));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

pub(crate) fn pem_decode(pem: &str, label: &str) -> Result<Vec<u8>, TokenError> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let body = pem
        .split_once(&begin)
        .and_then(|(_, rest)| rest.split_once(&end))
        .map(|(body, _)| body)
        .ok_or_else(|| TokenError::Key(format!("expected a `{label}` PEM block")))?;
    // Of a private key too, so it is overwritten, and with room for all of it, so that it is
    // never moved.
    let mut b64 = Zeroizing::new(String::with_capacity(body.len()));
    b64.extend(body.chars().filter(|c| !c.is_whitespace()));
    STANDARD
        .decode(b64.as_bytes())
        // Not the decoder's message: it names the refused byte, which is part of the file.
        .map_err(|_| TokenError::Key("invalid PEM base64".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The secret of a label comes from the seed, so both PKCS#8 forms of one key give it, and
    /// another label or key gives another. The expected value was made with Python's `hmac`.
    #[test]
    fn a_key_has_one_secret_for_a_label_in_either_pkcs8_form() {
        let seed = [7u8; 32];
        let v1 = [
            &[0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05][..],
            &[0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20],
            &seed,
        ]
        .concat();
        let public = Ed25519KeyPair::from_seed_unchecked(&seed)
            .unwrap()
            .public_key()
            .as_ref()
            .to_vec();
        let v2 = [
            &[0x30, 0x53, 0x02, 0x01, 0x01, 0x30, 0x05][..],
            &[0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20],
            &seed,
            &[0xa1, 0x23, 0x03, 0x21, 0x00],
            &public,
        ]
        .concat();
        let of = |der: &[u8]| SigningKey::from_pem(&pem_encode(der, "PRIVATE KEY")).unwrap();
        let (one, two) = (of(&v1), of(&v2));
        assert_ne!(one.private_pem(), two.private_pem());
        let hex: String = one
            .secret_for("a label")
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            hex,
            "b6d594544c26996d696e5128f08ed836673485891ed9500c45c109d965249158"
        );
        assert_eq!(one.secret_for("a label"), two.secret_for("a label"));
        assert_ne!(one.secret_for("a label"), one.secret_for("another"));
        let made = SigningKey::generate().unwrap();
        assert_ne!(one.secret_for("a label"), made.secret_for("a label"));
        assert_eq!(
            Ed25519KeyPair::from_seed_unchecked(&made.seed()[..])
                .unwrap()
                .public_key()
                .as_ref(),
            made.public_key().raw()
        );
    }

    /// The identity point, under which `R` = identity, `s` = 0 verifies for every message.
    fn identity() -> [u8; 32] {
        let mut raw = [0; 32];
        raw[0] = 1;
        raw
    }

    #[test]
    fn the_library_alone_accepts_the_identity_probe_so_the_key_is_refused_first() {
        let mut sig = [0u8; 64];
        sig[0] = 1;
        for message in [&b"a token"[..], b"another"] {
            assert!(
                verify_ed25519(&identity(), message, &sig),
                "the library now refuses the probe itself; the check below is still kept"
            );
        }
        assert!(is_weak_ed25519_key(&identity()));
        assert!(matches!(
            PublicKey::from_raw(identity()),
            Err(TokenError::Key(_))
        ));
        let spki = pem_encode(
            &[&SPKI_ED25519_PREFIX[..], &identity()].concat(),
            "PUBLIC KEY",
        );
        assert!(matches!(
            PublicKey::from_pem(&spki),
            Err(TokenError::Key(_))
        ));
    }

    #[test]
    fn every_small_order_and_unreduced_encoding_is_weak_and_real_keys_are_not() {
        // Written out in full, not read from `SMALL_ORDER_Y`, so that a wrong entry in the
        // table fails here. The two points of order 8 are the published encodings; 0, 1 and
        // p - 1 are the points of order 4, 1 and 2. Each with the sign bit clear and set.
        let vectors = [
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000080",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000080",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        ];
        for v in vectors {
            let mut raw = [0u8; 32];
            for (i, b) in raw.iter_mut().enumerate() {
                *b = u8::from_str_radix(&v[2 * i..2 * i + 2], 16).unwrap();
            }
            assert!(is_weak_ed25519_key(&raw), "{v}");
            assert!(PublicKey::from_raw(raw).is_err(), "{v}");
        }
        // y = p .. 2^255 - 1, with either sign bit.
        for low in 0xed..=0xffu8 {
            let mut y = [0xff; 32];
            y[0] = low;
            y[31] = 0x7f;
            assert!(is_weak_ed25519_key(&y), "{low:#x}");
            y[31] = 0xff;
            assert!(is_weak_ed25519_key(&y), "{low:#x}");
        }
        // p - 2 is reduced and of large order.
        let mut below = [0xff; 32];
        below[0] = 0xeb;
        below[31] = 0x7f;
        assert!(!is_weak_ed25519_key(&below));
        for _ in 0..64 {
            let k = SigningKey::generate().unwrap();
            let raw: [u8; 32] = k.public_key().raw().try_into().unwrap();
            assert!(!is_weak_ed25519_key(&raw));
            assert_eq!(PublicKey::from_raw(raw).unwrap(), k.public_key());
        }
    }

    #[test]
    fn private_pem_round_trip_keeps_public_key() {
        let k = SigningKey::generate().unwrap();
        let back = SigningKey::from_pem(&k.private_pem()).unwrap();
        assert_eq!(k.public_key(), back.public_key());
    }

    /// The buffer of the PKCS#8 bytes is the one that is overwritten at the drop, for a key that
    /// is made and for one that is read.
    #[test]
    fn the_pkcs8_bytes_are_in_a_buffer_that_is_overwritten() {
        fn overwritten(_: &Zeroizing<Vec<u8>>) {}
        let made = SigningKey::generate().unwrap();
        let read = SigningKey::from_pem(&made.private_pem()).unwrap();
        overwritten(&made.pkcs8_der);
        overwritten(&read.pkcs8_der);
        assert_eq!(made.pkcs8_der(), read.pkcs8_der());
    }

    #[test]
    fn public_pem_round_trip() {
        let k = SigningKey::generate().unwrap();
        let pk = k.public_key();
        let pem = pk.to_pem();
        assert!(pem.starts_with("-----BEGIN PUBLIC KEY-----\n"));
        assert_eq!(PublicKey::from_pem(&pem).unwrap(), pk);
        // jsonwebtoken's own PEM parser accepts it too
        jsonwebtoken::DecodingKey::from_ed_pem(pem.as_bytes()).unwrap();
    }

    #[test]
    fn kid_is_22_chars_and_stable_per_key() {
        let k = SigningKey::generate().unwrap();
        let other = SigningKey::generate().unwrap();
        let kid = k.public_key().kid();
        assert_eq!(kid.len(), 22);
        assert!(kid
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
        assert_eq!(
            kid,
            PublicKey::from_pem(&k.public_key().to_pem()).unwrap().kid()
        );
        assert_ne!(kid, other.public_key().kid());
    }

    #[test]
    fn detached_signature_verifies_only_for_same_message_and_key() {
        let k = SigningKey::generate().unwrap();
        let other = SigningKey::generate().unwrap();
        let sig = k.sign_detached(b"hello");
        assert!(k.public_key().verify_detached(b"hello", &sig));
        assert!(!k.public_key().verify_detached(b"hellp", &sig));
        assert!(!other.public_key().verify_detached(b"hello", &sig));
        assert!(!k.public_key().verify_detached(b"hello", "not base64!"));
    }

    #[test]
    fn rejects_wrong_pem_label_and_garbage() {
        let k = SigningKey::generate().unwrap();
        assert!(matches!(
            PublicKey::from_pem(&k.private_pem()),
            Err(TokenError::Key(_))
        ));
        assert!(matches!(
            SigningKey::from_pem("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"),
            Err(TokenError::Key(_))
        ));
    }
}
