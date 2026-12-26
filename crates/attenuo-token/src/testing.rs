//! Test doubles: external signers of an Ed25519 and of a P-256 key, and that P-256 key, which
//! signs tokens as ADR-0047 describes.
//! Behind the `testing` feature; never in a release build.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use ring::digest::{digest, Context, SHA512};
use ring::rand::{SecureRandom as _, SystemRandom};
use ring::signature::{
    EcdsaKeyPair, Ed25519KeyPair, KeyPair as _, ECDSA_P256_SHA256_FIXED_SIGNING,
};

use crate::error::TokenError;
use crate::es256::{EcdsaSignature, Sha256Digest};
use crate::signer::{ExternalSigner, SignatureClass, SignerError};
use crate::verifying_key::VerifyingKey;

/// A P-256 key in memory. It signs with the lower of the two forms of `S`, the only one a
/// verifier accepts. [`Es256Signer`] gives one to an issuer.
pub struct Es256Key {
    pair: EcdsaKeyPair,
    /// The secret scalar, modulo the order of P-256.
    secret: Scalar,
}

/// The order of P-256, big-endian.
pub const P256_ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

impl Es256Key {
    /// A new key.
    ///
    /// # Panics
    ///
    /// When the system has no random numbers.
    #[must_use]
    pub fn generate() -> Self {
        let (secret, _, pkcs8) = p256_pair();
        let algorithm = &ECDSA_P256_SHA256_FIXED_SIGNING;
        let pair = EcdsaKeyPair::from_pkcs8(algorithm, &pkcs8, &SystemRandom::new());
        Self {
            pair: pair.expect("a new key"),
            secret,
        }
    }

    /// The uncompressed point: `04`, `x`, `y`.
    #[must_use]
    pub fn point(&self) -> &[u8] {
        self.pair.public_key().as_ref()
    }

    /// The public half.
    ///
    /// # Panics
    ///
    /// Never: the key's own point is on the curve.
    #[must_use]
    pub fn public(&self) -> VerifyingKey {
        VerifyingKey::from_p256_point(self.point()).expect("a point on the curve")
    }

    /// `R` and `S` of a signature over `message`, 32 bytes each, `S` the lower one.
    ///
    /// # Panics
    ///
    /// When the system has no random numbers.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        let signature = self
            .pair
            .sign(&SystemRandom::new(), message)
            .expect("random numbers");
        let one = signature.as_ref().to_vec();
        let other = other_s(&one);
        one.min(other)
    }

    /// [`Es256Key::sign`] of the message with this digest, as a key service signs one it is given.
    /// `ring` signs messages only, so the signature is put together here: `R` is the `x` of the
    /// point of a random `k`, and `S` is `(digest + R * secret) / k`. It is slow and not constant
    /// time: for tests only.
    ///
    /// # Panics
    ///
    /// When the system has no random numbers.
    #[must_use]
    pub fn sign_digest(&self, digest: &Sha256Digest) -> Vec<u8> {
        let (k, point, _) = p256_pair();
        let r = Scalar::p256(&point[1..33]);
        let s = Scalar::p256(digest.as_bytes()).add(r.mul(self.secret));
        let s = s.mul(k.inverse());
        let one = [r.to_be_bytes(), s.to_be_bytes()].concat();
        let other = other_s(&one);
        one.min(other)
    }
}

/// A new P-256 key: its secret scalar, its uncompressed point and its PKCS#8 form.
fn p256_pair() -> (Scalar, Vec<u8>, Vec<u8>) {
    let algorithm = &ECDSA_P256_SHA256_FIXED_SIGNING;
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(algorithm, &SystemRandom::new());
    let pkcs8 = pkcs8.expect("random numbers").as_ref().to_vec();
    // `ring` writes one form: 36 bytes, the scalar, 5 bytes, the point.
    assert_eq!(pkcs8.len(), 138);
    (
        Scalar::p256(&pkcs8[36..68]),
        pkcs8[73..].to_vec(),
        pkcs8.clone(),
    )
}

/// What an [`Es256Signer`] makes of a signature: `R` and the lower `S`, 32 bytes each.
type Answer = Box<dyn Fn(Vec<u8>) -> Result<EcdsaSignature, SignerError> + Send + Sync>;

/// What an [`Es256Signer`] was asked for: a signature of this class over this digest, by this time.
pub type Asked = (SignatureClass, Sha256Digest, Option<Instant>);

/// An external signer of a P-256 key in memory. It gets the digest and nothing else, and answers in
/// the form it is told to, right or wrong.
pub struct Es256Signer {
    key: Es256Key,
    answer: Mutex<Answer>,
    asked: Mutex<Vec<Asked>>,
}

impl Es256Signer {
    /// A signer with a new key that answers in DER with the higher `S`: the form of AWS KMS, and
    /// the `S` that has to be changed.
    #[must_use]
    pub fn new() -> Self {
        Self::answering(|signature| Ok(EcdsaSignature::Der(der(&other_s(&signature)))))
    }

    /// A signer with a new key that answers with what `answer` makes of a good signature: `R` and
    /// the lower `S`, 32 bytes each.
    #[must_use]
    pub fn answering(
        answer: impl Fn(Vec<u8>) -> Result<EcdsaSignature, SignerError> + Send + Sync + 'static,
    ) -> Self {
        Self {
            key: Es256Key::generate(),
            answer: Mutex::new(Box::new(answer)),
            asked: Mutex::default(),
        }
    }

    /// From now on, answer with what `answer` makes of a good signature.
    ///
    /// # Panics
    ///
    /// When another thread panicked while it signed.
    pub fn answer(
        &self,
        answer: impl Fn(Vec<u8>) -> Result<EcdsaSignature, SignerError> + Send + Sync + 'static,
    ) {
        *self.answer.lock().expect("no panic before") = Box::new(answer);
    }

    /// The key.
    #[must_use]
    pub fn key(&self) -> &Es256Key {
        &self.key
    }

    /// The signatures asked for since the last call.
    ///
    /// # Panics
    ///
    /// When another thread panicked while it signed.
    pub fn take(&self) -> Vec<Asked> {
        std::mem::take(&mut *self.asked.lock().expect("no panic before"))
    }
}

impl Default for Es256Signer {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for Es256Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Es256Signer").finish_non_exhaustive()
    }
}

impl ExternalSigner for Es256Signer {
    fn backend(&self) -> &'static str {
        "es256"
    }

    fn public_key(&self) -> Result<VerifyingKey, TokenError> {
        Ok(self.key.public())
    }

    fn sign_digest(
        &self,
        class: SignatureClass,
        digest: &Sha256Digest,
        deadline: Option<Instant>,
    ) -> Result<EcdsaSignature, SignerError> {
        let asked = (class, *digest, deadline);
        self.asked.lock().expect("no panic before").push(asked);
        let signature = self.key.sign_digest(digest);
        (self.answer.lock().expect("no panic before"))(signature)
    }
}

impl std::fmt::Debug for Es256Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Es256Key").finish_non_exhaustive()
    }
}

/// The other form of a P-256 signature that is as valid: `R` and `n - S`.
///
/// # Panics
///
/// When `signature` is not 64 bytes long.
#[must_use]
pub fn other_s(signature: &[u8]) -> Vec<u8> {
    let mut out = signature.to_vec();
    let mut borrow = 0;
    for i in (0..32).rev() {
        let word = 0x100 + u16::from(P256_ORDER[i]) - u16::from(signature[32 + i]) - borrow;
        borrow = 1 - (word >> 8);
        out[32 + i] = word.to_le_bytes()[0];
    }
    out
}

/// A P-256 signature of `R` and `S`, 32 bytes each, as DER: the form of a certificate and of some
/// key services.
///
/// # Panics
///
/// When `signature` is not 64 bytes long.
#[must_use]
pub fn der(signature: &[u8]) -> Vec<u8> {
    let integer = |value: &[u8]| {
        let start = value.iter().position(|b| *b != 0).unwrap_or(31);
        let mut body = value[start..].to_vec();
        if body[0] & 0x80 != 0 {
            body.insert(0, 0);
        }
        [
            vec![0x02, u8::try_from(body.len()).expect("33 bytes")],
            body,
        ]
        .concat()
    };
    let (r, s) = signature.split_at(32);
    assert_eq!(s.len(), 32);
    let body = [integer(r), integer(s)].concat();
    [
        vec![0x30, u8::try_from(body.len()).expect("70 bytes")],
        body,
    ]
    .concat()
}

/// An Ed25519 signer in memory that takes a random nonce for each signature, as some hardware
/// does ("hedged" signing): every signature verifies, and two of one message differ. `ring`
/// signs deterministically only, so the signature is put together here from `ring`'s point
/// multiplication (the public key of a random seed is the nonce's point) and a little
/// arithmetic modulo the group order. It is slow and not constant time: for tests only.
pub struct HedgedSigner {
    /// The secret scalar, modulo the group order.
    secret: Scalar,
    public: [u8; 32],
    says_deterministic: bool,
    calls: AtomicUsize,
    broken: AtomicBool,
}

impl HedgedSigner {
    /// A signer with a new key, which says that it is not deterministic.
    ///
    /// # Panics
    ///
    /// When the system has no random numbers.
    #[must_use]
    pub fn new() -> Self {
        let (secret, public) = pair();
        Self {
            secret,
            public,
            says_deterministic: false,
            calls: AtomicUsize::new(0),
            broken: AtomicBool::new(false),
        }
    }

    /// As [`HedgedSigner::new`], but it claims to be deterministic, which it is not.
    #[must_use]
    pub fn claiming_to_be_deterministic() -> Self {
        Self {
            says_deterministic: true,
            ..Self::new()
        }
    }

    /// The raw public key.
    #[must_use]
    pub fn raw_public_key(&self) -> [u8; 32] {
        self.public
    }

    /// How many signatures were asked for.
    #[must_use]
    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    /// From now on, give signatures that do not verify.
    pub fn break_signatures(&self) {
        self.broken.store(true, Ordering::SeqCst);
    }
}

impl Default for HedgedSigner {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for HedgedSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HedgedSigner").finish_non_exhaustive()
    }
}

impl ExternalSigner for HedgedSigner {
    fn backend(&self) -> &'static str {
        "hedged"
    }

    fn public_key(&self) -> Result<VerifyingKey, TokenError> {
        VerifyingKey::from_ed25519(self.public)
    }

    /// RFC 8032 section 5.1.6 with a random `r`: `R = r*B`, `S = r + H(R, A, M) * a`.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignerError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let (r, r_point) = pair();
        let mut hash = Context::new(&SHA512);
        hash.update(&r_point);
        hash.update(&self.public);
        hash.update(message);
        let k = Scalar::reduce(hash.finish().as_ref());
        let s = r.add(k.mul(self.secret));
        let mut signature = [r_point, s.to_bytes()].concat();
        if self.broken.load(Ordering::SeqCst) {
            signature[0] ^= 1;
        }
        Ok(signature)
    }

    fn is_deterministic(&self) -> bool {
        self.says_deterministic
    }
}

/// A random scalar and its point: the private and public half of a new key, as RFC 8032
/// section 5.1.5 makes them from a seed.
fn pair() -> (Scalar, [u8; 32]) {
    let mut seed = [0u8; 32];
    SystemRandom::new().fill(&mut seed).expect("random numbers");
    let key = Ed25519KeyPair::from_seed_unchecked(&seed).expect("a 32-byte seed");
    let hash = digest(&SHA512, &seed);
    let mut scalar = [0u8; 32];
    scalar.copy_from_slice(&hash.as_ref()[..32]);
    scalar[0] &= 248;
    scalar[31] &= 127;
    scalar[31] |= 64;
    let mut public = [0u8; 32];
    public.copy_from_slice(key.public_key().as_ref());
    (Scalar::reduce(&scalar), public)
}

/// A number below the order of a group, as four 64-bit words, the lowest first.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Scalar {
    words: [u64; 4],
    order: &'static [u64; 4],
}

/// The order of Ed25519's group: 2^252 + 27742317777372353535851937790883648493.
const ED25519: [u64; 4] = [
    0x5812_631a_5cf5_d3ed,
    0x14de_f9de_a2f7_9cd6,
    0,
    0x1000_0000_0000_0000,
];

/// The order of P-256, [`P256_ORDER`].
const P256: [u64; 4] = [
    0xf3b9_cac2_fc63_2551,
    0xbce6_faad_a717_9e84,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_0000_0000,
];

impl Scalar {
    /// The sum. Both are below the order, so the sum is below twice the order.
    fn add(self, other: Self) -> Self {
        let mut sum = [0u64; 4];
        let mut carry = false;
        for (i, word) in sum.iter_mut().enumerate() {
            let (a, c1) = self.words[i].overflowing_add(other.words[i]);
            let (b, c2) = a.overflowing_add(u64::from(carry));
            *word = b;
            carry = c1 || c2;
        }
        let mut less = [0u64; 4];
        let mut borrow = false;
        for (i, word) in less.iter_mut().enumerate() {
            let (a, b1) = sum[i].overflowing_sub(self.order[i]);
            let (b, b2) = a.overflowing_sub(u64::from(borrow));
            *word = b;
            borrow = b1 || b2;
        }
        Self {
            words: if borrow && !carry { sum } else { less },
            order: self.order,
        }
    }

    /// The product, by doubling and adding.
    fn mul(self, other: Self) -> Self {
        Self::from_bits(&self.to_bytes(), other)
    }

    /// The number that gives 1 with this one, which is not zero: its power `order - 2`.
    fn inverse(self) -> Self {
        let one = Self {
            words: [1, 0, 0, 0],
            ..self
        };
        let mut power = one;
        for i in (0..256).rev() {
            power = power.mul(power);
            // Both orders are odd and above 2, so the last word does not borrow.
            let word = self.order[i / 64] - if i < 64 { 2 } else { 0 };
            if word >> (i % 64) & 1 == 1 {
                power = power.mul(self);
            }
        }
        power
    }

    /// A little-endian number of any length, modulo the order of Ed25519's group.
    fn reduce(bytes: &[u8]) -> Self {
        let words = [1, 0, 0, 0];
        let order = &ED25519;
        Self::from_bits(bytes, Self { words, order })
    }

    /// A big-endian number, modulo the order of P-256.
    fn p256(bytes: &[u8]) -> Self {
        let bytes: Vec<u8> = bytes.iter().rev().copied().collect();
        let words = [1, 0, 0, 0];
        let order = &P256;
        Self::from_bits(&bytes, Self { words, order })
    }

    /// The little-endian number `bytes`, times `unit`.
    fn from_bits(bytes: &[u8], unit: Self) -> Self {
        let mut acc = Self {
            words: [0; 4],
            ..unit
        };
        for byte in bytes.iter().rev() {
            for bit in (0..8).rev() {
                acc = acc.add(acc);
                if byte >> bit & 1 == 1 {
                    acc = acc.add(unit);
                }
            }
        }
        acc
    }

    fn to_bytes(self) -> [u8; 32] {
        let mut bytes = [0u8; 32];
        for (i, word) in self.words.iter().enumerate() {
            bytes[i * 8..][..8].copy_from_slice(&word.to_le_bytes());
        }
        bytes
    }

    fn to_be_bytes(self) -> [u8; 32] {
        let mut bytes = self.to_bytes();
        bytes.reverse();
        bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The signature put together from a digest is one that `ring` verifies over the message.
    #[test]
    fn a_signed_digest_is_a_signature_of_the_message() {
        for i in 0..32u8 {
            let key = Es256Key::generate();
            let signature = key.sign_digest(&Sha256Digest::of(&[i]));
            assert!(key.public().verify(&[i], &signature), "{i}");
            assert!(!key.public().verify(&[i, 0], &signature), "{i}");
        }
    }
}
