//! Test doubles: an external signer, and a P-256 key that signs tokens as ADR-0047 describes.
//! Behind the `testing` feature; never in a release build.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use aws_lc_rs::digest::{digest, Context, SHA512};
use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
use aws_lc_rs::signature::{
    EcdsaKeyPair, Ed25519KeyPair, KeyPair as _, ECDSA_P256_SHA256_FIXED_SIGNING,
};

use crate::signer::{ExternalSigner, SignerError};
use crate::verifying_key::VerifyingKey;

/// A P-256 key in memory. It signs with the lower of the two forms of `S`, the only one a
/// verifier accepts. No issuer uses it.
pub struct Es256Key {
    pair: EcdsaKeyPair,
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
        let rng = SystemRandom::new();
        let algorithm = &ECDSA_P256_SHA256_FIXED_SIGNING;
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(algorithm, &rng).expect("random numbers");
        Self {
            pair: EcdsaKeyPair::from_pkcs8(algorithm, pkcs8.as_ref()).expect("a new key"),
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
        VerifyingKey::p256(self.point()).expect("a point on the curve")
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

/// An Ed25519 signer in memory that takes a random nonce for each signature, as some hardware
/// does ("hedged" signing): every signature verifies, and two of one message differ. `aws-lc-rs`
/// signs deterministically only, so the signature is put together here from its point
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

    fn public_key(&self) -> [u8; 32] {
        self.public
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

/// A number below the order of the group, as four 64-bit words, the lowest first.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Scalar([u64; 4]);

/// The order of the group: 2^252 + 27742317777372353535851937790883648493.
const ORDER: [u64; 4] = [
    0x5812_631a_5cf5_d3ed,
    0x14de_f9de_a2f7_9cd6,
    0,
    0x1000_0000_0000_0000,
];

impl Scalar {
    /// The sum. Both are below the order, which is below 2^253, so nothing overflows.
    fn add(self, other: Self) -> Self {
        let mut sum = [0u64; 4];
        let mut carry = false;
        for (i, word) in sum.iter_mut().enumerate() {
            let (a, c1) = self.0[i].overflowing_add(other.0[i]);
            let (b, c2) = a.overflowing_add(u64::from(carry));
            *word = b;
            carry = c1 || c2;
        }
        let mut less = [0u64; 4];
        let mut borrow = false;
        for (i, word) in less.iter_mut().enumerate() {
            let (a, b1) = sum[i].overflowing_sub(ORDER[i]);
            let (b, b2) = a.overflowing_sub(u64::from(borrow));
            *word = b;
            borrow = b1 || b2;
        }
        Self(if borrow { sum } else { less })
    }

    /// The product, by doubling and adding.
    fn mul(self, other: Self) -> Self {
        let bits = self.to_bytes();
        Self::from_bits(&bits, other)
    }

    /// A little-endian number of any length, modulo the order.
    fn reduce(bytes: &[u8]) -> Self {
        Self::from_bits(bytes, Self([1, 0, 0, 0]))
    }

    /// The little-endian number `bytes`, times `unit`.
    fn from_bits(bytes: &[u8], unit: Self) -> Self {
        let mut acc = Self([0; 4]);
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
        for (i, word) in self.0.iter().enumerate() {
            bytes[i * 8..][..8].copy_from_slice(&word.to_le_bytes());
        }
        bytes
    }
}
