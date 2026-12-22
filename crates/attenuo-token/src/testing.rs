//! Test doubles of an external signer. Behind the `testing` feature; never in a release build.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use ring::digest::{digest, Context, SHA512};
use ring::rand::{SecureRandom as _, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair as _};

use crate::signer::{ExternalSigner, SignerError};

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
        for (chunk, word) in bytes.chunks_exact_mut(8).zip(self.0) {
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        bytes
    }
}
