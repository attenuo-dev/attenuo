//! The TLS cryptography of attenuo's connections (ADR-0048 section 2): one `rustls` provider
//! for every listener and every connection attenuo makes, with a post-quantum key exchange
//! first.
//!
//! - [`provider`]: `aws-lc-rs` with the groups of a [`KeyExchange`]. `X25519MLKEM768` is always
//!   offered and preferred. It combines X25519 with ML-KEM-768, so recorded traffic stays
//!   unreadable while either of the two holds.
//! - [`http_client_builder`] (feature `http`): the builder every HTTP client of the workspace
//!   starts from.
//! - [`set_outgoing`]: the key exchange of the connections attenuo makes itself, set once per
//!   process. [`outgoing_key_exchanges`] counts what they used.
//! - [`key_exchange_label`]: the name of a connection's group in a metric.
//!
//! **The certificates it accepts** are RSA of 2048 to 8192 bits, ECDSA with P-256 or P-384, and
//! Ed25519, each with its public key in one encoding. `aws-lc-rs` also knows P-521 and ML-DSA,
//! and more encodings. This provider refuses them: which certificates attenuo accepts is a
//! decision of its own (a client's certificate can be a credential), and not one that comes
//! along with a key exchange. Private keys, attenuo's own, are of the same types; how a file
//! holds one is left to `aws-lc-rs`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod outgoing;

use std::sync::{Arc, OnceLock};

use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::{CryptoProvider, KeyProvider, SupportedKxGroup, WebPkiSupportedAlgorithms};
use rustls::pki_types::{
    alg_id, AlgorithmIdentifier, InvalidSignature, PrivateKeyDer, SignatureVerificationAlgorithm,
};
use rustls::sign::SigningKey;
use rustls::{Error, NamedGroup, SignatureScheme};

pub use outgoing::{
    connecting_to, outgoing, outgoing_key_exchanges, outgoing_provider, set_outgoing, ConnectingTo,
    OutgoingError, Peer,
};

/// Which key exchange groups a side of a TLS connection offers and accepts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum KeyExchange {
    /// `X25519MLKEM768` first, then P-384, X25519 and P-256 for a peer that does not know it.
    #[default]
    PreferPostQuantum,
    /// `X25519MLKEM768` only. The handshake with a peer that does not know it fails.
    RequirePostQuantum,
}

impl KeyExchange {
    /// The groups, the preferred one first, in the order of `rustls`. A connection attenuo makes
    /// offers them in this order. A `rustls` listener has a ranking of its own, with the same
    /// first two, and takes the best one that the client offers.
    pub fn groups(self) -> &'static [&'static dyn SupportedKxGroup] {
        static PREFER: [&dyn SupportedKxGroup; 4] = [
            kx_group::X25519MLKEM768,
            kx_group::SECP384R1,
            kx_group::X25519,
            kx_group::SECP256R1,
        ];
        static REQUIRE: [&dyn SupportedKxGroup; 1] = [kx_group::X25519MLKEM768];
        match self {
            KeyExchange::PreferPostQuantum => &PREFER,
            KeyExchange::RequirePostQuantum => &REQUIRE,
        }
    }
}

/// The algorithms of `aws-lc-rs`, each for one encoding of a public key ([`OneEncoding`]).
mod algs {
    use super::OneEncoding;
    use webpki::aws_lc_rs as lc;

    pub(super) static ECDSA_P256_SHA256: OneEncoding = OneEncoding(lc::ECDSA_P256_SHA256);
    pub(super) static ECDSA_P256_SHA384: OneEncoding = OneEncoding(lc::ECDSA_P256_SHA384);
    pub(super) static ECDSA_P384_SHA256: OneEncoding = OneEncoding(lc::ECDSA_P384_SHA256);
    pub(super) static ECDSA_P384_SHA384: OneEncoding = OneEncoding(lc::ECDSA_P384_SHA384);
    pub(super) static ED25519: OneEncoding = OneEncoding(lc::ED25519);
    pub(super) static RSA_PSS_2048_8192_SHA256_LEGACY_KEY: OneEncoding =
        OneEncoding(lc::RSA_PSS_2048_8192_SHA256_LEGACY_KEY);
    pub(super) static RSA_PSS_2048_8192_SHA384_LEGACY_KEY: OneEncoding =
        OneEncoding(lc::RSA_PSS_2048_8192_SHA384_LEGACY_KEY);
    pub(super) static RSA_PSS_2048_8192_SHA512_LEGACY_KEY: OneEncoding =
        OneEncoding(lc::RSA_PSS_2048_8192_SHA512_LEGACY_KEY);
    pub(super) static RSA_PKCS1_2048_8192_SHA256: OneEncoding =
        OneEncoding(lc::RSA_PKCS1_2048_8192_SHA256);
    pub(super) static RSA_PKCS1_2048_8192_SHA384: OneEncoding =
        OneEncoding(lc::RSA_PKCS1_2048_8192_SHA384);
    pub(super) static RSA_PKCS1_2048_8192_SHA512: OneEncoding =
        OneEncoding(lc::RSA_PKCS1_2048_8192_SHA512);
    pub(super) static RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS: OneEncoding =
        OneEncoding(lc::RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS);
    pub(super) static RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS: OneEncoding =
        OneEncoding(lc::RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS);
    pub(super) static RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS: OneEncoding =
        OneEncoding(lc::RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS);
}

/// A signature algorithm that takes the public key of a certificate in one encoding only.
///
/// `aws-lc-rs` also reads a compressed curve point, and an RSA or Ed25519 key wrapped once more
/// in a `SubjectPublicKeyInfo`. Attenuo compares and looks up public keys by their bytes (the
/// revocation lists of a CA, for one), so a key has one encoding: the uncompressed point (RFC
/// 5480 section 2.2), the 32 bytes of an Ed25519 key (RFC 8410 section 4) and the
/// `RSAPublicKey` of RFC 8017 appendix A.1.1.
#[derive(Debug)]
struct OneEncoding(&'static dyn SignatureVerificationAlgorithm);

impl SignatureVerificationAlgorithm for OneEncoding {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let kind = self.0.public_key_alg_id();
        let known = if kind == alg_id::ED25519 {
            public_key.len() == 32
        } else if kind == alg_id::RSA_ENCRYPTION {
            first_element_is_an_integer(public_key)
        } else {
            public_key.first() == Some(&0x04)
        };
        if !known {
            return Err(InvalidSignature);
        }
        self.0.verify_signature(public_key, message, signature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.0.public_key_alg_id()
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.0.signature_alg_id()
    }

    fn fips(&self) -> bool {
        self.0.fips()
    }
}

/// Whether the DER `SEQUENCE` in `der` starts with an `INTEGER`, as an `RSAPublicKey` does. A
/// `SubjectPublicKeyInfo` starts with another `SEQUENCE`.
fn first_element_is_an_integer(der: &[u8]) -> bool {
    // The tag, then the length: one byte, or 0x80 plus the number of bytes that hold it.
    let header = match der {
        [0x30, short, ..] if *short < 0x80 => 2,
        [0x30, long, ..] => 2 + usize::from(long & 0x7f),
        _ => return false,
    };
    der.get(header) == Some(&0x02)
}

/// The signature algorithms of certificates and handshakes: RSA, ECDSA with P-256 or P-384,
/// and Ed25519.
static SIGNATURE_ALGORITHMS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[
        &algs::ECDSA_P256_SHA256,
        &algs::ECDSA_P256_SHA384,
        &algs::ECDSA_P384_SHA256,
        &algs::ECDSA_P384_SHA384,
        &algs::ED25519,
        &algs::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
        &algs::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
        &algs::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
        &algs::RSA_PKCS1_2048_8192_SHA256,
        &algs::RSA_PKCS1_2048_8192_SHA384,
        &algs::RSA_PKCS1_2048_8192_SHA512,
        &algs::RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS,
        &algs::RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS,
        &algs::RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS,
    ],
    mapping: &[
        // In TLS 1.2 the scheme does not fix the curve; in TLS 1.3 it does, and rustls then
        // takes the first algorithm of each row only.
        (
            SignatureScheme::ECDSA_NISTP384_SHA384,
            &[&algs::ECDSA_P384_SHA384, &algs::ECDSA_P256_SHA384],
        ),
        (
            SignatureScheme::ECDSA_NISTP256_SHA256,
            &[&algs::ECDSA_P256_SHA256, &algs::ECDSA_P384_SHA256],
        ),
        (SignatureScheme::ED25519, &[&algs::ED25519]),
        (
            SignatureScheme::RSA_PSS_SHA512,
            &[&algs::RSA_PSS_2048_8192_SHA512_LEGACY_KEY],
        ),
        (
            SignatureScheme::RSA_PSS_SHA384,
            &[&algs::RSA_PSS_2048_8192_SHA384_LEGACY_KEY],
        ),
        (
            SignatureScheme::RSA_PSS_SHA256,
            &[&algs::RSA_PSS_2048_8192_SHA256_LEGACY_KEY],
        ),
        (
            SignatureScheme::RSA_PKCS1_SHA512,
            &[&algs::RSA_PKCS1_2048_8192_SHA512],
        ),
        (
            SignatureScheme::RSA_PKCS1_SHA384,
            &[&algs::RSA_PKCS1_2048_8192_SHA384],
        ),
        (
            SignatureScheme::RSA_PKCS1_SHA256,
            &[&algs::RSA_PKCS1_2048_8192_SHA256],
        ),
    ],
};

/// Loads the private keys whose signatures [`SIGNATURE_ALGORITHMS`] verifies, and no others.
#[derive(Debug)]
struct Keys;

impl KeyProvider for Keys {
    fn load_private_key(&self, key: PrivateKeyDer<'static>) -> Result<Arc<dyn SigningKey>, Error> {
        let key = aws_lc_rs::sign::any_supported_type(&key)?;
        let known: Vec<SignatureScheme> = SIGNATURE_ALGORITHMS
            .mapping
            .iter()
            .map(|(scheme, _)| *scheme)
            .collect();
        if key.choose_scheme(&known).is_none() {
            return Err(Error::General(
                "the private key is not RSA, ECDSA P-256 or P-384, or Ed25519".into(),
            ));
        }
        Ok(key)
    }
}

/// The provider of a TLS configuration, made once per `key_exchange`. Give it to
/// `ClientConfig::builder_with_provider` or `ServerConfig::builder_with_provider`.
pub fn provider(key_exchange: KeyExchange) -> Arc<CryptoProvider> {
    static PREFER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    static REQUIRE: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    let made = match key_exchange {
        KeyExchange::PreferPostQuantum => &PREFER,
        KeyExchange::RequirePostQuantum => &REQUIRE,
    };
    made.get_or_init(|| {
        Arc::new(CryptoProvider {
            kx_groups: key_exchange.groups().to_vec(),
            signature_verification_algorithms: SIGNATURE_ALGORITHMS,
            key_provider: &Keys,
            ..aws_lc_rs::default_provider()
        })
    })
    .clone()
}

/// Every label [`key_exchange_label`] gives, the post-quantum one first.
pub const KEY_EXCHANGE_LABELS: [&str; 5] = [
    "x25519mlkem768",
    "x25519",
    "secp256r1",
    "secp384r1",
    "other",
];

/// The label of a connection's key exchange group, one of [`KEY_EXCHANGE_LABELS`]. `other` is
/// a group [`provider`] does not offer, or none.
pub fn key_exchange_label(group: Option<NamedGroup>) -> &'static str {
    match group {
        Some(NamedGroup::X25519MLKEM768) => "x25519mlkem768",
        Some(NamedGroup::X25519) => "x25519",
        Some(NamedGroup::secp256r1) => "secp256r1",
        Some(NamedGroup::secp384r1) => "secp384r1",
        _ => "other",
    }
}

/// A builder of an HTTP client that connects to `peer`, with the key exchange of [`outgoing`].
/// Every HTTP client of the workspace starts here.
///
/// `reqwest` reads the provider from the process when a client is built, so this installs
/// [`outgoing_provider`] as the default of the process. A default that is installed already is
/// kept: a program that embeds attenuo and chose a provider of its own gets that one, with its
/// groups and without the counts, for attenuo's HTTP clients too ([`set_outgoing`] refuses to
/// require a post-quantum exchange over such a one). The listeners and the Postgres client are
/// given their provider directly and never read the default.
///
/// The workspace builds `reqwest` without a provider, so `reqwest::Client::new()` panics in a
/// process where this has not been called yet. A test starts its clients here too.
#[cfg(feature = "http")]
pub fn http_client_builder(peer: Peer) -> reqwest::ClientBuilder {
    outgoing::install_default();
    reqwest::Client::builder().connector_layer(outgoing::ConnectingToLayer(peer))
}
