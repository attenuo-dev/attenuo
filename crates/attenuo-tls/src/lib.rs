//! The TLS cryptography of attenuo's connections (ADR-0048 section 2): one `rustls` provider
//! for every listener and every connection attenuo makes, with a post-quantum key exchange
//! first.
//!
//! - [`provider`]: `aws-lc-rs` with the groups of a [`KeyExchange`]. `X25519MLKEM768` is always
//!   offered and preferred. It combines X25519 with ML-KEM-768, so recorded traffic stays
//!   unreadable while either of the two holds.
//! - [`http_client_builder`] (feature `http`): the builder every HTTP client of the workspace
//!   starts from.
//! - [`key_exchange_label`]: the name of a connection's group in a metric.
//!
//! **Certificates are as before.** `aws-lc-rs` also knows P-521 and ML-DSA certificates and
//! keys. This provider refuses them: which certificates attenuo accepts is a decision of its
//! own (a client's certificate can be a credential), and not one that comes along with a key
//! exchange. The accepted types are RSA of 2048 to 8192 bits, ECDSA with P-256 or P-384, and
//! Ed25519.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::sync::{Arc, OnceLock};

use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::{CryptoProvider, KeyProvider, SupportedKxGroup, WebPkiSupportedAlgorithms};
use rustls::pki_types::PrivateKeyDer;
use rustls::sign::SigningKey;
use rustls::{Error, NamedGroup, SignatureScheme};
use webpki::aws_lc_rs as algs;

/// Which key exchange groups a side of a TLS connection offers and accepts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum KeyExchange {
    /// `X25519MLKEM768` first, then X25519, P-256 and P-384 for a peer that does not know it.
    #[default]
    PreferPostQuantum,
    /// `X25519MLKEM768` only. The handshake with a peer that does not know it fails.
    RequirePostQuantum,
}

impl KeyExchange {
    /// The groups, the preferred one first.
    pub fn groups(self) -> &'static [&'static dyn SupportedKxGroup] {
        static PREFER: [&dyn SupportedKxGroup; 4] = [
            kx_group::X25519MLKEM768,
            kx_group::X25519,
            kx_group::SECP256R1,
            kx_group::SECP384R1,
        ];
        static REQUIRE: [&dyn SupportedKxGroup; 1] = [kx_group::X25519MLKEM768];
        match self {
            KeyExchange::PreferPostQuantum => &PREFER,
            KeyExchange::RequirePostQuantum => &REQUIRE,
        }
    }
}

/// The signature algorithms of certificates and handshakes: RSA, ECDSA with P-256 or P-384,
/// and Ed25519.
static SIGNATURE_ALGORITHMS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[
        algs::ECDSA_P256_SHA256,
        algs::ECDSA_P256_SHA384,
        algs::ECDSA_P384_SHA256,
        algs::ECDSA_P384_SHA384,
        algs::ED25519,
        algs::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
        algs::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
        algs::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
        algs::RSA_PKCS1_2048_8192_SHA256,
        algs::RSA_PKCS1_2048_8192_SHA384,
        algs::RSA_PKCS1_2048_8192_SHA512,
        algs::RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS,
        algs::RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS,
        algs::RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS,
    ],
    mapping: &[
        // In TLS 1.2 the scheme does not fix the curve; in TLS 1.3 it does, and rustls then
        // takes the first algorithm of each row only.
        (
            SignatureScheme::ECDSA_NISTP384_SHA384,
            &[algs::ECDSA_P384_SHA384, algs::ECDSA_P256_SHA384],
        ),
        (
            SignatureScheme::ECDSA_NISTP256_SHA256,
            &[algs::ECDSA_P256_SHA256, algs::ECDSA_P384_SHA256],
        ),
        (SignatureScheme::ED25519, &[algs::ED25519]),
        (
            SignatureScheme::RSA_PSS_SHA512,
            &[algs::RSA_PSS_2048_8192_SHA512_LEGACY_KEY],
        ),
        (
            SignatureScheme::RSA_PSS_SHA384,
            &[algs::RSA_PSS_2048_8192_SHA384_LEGACY_KEY],
        ),
        (
            SignatureScheme::RSA_PSS_SHA256,
            &[algs::RSA_PSS_2048_8192_SHA256_LEGACY_KEY],
        ),
        (
            SignatureScheme::RSA_PKCS1_SHA512,
            &[algs::RSA_PKCS1_2048_8192_SHA512],
        ),
        (
            SignatureScheme::RSA_PKCS1_SHA384,
            &[algs::RSA_PKCS1_2048_8192_SHA384],
        ),
        (
            SignatureScheme::RSA_PKCS1_SHA256,
            &[algs::RSA_PKCS1_2048_8192_SHA256],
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

/// A builder of an HTTP client whose TLS connections use [`provider`] with
/// [`KeyExchange::PreferPostQuantum`]. Every HTTP client of the workspace starts here.
///
/// `reqwest` reads the provider from the process when a client is built, so this installs it as
/// the default of the process. A default that is installed already is kept: a program that
/// embeds attenuo and chose a provider of its own gets that one, with its groups, for attenuo's
/// HTTP clients too. The listeners and the Postgres client are given [`provider`] directly and
/// never read the default.
#[cfg(feature = "http")]
pub fn http_client_builder() -> reqwest::ClientBuilder {
    if CryptoProvider::get_default().is_none() {
        // An error means that another thread installed one first, which is kept as above.
        let _ = (*provider(KeyExchange::PreferPostQuantum))
            .clone()
            .install_default();
    }
    reqwest::Client::builder()
}
