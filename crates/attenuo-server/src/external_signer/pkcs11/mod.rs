//! `[issuer.pkcs11]` (ADR-0041): the issuer's Ed25519 key held by a hardware security module,
//! reached through the vendor's PKCS#11 module.
//!
//! The module is code of the vendor that runs in this process. It is opened once, checked and
//! hashed through that descriptor and loaded from it (`module`), so the file that was
//! checked is the file that runs. It is loaded once per process and never unloaded.
//!
//! Every call into it blocks, and a module can hang for ever. So the calls run on threads of
//! their own in a bounded number (`workers`); a call that does not answer in time is given up,
//! and its thread is counted until it comes back (`lost`). A signature takes one of the open
//! sessions. Sessions are tested, opened and closed beside the signatures (`sessions`), so
//! that a restart of the HSM costs a signature no more than an attempt.
//!
//! A token locks after a few wrong PINs. One login at a time is tried for a token, and a PIN
//! the token refused is not tried again (`login`).
//!
//! The module is not trusted to say which key is the issuer's. The key's attributes and its
//! public key are read and held to rules (`key`), the public key's `kid` must be in
//! `expected_kids`, and the core checks every signature under it.
//!
//! All of that needs Linux and the cargo feature `pkcs11`. This file is in every build: the
//! config section is known, and refused with what to do about it.

#[cfg(feature = "pkcs11")]
mod platform;

#[cfg(all(feature = "pkcs11", target_os = "linux"))]
mod check;
#[cfg(all(feature = "pkcs11", target_os = "linux"))]
mod fault;
#[cfg(all(feature = "pkcs11", target_os = "linux"))]
mod hsm;
#[cfg(all(feature = "pkcs11", target_os = "linux"))]
mod key;
#[cfg(all(feature = "pkcs11", target_os = "linux"))]
mod login;
#[cfg(all(feature = "pkcs11", target_os = "linux"))]
mod lost;
#[cfg(all(feature = "pkcs11", target_os = "linux"))]
mod module;
#[cfg(all(feature = "pkcs11", target_os = "linux"))]
mod sessions;
#[cfg(all(feature = "pkcs11", target_os = "linux"))]
mod token;
#[cfg(all(feature = "pkcs11", target_os = "linux"))]
mod workers;

#[cfg(all(test, feature = "pkcs11", target_os = "linux"))]
pub(super) mod fake;

use std::sync::Arc;

use attenuo_token::{Issuer, IssuerConfig};

use super::limiter::Limiter;
use crate::config::{IssuerSection, Pkcs11SignerSection};
use crate::metrics::Metrics;

/// [`attenuo_token::ExternalSigner::backend`] of this signer.
pub(crate) const BACKEND: &str = "pkcs11";
/// The config section, for messages.
pub(crate) const SECTION: &str = "[issuer.pkcs11]";

/// With `[issuer.pkcs11]`, no other source of the signing key may be set.
///
/// # Errors
///
/// When `private_key_pem_path`, `[issuer.vault]` or `[issuer.gcp_kms]` is set too.
pub(crate) fn check_only_source(issuer: &IssuerSection) -> anyhow::Result<()> {
    if issuer.pkcs11.is_none() {
        return Ok(());
    }
    let other = match (&issuer.vault, &issuer.gcp_kms) {
        (Some(_), _) => Some((super::vault::SECTION, "Vault")),
        (None, Some(_)) => Some((super::gcp_kms::SECTION, "Google Cloud KMS")),
        (None, None) => None,
    };
    if let Some((section, holder)) = other {
        anyhow::bail!(
            "[issuer] has both {section} and {SECTION}: the signing key is held by {holder} or \
             by an HSM, not by both. Remove one of them, and list the public file of the key \
             that is no longer used in previous_key_paths so that tokens it signed keep \
             verifying"
        );
    }
    if issuer.private_key_pem_path.is_some() {
        anyhow::bail!(
            "[issuer] sets both private_key_pem_path and {SECTION}: the signing key is either in \
             a file or held by an HSM. To move from the file to the HSM, remove \
             private_key_pem_path and list the file in previous_key_paths so that tokens it \
             signed keep verifying"
        );
    }
    Ok(())
}

/// `[issuer.pkcs11]` is for a server with one tenant.
///
/// # Errors
///
/// When it is set and tenancy is on: the tenants' keys cannot be in the HSM yet.
pub(crate) fn check_tenancy(issuer: &IssuerSection, tenancy: bool) -> anyhow::Result<()> {
    if tenancy && issuer.pkcs11.is_some() {
        anyhow::bail!(
            "{SECTION} is not supported with [tenancy] enabled = true yet: there is no \
             [tenancy.pkcs11] for the tenants' keys, and the HSM's sessions are not shared \
             between tenants. Turn tenancy off, or use another source for the \
             signing key"
        );
    }
    Ok(())
}

/// The issuer whose key the HSM of `c` holds. It signs for `tenant`, with a share of `limiter`.
/// Blocking.
///
/// # Errors
///
/// As [`hsm::connect`], and when the self-test fails.
#[cfg(all(feature = "pkcs11", target_os = "linux"))]
pub(super) fn issuer(
    config: IssuerConfig,
    c: &Pkcs11SignerSection,
    tenant: &str,
    limiter: &Arc<Limiter>,
    metrics: &Arc<Metrics>,
) -> anyhow::Result<Issuer> {
    #[cfg(test)]
    if let Some(module) = fake::test_module(&c.module_path) {
        let module = |_: &check::Checked| Ok(module);
        let signer = hsm::connect_to(module, c, tenant, limiter, Some(Arc::clone(metrics)))?;
        return issuer_of(config, signer);
    }
    issuer_of(
        config,
        hsm::connect(c, tenant, limiter, Some(Arc::clone(metrics)))?,
    )
}

/// The issuer that signs with `signer`, once its self-test signature is good.
#[cfg(all(feature = "pkcs11", target_os = "linux"))]
fn issuer_of<T: token::Token>(
    config: IssuerConfig,
    signer: super::Signer<hsm::Hsm<T>>,
) -> anyhow::Result<Issuer> {
    // The version is the key's CKA_ID, which the label does not hold.
    let named = |label: &str, id: &String| format!("{label} (id {id})");
    let test = super::SelfTest::Always;
    crate::issuer_load::issuer_of_signer(config, signer, SECTION, "an HSM", &test, named)
}

/// `[issuer.pkcs11]` in a build that cannot use it: refused.
#[cfg(not(all(feature = "pkcs11", target_os = "linux")))]
pub(super) fn issuer(
    _config: IssuerConfig,
    _c: &Pkcs11SignerSection,
    _tenant: &str,
    _limiter: &Arc<Limiter>,
    _metrics: &Arc<Metrics>,
) -> anyhow::Result<Issuer> {
    anyhow::bail!(
        "{SECTION} needs a server built with the `pkcs11` feature. The release binaries and the \
         image do not have it: build your own on Linux with `cargo build --release --locked -p \
         attenuo-server --features pkcs11` (the deploying guide says how)"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    /// The section with every key that has no default.
    pub(super) const SECTION_TOML: &str = "[issuer.pkcs11]\nmodule_path = \"/usr/lib/hsm.so\"\n\
        module_sha256 = \"0000000000000000000000000000000000000000000000000000000000000000\"\n\
        slot_label = \"attenuo\"\nkey_label = \"issuer\"\nmechanism = \"eddsa\"\n\
        token_signing = \"direct\"\npin_path = \"pin\"\nexpected_kids = []\n";

    const VAULT_TOML: &str = "[issuer.vault]\naddress = \"https://127.0.0.1:1\"\nkey = \"k\"\n\
        key_version = 1\nexpected_kids = []\n";
    const KMS_TOML: &str =
        "[issuer.gcp_kms]\nkey = \"projects/p/locations/global/keyRings/r/cryptoKeys/k\"\n\
        key_version = 1\nexpected_kids = []\ntoken_signing = \"direct\"\n\
        max_signatures_per_second = 50\ncredentials = \"metadata\"\n";

    fn issuer_section(before: &str, after: &str) -> IssuerSection {
        let text = format!("[issuer]\n{before}\n{SECTION_TOML}\n{after}");
        Config::from_toml(&text).unwrap().issuer
    }

    /// One source of the key: with the HSM's section, no file, Vault or Google Cloud KMS.
    #[test]
    fn the_hsm_is_the_only_source_of_the_key() {
        crate::issuer_load::check_key_source(&issuer_section("", "")).unwrap();
        let file = issuer_section("private_key_pem_path = \"a.pem\"", "");
        let e = crate::issuer_load::check_key_source(&file)
            .unwrap_err()
            .to_string();
        assert!(e.contains("both private_key_pem_path and [issuer.pkcs11]"));
        for (other, held_by, section) in [
            ("[issuer.vault]", "Vault", VAULT_TOML),
            ("[issuer.gcp_kms]", "Google Cloud KMS", KMS_TOML),
        ] {
            let both = issuer_section("", section);
            let e = crate::issuer_load::check_key_source(&both)
                .unwrap_err()
                .to_string();
            let start = format!("[issuer] has both {other} and [issuer.pkcs11]");
            assert!(e.starts_with(&start) && e.contains(held_by), "{e}");
        }
        // With two of them already, the file or the HSM beside them changes nothing.
        let four = issuer_section(
            "private_key_pem_path = \"a.pem\"",
            &format!("{VAULT_TOML}{KMS_TOML}"),
        );
        assert!(crate::issuer_load::check_key_source(&four).is_err());
    }

    /// Not with tenancy on, and nothing to refuse without the section.
    #[test]
    fn not_with_tenancy() {
        let hsm = issuer_section("", "");
        check_tenancy(&hsm, false).unwrap();
        let e = check_tenancy(&hsm, true).unwrap_err().to_string();
        assert!(e.contains("not supported with [tenancy] enabled"), "{e}");
        check_tenancy(&IssuerSection::default(), true).unwrap();
        // A start asks before it looks at anything the section names.
        let mut config = Config::from_toml(SECTION_TOML).unwrap();
        config.tenancy = Some(crate::config::TenancySection {
            enabled: true,
            ..Default::default()
        });
        let e = crate::state::AppState::from_config(&config);
        let e = format!("{:#}", e.err().unwrap());
        assert!(e.contains("[issuer.pkcs11] is not supported with"), "{e}");
    }

    /// Each external signer's messages name its own section.
    #[test]
    fn a_message_names_the_section_in_use() {
        use super::super::{section_of, ExternalKey};
        assert_eq!(section_of(Some("vault")), "[issuer.vault]");
        assert_eq!(section_of(Some("gcp_kms")), "[issuer.gcp_kms]");
        assert_eq!(section_of(Some("pkcs11")), "[issuer.pkcs11]");
        assert_eq!(section_of(None), "[issuer]");
        let hsm = ExternalKey::of(&issuer_section("", "")).unwrap();
        assert_eq!(hsm.section(), "[issuer.pkcs11]");
        assert!(ExternalKey::of(&IssuerSection::default()).is_none());
    }

    /// `[issuer.pkcs11]` is a key source, as `[issuer.vault]` is: a keys reload applies it, so it
    /// is left out of the digests that name the sections that need a restart, and it is one of
    /// the key sources that an agents reload compares.
    #[test]
    fn a_change_of_the_section_is_for_a_keys_reload() {
        let hsm = Config::from_toml(SECTION_TOML).unwrap();
        let mut none = hsm.clone();
        none.issuer.pkcs11 = None;
        let differing = |a: &Config, b: &Config| {
            let b = b.section_digests().unwrap();
            a.section_digests().unwrap().differing(&b)
        };
        assert!(differing(&none, &hsm).is_empty());
        let mut other = hsm.clone();
        other.issuer.audience = "elsewhere".into();
        assert_eq!(differing(&none, &other), ["[issuer]"]);

        let paths = |config: &Config| crate::issuer_keys::KeyPaths::of(&config.issuer);
        assert_eq!(paths(&hsm).pkcs11, hsm.issuer.pkcs11);
        assert!(paths(&hsm).pkcs11.is_some());
        assert_ne!(paths(&hsm), paths(&none));
    }

    /// A build without the feature knows the section and says what to build.
    #[cfg(not(feature = "pkcs11"))]
    #[test]
    fn a_build_without_the_feature_says_which_one_is_missing() {
        let config = Config::from_toml(SECTION_TOML).unwrap();
        let e = crate::state::AppState::from_config(&config).err().unwrap();
        let e = format!("{e:#}");
        assert!(e.contains("built with the `pkcs11` feature"), "{e}");
        assert!(e.contains("--features pkcs11"), "{e}");
    }
}
