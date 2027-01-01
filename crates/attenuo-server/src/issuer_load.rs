//! How the issuer of a server is made from its config: from a key file, or from the external
//! signer that holds the key. A start reads it whole here ([`load_issuer`]); a keys reload uses
//! the same checks and the same connection to a key service.

use std::sync::Arc;

use anyhow::Context;
use attenuo_token::{Issuer, IssuerConfig};

use crate::config::Config;
use crate::external_signer::limiter::Limiter;
use crate::metrics::Metrics;
use crate::state::issuer_config;

/// Read the issuer key, or generate it (and write it if a path is configured), or connect to
/// the external signer that holds it (`[issuer.vault]`, ADR-0035, or `[issuer.gcp_kms]` or
/// `[issuer.pkcs11]`, ADR-0041) and check that it signs.
pub(crate) fn load_issuer(
    config: &Config,
    limiter: &Arc<Limiter>,
    metrics: &Arc<Metrics>,
) -> anyhow::Result<Issuer> {
    let ic = issuer_config(config)?;
    check_key_source(&config.issuer)?;
    let tenancy = config.tenancy.as_ref().is_some_and(|t| t.enabled);
    crate::external_signer::check_tenancy(&config.issuer, tenancy)?;
    let external = crate::external_signer::ExternalKey::of(&config.issuer);
    let mut issuer = match (external, &config.issuer.private_key_pem_path) {
        (Some(key), _) => key.issuer(ic, crate::tenant::DEFAULT_TENANT, limiter, metrics)?,
        (None, Some(path)) if path.exists() => {
            let pem = std::fs::read_to_string(path)
                .with_context(|| format!("reading issuer key {}", path.display()))?;
            crate::issuer_keys::signing_key(ic, path, &pem)?
        }
        (None, Some(path)) => {
            let issuer = Issuer::generate(ic);
            crate::state::write_private_key(path, &issuer.private_key_pem())?;
            tracing::info!(path = %path.display(), "generated a new issuer key");
            issuer
        }
        (None, None) => {
            tracing::warn!(
                "issuer.private_key_pem_path is not set; using an ephemeral key \
                 (tokens will not survive a restart)"
            );
            Issuer::generate(ic)
        }
    };
    let mut listed = Vec::new();
    for path in &config.issuer.previous_key_paths {
        let pem = std::fs::read_to_string(path)
            .with_context(|| format!("reading previous issuer key {}", path.display()))?;
        let kid = crate::issuer_keys::previous_key_id(path, &pem)?;
        listed.push((kid, path.clone()));
        issuer
            .trust_previous_key(&pem)
            .with_context(|| format!("parsing previous issuer key {}", path.display()))?;
    }
    let audit_only = &config.issuer.previous_audit_key_paths;
    let issuer = crate::issuer_keys::trust_audit_key_files(issuer, listed, audit_only)
        .context("[issuer] previous_audit_key_paths")?;
    tracing::info!(
        public_key = %issuer.public_key_pem().trim(),
        kid = %issuer.key_id(),
        previous_keys = issuer.previous_public_keys().len(),
        previous_audit_keys = (!audit_only.is_empty()).then_some(audit_only.len()),
        "issuer public key"
    );
    Ok(issuer)
}

/// At most one source of the signing key: a key file or an external signer.
///
/// # Errors
///
/// When more than one of `private_key_pem_path`, `[issuer.vault]`, `[issuer.gcp_kms]` and
/// `[issuer.pkcs11]` is set.
pub(crate) fn check_key_source(issuer: &crate::config::IssuerSection) -> anyhow::Result<()> {
    crate::external_signer::gcp_kms::check_only_source(issuer)?;
    crate::external_signer::pkcs11::check_only_source(issuer)?;
    crate::external_signer::check_kids(
        crate::key_change::DROPPED,
        &issuer.dropped_audit_kids,
        crate::external_signer::MAX_KIDS,
    )?;
    if issuer.vault.is_some() && issuer.private_key_pem_path.is_some() {
        anyhow::bail!(
            "[issuer] sets both private_key_pem_path and [issuer.vault]: the signing key is either in a file or held by Vault. To move from the file to Vault, remove private_key_pem_path and list the file in previous_key_paths so that tokens it signed keep verifying"
        );
    }
    Ok(())
}

/// The issuer whose key `[issuer.vault]` holds: connect, trust the key's other versions, and
/// run the self-test, so a signer that cannot sign stops the server before it serves. The
/// signer signs for `tenant`, with a share of `limiter`. `once`: not again in a takeover for a
/// key that passed before ([`crate::external_signer::SelfTest::Once`]).
///
/// # Errors
///
/// As [`crate::external_signer::vault::connect`], and when the self-test fails.
pub(crate) fn external_issuer(
    ic: IssuerConfig,
    vault: &crate::config::VaultSignerSection,
    tenant: &str,
    limiter: &Arc<Limiter>,
    metrics: &Arc<Metrics>,
    once: bool,
) -> anyhow::Result<Issuer> {
    let signer = crate::external_signer::vault::connect(
        vault,
        tenant,
        limiter,
        &|var| std::env::var_os(var),
        Some(Arc::clone(metrics)),
    )?;
    let named = |label: &str, version: &u64| format!("{label} version {version}");
    let test = if once {
        crate::external_signer::SelfTest::once_of(vault)
    } else {
        crate::external_signer::SelfTest::Always
    };
    issuer_of_signer(ic, signer, "[issuer.vault]", "Vault", &test, named)
}

/// The issuer whose key `signer` holds: trust the key's other versions, and run the self-test.
/// `at` is the config section, `holder` who has the key, and `named` a version of the key from
/// its label and the version, for the messages; `test` says when the self-test runs.
///
/// # Errors
///
/// When a public key is refused, and when the self-test fails.
pub(crate) fn issuer_of_signer<B: crate::external_signer::Backend>(
    ic: IssuerConfig,
    signer: crate::external_signer::Signer<B>,
    at: &str,
    holder: &str,
    test: &crate::external_signer::SelfTest,
    named: impl Fn(&str, &B::Version) -> String,
) -> anyhow::Result<Issuer> {
    let signer = Arc::new(signer);
    let signing = &signer.signing_version().version;
    let mut issuer = Issuer::with_external_signer(ic, signer.clone())
        .with_context(|| format!("{at}: the public key of {}", named(signer.label(), signing)))?;
    for v in signer.other_versions() {
        issuer
            .trust_previous_public_key(v.public_key)
            .with_context(|| {
                format!(
                    "{at}: the public key of {}",
                    named(signer.label(), &v.version)
                )
            })?;
    }
    test.run(&issuer).with_context(|| {
        format!(
            "{at}: the self-test signature of {} failed",
            named(signer.label(), signing)
        )
    })?;
    signer.connected();
    tracing::info!(
        key = %signer.label(),
        version = signing,
        other_versions = ?signer.other_versions().iter().map(|v| &v.version).collect::<Vec<_>>(),
        "the issuer key is held by {holder}, and its self-test passed"
    );
    Ok(issuer)
}
