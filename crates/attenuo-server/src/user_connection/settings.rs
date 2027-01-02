//! What decides where a user's login at a tool may go: the tool's entry, the upstreams that use
//! it, and the claim that names the user (ADR-0046 section 8, "Settings that changed").
//!
//! [`ProviderSettings::digest_for`] is **the digest of the settings**. It is stored, sealed,
//! beside each login, and compared before every request that carries a token of the login. When
//! it differs from the one in force the token is sent nowhere, and the row stays as it is.
//!
//! What does not change where a token goes is not in the digest: the client secret, the CA file,
//! how attenuo authenticates, whether PKCE is used, `iss_required`, `allow_non_expiring` and
//! `max_connection_days`. A tenants reload that changes one of them keeps the logins and their
//! access tokens. It is still another [`ProviderSettings`], so a build from before the reload
//! asks the tool nothing more.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use attenuo_core::DelegationChain;
use attenuo_proxy::CredentialKind;
use attenuo_token::subject::check_subject;
use attenuo_token::UserKeyClaim;
use serde_json::json;
use sha2::{Digest as _, Sha256};

use crate::config::{Config, ConnectSection, IdpConfig, UpstreamProvider};
use crate::tenancy::digests::ContentSha256;

/// The form of the digest. Another one makes every stored login one of other settings.
const DIGEST_FORM: &str = "attenuo.user_connection.settings.v1";

/// One `[[upstream_providers]]` entry in the file it stands in.
#[derive(PartialEq, Eq)]
pub(crate) struct ProviderSettings {
    /// The whole entry.
    pub(crate) entry: UpstreamProvider,
    /// `[connect] max_connection_days`, when the file has a value.
    pub(crate) max_days: Option<u32>,
    /// The digest of the settings for the users of each issuer of a `[[connect.sign_in]]` entry.
    /// The claim that names the user is a part, and it is that of the issuer.
    digests: BTreeMap<String, String>,
    /// The digests of the client secret's file and of the CA file, where they are known.
    secret: Option<ContentSha256>,
    ca: Option<ContentSha256>,
}

impl ProviderSettings {
    /// The digest of the settings for a user of `issuer`, in hex. `None` when no user of that
    /// issuer can sign in on the pages.
    pub(crate) fn digest_for(&self, issuer: &str) -> Option<&str> {
        self.digests.get(issuer).map(String::as_str)
    }
}

/// An upstream with `kind = "user_connection"`.
pub(crate) struct Route {
    /// Its URL, byte for byte as the proxy has it.
    pub(crate) url: String,
    pub(crate) provider: Arc<ProviderSettings>,
}

/// The settings of every tool and of every upstream that uses one.
#[derive(Default)]
pub(crate) struct Settings {
    /// By the entry's name.
    pub(crate) providers: BTreeMap<String, Arc<ProviderSettings>>,
    /// By the upstream's name.
    pub(crate) upstreams: BTreeMap<String, Route>,
    /// The claim that names a user, for each issuer whose users can sign in on the pages.
    claims: BTreeMap<String, UserKeyClaim>,
}

/// The names only.
impl std::fmt::Debug for Settings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Settings")
            .field("providers", &self.providers.keys())
            .field("upstreams", &self.upstreams.keys())
            .finish()
    }
}

impl Settings {
    /// Of `config`, which has passed the checks of the second step. `digest` gives the SHA-256 of
    /// a file it names. A server whose settings never change while it runs needs none.
    ///
    /// # Errors
    ///
    /// When an upstream names a provider that is not there, or a sign-in an identity provider, or
    /// when a URL has no origin. The start checks refuse each.
    pub(crate) fn of(
        config: &Config,
        digest: impl Fn(&Path) -> Option<ContentSha256>,
    ) -> anyhow::Result<Self> {
        Self::of_sections(
            config.connect.as_ref(),
            &config.idps,
            &config.upstreams,
            &config.upstream_providers,
            digest,
        )
    }

    /// As [`of`](Self::of), of the sections of a file: `[connect]`, `[[idps]]`, `[[upstreams]]`
    /// and `[[upstream_providers]]`.
    ///
    /// # Errors
    ///
    /// As [`of`](Self::of).
    pub(crate) fn of_sections(
        connect: Option<&ConnectSection>,
        idps: &[IdpConfig],
        all_upstreams: &[attenuo_proxy::UpstreamConfig],
        entries: &[UpstreamProvider],
        digest: impl Fn(&Path) -> Option<ContentSha256>,
    ) -> anyhow::Result<Self> {
        let connect = connect.filter(|c| c.enabled);
        let mut claims = BTreeMap::new();
        for sign_in in connect.map(|c| c.sign_in.as_slice()).unwrap_or_default() {
            let idp = idps
                .iter()
                .find(|i| i.issuer == sign_in.idp)
                .ok_or_else(|| anyhow::anyhow!("{}: idp is not an [[idps]] entry", sign_in.at()))?;
            claims.insert(idp.issuer.clone(), idp.user_key_claim.unwrap_or_default());
        }
        // The upstreams first: their origins are a part of the digest.
        let mut used = Vec::new();
        for upstream in all_upstreams {
            let credential = upstream.credential.as_ref();
            let Some(credential) = credential.filter(|c| c.kind == CredentialKind::UserConnection)
            else {
                continue;
            };
            let name = &upstream.name;
            let provider = credential.provider.as_deref().unwrap_or_default();
            let origin = reqwest::Url::parse(&upstream.url)
                .map_err(|_| anyhow::anyhow!("[[upstreams]] `{name}`: url is not a URL"))?
                .origin()
                .ascii_serialization();
            used.push((name, &upstream.url, provider, origin));
        }
        let mut providers = BTreeMap::new();
        for entry in entries {
            let origins: BTreeSet<&str> = used
                .iter()
                .filter(|(_, _, provider, _)| *provider == entry.name)
                .map(|(.., origin)| origin.as_str())
                .collect();
            let digests = claims
                .iter()
                .map(|(issuer, claim)| Ok((issuer.clone(), digest_of(entry, &origins, *claim)?)))
                .collect::<anyhow::Result<_>>()?;
            let settings = ProviderSettings {
                entry: entry.clone(),
                max_days: connect.and_then(|c| c.max_connection_days),
                digests,
                secret: digest(&entry.client_secret_path),
                ca: entry.ca_pem_path.as_deref().and_then(&digest),
            };
            providers.insert(entry.name.clone(), Arc::new(settings));
        }
        let mut upstreams = BTreeMap::new();
        for (name, url, provider, _) in used {
            let provider = providers
                .get(provider)
                .ok_or_else(|| anyhow::anyhow!("[[upstreams]] `{name}`: no such provider"))?;
            let route = Route {
                url: url.clone(),
                provider: provider.clone(),
            };
            if upstreams.insert(name.clone(), route).is_some() {
                anyhow::bail!("[[upstreams]] `{name}`: the name is listed twice");
            }
        }
        Ok(Self {
            providers,
            upstreams,
            claims,
        })
    }

    /// The user key of the run with `chain`: that of a user of an issuer whose users can sign in
    /// on the pages, by the claim of that issuer. `None` for every other run, and for a key that
    /// breaks the rules of a `sub`.
    pub(crate) fn user_key<'c>(&self, chain: &'c DelegationChain) -> Option<&'c str> {
        let claim = self.claims.get(&chain.originating_user.issuer)?;
        claim.read(chain).filter(|key| check_subject(key).is_ok())
    }
}

/// The digest over what ADR-0046 section 8 lists: SHA-256 of canonical JSON (RFC 8785), in hex.
fn digest_of(
    entry: &UpstreamProvider,
    origins: &BTreeSet<&str>,
    claim: UserKeyClaim,
) -> anyhow::Result<String> {
    // Every field is named, so that a new one is judged here: does it change where a token goes,
    // or what it was given for?
    let UpstreamProvider {
        // The row has it.
        name: _,
        kind,
        client_id,
        client_secret_path: _,
        client_auth: _,
        authorize_url,
        token_url,
        revoke_url,
        base_url,
        issuer,
        iss_required: _,
        resource,
        scopes,
        extra_authorize_params,
        pkce: _,
        ca_pem_path: _,
        allow_non_expiring: _,
    } = entry;
    // Their order says nothing, and neither does one that stands there twice.
    let scopes: BTreeSet<&String> = scopes.iter().collect();
    let text = attenuo_core::jcs::to_string(&json!({
        "form": DIGEST_FORM,
        "kind": kind.as_str(),
        "client_id": client_id,
        "authorize_url": authorize_url,
        "token_url": token_url,
        "revoke_url": revoke_url,
        "base_url": base_url,
        "issuer": issuer,
        "resource": resource,
        "scopes": scopes,
        "extra_authorize_params": extra_authorize_params,
        "upstream_origins": origins,
        "user_key_claim": claim.as_str(),
    }))?;
    Ok(hex::encode(Sha256::digest(text.as_bytes())))
}

#[cfg(test)]
#[path = "settings_tests.rs"]
pub(super) mod settings_tests;
