//! `[connect]` and `[[connect.sign_in]]`: the pages on which users sign in once at each tool
//! (ADR-0046 section 8), with the checks of all settings that go with them:
//! `[[upstream_providers]]` and `[upstreams.credential] kind = "user_connection"`
//! ([`super::upstream_providers`]).
//!
//! **Refused at start.** The settings are parsed and checked here, for the server's own file
//! and for that of each tenant, so that the parts that use them share one definition. A server
//! or a tenant that has any of them is then refused
//! ([`Config::refuse_user_connections`]) until plan PR 7c turns them on. Without them nothing
//! changes, and none of them is serialized when absent, so the section digests are as before.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use attenuo_core::TenantId;
use attenuo_proxy::credential::url_for_debug;
use attenuo_proxy::CredentialKind;
use attenuo_token::UserKeyClaim;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::token_brokers::{plain, read_client_files, OwnNames, PLAIN};
use super::upstream_providers::{check_address, check_scopes};
use super::{Config, SubjectToAgent};

/// After how many days a connection ends when `max_connection_days` is not in the file.
pub const DEFAULT_MAX_CONNECTION_DAYS: u32 = 180;
/// The shortest and longest `max_connection_days`: one day to ten years.
pub const MAX_CONNECTION_DAYS_RANGE: (u32, u32) = (1, 3_650);
/// Most `[[connect.sign_in]]` entries of one file.
pub(crate) const MAX_SIGN_INS: usize = 32;

/// `[connect]`: pages under `/connect` where users sign in at their tools.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectSection {
    /// Serve the pages. Default `false`.
    #[serde(default)]
    pub enabled: bool,
    /// After how many days a connection ends, counted from the sign-in: 1 to 3650. `None` when
    /// the file has no value. That is not the same as a file with the default: a new connection
    /// then ends after [`DEFAULT_MAX_CONNECTION_DAYS`], and an older one on the day that is
    /// stored with it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_connection_days: Option<u32>,
    /// `[[connect.sign_in]]`: where users sign in on the pages.
    #[serde(default)]
    pub sign_in: Vec<ConnectSignIn>,
}

/// One `[[connect.sign_in]]` entry: an identity provider of the company with which users sign
/// in on the pages. Its keys, algorithms, CA file and `user_key_claim` are those of its
/// `[[idps]]` entry. Holds no secret.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectSignIn {
    /// 1 to 64 letters, digits, `-` and `_`. A part of the entry's redirect address,
    /// `/connect/signed-in/<name>`.
    pub name: String,
    /// The `issuer` of an `[[idps]]` entry, byte for byte.
    pub idp: String,
    /// The client id of the pages at the provider. No agent's, not `[issuer] audience`, and not
    /// the `audience` of an `[[actor_trust]]` entry with the same issuer. Each client of a
    /// provider once.
    pub client_id: String,
    /// The file that holds the client secret (one trailing newline is dropped). On Unix it
    /// must not be open to others, as the TLS private key file.
    pub client_secret_path: PathBuf,
    /// The scopes asked for. Must hold `openid`, and `profile` when the provider's
    /// `user_key_claim` is `oid`. Default `["openid", "profile"]`.
    #[serde(default = "default_scopes")]
    pub scopes: Vec<String>,
}

pub(super) fn default_scopes() -> Vec<String> {
    vec!["openid".into(), "profile".into()]
}

impl std::fmt::Debug for ConnectSignIn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectSignIn")
            .field("name", &self.name)
            .field("idp", &url_for_debug(&self.idp))
            .field("client_id", &self.client_id)
            .field("client_secret_path", &self.client_secret_path)
            .field("scopes", &self.scopes)
            .finish()
    }
}

impl ConnectSignIn {
    /// How messages name the entry.
    pub(crate) fn at(&self) -> String {
        format!(
            "[[connect.sign_in]] `{}`",
            crate::clientauth::shown(&self.name)
        )
    }
}

/// Whether a config, and the file of each tenant beside it, may have the settings of a sign-in at
/// a tool. By default no, and only [`Config::accepting_user_connections_for_tests`] makes another.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UserConnections(bool);

impl UserConnections {
    pub(crate) fn accepted(self) -> bool {
        self.0
    }
}

impl Config {
    /// The first setting of a sign-in at a tool that the file has: `[connect]`, an
    /// `[[upstream_providers]]` entry or an upstream with `kind = "user_connection"`. `None`
    /// when it has none.
    fn user_connection_setting(&self) -> Option<&'static str> {
        let upstream = || {
            let mut credentials = self.upstreams.iter().filter_map(|u| u.credential.as_ref());
            credentials.any(|c| c.kind == CredentialKind::UserConnection)
        };
        if self.connect.is_some() {
            Some("[connect]")
        } else if !self.upstream_providers.is_empty() {
            Some("[[upstream_providers]]")
        } else if upstream() {
            Some("[upstreams.credential] kind = \"user_connection\"")
        } else {
            None
        }
    }

    /// The start check of a server's own file: the settings of a sign-in at a tool are checked,
    /// so that a mistake is named, and then refused, whatever they hold. Does nothing for a file
    /// that has none of them.
    ///
    /// # Errors
    ///
    /// The first rule broken, or that a server cannot run with these settings yet.
    pub(crate) fn refuse_user_connections_at_start(&self) -> anyhow::Result<()> {
        if self.user_connection_setting().is_none() {
            return Ok(());
        }
        self.check_server_names()?;
        self.check_upstream_credentials_of(true)?;
        self.check_user_connections_of(None, false)?;
        self.refuse_user_connections()
    }

    /// Refuse the settings of a sign-in at a tool, after
    /// [`check_user_connections_of`](Self::check_user_connections_of).
    ///
    /// # Errors
    ///
    /// Always, when the file has one of them.
    pub(crate) fn refuse_user_connections(&self) -> anyhow::Result<()> {
        if self.user_connections.accepted() {
            return Ok(());
        }
        let Some(setting) = self.user_connection_setting() else {
            return Ok(());
        };
        anyhow::bail!(
            "{setting} is not available yet: calling an upstream with a login that its user gave \
             is being built (ADR-0046 section 8), and no server can run with it until a later \
             release turns it on. Remove [connect], [[upstream_providers]] and each upstream \
             with kind = \"user_connection\""
        )
    }

    /// Every rule of `[connect]`, `[[connect.sign_in]]`, `[[upstream_providers]]` and
    /// `[upstreams.credential] kind = "user_connection"`, the secret and CA files included, for
    /// this config, or for the platform's with the sections of `tenant` in place. Call after
    /// [`Config::check_upstream_credentials`]. Logs no warning when `quiet`: the caller then
    /// does it where it needs them ([`Config::log_provider_warnings`]).
    ///
    /// # Errors
    ///
    /// The first rule broken. The message names the entry and the key, never a secret, a URL of
    /// an entry or the value of an extra parameter.
    pub(crate) fn check_user_connections_of(
        &self,
        tenant: Option<&TenantId>,
        quiet: bool,
    ) -> anyhow::Result<()> {
        if self.user_connection_setting().is_none() {
            return Ok(());
        }
        self.check_user_key_claims()?;
        let own = OwnNames::of(self, tenant, "[connect]")?;
        if let Some(connect) = &self.connect {
            self.check_connect(connect, tenant, &own)?;
        }
        self.check_providers(&own)?;
        if !quiet {
            self.log_provider_warnings(tenant.map(TenantId::as_str));
        }
        // After the rules of the values, because they read files.
        for s in self.connect.iter().flat_map(|c| &c.sign_in) {
            Self::sign_in_secret(s)?;
        }
        self.check_provider_files()?;
        self.check_sealing_keys(tenant)
    }

    /// Tests: accept the settings of a sign-in at a tool, for this config and the file of each
    /// tenant beside it, also without keys to seal the logins with.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    #[must_use]
    pub fn accepting_user_connections_for_tests(mut self) -> Self {
        self.user_connections = UserConnections(true);
        self
    }

    /// The client secret of a sign-in entry. For a tenant other than the default it is called
    /// with the tenant's checked files in place.
    ///
    /// # Errors
    ///
    /// When the file breaks a rule.
    pub(crate) fn sign_in_secret(s: &ConnectSignIn) -> anyhow::Result<Zeroizing<String>> {
        read_client_files(&s.at(), &s.client_secret_path, None)
    }

    /// The users' logins are stored sealed or not at all.
    fn check_sealing_keys(&self, tenant: Option<&TenantId>) -> anyhow::Result<()> {
        let on = self.connect.as_ref().is_some_and(|c| c.enabled);
        if !on || self.user_connections.accepted() {
            return Ok(());
        }
        // No setting gives a tenant keys of its own yet. Those of the platform do not count.
        if tenant.is_some() {
            anyhow::bail!(
                "[connect] of a tenant needs encryption keys of that tenant's own: the users' \
                 logins are stored sealed or not at all, the platform's [encryption] is not \
                 used for them, and a tenant cannot have keys of its own yet"
            );
        }
        if self.encryption.is_none() {
            anyhow::bail!(
                "[connect] needs [encryption]: the users' logins are stored sealed or not at all"
            );
        }
        Ok(())
    }

    /// The rules of `[connect]` and its sign-in entries, without the files.
    fn check_connect(
        &self,
        connect: &ConnectSection,
        tenant: Option<&TenantId>,
        own: &OwnNames,
    ) -> anyhow::Result<()> {
        let (lo, hi) = MAX_CONNECTION_DAYS_RANGE;
        if connect
            .max_connection_days
            .is_some_and(|days| !(lo..=hi).contains(&days))
        {
            anyhow::bail!("[connect] max_connection_days must be from {lo} to {hi}");
        }
        if connect.enabled {
            let Some(url) = self.server.public_url.as_deref() else {
                anyhow::bail!(
                    "[connect] needs [server] public_url: the addresses that users come back to \
                     are made from it"
                );
            };
            let url = check_address("[connect]", "[server] public_url", url)?;
            if url.query().is_some() {
                anyhow::bail!("[connect]: [server] public_url has a query; remove it");
            }
            // The pages answer with paths that begin with this one. `//name` would be another host.
            if url.path().starts_with("//") {
                anyhow::bail!(
                    "[connect]: the path of [server] public_url begins with two slashes; write one"
                );
            }
            if connect.sign_in.is_empty() {
                anyhow::bail!(
                    "[connect] needs at least one [[connect.sign_in]] entry: the identity \
                     provider with which users sign in on the pages"
                );
            }
        }
        if connect.sign_in.len() > MAX_SIGN_INS {
            anyhow::bail!(crate::tenancy::bounds::refusal(
                "[[connect.sign_in]]",
                connect.sign_in.len(),
                MAX_SIGN_INS
            ));
        }
        // How the ID-JAGs of a provider name attenuo: their `aud`.
        let issuer = match (tenant, self.server.public_url.as_deref()) {
            (Some(tenant), Some(public)) => crate::tenancy::keys::issuer_url(public, tenant),
            _ => self.issuer.issuer.clone(),
        };
        let mut names = BTreeSet::new();
        let mut clients = BTreeMap::new();
        for (i, s) in connect.sign_in.iter().enumerate() {
            if !crate::audit_export::config::name_ok(&s.name) {
                anyhow::bail!(
                    "[[connect.sign_in]] entry {i}: name must be 1 to 64 letters, digits, `-` \
                     and `_`"
                );
            }
            if !names.insert(s.name.as_str()) {
                anyhow::bail!("{}: the name is listed twice", s.at());
            }
            let client = (s.idp.as_str(), s.client_id.as_str());
            if let Some(other) = clients.insert(client, s.name.as_str()) {
                anyhow::bail!(
                    "{}: idp and client_id are those of the entry `{other}`: users would choose \
                     between two that are the same. Remove one",
                    s.at()
                );
            }
            self.check_sign_in(s, &issuer, own)?;
        }
        Ok(())
    }

    /// Where the config names an agent `id`, or an agent's client at a provider; `None` when it
    /// does not. An agent needs no `[[agents]]` entry to sign in, and without an entry in
    /// `client_ids` its client at a provider has its own id.
    fn agents_place_of(&self, id: &str) -> Option<&'static str> {
        let is = |other: &String| other == id;
        let mapped = |s: &SubjectToAgent| match s {
            SubjectToAgent::Map(table) => table.values().any(is),
            SubjectToAgent::Sub | SubjectToAgent::SpiffePath => false,
        };
        let mut grants = self.root_grants.iter();
        if self.agents.iter().any(|a| is(&a.id)) {
            Some("the id of an [[agents]] entry")
        } else if self.idps.iter().any(|i| i.client_ids.values().any(is)) {
            Some("in [[idps]] client_ids, so it is an agent's client")
        } else if self.idps.iter().any(|i| i.client_ids.contains_key(id)) {
            Some("the id of an agent in [[idps]] client_ids")
        } else if grants.clone().any(|g| is(&g.agent)) {
            Some("the agent of a [[root_grants]] entry")
        } else if grants.any(|g| g.may_act.iter().flatten().any(is)) {
            Some("the id of an agent in [[root_grants]] may_act")
        } else if self.actor_trust.iter().any(|t| mapped(&t.subject_to_agent)) {
            Some("the id of an agent in [[actor_trust]] subject_to_agent")
        } else {
            None
        }
    }

    /// The rules of one sign-in entry, without its file. `issuer` is attenuo's own.
    fn check_sign_in(&self, s: &ConnectSignIn, issuer: &str, own: &OwnNames) -> anyhow::Result<()> {
        let at = s.at();
        self.check_idp_of_people(&at, &s.idp)?;
        if !plain(&s.client_id) {
            anyhow::bail!("{at}: client_id must be {PLAIN}");
        }
        // A provider that issues ID-JAGs for attenuo addresses them to attenuo's issuer, and
        // may know attenuo's own registration by that very name. Only with that registration can
        // the user of the pages be the one of a run begun with an ID-JAG, so it is accepted,
        // also where the issuer is the token audience too, as for every tenant.
        if s.client_id != issuer {
            if let Some(key) = own.token_audience(&s.client_id) {
                anyhow::bail!(
                    "{at}: client_id is {key}: an ID token of the pages would have the `aud` of \
                     attenuo's own tokens. Use another client id at the provider"
                );
            }
        }
        if let Some(place) = self.agents_place_of(&s.client_id) {
            anyhow::bail!(
                "{at}: client_id is {place}. The pages need a client of their own at the \
                 provider, which no agent uses"
            );
        }
        // Compared as `crate::actor` compares the `iss` and the `aud` of a token.
        if self
            .actor_trust
            .iter()
            .any(|t| t.issuer.as_deref() == Some(s.idp.as_str()) && t.audience == s.client_id)
        {
            anyhow::bail!(
                "{at}: client_id is the audience of the [[actor_trust]] entry with the same \
                 issuer: an ID token of the pages would have the `iss` and the `aud` of an \
                 agent's actor token. Give the actor tokens another audience"
            );
        }
        check_scopes(&at, &s.scopes)?;
        let asks_for = |scope: &str| s.scopes.iter().any(|s| s == scope);
        if !asks_for("openid") {
            anyhow::bail!("{at}: scopes must have \"openid\"");
        }
        let by_oid = self
            .idps
            .iter()
            .any(|i| i.issuer == s.idp && i.user_key_claim == Some(UserKeyClaim::Oid));
        if by_oid && !asks_for("profile") {
            anyhow::bail!(
                "{at}: scopes must have \"profile\": the [[idps]] entry has user_key_claim = \
                 \"oid\", and the provider gives that claim with this scope only"
            );
        }
        Ok(())
    }
}
