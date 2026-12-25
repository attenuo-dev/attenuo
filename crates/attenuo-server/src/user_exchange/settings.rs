//! What decides which token a broker gives for a user at an upstream: the settings of the
//! upstream and of its broker, with what is in the files they name. A tenants reload can change
//! them while the server runs, and then a token got under the old ones is not sent any more
//! ([`super::memory`]).
//!
//! Two settings are the same when every part is. The parts that come from the file are kept as
//! they were read ([`TokenBroker`], [`CredentialConfig`]) and compared whole, so a key added to
//! an entry later counts too. A file it names counts by its path and by the SHA-256 of what is
//! in it. No secret is kept here, and nothing here has a `Debug` that could show the digest of
//! one.
//!
//! The key that signs the statements is not a part: a broker gives a token for the user a
//! statement names, whichever of the issuer's keys signed it.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use attenuo_proxy::{CredentialConfig, CredentialKind, UpstreamConfig};
use attenuo_token::UserKeyClaim;

use crate::config::{IdpConfig, TokenBroker};
use crate::tenancy::digests::ContentSha256;

/// One `[[token_brokers]]` entry, for an upstream that uses it.
#[derive(PartialEq, Eq)]
pub(crate) struct BrokerSettings {
    /// The whole entry.
    pub(crate) entry: TokenBroker,
    /// `user_key_claim` of the entry of its `idp`: which claim names the user to the broker.
    claim: UserKeyClaim,
    /// The digests of the client secret's file and of the CA file, where they are known.
    secret: Option<ContentSha256>,
    ca: Option<ContentSha256>,
}

/// One upstream with `kind = "user_exchange"`.
#[derive(PartialEq, Eq)]
pub(crate) struct RouteSettings {
    /// The upstream's URL, byte for byte as the proxy has it.
    pub(crate) url: String,
    /// The whole `[upstreams.credential]`: what is asked for, and the name of the broker.
    pub(crate) credential: CredentialConfig,
    pub(crate) broker: Arc<BrokerSettings>,
}

/// The settings of every upstream with `kind = "user_exchange"`, by its name.
#[derive(Default)]
pub(crate) struct Settings {
    pub(crate) routes: BTreeMap<String, Arc<RouteSettings>>,
}

/// The names only.
impl std::fmt::Debug for Settings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_set().entries(self.routes.keys()).finish()
    }
}

impl Settings {
    /// Of these sections of a configuration. `digest` gives the SHA-256 of a file they name; a
    /// server whose settings never change while it runs needs none.
    ///
    /// # Errors
    ///
    /// When an upstream names a broker that is not there, or a broker an identity provider, or
    /// when a name is listed twice. The start checks and those of a tenants reload refuse each.
    pub(crate) fn of(
        upstreams: &[UpstreamConfig],
        brokers: &[TokenBroker],
        idps: &[IdpConfig],
        digest: impl Fn(&Path) -> Option<ContentSha256>,
    ) -> anyhow::Result<Self> {
        let mut used: BTreeMap<&str, Arc<BrokerSettings>> = BTreeMap::new();
        let mut routes = BTreeMap::new();
        for upstream in upstreams {
            // Every field is named, so that a new one is judged here: does it change the token
            // of a user?
            let UpstreamConfig {
                name,
                url,
                credential,
                allow_sampling: _,
                allow_elicitation: _,
            } = upstream;
            let Some(credential) = credential
                .as_ref()
                .filter(|c| c.kind == CredentialKind::UserExchange)
            else {
                continue;
            };
            let entry = brokers
                .iter()
                .find(|b| credential.broker.as_deref() == Some(b.name.as_str()))
                .ok_or_else(|| anyhow::anyhow!("[[upstreams]] `{name}`: no such broker"))?;
            let broker = match used.get(entry.name.as_str()) {
                Some(broker) => broker.clone(),
                None => {
                    let idp = idps.iter().find(|i| i.issuer == entry.idp).ok_or_else(|| {
                        anyhow::anyhow!("{}: idp is not an [[idps]] entry", entry.at())
                    })?;
                    let broker = Arc::new(BrokerSettings {
                        entry: entry.clone(),
                        claim: idp.user_key_claim.unwrap_or_default(),
                        secret: digest(&entry.client_secret_path),
                        ca: entry.ca_pem_path.as_deref().and_then(&digest),
                    });
                    used.insert(entry.name.as_str(), broker.clone());
                    broker
                }
            };
            let route = RouteSettings {
                url: url.clone(),
                credential: credential.clone(),
                broker,
            };
            if routes.insert(name.clone(), Arc::new(route)).is_some() {
                anyhow::bail!("[[upstreams]] `{name}`: the name is listed twice");
            }
        }
        Ok(Self { routes })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The settings of one upstream, `jira`, with `change` made to the sections they come from,
    /// and `files` as what is in the files.
    fn route(change: &[(&str, serde_json::Value)], files: [&str; 2]) -> Arc<RouteSettings> {
        let mut all = json!({
            "upstream": {
                "name": "jira", "url": "https://jira.test/mcp",
                "credential": {
                    "kind": "user_exchange", "broker": "corp", "scope": "read",
                },
            },
            "broker": {
                "name": "corp", "token_url": "https://sso.test/token", "grant": "token_exchange",
                "assertion_audience": "https://sso.test", "idp": "https://idp.test",
                "client_id": "c", "client_auth": "client_secret_basic",
                "client_secret_path": "secret", "ca_pem_path": "ca",
            },
            "idp": { "issuer": "https://idp.test" },
        });
        for (at, value) in change {
            *all.pointer_mut(at).unwrap_or_else(|| panic!("{at}")) = value.clone();
        }
        let digest = |path: &Path| {
            let i = usize::from(!path.ends_with("secret"));
            Some(ContentSha256::of(files[i].as_bytes()))
        };
        let mut settings = Settings::of(
            &[serde_json::from_value(all["upstream"].take()).unwrap()],
            &[serde_json::from_value(all["broker"].take()).unwrap()],
            &[serde_json::from_value(all["idp"].take()).unwrap()],
            digest,
        )
        .unwrap();
        settings.routes.remove("jira").unwrap()
    }

    /// Every key that decides the token makes other settings, of the broker or of the upstream
    /// alone. What decides nothing about it does not.
    #[test]
    fn every_part_of_the_settings_counts() {
        const FILES: [&str; 2] = ["s1", "c1"];
        let first = route(&[], FILES);
        let same = |route: &RouteSettings| (*route == *first, route.broker == first.broker);
        assert_eq!(same(&route(&[], FILES)), (true, true));
        let mut entry = json!(first.broker.entry);
        // Two that are there only when they are set.
        entry["subject_token_type"] = json!("");
        for key in entry.as_object().unwrap().keys() {
            let to = match key.as_str() {
                "name" => vec![
                    ("/broker/name", json!("two")),
                    ("/upstream/credential/broker", json!("two")),
                ],
                "idp" => vec![
                    ("/broker/idp", json!("https://two.test")),
                    ("/idp/issuer", json!("https://two.test")),
                ],
                _ => {
                    let value = match key.as_str() {
                        "token_url" => json!("https://sso.test/other"),
                        "grant" => json!("jwt_bearer"),
                        "client_auth" => json!("client_secret_post"),
                        "max_cache_seconds" => json!(299),
                        _ => json!("other"),
                    };
                    let mut broker = json!(first.broker.entry);
                    broker[key] = value;
                    vec![("/broker", broker)]
                }
            };
            // The digests are those of the first, whatever the paths are.
            assert_eq!(same(&route(&to, FILES)), (false, false), "{key}");
        }
        let mut claim = json!({"issuer": "https://idp.test", "user_key_claim": "sub"});
        assert_eq!(
            same(&route(&[("/idp", claim.clone())], FILES)),
            (true, true)
        );
        claim["user_key_claim"] = json!("oid");
        assert_eq!(same(&route(&[("/idp", claim)], FILES)), (false, false));
        for files in [["s2", "c1"], ["s1", "c2"]] {
            assert_eq!(same(&route(&[], files)), (false, false), "{files:?}");
        }

        // The upstream alone.
        for (at, to) in [
            ("/upstream/url", json!("https://jira.test/mcp/")),
            ("/upstream/credential/scope", json!("write")),
        ] {
            assert_eq!(same(&route(&[(at, to)], FILES)), (false, true), "{at}");
        }
        for key in ["resource", "audience"] {
            let mut credential = json!(first.credential);
            credential[key] = json!("https://jira.test");
            let changed = route(&[("/upstream/credential", credential)], FILES);
            assert_eq!(same(&changed), (false, true), "{key}");
        }
        // What the upstream may do beside is not about the token.
        let mut upstream = json!({
            "name": "jira", "url": "https://jira.test/mcp", "credential": first.credential,
        });
        for key in ["allow_sampling", "allow_elicitation"] {
            upstream[key] = json!(true);
        }
        assert_eq!(
            same(&route(&[("/upstream", upstream)], FILES)),
            (true, true)
        );
    }
}
