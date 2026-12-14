//! RFC 8707 resource indicators at `POST /token`
//! ([ADR-0032](../../docs/decisions/0032-resource-indicators.md)), `[token]
//! resource_indicators`.
//!
//! A client sends `resource` (once or more, each an absolute URI) to say which MCP endpoint the
//! token is for. Each value must be exactly the canonical URL of an `[[upstreams]]` entry: the
//! `resource` of its Protected Resource Metadata ([`crate::discovery`]), `[server] public_url`
//! followed by `/mcp/{name}`. Anything else is `400 invalid_target` (RFC 8707 §2):
//!
//! | `code` | When |
//! |---|---|
//! | `resource_unavailable` | `[token] resource_indicators = "off"`, or OAuth discovery is off, so no endpoint has a canonical URL |
//! | `resource_unknown` | not the canonical URL of an endpoint (the base URL, another host, a trailing `/`, another letter case, a fragment) |
//! | `resource_without_capability` | the endpoint's server is one the new token holds no capability for |
//! | `resource_exceeds_parent` | an exchange names a resource its subject token is not bound to (audited as `exchange_widening`) |
//!
//! The granted resources go into the token's `aud`, after the audience
//! ([`attenuo_token::Claims::resources`]). A token with none is unchanged: `aud` is the audience
//! string, as before. Where the token is used, [`attenuo_proxy::ResourceBinding`] holds it to
//! its resources.

use std::collections::BTreeMap;

use attenuo_core::CapabilitySet;

use crate::config::{Config, ResourceIndicatorsMode};
use crate::discovery::Discovery;
use crate::error::ApiError;

/// `code` of a `resource` sent to a server that binds no token to one.
pub(crate) const RESOURCE_UNAVAILABLE: &str = "resource_unavailable";
/// `code` of a `resource` that is not the canonical URL of an MCP endpoint here.
pub(crate) const RESOURCE_UNKNOWN: &str = "resource_unknown";
/// `code` of a `resource` whose server the new token holds no capability for.
pub(crate) const RESOURCE_WITHOUT_CAPABILITY: &str = "resource_without_capability";
/// `code` of an exchange that names a resource its subject token is not bound to.
pub(crate) const RESOURCE_EXCEEDS_PARENT: &str = "resource_exceeds_parent";

/// The OAuth error of every refused `resource` (RFC 8707 §2).
const INVALID_TARGET: &str = "invalid_target";

/// What the server knows of resource indicators, built once at startup.
#[derive(Debug, Clone, Default)]
pub(crate) struct ResourceIndicators {
    mode: ResourceIndicatorsMode,
    /// The canonical URL of each server, by server name; empty when discovery is off.
    urls: BTreeMap<String, String>,
    /// The same, by URL.
    servers: BTreeMap<String, String>,
    /// What [`Self::binding`] returns.
    binding: attenuo_proxy::ResourceBinding,
}

impl ResourceIndicators {
    /// The settings of `config`, with the canonical URLs of `discovery` (`None` when it is
    /// off).
    ///
    /// # Errors
    ///
    /// With `resource_indicators = "required"` and discovery off (no canonical URL, so no
    /// token could be used anywhere), and when `[issuer] audience` is one of the canonical
    /// URLs (a token's audience and its resources must be told apart).
    pub(crate) fn from_config(
        config: &Config,
        discovery: Option<&Discovery>,
    ) -> anyhow::Result<Self> {
        let mode = config.token.resource_indicators;
        let urls = discovery
            .map(|d| d.resource_urls().clone())
            .unwrap_or_default();
        if mode == ResourceIndicatorsMode::Required && discovery.is_none() {
            anyhow::bail!(
                "[token] resource_indicators = \"required\" needs OAuth discovery on: the MCP \
                 endpoints get their canonical URLs from [server] public_url \
                 ([oauth_discovery], ADR-0031), and without them no token could be bound to \
                 one, so every token would be refused"
            );
        }
        if let Some((server, _)) = urls.iter().find(|(_, url)| **url == config.issuer.audience) {
            anyhow::bail!(
                "[issuer] audience is the URL of the MCP endpoint of upstream {server:?}; a \
                 token's audience and the resources it is bound to (RFC 8707) must differ. Keep \
                 the default audience or choose another value"
            );
        }
        let servers = urls
            .iter()
            .map(|(server, url)| (url.clone(), server.clone()))
            .collect();
        Ok(Self::new(mode, urls, servers))
    }

    fn new(
        mode: ResourceIndicatorsMode,
        urls: BTreeMap<String, String>,
        servers: BTreeMap<String, String>,
    ) -> Self {
        let binding = attenuo_proxy::ResourceBinding {
            urls: urls.clone(),
            required: mode == ResourceIndicatorsMode::Required,
        };
        Self {
            mode,
            urls,
            servers,
            binding,
        }
    }

    /// The binding the proxy, the gateway route and AuthZEN enforce: each server's URL (when
    /// discovery is on, whatever the mode, so a token bound earlier still works where it is
    /// bound), and whether an unbound token is refused.
    pub(crate) fn binding(&self) -> &attenuo_proxy::ResourceBinding {
        &self.binding
    }

    /// Check the `resource` values of a token request before anything else is done with them:
    /// that this server binds tokens at all, and that each one is the canonical URL of one of
    /// its MCP endpoints.
    ///
    /// # Errors
    ///
    /// `400 invalid_target` with `code` [`RESOURCE_UNAVAILABLE`] or [`RESOURCE_UNKNOWN`].
    pub(crate) fn check_request(&self, requested: &[String]) -> Result<(), ApiError> {
        if requested.is_empty() {
            return Ok(());
        }
        if self.mode == ResourceIndicatorsMode::Off {
            return Err(refused(
                RESOURCE_UNAVAILABLE,
                "this server binds no token to a resource ([token] resource_indicators = \
                 \"off\"); send the request without `resource`"
                    .into(),
            ));
        }
        if self.urls.is_empty() {
            return Err(refused(
                RESOURCE_UNAVAILABLE,
                "this server binds no token to a resource: OAuth discovery is off \
                 ([oauth_discovery], [server] public_url), so its MCP endpoints have no \
                 canonical URL; send the request without `resource`"
                    .into(),
            ));
        }
        if let Some(unknown) = requested.iter().find(|r| !self.servers.contains_key(*r)) {
            // The value is the caller's: Debug-formatted, so it cannot break the text.
            return Err(refused(
                RESOURCE_UNKNOWN,
                format!(
                    "resource {unknown:?} is not the URL of an MCP endpoint of this server; use \
                     the `resource` of its protected resource metadata exactly, as \
                     `<public_url>/mcp/<server>`"
                ),
            ));
        }
        Ok(())
    }

    /// The server whose canonical URL `resource` is, if it is one.
    pub(crate) fn server_of(&self, resource: &str) -> Option<&str> {
        self.servers.get(resource).map(String::as_str)
    }

    /// Check that the new token's capabilities name the server of each resource asked for
    /// ([`CapabilitySet::names_server`]): a token bound to an endpoint it can do nothing at is
    /// a mistake the caller should hear about. Only for resources [`Self::check_request`]
    /// accepted.
    ///
    /// # Errors
    ///
    /// `400 invalid_target` with `code` [`RESOURCE_WITHOUT_CAPABILITY`].
    pub(crate) fn check_capabilities(
        &self,
        requested: &[String],
        capabilities: &CapabilitySet,
    ) -> Result<(), ApiError> {
        for resource in requested {
            let Some(server) = self.servers.get(resource) else {
                continue;
            };
            if !capabilities.names_server(server) {
                return Err(refused(
                    RESOURCE_WITHOUT_CAPABILITY,
                    format!(
                        "resource {resource:?} is the endpoint of server `{server}`, and the \
                         new token holds no capability for `{server}`"
                    ),
                ));
            }
        }
        Ok(())
    }
}

/// RFC 8707 `resource` in a JSON body: absent or `null`, one string, or an array of strings.
///
/// # Errors
///
/// For any other JSON value.
pub(crate) fn one_or_many<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    use serde::Deserialize;
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
    }
    Ok(match Option::<OneOrMany>::deserialize(d)? {
        None => Vec::new(),
        Some(OneOrMany::One(s)) => vec![s],
        Some(OneOrMany::Many(v)) => v,
    })
}

/// The answer to an exchange that names a resource its subject token is not bound to.
pub(crate) fn exceeds_parent(resource: &str) -> ApiError {
    refused(
        RESOURCE_EXCEEDS_PARENT,
        format!(
            "the subject token is not bound to resource {resource:?}; a new token keeps or \
             narrows its parent's resources"
        ),
    )
}

fn refused(code: &'static str, detail: String) -> ApiError {
    ApiError::bad_request(INVALID_TARGET, detail).with_description(code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use attenuo_core::Capability;

    fn indicators(mode: ResourceIndicatorsMode) -> ResourceIndicators {
        let urls = BTreeMap::from([
            (
                "github".to_string(),
                "https://a.example/mcp/github".to_string(),
            ),
            (
                "files".to_string(),
                "https://a.example/mcp/files".to_string(),
            ),
        ]);
        let servers = urls.iter().map(|(s, u)| (u.clone(), s.clone())).collect();
        ResourceIndicators::new(mode, urls, servers)
    }

    fn code(r: Result<(), ApiError>) -> Option<&'static str> {
        r.err().and_then(|e| e.description)
    }

    #[test]
    fn requests_are_checked_against_the_canonical_urls() {
        let on = indicators(ResourceIndicatorsMode::Optional);
        let gh = "https://a.example/mcp/github".to_string();
        assert_eq!(code(on.check_request(&[])), None);
        assert_eq!(code(on.check_request(std::slice::from_ref(&gh))), None);
        for bad in [
            "https://a.example",
            "https://a.example/",
            "https://a.example/mcp/github/",
            "https://A.example/mcp/github",
            "https://a.example/mcp/github#x",
            "https://a.example/mcp/other",
            "mcp/github",
            "",
        ] {
            assert_eq!(
                code(on.check_request(&[gh.clone(), bad.to_string()])),
                Some(RESOURCE_UNKNOWN),
                "{bad:?}"
            );
        }
        let off = indicators(ResourceIndicatorsMode::Off);
        assert_eq!(code(off.check_request(&[])), None);
        assert_eq!(
            code(off.check_request(std::slice::from_ref(&gh))),
            Some(RESOURCE_UNAVAILABLE)
        );
        let no_discovery = ResourceIndicators::default();
        assert_eq!(
            code(no_discovery.check_request(std::slice::from_ref(&gh))),
            Some(RESOURCE_UNAVAILABLE)
        );
        // Off still enforces tokens bound earlier; no discovery leaves no URL to enforce.
        assert_eq!(off.binding().urls.len(), 2);
        assert!(!off.binding().required);
        assert!(
            indicators(ResourceIndicatorsMode::Required)
                .binding()
                .required
        );
    }

    #[test]
    fn a_resource_needs_a_capability_for_its_server() {
        let on = indicators(ResourceIndicatorsMode::Optional);
        let gh = vec!["https://a.example/mcp/github".to_string()];
        let github = CapabilitySet::from_iter([Capability::new("github", "read_file")]);
        let files = CapabilitySet::from_iter([Capability::new("files", "*")]);
        let any = CapabilitySet::from_iter([Capability::new("*", "*")]);
        assert_eq!(code(on.check_capabilities(&gh, &github)), None);
        assert_eq!(code(on.check_capabilities(&gh, &any)), None);
        assert_eq!(
            code(on.check_capabilities(&gh, &files)),
            Some(RESOURCE_WITHOUT_CAPABILITY)
        );
    }
}
