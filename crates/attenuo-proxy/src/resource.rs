//! RFC 8707 resource indicators at the proxy (ADR-0032): a token bound to resources is
//! accepted at `/mcp/{server}` only when that endpoint's resource URL is one of them.
//!
//! The token carries its resources in `aud`, after the audience (`attenuo_token::Claims`); the
//! [`crate::Authorizer`] reads them and hands them to the proxy in
//! [`crate::Authenticated::resources`]. Which URL is each server's, and whether a token bound
//! to no resource is still accepted, is the [`ResourceBinding`] of the [`crate::ProxyConfig`],
//! built by the caller from its configuration, never from a request.
//!
//! | Token's resources | `required = false` (default) | `required = true` |
//! |---|---|---|
//! | none | accepted, as before | `401` `resource_required` |
//! | include the server's URL | accepted | accepted |
//! | do not include it, or the server has no URL | `401` `resource_mismatch` | `401` `resource_mismatch` |
//!
//! A bound token is refused at a server with no URL whatever `required` says: no binding can
//! name it. The same check decides the gateway route (`/ext-authz/v1/mcp/{server}`) and, in the
//! server, AuthZEN decisions for the bearer's chain.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Reason code of a token bound to resources none of which is the endpoint's (or the
/// decision's server's) resource URL.
pub const REASON_RESOURCE_MISMATCH: &str = "resource_mismatch";

/// Reason code of a token bound to no resource while [`ResourceBinding::required`] is set.
pub const REASON_RESOURCE_REQUIRED: &str = "resource_required";

/// The resource binding the proxy enforces.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceBinding {
    /// The canonical resource URL of each MCP server, by server name: the `resource` of its
    /// Protected Resource Metadata (RFC 9728), which a client sends as RFC 8707 `resource`.
    /// Empty (the default): no server has one, so a bound token is refused everywhere.
    #[serde(default)]
    pub urls: BTreeMap<String, String>,
    /// Refuse a token bound to no resource (`resource_required`). Default `false`: such a
    /// token is accepted as before resource indicators.
    #[serde(default)]
    pub required: bool,
}

impl ResourceBinding {
    /// May a token bound to `resources` (empty: to none) be used for `server`? `Err` is the
    /// reason code: [`REASON_RESOURCE_REQUIRED`] or [`REASON_RESOURCE_MISMATCH`].
    ///
    /// # Errors
    ///
    /// As the module docs' table says.
    pub fn check(&self, server: &str, resources: &[String]) -> Result<(), &'static str> {
        if resources.is_empty() {
            return if self.required {
                Err(REASON_RESOURCE_REQUIRED)
            } else {
                Ok(())
            };
        }
        match self.urls.get(server) {
            Some(url) if resources.iter().any(|r| r == url) => Ok(()),
            _ => Err(REASON_RESOURCE_MISMATCH),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_of_the_module_docs() {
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
        let optional = ResourceBinding {
            urls: urls.clone(),
            required: false,
        };
        let required = ResourceBinding {
            urls,
            required: true,
        };
        let gh = vec!["https://a.example/mcp/github".to_string()];
        for b in [&optional, &required] {
            assert_eq!(b.check("github", &gh), Ok(()));
            assert_eq!(b.check("files", &gh), Err(REASON_RESOURCE_MISMATCH));
            assert_eq!(b.check("other", &gh), Err(REASON_RESOURCE_MISMATCH));
        }
        assert_eq!(optional.check("github", &[]), Ok(()));
        assert_eq!(optional.check("other", &[]), Ok(()));
        assert_eq!(required.check("github", &[]), Err(REASON_RESOURCE_REQUIRED));
        // No URLs at all: a bound token goes nowhere, an unbound one as before.
        let none = ResourceBinding::default();
        assert_eq!(none.check("github", &gh), Err(REASON_RESOURCE_MISMATCH));
        assert_eq!(none.check("github", &[]), Ok(()));
        // Compared byte for byte: no normalization.
        let upper = vec!["https://A.example/mcp/github".to_string()];
        assert_eq!(
            optional.check("github", &upper),
            Err(REASON_RESOURCE_MISMATCH)
        );
        let slash = vec!["https://a.example/mcp/github/".to_string()];
        assert_eq!(
            optional.check("github", &slash),
            Err(REASON_RESOURCE_MISMATCH)
        );
    }
}
