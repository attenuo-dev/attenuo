//! What `POST /admin/operators/reload` reads again of the console's sections, besides the
//! operators: the role mappings (`[[admin_ui.oidc.roles]]`) and, with `[admin_ui.scim]` on, the
//! provider's tokens (`[[admin_ui.scim.tokens]]`). A takeover reads them with the same reload,
//! and the report of a node's files reads them the same way and puts nothing in force.

use std::sync::Arc;

use super::ConsoleOidc;
use crate::config::ConsoleRoleMapping;
use crate::console_scim::ScimTokens;
use crate::operators::AdminCredentials;

/// How a part of the file compares with the one in force: a fixed word for the answer and the
/// record, never a digest or a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Note {
    /// The file has other entries: the reload puts them in force.
    Changed,
    /// The file has the entries in force.
    Unchanged,
    /// The file has no such section, and the feature is on: the entries in force stay, since
    /// turning it off takes a restart.
    RestartNeeded,
}

impl Note {
    fn of(in_file: Option<bool>) -> Self {
        match in_file {
            None => Self::RestartNeeded,
            Some(true) => Self::Changed,
            Some(false) => Self::Unchanged,
        }
    }

    /// The word.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Changed => "changed",
            Self::Unchanged => "unchanged",
            Self::RestartNeeded => "restart_needed",
        }
    }
}

/// The console's reloadable entries, read from a config file and checked as at start.
#[derive(Debug, Clone)]
pub(crate) struct ReadAgain {
    /// The role mappings; `None` when the file has no `[admin_ui.oidc]`.
    roles: Option<Vec<ConsoleRoleMapping>>,
    /// The provider's tokens; `None` when the file has no `[admin_ui.scim]`, and always when
    /// the section is off in this server: a reload never turns it on.
    tokens: Option<Arc<ScimTokens>>,
}

impl ReadAgain {
    /// Read them from `text`, the config file of the server whose sign-in is `oidc`.
    ///
    /// # Errors
    ///
    /// The text is not TOML, or an entry breaks a rule of the start.
    pub(crate) fn from_toml(oidc: &ConsoleOidc, text: &str) -> anyhow::Result<Self> {
        let roles = crate::config::roles_from_toml(text)?;
        let tokens = match oidc.scim() {
            None => None,
            Some(_) => crate::config::scim_tokens_from_toml(text)?
                .map(|entries| ScimTokens::from_entries(&entries).map(Arc::new))
                .transpose()?,
        };
        Ok(Self { roles, tokens })
    }

    /// The provider's tokens as they will be in force: the file's, or those in force when the
    /// file has none. `None` with the section off.
    pub(crate) fn tokens(&self, oidc: &ConsoleOidc) -> Option<Arc<ScimTokens>> {
        self.tokens
            .clone()
            .or_else(|| oidc.scim().map(|s| s.tokens()))
    }

    /// No token of the provider is one of `admin`, the credentials the same file gives.
    ///
    /// # Errors
    ///
    /// The first that is; the message holds no digest.
    pub(crate) fn check_apart(
        &self,
        oidc: &ConsoleOidc,
        admin: &AdminCredentials,
    ) -> anyhow::Result<()> {
        match self.tokens(oidc) {
            Some(tokens) => tokens.check_apart(admin),
            None => Ok(()),
        }
    }

    /// How the role mappings compare with those in force.
    pub(crate) fn roles_note(&self, oidc: &ConsoleOidc) -> Note {
        Note::of(self.roles.as_ref().map(|r| *oidc.roles() != *r))
    }

    /// How the provider's tokens compare with those in force; `None` with the section off.
    pub(crate) fn tokens_note(&self, oidc: &ConsoleOidc) -> Option<Note> {
        let in_force = oidc.scim()?.tokens().as_set();
        Some(Note::of(
            self.tokens.as_ref().map(|t| t.as_set() != in_force),
        ))
    }

    /// Whether the provider's tokens will only be fewer, or end earlier, than those in force. True
    /// when they stay as they are.
    pub(crate) fn tokens_narrow(&self, oidc: &ConsoleOidc) -> bool {
        match (oidc.scim(), &self.tokens) {
            (Some(scim), Some(new)) => scim.tokens().only_narrows(new),
            _ => true,
        }
    }

    /// The cluster's `console_roles` digest with these entries in force; `None` when the file
    /// has neither section, so that nothing changes.
    pub(crate) fn digest(&self, oidc: &ConsoleOidc) -> Option<String> {
        if self.roles.is_none() && self.tokens.is_none() {
            return None;
        }
        let in_force = oidc.roles();
        let roles = self.roles.as_ref().unwrap_or(&in_force);
        Some(oidc.console_digest(roles, self.tokens(oidc).as_deref()))
    }

    /// The parts to put in force; one the file does not have stays as it is.
    pub(crate) fn into_parts(self) -> (Option<Vec<ConsoleRoleMapping>>, Option<Arc<ScimTokens>>) {
        (self.roles, self.tokens)
    }
}
