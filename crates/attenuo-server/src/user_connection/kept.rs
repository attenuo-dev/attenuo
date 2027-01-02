//! What is kept beside the token of a login, sealed with it
//! ([`attenuo_audit::ConnectionCredential::data`]), and when a connection ends by its age.

use attenuo_audit::{AuditError, ConnectionCredential, CredentialKind};
use serde_json::{Map, Value};
use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

use crate::config::DEFAULT_MAX_CONNECTION_DAYS;

/// The most of the scopes that is kept, in bytes of their JSON text. The store takes 8 KiB in
/// all, and refuses the token with it when there is more.
const MAX_SCOPES: usize = 4096;

const SETTINGS: &str = "settings";
const SCOPES: &str = "scopes";
const REFRESH_ENDS_AT: &str = "refresh_ends_at";
const ENDS_AT: &str = "ends_at";
const ACCOUNT: &str = "account";

/// What is kept beside a token. Nothing secret goes here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Kept {
    /// The digest of the settings that the tool was asked with
    /// ([`super::settings::ProviderSettings::digest_for`]).
    pub(crate) settings: String,
    /// The scopes that the tool gave, to be shown.
    pub(crate) scopes: Vec<String>,
    /// When the refresh token ends, if the tool said it.
    pub(crate) refresh_ends_at: Option<OffsetDateTime>,
    /// When the connection ends by its age.
    pub(crate) ends_at: OffsetDateTime,
    /// The name of the account at the tool, text from outside.
    pub(crate) account: Option<String>,
}

impl Kept {
    /// What is kept beside the token of `credential`. `None` when it cannot be read: such a
    /// login has no settings that could be compared, so it is not used.
    pub(crate) fn of(credential: &ConnectionCredential) -> Option<Self> {
        let data = credential.data();
        let time = |name: &str| match data.get(name) {
            None => Some(None),
            Some(value) => {
                let time = OffsetDateTime::from_unix_timestamp(value.as_i64()?).ok()?;
                Some(Some(time))
            }
        };
        let text = |value: &Value| value.as_str().map(str::to_owned);
        Some(Self {
            settings: text(data.get(SETTINGS)?)?,
            scopes: data
                .get(SCOPES)?
                .as_array()?
                .iter()
                .map(text)
                .collect::<Option<_>>()?,
            refresh_ends_at: time(REFRESH_ENDS_AT)?,
            ends_at: time(ENDS_AT)??,
            account: match data.get(ACCOUNT) {
                None => None,
                Some(account) => Some(text(account)?),
            },
        })
    }

    /// The credential to store: `token` with this beside it. Scopes that are too long together
    /// are left out from the end, so that the token is not lost for them.
    ///
    /// # Errors
    ///
    /// Those of [`ConnectionCredential::new`].
    pub(crate) fn with_token(
        &self,
        kind: CredentialKind,
        token: Zeroizing<String>,
    ) -> Result<ConnectionCredential, AuditError> {
        let mut data = Map::new();
        data.insert(SETTINGS.into(), self.settings.clone().into());
        let mut room = MAX_SCOPES;
        let fits = |scope: &&String| {
            let text = serde_json::to_string(scope).map_or(usize::MAX, |t| t.len());
            let left = room.checked_sub(text.saturating_add(1));
            room = left.unwrap_or(0);
            left.is_some()
        };
        let scopes: Vec<Value> = self
            .scopes
            .iter()
            .take_while(fits)
            .map(|s| Value::from(s.as_str()))
            .collect();
        data.insert(SCOPES.into(), scopes.into());
        let ends_at = self.ends_at.unix_timestamp();
        data.insert(ENDS_AT.into(), ends_at.into());
        if let Some(at) = self.refresh_ends_at {
            data.insert(REFRESH_ENDS_AT.into(), at.unix_timestamp().into());
        }
        if let Some(account) = &self.account {
            data.insert(ACCOUNT.into(), account.as_str().into());
        }
        ConnectionCredential::new(kind, token, data)
    }
}

/// When a connection ends that was made at `signed_in`: so many days after it as the file says,
/// else at the time that is `stored` with its token, else after the default. The one place that
/// says it, for each use and for the daily look.
pub(crate) fn ends_at(
    signed_in: OffsetDateTime,
    max_days: Option<u32>,
    stored: Option<OffsetDateTime>,
) -> OffsetDateTime {
    let after = |days: u32| signed_in.saturating_add(Duration::days(i64::from(days)));
    match (max_days, stored) {
        (Some(days), _) => after(days),
        (None, Some(stored)) => stored,
        (None, None) => after(DEFAULT_MAX_CONNECTION_DAYS),
    }
}

#[cfg(test)]
#[path = "kept_tests.rs"]
mod kept_tests;
