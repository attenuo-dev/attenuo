//! `[[audit.export]]`: one table per sink, and the checks of what the file says.
//!
//! The section holds no secret: a token or an HMAC key is named by an environment variable
//! (`*_env`, the variable's name) or a file (`*_path`), and read once at start by
//! [`super::Prepared::from_config`]. A key that would hold the secret itself does not exist,
//! so writing one refuses to start (`deny_unknown_fields`).

use std::path::PathBuf;

use attenuo_core::RecordKind;
use serde::{Deserialize, Serialize};

/// Most sinks one server runs.
pub const MAX_SINKS: usize = 16;
/// Longest sink name.
pub const MAX_NAME: usize = 64;

/// Bounds of the numeric keys, `(least, most)`.
pub const BATCH_RECORDS: (usize, usize) = (1, 10_000);
/// See [`BATCH_RECORDS`].
pub const BATCH_BYTES: (usize, usize) = (4096, 8 * 1024 * 1024);
/// See [`BATCH_RECORDS`].
pub const POLL_INTERVAL_MS: (u64, u64) = (10, 60_000);
/// See [`BATCH_RECORDS`].
pub const TIMEOUT_SECONDS: (u64, u64) = (1, 300);
/// See [`BATCH_RECORDS`].
pub const INITIAL_BACKOFF_MS: (u64, u64) = (1, 600_000);
/// See [`BATCH_RECORDS`].
pub const MAX_BACKOFF_SECONDS: (u64, u64) = (1, 3600);
/// See [`BATCH_RECORDS`].
pub const DEGRADED_LAG_SECONDS: (u64, u64) = (1, 30 * 86_400);

/// What a sink sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportFormat {
    /// `POST` of JSON lines, one per record, optionally signed with HMAC-SHA256.
    Webhook,
    /// Splunk HTTP Event Collector events, `Authorization: Splunk <token>`.
    SplunkHec,
}

impl ExportFormat {
    /// The value as the file writes it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Webhook => "webhook",
            Self::SplunkHec => "splunk_hec",
        }
    }
}

/// Where a new sink starts (`start`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartAt {
    /// At the first record the log still holds.
    #[default]
    Beginning,
    /// After the head at the first start that configures the sink.
    Now,
}

/// What a sink sends of a record that is stored sealed under a customer-held key (`content`,
/// ADR-0040 section 7). A record in the clear is sent the same way whatever it says.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportContent {
    /// The record, opened. The receiver's copy is in the clear. One that cannot be opened goes
    /// out as its envelope, or with `omit_arguments` as the envelope's clear header alone.
    #[default]
    Opened,
    /// The envelope as it is stored. The sink asks for no key.
    Sealed,
    /// The envelope, and the opened record beside it.
    Both,
}

impl ExportContent {
    /// The value as the file writes it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Opened => "opened",
            Self::Sealed => "sealed",
            Self::Both => "both",
        }
    }

    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// One `[[audit.export]]` table.
///
/// `token_env` and `hmac_secret_env` should hold a variable's name, but an operator may write
/// the secret there by mistake, so neither is ever shown: `Debug` prints `[redacted]` and
/// serialization writes `sha256:<hex>` of it, as for `[upstreams.credential] secret_env`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportSinkConfig {
    /// Letters, digits, `-` and `_`, at most [`MAX_NAME`]; unique. The key of the sink's
    /// cursor: a new name starts a new cursor.
    pub name: String,
    /// `"webhook"` or `"splunk_hec"`.
    pub format: ExportFormat,
    /// Where batches are `POST`ed: `https://`, or `http://` to a literal loopback address.
    /// Serialized without its query (which may hold a credential) and user info.
    #[serde(serialize_with = "serialize_url")]
    pub url: String,
    /// The environment variable holding the token: `Authorization: Bearer` for a webhook,
    /// `Authorization: Splunk` for Splunk HEC (required there).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_digest"
    )]
    pub token_env: Option<String>,
    /// The file holding the token (a secret file: not open to group or others).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_path: Option<PathBuf>,
    /// webhook: the environment variable holding the HMAC-SHA256 key, at least 32 bytes.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_digest"
    )]
    pub hmac_secret_env: Option<String>,
    /// webhook: the file holding the HMAC-SHA256 key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hmac_secret_path: Option<PathBuf>,
    /// PEM file of CA certificates trusted for this sink, beside the built-in web PKI roots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_pem_path: Option<PathBuf>,
    /// PEM file of the client certificate (and its chain) this sink presents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_cert_pem_path: Option<PathBuf>,
    /// PEM file of its private key (a secret file).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_key_pem_path: Option<PathBuf>,
    /// Only records of these kinds. Unset: every kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kinds: Option<Vec<RecordKind>>,
    /// Remove, whole, every member that holds or is computed from a call's arguments
    /// (`arguments_digest`, `approval.call_hash`, `budget`, `usage`, `labels.untrusted_args`,
    /// `labels.untrusted_args_left_out`); see [`super::wire::omit_arguments`].
    #[serde(default)]
    pub omit_arguments: bool,
    /// What is sent of a record stored sealed under a customer-held key. Without effect while
    /// nothing is sealed. Not serialized at its default, so the section digests of a config
    /// without it, and the key a tenant's running sinks are compared by, are as before.
    #[serde(default, skip_serializing_if = "ExportContent::is_default")]
    pub content: ExportContent,
    /// Where a new sink's cursor starts.
    #[serde(default)]
    pub start: StartAt,
    /// How far the log may run ahead of the sink before a prune may drop records it has not
    /// delivered. Unset: never; a prune waits for the sink.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_lag_records: Option<u64>,
    /// Most records in one batch.
    #[serde(default = "default_batch_records")]
    pub max_batch_records: usize,
    /// Most bytes in one batch body (one record larger than this goes alone).
    #[serde(default = "default_batch_bytes")]
    pub max_batch_bytes: usize,
    /// How often the sink looks for new records, in milliseconds.
    #[serde(default = "default_poll_interval_ms")]
    pub poll_interval_ms: u64,
    /// Per-request timeout, in seconds.
    #[serde(default = "default_timeout_seconds")]
    pub timeout_seconds: u64,
    /// First retry delay in milliseconds; doubles per attempt, with jitter.
    #[serde(default = "default_initial_backoff_ms")]
    pub initial_backoff_ms: u64,
    /// Longest retry delay in seconds.
    #[serde(default = "default_max_backoff_seconds")]
    pub max_backoff_seconds: u64,
    /// The sink is reported degraded once its oldest undelivered record is older than this,
    /// in seconds (and also after [`super::DEGRADED_AFTER_FAILURES`] failures in a row).
    #[serde(default = "default_degraded_lag_seconds")]
    pub degraded_lag_seconds: u64,
    /// splunk_hec: the event's `index`. Unset: the token's default index.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub splunk_index: Option<String>,
    /// splunk_hec: the event's `source`. Default `attenuo`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub splunk_source: Option<String>,
    /// splunk_hec: the event's `sourcetype`. Default `attenuo:audit`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub splunk_sourcetype: Option<String>,
    /// splunk_hec: the event's `host`. Unset: left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub splunk_host: Option<String>,
}

fn default_batch_records() -> usize {
    500
}
fn default_batch_bytes() -> usize {
    512 * 1024
}
fn default_poll_interval_ms() -> u64 {
    1000
}
fn default_timeout_seconds() -> u64 {
    10
}
fn default_initial_backoff_ms() -> u64 {
    500
}
fn default_max_backoff_seconds() -> u64 {
    60
}
fn default_degraded_lag_seconds() -> u64 {
    300
}

/// Serializes `url` as [`redacted_url`] gives it.
fn serialize_url<S: serde::Serializer>(url: &str, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&redacted_url(url))
}

/// The URL's scheme, host and port only: a path, a query or a fragment becomes `/[redacted]`,
/// and user info is dropped, since some collectors take a token in the path (a webhook URL
/// with a secret path) or the query. The sink's `name` tells two sinks apart.
pub fn redacted_url(url: &str) -> String {
    let Ok(u) = reqwest::Url::parse(url) else {
        return "(not a URL)".into();
    };
    let host = u.host_str().unwrap_or("");
    let port = u.port().map(|p| format!(":{p}")).unwrap_or_default();
    let rest = if u.path() == "/" && u.query().is_none() && u.fragment().is_none() {
        "/"
    } else {
        "/[redacted]"
    };
    format!("{}://{host}{port}{rest}", u.scheme())
}

/// `sha256:<hex>` of a variable's name, as `[upstreams.credential] secret_env` serializes.
fn serialize_digest<S: serde::Serializer>(
    name: &Option<String>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    use sha2::Digest as _;
    match name {
        Some(n) => serializer.serialize_some(&format!(
            "sha256:{}",
            hex::encode(sha2::Sha256::digest(n.as_bytes()))
        )),
        None => serializer.serialize_none(),
    }
}

impl std::fmt::Debug for ExportSinkConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redacted = |v: &Option<String>| v.as_ref().map(|_| "[redacted]");
        f.debug_struct("ExportSinkConfig")
            .field("name", &self.name)
            .field("format", &self.format)
            .field("url_host", &url_host(&self.url))
            .field("token_env", &redacted(&self.token_env))
            .field("token_path", &self.token_path)
            .field("hmac_secret_env", &redacted(&self.hmac_secret_env))
            .field("hmac_secret_path", &self.hmac_secret_path)
            .field("ca_pem_path", &self.ca_pem_path)
            .field("client_cert_pem_path", &self.client_cert_pem_path)
            .field("client_key_pem_path", &self.client_key_pem_path)
            .field("kinds", &self.kinds)
            .field("omit_arguments", &self.omit_arguments)
            .field("content", &self.content)
            .field("start", &self.start)
            .field("max_lag_records", &self.max_lag_records)
            .finish_non_exhaustive()
    }
}

/// The host of `url`, the only part of it a log line or a status shows: a path or a query
/// may hold a credential.
pub fn url_host(url: &str) -> String {
    reqwest::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_else(|| "(not a URL)".to_owned())
}

impl ExportSinkConfig {
    /// A sink of `format` named `name` posting to `url`, every other key at its default.
    pub fn new(name: impl Into<String>, format: ExportFormat, url: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            format,
            url: url.into(),
            token_env: None,
            token_path: None,
            hmac_secret_env: None,
            hmac_secret_path: None,
            ca_pem_path: None,
            client_cert_pem_path: None,
            client_key_pem_path: None,
            kinds: None,
            omit_arguments: false,
            content: ExportContent::default(),
            start: StartAt::default(),
            max_lag_records: None,
            max_batch_records: default_batch_records(),
            max_batch_bytes: default_batch_bytes(),
            poll_interval_ms: default_poll_interval_ms(),
            timeout_seconds: default_timeout_seconds(),
            initial_backoff_ms: default_initial_backoff_ms(),
            max_backoff_seconds: default_max_backoff_seconds(),
            degraded_lag_seconds: default_degraded_lag_seconds(),
            splunk_index: None,
            splunk_source: None,
            splunk_sourcetype: None,
            splunk_host: None,
        }
    }

    /// How log lines and errors name the sink.
    pub fn at(&self) -> String {
        format!("[[audit.export]] `{}`", self.name)
    }
}

/// Is `name` a sink name: letters, digits, `-` and `_`, 1 to [`MAX_NAME`] characters.
pub fn name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Is `host` (as the URL parser prints it) a literal loopback address: `127.0.0.0/8` or
/// `[::1]`? A name, `localhost` included, is not: a resolver can map it anywhere.
pub fn literal_loopback(host: &str) -> bool {
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

/// Is `url` plain `http://` to a host that is not a literal loopback address
/// ([`literal_loopback`])? The rule of the export sinks and of `[audit.sink]`.
pub(crate) fn cleartext_off_loopback(url: &reqwest::Url) -> bool {
    url.scheme() == "http" && !literal_loopback(url.host_str().unwrap_or_default())
}

/// Check `url` for a sink: `https://` with a host, or `http://` to a literal loopback
/// address; no user info. The message never quotes the URL (its query may hold a
/// credential).
///
/// # Errors
///
/// The rule the URL breaks.
pub fn check_url(url: &str) -> Result<(), String> {
    let parsed = reqwest::Url::parse(url).map_err(|e| format!("url is not a URL ({e})"))?;
    let host = parsed.host_str().unwrap_or_default();
    if host.is_empty() {
        return Err("url has no host".into());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(
            "url carries user info (user:password@), which would be a credential in the \
             config file; remove it and use token_env or token_path"
                .into(),
        );
    }
    match parsed.scheme() {
        "https" => Ok(()),
        "http" if !cleartext_off_loopback(&parsed) => Ok(()),
        "http" => Err(
            "url is plain http:// to a host that is not a literal loopback address \
             (127.0.0.0/8 or [::1]; localhost is a name and does not count), so audit \
             records would cross the network in cleartext; use https://"
                .into(),
        ),
        other => Err(format!(
            "url has the scheme `{other}`; use https:// (or http:// to a literal loopback \
             address)"
        )),
    }
}

fn check_range<T: PartialOrd + std::fmt::Display>(
    at: &str,
    key: &str,
    v: T,
    (lo, hi): (T, T),
) -> anyhow::Result<()> {
    if v < lo || v > hi {
        anyhow::bail!("{at}: {key} must be between {lo} and {hi}");
    }
    Ok(())
}

/// The checks of every `[[audit.export]]` as the file states it. Secrets and files are read
/// later, by [`super::Prepared::from_config`].
///
/// # Errors
///
/// The first rule an entry breaks, naming the entry (by name, or by index for a bad name),
/// never a secret or the URL.
pub fn check(sinks: &[ExportSinkConfig]) -> anyhow::Result<()> {
    if sinks.len() > MAX_SINKS {
        anyhow::bail!("[[audit.export]]: at most {MAX_SINKS} sinks");
    }
    let mut names = std::collections::BTreeSet::new();
    for (i, s) in sinks.iter().enumerate() {
        if !name_ok(&s.name) {
            anyhow::bail!(
                "[[audit.export]] entry {i}: name must be 1 to {MAX_NAME} letters, digits, `-` \
                 or `_`"
            );
        }
        let at = s.at();
        if !names.insert(s.name.as_str()) {
            anyhow::bail!("{at}: the name is used by another [[audit.export]] entry");
        }
        check_url(&s.url).map_err(|e| anyhow::anyhow!("{at}: {e}"))?;
        source(&at, "token", s.token_env.as_deref(), s.token_path.as_ref())?;
        source(
            &at,
            "hmac_secret",
            s.hmac_secret_env.as_deref(),
            s.hmac_secret_path.as_ref(),
        )?;
        match s.format {
            ExportFormat::SplunkHec => {
                if s.token_env.is_none() && s.token_path.is_none() {
                    anyhow::bail!(
                        "{at}: format = \"splunk_hec\" needs the HEC token: set token_env (an \
                         environment variable) or token_path (a file)"
                    );
                }
                if s.hmac_secret_env.is_some() || s.hmac_secret_path.is_some() {
                    anyhow::bail!(
                        "{at}: hmac_secret_env and hmac_secret_path are for format = \
                         \"webhook\"; Splunk HEC checks its token"
                    );
                }
                for (key, v) in [
                    ("splunk_index", &s.splunk_index),
                    ("splunk_source", &s.splunk_source),
                    ("splunk_sourcetype", &s.splunk_sourcetype),
                    ("splunk_host", &s.splunk_host),
                ] {
                    if let Some(v) = v {
                        if v.is_empty() || v.len() > 256 || v.chars().any(char::is_control) {
                            anyhow::bail!(
                                "{at}: {key} must be 1 to 256 characters, without control \
                                 characters"
                            );
                        }
                    }
                }
            }
            ExportFormat::Webhook => {
                for (key, v) in [
                    ("splunk_index", &s.splunk_index),
                    ("splunk_source", &s.splunk_source),
                    ("splunk_sourcetype", &s.splunk_sourcetype),
                    ("splunk_host", &s.splunk_host),
                ] {
                    if v.is_some() {
                        anyhow::bail!("{at}: {key} is for format = \"splunk_hec\"");
                    }
                }
            }
        }
        if s.client_cert_pem_path.is_some() != s.client_key_pem_path.is_some() {
            anyhow::bail!(
                "{at}: set client_cert_pem_path and client_key_pem_path together, or neither"
            );
        }
        if s.kinds.as_ref().is_some_and(Vec::is_empty) {
            anyhow::bail!(
                "{at}: kinds is empty, so nothing would be sent; leave it out to send every \
                 kind"
            );
        }
        check_range(&at, "max_batch_records", s.max_batch_records, BATCH_RECORDS)?;
        check_range(&at, "max_batch_bytes", s.max_batch_bytes, BATCH_BYTES)?;
        check_range(
            &at,
            "poll_interval_ms",
            s.poll_interval_ms,
            POLL_INTERVAL_MS,
        )?;
        check_range(&at, "timeout_seconds", s.timeout_seconds, TIMEOUT_SECONDS)?;
        check_range(
            &at,
            "initial_backoff_ms",
            s.initial_backoff_ms,
            INITIAL_BACKOFF_MS,
        )?;
        check_range(
            &at,
            "max_backoff_seconds",
            s.max_backoff_seconds,
            MAX_BACKOFF_SECONDS,
        )?;
        check_range(
            &at,
            "degraded_lag_seconds",
            s.degraded_lag_seconds,
            DEGRADED_LAG_SECONDS,
        )?;
        if s.max_lag_records.is_some_and(|l| i64::try_from(l).is_err()) {
            anyhow::bail!("{at}: max_lag_records is too large");
        }
    }
    Ok(())
}

/// At most one source for one secret, and a source that names something.
fn source(at: &str, what: &str, env: Option<&str>, path: Option<&PathBuf>) -> anyhow::Result<()> {
    match (env, path) {
        (Some(_), Some(_)) => {
            anyhow::bail!("{at}: set one of {what}_env and {what}_path, not both")
        }
        (Some(""), None) => {
            anyhow::bail!("{at}: {what}_env must name an environment variable")
        }
        // Not quoted: a value that fails the check may be the secret itself.
        (Some(e), None) if !crate::upstream_credentials::env_name_ok(e) => anyhow::bail!(
            "{at}: {what}_env holds the NAME of an environment variable (letters, digits and \
             `_`, not starting with a digit), and this value is not one; if it is the secret \
             itself, move it into a variable or a file and treat it as exposed"
        ),
        (None, Some(p)) if p.as_os_str().is_empty() => {
            anyhow::bail!("{at}: {what}_path must name a file")
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The serialized URL keeps scheme, host and port only: never the path, the query, the
    /// fragment or user info.
    #[test]
    fn the_serialized_url_has_only_its_host() {
        let hidden = format!("q{}", "7".repeat(20));
        let s = ExportSinkConfig::new(
            "siem",
            ExportFormat::Webhook,
            format!("https://u:{hidden}@siem.example:8443/in/{hidden}?sig={hidden}#{hidden}"),
        );
        let text = serde_json::to_string(&s).unwrap();
        assert!(!text.contains(&hidden), "{text}");
        assert!(
            text.contains("\"https://siem.example:8443/[redacted]\""),
            "{text}"
        );
        assert!(!format!("{s:?}").contains(&hidden));
        assert_eq!(
            redacted_url(&format!("https://siem.example/hooks/{hidden}")),
            "https://siem.example/[redacted]"
        );
        assert_eq!(
            redacted_url("https://siem.example/"),
            "https://siem.example/"
        );
        assert_eq!(
            redacted_url("http://[::1]:9000/x"),
            "http://[::1]:9000/[redacted]"
        );
    }

    #[test]
    fn https_or_literal_loopback_only_and_no_user_info() {
        for ok in [
            "https://splunk.example:8088/services/collector/event",
            "https://10.0.0.5/hook",
            "http://127.0.0.1:9000/hook",
            "http://127.9.9.9/hook",
            "http://[::1]:9000/hook",
        ] {
            assert_eq!(check_url(ok), Ok(()), "{ok}");
        }
        for (bad, why) in [
            ("http://siem.example/hook", "cleartext"),
            ("http://localhost:9000/hook", "cleartext"),
            ("http://10.0.0.5/hook", "cleartext"),
            ("http://[::2]/hook", "cleartext"),
            ("ftp://siem.example/", "scheme"),
            ("file:///tmp/x", "host"),
            ("https://user:pw@siem.example/hook", "user info"),
            ("https://user@siem.example/hook", "user info"),
            ("not a url", "not a URL"),
        ] {
            let e = check_url(bad).unwrap_err();
            assert!(e.contains(why), "{bad}: {e}");
            assert!(!e.contains("siem.example"), "{bad}: {e}");
            assert!(!e.contains("pw"), "{bad}: {e}");
        }
    }

    #[test]
    fn names_and_the_secret_sources_are_checked_without_echoing_them() {
        let url = "https://siem.example/hook";
        let ok = ExportSinkConfig::new("siem-1", ExportFormat::Webhook, url);
        check(std::slice::from_ref(&ok)).unwrap();
        for bad in ["", "has space", "dot.ted", &"n".repeat(MAX_NAME + 1)] {
            let mut s = ok.clone();
            s.name = bad.to_owned();
            assert!(format!("{:#}", check(&[s]).unwrap_err()).contains("name must be"));
        }
        let e = format!("{:#}", check(&[ok.clone(), ok.clone()]).unwrap_err());
        assert!(e.contains("used by another"), "{e}");

        // A token written where the variable's name goes is not printed.
        let looks_like_a_token = format!("{}-{}", "hec", "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0");
        let mut s = ok.clone();
        s.token_env = Some(looks_like_a_token.clone());
        let e = format!("{:#}", check(&[s.clone()]).unwrap_err());
        assert!(e.contains("NAME of an environment variable"), "{e}");
        assert!(!e.contains(&looks_like_a_token), "{e}");
        assert!(!format!("{s:?}").contains(&looks_like_a_token));
        assert!(!serde_json::to_string(&s)
            .unwrap()
            .contains(&looks_like_a_token));

        let mut s = ok.clone();
        s.token_env = Some("A".into());
        s.token_path = Some("/x".into());
        assert!(format!("{:#}", check(&[s]).unwrap_err()).contains("not both"));

        let splunk = ExportSinkConfig::new("s", ExportFormat::SplunkHec, url);
        assert!(
            format!("{:#}", check(std::slice::from_ref(&splunk)).unwrap_err())
                .contains("HEC token")
        );
        let mut s = splunk.clone();
        s.token_env = Some("HEC_TOKEN".into());
        check(std::slice::from_ref(&s)).unwrap();
        s.hmac_secret_env = Some("K".into());
        assert!(format!("{:#}", check(&[s]).unwrap_err()).contains("for format"));
        let mut w = ok.clone();
        w.splunk_index = Some("main".into());
        assert!(format!("{:#}", check(&[w]).unwrap_err()).contains("splunk_hec"));
        let mut c = ok.clone();
        c.client_cert_pem_path = Some("/c.pem".into());
        assert!(format!("{:#}", check(&[c]).unwrap_err()).contains("together"));
        let mut k = ok.clone();
        k.kinds = Some(Vec::new());
        assert!(format!("{:#}", check(&[k]).unwrap_err()).contains("kinds is empty"));
        let mut b = ok;
        b.max_batch_bytes = 10;
        assert!(format!("{:#}", check(&[b]).unwrap_err()).contains("max_batch_bytes"));
    }

    /// `content` takes its three values and no other. A sink that leaves it out, or writes the
    /// default, serializes as it did before the key existed; another value shows.
    #[test]
    fn content_is_opened_unless_the_file_says_otherwise() {
        let parse = |line: &str| {
            toml::from_str::<ExportSinkConfig>(&format!(
                "name = \"s\"\nformat = \"webhook\"\nurl = \"https://siem.example/\"\n{line}"
            ))
        };
        let without = parse("").unwrap();
        assert_eq!(without.content, ExportContent::Opened);
        let text = serde_json::to_string(&without).unwrap();
        assert!(!text.contains("content"), "{text}");
        for (value, want) in [
            ("opened", ExportContent::Opened),
            ("sealed", ExportContent::Sealed),
            ("both", ExportContent::Both),
        ] {
            let sink = parse(&format!("content = \"{value}\"")).unwrap();
            assert_eq!(sink.content, want);
            assert_eq!(want.as_str(), value);
            check(std::slice::from_ref(&sink)).unwrap();
            let same = serde_json::to_string(&sink).unwrap() == text;
            assert_eq!(same, value == "opened", "{value}");
            assert!(format!("{sink:?}").contains(&format!("content: {want:?}")));
        }
        for bad in ["clear", "Opened", ""] {
            let e = parse(&format!("content = \"{bad}\"")).unwrap_err();
            assert!(e.to_string().contains("unknown variant"), "{e}");
        }
    }

    #[test]
    fn an_inline_secret_key_refuses_to_parse() {
        let toml = r#"
            name = "s"
            format = "webhook"
            url = "https://siem.example/hook"
            token = "inline"
        "#;
        let e = toml::from_str::<ExportSinkConfig>(toml)
            .unwrap_err()
            .to_string();
        assert!(e.contains("unknown field `token`"), "{e}");
    }
}
