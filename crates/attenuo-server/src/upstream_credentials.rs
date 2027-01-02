//! `[upstreams.credential]` (ADR-0030): the checks of the configuration and the one read of
//! each secret, at start.
//!
//! [`Config::check_upstream_credentials`] checks what the file says: one source, a header
//! only for `kind = "header"` and one the proxy may set, and an upstream URL the secret may
//! travel to (`https://`, or `http://` to a loopback host, or `http://` elsewhere only with
//! `allow_insecure_http`). [`resolve`] then reads each secret from its environment variable or
//! file and hands the proxy an [`UpstreamCredential`] per upstream. A secret that is missing,
//! empty, too long or not printable ASCII stops the server; so does a file that is open to
//! others (the rule of the TLS private key file, `tls.rs`). No message holds the secret.
//!
//! The secret is read once: no reload route reads `[[upstreams]]`, so a new secret, a new
//! file or a changed file takes a restart.

use std::ffi::OsString;

use anyhow::Context as _;
use attenuo_proxy::credential::{credential_header, MAX_SECRET_BYTES};
use attenuo_proxy::{CredentialConfig, CredentialKind, UpstreamCredential, UpstreamCredentials};
use zeroize::Zeroizing;

use crate::config::{check_connection_keys, check_exchange_keys, url_host_is_loopback, Config};

impl Config {
    /// Check every `[upstreams.credential]` as the file states it (the secrets are read by
    /// [`resolve`]).
    ///
    /// # Errors
    ///
    /// When an entry has neither or both of `secret_env` and `secret_path`, an empty
    /// `secret_env` or `secret_path`; `header` with `kind = "bearer"` or none with
    /// `kind = "header"`; a header name that is not valid or that the proxy or HTTP sets; an
    /// upstream `url` that is not an `http(s)://` URL with a host, carries user info, or is
    /// plain `http://` to a host that is not loopback without `allow_insecure_http`; or
    /// `allow_insecure_http` with an `https://` or loopback URL. For `kind = "user_exchange"`
    /// (ADR-0046) the keys differ: any of the above is refused, one of `audience`, `resource`
    /// and `scope` is needed, and those three and `broker` are refused with every other kind.
    /// The broker itself is checked by [`Config::check_token_brokers`]. For `kind =
    /// "user_connection"` (ADR-0046 section 8) `provider` is needed and every other key is
    /// refused. The message names the upstream, never a secret.
    pub fn check_upstream_credentials(&self) -> anyhow::Result<()> {
        self.check_upstream_credentials_of(false)
    }

    /// [`check_upstream_credentials`](Self::check_upstream_credentials), which logs nothing
    /// when `quiet`: the caller then logs the warnings itself where it needs them
    /// ([`Config::log_upstream_warnings`]).
    pub(crate) fn check_upstream_credentials_of(&self, quiet: bool) -> anyhow::Result<()> {
        for u in &self.upstreams {
            if let Some(c) = &u.credential {
                check_one(&u.name, &u.url, c)?;
                if !quiet {
                    warn_of_cleartext(None, &u.name, c);
                }
            }
        }
        Ok(())
    }

    /// Log the warnings of the `[[upstreams]]` of the tenant `tenant`, whose sections are in
    /// place, that a quiet check did not log.
    pub(crate) fn log_upstream_warnings(&self, tenant: &str) {
        for u in &self.upstreams {
            if let Some(c) = &u.credential {
                warn_of_cleartext(Some(tenant), &u.name, c);
            }
        }
    }
}

/// Warn of a credential that [`check_one`] accepted for a plain `http://` upstream off
/// loopback: it accepts `allow_insecure_http` for no other.
fn warn_of_cleartext(tenant: Option<&str>, name: &str, c: &CredentialConfig) {
    if c.allow_insecure_http {
        tracing::warn!(
            tenant,
            upstream = ?name,
            "[upstreams.credential] allow_insecure_http = true: the upstream credential is \
             sent over plain http:// off loopback, in cleartext"
        );
    }
}

fn check_one(name: &str, url: &str, c: &CredentialConfig) -> anyhow::Result<()> {
    let at = format!("[[upstreams]] `{name}` credential");
    check_exchange_keys(&at, url, c)?;
    check_connection_keys(&at, url, c)?;
    if c.kind.is_per_user() {
        return Ok(());
    }
    match (&c.secret_env, &c.secret_path) {
        (None, None) => anyhow::bail!(
            "{at}: set secret_env (an environment variable) or secret_path (a file) to say \
             where the secret is; a secret cannot be written in the config file"
        ),
        (Some(_), Some(_)) => {
            anyhow::bail!("{at}: set one of secret_env and secret_path, not both")
        }
        (Some(env), None) if env.is_empty() => {
            anyhow::bail!("{at}: secret_env must name an environment variable")
        }
        // Not quoted: a value that fails the check may be the secret itself, written there.
        (Some(env), None) if !env_name_ok(env) => anyhow::bail!(
            "{at}: secret_env holds the NAME of an environment variable (letters, digits and \
             `_`, not starting with a digit, at most {MAX_ENV_NAME} characters), and this \
             value is not one; if it is the secret itself, move it into a variable or a file \
             and treat it as exposed"
        ),
        (None, Some(path)) if path.as_os_str().is_empty() => {
            anyhow::bail!("{at}: secret_path must name a file")
        }
        _ => {}
    }
    match (c.kind, &c.header) {
        (CredentialKind::Bearer, Some(_)) => anyhow::bail!(
            "{at}: kind = \"bearer\" always uses Authorization; remove header, or use \
             kind = \"header\""
        ),
        (CredentialKind::Header, None) => {
            anyhow::bail!("{at}: kind = \"header\" needs header, the header name")
        }
        (CredentialKind::Header, Some(h)) => {
            credential_header(h).map_err(|e| anyhow::anyhow!("{at}: header: {e}"))?;
        }
        (CredentialKind::Bearer, None)
        | (CredentialKind::UserExchange | CredentialKind::UserConnection, _) => {}
    }
    let parsed = reqwest::Url::parse(url)
        .map_err(|e| anyhow::anyhow!("{at}: the upstream url is not a URL: {e}"))?;
    if !matches!(parsed.scheme(), "https" | "http") || parsed.host_str().is_none_or(str::is_empty) {
        anyhow::bail!("{at}: the upstream url must be an https:// or http:// URL with a host");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        anyhow::bail!(
            "{at}: the upstream url carries user info, a second credential; remove it from the \
             URL"
        );
    }
    let http = parsed.scheme() == "http";
    let loopback = url_host_is_loopback(url);
    if c.allow_insecure_http && !(http && !loopback) {
        anyhow::bail!(
            "{at}: allow_insecure_http is only for a plain http:// upstream whose host is not \
             loopback; remove it"
        );
    }
    if http && !loopback && !c.allow_insecure_http {
        anyhow::bail!(
            "{at}: the upstream url is plain http:// on a host that is not loopback, so the \
             secret would cross the network in cleartext. Use an https:// URL, or set \
             allow_insecure_http = true in [upstreams.credential] if this network is one \
             you trust"
        );
    }
    Ok(())
}

/// The longest `secret_env` name accepted.
const MAX_ENV_NAME: usize = 64;

/// Is `name` an environment variable name `secret_env` accepts: `[A-Za-z_][A-Za-z0-9_]*`, at
/// most [`MAX_ENV_NAME`] characters? This catches some secrets written in place of the name
/// (one with `-` or `.`, or a long one), not all: a classic `ghp_` token, an `sk_live_` key
/// or 32 hex digits starting with a letter pass. So no message, log line, `Debug` or
/// serialization prints the value of `secret_env`, whether it passes or not.
pub(crate) fn env_name_ok(name: &str) -> bool {
    let mut bytes = name.bytes();
    name.len() <= MAX_ENV_NAME
        && bytes
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Read the shared secret of every `[upstreams.credential]` of `config`, with `env` as the
/// environment ([`std::env::var_os`] at start). Call after
/// [`Config::check_upstream_credentials`].
///
/// # Errors
///
/// When the variable is unset, empty or not UTF-8; when the file cannot be read, is not a
/// regular file, is larger than the limit, is open to others or to its group (Unix), or is
/// not UTF-8; or when the secret is empty, longer than [`MAX_SECRET_BYTES`] or holds a byte
/// that is not printable ASCII (one trailing newline is dropped first). The message names the
/// upstream and the file, or says that the variable is the one `secret_env` names; never the
/// secret, and never the value of `secret_env`.
pub fn resolve(
    config: &Config,
    env: impl Fn(&str) -> Option<OsString>,
) -> anyhow::Result<UpstreamCredentials> {
    let mut out = UpstreamCredentials::new();
    for u in &config.upstreams {
        // A user's own credential has no secret here: a source gives it
        // ([`crate::user_exchange`]), and the proxy never mounts such an upstream without one.
        let shared = |c: &&CredentialConfig| !c.kind.is_per_user();
        let Some(c) = u.credential.as_ref().filter(shared) else {
            continue;
        };
        let at = format!("[[upstreams]] `{}` credential", u.name);
        let (source, secret) = read_secret(
            &at,
            "secret",
            c.secret_env.as_deref(),
            c.secret_path.as_deref(),
            &env,
        )?;
        let trimmed = strip_one_newline(&secret);
        let credential = UpstreamCredential::new(c.kind, c.header.as_deref(), trimmed, &u.url)
            .with_context(|| format!("{at}: {source}"))?;
        out.insert(u.name.clone(), credential);
    }
    Ok(out)
}

/// Read one secret from the environment variable named `var` (through `env`) or from the
/// secret file `path`, as every `*_env` / `*_path` pair of the configuration is read: the
/// variable's name is checked and never printed, and the file must be a regular file of at
/// most [`MAX_SECRET_BYTES`] (plus a line end), not open to group or others (the rule of the
/// TLS private key file), and UTF-8. `what` is the keys' stem (`secret`, `token`, ...).
/// Returns how the source is named in messages, and the text as read (trailing newline
/// kept). No message holds the secret.
///
/// # Errors
///
/// No source, an unset or non-UTF-8 variable, or a file that cannot be used.
pub(crate) fn read_secret(
    at: &str,
    what: &str,
    var: Option<&str>,
    path: Option<&std::path::Path>,
    env: &impl Fn(&str) -> Option<OsString>,
) -> anyhow::Result<(String, Zeroizing<String>)> {
    match (var, path) {
        (Some(var), _) => {
            if !env_name_ok(var) {
                anyhow::bail!("{at}: {what}_env is not an environment variable name");
            }
            // The name is never printed: it may be the secret itself.
            let source = format!("the variable named by {what}_env");
            let value = env(var).ok_or_else(|| anyhow::anyhow!("{at}: {source} is not set"))?;
            let value = value
                .into_string()
                .map_err(|_| anyhow::anyhow!("{at}: {source} is not UTF-8 text"))?;
            Ok((source, Zeroizing::new(value)))
        }
        (None, Some(path)) => {
            let source = format!("{what}_path {}", path.display());
            // Room for the limit and a trailing CRLF; more is refused unread.
            let max = u64::try_from(MAX_SECRET_BYTES + 2).unwrap_or(u64::MAX);
            let bytes = Zeroizing::new(
                crate::tls::read_file(path, max, true)
                    .map_err(|why| anyhow::anyhow!("{at}: {source}: {why}"))?,
            );
            // Borrowed, so a refusal holds no copy of the bytes.
            let text = std::str::from_utf8(&bytes)
                .map_err(|_| anyhow::anyhow!("{at}: {source}: the file is not UTF-8 text"))?;
            Ok((source, Zeroizing::new(text.to_owned())))
        }
        (None, None) => anyhow::bail!("{at}: no {what}_env or {what}_path"),
    }
}

/// `text` without one trailing `\n` or `\r\n`, as `echo` and most editors leave in a file.
pub(crate) fn strip_one_newline(text: &str) -> &str {
    text.strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use attenuo_proxy::UpstreamConfig;

    const SECRET: &str = "upstream-S3CRET-value-42";

    fn config_with(url: &str, credential: CredentialConfig) -> Config {
        Config {
            upstreams: vec![UpstreamConfig::new("github", url).with_credential(credential)],
            ..Config::default()
        }
    }

    fn bearer_env(var: &str) -> CredentialConfig {
        CredentialConfig::new(CredentialKind::Bearer).with_secret_env(var)
    }

    fn no_env(_: &str) -> Option<OsString> {
        None
    }

    fn check_err(url: &str, c: CredentialConfig) -> String {
        format!(
            "{:#}",
            config_with(url, c)
                .check_upstream_credentials()
                .unwrap_err()
        )
    }

    #[test]
    fn the_file_states_one_source_and_a_header_only_for_header() {
        let url = "https://mcp.example/mcp";
        let none = CredentialConfig::new(CredentialKind::Bearer);
        assert!(check_err(url, none).contains("set secret_env"));
        let both = bearer_env("A").with_secret_path("/x");
        assert!(check_err(url, both).contains("not both"));
        assert!(check_err(url, bearer_env("")).contains("must name an environment variable"));
        let empty_path = CredentialConfig::new(CredentialKind::Bearer).with_secret_path("");
        assert!(check_err(url, empty_path).contains("must name a file"));
        let bearer_header = bearer_env("A").with_header("x-api-key");
        assert!(check_err(url, bearer_header).contains("always uses Authorization"));
        let header_none = CredentialConfig::new(CredentialKind::Header).with_secret_env("A");
        assert!(check_err(url, header_none).contains("needs header"));
        for reserved in [
            "Host",
            "content-type",
            "x-attenuo-decision-id",
            "mcp-session-id",
        ] {
            let c = CredentialConfig::new(CredentialKind::Header)
                .with_secret_env("A")
                .with_header(reserved);
            assert!(
                check_err(url, c).contains("cannot carry a credential"),
                "{reserved}"
            );
        }
        let ok = CredentialConfig::new(CredentialKind::Header)
            .with_secret_env("A")
            .with_header("X-Api-Key");
        config_with(url, ok).check_upstream_credentials().unwrap();
    }

    #[test]
    fn secret_env_must_be_a_variable_name_and_a_bad_one_is_not_echoed() {
        let url = "https://mcp.example/mcp";
        for good in [
            "A",
            "_X",
            "GITHUB_MCP_TOKEN",
            "a1_b2",
            &"V".repeat(MAX_ENV_NAME),
        ] {
            config_with(url, bearer_env(good))
                .check_upstream_credentials()
                .unwrap();
        }
        let long = "V".repeat(MAX_ENV_NAME + 1);
        for bad in [
            "ghp_real-token-value",
            "1ABC",
            "A B",
            "A=B",
            "caf\u{e9}",
            "sk-live-0123",
            long.as_str(),
        ] {
            let err = check_err(url, bearer_env(bad));
            assert!(err.contains("NAME of an environment variable"), "{err}");
            assert!(!err.contains(bad), "{err}");
            let err = format!(
                "{:#}",
                resolve(&config_with(url, bearer_env(bad)), no_env).unwrap_err()
            );
            assert!(!err.contains(bad), "{err}");
        }
    }

    /// Token shapes that pass the name check are still never printed: not when the variable
    /// is unset, nor in `Debug` or the serialized config.
    #[test]
    fn a_token_shaped_secret_env_that_passes_is_never_printed() {
        let url = "https://mcp.example/mcp";
        let ghp = format!("ghp_{}", "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0eF2hJ5");
        assert_eq!(ghp.len(), 40);
        // Put together here so that no key-shaped literal sits in the source.
        let sk = format!("sk_{}_{}", "live", "notARealKeyOnlyTheShape0000");
        for value in [
            ghp.as_str(),
            sk.as_str(),
            "a3f9c2e1b7d4f8a6c5e3b2d1f0a9e8c7",
        ] {
            assert!(env_name_ok(value), "{value}");
            let cfg = config_with(url, bearer_env(value));
            cfg.check_upstream_credentials().unwrap();
            let err = format!("{:#}", resolve(&cfg, no_env).unwrap_err());
            assert!(err.contains("is not set"), "{err}");
            for text in [
                err,
                format!("{cfg:?}"),
                serde_json::to_string(&cfg).unwrap(),
                format!("{:?}", cfg.section_digests().unwrap()),
            ] {
                assert!(!text.contains(value), "{text}");
            }
        }
    }

    #[test]
    fn plain_http_is_for_loopback_unless_allowed() {
        for url in [
            "http://127.0.0.1:3001/mcp",
            "http://localhost:3001/mcp",
            "http://[::1]:3001/mcp",
            "https://mcp.example/mcp",
        ] {
            config_with(url, bearer_env("A"))
                .check_upstream_credentials()
                .unwrap();
        }
        for url in [
            "http://mcp.example/mcp",
            "http://10.0.0.5/mcp",
            "http://127.example/mcp",
        ] {
            let err = check_err(url, bearer_env("A"));
            assert!(
                err.contains("cleartext") && err.contains("allow_insecure_http"),
                "{err}"
            );
        }
        let mut open = bearer_env("A");
        open.allow_insecure_http = true;
        config_with("http://mcp.internal/mcp", open.clone())
            .check_upstream_credentials()
            .unwrap();
        for url in ["https://mcp.example/mcp", "http://127.0.0.1/mcp"] {
            assert!(check_err(url, open.clone()).contains("remove it"), "{url}");
        }
        for url in [
            "https://user:pw@mcp.example/mcp",
            "https://user@mcp.example/mcp",
        ] {
            assert!(
                check_err(url, bearer_env("A")).contains("user info"),
                "{url}"
            );
        }
        for url in ["ftp://mcp.example/", "not a url", "file:///tmp/x"] {
            assert!(check_err(url, bearer_env("A")).contains("url"), "{url}");
        }
    }

    #[test]
    fn an_env_secret_is_read_and_checked_without_being_echoed() {
        let url = "https://mcp.example/mcp";
        let cfg = config_with(url, bearer_env("UPSTREAM_TOKEN"));
        let got = resolve(&cfg, |v| {
            (v == "UPSTREAM_TOKEN").then(|| format!("{SECRET}\n").into())
        })
        .unwrap();
        let c = got.get("github").unwrap();
        assert_eq!(c.kind(), CredentialKind::Bearer);
        assert_eq!(c.url(), url);

        let err = format!("{:#}", resolve(&cfg, no_env).unwrap_err());
        assert!(
            err.contains("the variable named by secret_env is not set"),
            "{err}"
        );
        assert!(!err.contains("UPSTREAM_TOKEN"), "{err}");
        for (value, why) in [
            (String::new(), "empty"),
            ("\n".to_owned(), "empty"),
            ("x".repeat(MAX_SECRET_BYTES + 1), "longer than 4096"),
            (format!("{SECRET}\nsecond-line"), "not printable ASCII"),
            (format!("{SECRET} with space"), "space"),
            ("short-secret".to_owned(), "shorter than 16 bytes"),
        ] {
            let err = format!(
                "{:#}",
                resolve(&cfg, |_| Some(value.clone().into())).unwrap_err()
            );
            assert!(err.contains(why), "{why}: {err}");
            assert!(
                err.contains("`github`") && err.contains("secret_env"),
                "{err}"
            );
            assert!(
                !err.contains("UPSTREAM_TOKEN") && !err.contains("short-secret"),
                "{err}"
            );
            assert!(!err.contains(SECRET) && !err.contains("xxxx"), "{err}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_file_secret_is_read_and_must_not_be_open_to_others() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        let write = |text: &str, mode: u32| {
            std::fs::write(&path, text).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let url = "https://mcp.example/mcp";
        let cfg = config_with(
            url,
            CredentialConfig::new(CredentialKind::Header)
                .with_header("x-api-key")
                .with_secret_path(&path),
        );
        write(&format!("{SECRET}\r\n"), 0o600);
        let got = resolve(&cfg, no_env).unwrap();
        assert_eq!(got.get("github").unwrap().header().as_str(), "x-api-key");

        // The TLS key file's rule: nothing for others, no group write; group read only when
        // root owns the file (so 0640 is refused here unless the test runs as root).
        let root = rustix::process::geteuid().is_root();
        for mode in [0o644, 0o604, 0o660, 0o666, 0o640] {
            write(SECRET, mode);
            if mode == 0o640 && root {
                resolve(&cfg, no_env).unwrap();
                continue;
            }
            let err = format!("{:#}", resolve(&cfg, no_env).unwrap_err());
            assert!(
                err.contains("secret_path") && err.contains("chmod 600"),
                "{mode:o}: {err}"
            );
            assert!(!err.contains(SECRET), "{err}");
        }
        write("", 0o600);
        let err = format!("{:#}", resolve(&cfg, no_env).unwrap_err());
        assert!(err.contains("empty"), "{err}");
        write(&"k".repeat(MAX_SECRET_BYTES + 3), 0o600);
        let err = format!("{:#}", resolve(&cfg, no_env).unwrap_err());
        assert!(err.contains("larger than"), "{err}");
        assert!(!err.contains("kkkk"), "{err}");
        std::fs::write(&path, [0xff, 0xfe]).unwrap();
        let err = format!("{:#}", resolve(&cfg, no_env).unwrap_err());
        assert!(err.contains("not UTF-8"), "{err}");
        std::fs::remove_file(&path).unwrap();
        let err = format!("{:#}", resolve(&cfg, no_env).unwrap_err());
        assert!(err.contains("cannot read the file"), "{err}");
        let dir_cfg = config_with(
            url,
            CredentialConfig::new(CredentialKind::Bearer).with_secret_path(dir.path()),
        );
        let err = format!("{:#}", resolve(&dir_cfg, no_env).unwrap_err());
        assert!(err.contains("not a regular file"), "{err}");
    }

    #[test]
    fn the_config_holds_only_where_the_secret_is() {
        let cfg = config_with("https://mcp.example/mcp", bearer_env("UPSTREAM_TOKEN"));
        let text = format!("{cfg:?}");
        assert!(text.contains("[redacted]"), "{text}");
        assert!(!text.contains("UPSTREAM_TOKEN"), "{text}");
        assert!(!serde_json::to_string(&cfg)
            .unwrap()
            .contains("UPSTREAM_TOKEN"));
        let got = resolve(&cfg, |_| Some(SECRET.into())).unwrap();
        assert!(!format!("{got:?}").contains(SECRET));
    }
}
