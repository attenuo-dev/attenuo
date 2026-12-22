//! The AWS credentials of a cloud signer (ADR-0041 section 4): where they come from
//! ([`CredentialSource`]) and the object per configured connection that keeps them fresh
//! ([`CredentialProvider`]).
//!
//! - `web_identity`: `AssumeRoleWithWebIdentity` at a configured STS endpoint, with a token
//!   file (IRSA, or any OIDC workload identity);
//! - `container`: a configured URL with a token file (EKS Pod Identity, ECS);
//! - `static`: an access key in two files, with a warning at start.
//!
//! Every path, role and URL is a setting. No `AWS_*` environment variable is read: a chain of
//! defaults can pick up a developer's key where a role was meant.
//!
//! The token file is read again at each refresh. When refreshes come, who waits for them and
//! what a failed one does: [`super::super::refresh`].
//!
//! **What it never does**: put a token or a secret in a message, a log line or a `Debug`;
//! follow a redirect; or send a token over plain `http://` but to the addresses
//! [`super::super::http::Endpoint::parse`] takes.

use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use zeroize::{Zeroize as _, Zeroizing};

use super::sigv4::AwsCredentials;
use super::xml;
use crate::cloud::http::{secret_header, Client, Endpoint};
use crate::cloud::refresh::{self, http_error, object, refused, Issued, Provider};

pub use crate::cloud::refresh::{
    CredentialError, CredentialErrorKind, CredentialStatus, EXPIRING_WITHIN,
};

/// The link-local addresses a `container` source may use over plain `http://`: the ECS
/// endpoint and the EKS Pod Identity agent.
pub const CONTAINER_ADDRESSES: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(169, 254, 170, 2)),
    IpAddr::V4(Ipv4Addr::new(169, 254, 170, 23)),
];

/// The `RoleSessionName` sent to STS: the name CloudTrail shows for the session.
const ROLE_SESSION_NAME: &str = "attenuo";
/// Longest token file, in bytes.
const MAX_TOKEN_BYTES: u64 = 16 * 1024;
/// Longest file of a static key, in bytes.
const MAX_KEY_FILE_BYTES: u64 = 4 * 1024;
/// Largest answer read.
const MAX_BODY: usize = xml::MAX_DOCUMENT;
/// The error codes of STS's `400` answers that say nothing about the token or the role: STS
/// could not reach the identity provider, or takes no more requests now.
const PASSING_CODES: [&str; 4] = [
    "IDPCommunicationError",
    "Throttling",
    "ThrottlingException",
    "RequestLimitExceeded",
];
/// Where credentials come from. Paths, a role and URLs; no secret. `Debug` shows a URL's scheme,
/// host and port only: the path of a container's credentials URL can identify the task.
#[derive(Clone, PartialEq, Eq)]
pub enum CredentialSource {
    /// `credentials = "web_identity"`.
    WebIdentity {
        /// The STS server: scheme, host and port.
        sts_endpoint: String,
        /// The role to assume.
        role_arn: String,
        /// The OIDC token of this workload, read again at each refresh.
        web_identity_token_path: PathBuf,
        /// The only CA certificates trusted for `sts_endpoint`, instead of the built-in roots.
        ca_pem_path: Option<PathBuf>,
    },
    /// `credentials = "container"`.
    Container {
        /// The URL that answers with the credentials.
        credentials_url: String,
        /// The value of the `Authorization` header, read again at each refresh. EKS Pod
        /// Identity needs one; ECS may have none.
        authorization_token_path: Option<PathBuf>,
        /// The only CA certificates trusted for an `https://` URL, instead of the built-in
        /// roots.
        ca_pem_path: Option<PathBuf>,
    },
    /// `credentials = "static"`: a long-lived key. The files must not be open to others.
    Static {
        /// The file with the access key id.
        access_key_id_path: PathBuf,
        /// The file with the secret access key.
        secret_access_key_path: PathBuf,
    },
}

impl std::fmt::Debug for CredentialSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let origin = |url: &str| {
            reqwest::Url::parse(url).map_or_else(
                |_| "not a URL".to_owned(),
                |u| u.origin().ascii_serialization(),
            )
        };
        // By name and with no `..`, so that a new field does not build until it is added here.
        match self {
            Self::WebIdentity {
                sts_endpoint,
                role_arn,
                web_identity_token_path,
                ca_pem_path,
            } => f
                .debug_struct("WebIdentity")
                .field("sts_endpoint", &origin(sts_endpoint))
                .field("role_arn", role_arn)
                .field("web_identity_token_path", web_identity_token_path)
                .field("ca_pem_path", ca_pem_path)
                .finish(),
            Self::Container {
                credentials_url,
                authorization_token_path,
                ca_pem_path,
            } => f
                .debug_struct("Container")
                .field("credentials_url", &origin(credentials_url))
                .field("authorization_token_path", authorization_token_path)
                .field("ca_pem_path", ca_pem_path)
                .finish(),
            Self::Static {
                access_key_id_path,
                secret_access_key_path,
            } => f
                .debug_struct("Static")
                .field("access_key_id_path", access_key_id_path)
                .field("secret_access_key_path", secret_access_key_path)
                .finish(),
        }
    }
}

impl CredentialSource {
    /// The value of the `credentials` key.
    pub fn name(&self) -> &'static str {
        match self {
            Self::WebIdentity { .. } => "web_identity",
            Self::Container { .. } => "container",
            Self::Static { .. } => "static",
        }
    }
}

/// What a [`CredentialProvider`] is made from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialSettings {
    /// The config section, for messages: `[issuer.aws_kms]`.
    pub section: &'static str,
    /// Where the credentials come from.
    pub source: CredentialSource,
    /// The bound on one request for credentials.
    pub timeout: Duration,
}

/// The AWS credentials of one configured connection, kept fresh ([`Provider`]).
pub type CredentialProvider = Provider<AwsCredentials>;

impl Provider<AwsCredentials> {
    /// Check `settings`, get the first credentials (up to three tries while the endpoint cannot
    /// be reached) and start the refresh thread. Blocks; it may be called inside a runtime.
    ///
    /// # Errors
    ///
    /// A setting that is not usable, or the reason there are no credentials. The message starts
    /// with the section and holds no token or secret.
    pub fn connect(settings: &CredentialSettings) -> anyhow::Result<Arc<Self>> {
        let section = settings.section;
        let source = Source::new(settings).map_err(|e| anyhow::anyhow!("{section} {e}"))?;
        if let Source::Static { .. } = source {
            tracing::warn!(
                "{section} credentials = \"static\": a long-lived access key is on this host and \
                 nothing rotates it; use web_identity or container where the platform has them"
            );
        }
        Self::start(section, settings.timeout, source)
    }
}

/// A checked [`CredentialSource`], with its HTTP client.
enum Source {
    WebIdentity {
        client: Client,
        role_arn: String,
        token_path: PathBuf,
    },
    Container {
        client: Client,
        token_path: Option<PathBuf>,
    },
    Static {
        id_path: PathBuf,
        secret_path: PathBuf,
    },
}

impl Source {
    /// The error follows the section's name.
    fn new(settings: &CredentialSettings) -> Result<Self, String> {
        if settings.timeout.is_zero() {
            return Err("the timeout of a credential request must be above 0".into());
        }
        let client = |endpoint: Endpoint, ca: &Option<PathBuf>| {
            Client::new(endpoint, settings.timeout, ca.as_deref())
        };
        match &settings.source {
            CredentialSource::WebIdentity {
                sts_endpoint,
                role_arn,
                web_identity_token_path,
                ca_pem_path,
            } => {
                let endpoint =
                    Endpoint::parse(sts_endpoint, &[]).map_err(|e| format!("sts_endpoint {e}"))?;
                if !endpoint.is_base() {
                    return Err(
                        "sts_endpoint is the STS server only (scheme, host, port), with \
                                no path"
                            .into(),
                    );
                }
                if !is_role_arn(role_arn) {
                    return Err("role_arn is not the ARN of an IAM role \
                                (arn:<partition>:iam::<account>:role/<name>)"
                        .into());
                }
                Ok(Self::WebIdentity {
                    client: client(endpoint, ca_pem_path)?,
                    role_arn: role_arn.clone(),
                    token_path: web_identity_token_path.clone(),
                })
            }
            CredentialSource::Container {
                credentials_url,
                authorization_token_path,
                ca_pem_path,
            } => {
                let endpoint = Endpoint::parse(credentials_url, &CONTAINER_ADDRESSES)
                    .map_err(|e| format!("credentials_url {e}"))?;
                Ok(Self::Container {
                    client: client(endpoint, ca_pem_path)?,
                    token_path: authorization_token_path.clone(),
                })
            }
            CredentialSource::Static {
                access_key_id_path,
                secret_access_key_path,
            } => Ok(Self::Static {
                id_path: access_key_id_path.clone(),
                secret_path: secret_access_key_path.clone(),
            }),
        }
    }
}

impl refresh::Source for Source {
    type Creds = AwsCredentials;
    const THREAD: &'static str = "attenuo-aws-creds";

    fn name(&self) -> &'static str {
        match self {
            Self::WebIdentity { .. } => "web_identity",
            Self::Container { .. } => "container",
            Self::Static { .. } => "static",
        }
    }

    /// Every file is read again. `warn`: log a token file that others can read.
    async fn fetch(&self, warn: bool) -> Result<Issued<AwsCredentials>, CredentialError> {
        match self {
            Self::WebIdentity {
                client,
                role_arn,
                token_path,
            } => {
                let token = read_token("web_identity_token_path", token_path, warn)?;
                assume_role(client, role_arn, &token).await
            }
            Self::Container { client, token_path } => {
                let token = match token_path {
                    Some(p) => Some(read_token("authorization_token_path", p, warn)?),
                    None => None,
                };
                from_container(client, token.as_ref().map(|t| t.as_str())).await
            }
            Self::Static {
                id_path,
                secret_path,
            } => {
                let read = |key: &str, path: &Path| {
                    crate::tls::read_file(path, MAX_KEY_FILE_BYTES, true)
                        .map(Zeroizing::new)
                        .map_err(|why| file_error(key, path, &why))
                        .and_then(|bytes| one_line(key, path, &bytes))
                };
                let id = read("access_key_id_path", id_path)?;
                let secret = read("secret_access_key_path", secret_path)?;
                usable(&id, &secret, None)
                    .map(|creds| Issued {
                        creds: Arc::new(creds),
                        expires: None,
                    })
                    .map_err(|why| CredentialError::new(CredentialErrorKind::File, why))
            }
        }
    }
}

/// `POST` `AssumeRoleWithWebIdentity`, with the parameters in the form body so that the token
/// is in no URL. The call carries no AWS signature: the token is what proves the caller.
async fn assume_role(
    client: &Client,
    role_arn: &str,
    token: &str,
) -> Result<Issued<AwsCredentials>, CredentialError> {
    let form = form_urlencoded::Serializer::new(String::new())
        .append_pair("Action", "AssumeRoleWithWebIdentity")
        .append_pair("Version", "2011-06-15")
        .append_pair("RoleArn", role_arn)
        .append_pair("RoleSessionName", ROLE_SESSION_NAME)
        .append_pair("WebIdentityToken", token)
        .finish();
    let request = client
        .request(reqwest::Method::POST, "/")
        .map_err(|e| http_error("STS", &e))?
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded; charset=utf-8",
        )
        .body(form);
    let answer = client
        .send(request, MAX_BODY)
        .await
        .map_err(|e| http_error("STS", &e))?;
    if answer.status != 200 {
        let code = xml::error_code(&answer.body);
        let passing =
            answer.status == 400 && code.as_deref().is_some_and(|c| PASSING_CODES.contains(&c));
        let mut e = refused("STS", &answer, code);
        if passing {
            e.kind = CredentialErrorKind::Unavailable;
        }
        return Err(e);
    }
    let bad = |why: &str| {
        CredentialError::new(
            CredentialErrorKind::BadAnswer,
            format!("STS answered, but {why}"),
        )
    };
    let c = xml::sts_credentials(&answer.body).map_err(bad)?;
    issued(
        c.access_key_id,
        c.secret_access_key,
        c.session_token,
        c.expiration,
    )
    .map_err(|why| bad(&why))
}

/// The answer of a container credentials endpoint. A member given twice is refused.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ContainerAnswer {
    access_key_id: String,
    secret_access_key: String,
    token: String,
    expiration: String,
}

impl Drop for ContainerAnswer {
    fn drop(&mut self) {
        self.secret_access_key.zeroize();
        self.token.zeroize();
    }
}

/// `GET` the credentials URL with the token as the `Authorization` header.
async fn from_container(
    client: &Client,
    token: Option<&str>,
) -> Result<Issued<AwsCredentials>, CredentialError> {
    const WHO: &str = "the credentials URL";
    let mut request = client
        .request(reqwest::Method::GET, client.endpoint().path())
        .map_err(|e| http_error(WHO, &e))?;
    if let Some(token) = token {
        let value = secret_header(token).map_err(|e| http_error(WHO, &e))?;
        request = request.header(reqwest::header::AUTHORIZATION, value);
    }
    let answer = client
        .send(request, MAX_BODY)
        .await
        .map_err(|e| http_error(WHO, &e))?;
    if answer.status != 200 {
        return Err(refused(WHO, &answer, None));
    }
    let bad = |why: &str| {
        CredentialError::new(
            CredentialErrorKind::BadAnswer,
            format!("{WHO} answered, but {why}"),
        )
    };
    // The parser's own message can quote a value, so it is not passed on.
    let c: ContainerAnswer = object(&answer.body).ok_or_else(|| {
        bad("not with a JSON object of AccessKeyId, SecretAccessKey, Token and Expiration")
    })?;
    issued(
        &c.access_key_id,
        &c.secret_access_key,
        &c.token,
        &c.expiration,
    )
    .map_err(|why| bad(&why))
}

/// Temporary credentials of an answer, checked. The error quotes no value.
fn issued(
    id: &str,
    secret: &str,
    token: &str,
    expiration: &str,
) -> Result<Issued<AwsCredentials>, String> {
    let creds = usable(id, secret, Some(token))?;
    let expires =
        time::OffsetDateTime::parse(expiration, &time::format_description::well_known::Rfc3339)
            .map_err(|_| "Expiration is not an RFC 3339 time".to_owned())?;
    Issued::until(creds, expires.into())
}

/// Credentials whose parts can go into a SigV4 header. The error quotes none of them.
fn usable(id: &str, secret: &str, token: Option<&str>) -> Result<AwsCredentials, String> {
    let graphic = |s: &str, max: usize| {
        (1..=max).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic())
    };
    let id_ok = (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
    if !id_ok {
        return Err("the access key id is not 1 to 128 letters, digits, `_` or `-`".into());
    }
    if !graphic(secret, 1024) {
        return Err("the secret access key is not 1 to 1024 characters of ASCII".into());
    }
    if token.is_some_and(|t| !graphic(t, 32 * 1024)) {
        return Err("the session token is not 1 to 32768 characters of ASCII".into());
    }
    Ok(AwsCredentials {
        access_key_id: id.to_owned(),
        secret_access_key: secret.to_owned(),
        session_token: token.map(str::to_owned),
    })
}

/// `arn:<partition>:iam::<12 digits>:role/<path and name>`.
fn is_role_arn(arn: &str) -> bool {
    let parts: Vec<&str> = arn.splitn(6, ':').collect();
    let [prefix, partition, service, region, account, resource] = parts[..] else {
        return false;
    };
    arn.len() <= 2048
        && prefix == "arn"
        && partition.starts_with("aws")
        && partition
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b == b'-')
        && service == "iam"
        && region.is_empty()
        && account.len() == 12
        && account.bytes().all(|b| b.is_ascii_digit())
        && resource.strip_prefix("role/").is_some_and(|name| {
            !name.is_empty()
                && !name.ends_with('/')
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_+=,.@-/".contains(&b))
        })
}

fn file_error(key: &str, path: &Path, why: &str) -> CredentialError {
    CredentialError::new(
        CredentialErrorKind::File,
        format!("{key} {}: {why}", path.display()),
    )
}

/// The token in the file `path`. Unlike a key file, one that others can read is taken, with a
/// warning at start: the platform writes these files and chooses their mode (Kubernetes makes
/// a projected token readable by all unless the pod sets `runAsUser` or `fsGroup`).
fn read_token(key: &str, path: &Path, warn: bool) -> Result<Zeroizing<String>, CredentialError> {
    let bytes = match crate::tls::read_file(path, MAX_TOKEN_BYTES, true) {
        Ok(bytes) => bytes,
        Err(strict) => {
            let bytes = crate::tls::read_file(path, MAX_TOKEN_BYTES, false)
                .map_err(|why| file_error(key, path, &why))?;
            if warn {
                tracing::warn!("{key} {}: {strict}", path.display());
            }
            bytes
        }
    };
    one_line(key, path, &Zeroizing::new(bytes))
}

/// The one line of printable ASCII in a file, without the newline at its end.
fn one_line(key: &str, path: &Path, bytes: &[u8]) -> Result<Zeroizing<String>, CredentialError> {
    let text = std::str::from_utf8(bytes)
        .unwrap_or_default()
        .trim_end_matches(['\r', '\n']);
    // A space may be inside (`Basic ...`), not at either end.
    if text.is_empty()
        || text.trim() != text
        || !text.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
    {
        return Err(file_error(
            key,
            path,
            "the file must hold one line of printable ASCII",
        ));
    }
    Ok(Zeroizing::new(text.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_role_arn_names_a_role() {
        let account = "1".repeat(12);
        for ok in ["aws", "aws-us-gov", "aws-cn"] {
            assert!(is_role_arn(&format!("arn:{ok}:iam::{account}:role/a/b-c")));
        }
        for bad in [
            String::new(),
            "attenuo".into(),
            format!("arn:aws:iam::{account}:user/x"),
            format!("arn:aws:iam::{account}:role/"),
            format!("arn:aws:iam::{account}:role/a b"),
            format!("arn:aws:iam::{}:role/x", &account[1..]),
            format!("arn:aws:iam:eu-west-1:{account}:role/x"),
            format!("arn:other:iam::{account}:role/x"),
            format!("arn:aws:sts::{account}:role/x"),
        ] {
            assert!(!is_role_arn(&bad), "{bad}");
        }
    }

    #[test]
    fn unusable_credentials_are_refused_without_quoting_them() {
        assert!(usable("ID1", "s/+=", None).is_ok());
        for (id, secret, token) in [
            ("", "s", None),
            ("id marker", "s", None),
            ("id/marker", "s", None),
            ("ID", "", None),
            ("ID", "se marker", None),
            ("ID", "s", Some("")),
            ("ID", "s", Some("to\nmarker")),
        ] {
            let e = usable(id, secret, token).unwrap_err();
            assert!(!e.contains("marker"), "{e}");
        }
        let soon = "2999-01-01T00:00:00Z";
        assert!(issued("ID", "s", "t", soon).is_ok());
        for at in ["2001-01-01T00:00:00Z", "marker", "2999-01-01"] {
            let e = issued("ID", "s", "t", at).err().unwrap();
            assert!(!e.contains("marker"), "{e}");
        }
    }
}
