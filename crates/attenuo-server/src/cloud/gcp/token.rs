//! The Google Cloud access token of a cloud signer (ADR-0041 section 4), kept fresh by the
//! [`Provider`] it shares with the AWS credentials ([`crate::cloud::refresh`]).
//!
//! `credentials = "metadata"` is the only source: the token of the workload's own service
//! account, from the metadata server of a Compute Engine host, a GKE pod or a Cloud Run
//! instance. A service account key file is not a source: it is a long-lived secret.
//!
//! **The metadata server is asked at `169.254.169.254` and nowhere else.** The settings hold no
//! address. A name such as `metadata.google.internal` is not used: what it resolves to is up to
//! the host's resolver, and the token comes over plain `http://`. An answer without the
//! `Metadata-Flavor: Google` header is not from the metadata server and is refused.
//!
//! **The same token again.** The metadata server keeps a token and hands it out again, with
//! fewer seconds left, until about 5 minutes before it expires. So most refreshes at two
//! thirds of the time left give the token already in use. That is no failure: the next refresh
//! is due at two thirds of what is left then, and once less than 5 minutes are left it gives a
//! new token. With tokens of an hour that is three requests per token, no two of them
//! less than 199 s apart, and [`CredentialStatus::Expiring`] shows for up to about 200 s before
//! each new token. A server that never gave a new token would be asked at shorter and shorter
//! intervals, down to 1 s, until the token expires, and then as after any failed refresh.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use serde::Deserialize;
use zeroize::{Zeroize as _, Zeroizing};

use crate::cloud::http::{Client, Endpoint};
use crate::cloud::refresh::{self, http_error, object, refused, Issued, Provider};

pub use crate::cloud::refresh::{
    CredentialError, CredentialErrorKind, CredentialStatus, EXPIRING_WITHIN,
};

/// The metadata server: its address, and as a URL.
const METADATA_ADDRESS: IpAddr = IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254));
const METADATA_SERVER: &str = "http://169.254.169.254";
/// The token of the service account the workload runs as.
const TOKEN_PATH: &str = "/computeMetadata/v1/instance/service-accounts/default/token";
/// The header and its value that a request must carry, and that an answer does.
const FLAVOR: (&str, &str) = ("metadata-flavor", "Google");
/// Largest answer read. A token is a few KiB at most.
const MAX_BODY: usize = 64 * 1024;
/// Longest token.
const MAX_TOKEN: usize = 32 * 1024;
/// Longest lifetime read, in seconds. Google's tokens live for 12 hours at most.
const MAX_EXPIRES_IN: u64 = 24 * 60 * 60;
/// Who answers, for messages.
const WHO: &str = "the metadata server";

/// What a [`TokenProvider`] is made from. There is no address among them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenSettings {
    /// The config section, for messages: `[issuer.gcp_kms]`.
    pub section: &'static str,
    /// The bound on one request for a token.
    pub timeout: Duration,
}

/// An OAuth access token, zeroed when dropped. `Debug` shows nothing of it.
pub struct AccessToken(Zeroizing<String>);

impl AccessToken {
    /// The token, for an `Authorization: Bearer` header made with
    /// [`secret_header`](crate::cloud::http::secret_header).
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for AccessToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccessToken").finish_non_exhaustive()
    }
}

/// The access token of one configured connection, kept fresh ([`Provider`]).
pub type TokenProvider = Provider<AccessToken>;

impl Provider<AccessToken> {
    /// Get the first token (up to three tries while the metadata server cannot be reached) and
    /// start the refresh thread. Blocks; it may be called inside a runtime.
    ///
    /// # Errors
    ///
    /// The reason there is no token. The message starts with the section and holds no token.
    pub fn connect(settings: &TokenSettings) -> anyhow::Result<Arc<Self>> {
        Self::connect_at(settings, METADATA_SERVER)
    }

    /// **For tests only**: [`connect`](Self::connect) to a fake metadata server on this host.
    /// `server` is held to the rule of the real one, so beside that one it can only be a loopback
    /// address, written as an address. No setting leads here.
    #[doc(hidden)]
    pub fn connect_at_for_tests(
        settings: &TokenSettings,
        server: &str,
    ) -> anyhow::Result<Arc<Self>> {
        Self::connect_at(settings, server)
    }

    fn connect_at(settings: &TokenSettings, server: &str) -> anyhow::Result<Arc<Self>> {
        let section = settings.section;
        let source =
            Metadata::new(settings, server).map_err(|e| anyhow::anyhow!("{section} {e}"))?;
        Self::start(section, settings.timeout, source)
    }
}

/// `url` as the metadata server: plain `http://` to its address, or to a loopback address (a
/// fake one in a test), written as an address, with no path.
fn metadata_server(url: &str) -> Result<Endpoint, String> {
    let endpoint = Endpoint::parse(url, &[METADATA_ADDRESS])
        .map_err(|e| format!("the metadata server's URL {e}"))?;
    if !endpoint.is_plain() || !endpoint.is_base() {
        return Err(format!(
            "the metadata server's URL must be {METADATA_SERVER}, with no path"
        ));
    }
    Ok(endpoint)
}

/// `credentials = "metadata"`.
struct Metadata {
    client: Client,
}

impl Metadata {
    /// The error follows the section's name.
    fn new(settings: &TokenSettings, server: &str) -> Result<Self, String> {
        if settings.timeout.is_zero() {
            return Err("the timeout of a credential request must be above 0".into());
        }
        let client = Client::new(metadata_server(server)?, settings.timeout, None)?;
        Ok(Self { client })
    }
}

impl refresh::Source for Metadata {
    type Creds = AccessToken;
    const THREAD: &'static str = "attenuo-gcp-token";

    fn name(&self) -> &'static str {
        "metadata"
    }

    async fn fetch(&self, _first: bool) -> Result<Issued<AccessToken>, CredentialError> {
        let request = self
            .client
            .request(reqwest::Method::GET, TOKEN_PATH)
            .map_err(|e| http_error(WHO, &e))?
            .header(FLAVOR.0, FLAVOR.1);
        // The seconds left count from when the server answered: not later than from here.
        let asked = SystemTime::now();
        let answer = self
            .client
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
        if answer.headers.get(FLAVOR.0).map(|v| v.as_bytes()) != Some(FLAVOR.1.as_bytes()) {
            return Err(bad(
                "without the Metadata-Flavor: Google header, so it is not the metadata server",
            ));
        }
        token(&answer.body, asked).map_err(|why| bad(&why))
    }

    fn is_same(&self, old: &AccessToken, new: &AccessToken) -> bool {
        old.as_str() == new.as_str()
    }
}

/// The metadata server's answer. A member given twice is refused, others are read over.
#[derive(Deserialize)]
struct TokenAnswer {
    access_token: String,
    expires_in: u64,
    token_type: String,
}

impl Drop for TokenAnswer {
    fn drop(&mut self) {
        self.access_token.zeroize();
    }
}

/// The token in an answer to a request sent at `asked`. The error quotes no value.
fn token(body: &[u8], asked: SystemTime) -> Result<Issued<AccessToken>, String> {
    // The parser's own message can quote a value, so it is not passed on.
    let answer: TokenAnswer = object(body).ok_or(
        "not with a JSON object of access_token, expires_in (whole seconds) and token_type",
    )?;
    if answer.token_type != "Bearer" {
        return Err("token_type is not Bearer".into());
    }
    let token = &answer.access_token;
    if !(1..=MAX_TOKEN).contains(&token.len()) || !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(format!(
            "access_token is not 1 to {MAX_TOKEN} characters of ASCII"
        ));
    }
    if answer.expires_in > MAX_EXPIRES_IN {
        return Err(format!("expires_in is above {MAX_EXPIRES_IN}"));
    }
    Issued::until(
        AccessToken(Zeroizing::new(token.clone())),
        asked + Duration::from_secs(answer.expires_in),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_metadata_server_is_its_address_and_no_name() {
        let real = metadata_server(METADATA_SERVER).unwrap();
        assert_eq!(real.origin(), "http://169.254.169.254");
        assert_eq!(real.host().parse(), Ok(METADATA_ADDRESS));
        for fake in ["http://127.0.0.1:8080", "http://[::1]:8080"] {
            metadata_server(fake).unwrap_or_else(|e| panic!("{fake}: {e}"));
        }
        for bad in [
            "http://metadata.google.internal",
            "http://metadata",
            "http://localhost:8080",
            "http://169.254.169.254.example.com",
            "http://169.254.169.253",
            "http://169.254.170.23",
            "http://[fd20:ce::254]",
            "http://10.0.0.1",
            // `https://` is no better: a name again, or an address that serves no TLS.
            "https://metadata.google.internal",
            "https://169.254.169.254",
            "https://127.0.0.1:8443",
            "http://169.254.169.254/computeMetadata",
            "http://user@169.254.169.254",
            "169.254.169.254",
        ] {
            let e = metadata_server(bad).unwrap_err();
            assert!(e.starts_with("the metadata server's URL"), "{bad}: {e}");
        }
    }

    #[test]
    fn a_token_is_read_strictly_and_never_quoted() {
        let now = SystemTime::now();
        let answer = |token: &str, expires_in: &str, kind: &str| {
            format!(
                "{{\"access_token\":{token},\"expires_in\":{expires_in},\"token_type\":{kind}}}"
            )
        };
        let good = answer("\"made-up.marker_1\"", "3599", "\"Bearer\"");
        let issued = token(good.as_bytes(), now).unwrap();
        assert_eq!(issued.creds.as_str(), "made-up.marker_1");
        assert_eq!(issued.expires, Some(now + Duration::from_secs(3599)));
        assert!(!format!("{:?}", issued.creds).contains("marker"));
        // Other members are read over.
        let more = good.replace('{', "{\"scope\":\"x\",");
        assert!(token(more.as_bytes(), now).is_ok());
        let max = answer("\"marker\"", "86400", "\"Bearer\"");
        assert!(token(max.as_bytes(), now).is_ok());

        let long = format!("\"{}\"", "m".repeat(MAX_TOKEN + 1));
        for bad in [
            String::new(),
            "marker".into(),
            "\"marker\"".into(),
            "null".into(),
            "[\"marker\",3599,\"Bearer\"]".into(),
            format!("[{good}]"),
            format!("{good}{good}"),
            good.replace("access_token", "id_token"),
            good.replace("expires_in", "expiry"),
            good.replace("token_type", "type"),
            good.replacen('{', "{\"access_token\":\"marker\",", 1),
            good.replacen('{', "{\"expires_in\":1,", 1),
            answer("5", "3599", "\"Bearer\""),
            answer("\"\"", "3599", "\"Bearer\""),
            answer("\"marker x\"", "3599", "\"Bearer\""),
            answer("\"marker\\n\"", "3599", "\"Bearer\""),
            answer("\"marker\\u00e9\"", "3599", "\"Bearer\""),
            answer(&long, "3599", "\"Bearer\""),
            answer("\"marker\"", "\"3599\"", "\"Bearer\""),
            // The JSON parser's own message quotes this one.
            answer("\"x\"", "\"marker\"", "\"Bearer\""),
            answer("\"marker\"", "3599.5", "\"Bearer\""),
            answer("\"marker\"", "-1", "\"Bearer\""),
            answer("\"marker\"", "0", "\"Bearer\""),
            answer("\"marker\"", "86401", "\"Bearer\""),
            answer("\"marker\"", "18446744073709551615", "\"Bearer\""),
            answer("\"marker\"", "3599", "\"bearer\""),
            answer("\"marker\"", "3599", "\"MAC\""),
        ] {
            let e = token(bad.as_bytes(), now)
                .err()
                .unwrap_or_else(|| panic!("{bad}"));
            assert!(!e.contains("marker"), "{e}");
        }
        // Its last second passed while the answer was on its way.
        let last = answer("\"marker\"", "1", "\"Bearer\"");
        assert!(token(last.as_bytes(), now - Duration::from_secs(2)).is_err());
    }
}
