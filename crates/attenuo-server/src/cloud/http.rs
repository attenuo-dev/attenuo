//! The HTTP client of the cloud backends: one [`Client`] for one configured [`Endpoint`].
//!
//! Its requests carry a bearer token, temporary credentials or a signature, so:
//!
//! - a client sends to its endpoint's scheme, host and port only, and follows no redirect (the
//!   token would go wherever `Location` says);
//! - plain `http://` is taken only to a loopback address, or to an address the caller lists,
//!   written as an address. A name is refused, `localhost` included: what it resolves to is up
//!   to the host's resolver;
//! - over plain `http://`, and to a loopback host, no proxy from the environment is used (a
//!   proxy would read the request);
//! - each request has a deadline and each answer a size limit;
//! - no error, log line or `Debug` holds a body, a header, or more of a URL than its scheme,
//!   host and port. Of an answer they show its status and, for a redirect, the scheme, host
//!   and port its `Location` names; nothing else.

use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

use reqwest::header::{HeaderMap, HeaderValue};
use zeroize::Zeroizing;

/// The base URL of one service, checked ([`Endpoint::parse`]).
#[derive(Clone, PartialEq, Eq)]
pub struct Endpoint {
    url: reqwest::Url,
}

/// The origin only: the path of a container's credentials URL can identify the task.
impl std::fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Endpoint({})", self.origin())
    }
}

impl Endpoint {
    /// Check `url`. Plain `http://` is taken to a loopback address and to the addresses of
    /// `plain_http_also`, written as addresses.
    ///
    /// # Errors
    ///
    /// Why not, to follow the config key's name. It holds no part of the URL but the host.
    pub fn parse(url: &str, plain_http_also: &[IpAddr]) -> Result<Self, String> {
        // The parser reads `\` as `/` and drops tabs and line breaks, so such a URL would not
        // be the one the config shows.
        if url
            .chars()
            .any(|c| c == '\\' || c.is_whitespace() || c.is_control())
        {
            return Err("holds a backslash, whitespace or a control character".into());
        }
        let url = reqwest::Url::parse(url).map_err(|e| format!("is not a URL ({e})"))?;
        if !matches!(url.scheme(), "https" | "http") || url.host_str().is_none_or(str::is_empty) {
            return Err("must be an https:// URL with a host".into());
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err("carries user info; remove it from the URL".into());
        }
        if url.query().is_some() || url.fragment().is_some() {
            return Err("must have no query or fragment".into());
        }
        if url.scheme() == "http" {
            let ok = literal_address(&url)
                .is_some_and(|ip| ip.is_loopback() || plain_http_also.contains(&ip));
            if !ok {
                let also: String = plain_http_also
                    .iter()
                    .map(|ip| format!(" or {ip}"))
                    .collect();
                return Err(format!(
                    "is plain http:// to {}, so a credential could cross the network in \
                     cleartext. Use https://; http:// is taken only to a loopback \
                     address{also}, written as an address (a name such as localhost can \
                     resolve elsewhere)",
                    url.host_str().unwrap_or("?")
                ));
            }
        }
        Ok(Self { url })
    }

    /// Whether the URL is a scheme, host and port only, with no path.
    pub fn is_base(&self) -> bool {
        self.url.path() == "/"
    }

    /// The host, as the URL parser writes it: a name in lower case, an IPv6 address in brackets.
    pub fn host(&self) -> &str {
        self.url.host_str().unwrap_or_default()
    }

    /// The URL's path (`/` when it has none).
    pub fn path(&self) -> &str {
        self.url.path()
    }

    /// `https://host` or `https://host:port`, for messages and for
    /// [`signed_host`](super::aws::sigv4::signed_host).
    pub fn origin(&self) -> String {
        origin_of(&self.url)
    }

    /// Whether requests to it are in cleartext.
    pub(crate) fn is_plain(&self) -> bool {
        self.url.scheme() == "http"
    }
}

/// The IP address `url`'s host is written as; `None` for a name.
fn literal_address(url: &reqwest::Url) -> Option<IpAddr> {
    url.host_str()?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse()
        .ok()
}

fn origin_of(url: &reqwest::Url) -> String {
    let port = url.port().map(|p| format!(":{p}")).unwrap_or_default();
    format!("{}://{}{port}", url.scheme(), url.host_str().unwrap_or("?"))
}

/// Why a request gave no answer. Its text holds no body, and no more of a URL than its scheme,
/// host and port: the endpoint's, or those a redirect's `Location` names, the one part of an
/// answer's headers it shows.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HttpError {
    /// No whole answer within the client's timeout.
    #[error("no answer in time")]
    Timeout,
    /// The request could not be sent, or the answer was cut off: the transport's cause.
    #[error("request failed: {0}")]
    Unavailable(String),
    /// The endpoint answered with a redirect, which is not followed.
    #[error("HTTP {status}: a redirect{to}, which is not followed")]
    Redirected {
        /// The status code.
        status: u16,
        /// ` to <scheme>://<host>[:<port>]`, or empty when `Location` is not an absolute URL.
        to: String,
    },
    /// The answer's body is larger than the caller takes.
    #[error("the answer is larger than {0} bytes")]
    TooLarge(usize),
    /// The request is not one for this client's endpoint. Nothing was sent.
    #[error("the request is not for {0}, so it was not sent")]
    WrongOrigin(String),
    /// The request could not be built (a path or header that is not one). Nothing was sent.
    #[error("the request cannot be built: {0}")]
    BadRequest(&'static str),
}

impl HttpError {
    /// Whether the same request may succeed a moment later.
    pub fn is_transient(&self) -> bool {
        matches!(self, Self::Timeout | Self::Unavailable(_))
    }
}

/// A complete answer. The body may hold credentials: `Debug` shows its length only (and no
/// header), and it is zeroed when dropped.
pub struct Answer {
    /// The status code: any but a redirect's.
    pub status: u16,
    /// The headers.
    pub headers: HeaderMap,
    /// The body, at most the size asked for.
    pub body: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for Answer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Answer")
            .field("status", &self.status)
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// An HTTP client for one [`Endpoint`].
#[derive(Clone)]
pub struct Client {
    client: reqwest::Client,
    endpoint: Endpoint,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Client").field(&self.endpoint).finish()
    }
}

impl Client {
    /// A client for `endpoint`. `timeout` bounds each request in all, its answer included. With
    /// `ca_pem_path`, the CA certificates of that file are the only roots trusted; without it,
    /// the built-in web PKI roots.
    ///
    /// # Errors
    ///
    /// The CA file cannot be read or used, or the client cannot be built.
    pub fn new(
        endpoint: Endpoint,
        timeout: Duration,
        ca_pem_path: Option<&Path>,
    ) -> Result<Self, String> {
        let builder = attenuo_tls::http_client_builder(attenuo_tls::Peer::KeyService)
            .timeout(timeout)
            .connect_timeout(timeout)
            .redirect(reqwest::redirect::Policy::none());
        let mut builder = crate::config::direct_to_loopback(builder, endpoint.url.as_str());
        if endpoint.is_plain() {
            builder = builder.no_proxy();
        }
        if let Some(path) = ca_pem_path {
            let roots = crate::idp::jwks::read_ca_pem(path)
                .map_err(|e| format!("ca_pem_path {}: {e}", path.display()))?;
            builder = roots
                .into_iter()
                .fold(builder.tls_built_in_root_certs(false), |b, c| {
                    b.add_root_certificate(c)
                });
        }
        let client = builder.build().map_err(|e| {
            format!(
                "the HTTP client cannot be built ({})",
                crate::idp::jwks::error_chain(&e)
            )
        })?;
        Ok(Self { client, endpoint })
    }

    /// The endpoint every request goes to.
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// A request for `path` (absolute, already percent-encoded) at the endpoint, to be sent
    /// with [`Client::send`]. The path sent is `path` byte for byte, so it can be signed.
    ///
    /// # Errors
    ///
    /// [`HttpError::BadRequest`] for a path the URL parser would change (`..`, a `?`).
    pub fn request(
        &self,
        method: reqwest::Method,
        path: &str,
    ) -> Result<reqwest::RequestBuilder, HttpError> {
        let mut url = self.endpoint.url.clone();
        // Sets the path only: the scheme, host and port cannot change.
        url.set_path(path);
        if url.path() != path {
            return Err(HttpError::BadRequest(
                "the path is not absolute and percent-encoded",
            ));
        }
        Ok(self.client.request(method, url))
    }

    /// Send `request` and read its whole answer, of at most `max_body` bytes. Any status but a
    /// redirect's is an [`Answer`].
    ///
    /// # Errors
    ///
    /// As [`HttpError`]. A request whose scheme, host or port is not the endpoint's is not sent.
    pub async fn send(
        &self,
        request: reqwest::RequestBuilder,
        max_body: usize,
    ) -> Result<Answer, HttpError> {
        let request = request
            .build()
            .map_err(|_| HttpError::BadRequest("a header or the body is not valid"))?;
        if request.url().origin() != self.endpoint.url.origin() {
            return Err(HttpError::WrongOrigin(self.endpoint.origin()));
        }
        let mut resp = self.client.execute(request).await.map_err(failed)?;
        let status = resp.status();
        if status.is_redirection() {
            let to = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|l| reqwest::Url::parse(l).ok())
                .map(|u| format!(" to {}", origin_of(&u)))
                .unwrap_or_default();
            return Err(HttpError::Redirected {
                status: status.as_u16(),
                to,
            });
        }
        let headers = std::mem::take(resp.headers_mut());
        // Room for all of it at once, so that growing leaves no copy of a secret behind.
        let mut body = Zeroizing::new(Vec::with_capacity(max_body));
        while let Some(chunk) = resp.chunk().await.map_err(failed)? {
            if body.len() + chunk.len() > max_body {
                return Err(HttpError::TooLarge(max_body));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(Answer {
            status: status.as_u16(),
            headers,
            body,
        })
    }
}

fn failed(e: reqwest::Error) -> HttpError {
    if e.is_timeout() {
        HttpError::Timeout
    } else {
        HttpError::Unavailable(crate::idp::jwks::error_chain(&e.without_url()))
    }
}

/// `value` as a header value marked sensitive, so no `Debug` of the request shows it.
///
/// # Errors
///
/// [`HttpError::BadRequest`] when it is not a header value; the value is not in the message.
pub fn secret_header(value: &str) -> Result<HeaderValue, HttpError> {
    let mut v = HeaderValue::from_str(value)
        .map_err(|_| HttpError::BadRequest("a secret is not a header value"))?;
    v.set_sensitive(true);
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const ALSO: [IpAddr; 1] = [IpAddr::V4(Ipv4Addr::new(169, 254, 170, 2))];

    #[test]
    fn plain_http_is_taken_to_the_listed_literal_addresses_only() {
        for ok in [
            "http://127.0.0.1:9000",
            "http://127.8.0.1/x",
            "http://[::1]:9000",
            "http://169.254.170.2/v1/credentials",
            "https://sts.eu-west-1.amazonaws.com",
            "https://localhost:8443",
        ] {
            Endpoint::parse(ok, &ALSO).unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
        for bad in [
            "http://localhost:9000",
            "http://sts.eu-west-1.amazonaws.com",
            "http://169.254.170.2.example.com/",
            "http://127.0.0.1.example.com/",
            "http://169.254.170.3/",
            "http://169.254.169.254/",
            "http://10.0.0.1/",
            "http://0.0.0.0/",
            "http://[::ffff:169.254.170.2]/",
        ] {
            let e = Endpoint::parse(bad, &ALSO).unwrap_err();
            assert!(e.contains("plain http://"), "{bad}: {e}");
        }
        // Off the list, the container address is refused too.
        assert!(Endpoint::parse("http://169.254.170.2/", &[]).is_err());
    }

    #[test]
    fn an_endpoint_is_a_plain_url_with_a_host() {
        for bad in [
            "sts.eu-west-1.amazonaws.com",
            "ftp://127.0.0.1/",
            "https://",
            "https://user@example.com",
            "https://user:pw-marker@example.com",
            "https://example.com/?q=q-marker",
            "https://example.com/#f",
            "https://example.com\\@evil.example",
            "https://example.com/a b",
            "https://example.com\t",
        ] {
            let e = Endpoint::parse(bad, &ALSO).unwrap_err();
            assert!(!e.contains("marker"), "{e}");
        }
        let e = Endpoint::parse("https://STS.Example.com:443/v1/task-marker", &[]).unwrap();
        assert_eq!(e.host(), "sts.example.com");
        assert_eq!(e.origin(), "https://sts.example.com");
        assert_eq!(e.path(), "/v1/task-marker");
        assert!(!e.is_base());
        assert_eq!(format!("{e:?}"), "Endpoint(https://sts.example.com)");
        assert!(Endpoint::parse("https://sts.example.com:8443", &[])
            .unwrap()
            .is_base());
    }

    #[test]
    fn a_request_path_is_sent_as_given_or_refused() {
        let endpoint = Endpoint::parse("https://kms.example.com", &[]).unwrap();
        let c = Client::new(endpoint, Duration::from_secs(1), None).unwrap();
        for ok in ["/", "/v1/a%2Fb", "/v1/projects/p:sign"] {
            let r = c.request(reqwest::Method::POST, ok).unwrap();
            let r = r.build().unwrap();
            assert_eq!(r.url().as_str(), format!("https://kms.example.com{ok}"));
        }
        for bad in ["", "v1", "/a/../b", "/a?b", "/a b", "/a#b", "/a\\b"] {
            let e = c.request(reqwest::Method::POST, bad).unwrap_err();
            assert!(matches!(e, HttpError::BadRequest(_)), "{bad}");
        }
        // `//evil.example/x` stays a path of the endpoint.
        let r = c
            .request(reqwest::Method::GET, "//evil.example/x")
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(r.url().host_str(), Some("kms.example.com"));
    }

    #[test]
    fn a_secret_header_is_sensitive_and_its_error_does_not_quote_it() {
        let v = secret_header("tok-marker").unwrap();
        assert_eq!(format!("{v:?}"), "Sensitive");
        let e = secret_header("tok-marker\n").unwrap_err();
        assert!(!format!("{e} {e:?}").contains("marker"));
        let a = Answer {
            status: 200,
            headers: HeaderMap::from_iter([(
                reqwest::header::SERVER,
                HeaderValue::from_static("header-marker"),
            )]),
            body: Zeroizing::new(b"body-marker".to_vec()),
        };
        assert!(!format!("{a:?}").contains("marker"));
    }
}
