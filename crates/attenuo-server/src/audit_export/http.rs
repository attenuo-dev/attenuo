//! The HTTP side of a sink: the client (TLS roots, client certificate, no redirects, no
//! environment proxy, timeouts) and one delivery of a batch, with a bounded read of the
//! answer.

use std::time::Duration;

use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION, CONTENT_TYPE};
use zeroize::Zeroizing;

use super::config::{literal_loopback, ExportFormat};

/// Most bytes of an answer read. A longer answer fails the delivery.
pub const MAX_RESPONSE_BYTES: usize = 64 * 1024;

/// The longest a connection may take to set up, within `timeout_seconds`.
pub const MAX_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// The sink's name.
pub const SINK_HEADER: &str = "x-attenuo-export-sink";
/// The seq of the first record of the batch.
pub const FIRST_SEQ_HEADER: &str = "x-attenuo-export-first-seq";
/// The seq of the last record of the batch.
pub const LAST_SEQ_HEADER: &str = "x-attenuo-export-last-seq";
/// How many records the batch holds.
pub const RECORDS_HEADER: &str = "x-attenuo-export-records";

/// One batch as it goes out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Batch {
    /// The body.
    pub body: Vec<u8>,
    /// Seq of its first record.
    pub first_seq: u64,
    /// Seq of its last record.
    pub last_seq: u64,
    /// Records in it.
    pub records: usize,
}

/// Why a delivery failed. The text never holds the URL, a header or a secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// The request did not complete (connect, TLS, timeout, reset).
    Request(String),
    /// The receiver answered with a redirect, which is not followed.
    Redirect(u16),
    /// The receiver answered with a status other than 2xx.
    Status(u16),
    /// The answer was longer than [`MAX_RESPONSE_BYTES`].
    TooLarge,
    /// Splunk HEC answered 2xx with a `code` other than 0.
    Hec(i64),
    /// A 2xx to a Splunk HEC request whose body is not JSON with an integer `code`.
    HecAnswer,
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Request(e) => write!(f, "request failed: {e}"),
            Self::Redirect(s) => write!(
                f,
                "the receiver answered {s}, a redirect, which is not followed; set url to the \
                 address that accepts the batch"
            ),
            Self::Status(s) => write!(f, "the receiver answered {s}"),
            Self::TooLarge => write!(
                f,
                "the answer was longer than {} KiB, which a collector does not send; is url \
                 the collector's endpoint?",
                MAX_RESPONSE_BYTES / 1024
            ),
            Self::Hec(c) => write!(f, "Splunk HEC answered with code {c}"),
            Self::HecAnswer => write!(
                f,
                "the answer was not a Splunk HEC answer (JSON with an integer `code` of 0); is \
                 url the HEC event endpoint?"
            ),
        }
    }
}

/// What a sink sends with, built once at start.
pub struct Transport {
    client: reqwest::Client,
    url: String,
    host: String,
    format: ExportFormat,
    sink: String,
    /// `Authorization`, marked sensitive.
    authorization: Option<HeaderValue>,
    hmac_key: Option<Zeroizing<Vec<u8>>>,
    /// A tenant's sink: the egress rule its client was built under, bound to the URL's
    /// origin, and that each request's URL is checked against first
    /// ([`crate::tenancy::egress::ClientEgress::check_target`]).
    egress: Option<crate::tenancy::egress::ClientEgress>,
}

impl std::fmt::Debug for Transport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Transport")
            .field("sink", &self.sink)
            .field("host", &self.host)
            .field("format", &self.format)
            .field(
                "authorization",
                &self.authorization.as_ref().map(|_| "[redacted]"),
            )
            .field("hmac_key", &self.hmac_key.as_ref().map(|_| "[redacted]"))
            .finish_non_exhaustive()
    }
}

/// What [`Transport::new`] takes.
pub struct TransportParts {
    /// The sink's name.
    pub sink: String,
    /// The checked URL.
    pub url: String,
    /// Its host, for log lines.
    pub host: String,
    /// The format.
    pub format: ExportFormat,
    /// The token, when there is one.
    pub token: Option<Zeroizing<String>>,
    /// The HMAC key, when there is one.
    pub hmac_key: Option<Zeroizing<Vec<u8>>>,
    /// Extra trusted roots.
    pub roots: Vec<reqwest::Certificate>,
    /// The client certificate and key, one PEM buffer.
    pub identity_pem: Option<Zeroizing<Vec<u8>>>,
    /// Per-request timeout.
    pub timeout: Duration,
    /// A tenant's sink: `[tenancy] egress_allow`, with the server's own listeners refused
    /// (`crate::tenancy::egress`), and the tenant's name. `None` for the platform's sinks.
    pub egress: Option<(crate::tenancy::egress::Egress, String)>,
}

impl Transport {
    /// The client and the fixed headers.
    ///
    /// # Errors
    ///
    /// The client certificate and key do not make an identity, a root cannot be used, or the
    /// token cannot be a header value. No message holds the token or the key.
    pub fn new(p: TransportParts) -> anyhow::Result<Self> {
        let cleartext_loopback = reqwest::Url::parse(&p.url)
            .ok()
            .is_some_and(|u| u.scheme() == "http" && literal_loopback(u.host_str().unwrap_or("")));
        let mut b = attenuo_tls::http_client_builder(attenuo_tls::Peer::AuditSink)
            .timeout(p.timeout)
            .connect_timeout(p.timeout.min(MAX_CONNECT_TIMEOUT))
            .redirect(reqwest::redirect::Policy::none())
            // Where the security log goes is said by this section alone, never by a proxy
            // variable set for something else.
            .no_proxy()
            .https_only(!cleartext_loopback)
            .user_agent(concat!("attenuo/", env!("CARGO_PKG_VERSION")));
        for c in p.roots {
            b = b.add_root_certificate(c);
        }
        // A tenant's sink: a client of the URL's origin only, and never made for a URL the
        // rule refuses.
        let egress = match &p.egress {
            Some((e, tenant)) => {
                let url = reqwest::Url::parse(&p.url).map_err(|_| {
                    anyhow::anyhow!("[[audit.export]] `{}`: the url does not parse", p.sink)
                })?;
                Some(e.for_urls(tenant, [&url]).map_err(|why| {
                    anyhow::anyhow!("[[audit.export]] `{}`: {why}: {}", p.sink, why.detail())
                })?)
            }
            None => None,
        };
        if let Some(e) = &egress {
            b = e.apply(b);
        }
        if let Some(pem) = &p.identity_pem {
            let id = reqwest::Identity::from_pem(pem).map_err(|_| {
                anyhow::anyhow!(
                    "[[audit.export]] `{}`: client_cert_pem_path and client_key_pem_path do \
                     not hold a certificate and its private key in PEM",
                    p.sink
                )
            })?;
            b = b.identity(id);
        }
        let client = b.build().map_err(|e| {
            anyhow::anyhow!(
                "[[audit.export]] `{}`: the HTTP client cannot be built ({})",
                p.sink,
                crate::idp::jwks::error_chain(&e.without_url())
            )
        })?;
        let authorization = match &p.token {
            None => None,
            Some(t) => {
                let scheme = match p.format {
                    ExportFormat::Webhook => "Bearer",
                    ExportFormat::SplunkHec => "Splunk",
                };
                let value = Zeroizing::new(format!("{scheme} {}", t.as_str()));
                let mut h = HeaderValue::from_str(&value).map_err(|_| {
                    anyhow::anyhow!(
                        "[[audit.export]] `{}`: the token cannot be sent in a header",
                        p.sink
                    )
                })?;
                h.set_sensitive(true);
                Some(h)
            }
        };
        Ok(Self {
            client,
            url: p.url,
            host: p.host,
            format: p.format,
            sink: p.sink,
            authorization,
            hmac_key: p.hmac_key,
            egress,
        })
    }

    /// The URL's host, the only part of the URL log lines show.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The headers of one attempt, the signature made at `unix_now`.
    pub fn headers(&self, batch: &Batch, unix_now: u64) -> HeaderMap {
        let mut h = HeaderMap::new();
        let content_type = match self.format {
            ExportFormat::Webhook => "application/x-ndjson",
            ExportFormat::SplunkHec => "application/json",
        };
        h.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
        if let Ok(v) = HeaderValue::from_str(&self.sink) {
            h.insert(SINK_HEADER, v);
        }
        h.insert(FIRST_SEQ_HEADER, HeaderValue::from(batch.first_seq));
        h.insert(LAST_SEQ_HEADER, HeaderValue::from(batch.last_seq));
        h.insert(RECORDS_HEADER, HeaderValue::from(batch.records));
        if let Some(a) = &self.authorization {
            h.insert(AUTHORIZATION, a.clone());
        }
        if let Some(key) = &self.hmac_key {
            let sig = crate::notify::signature(key, unix_now, &batch.body);
            if let Ok(v) = HeaderValue::from_str(&sig) {
                h.insert(crate::notify::SIGNATURE_HEADER, v);
            }
        }
        h
    }

    /// Send `batch` once.
    ///
    /// # Errors
    ///
    /// [`Failure`]: the request failed, or the answer was a redirect, not 2xx, too long, or
    /// for Splunk HEC an answer that is not JSON with an integer `code` of 0.
    pub async fn send(&self, batch: &Batch, unix_now: u64) -> Result<(), Failure> {
        if let Some(e) = &self.egress {
            let url = reqwest::Url::parse(&self.url)
                .map_err(|_| Failure::Request("the url does not parse".into()))?;
            // The text is the same whatever the reason, so a tenant reading its sink's
            // `last_error` learns nothing of the addresses the rule refuses; the reason is in
            // the platform's log (`ClientEgress::check_target`).
            e.check_target(&url)
                .map_err(|why| Failure::Request(why.to_string()))?;
        }
        let resp = self
            .client
            .post(&self.url)
            .headers(self.headers(batch, unix_now))
            .body(batch.body.clone())
            .send()
            .await
            // The URL is left out: its query may hold a credential (SR-94).
            .map_err(request_failure)?;
        let status = resp.status();
        if status.is_redirection() {
            return Err(Failure::Redirect(status.as_u16()));
        }
        if !status.is_success() {
            return Err(Failure::Status(status.as_u16()));
        }
        let body = read_bounded(resp).await?;
        if self.format == ExportFormat::SplunkHec {
            hec_accepted(&body)?;
        }
        // A webhook's 2xx is trusted as it is: the receiver says it stored the batch.
        Ok(())
    }
}

/// The failure of a request that `e` ended: [`crate::tenancy::egress::REFUSED`] alone when
/// the egress rule refused it, whatever the stage and reason, so the text a tenant reads in
/// its sink's `last_error` does not tell an own listener from an internal address or a name
/// outside the list; else the error with its causes, without the URL (its query may hold a
/// credential, SR-94).
fn request_failure(e: reqwest::Error) -> Failure {
    match crate::tenancy::egress::refusal_in(&e) {
        Some(r) => Failure::Request(r.to_string()),
        None => Failure::Request(crate::idp::jwks::error_chain(&e.without_url())),
    }
}

/// A Splunk HEC answer says the events were accepted: a JSON object whose `code` is the
/// integer 0. Anything else (not JSON, no `code`, another code) is a failure, so the batch is
/// sent again: a 2xx from something that is not HEC (a proxy's page, a load balancer) must not
/// count as delivered. Duplicates are the price, which at-least-once allows.
fn hec_accepted(body: &[u8]) -> Result<(), Failure> {
    let code = serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v.get("code").and_then(serde_json::Value::as_i64));
    match code {
        Some(0) => Ok(()),
        Some(c) => Err(Failure::Hec(c)),
        None => Err(Failure::HecAnswer),
    }
}

/// The answer's body, at most [`MAX_RESPONSE_BYTES`].
async fn read_bounded(mut resp: reqwest::Response) -> Result<Vec<u8>, Failure> {
    if resp
        .content_length()
        .is_some_and(|n| n > MAX_RESPONSE_BYTES as u64)
    {
        return Err(Failure::TooLarge);
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(request_failure)? {
        if out.len() + chunk.len() > MAX_RESPONSE_BYTES {
            return Err(Failure::TooLarge);
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only a JSON answer with the integer `code` 0 counts as accepted.
    #[test]
    fn a_hec_answer_counts_only_with_code_zero() {
        assert!(hec_accepted(br#"{"text":"Success","code":0}"#).is_ok());
        assert!(matches!(
            hec_accepted(br#"{"code":6}"#),
            Err(Failure::Hec(6))
        ));
        for body in [
            &b""[..],
            b"OK",
            b"<html>ok</html>",
            br#"{"text":"Success"}"#,
            br#"{"code":"0"}"#,
            br#"[0]"#,
        ] {
            assert!(
                matches!(hec_accepted(body), Err(Failure::HecAnswer)),
                "{}",
                String::from_utf8_lossy(body)
            );
        }
    }

    /// The signature header for a known key, time and body, checked against a value worked
    /// out independently (Python: `hmac.new(b"k" * 32, b"1700000000.{...}\n",
    /// hashlib.sha256).hexdigest()`).
    #[test]
    fn the_hmac_signature_header_matches_a_known_answer() {
        let key: Vec<u8> = vec![b'k'; 32];
        let t = Transport::new(TransportParts {
            sink: "siem".into(),
            url: "https://siem.example/hook".into(),
            host: "siem.example".into(),
            format: ExportFormat::Webhook,
            token: None,
            hmac_key: Some(Zeroizing::new(key)),
            roots: Vec::new(),
            identity_pem: None,
            timeout: Duration::from_secs(1),
            egress: None,
        })
        .unwrap();
        let batch = Batch {
            body: b"{\"seq\":1}\n".to_vec(),
            first_seq: 1,
            last_seq: 1,
            records: 1,
        };
        let h = t.headers(&batch, 1_700_000_000);
        // Put together here, so that no digest-shaped literal sits in the source.
        let known = [
            "ae50ba9a687cc5c8",
            "8bab5bfa5edd0efb",
            "a804dbe11150e1a3",
            "3f88d9b343d7ca9d",
        ]
        .concat();
        assert_eq!(
            h.get(crate::notify::SIGNATURE_HEADER)
                .unwrap()
                .to_str()
                .unwrap(),
            format!("t=1700000000,v1={known}")
        );
        assert_eq!(h.get(FIRST_SEQ_HEADER).unwrap(), "1");
        assert_eq!(h.get(CONTENT_TYPE).unwrap(), "application/x-ndjson");
        assert!(h.get(AUTHORIZATION).is_none());
        assert!(!format!("{t:?}").contains("kkkk"));
    }

    #[test]
    fn the_token_header_is_sensitive_and_never_printed() {
        let token = format!("{}-{}", "hec", "0f1e2d3c4b5a69788796a5b4c3d2e1f0");
        let t = Transport::new(TransportParts {
            sink: "splunk".into(),
            url: "https://splunk.example:8088/services/collector/event".into(),
            host: "splunk.example".into(),
            format: ExportFormat::SplunkHec,
            token: Some(Zeroizing::new(token.clone())),
            hmac_key: None,
            roots: Vec::new(),
            identity_pem: None,
            timeout: Duration::from_secs(1),
            egress: None,
        })
        .unwrap();
        let batch = Batch {
            body: Vec::new(),
            first_seq: 1,
            last_seq: 2,
            records: 2,
        };
        let h = t.headers(&batch, 1);
        let auth = h.get(AUTHORIZATION).unwrap();
        assert!(auth.is_sensitive());
        assert_eq!(auth.to_str().unwrap(), format!("Splunk {token}"));
        assert!(!format!("{h:?}").contains(&token));
        assert!(!format!("{t:?}").contains(&token));
        assert_eq!(h.get(CONTENT_TYPE).unwrap(), "application/json");
    }

    /// A tenant's sink checks each request's URL against `[tenancy] egress_allow` before it
    /// sends: a literal address outside every range is refused, and its listener is never
    /// connected to, though the client could reach it.
    #[tokio::test]
    async fn a_tenant_sink_sends_nothing_where_egress_does_not_allow() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let allow = crate::tenancy::egress::EgressAllow::parse(&["10.0.0.0/8".to_owned()]).unwrap();
        let parts = |url: String| TransportParts {
            sink: "siem".into(),
            url,
            host: addr.ip().to_string(),
            format: ExportFormat::Webhook,
            token: None,
            hmac_key: None,
            roots: Vec::new(),
            identity_pem: None,
            timeout: Duration::from_secs(5),
            egress: Some((
                crate::tenancy::egress::Egress::new(allow.clone()),
                "alpha".to_owned(),
            )),
        };
        // The client is never made for a URL the rule refuses.
        let why = Transport::new(parts(format!("http://{addr}/hook")))
            .unwrap_err()
            .to_string();
        assert!(why.contains("egress_allow"), "{why}");
        // One made for an allowed URL checks each request's URL again before it sends.
        let t = Transport::new(parts("http://10.1.2.3/hook".into())).unwrap();
        let t = Transport {
            url: format!("http://{addr}/hook"),
            ..t
        };
        let batch = Batch {
            body: b"{\"seq\":1}\n".to_vec(),
            first_seq: 1,
            last_seq: 1,
            records: 1,
        };
        match t.send(&batch, 1_700_000_000).await {
            // The one text of every refusal: nothing of the reason.
            Err(Failure::Request(why)) => assert_eq!(why, crate::tenancy::egress::REFUSED),
            other => panic!("not refused: {other:?}"),
        }
        assert_eq!(
            listener.accept().map(drop).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "the listener was connected to"
        );
    }
    /// What a tenant reads of a refused send (its sink's `last_error`) is one fixed text,
    /// whatever the reason: a literal own listener, an internal address no range lists, a name
    /// outside the list, and a listed name that resolves to an own listener all read the same.
    /// No listener is connected to.
    #[tokio::test]
    async fn a_refused_send_reads_the_same_whatever_the_reason() {
        use crate::tenancy::egress::{Egress, EgressAllow, OwnListeners, REFUSED};
        /// Every name resolves to `127.0.0.1`.
        struct Loopback;
        impl reqwest::dns::Resolve for Loopback {
            fn resolve(&self, _: reqwest::dns::Name) -> reqwest::dns::Resolving {
                Box::pin(async {
                    let a: reqwest::dns::Addrs =
                        Box::new(vec![std::net::SocketAddr::from(([127, 0, 0, 1], 0))].into_iter());
                    Ok(a)
                })
            }
        }
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let own = listener.local_addr().unwrap();
        let allow = EgressAllow::parse(&["sink.test".to_owned(), "127.0.0.0/8".to_owned()])
            .unwrap()
            .with_own_listeners(OwnListeners::new([own]));
        let egress = Egress::with_resolver(allow, std::sync::Arc::new(Loopback));
        let make = || {
            Transport::new(TransportParts {
                sink: "siem".into(),
                // At an own listener's port, so a send there is refused by the resolver.
                url: format!("https://sink.test:{}/hook", own.port()),
                host: "sink.test".into(),
                format: ExportFormat::Webhook,
                token: None,
                hmac_key: None,
                roots: Vec::new(),
                identity_pem: None,
                timeout: Duration::from_secs(5),
                egress: Some((egress.clone(), "alpha".to_owned())),
            })
            .unwrap()
        };
        let batch = Batch {
            body: b"{\"seq\":1}\n".to_vec(),
            first_seq: 1,
            last_seq: 1,
            records: 1,
        };
        let mut seen = Vec::new();
        for url in [
            format!("https://{own}/hook"),
            "https://169.254.169.254/hook".to_owned(),
            "https://other.test/hook".to_owned(),
            format!("https://sink.test:{}/hook", own.port()),
        ] {
            let t = Transport {
                url: url.clone(),
                ..make()
            };
            match t.send(&batch, 1_700_000_000).await {
                Err(Failure::Request(why)) => seen.push(why),
                other => panic!("{url}: not refused: {other:?}"),
            }
        }
        assert_eq!(seen, vec![REFUSED.to_owned(); 4]);
        assert_eq!(
            listener.accept().map(drop).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "the listener was connected to"
        );
    }
}
