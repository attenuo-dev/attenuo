//! `[tenancy] egress_allow`: where a tenant's URLs may lead (ADR-0039 section 2, "Egress").
//!
//! A team that owns its tenant's directory writes the URLs the server will fetch or call: IdP
//! and agent JWKS URLs, SPIFFE bundle URLs, upstreams, notifier webhooks, export sinks. Without
//! a bound that is a way to make the attenuo host reach its own network (A10). Two checks:
//!
//! 1. **At load** ([`EgressAllow::check_url`]): every URL of a `tenant.toml` must name a host
//!    the list allows by name (`idp.example.com`, or `*.example.com` for its subdomains), or a
//!    literal IP inside one of its CIDR ranges. `localhost` and names under `.localhost` count
//!    as the loopback addresses, since the key-fetch clients connect them there themselves.
//! 2. **At connect** ([`Egress::apply`] and [`Egress::check_target`]): a tenant's HTTP client
//!    resolves names through [`EgressResolver`], which refuses a name the list does not allow
//!    and keeps only the addresses inside its CIDR ranges, so a name that resolves elsewhere
//!    (DNS rebinding, or a record changed after load) is refused before any connection. A
//!    literal IP in a URL is never handed to a resolver, so [`Egress::check_target`] checks it
//!    before each request. The client follows no redirect and uses no proxy from the
//!    environment (the resolver would then check the proxy's name, not the target's).
//!
//! So a host name is reachable only when the list names it **and** a CIDR range holds the
//! addresses it resolves to.
//!
//! The default tenant is not subject to any of this: its config is the platform's.
//!
//! **Where it is used.** No client of a tenant other than the default is built yet: those
//! tenants are not routed until PR 8 of the multi-tenancy plan, and their notifiers and export
//! sinks start in PR 12. Those PRs build every tenant client from [`Egress::apply`] and call
//! [`Egress::check_target`] before each request.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};

/// Longest host name.
const MAX_NAME: usize = 253;

/// A parsed `[tenancy] egress_allow`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressAllow {
    names: Vec<NamePattern>,
    ranges: Vec<Cidr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum NamePattern {
    /// The name itself, lower case.
    Exact(String),
    /// Every name below this one (`*.example.com` is `.example.com`), not the name itself.
    Below(String),
}

/// An IP range: the address with its host bits cleared, and the prefix length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Cidr {
    net: IpAddr,
    prefix: u8,
}

/// An IPv4-mapped IPv6 address as the IPv4 address it stands for, anything else as it is.
fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

impl Cidr {
    fn parse(text: &str) -> Result<Self, String> {
        let (ip, prefix) = match text.split_once('/') {
            Some((ip, p)) => {
                let prefix: u8 = p
                    .parse()
                    .map_err(|_| format!("`{text}`: the prefix length is not a number"))?;
                (ip, Some(prefix))
            }
            None => (text, None),
        };
        let ip: IpAddr = ip
            .parse()
            .map_err(|_| format!("`{text}` is neither a host name nor an IP address or range"))?;
        let ip = canonical_ip(ip);
        let max = if ip.is_ipv4() { 32 } else { 128 };
        let prefix = prefix.unwrap_or(max);
        if prefix > max {
            return Err(format!("`{text}`: the prefix length is above {max}"));
        }
        Ok(Self {
            net: mask(ip, prefix),
            prefix,
        })
    }

    fn contains(&self, ip: IpAddr) -> bool {
        let ip = canonical_ip(ip);
        ip.is_ipv4() == self.net.is_ipv4() && mask(ip, self.prefix) == self.net
    }
}

/// `ip` with every bit after the first `prefix` cleared.
fn mask(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let bits = u32::from(v4);
            let m = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            IpAddr::V4((bits & m).into())
        }
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let m = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
            IpAddr::V6((bits & m).into())
        }
    }
}

/// Whether `name` is a host name: labels of `a-z`, `0-9` and `-`, 1 to 63 each, not starting
/// or ending with `-`, at most [`MAX_NAME`] in all.
fn is_host_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME
        && name.split('.').all(|l| {
            (1..=63).contains(&l.len())
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// Whether the key-fetch clients connect `name` to the loopback addresses themselves.
fn is_localhost(name: &str) -> bool {
    name == "localhost" || name.ends_with(".localhost")
}

impl EgressAllow {
    /// Parse the entries of `egress_allow`.
    ///
    /// # Errors
    ///
    /// The first entry that is not a host name, a `*.` wildcard of one, an IP address or a
    /// CIDR range; the message quotes it (it is the platform's own config).
    pub fn parse(entries: &[String]) -> Result<Self, String> {
        let mut out = Self {
            names: Vec::new(),
            ranges: Vec::new(),
        };
        for raw in entries {
            let entry = raw.trim().trim_end_matches('.').to_ascii_lowercase();
            if entry.is_empty() {
                return Err("an entry is empty".into());
            }
            if let Some(rest) = entry.strip_prefix("*.") {
                if !is_host_name(rest) {
                    return Err(format!("`{raw}` is not a wildcard of a host name"));
                }
                out.names.push(NamePattern::Below(format!(".{rest}")));
            } else if entry.contains('/') || entry.parse::<IpAddr>().is_ok() {
                out.ranges.push(Cidr::parse(&entry)?);
            } else if is_host_name(&entry) {
                out.names.push(NamePattern::Exact(entry));
            } else {
                return Err(format!(
                    "`{raw}` is neither a host name nor an IP address or range"
                ));
            }
        }
        Ok(out)
    }

    /// Whether the list allows the host name `name` (compared in lower case, without a
    /// trailing dot).
    pub fn allows_name(&self, name: &str) -> bool {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        self.names.iter().any(|p| match p {
            NamePattern::Exact(n) => *n == name,
            NamePattern::Below(suffix) => name.len() > suffix.len() && name.ends_with(suffix),
        })
    }

    /// Whether `ip` is inside one of the list's CIDR ranges.
    pub fn allows_address(&self, ip: IpAddr) -> bool {
        self.ranges.iter().any(|r| r.contains(ip))
    }

    /// The load-time check of one URL a tenant file names: it parses, is `http` or `https`,
    /// and its host is a name the list allows or a literal IP inside a range. `localhost` (and
    /// names under `.localhost`) must have both loopback addresses' ranges, `127.0.0.1` at
    /// least.
    ///
    /// # Errors
    ///
    /// Why not; the message names the host only, never the rest of the URL (a query or user
    /// info may hold a secret).
    pub fn check_url(&self, url: &str) -> Result<(), String> {
        let parsed =
            reqwest::Url::parse(url).map_err(|_| "it is not an absolute URL".to_owned())?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err("it is not an http or https URL".into());
        }
        self.check_host(&parsed)
    }

    fn check_host(&self, url: &reqwest::Url) -> Result<(), String> {
        // The parser prints an IP host in its normal form (IPv6 in brackets), and a domain in
        // lower case.
        let Some(host) = url.host_str() else {
            return Err("it has no host".into());
        };
        if let Some(v6) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
            let ip: IpAddr = v6
                .parse()
                .map_err(|_| "its host is not a valid IPv6 address".to_owned())?;
            return self.check_literal(ip);
        }
        if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
            return self.check_literal(IpAddr::V4(ip));
        }
        if is_localhost(host) {
            return if self.allows_address(IpAddr::from([127, 0, 0, 1])) {
                Ok(())
            } else {
                Err(format!(
                    "its host `{host}` is a loopback name, and [tenancy] egress_allow has no \
                     range holding 127.0.0.1"
                ))
            };
        }
        if self.allows_name(host) {
            Ok(())
        } else {
            Err(format!(
                "its host `{host}` is not in [tenancy] egress_allow"
            ))
        }
    }

    fn check_literal(&self, ip: IpAddr) -> Result<(), String> {
        if self.allows_address(ip) {
            Ok(())
        } else {
            Err(format!(
                "its address {ip} is in no range of [tenancy] egress_allow"
            ))
        }
    }
}

/// Why the egress check refused a connection, as a client error's source.
#[derive(Debug)]
pub struct EgressRefused(String);

impl std::fmt::Display for EgressRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "refused by [tenancy] egress_allow: {}", self.0)
    }
}

impl std::error::Error for EgressRefused {}

/// The system resolver, as a [`Resolve`]: `getaddrinfo` on the blocking pool.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemResolver;

impl Resolve for SystemResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> =
                tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}

/// The resolver of a tenant's HTTP client: a name the list does not allow is refused, and of
/// the addresses `inner` gives only those inside the list's ranges are kept; none left is a
/// refusal. So the client connects only where the list allows, whatever DNS says at connect.
pub struct EgressResolver {
    allow: Arc<EgressAllow>,
    inner: Arc<dyn Resolve>,
}

impl EgressResolver {
    /// A resolver that checks what `inner` answers against `allow`.
    pub fn new(allow: Arc<EgressAllow>, inner: Arc<dyn Resolve>) -> Self {
        Self { allow, inner }
    }
}

impl Resolve for EgressResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        if !self.allow.allows_name(&host) && !is_localhost(&host) {
            let refused = EgressRefused(format!("the host `{host}` is not listed"));
            return Box::pin(std::future::ready(Err(refused.into())));
        }
        let allow = Arc::clone(&self.allow);
        let pending = self.inner.resolve(name);
        Box::pin(async move {
            let kept: Vec<SocketAddr> = pending
                .await?
                .filter(|a| allow.allows_address(a.ip()))
                .collect();
            if kept.is_empty() {
                return Err(EgressRefused(format!(
                    "the host `{host}` resolves to no address inside its ranges"
                ))
                .into());
            }
            Ok(Box::new(kept.into_iter()) as Addrs)
        })
    }
}

/// The egress rule of the tenants: the parsed list and the resolver tenant clients use.
#[derive(Clone)]
pub struct Egress {
    allow: Arc<EgressAllow>,
    resolver: Arc<dyn Resolve>,
}

impl std::fmt::Debug for Egress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Egress")
            .field("allow", &self.allow)
            .finish()
    }
}

impl Egress {
    /// The rule of `allow`, resolving names with the system resolver.
    pub fn new(allow: EgressAllow) -> Self {
        Self::with_resolver(allow, Arc::new(SystemResolver))
    }

    /// The rule of `allow`, resolving names with `inner` (tests answer from a table).
    pub fn with_resolver(allow: EgressAllow, inner: Arc<dyn Resolve>) -> Self {
        Self {
            allow: Arc::new(allow),
            resolver: inner,
        }
    }

    /// The allow list.
    pub fn allow(&self) -> &EgressAllow {
        &self.allow
    }

    /// `builder` as a tenant client: names resolved through [`EgressResolver`], no redirect
    /// followed (a redirect would lead to a URL no load-time check saw), and no proxy from the
    /// environment (the resolver would check the proxy's name instead of the target's). The
    /// caller adds no `resolve_to_addrs` override after this (it would skip the resolver), and
    /// calls [`check_target`](Self::check_target) before each request.
    pub fn apply(&self, builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
        builder
            .dns_resolver(Arc::new(EgressResolver::new(
                Arc::clone(&self.allow),
                Arc::clone(&self.resolver),
            )))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
    }

    /// The connect-time check of a request's URL that no resolver sees: a literal IP host must
    /// be inside a range, and a loopback name (which the key-fetch clients connect to the
    /// loopback addresses without a resolver) needs a range holding `127.0.0.1`. A name is
    /// checked by the resolver, and here too, so a URL learnt at run time (a JWKS location
    /// from a discovery document) is refused before the request is built.
    ///
    /// # Errors
    ///
    /// Why the URL may not be fetched, naming its host only.
    pub fn check_target(&self, url: &reqwest::Url) -> Result<(), EgressRefused> {
        if !matches!(url.scheme(), "http" | "https") {
            return Err(EgressRefused("not an http or https URL".into()));
        }
        self.allow.check_host(url).map_err(EgressRefused)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn allow(entries: &[&str]) -> EgressAllow {
        EgressAllow::parse(&entries.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>()).unwrap()
    }

    #[test]
    fn entries_parse_or_are_refused() {
        let a = allow(&[
            "IdP.Example.com.",
            "*.corp.example",
            "10.20.0.0/16",
            "192.0.2.7",
            "2001:db8::/32",
        ]);
        assert!(a.allows_name("idp.example.com"));
        assert!(a.allows_name("IDP.example.com."));
        assert!(!a.allows_name("example.com"));
        assert!(!a.allows_name("evil-idp.example.com"));
        assert!(a.allows_name("a.corp.example"));
        assert!(a.allows_name("a.b.corp.example"));
        // A wildcard covers names below, never the name itself or a look-alike.
        assert!(!a.allows_name("corp.example"));
        assert!(!a.allows_name("evilcorp.example"));
        assert!(a.allows_address("10.20.255.1".parse().unwrap()));
        assert!(!a.allows_address("10.21.0.1".parse().unwrap()));
        assert!(a.allows_address("192.0.2.7".parse().unwrap()));
        assert!(!a.allows_address("192.0.2.8".parse().unwrap()));
        assert!(a.allows_address("2001:db8::1".parse().unwrap()));
        // An IPv4-mapped IPv6 address is the IPv4 address.
        assert!(a.allows_address("::ffff:10.20.0.1".parse().unwrap()));
        assert!(!a.allows_address("::ffff:10.21.0.1".parse().unwrap()));
        for bad in [
            "",
            "a b",
            "*",
            "*.",
            "10.0.0.0/33",
            "::/129",
            "x/8",
            "-a.example",
            "a..b",
        ] {
            let e = EgressAllow::parse(&[bad.to_owned()]).unwrap_err();
            assert!(!e.is_empty(), "{bad}");
        }
        // A range with host bits set covers its network.
        let a = allow(&["10.1.2.3/8"]);
        assert!(a.allows_address("10.200.0.1".parse().unwrap()));
        let a = allow(&["0.0.0.0/0"]);
        assert!(a.allows_address("203.0.113.1".parse().unwrap()));
        assert!(!a.allows_address("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn urls_are_checked_by_name_or_literal_address() {
        let a = allow(&["idp.example.com", "10.0.0.0/8"]);
        a.check_url("https://idp.example.com/jwks").unwrap();
        a.check_url("https://IDP.EXAMPLE.COM:8443/x?q=1").unwrap();
        a.check_url("http://10.1.2.3/hook").unwrap();
        a.check_url("http://[::ffff:10.1.2.3]/hook").unwrap();
        let e = a.check_url("https://other.example.com/jwks").unwrap_err();
        assert!(
            e.contains("`other.example.com` is not in [tenancy] egress_allow"),
            "{e}"
        );
        // The message names the host, never the rest of the URL.
        let e = a
            .check_url("https://user:pw@other.example.com/p?token=abc")
            .unwrap_err();
        assert!(!e.contains("abc") && !e.contains("pw"), "{e}");
        let e = a.check_url("http://192.168.1.1/").unwrap_err();
        assert!(e.contains("192.168.1.1 is in no range"), "{e}");
        let e = a.check_url("http://[fd00::1]/").unwrap_err();
        assert!(e.contains("in no range"), "{e}");
        // Loopback names stand for the loopback addresses.
        let e = a.check_url("http://localhost:9000/").unwrap_err();
        assert!(e.contains("loopback name"), "{e}");
        allow(&["127.0.0.0/8"])
            .check_url("http://localhost:9000/")
            .unwrap();
        assert!(a.check_url("ftp://idp.example.com/").is_err());
        assert!(a.check_url("not a url").is_err());
        assert!(a.check_url("file:///etc/passwd").is_err());
    }

    /// A resolver that answers from a table, and counts its lookups.
    struct Table(HashMap<String, Vec<IpAddr>>, AtomicUsize);

    impl Resolve for Table {
        fn resolve(&self, name: Name) -> Resolving {
            self.1.fetch_add(1, Ordering::SeqCst);
            let addrs: Vec<SocketAddr> = self
                .0
                .get(name.as_str())
                .into_iter()
                .flatten()
                .map(|ip| SocketAddr::new(*ip, 0))
                .collect();
            Box::pin(std::future::ready(Ok(Box::new(addrs.into_iter()) as Addrs)))
        }
    }

    /// A listener that answers every request with `response` and counts its connections.
    async fn listener(response: &'static str) -> (u16, Arc<AtomicUsize>) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&hits);
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                counted.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(response.as_bytes()).await;
                let _ = s.shutdown().await;
            }
        });
        (port, hits)
    }

    const OK: &str = "HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok";

    fn egress(entries: &[&str], table: &[(&str, IpAddr)]) -> (Egress, Arc<Table>) {
        let mut map: HashMap<String, Vec<IpAddr>> = HashMap::new();
        for (n, ip) in table {
            map.entry((*n).to_owned()).or_default().push(*ip);
        }
        let t = Arc::new(Table(map, AtomicUsize::new(0)));
        (Egress::with_resolver(allow(entries), t.clone()), t)
    }

    fn client(e: &Egress) -> reqwest::Client {
        e.apply(reqwest::Client::builder()).build().unwrap()
    }

    /// A listed name that resolves inside a range is reached; the same name resolving outside
    /// every range (DNS rebinding) is refused at connect, and nothing connects.
    #[tokio::test]
    async fn a_name_that_resolves_outside_the_ranges_is_refused_at_connect() {
        let (port, hits) = listener(OK).await;
        let loopback = IpAddr::from([127, 0, 0, 1]);
        let (good, _) = egress(&["ok.test", "127.0.0.0/8"], &[("ok.test", loopback)]);
        let url = format!("http://ok.test:{port}/");
        good.check_target(&reqwest::Url::parse(&url).unwrap())
            .unwrap();
        let r = client(&good).get(&url).send().await.unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // The name passes the load-time check (it is listed), but resolves outside the ranges.
        let (rebound, lookups) = egress(&["ok.test", "10.0.0.0/8"], &[("ok.test", loopback)]);
        rebound.allow().check_url(&url).unwrap();
        let e = client(&rebound).get(&url).send().await.unwrap_err();
        let chain = crate::idp::jwks::error_chain(&e);
        assert!(
            chain.contains("resolves to no address inside its ranges"),
            "{chain}"
        );
        assert_eq!(lookups.1.load(Ordering::SeqCst), 1);
        assert_eq!(hits.load(Ordering::SeqCst), 1, "nothing connected");

        // Of several addresses only those inside a range are used.
        let (mixed, _) = egress(
            &["ok.test", "127.0.0.1/32"],
            &[
                ("ok.test", IpAddr::from([10, 9, 9, 9])),
                ("ok.test", loopback),
            ],
        );
        let r = client(&mixed).get(&url).send().await.unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(hits.load(Ordering::SeqCst), 2);

        // A name not listed is refused before it is looked up.
        let (unlisted, lookups) = egress(&["127.0.0.0/8"], &[("ok.test", loopback)]);
        let e = client(&unlisted).get(&url).send().await.unwrap_err();
        assert!(crate::idp::jwks::error_chain(&e).contains("is not listed"));
        assert_eq!(lookups.1.load(Ordering::SeqCst), 0);
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }

    /// A literal address never reaches a resolver, so `check_target` refuses it before the
    /// request; a URL learnt at run time is checked the same way.
    #[tokio::test]
    async fn a_literal_address_outside_the_ranges_is_refused_before_the_request() {
        let (port, hits) = listener(OK).await;
        let (e, _) = egress(&["ok.test", "10.0.0.0/8"], &[]);
        let url = reqwest::Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap();
        let refused = e.check_target(&url).unwrap_err().to_string();
        assert!(refused.contains("127.0.0.1 is in no range"), "{refused}");
        let url = reqwest::Url::parse(&format!("http://localhost:{port}/")).unwrap();
        assert!(e.check_target(&url).is_err());
        let url = reqwest::Url::parse("http://other.test/").unwrap();
        assert!(e.check_target(&url).is_err());
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    /// A redirect is never followed, so it cannot lead out of the list: the client gets the
    /// redirect itself, and its target is never asked.
    #[tokio::test]
    async fn a_redirect_out_of_the_list_is_not_followed() {
        let (target, target_hits) = listener(OK).await;
        let redirect: &'static str = Box::leak(
            format!(
                "HTTP/1.1 302 Found\r\nlocation: http://elsewhere.test:{target}/\r\n\
                 content-length: 0\r\nconnection: close\r\n\r\n"
            )
            .into_boxed_str(),
        );
        let (port, hits) = listener(redirect).await;
        let loopback = IpAddr::from([127, 0, 0, 1]);
        let (e, _) = egress(
            &["ok.test", "elsewhere.test", "127.0.0.0/8"],
            &[("ok.test", loopback), ("elsewhere.test", loopback)],
        );
        let r = client(&e)
            .get(format!("http://ok.test:{port}/"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 302);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert_eq!(
            target_hits.load(Ordering::SeqCst),
            0,
            "the redirect was not followed"
        );
    }
}
