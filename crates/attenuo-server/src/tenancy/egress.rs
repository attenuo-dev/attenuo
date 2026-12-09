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
//! 2. **At connect** ([`ClientEgress::apply`] and [`ClientEgress::check_target`]): a
//!    tenant's HTTP client resolves names through [`EgressResolver`], which refuses a name
//!    the list does not allow and, of the addresses a listed name resolves to, keeps each one
//!    that is inside a listed CIDR range **or** is a public address ([`is_public`]). A name
//!    that resolves to an internal address (DNS rebinding, or a record changed after load) is
//!    refused before any connection, unless the operator listed that range. A literal IP in a
//!    URL is never handed to a resolver, so [`Egress::check_target`] checks it before each
//!    request: it needs a listed range, public or not. The client follows no redirect and
//!    uses no proxy from the environment (the resolver would then check the proxy's name, not
//!    the target's).
//!
//! So a listed name reaches the public internet without its provider's address ranges being
//! listed (nobody can keep those right), and reaches a private, loopback, link-local or other
//! non-public address only through a listed range. `localhost` and names under `.localhost`
//! always need a listed range.
//!
//! **The server's own listeners** ([`OwnListeners`]) are refused whatever the list says, and
//! before any connection to one is opened: a literal address or a loopback name with a
//! listener's port, at load and before each request ([`Egress::check_target`]); and an address
//! a name resolves to, in the resolver. The resolver needs the port to tell, and a name gives
//! none: so every tenant client is bound to the origins (scheme, host and port) it sends to
//! ([`Egress::for_urls`], [`Egress::for_fetches`]), its resolver drops each address that is
//! an own listener at the port of the name's origins, and [`ClientEgress::check_target`]
//! refuses a URL whose origin is not the client's. A listener on the unspecified address is
//! reached by every address of this host. No TCP connection is opened to an own listener, so
//! no TLS handshake reaches one either. A second layer stays under it ([`OwnListenerLayer`]):
//! a connection whose peer is an own listener is dropped before a request is written.
//! [`EgressCounters`] counts each refusal by where it was made.
//!
//! The default tenant is not subject to any of this: its config is the platform's.
//!
//! **Where it is used.** Every client of a tenant other than the default is built from a
//! [`ClientEgress`], and each request's URL is checked with [`ClientEgress::check_target`]
//! first: the key fetches and upstreams of its state (PR 8 of the multi-tenancy plan), and
//! its notifiers and export sinks (PR 12, `crate::tenancy::workers`). A notifier, a sink and
//! the upstreams are bound to the origins of their URLs when they are made; the key fetches
//! of one tenant state learn theirs as they fetch, a key URL named by a discovery document
//! included.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};

/// Longest host name.
const MAX_NAME: usize = 253;

/// A parsed `[tenancy] egress_allow`, with the server's own listeners, which no tenant URL
/// may reach whatever the list says ([`OwnListeners`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressAllow {
    names: Vec<NamePattern>,
    ranges: Vec<Cidr>,
    own: OwnListeners,
}

/// The socket addresses this server listens on (`[server] listen`,
/// `[server.forwarded_client_cert] listen`, `[admin] listen`, and the metrics and console
/// listeners when they are on). A tenant's URL may not lead to one: a tenant upstream there
/// would send the platform a request with a header of the tenant's choosing from the
/// platform's own host. A listener on port 0 is left out (its port is chosen at bind).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OwnListeners(Vec<SocketAddr>);

impl OwnListeners {
    /// The listeners at `addrs`.
    pub fn new(addrs: impl IntoIterator<Item = SocketAddr>) -> Self {
        Self(
            addrs
                .into_iter()
                .filter(|a| a.port() != 0)
                .map(|a| SocketAddr::new(canonical_ip(a.ip()), a.port()))
                .collect(),
        )
    }

    /// The listeners `config` binds.
    pub fn of(config: &crate::config::Config) -> Self {
        let mut addrs = vec![config.server.listen];
        if let Some(fwd) = &config.server.forwarded_client_cert {
            addrs.push(fwd.listen);
        }
        if let Some(admin) = config.admin.listen {
            addrs.push(admin);
        }
        if config.metrics.enabled {
            addrs.push(config.metrics.listen);
        }
        if config.admin_ui.enabled {
            addrs.push(config.admin_ui.listen);
        }
        Self::new(addrs)
    }

    /// Whether a connection to `to` reaches one of the listeners: the same address and port;
    /// a listener on the unspecified address (`0.0.0.0` or `::`) and an address of this host
    /// (loopback, or an address of one of its interfaces, `is_this_host`) with its port; or
    /// the unspecified address itself with the port of any listener (a connection to it goes
    /// to this host).
    pub fn reached_by(&self, to: SocketAddr) -> bool {
        self.reached_by_with(to, &interface_addrs)
    }

    /// [`reached_by`](Self::reached_by) with the addresses of this host's interfaces read by
    /// `host` (tests give a list of their own).
    fn reached_by_with(
        &self,
        to: SocketAddr,
        host: &dyn Fn() -> std::io::Result<Vec<IpAddr>>,
    ) -> bool {
        let ip = canonical_ip(to.ip());
        self.0.iter().any(|l| {
            l.port() == to.port()
                && (l.ip() == ip
                    || ip.is_unspecified()
                    || (l.ip().is_unspecified() && is_this_host(ip, host)))
        })
    }
}

/// The addresses of this host's interfaces, link-local ones included, read anew at each call:
/// an address added or removed while the server runs counts from the next check on.
fn interface_addrs() -> std::io::Result<Vec<IpAddr>> {
    Ok(if_addrs::get_if_addrs()?
        .into_iter()
        .map(|i| i.ip())
        .collect())
}

/// Whether `ip` (canonical, [`canonical_ip`]) is an address of this host: loopback, the
/// unspecified address, or an address of one of its interfaces as `host` reads them. It is
/// not decided by binding a socket to `ip`: with non-local binds allowed
/// (`net.ipv4.ip_nonlocal_bind`, `IP_FREEBIND`) a bind to any address succeeds. When the
/// interfaces cannot be read, only loopback and the unspecified address count, and a warning
/// is logged at most once per [`HOST_ADDRS_WARN_EVERY`].
fn is_this_host(ip: IpAddr, host: &dyn Fn() -> std::io::Result<Vec<IpAddr>>) -> bool {
    if ip.is_loopback() || ip.is_unspecified() {
        return true;
    }
    match host() {
        Ok(addrs) => addrs.into_iter().any(|a| canonical_ip(a) == ip),
        Err(e) => {
            warn_host_addrs_unread(&e);
            false
        }
    }
}

/// The shortest time between two warnings that this host's interfaces cannot be read.
const HOST_ADDRS_WARN_EVERY: std::time::Duration = std::time::Duration::from_secs(600);

/// When that warning was last logged.
static HOST_ADDRS_WARNED: std::sync::Mutex<Option<std::time::Instant>> =
    std::sync::Mutex::new(None);

fn warn_host_addrs_unread(e: &std::io::Error) {
    let now = std::time::Instant::now();
    let mut last = HOST_ADDRS_WARNED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if last.is_some_and(|t| now.duration_since(t) < HOST_ADDRS_WARN_EVERY) {
        return;
    }
    *last = Some(now);
    tracing::warn!(
        error = %e,
        "this host's interface addresses cannot be read; a tenant URL is checked against a \
         listener on the unspecified address by loopback addresses only"
    );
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

/// Whether `ip` is a public address: one a listed name may resolve to without a listed range.
/// Everything is public except an explicit deny set. IPv4: `0.0.0.0/8` (unspecified, "this
/// network"), loopback `127.0.0.0/8`, the RFC 1918 ranges, link-local `169.254.0.0/16` (the
/// cloud metadata address included), CGNAT `100.64.0.0/10`, `192.0.0.0/24`, the documentation
/// ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), benchmarking
/// `198.18.0.0/15`, multicast `224.0.0.0/4`, and `240.0.0.0/4` with the broadcast address.
/// IPv6: unspecified and loopback, the IPv4-compatible `::/96`, discard-only `100::/64`,
/// unique local `fc00::/7`, link-local `fe80::/10`, site-local `fec0::/10`, multicast
/// `ff00::/8`, documentation `2001:db8::/32`, benchmarking `2001:2::/48`, Teredo `2001::/32`
/// (its client address is hidden) and the local-use NAT64 `64:ff9b:1::/48`. An IPv6 address
/// that carries an IPv4 address (IPv4-mapped `::ffff:0:0/96`, NAT64 `64:ff9b::/96`, 6to4
/// `2002::/16`) is public only when the IPv4 address is.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let seg = v6.segments();
            let embedded = |b: u128| std::net::Ipv4Addr::from((b & 0xffff_ffff) as u32);
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_v4(v4);
            }
            // NAT64 well-known prefix 64:ff9b::/96: the low 32 bits.
            if bits >> 32 == 0x0064_ff9b_0000_0000_0000_0000 {
                return is_public_v4(embedded(bits));
            }
            // 6to4 2002::/16: bits 16 to 48.
            if seg[0] == 0x2002 {
                return is_public_v4(embedded(bits >> 80));
            }
            let denied: &[(u128, u8)] = &[
                (0, 96),                                         // ::/96, :: and ::1 included
                (0x0100_0000_0000_0000_0000_0000_0000_0000, 64), // discard-only 100::/64
                (0x0064_ff9b_0001_0000_0000_0000_0000_0000, 48), // local-use NAT64
                (0xfc00_0000_0000_0000_0000_0000_0000_0000, 7),  // unique local
                (0xfe80_0000_0000_0000_0000_0000_0000_0000, 10), // link-local
                (0xfec0_0000_0000_0000_0000_0000_0000_0000, 10), // site-local
                (0xff00_0000_0000_0000_0000_0000_0000_0000, 8),  // multicast
                (0x2001_0db8_0000_0000_0000_0000_0000_0000, 32), // documentation
                (0x2001_0002_0000_0000_0000_0000_0000_0000, 48), // benchmarking
                (0x2001_0000_0000_0000_0000_0000_0000_0000, 32), // Teredo
            ];
            !denied.iter().any(|(net, prefix)| {
                bits >> (128 - u32::from(*prefix)) == net >> (128 - u32::from(*prefix))
            })
        }
    }
}

fn is_public_v4(v4: std::net::Ipv4Addr) -> bool {
    let bits = u32::from(v4);
    let denied: &[(u32, u8)] = &[
        (0x0000_0000, 8),  // 0.0.0.0/8: unspecified, "this network"
        (0x7f00_0000, 8),  // loopback
        (0x0a00_0000, 8),  // RFC 1918
        (0xac10_0000, 12), // RFC 1918
        (0xc0a8_0000, 16), // RFC 1918
        (0xa9fe_0000, 16), // link-local, the metadata address 169.254.169.254 included
        (0x6440_0000, 10), // CGNAT
        (0xc000_0000, 24), // IETF protocol assignments
        (0xc000_0200, 24), // documentation TEST-NET-1
        (0xc633_6400, 24), // documentation TEST-NET-2
        (0xcb00_7100, 24), // documentation TEST-NET-3
        (0xc612_0000, 15), // benchmarking
        (0xe000_0000, 4),  // multicast
        (0xf000_0000, 4),  // 240/4, the broadcast address included
    ];
    !denied
        .iter()
        .any(|(net, prefix)| bits >> (32 - u32::from(*prefix)) == net >> (32 - u32::from(*prefix)))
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

/// `name` as every check compares it: one trailing dot dropped (`localhost.` is `localhost`
/// in DNS), in lower case.
fn normal_name(name: &str) -> String {
    name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase()
}

/// Whether the key-fetch clients connect `name` to the loopback addresses themselves, in any
/// case and with or without a trailing dot.
fn is_localhost(name: &str) -> bool {
    let name = normal_name(name);
    name == "localhost" || name.ends_with(".localhost")
}

/// Why a URL's host was refused, and whether it was for being one of the server's own
/// listeners (counted at the stage `target`).
struct HostRefused {
    own: bool,
    why: String,
}

impl HostRefused {
    fn other(why: String) -> Self {
        Self { own: false, why }
    }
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
            own: OwnListeners::default(),
        };
        for raw in entries {
            let entry = normal_name(raw.trim());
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

    /// The list, refusing also every URL that reaches one of `own`, the server's listeners.
    #[must_use]
    pub fn with_own_listeners(mut self, own: OwnListeners) -> Self {
        self.own = own;
        self
    }

    /// The server's own listeners, which no tenant URL may reach.
    pub fn own_listeners(&self) -> &OwnListeners {
        &self.own
    }

    /// Whether the list allows the host name `name` (compared in lower case, without one
    /// trailing dot, as `is_localhost` compares it).
    pub fn allows_name(&self, name: &str) -> bool {
        let name = normal_name(name);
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
    /// least. A literal address or a loopback name with the port of one of the server's own
    /// listeners that it reaches ([`OwnListeners::reached_by`]) is refused whatever the list
    /// says; a name that resolves to one is refused at connect.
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
        self.check_host_why(&parsed).map_err(|r| r.why)
    }

    /// The host check of [`check_url`](Self::check_url) and [`Egress::check_target`].
    fn check_host_why(&self, url: &reqwest::Url) -> Result<(), HostRefused> {
        // The parser prints an IP host in its normal form (IPv6 in brackets), and a domain in
        // lower case.
        let Some(host) = url.host_str() else {
            return Err(HostRefused::other("it has no host".into()));
        };
        let port = url.port_or_known_default().unwrap_or(0);
        if let Some(v6) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
            let ip: IpAddr = v6
                .parse()
                .map_err(|_| HostRefused::other("its host is not a valid IPv6 address".into()))?;
            self.check_own(ip, port)?;
            return self.check_literal(ip).map_err(HostRefused::other);
        }
        if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
            self.check_own(IpAddr::V4(ip), port)?;
            return self
                .check_literal(IpAddr::V4(ip))
                .map_err(HostRefused::other);
        }
        if is_localhost(host) {
            for ip in [
                IpAddr::from([127, 0, 0, 1]),
                IpAddr::from([0u16, 0, 0, 0, 0, 0, 0, 1]),
            ] {
                self.check_own(ip, port)?;
            }
            return if self.allows_address(IpAddr::from([127, 0, 0, 1])) {
                Ok(())
            } else {
                Err(HostRefused::other(format!(
                    "its host `{host}` is a loopback name, and [tenancy] egress_allow has no \
                     range holding 127.0.0.1"
                )))
            };
        }
        if self.allows_name(host) {
            Ok(())
        } else {
            Err(HostRefused::other(format!(
                "its host `{host}` is not in [tenancy] egress_allow"
            )))
        }
    }

    /// `Err` when `ip` and `port` reach one of the server's own listeners.
    fn check_own(&self, ip: IpAddr, port: u16) -> Result<(), HostRefused> {
        if self.own.reached_by(SocketAddr::new(ip, port)) {
            Err(HostRefused {
                own: true,
                why: format!("its address {ip} port {port} is one of this server's own listeners"),
            })
        } else {
            Ok(())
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

/// Where a tenant client sends its requests: the scheme, the host as every check compares it
/// (lower case, one trailing dot dropped; an IPv6 address in brackets) and the port, the
/// scheme's own when the URL names none.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Origin {
    scheme: String,
    host: String,
    port: u16,
}

impl Origin {
    /// The origin of `url`.
    ///
    /// # Errors
    ///
    /// The URL has no host or no port (a scheme other than `http` or `https`).
    pub fn of(url: &reqwest::Url) -> Result<Self, EgressRefused> {
        let host = url
            .host_str()
            .ok_or_else(|| EgressRefused("the URL has no host".into()))?;
        let port = url
            .port_or_known_default()
            .ok_or_else(|| EgressRefused("the URL has no port".into()))?;
        Ok(Self {
            scheme: url.scheme().to_owned(),
            host: normal_name(host),
            port,
        })
    }
}

/// The most origins the key-fetch clients of one tenant state learn
/// ([`Egress::for_fetches`]): a discovery document can name a key URL at an origin of its
/// own, and each one is learnt once. Past this a new origin is refused.
pub const MAX_LEARNT_ORIGINS: usize = 64;

/// The origins a set of tenant clients is bound to ([`ClientEgress`]).
#[derive(Debug)]
struct Origins {
    set: std::sync::Mutex<std::collections::BTreeSet<Origin>>,
    /// Whether an origin outside the set is added when a URL is checked (the key fetches),
    /// up to [`MAX_LEARNT_ORIGINS`]; otherwise it is refused.
    learns: bool,
}

impl Origins {
    fn lock(&self) -> std::sync::MutexGuard<'_, std::collections::BTreeSet<Origin>> {
        self.set
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The ports the set holds for the host name `name`.
    fn ports_of(&self, name: &str) -> Vec<u16> {
        let name = normal_name(name);
        self.lock()
            .iter()
            .filter(|o| o.host == name)
            .map(|o| o.port)
            .collect()
    }

    /// `Ok` when `origin` is in the set, or was added to it now.
    fn admit(&self, origin: Origin) -> Result<(), EgressRefused> {
        let mut set = self.lock();
        if set.contains(&origin) {
            return Ok(());
        }
        if self.learns && set.len() < MAX_LEARNT_ORIGINS {
            set.insert(origin);
            return Ok(());
        }
        Err(EgressRefused(format!(
            "the host `{}` port {} is not an origin this client was made for",
            origin.host, origin.port
        )))
    }
}

/// How many connections to one of the server's own listeners the egress check refused, by
/// where: at `resolve` (an address a name resolved to, dropped before any connection), at
/// `target` (a URL's literal address or loopback name, before the request) and at `connect`
/// (a connection whose peer is one, dropped before anything is written on it).
#[derive(Debug, Default)]
pub struct EgressCounters {
    resolve: std::sync::atomic::AtomicU64,
    target: std::sync::atomic::AtomicU64,
    connect: std::sync::atomic::AtomicU64,
}

impl EgressCounters {
    /// Each stage with its count, in a fixed order.
    pub fn by_stage(&self) -> [(&'static str, u64); 3] {
        use std::sync::atomic::Ordering::Relaxed;
        [
            ("resolve", self.resolve.load(Relaxed)),
            ("target", self.target.load(Relaxed)),
            ("connect", self.connect.load(Relaxed)),
        ]
    }

    fn count(stage: &std::sync::atomic::AtomicU64) {
        stage.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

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

/// The resolver of a tenant's HTTP client ([`ClientEgress::apply`]). A name that is not the
/// host of one of the client's origins is refused before it is looked up, and so is a name
/// the list does not allow. Of the addresses `inner` gives, only those inside the list's
/// ranges, or public ([`is_public`]) for a name the list names, are kept; a `localhost` name
/// needs a range. Then every address that is one of the server's own listeners at the port
/// of one of the client's origins of that name is dropped ([`OwnListeners::reached_by`]).
/// None left is a refusal. The client connects only to the addresses this returns, so it
/// connects only where the list allows and never to an own listener, whatever DNS says: no
/// TCP connection is opened, and so no TLS handshake is made.
pub struct EgressResolver {
    allow: Arc<EgressAllow>,
    inner: Arc<dyn Resolve>,
    origins: Arc<Origins>,
    counters: Arc<EgressCounters>,
}

impl Resolve for EgressResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = normal_name(name.as_str());
        let ports = self.origins.ports_of(&host);
        if ports.is_empty() {
            let refused = EgressRefused(format!(
                "the host `{host}` is not an origin this client was made for"
            ));
            return Box::pin(std::future::ready(Err(refused.into())));
        }
        let named = self.allow.allows_name(&host) && !is_localhost(&host);
        if !named && !is_localhost(&host) {
            let refused = EgressRefused(format!("the host `{host}` is not listed"));
            return Box::pin(std::future::ready(Err(refused.into())));
        }
        let allow = Arc::clone(&self.allow);
        let counters = Arc::clone(&self.counters);
        let pending = self.inner.resolve(name);
        Box::pin(async move {
            let allowed: Vec<SocketAddr> = pending
                .await?
                .filter(|a| allow.allows_address(a.ip()) || (named && is_public(a.ip())))
                .collect();
            if allowed.is_empty() {
                return Err(EgressRefused(format!(
                    "the host `{host}` resolves to no public address and none inside its ranges"
                ))
                .into());
            }
            let own = allow.own_listeners();
            let kept: Vec<SocketAddr> = allowed
                .iter()
                .copied()
                .filter(|a| {
                    !ports
                        .iter()
                        .any(|p| own.reached_by(SocketAddr::new(a.ip(), *p)))
                })
                .collect();
            if kept.len() < allowed.len() {
                EgressCounters::count(&counters.resolve);
            }
            if kept.is_empty() {
                return Err(EgressRefused(format!(
                    "the host `{host}` resolves only to this server's own listeners"
                ))
                .into());
            }
            Ok(Box::new(kept.into_iter()) as Addrs)
        })
    }
}

/// The egress rule of the tenants: the parsed list, the resolver tenant clients use, and the
/// counts of what it refused for being one of the server's own listeners.
#[derive(Clone)]
pub struct Egress {
    allow: Arc<EgressAllow>,
    resolver: Arc<dyn Resolve>,
    counters: Arc<EgressCounters>,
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
            counters: Arc::default(),
        }
    }

    /// The allow list.
    pub fn allow(&self) -> &EgressAllow {
        &self.allow
    }

    /// The counts of connections to an own listener refused, for the metrics.
    pub fn counters(&self) -> Arc<EgressCounters> {
        Arc::clone(&self.counters)
    }

    /// The rule for clients that send to the origins of `urls` only: each URL is checked
    /// first ([`check_target`](Self::check_target)), so a client is never made for an origin
    /// the rule refuses. For a client whose URLs are known when it is made: a notifier, an
    /// export sink, a tenant's upstreams.
    ///
    /// # Errors
    ///
    /// The first URL the rule refuses.
    pub fn for_urls<'a>(
        &self,
        urls: impl IntoIterator<Item = &'a reqwest::Url>,
    ) -> Result<ClientEgress, EgressRefused> {
        let mut set = std::collections::BTreeSet::new();
        for url in urls {
            self.check_target(url)?;
            set.insert(Origin::of(url)?);
        }
        Ok(self.bound(set, false))
    }

    /// The rule for the key-fetch clients of one tenant state, whose URLs are learnt as they
    /// are fetched (a key URL named by a discovery document): each URL's origin is added when
    /// [`ClientEgress::check_target`] passes it, up to [`MAX_LEARNT_ORIGINS`], and a name is
    /// resolved only once one of its origins was added.
    pub fn for_fetches(&self) -> ClientEgress {
        self.bound(std::collections::BTreeSet::new(), true)
    }

    fn bound(&self, set: std::collections::BTreeSet<Origin>, learns: bool) -> ClientEgress {
        ClientEgress {
            egress: self.clone(),
            origins: Arc::new(Origins {
                set: std::sync::Mutex::new(set),
                learns,
            }),
        }
    }

    /// The check of a request's URL that no resolver sees: it is `http` or `https`, a literal
    /// IP host must be inside a range, a loopback name (which the key-fetch clients connect
    /// to the loopback addresses without a resolver) needs a range holding `127.0.0.1`, and
    /// neither may be one of the server's own listeners at the URL's port. A name is checked
    /// by the resolver, and here too, so a URL learnt at run time (a JWKS location from a
    /// discovery document) is refused before the request is built.
    ///
    /// # Errors
    ///
    /// Why the URL may not be fetched, naming its host only.
    pub fn check_target(&self, url: &reqwest::Url) -> Result<(), EgressRefused> {
        if !matches!(url.scheme(), "http" | "https") {
            return Err(EgressRefused("not an http or https URL".into()));
        }
        self.allow.check_host_why(url).map_err(|r| {
            if r.own {
                EgressCounters::count(&self.counters.target);
            }
            EgressRefused(r.why)
        })
    }
}

/// The egress rule bound to the origins a set of clients may send to ([`Egress::for_urls`],
/// [`Egress::for_fetches`]). A client is made from it with [`apply`](Self::apply), and each
/// request's URL is checked first with [`check_target`](Self::check_target). Cheap to clone;
/// clones share the origins.
#[derive(Debug, Clone)]
pub struct ClientEgress {
    egress: Egress,
    origins: Arc<Origins>,
}

impl ClientEgress {
    /// `builder` as a tenant client of these origins: names resolved through
    /// [`EgressResolver`] (which also drops each address that is one of the server's own
    /// listeners at the port of the name's origins, so no connection is opened to one), no
    /// redirect followed (a redirect would lead to a URL no check saw), no proxy from the
    /// environment (the resolver would check the proxy's name instead of the target's), and
    /// every new connection checked again once it is made ([`OwnListenerLayer`], a second
    /// layer: a connection whose peer is an own listener, or not known, is dropped before
    /// anything is sent on it). The caller adds no `resolve_to_addrs` override after this
    /// (it would skip the resolver).
    pub fn apply(&self, builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
        builder
            .dns_resolver(Arc::new(EgressResolver {
                allow: Arc::clone(&self.egress.allow),
                inner: Arc::clone(&self.egress.resolver),
                origins: Arc::clone(&self.origins),
                counters: Arc::clone(&self.egress.counters),
            }))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connector_layer(OwnListenerLayer {
                own: Arc::new(self.egress.allow.own.clone()),
                counters: Arc::clone(&self.egress.counters),
            })
    }

    /// [`Egress::check_target`], and the URL's origin must be one of these clients': one they
    /// were made for, or, for the key fetches, one learnt now.
    ///
    /// # Errors
    ///
    /// Why the URL may not be fetched, naming its host only.
    pub fn check_target(&self, url: &reqwest::Url) -> Result<(), EgressRefused> {
        self.egress.check_target(url)?;
        self.origins.admit(Origin::of(url)?)
    }
}

/// The connect-time check of [`ClientEgress::apply`], a second layer under the resolver's: a
/// layer over a tenant client's connector that drops a new connection whose peer is one of
/// the server's own listeners, or whose peer address the connection does not report, before
/// the request is written. It sees the address actually connected; over `https://` it runs
/// after the TLS handshake. The resolver and [`Egress::check_target`] refuse such an address
/// before any connection, so this layer is reached only if they were passed by.
#[derive(Debug, Clone)]
pub struct OwnListenerLayer {
    own: Arc<OwnListeners>,
    counters: Arc<EgressCounters>,
}

impl<S> tower::Layer<S> for OwnListenerLayer {
    type Service = OwnListenerCheck<S>;

    fn layer(&self, inner: S) -> Self::Service {
        OwnListenerCheck {
            inner,
            own: Arc::clone(&self.own),
            counters: Arc::clone(&self.counters),
        }
    }
}

/// The service of [`OwnListenerLayer`].
#[derive(Debug, Clone)]
pub struct OwnListenerCheck<S> {
    inner: S,
    own: Arc<OwnListeners>,
    counters: Arc<EgressCounters>,
}

type BoxError = Box<dyn std::error::Error + Send + Sync>;

impl<S, R> tower::Service<R> for OwnListenerCheck<S>
where
    S: tower::Service<R, Error = BoxError>,
    S::Response: hyper_util::client::legacy::connect::Connection + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = S::Response;
    type Error = BoxError;
    type Future =
        std::pin::Pin<Box<dyn std::future::Future<Output = Result<S::Response, BoxError>> + Send>>;

    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: R) -> Self::Future {
        let own = Arc::clone(&self.own);
        let counters = Arc::clone(&self.counters);
        let connecting = self.inner.call(req);
        Box::pin(async move {
            let conn = connecting.await?;
            let mut extras = axum::http::Extensions::new();
            hyper_util::client::legacy::connect::Connection::connected(&conn)
                .get_extras(&mut extras);
            let peer = extras
                .get::<hyper_util::client::legacy::connect::HttpInfo>()
                .map(hyper_util::client::legacy::connect::HttpInfo::remote_addr);
            match peer {
                Some(peer) if !own.reached_by(peer) => Ok(conn),
                Some(peer) => {
                    EgressCounters::count(&counters.connect);
                    Err(EgressRefused(format!(
                        "the address {} port {} is one of this server's own listeners",
                        peer.ip(),
                        peer.port()
                    ))
                    .into())
                }
                None => Err(EgressRefused(
                    "the connection does not report its peer address".into(),
                )
                .into()),
            }
        })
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

    /// A loopback name with a trailing dot, or in another case, is still a loopback name: it
    /// needs a range holding `127.0.0.1` though the list names it, and it may not reach an own
    /// listener. The same holds for the name the resolver is asked for.
    #[tokio::test]
    async fn a_loopback_name_with_a_trailing_dot_or_in_capitals_is_still_loopback() {
        let a = allow(&["localhost", "*.localhost"]);
        for url in [
            "http://localhost.:9000/",
            "http://LocalHost.:9000/",
            "http://a.localhost.:9000/",
            "http://A.LOCALHOST:9000/",
        ] {
            let e = a.check_url(url).unwrap_err();
            assert!(e.contains("loopback name"), "{url}: {e}");
        }
        let own = OwnListeners::new(["127.0.0.1:9000".parse().unwrap()]);
        let a = allow(&["localhost", "127.0.0.0/8"]).with_own_listeners(own);
        let e = a.check_url("http://localhost.:9000/").unwrap_err();
        assert!(e.contains("own listeners"), "{e}");
        a.check_url("http://localhost.:9001/").unwrap();
        for name in ["localhost.", "LOCALHOST", "a.LocalHost."] {
            assert!(is_localhost(name), "{name}");
        }
        assert!(!is_localhost("localhost.example"));
        assert!(!is_localhost("notlocalhost"));
        // The list's entries are read the same way.
        assert!(allow(&["LocalHost."]).allows_name("localhost"));
        assert!(allow(&["localhost"]).allows_name("LOCALHOST."));
        // The resolver: a loopback name with a trailing dot is not reached through the public
        // addresses a listed name may have; it needs a range, as without the dot.
        for name in ["localhost.", "a.localhost."] {
            assert!(
                resolved(&["localhost", "*.localhost"], name, &["8.8.8.8"])
                    .await
                    .is_err(),
                "{name}"
            );
            assert!(resolved(&["127.0.0.0/8"], name, &["127.0.0.1"])
                .await
                .is_ok());
        }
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

    /// A client of `e` bound to the origin of `url` (unchecked: the tests of the resolver
    /// and the connect layer reach them with URLs the target check would refuse first).
    fn client(e: &Egress, url: &str) -> reqwest::Client {
        bound(e, &[url])
            .apply(reqwest::Client::builder())
            .build()
            .unwrap()
    }

    /// `e` bound to the origins of `urls`, unchecked.
    fn bound(e: &Egress, urls: &[&str]) -> ClientEgress {
        let set = urls
            .iter()
            .map(|u| Origin::of(&reqwest::Url::parse(u).unwrap()).unwrap())
            .collect();
        e.bound(set, false)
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
        let r = client(&good, &url).get(&url).send().await.unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // The name passes the load-time check (it is listed), but resolves outside the ranges.
        let (rebound, lookups) = egress(&["ok.test", "10.0.0.0/8"], &[("ok.test", loopback)]);
        rebound.allow().check_url(&url).unwrap();
        let e = client(&rebound, &url).get(&url).send().await.unwrap_err();
        let chain = crate::idp::jwks::error_chain(&e);
        assert!(
            chain.contains("resolves to no public address and none inside its ranges"),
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
        let r = client(&mixed, &url).get(&url).send().await.unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(hits.load(Ordering::SeqCst), 2);

        // A name not listed is refused before it is looked up.
        let (unlisted, lookups) = egress(&["127.0.0.0/8"], &[("ok.test", loopback)]);
        let e = client(&unlisted, &url).get(&url).send().await.unwrap_err();
        assert!(crate::idp::jwks::error_chain(&e).contains("is not listed"));
        assert_eq!(lookups.1.load(Ordering::SeqCst), 0);
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }

    /// The public rule, one row per class: each denied class refused (an IPv6 form carrying
    /// an IPv4 address is judged by that address), and public addresses accepted.
    #[test]
    fn only_public_addresses_pass_without_a_range() {
        let denied = [
            ("unspecified", "0.0.0.0"),
            ("this network", "0.1.2.3"),
            ("loopback", "127.0.0.1"),
            ("loopback", "127.255.0.9"),
            ("RFC 1918 10/8", "10.1.2.3"),
            ("RFC 1918 172.16/12", "172.16.0.1"),
            ("RFC 1918 172.16/12", "172.31.255.254"),
            ("RFC 1918 192.168/16", "192.168.1.1"),
            ("link-local", "169.254.1.1"),
            ("metadata", "169.254.169.254"),
            ("CGNAT", "100.64.0.1"),
            ("CGNAT", "100.127.255.254"),
            ("IETF 192.0.0/24", "192.0.0.8"),
            ("documentation", "192.0.2.10"),
            ("documentation", "198.51.100.10"),
            ("documentation", "203.0.113.10"),
            ("benchmarking", "198.18.0.1"),
            ("benchmarking", "198.19.255.1"),
            ("multicast", "224.0.0.1"),
            ("multicast", "239.255.255.250"),
            ("240/4", "240.0.0.1"),
            ("broadcast", "255.255.255.255"),
            ("v6 unspecified", "::"),
            ("v6 loopback", "::1"),
            ("v6 IPv4-compatible", "::10.0.0.1"),
            ("v6 discard-only", "100::1"),
            ("v6 unique local", "fc00::1"),
            ("v6 unique local", "fd12:3456::1"),
            ("v6 link-local", "fe80::1"),
            ("v6 site-local", "fec0::1"),
            ("v6 multicast", "ff02::1"),
            ("v6 documentation", "2001:db8::1"),
            ("v6 benchmarking", "2001:2::1"),
            ("v6 Teredo", "2001:0:4136:e378::1"),
            ("v6 local-use NAT64", "64:ff9b:1::a00:1"),
            ("IPv4-mapped private", "::ffff:10.0.0.1"),
            ("IPv4-mapped metadata", "::ffff:169.254.169.254"),
            ("IPv4-mapped loopback", "::ffff:127.0.0.1"),
            ("NAT64 private", "64:ff9b::10.0.0.1"),
            ("NAT64 metadata", "64:ff9b::169.254.169.254"),
            ("6to4 private", "2002:0a00:0001::1"),
            ("6to4 loopback", "2002:7f00:0001::"),
        ];
        for (class, ip) in denied {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(!is_public(ip), "{class}: {ip} counted as public");
        }
        let public = [
            "8.8.8.8",
            "1.1.1.1",
            "172.15.255.255",
            "172.32.0.1",
            "100.63.255.255",
            "100.128.0.1",
            "169.253.255.255",
            "192.0.1.1",
            "198.17.255.255",
            "198.20.0.1",
            "223.255.255.254",
            "2606:4700::1111",
            "2a00:1450::1",
            "::ffff:8.8.8.8",
            "64:ff9b::8.8.8.8",
            "2002:0808:0808::1",
        ];
        for ip in public {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(is_public(ip), "{ip} counted as not public");
        }
    }

    /// What the tenant resolver answers for `name` when the system would give `ips`.
    async fn resolved(entries: &[&str], name: &str, ips: &[&str]) -> Result<Vec<IpAddr>, String> {
        let table: Vec<(&str, IpAddr)> = ips.iter().map(|ip| (name, ip.parse().unwrap())).collect();
        let (e, inner) = egress(entries, &table);
        let r = EgressResolver {
            allow: Arc::clone(&e.allow),
            inner,
            origins: bound(&e, &[&format!("https://{name}/")]).origins,
            counters: e.counters(),
        };
        match r.resolve(name.parse::<Name>().unwrap()).await {
            Ok(addrs) => Ok(addrs.map(|a| a.ip()).collect()),
            Err(err) => Err(err.to_string()),
        }
    }

    /// A listed name may resolve to a public address with no range listed; each non-public
    /// class is refused unless a listed range holds it; of mixed answers only the allowed
    /// addresses are kept; `localhost` still needs a range.
    #[tokio::test]
    async fn a_listed_name_reaches_public_addresses_and_listed_ranges_only() {
        assert_eq!(
            resolved(&["idp.test"], "idp.test", &["8.8.8.8"])
                .await
                .unwrap(),
            ["8.8.8.8".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(
            resolved(&["idp.test"], "idp.test", &["2606:4700::1111"])
                .await
                .unwrap()
                .len(),
            1
        );
        for internal in [
            "127.0.0.1",
            "10.0.0.5",
            "172.16.9.9",
            "192.168.0.1",
            "169.254.169.254",
            "100.64.1.1",
            "fd00::1",
            "fe80::1",
            "::1",
            "::ffff:10.0.0.5",
            "64:ff9b::a9fe:a9fe",
            "2002:c0a8:0001::1",
        ] {
            let e = resolved(&["idp.test"], "idp.test", &[internal])
                .await
                .unwrap_err();
            assert!(e.contains("no public address"), "{internal}: {e}");
        }
        // Mixed: the public and the listed are kept, the rest dropped.
        let kept = resolved(
            &["idp.test", "10.1.0.0/16"],
            "idp.test",
            &["10.2.0.1", "8.8.4.4", "169.254.169.254", "10.1.0.7"],
        )
        .await
        .unwrap();
        let want: Vec<IpAddr> = ["8.8.4.4", "10.1.0.7"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        assert_eq!(kept, want);
        // A listed range still admits a private address.
        assert_eq!(
            resolved(&["idp.test", "10.0.0.0/8"], "idp.test", &["10.0.0.5"])
                .await
                .unwrap()
                .len(),
            1
        );
        // `localhost` needs a range even though it is a name.
        assert!(resolved(&["localhost"], "localhost", &["8.8.8.8"])
            .await
            .is_err());
        assert!(resolved(&["127.0.0.0/8"], "localhost", &["127.0.0.1"])
            .await
            .is_ok());
        // A literal public address in a URL still needs a range.
        let (e, _) = egress(&["idp.test"], &[]);
        assert!(e
            .check_target(&reqwest::Url::parse("http://8.8.8.8/").unwrap())
            .is_err());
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

    /// A listener on the unspecified address is reached through the addresses of this host's
    /// interfaces as read at the check (here a list given by the test), never through an
    /// address a socket can merely be bound to: this host's own address left out of the list
    /// is not reached, though a bind to it succeeds, as a bind to any address does with
    /// non-local binds allowed. Loopback and the unspecified address are always this host's,
    /// also when the interfaces cannot be read; then no other address is.
    #[test]
    fn this_host_is_its_interface_addresses_not_what_a_bind_accepts() {
        let own = OwnListeners::new(["0.0.0.0:443".parse().unwrap(), "[::]:8443".parse().unwrap()]);
        let listed = || -> std::io::Result<Vec<IpAddr>> {
            Ok(vec![
                "203.0.113.7".parse().unwrap(),
                "2001:db8::7".parse().unwrap(),
                "::ffff:198.51.100.9".parse().unwrap(),
            ])
        };
        let reached = |a: &str, host: &dyn Fn() -> std::io::Result<Vec<IpAddr>>| {
            own.reached_by_with(a.parse().unwrap(), host)
        };
        for a in [
            "203.0.113.7:443",
            "[::ffff:203.0.113.7]:443",
            "198.51.100.9:443",
            "[2001:db8::7]:8443",
            "127.0.0.1:443",
            "[::1]:8443",
            "0.0.0.0:443",
        ] {
            assert!(reached(a, &listed), "{a}");
        }
        for a in [
            "203.0.113.8:443",
            "8.8.8.8:443",
            "203.0.113.7:444",
            "[2001:db8::8]:8443",
        ] {
            assert!(!reached(a, &listed), "{a}");
        }
        // The interfaces cannot be read: loopback and the unspecified address only.
        let unread =
            || -> std::io::Result<Vec<IpAddr>> { Err(std::io::Error::other("no interfaces")) };
        for a in [
            "127.0.0.1:443",
            "127.0.0.9:443",
            "[::1]:8443",
            "0.0.0.0:443",
            "[::]:8443",
        ] {
            assert!(reached(a, &unread), "{a}");
        }
        assert!(!reached("203.0.113.7:443", &unread));
        // An address a bind accepts is not this host's unless the list holds it. Shown with
        // one of this host's own addresses when it has one other than loopback (a bind to it
        // succeeds without any sysctl); every assertion above holds without it.
        if let Some(real) = interface_addrs()
            .unwrap_or_default()
            .into_iter()
            .map(canonical_ip)
            .find(|ip| ip.is_ipv4() && !ip.is_loopback())
        {
            std::net::UdpSocket::bind(SocketAddr::new(real, 0)).unwrap();
            assert!(!reached(&format!("{real}:443"), &listed), "{real}");
            assert!(
                reached(&format!("{real}:443"), &|| Ok(vec![real])),
                "{real}"
            );
            assert!(!reached(&format!("{real}:443"), &unread), "{real}");
        }
    }

    /// Which connections reach a listener: its own address and port; for a listener on the
    /// unspecified address, any address of this host with its port; the unspecified address
    /// with any listener's port. Not another port, another host's address, or a listener on
    /// port 0.
    #[test]
    fn own_listeners_are_reached_by_their_address_or_a_local_one() {
        let own = OwnListeners::new([
            "127.0.0.1:8080".parse().unwrap(),
            "0.0.0.0:9102".parse().unwrap(),
            "[::]:9103".parse().unwrap(),
            "[::1]:9104".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
        ]);
        let reached = |a: &str| own.reached_by(a.parse().unwrap());
        for a in [
            "127.0.0.1:8080",
            "[::ffff:127.0.0.1]:8080",
            "0.0.0.0:8080",
            "[::]:8080",
            "127.0.0.1:9102",
            "127.0.0.9:9102",
            "[::1]:9103",
            "127.0.0.1:9103",
            "[::1]:9104",
        ] {
            assert!(reached(a), "{a}");
        }
        for a in [
            "127.0.0.1:8081",
            "127.0.0.2:8080",
            "8.8.8.8:9102",
            "192.0.2.1:9103",
            "127.0.0.1:9104",
            "127.0.0.1:0",
        ] {
            assert!(!reached(a), "{a}");
        }
        let a = allow(&["127.0.0.0/8", "::1/128"]).with_own_listeners(own);
        for url in [
            "http://127.0.0.1:8080/",
            "http://localhost:8080/",
            "http://localhost:9104/",
            "http://[::1]:9103/",
        ] {
            let e = a.check_url(url).unwrap_err();
            assert!(e.contains("own listeners"), "{url}: {e}");
        }
        a.check_url("http://127.0.0.1:8081/").unwrap();
        // The port of a URL without one is its scheme's.
        let a = allow(&["127.0.0.0/8"])
            .with_own_listeners(OwnListeners::new(["127.0.0.1:80".parse().unwrap()]));
        assert!(a.check_url("http://127.0.0.1/").is_err());
        a.check_url("https://127.0.0.1/").unwrap();
    }

    /// A listener on `addr` that answers every request with `response` and counts the TCP
    /// connections it accepts.
    async fn listener_at(addr: SocketAddr, response: &'static str) -> Arc<AtomicUsize> {
        counting(tokio::net::TcpListener::bind(addr).await.unwrap(), response)
    }

    /// `l`, answering every request with `response` and counting the connections it accepts.
    fn counting(l: tokio::net::TcpListener, response: &'static str) -> Arc<AtomicUsize> {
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
        hits
    }

    /// The chain of `e`'s errors, as one text.
    fn chain(e: &reqwest::Error) -> String {
        crate::idp::jwks::error_chain(e)
    }

    /// A name that resolves to one of the server's own listeners is refused in the resolver,
    /// so no TCP connection is opened at all: not over `http://`, not over `https://` (no TLS
    /// handshake), not through an IPv4-mapped IPv6 address, not through `localhost`. A literal
    /// address of one, plain or IPv4-mapped, is refused by `check_target`. The listener counts
    /// every connection it accepts, and accepts none. The same name at another port is reached.
    #[tokio::test]
    async fn a_name_that_resolves_to_an_own_listener_opens_no_connection() {
        let (port, accepted) = listener(OK).await;
        let loopback = IpAddr::from([127, 0, 0, 1]);
        let mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        let own = OwnListeners::new([SocketAddr::new(loopback, port)]);
        let e = Egress::with_resolver(
            allow(&["ok.test", "mapped.test", "127.0.0.0/8"]).with_own_listeners(own),
            Arc::new(Table(
                HashMap::from([
                    ("ok.test".to_owned(), vec![loopback]),
                    ("mapped.test".to_owned(), vec![mapped]),
                    ("localhost".to_owned(), vec![loopback]),
                ]),
                AtomicUsize::new(0),
            )),
        );
        for url in [
            format!("http://ok.test:{port}/"),
            format!("https://ok.test:{port}/"),
            format!("http://mapped.test:{port}/"),
        ] {
            // The name passes the load-time check: it resolves only at connect.
            e.allow().check_url(&url).unwrap();
            let checked = e.for_urls([&reqwest::Url::parse(&url).unwrap()]).unwrap();
            let c = checked.apply(reqwest::Client::builder()).build().unwrap();
            let err = c.get(&url).send().await.unwrap_err();
            let why = chain(&err);
            assert!(
                why.contains("resolves only to this server's own listeners"),
                "{url}: {why}"
            );
        }
        // `localhost` is resolved by the tenant's resolver too, and refused the same way.
        let err = client(&e, &format!("http://localhost:{port}/"))
            .get(format!("http://localhost:{port}/"))
            .send()
            .await
            .unwrap_err();
        assert!(chain(&err).contains("own listeners"), "{}", chain(&err));
        for literal in [
            format!("http://127.0.0.1:{port}/"),
            format!("http://[::ffff:127.0.0.1]:{port}/"),
            format!("http://localhost:{port}/"),
        ] {
            let url = reqwest::Url::parse(&literal).unwrap();
            let why = e.check_target(&url).unwrap_err().to_string();
            assert!(why.contains("own listeners"), "{literal}: {why}");
            assert!(e.for_urls([&url]).is_err(), "{literal}");
        }
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            0,
            "no connection was opened"
        );
        let counts = e.counters().by_stage();
        assert_eq!(counts[0], ("resolve", 4), "{counts:?}");
        assert_eq!(counts[1], ("target", 6), "{counts:?}");
        assert_eq!(counts[2], ("connect", 0), "{counts:?}");
        // The same name at another port, with a client of that origin, is reached.
        let (other, other_hits) = listener(OK).await;
        let url = format!("http://ok.test:{other}/");
        let r = client(&e, &url).get(&url).send().await.unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(other_hits.load(Ordering::SeqCst), 1);
        assert_eq!(accepted.load(Ordering::SeqCst), 0);
    }

    /// The second layer stays: a connection whose peer is an own listener, made by a client
    /// that skipped `check_target` for a literal address (which no resolver sees), is dropped
    /// before anything is written on it.
    #[tokio::test]
    async fn the_connect_layer_still_drops_a_connection_to_an_own_listener() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let (sent, received) = tokio::sync::oneshot::channel::<usize>();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = l.accept().await {
                let mut buf = Vec::new();
                let _ = s.read_to_end(&mut buf).await;
                let _ = sent.send(buf.len());
            }
        });
        let loopback = IpAddr::from([127, 0, 0, 1]);
        let own = OwnListeners::new([SocketAddr::new(loopback, port)]);
        let e = Egress::with_resolver(
            allow(&["127.0.0.0/8"]).with_own_listeners(own),
            Arc::new(Table(HashMap::new(), AtomicUsize::new(0))),
        );
        let url = format!("http://127.0.0.1:{port}/");
        // Bounded: were the connection kept, the listener would wait for the end of the
        // request and the client for an answer.
        let err = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            client(&e, &url).get(&url).send(),
        )
        .await
        .expect("the connection was dropped at once")
        .unwrap_err();
        assert!(chain(&err).contains("own listeners"), "{}", chain(&err));
        let bytes = tokio::time::timeout(std::time::Duration::from_secs(10), received)
            .await
            .expect("the connection ended")
            .unwrap();
        assert_eq!(bytes, 0, "nothing was sent to the listener");
        assert_eq!(e.counters().by_stage()[2], ("connect", 1));
    }

    /// Loopback, link-local (the metadata address), private and unique local addresses, and
    /// the IPv4-mapped form of one, are refused for a listed name with no range: in the
    /// resolver, before any connection, so the listener on this host's loopback address sees
    /// none. Literal ones are refused by `check_target`.
    #[tokio::test]
    async fn internal_addresses_are_refused_before_any_connection() {
        let (port, accepted) = listener(OK).await;
        let table: Vec<(&str, IpAddr)> = vec![
            ("loop.test", "127.0.0.1".parse().unwrap()),
            ("mapped.test", "::ffff:127.0.0.1".parse().unwrap()),
            ("metadata.test", "169.254.169.254".parse().unwrap()),
            ("ten.test", "10.0.0.1".parse().unwrap()),
            ("home.test", "192.168.1.1".parse().unwrap()),
            ("corp.test", "172.16.0.1".parse().unwrap()),
            ("ula.test", "fd00::1".parse().unwrap()),
            ("link.test", "fe80::1".parse().unwrap()),
            ("cgnat.test", "100.64.0.1".parse().unwrap()),
        ];
        let names: Vec<&str> = table.iter().map(|(n, _)| *n).collect();
        let (e, lookups) = egress(&names, &table);
        for name in &names {
            let url = format!("http://{name}:{port}/");
            let err = client(&e, &url).get(&url).send().await.unwrap_err();
            let why = chain(&err);
            assert!(
                why.contains("resolves to no public address and none inside its ranges"),
                "{name}: {why}"
            );
        }
        assert_eq!(lookups.1.load(Ordering::SeqCst), names.len());
        for literal in [
            format!("http://127.0.0.1:{port}/"),
            format!("http://[::ffff:127.0.0.1]:{port}/"),
            "http://169.254.169.254/latest/meta-data/".to_owned(),
            "http://[::ffff:169.254.169.254]/".to_owned(),
            "http://10.0.0.1/".to_owned(),
            "http://192.168.1.1/".to_owned(),
            "http://[fd00::1]/".to_owned(),
            "http://[fe80::1]/".to_owned(),
            format!("http://localhost:{port}/"),
        ] {
            let url = reqwest::Url::parse(&literal).unwrap();
            assert!(e.check_target(&url).is_err(), "{literal}");
            assert!(e.for_urls([&url]).is_err(), "{literal}");
        }
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            0,
            "no connection was opened"
        );
    }

    /// A client sends to the origins it was made for only: another port or another name of
    /// the list is refused by `check_target`, and its resolver refuses a name of no origin
    /// before it is looked up. The key-fetch rule learns origins as they are checked, up to
    /// its bound.
    #[tokio::test]
    async fn a_client_sends_to_its_own_origins_only() {
        let loopback = IpAddr::from([127, 0, 0, 1]);
        let (e, lookups) = egress(
            &["ok.test", "other.test", "127.0.0.0/8"],
            &[("ok.test", loopback), ("other.test", loopback)],
        );
        let at = |u: &str| reqwest::Url::parse(u).unwrap();
        let c = e.for_urls([&at("https://ok.test:8443/a")]).unwrap();
        c.check_target(&at("https://ok.test:8443/b?x=1")).unwrap();
        c.check_target(&at("https://OK.TEST.:8443/c")).unwrap();
        for refused in [
            "https://ok.test/a",
            "http://ok.test:8443/a",
            "https://other.test:8443/a",
        ] {
            let why = c.check_target(&at(refused)).unwrap_err().to_string();
            assert!(
                why.contains("not an origin this client was made for"),
                "{refused}: {why}"
            );
        }
        let (port, hits) = listener(OK).await;
        let url = format!("http://ok.test:{port}/");
        let client = client(&e, &url);
        let err = client
            .get(format!("http://other.test:{port}/"))
            .send()
            .await
            .unwrap_err();
        assert!(chain(&err).contains("not an origin this client was made for"));
        assert_eq!(lookups.1.load(Ordering::SeqCst), 0, "nothing was looked up");
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        // The key fetches learn each origin they check, up to the bound.
        let fetches = e.for_fetches();
        for i in 0..MAX_LEARNT_ORIGINS {
            fetches
                .check_target(&at(&format!("https://ok.test:{}/", 1000 + i)))
                .unwrap();
        }
        fetches
            .check_target(&at("https://ok.test:1000/again"))
            .unwrap();
        assert!(fetches.check_target(&at("https://ok.test:9/")).is_err());
        // A URL the rule refuses is never learnt.
        let fresh = e.for_fetches();
        assert!(fresh.check_target(&at("https://nowhere.test/")).is_err());
        assert!(fresh.origins.ports_of("nowhere.test").is_empty());
    }

    /// A resolver that answers each lookup of a name with the next of its answers, the last
    /// one for good, and counts its lookups.
    struct Flip(std::sync::Mutex<Vec<IpAddr>>, AtomicUsize);

    impl Resolve for Flip {
        fn resolve(&self, _: Name) -> Resolving {
            self.1.fetch_add(1, Ordering::SeqCst);
            let mut answers = self.0.lock().unwrap();
            let ip = if answers.len() > 1 {
                answers.remove(0)
            } else {
                answers[0]
            };
            let addrs = vec![SocketAddr::new(ip, 0)];
            Box::pin(std::future::ready(Ok(Box::new(addrs.into_iter()) as Addrs)))
        }
    }

    /// A name whose second lookup answers otherwise than its first: each connection is made
    /// to an address of the one lookup that was checked for it, never to one of a lookup no
    /// check saw. Checked first and own second: the first request reaches the other
    /// listener, the second is refused, and the own listener accepts nothing. Own first and
    /// checked second: the first is refused, the second reaches the other listener. One
    /// lookup per connection.
    #[tokio::test]
    async fn a_name_that_resolves_otherwise_the_second_time_is_connected_where_it_was_checked() {
        // Another listener on 127.0.0.2, and the own one on 127.0.0.1 at the same port: the
        // URL's port is one, and only the address tells them apart.
        let l = tokio::net::TcpListener::bind("127.0.0.2:0").await.unwrap();
        let other = l.local_addr().unwrap();
        let port = other.port();
        let other_hits = counting(l, OK);
        let own_hits = listener_at(SocketAddr::from(([127, 0, 0, 1], port)), OK).await;
        let own_ip = IpAddr::from([127, 0, 0, 1]);
        let own = OwnListeners::new([SocketAddr::new(own_ip, port)]);
        let url = format!("http://flip.test:{port}/");
        for (order, first_ok) in [
            (vec![other.ip(), own_ip], true),
            (vec![own_ip, other.ip()], false),
        ] {
            let flip = Arc::new(Flip(std::sync::Mutex::new(order), AtomicUsize::new(0)));
            let e = Egress::with_resolver(
                allow(&["flip.test", "127.0.0.0/8"]).with_own_listeners(own.clone()),
                flip.clone(),
            );
            let c = e
                .for_urls([&reqwest::Url::parse(&url).unwrap()])
                .unwrap()
                .apply(reqwest::Client::builder().pool_max_idle_per_host(0))
                .build()
                .unwrap();
            let before = other_hits.load(Ordering::SeqCst);
            let first = c.get(&url).send().await;
            let second = c.get(&url).send().await;
            let (reached, refused) = if first_ok {
                (first, second)
            } else {
                (second, first)
            };
            assert_eq!(reached.unwrap().status(), 200);
            let why = chain(&refused.unwrap_err());
            assert!(why.contains("own listeners"), "{why}");
            assert_eq!(other_hits.load(Ordering::SeqCst), before + 1);
            assert_eq!(
                own_hits.load(Ordering::SeqCst),
                0,
                "the own listener saw nothing"
            );
            assert_eq!(
                flip.1.load(Ordering::SeqCst),
                2,
                "one lookup per connection"
            );
        }
    }

    /// A redirect to one of the server's own listeners, by address or by a listed name that
    /// resolves to one, is not followed: the client gets the redirect, and the listener
    /// accepts no connection.
    #[tokio::test]
    async fn a_redirect_to_an_own_listener_is_not_followed() {
        let (own_port, own_hits) = listener(OK).await;
        let loopback = IpAddr::from([127, 0, 0, 1]);
        let own = OwnListeners::new([SocketAddr::new(loopback, own_port)]);
        let e = Egress::with_resolver(
            allow(&["ok.test", "127.0.0.0/8"]).with_own_listeners(own),
            Arc::new(Table(
                HashMap::from([("ok.test".to_owned(), vec![loopback])]),
                AtomicUsize::new(0),
            )),
        );
        for location in [
            format!("http://127.0.0.1:{own_port}/"),
            format!("http://ok.test:{own_port}/"),
            format!("http://[::ffff:127.0.0.1]:{own_port}/"),
        ] {
            let redirect: &'static str = Box::leak(
                format!(
                    "HTTP/1.1 307 Temporary Redirect\r\nlocation: {location}\r\n\
                     content-length: 0\r\nconnection: close\r\n\r\n"
                )
                .into_boxed_str(),
            );
            let (port, hits) = listener(redirect).await;
            let url = format!("http://ok.test:{port}/");
            let r = e
                .for_urls([&reqwest::Url::parse(&url).unwrap()])
                .unwrap()
                .apply(reqwest::Client::builder())
                .build()
                .unwrap()
                .post(&url)
                .body("{}")
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), 307, "{location}");
            assert_eq!(hits.load(Ordering::SeqCst), 1);
        }
        assert_eq!(
            own_hits.load(Ordering::SeqCst),
            0,
            "no connection was opened"
        );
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
        let url = format!("http://ok.test:{port}/");
        let r = client(&e, &url).get(&url).send().await.unwrap();
        assert_eq!(r.status(), 302);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert_eq!(
            target_hits.load(Ordering::SeqCst),
            0,
            "the redirect was not followed"
        );
    }
}
