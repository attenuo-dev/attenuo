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

use std::net::{IpAddr, SocketAddr, ToSocketAddrs as _};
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
/// listeners when they are on), and the addresses the operator says reach this server or its
/// cluster (`[tenancy] own_addresses`). A tenant's URL may not lead to one: a tenant upstream
/// there would send the platform a request with a header of the tenant's choosing from the
/// platform's own host. A listener on port 0 is left out (its port is chosen at bind).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OwnListeners {
    listeners: Vec<SocketAddr>,
    /// `[tenancy] own_addresses`: refused at every port.
    addresses: Vec<Cidr>,
    host: HostAddrs,
}

/// Where the addresses of this host's interfaces come from.
#[derive(Debug, Clone)]
enum HostAddrs {
    /// A snapshot kept by a refresh thread ([`HostAddrsCache`]): the process's
    /// ([`host_addrs`]), or a test's.
    Cache(Arc<HostAddrsCache>),
    /// Tests: a fixed list, or `None` for interfaces that could not be read.
    #[cfg(test)]
    Fixed(Option<Vec<IpAddr>>),
}

/// The process's snapshot, started (and read once) on first use: every [`OwnListeners`] made
/// outside the tests reads a snapshot that has been read.
impl Default for HostAddrs {
    fn default() -> Self {
        Self::Cache(host_addrs())
    }
}

impl PartialEq for HostAddrs {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Cache(a), Self::Cache(b)) => Arc::ptr_eq(a, b),
            #[cfg(test)]
            (Self::Fixed(a), Self::Fixed(b)) => a == b,
            #[cfg(test)]
            _ => false,
        }
    }
}

impl Eq for HostAddrs {}

impl OwnListeners {
    /// The listeners at `addrs`.
    pub fn new(addrs: impl IntoIterator<Item = SocketAddr>) -> Self {
        Self {
            listeners: addrs
                .into_iter()
                .filter(|a| a.port() != 0)
                .map(|a| SocketAddr::new(own_ip(a.ip()), a.port()))
                .collect(),
            addresses: Vec::new(),
            host: HostAddrs::default(),
        }
    }

    /// The listeners `config` binds, and its `[tenancy] own_addresses`. This host's interface
    /// addresses come from the process's snapshot (`host_addrs`), read before this returns.
    ///
    /// # Errors
    ///
    /// An entry of `own_addresses` that is not an IP address or a CIDR range.
    pub fn of(config: &crate::config::Config) -> Result<Self, String> {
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
            if let Some(scim) = &config.admin_ui.scim {
                addrs.push(scim.listen);
            }
        }
        let own = config
            .tenancy
            .as_ref()
            .map_or(&[][..], |t| t.own_addresses.as_slice());
        Self::new(addrs).with_addresses(own)
    }

    /// `self`, with the addresses and ranges of `entries` (`[tenancy] own_addresses`) refused
    /// at every port.
    ///
    /// # Errors
    ///
    /// The first entry that is not an IP address or a CIDR range.
    pub fn with_addresses(mut self, entries: &[String]) -> Result<Self, String> {
        for raw in entries {
            let entry = raw.trim();
            if entry.is_empty() {
                return Err("an entry is empty".into());
            }
            self.addresses.push(Cidr::parse_own(entry).map_err(|e| {
                if entry.parse::<IpAddr>().is_err() && !entry.contains('/') {
                    format!("`{raw}` is not an IP address or a CIDR range")
                } else {
                    e
                }
            })?);
        }
        Ok(self)
    }

    /// Tests: `self`, with this host's interface addresses `host` (`None`: they could not be
    /// read) in place of the system's.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_host_addrs_for_tests(mut self, host: Option<Vec<IpAddr>>) -> Self {
        self.host = HostAddrs::Fixed(host);
        self
    }

    /// Tests: `self`, reading this host's interface addresses from `cache`.
    #[cfg(test)]
    #[must_use]
    fn with_host_cache_for_tests(mut self, cache: Arc<HostAddrsCache>) -> Self {
        self.host = HostAddrs::Cache(cache);
        self
    }

    /// Whether a connection to `to` reaches this server: an address of `[tenancy]
    /// own_addresses` at any port; or one of the listeners: the same address and port; a
    /// listener on the unspecified address (`0.0.0.0` or `::`) and an address of this host
    /// (loopback, or an address of one of its interfaces, `is_this_host`) with its port; or
    /// the unspecified address itself with the port of any listener (a connection to it goes
    /// to this host). While this host's interfaces are not known (not read yet, or the last
    /// read failed), every address counts as this host's: the check fails closed.
    pub fn reached_by(&self, to: SocketAddr) -> bool {
        match &self.host {
            HostAddrs::Cache(cache) => {
                let snapshot = cache.current();
                self.reached_by_with(to, snapshot.as_deref().map(Vec::as_slice))
            }
            #[cfg(test)]
            HostAddrs::Fixed(addrs) => self.reached_by_with(to, addrs.as_deref()),
        }
    }

    /// [`reached_by`](Self::reached_by) with this host's interface addresses `host` (`None`
    /// when they are not known).
    fn reached_by_with(&self, to: SocketAddr, host: Option<&[IpAddr]>) -> bool {
        let ip = own_ip(to.ip());
        if self.addresses.iter().any(|c| c.contains(ip)) {
            return true;
        }
        self.listeners.iter().any(|l| {
            l.port() == to.port()
                && (l.ip() == ip
                    || ip.is_unspecified()
                    || (l.ip().is_unspecified() && is_this_host(ip, host)))
        })
    }
}

/// The addresses of this host's interfaces, link-local ones included.
fn interface_addrs() -> std::io::Result<Vec<IpAddr>> {
    Ok(if_addrs::get_if_addrs()?
        .into_iter()
        .map(|i| i.ip())
        .collect())
}

/// How often the refresh thread reads this host's interface addresses again: an address
/// added or removed while the server runs counts from the next read on. Until then an
/// address newly on this host is not refused as one of its own (see `[tenancy]
/// own_addresses`, which is refused from the start).
const HOST_ADDRS_REFRESH: std::time::Duration = std::time::Duration::from_secs(5);

/// How long a snapshot counts after the read that made it. A failed read keeps the last good
/// snapshot this long, so one passing failure does not refuse every tenant URL at a wildcard
/// listener's port; past it (reads failing all along, or a refresh thread that died or hangs),
/// the interfaces count as unread and the check fails closed.
const HOST_ADDRS_GRACE: std::time::Duration = std::time::Duration::from_secs(30);

/// This host's interface addresses as last read, with when they were read.
#[derive(Debug, Clone)]
struct HostSnapshot {
    addrs: Arc<Vec<IpAddr>>,
    read_at: std::time::Instant,
}

/// A reader of this host's interface addresses.
type ReadAddrs = Box<dyn Fn() -> std::io::Result<Vec<IpAddr>> + Send + Sync>;
/// A clock.
type Now = Box<dyn Fn() -> std::time::Instant + Send + Sync>;

/// A snapshot of this host's interface addresses, read by `read` and timed by `now` (the
/// system's in the process's, [`host_addrs`]; a test's own in the tests).
pub(crate) struct HostAddrsCache {
    read: ReadAddrs,
    now: Now,
    snapshot: std::sync::RwLock<Option<HostSnapshot>>,
}

impl std::fmt::Debug for HostAddrsCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostAddrsCache")
            .field("snapshot", &self.snapshot)
            .finish_non_exhaustive()
    }
}

impl HostAddrsCache {
    fn new(read: ReadAddrs, now: Now) -> Self {
        Self {
            read,
            now,
            snapshot: std::sync::RwLock::new(None),
        }
    }

    /// Read the addresses once now, before this returns, then start the thread that reads
    /// them every [`HOST_ADDRS_REFRESH`], off the async threads: no check reads them itself.
    fn start(self: &Arc<Self>) {
        self.refresh();
        let cache = Arc::clone(self);
        let spawned = std::thread::Builder::new()
            .name("attenuo-host-addrs".into())
            .spawn(move || loop {
                std::thread::sleep(HOST_ADDRS_REFRESH);
                cache.refresh();
            });
        if let Err(e) = spawned {
            // The first snapshot ages out after its grace, and then every check fails closed.
            warn_host_addrs_unread(&e);
        }
    }

    /// Read the addresses: a good read replaces the snapshot; a failed one keeps it, with the
    /// time of its own read, so it ages out after [`HOST_ADDRS_GRACE`].
    fn refresh(&self) {
        match (self.read)() {
            Ok(addrs) => {
                let next = HostSnapshot {
                    addrs: Arc::new(addrs),
                    read_at: (self.now)(),
                };
                *self
                    .snapshot
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(next);
            }
            Err(e) => warn_host_addrs_unread(&e),
        }
    }

    /// The addresses of the last good read, or `None` when there was none or it is older than
    /// [`HOST_ADDRS_GRACE`]: the check then fails closed.
    fn current(&self) -> Option<Arc<Vec<IpAddr>>> {
        let snapshot = self
            .snapshot
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()?;
        let age = (self.now)().saturating_duration_since(snapshot.read_at);
        (age <= HOST_ADDRS_GRACE).then_some(snapshot.addrs)
    }
}

/// The process's snapshot of this host's interface addresses, made, read once and its refresh
/// thread started on the first call.
pub(crate) fn host_addrs() -> Arc<HostAddrsCache> {
    static CACHE: std::sync::OnceLock<Arc<HostAddrsCache>> = std::sync::OnceLock::new();
    Arc::clone(CACHE.get_or_init(|| {
        let cache = Arc::new(HostAddrsCache::new(
            Box::new(interface_addrs),
            Box::new(std::time::Instant::now),
        ));
        cache.start();
        cache
    }))
}

/// Whether `ip` (canonical, [`own_ip`]) is an address of this host: loopback, the
/// unspecified address, or an address of one of its interfaces in `host`. It is not decided
/// by binding a socket to `ip`: with non-local binds allowed (`net.ipv4.ip_nonlocal_bind`,
/// `IP_FREEBIND`) a bind to any address succeeds. When the interfaces are not known
/// (`host` is `None`), every address counts: the check fails closed.
fn is_this_host(ip: IpAddr, host: Option<&[IpAddr]>) -> bool {
    if ip.is_loopback() || ip.is_unspecified() {
        return true;
    }
    match host {
        Some(addrs) => addrs.iter().any(|a| own_ip(*a) == ip),
        None => true,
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
        "this host's interface addresses cannot be read; the last read counts for 30 seconds, \
         then until they are read a tenant URL is refused at every address with the port of a \
         listener on the unspecified address"
    );
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum NamePattern {
    /// The name itself, lower case.
    Exact(String),
    /// Every name below this one (`*.example.com` is `.example.com`), not the name itself.
    Below(String),
}

/// An IP range: the address with its host bits cleared, the prefix length, and which IPv6
/// forms of an IPv4 address it reads as that address ([`Forms`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Cidr {
    net: IpAddr,
    prefix: u8,
    forms: Forms,
}

/// Which IPv6 addresses that carry an IPv4 address a range reads as that IPv4 address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Forms {
    /// IPv4-mapped (`::ffff:0:0/96`) only: a socket to such an address reaches the IPv4
    /// address itself. A range of `[tenancy] egress_allow` keeps the literal meaning of
    /// every other IPv6 range: `64:ff9b::/96` is the NAT64 addresses, not every IPv4 address.
    Mapped,
    /// IPv4-mapped and NAT64 (`64:ff9b::/96`): the server's own addresses
    /// ([`OwnListeners`]), so that a NAT64 form of one is refused as the address it reaches.
    MappedAndNat64,
}

/// The NAT64 well-known prefix `64:ff9b::/96` (RFC 6052), as the top 96 bits.
const NAT64_PREFIX: u128 = 0x0064_ff9b_0000_0000_0000_0000;

/// An IPv4-mapped IPv6 address (`::ffff:0:0/96`) as the IPv4 address it carries; anything
/// else as it is. A connection to the mapped form is a connection to the IPv4 address.
fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// As [`canonical_ip`], and an address of the NAT64 well-known prefix (`64:ff9b::/96`, which
/// a NAT64 gateway turns into the IPv4 address it carries) as that IPv4 address too. Only for
/// matching the server's own addresses: never for `[tenancy] egress_allow` ranges, where it
/// would make `64:ff9b::/96` read as `0.0.0.0/0`.
fn own_ip(ip: IpAddr) -> IpAddr {
    match canonical_ip(ip) {
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            if bits >> 32 == NAT64_PREFIX {
                return IpAddr::V4(std::net::Ipv4Addr::from((bits & 0xffff_ffff) as u32));
            }
            IpAddr::V6(v6)
        }
        v4 => v4,
    }
}

impl Forms {
    fn canonical(self, ip: IpAddr) -> IpAddr {
        match self {
            Self::Mapped => canonical_ip(ip),
            Self::MappedAndNat64 => own_ip(ip),
        }
    }
}

impl Cidr {
    /// A range of `[tenancy] egress_allow`. A single IPv4-mapped address is the IPv4 address
    /// it carries; a range of them is refused (written as IPv4, it cannot be misread), and a
    /// NAT64 range is the IPv6 range it is.
    fn parse(text: &str) -> Result<Self, String> {
        Self::parse_as(text, Forms::Mapped)
    }

    /// A range of `[tenancy] own_addresses`: a range of IPv4-mapped or NAT64 addresses is the
    /// IPv4 range it carries, and each of those forms of an address in it counts.
    fn parse_own(text: &str) -> Result<Self, String> {
        Self::parse_as(text, Forms::MappedAndNat64)
    }

    fn parse_as(text: &str, forms: Forms) -> Result<Self, String> {
        let (ip, prefix) = match text.split_once('/') {
            Some((ip, p)) => {
                let prefix: u8 = p
                    .parse()
                    .map_err(|_| format!("`{text}`: the prefix length is not a number"))?;
                (ip, Some(prefix))
            }
            None => (text, None),
        };
        let given: IpAddr = ip
            .parse()
            .map_err(|_| format!("`{text}` is neither a host name nor an IP address or range"))?;
        let ip = forms.canonical(given);
        let prefix = match prefix {
            Some(_) if given.is_ipv6() && ip.is_ipv4() && forms == Forms::Mapped => {
                return Err(format!(
                    "`{text}`: a range of IPv4-mapped addresses; write it as an IPv4 range"
                ));
            }
            // A range of IPv4-mapped or NAT64 addresses is the IPv4 range they carry: its
            // prefix counts the IPv6 bits, of which the first 96 are the mapping's own.
            Some(p) if given.is_ipv6() && ip.is_ipv4() => {
                Some(p.checked_sub(96).ok_or_else(|| {
                    format!(
                        "`{text}`: a range of IPv4-mapped or NAT64 addresses needs a prefix \
                         length of at least 96"
                    )
                })?)
            }
            p => p,
        };
        let max = if ip.is_ipv4() { 32 } else { 128 };
        let prefix = prefix.unwrap_or(max);
        if prefix > max {
            return Err(format!("`{text}`: the prefix length is above {max}"));
        }
        Ok(Self {
            net: mask(ip, prefix),
            prefix,
            forms,
        })
    }

    fn contains(&self, ip: IpAddr) -> bool {
        let ip = self.forms.canonical(ip);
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
/// `198.18.0.0/15`, the 6to4 relay anycast `192.88.99.0/24`, multicast `224.0.0.0/4`, and
/// `240.0.0.0/4` with the broadcast address. IPv6: unspecified and loopback, the
/// IPv4-compatible `::/96`, the IPv4-translated `::ffff:0:0:0/96`, discard-only `100::/64`,
/// unique local `fc00::/7`, link-local `fe80::/10`, site-local `fec0::/10`, multicast
/// `ff00::/8`, documentation `2001:db8::/32` and `3fff::/20`, benchmarking `2001:2::/48`,
/// ORCHIDv2 `2001:20::/28`, segment routing `5f00::/16`, Teredo `2001::/32` (its client
/// address is hidden) and the local-use NAT64 `64:ff9b:1::/48`. An IPv6 address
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
            if bits >> 32 == NAT64_PREFIX {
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
                (0x0000_0000_0000_0000_ffff_0000_0000_0000, 96), // IPv4-translated ::ffff:0:0:0/96
                (0x3fff_0000_0000_0000_0000_0000_0000_0000, 20), // documentation 3fff::/20
                (0x5f00_0000_0000_0000_0000_0000_0000_0000, 16), // segment routing 5f00::/16
                (0x2001_0020_0000_0000_0000_0000_0000_0000, 28), // ORCHIDv2 2001:20::/28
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
        (0xc058_6300, 24), // 6to4 relay anycast 192.88.99.0/24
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
                why: format!(
                    "its address {ip} port {port} reaches this server's own listeners or \
                     own addresses"
                ),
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

/// The one text a refusal by the egress rule shows, whatever its reason: an error's
/// [`Display`](std::fmt::Display), and every answer a tenant can read. The reason stays in
/// the platform's log ([`EgressRefused::detail`]): a tenant that controls the DNS of a listed
/// name must not learn from the text which of its addresses and ports are this server's own,
/// or internal.
pub const REFUSED: &str = "refused by the egress rule";

/// Why the egress check refused a connection, as a client error's source. Shown as
/// [`REFUSED`]; the reason is [`detail`](Self::detail), for the platform's log only.
#[derive(Debug)]
pub struct EgressRefused {
    detail: String,
    /// Whether it was refused for reaching this server (an own listener or own address).
    own: bool,
}

impl EgressRefused {
    fn new(detail: impl Into<String>) -> Self {
        Self {
            detail: detail.into(),
            own: false,
        }
    }

    /// A refusal for reaching this server.
    fn own(detail: impl Into<String>) -> Self {
        Self {
            detail: detail.into(),
            own: true,
        }
    }

    /// Whether it was refused for reaching this server: for the platform's log only.
    pub fn is_own(&self) -> bool {
        self.own
    }

    /// Why, naming the host, the address or the port: for the platform's log only.
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

impl std::fmt::Display for EgressRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(REFUSED)
    }
}

impl std::error::Error for EgressRefused {}

/// The refusal by the egress rule in `e` or one of its sources, if there is one. A tenant
/// surface that shows an error shows only [`REFUSED`] when there is.
pub fn refusal_in<'a>(e: &'a (dyn std::error::Error + 'static)) -> Option<&'a EgressRefused> {
    let mut at = Some(e);
    while let Some(err) = at {
        if let Some(r) = err.downcast_ref::<EgressRefused>() {
            return Some(r);
        }
        at = err.source();
    }
    None
}

/// The platform's log of refusals: at most one line per tenant and stage a minute, with the
/// count of lines left out since the last, so a tenant that probes cannot write log lines at
/// its request rate, and the operator still sees who is refused, where and why.
static REFUSAL_LOG: attenuo_core::log_limit::LogLimit =
    attenuo_core::log_limit::LogLimit::new(std::time::Duration::from_secs(60));

/// Log, within [`REFUSAL_LOG`], that the egress rule refused a request of `tenant` at
/// `stage` (`resolve`, `target`, `connect`). The window is per tenant, stage and whether the
/// refusal was for reaching this server, so a stream of dull refusals (a name not listed)
/// cannot hide one that reached for an own listener. Returns whether a line was written.
fn note_refusal(tenant: &str, stage: &'static str, refused: &EgressRefused) -> bool {
    let kind = if refused.own { "own" } else { "other" };
    let Some(left_out) = REFUSAL_LOG.allow(&format!("{tenant}\u{0}{stage}\u{0}{kind}")) else {
        return false;
    };
    tracing::warn!(
        tenant,
        stage,
        own = refused.own,
        detail = refused.detail(),
        left_out,
        "a tenant's request was refused by [tenancy] egress_allow"
    );
    true
}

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
            .ok_or_else(|| EgressRefused::new("the URL has no host"))?;
        let port = url
            .port_or_known_default()
            .ok_or_else(|| EgressRefused::new("the URL has no port"))?;
        Ok(Self {
            scheme: url.scheme().to_owned(),
            host: normal_name(host),
            port,
        })
    }
}

/// The most origins one key source of a tenant (an IdP, an `[[actor_trust]]` entry, an
/// agent's or PEP's key URL, a SPIFFE bundle source) learns at run time
/// ([`ClientEgress::for_source`]): a discovery document names a key URL at an origin of its
/// own, which may change. The origins of the URLs the tenant's file names are not counted.
/// Past this a new origin of that source is refused until the tenant's state is built again;
/// the other sources keep theirs.
pub const MAX_LEARNT_PER_SOURCE: usize = 4;

/// The origins a set of tenant clients is bound to ([`ClientEgress`]).
#[derive(Debug)]
struct Origins {
    set: std::sync::Mutex<std::collections::BTreeSet<Origin>>,
    /// Whether a key source may add an origin when a URL is checked (the key fetches), up to
    /// [`MAX_LEARNT_PER_SOURCE`]; otherwise an origin outside the set is refused.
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
}

/// The origins one key source learnt ([`ClientEgress::for_source`]).
#[derive(Debug, Default)]
struct Learnt(std::sync::Mutex<std::collections::BTreeSet<Origin>>);

/// The platform's log of a key source at its bound of learnt origins: one line per tenant a
/// minute.
static LEARNT_FULL_LOG: attenuo_core::log_limit::LogLimit =
    attenuo_core::log_limit::LogLimit::new(std::time::Duration::from_secs(60));

/// How many requests to one of the server's own listeners the egress check refused, by
/// where:
///
/// - `resolve`: lookups of a name that dropped at least one address for being an own
///   listener at the port of the client's origins of that name. The request may still go to
///   another address of the answer, and succeed.
/// - `target`: a URL whose literal address or loopback name reaches an own listener, refused
///   when a client is made for it ([`Egress::for_urls`]) or before a request
///   ([`ClientEgress::check_target`]).
/// - `connect`: a connection whose peer is one, dropped before anything is written on it.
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

/// The system resolver, as a [`Resolve`]: `getaddrinfo` on the blocking pool. A lookup goes on
/// when its request is gone, so it keeps the request's place (`crate::place`) until it ends.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemResolver;

impl Resolve for SystemResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        let place = crate::place::current();
        Box::pin(async move {
            let look_up = move || {
                let _place = place;
                (host.as_str(), 0)
                    .to_socket_addrs()
                    .map(|addrs| addrs.collect::<Vec<SocketAddr>>())
            };
            let addrs = tokio::task::spawn_blocking(look_up).await??;
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}

/// The resolver of a tenant's HTTP client ([`ClientEgress::apply`]). A name that is not the
/// host of one of the client's origins is refused before it is looked up, and so is a name
/// the list does not allow. Of the addresses `inner` gives, only those inside the list's
/// ranges, or public ([`is_public`]) for a name the list names, are kept; a `localhost` name
/// needs a range. Then every address that reaches this server ([`OwnListeners::reached_by`])
/// at the port of one of the client's origins of that name is dropped. None left is a
/// refusal. The client connects only to the addresses this returns, so it connects only where
/// the list allows and never to an address the server knows as its own, whatever DNS says:
/// no TCP connection is opened, and so no TLS handshake is made.
pub struct EgressResolver {
    allow: Arc<EgressAllow>,
    inner: Arc<dyn Resolve>,
    origins: Arc<Origins>,
    counters: Arc<EgressCounters>,
    tenant: Arc<str>,
}

impl Resolve for EgressResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = normal_name(name.as_str());
        let tenant = Arc::clone(&self.tenant);
        let refuse = move |e: EgressRefused| -> Box<dyn std::error::Error + Send + Sync> {
            note_refusal(&tenant, "resolve", &e);
            Box::new(e)
        };
        let ports = self.origins.ports_of(&host);
        if ports.is_empty() {
            let e = refuse(EgressRefused::new(format!(
                "the host `{host}` is not an origin this client was made for"
            )));
            return Box::pin(std::future::ready(Err(e)));
        }
        let named = self.allow.allows_name(&host) && !is_localhost(&host);
        if !named && !is_localhost(&host) {
            let e = refuse(EgressRefused::new(format!(
                "the host `{host}` is not listed"
            )));
            return Box::pin(std::future::ready(Err(e)));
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
                return Err(refuse(EgressRefused::new(format!(
                    "the host `{host}` resolves to no public address and none inside its ranges"
                ))));
            }
            let own = allow.own_listeners();
            let (dropped, kept): (Vec<SocketAddr>, Vec<SocketAddr>) =
                allowed.into_iter().partition(|a| {
                    ports
                        .iter()
                        .any(|p| own.reached_by(SocketAddr::new(a.ip(), *p)))
                });
            if !dropped.is_empty() {
                EgressCounters::count(&counters.resolve);
                let shown: Vec<String> = dropped.iter().map(|a| a.ip().to_string()).collect();
                let detail = format!(
                    "the host `{host}` resolves to {} at port {ports:?}, which reach this \
                     server's own listeners; dropped",
                    shown.join(", ")
                );
                if kept.is_empty() {
                    return Err(refuse(EgressRefused::own(format!(
                        "the host `{host}` resolves only to this server's own listeners ({detail})"
                    ))));
                }
                drop(refuse(EgressRefused::own(detail)));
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

    /// The rule for clients of the tenant `tenant` that send to the origins of `urls` only:
    /// each URL is checked first ([`check_target`](Self::check_target)), so a client is never
    /// made for an origin the rule refuses. For a client whose URLs are known when it is
    /// made: a notifier, an export sink, a tenant's upstreams.
    ///
    /// # Errors
    ///
    /// The first URL the rule refuses.
    pub fn for_urls<'a>(
        &self,
        tenant: &str,
        urls: impl IntoIterator<Item = &'a reqwest::Url>,
    ) -> Result<ClientEgress, EgressRefused> {
        let mut set = std::collections::BTreeSet::new();
        for url in urls {
            self.check_target(url)?;
            set.insert(Origin::of(url)?);
        }
        Ok(self.bound(tenant, set, false))
    }

    /// The rule for the key-fetch clients of one state of the tenant `tenant`, whose URLs are
    /// learnt as they are fetched (a key URL named by a discovery document). Each key source
    /// takes its own handle ([`ClientEgress::for_source`]), which adds the origins of the
    /// URLs the tenant's file names, uncounted, and learns at most
    /// [`MAX_LEARNT_PER_SOURCE`] more when [`ClientEgress::check_target`] passes them. A name
    /// is resolved only once one of its origins is in the set. Each call makes a new set: no
    /// two tenant states, and so no two tenants, share one.
    pub fn for_fetches(&self, tenant: &str) -> ClientEgress {
        self.bound(tenant, std::collections::BTreeSet::new(), true)
    }

    fn bound(
        &self,
        tenant: &str,
        set: std::collections::BTreeSet<Origin>,
        learns: bool,
    ) -> ClientEgress {
        ClientEgress {
            egress: self.clone(),
            origins: Arc::new(Origins {
                set: std::sync::Mutex::new(set),
                learns,
            }),
            source: Arc::default(),
            tenant: Arc::from(tenant),
        }
    }

    /// The check of a request's URL that no resolver sees: it is `http` or `https`, a literal
    /// IP host must be inside a range, a loopback name (which the key-fetch clients connect
    /// to the loopback addresses without a resolver) needs a range holding `127.0.0.1`, and
    /// neither may reach this server ([`OwnListeners::reached_by`]) at the URL's port. A name
    /// is checked by the resolver, and here too, so a URL learnt at run time (a JWKS location
    /// from a discovery document) is refused before the request is built.
    ///
    /// # Errors
    ///
    /// Why the URL may not be fetched ([`EgressRefused::detail`] names its host only).
    pub fn check_target(&self, url: &reqwest::Url) -> Result<(), EgressRefused> {
        if !matches!(url.scheme(), "http" | "https") {
            return Err(EgressRefused::new("not an http or https URL"));
        }
        self.allow.check_host_why(url).map_err(|r| {
            if r.own {
                EgressCounters::count(&self.counters.target);
                EgressRefused::own(r.why)
            } else {
                EgressRefused::new(r.why)
            }
        })
    }
}

/// The egress rule bound to the origins a set of clients of one tenant may send to
/// ([`Egress::for_urls`], [`Egress::for_fetches`]). A client is made from it with
/// [`apply`](Self::apply), and each request's URL is checked first with
/// [`check_target`](Self::check_target). Cheap to clone; clones share the origins and the
/// key source.
#[derive(Debug, Clone)]
pub struct ClientEgress {
    egress: Egress,
    origins: Arc<Origins>,
    /// The origins learnt through this handle's key source.
    source: Arc<Learnt>,
    /// The tenant, for the platform's log.
    tenant: Arc<str>,
}

impl ClientEgress {
    /// `builder` as a tenant client of these origins: names resolved through
    /// [`EgressResolver`] (which also drops each address that reaches this server at the port
    /// of the name's origins, so no connection is opened to one), no redirect followed (a
    /// redirect would lead to a URL no check saw), no proxy from the environment (the
    /// resolver would check the proxy's name instead of the target's), and every new
    /// connection checked again once it is made ([`OwnListenerLayer`], a second layer: a
    /// connection whose peer reaches this server, or is not known, is dropped before anything
    /// is sent on it). The caller adds no `resolve_to_addrs` override after this (it would
    /// skip the resolver).
    pub fn apply(&self, builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
        builder
            .dns_resolver(Arc::new(EgressResolver {
                allow: Arc::clone(&self.egress.allow),
                inner: Arc::clone(&self.egress.resolver),
                origins: Arc::clone(&self.origins),
                counters: Arc::clone(&self.egress.counters),
                tenant: Arc::clone(&self.tenant),
            }))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connector_layer(OwnListenerLayer {
                own: Arc::new(self.egress.allow.own.clone()),
                counters: Arc::clone(&self.egress.counters),
                tenant: Arc::clone(&self.tenant),
            })
    }

    /// A handle of these clients' origins for one key source: the origins of `configured`
    /// (the URLs the tenant's file names for it, or that it derives from them, such as an
    /// issuer's discovery URL) are added to the set, uncounted, and the source learns at most
    /// [`MAX_LEARNT_PER_SOURCE`] more. A URL that does not parse is left out (the check of
    /// its fetch refuses it).
    #[must_use]
    pub fn for_source<'a>(&self, configured: impl IntoIterator<Item = &'a str>) -> Self {
        {
            let mut set = self.origins.lock();
            for url in configured {
                if let Some(o) = reqwest::Url::parse(url)
                    .ok()
                    .and_then(|u| Origin::of(&u).ok())
                {
                    set.insert(o);
                }
            }
        }
        Self {
            source: Arc::default(),
            ..self.clone()
        }
    }

    /// The tenant these clients are bound for.
    pub fn tenant(&self) -> &str {
        &self.tenant
    }

    /// [`Egress::check_target`], and the URL's origin must be one of these clients': one they
    /// were made for, or, for a key source, one its file names or one it learns now, within
    /// [`MAX_LEARNT_PER_SOURCE`]. A refusal is logged for the platform (`REFUSAL_LOG`).
    ///
    /// # Errors
    ///
    /// Why the URL may not be fetched; it shows as [`REFUSED`].
    pub fn check_target(&self, url: &reqwest::Url) -> Result<(), EgressRefused> {
        self.check_target_inner(url).inspect_err(|e| {
            note_refusal(&self.tenant, "target", e);
        })
    }

    fn check_target_inner(&self, url: &reqwest::Url) -> Result<(), EgressRefused> {
        self.egress.check_target(url)?;
        let origin = Origin::of(url)?;
        let mut set = self.origins.lock();
        if set.contains(&origin) {
            return Ok(());
        }
        if self.origins.learns {
            let mut learnt = self
                .source
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if learnt.len() < MAX_LEARNT_PER_SOURCE {
                learnt.insert(origin.clone());
                set.insert(origin);
                return Ok(());
            }
            if let Some(left_out) = LEARNT_FULL_LOG.allow(&self.tenant) {
                tracing::warn!(
                    tenant = %self.tenant,
                    max = MAX_LEARNT_PER_SOURCE,
                    left_out,
                    "a key source of a tenant has learnt as many origins as it may; a key URL \
                     at a new origin is refused until the tenant's state is built again"
                );
            }
        }
        Err(EgressRefused::new(format!(
            "the host `{}` port {} is not an origin this client was made for",
            origin.host, origin.port
        )))
    }
}

/// The connect-time check of [`ClientEgress::apply`], a second layer under the resolver's: a
/// layer over a tenant client's connector that drops a new connection whose peer reaches this
/// server ([`OwnListeners::reached_by`]), or whose peer address the connection does not
/// report, before the request is written. It sees the address actually connected; over
/// `https://` it runs after the TLS handshake. The resolver and [`Egress::check_target`]
/// refuse such an address before any connection, so this layer is reached only if they were
/// passed by: a literal address in a URL whose check was not made, or an address of this
/// host that the last read of its interfaces did not hold yet.
///
/// What neither layer closes: an address that appears on this host (a VIP moved to it, an
/// interface added) is not refused until the next read of the interfaces, up to
/// `HOST_ADDRS_REFRESH` (5 seconds) later; a connection opened to it in that window is
/// checked only when it is made, so the client's pool may reuse it for later requests for as
/// long as it stays open. reqwest offers no way to drop a client's pooled connections when the snapshot
/// changes, so this is documented, not closed: list such addresses in `[tenancy]
/// own_addresses`, which is refused from the start.
#[derive(Debug, Clone)]
pub struct OwnListenerLayer {
    own: Arc<OwnListeners>,
    counters: Arc<EgressCounters>,
    tenant: Arc<str>,
}

impl<S> tower::Layer<S> for OwnListenerLayer {
    type Service = OwnListenerCheck<S>;

    fn layer(&self, inner: S) -> Self::Service {
        OwnListenerCheck {
            inner,
            own: Arc::clone(&self.own),
            counters: Arc::clone(&self.counters),
            tenant: Arc::clone(&self.tenant),
        }
    }
}

/// The service of [`OwnListenerLayer`].
#[derive(Debug, Clone)]
pub struct OwnListenerCheck<S> {
    inner: S,
    own: Arc<OwnListeners>,
    counters: Arc<EgressCounters>,
    tenant: Arc<str>,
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
        let tenant = Arc::clone(&self.tenant);
        let connecting = self.inner.call(req);
        Box::pin(async move {
            let conn = connecting.await?;
            let mut extras = axum::http::Extensions::new();
            hyper_util::client::legacy::connect::Connection::connected(&conn)
                .get_extras(&mut extras);
            let peer = extras
                .get::<hyper_util::client::legacy::connect::HttpInfo>()
                .map(hyper_util::client::legacy::connect::HttpInfo::remote_addr);
            let refused = match peer {
                Some(peer) if !own.reached_by(peer) => return Ok(conn),
                Some(peer) => {
                    EgressCounters::count(&counters.connect);
                    EgressRefused::own(format!(
                        "the address {} port {} reaches this server's own listeners",
                        peer.ip(),
                        peer.port()
                    ))
                }
                None => EgressRefused::new("the connection does not report its peer address"),
            };
            note_refusal(&tenant, "connect", &refused);
            Err(refused.into())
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

    /// A lookup that waits or runs keeps the place of its request, also when that is gone.
    #[test]
    fn a_name_lookup_keeps_the_place_of_its_request() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        let place = Arc::new(());
        let (go, wait) = std::sync::mpsc::channel::<()>();
        runtime.block_on(async {
            // The one thread of the pool is busy, so the lookup waits for it.
            let busy = tokio::task::spawn_blocking(move || wait.recv());
            let mut request = Box::pin(crate::place::holding(Arc::clone(&place), async {
                SystemResolver.resolve("127.0.0.1".parse().unwrap()).await
            }));
            assert!(futures_util::poll!(&mut request).is_pending());
            drop(request);
            assert_eq!(Arc::strong_count(&place), 2);
            go.send(()).unwrap();
            busy.await.unwrap().unwrap();
            // Runs after the lookup, on the same thread.
            tokio::task::spawn_blocking(|| ()).await.unwrap();
            assert_eq!(Arc::strong_count(&place), 1);
            let found = SystemResolver.resolve("127.0.0.1".parse().unwrap()).await;
            let found: Vec<SocketAddr> = found.unwrap().collect();
            assert_eq!(found, ["127.0.0.1:0".parse().unwrap()]);
        });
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
            .apply(attenuo_tls::http_client_builder(attenuo_tls::Peer::Other))
            .build()
            .unwrap()
    }

    /// `e` bound to the origins of `urls`, unchecked.
    fn bound(e: &Egress, urls: &[&str]) -> ClientEgress {
        let set = urls
            .iter()
            .map(|u| Origin::of(&reqwest::Url::parse(u).unwrap()).unwrap())
            .collect();
        e.bound("t", set, false)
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
        let text = chain(&e);
        assert!(
            text.contains("resolves to no public address and none inside its ranges"),
            "{text}"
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
        assert!(chain(&e).contains("is not listed"));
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
            ("6to4 relay anycast", "192.88.99.1"),
            ("v6 IPv4-translated", "::ffff:0:10.0.0.1"),
            ("v6 IPv4-translated public", "::ffff:0:8.8.8.8"),
            ("v6 documentation 3fff::/20", "3fff::1"),
            ("v6 documentation 3fff::/20", "3fff:fff:ffff::1"),
            ("v6 segment routing", "5f00::1"),
            ("v6 segment routing", "5f00:ffff::1"),
            ("v6 ORCHIDv2", "2001:20::1"),
            ("v6 ORCHIDv2", "2001:2f:ffff::1"),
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
            "192.88.98.255",
            "192.88.100.1",
            "3fff:1000::1",
            "5eff:ffff::1",
            "5f01::1",
            "2001:4860::8888",
            "2001:30::1",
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
            tenant: Arc::from("t"),
        };
        match r.resolve(name.parse::<Name>().unwrap()).await {
            Ok(addrs) => Ok(addrs.map(|a| a.ip()).collect()),
            Err(err) => {
                Err(refusal_in(&*err).map_or_else(|| err.to_string(), |r| r.detail().to_owned()))
            }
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
        let refused = e.check_target(&url).unwrap_err().detail().to_owned();
        assert!(refused.contains("127.0.0.1 is in no range"), "{refused}");
        let url = reqwest::Url::parse(&format!("http://localhost:{port}/")).unwrap();
        assert!(e.check_target(&url).is_err());
        let url = reqwest::Url::parse("http://other.test/").unwrap();
        assert!(e.check_target(&url).is_err());
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    /// A listener on the unspecified address is reached through the addresses of this host's
    /// interfaces as last read (here a list given by the test), never through an address a
    /// socket can merely be bound to: this host's own address left out of the list is not
    /// reached, though a bind to it succeeds, as a bind to any address does with non-local
    /// binds allowed. Loopback and the unspecified address are always this host's. While the
    /// interfaces are not known (never read, or the last read failed), every address at the
    /// listener's port is: the check fails closed.
    #[test]
    fn this_host_is_its_interface_addresses_not_what_a_bind_accepts() {
        let own = OwnListeners::new(["0.0.0.0:443".parse().unwrap(), "[::]:8443".parse().unwrap()]);
        let listed: Vec<IpAddr> = vec![
            "203.0.113.7".parse().unwrap(),
            "2001:db8::7".parse().unwrap(),
            "::ffff:198.51.100.9".parse().unwrap(),
        ];
        let reached =
            |a: &str, host: Option<&[IpAddr]>| own.reached_by_with(a.parse().unwrap(), host);
        for a in [
            "203.0.113.7:443",
            "[::ffff:203.0.113.7]:443",
            "198.51.100.9:443",
            "[2001:db8::7]:8443",
            "127.0.0.1:443",
            "[::1]:8443",
            "0.0.0.0:443",
        ] {
            assert!(reached(a, Some(&listed)), "{a}");
        }
        for a in [
            "203.0.113.8:443",
            "8.8.8.8:443",
            "203.0.113.7:444",
            "[2001:db8::8]:8443",
        ] {
            assert!(!reached(a, Some(&listed)), "{a}");
        }
        // The interfaces are not known: every address at a listener's port, none at another.
        for a in [
            "127.0.0.1:443",
            "[::1]:8443",
            "0.0.0.0:443",
            "203.0.113.7:443",
            "8.8.8.8:443",
            "10.1.2.3:443",
            "[2001:db8::8]:8443",
        ] {
            assert!(reached(a, None), "{a}");
        }
        assert!(!reached("8.8.8.8:444", None));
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
            assert!(!reached(&format!("{real}:443"), Some(&listed)), "{real}");
            assert!(reached(&format!("{real}:443"), Some(&[real])), "{real}");
        }
    }

    /// The refusal log is limited: one line per tenant, stage and kind a window. A refusal
    /// for reaching this server has a window of its own, so dull refusals do not hide it.
    #[test]
    fn refusals_are_logged_once_a_window_and_an_own_one_is_never_hidden() {
        let other = EgressRefused::new("the host `x.test` is not listed");
        let own = EgressRefused::own("the address 127.0.0.1 port 8443 reaches this server");
        let t = "log-limit-tenant";
        assert!(note_refusal(t, "target", &other));
        assert!(!note_refusal(t, "target", &other));
        assert!(note_refusal(t, "target", &own));
        assert!(!note_refusal(t, "target", &own));
        assert!(!note_refusal(t, "target", &other));
        assert!(note_refusal(t, "resolve", &other));
        assert!(note_refusal("log-limit-other", "target", &other));
    }

    /// A test's snapshot: the reads `reads` answers in turn (the last again once they run
    /// out), timed by a clock the test moves.
    fn test_cache(
        reads: Vec<std::io::Result<Vec<IpAddr>>>,
    ) -> (
        Arc<HostAddrsCache>,
        Arc<std::sync::Mutex<std::time::Instant>>,
    ) {
        let clock = Arc::new(std::sync::Mutex::new(std::time::Instant::now()));
        let reads = std::sync::Mutex::new(std::collections::VecDeque::from(reads));
        let at = Arc::clone(&clock);
        let cache = HostAddrsCache::new(
            Box::new(move || {
                let mut reads = reads.lock().unwrap();
                let next = if reads.len() > 1 {
                    reads.pop_front().unwrap()
                } else {
                    match reads.front().unwrap() {
                        Ok(a) => Ok(a.clone()),
                        Err(e) => Err(std::io::Error::new(e.kind(), e.to_string())),
                    }
                };
                next
            }),
            Box::new(move || *at.lock().unwrap()),
        );
        (Arc::new(cache), clock)
    }

    /// The snapshot: a failed read keeps the last good one for its grace, then the check
    /// fails closed; a snapshot not read again for longer than the grace (a refresh thread
    /// that died or hangs) fails closed too; a good read restores it. A listener on the
    /// unspecified address shows it: an address that is not this host's is refused at its
    /// port only while the snapshot is unread.
    #[test]
    fn a_snapshot_lasts_its_grace_after_its_read_then_the_check_fails_closed() {
        let host: Vec<IpAddr> = vec!["192.0.2.50".parse().unwrap()];
        let (cache, clock) = test_cache(vec![
            Ok(host.clone()),
            Err(std::io::Error::other("no interfaces")),
            Err(std::io::Error::other("no interfaces")),
            Ok(host.clone()),
        ]);
        let own = OwnListeners::new(["0.0.0.0:443".parse().unwrap()])
            .with_host_cache_for_tests(Arc::clone(&cache));
        let outside = || own.reached_by("198.51.100.1:443".parse().unwrap());
        let tick = |d: u64| *clock.lock().unwrap() += std::time::Duration::from_secs(d);
        // Never read: fails closed.
        assert!(cache.current().is_none());
        assert!(outside());
        cache.refresh();
        assert_eq!(cache.current().as_deref(), Some(&host));
        assert!(!outside());
        assert!(own.reached_by("192.0.2.50:443".parse().unwrap()));
        // A failed read within the grace keeps the snapshot.
        tick(10);
        cache.refresh();
        assert_eq!(cache.current().as_deref(), Some(&host));
        assert!(!outside());
        // Failing still, past the grace of the last good read: fails closed.
        tick(HOST_ADDRS_GRACE.as_secs() - 10 + 1);
        cache.refresh();
        assert!(cache.current().is_none());
        assert!(outside());
        // A good read again.
        cache.refresh();
        assert!(!outside());
        // No read at all for longer than the grace (the thread is gone): fails closed.
        tick(HOST_ADDRS_GRACE.as_secs());
        assert!(!outside());
        tick(1);
        assert!(outside());
    }

    /// The snapshot is read before `start` returns, so a tenant loaded right after start
    /// sees this host's addresses rather than the fail-closed answer.
    #[test]
    fn the_first_read_is_made_before_start_returns() {
        let host: Vec<IpAddr> = vec!["192.0.2.50".parse().unwrap()];
        let (cache, _clock) = test_cache(vec![Ok(host.clone())]);
        cache.start();
        assert_eq!(cache.current().as_deref(), Some(&host));
    }

    /// The listeners of a config read the process's snapshot, already read: with a listener on
    /// the unspecified address, an address that is no interface of this host (TEST-NET-1) is
    /// not refused at its port, and loopback is. A snapshot not started or not read would
    /// refuse every address there.
    #[test]
    fn the_listeners_of_a_config_read_a_snapshot_already_read() {
        let mut config = crate::config::Config::default();
        config.server.listen = "0.0.0.0:18443".parse().unwrap();
        let own = OwnListeners::of(&config).unwrap();
        assert!(own.reached_by("127.0.0.1:18443".parse().unwrap()));
        assert!(!own.reached_by("192.0.2.1:18443".parse().unwrap()));
        assert!(!own.reached_by("192.0.2.1:18444".parse().unwrap()));
    }

    /// While this host's interfaces are not known, a name that resolves to an address that is
    /// not loopback, at the port of a listener on the unspecified address, is refused by the
    /// resolver: no connection is tried. The same name at another port, or with the
    /// interfaces known and the address not among them, is kept.
    #[tokio::test]
    async fn with_the_interfaces_unread_a_wildcard_listeners_port_is_refused_everywhere() {
        let resolve = |host: Option<Vec<IpAddr>>, port: u16| async move {
            let own = OwnListeners::new(["0.0.0.0:8443".parse().unwrap()])
                .with_host_addrs_for_tests(host);
            let t = Arc::new(Table(
                HashMap::from([("svc.test".to_owned(), vec![IpAddr::from([10, 1, 2, 3])])]),
                AtomicUsize::new(0),
            ));
            let e = Egress::with_resolver(
                allow(&["svc.test", "10.0.0.0/8"]).with_own_listeners(own),
                t,
            );
            let r = EgressResolver {
                allow: Arc::clone(&e.allow),
                inner: Arc::clone(&e.resolver),
                origins: bound(&e, &[&format!("https://svc.test:{port}/")]).origins,
                counters: e.counters(),
                tenant: Arc::from("t"),
            };
            let out = match r.resolve("svc.test".parse::<Name>().unwrap()).await {
                Ok(a) => Ok(a.map(|a| a.ip()).collect::<Vec<_>>()),
                Err(err) => Err(refusal_in(&*err).unwrap().detail().to_owned()),
            };
            (out, e.counters().by_stage()[0].1)
        };
        let (out, counted) = resolve(None, 8443).await;
        assert!(out.unwrap_err().contains("own listeners"));
        assert_eq!(counted, 1);
        let (out, counted) = resolve(None, 9443).await;
        assert_eq!(out.unwrap(), [IpAddr::from([10, 1, 2, 3])]);
        assert_eq!(counted, 0);
        let (out, _) = resolve(Some(vec!["192.0.2.1".parse().unwrap()]), 8443).await;
        assert_eq!(out.unwrap(), [IpAddr::from([10, 1, 2, 3])]);
        let (out, _) = resolve(Some(vec!["10.1.2.3".parse().unwrap()]), 8443).await;
        assert!(out.is_err());
    }

    /// Of an answer that holds both an own listener's address and another, at the origin's
    /// port, only the other is kept: the client cannot connect to the own one even when it
    /// tries the addresses in turn. The lookup is counted at `resolve`.
    #[tokio::test]
    async fn a_mixed_answer_keeps_only_the_addresses_that_are_not_own() {
        let own = OwnListeners::new(["127.0.0.1:8443".parse().unwrap()])
            .with_host_addrs_for_tests(Some(Vec::new()));
        let t = Arc::new(Table(
            HashMap::from([(
                "mixed.test".to_owned(),
                vec![IpAddr::from([127, 0, 0, 1]), IpAddr::from([127, 0, 0, 2])],
            )]),
            AtomicUsize::new(0),
        ));
        let e = Egress::with_resolver(
            allow(&["mixed.test", "127.0.0.0/8"]).with_own_listeners(own),
            t,
        );
        let r = EgressResolver {
            allow: Arc::clone(&e.allow),
            inner: Arc::clone(&e.resolver),
            origins: bound(&e, &["https://mixed.test:8443/"]).origins,
            counters: e.counters(),
            tenant: Arc::from("t"),
        };
        let kept: Vec<IpAddr> = r
            .resolve("mixed.test".parse::<Name>().unwrap())
            .await
            .unwrap()
            .map(|a| a.ip())
            .collect();
        assert_eq!(kept, [IpAddr::from([127, 0, 0, 2])]);
        assert_eq!(e.counters().by_stage()[0], ("resolve", 1));
    }

    /// `OwnListeners::of` holds each listener a config binds (the main one, the forwarding,
    /// admin, metrics and console listeners and that of the identity provider when they are on) and the config's
    /// `own_addresses`; a listener that is off is not held.
    #[test]
    fn own_listeners_of_a_config_hold_every_listener_and_own_address() {
        let mut c = crate::config::Config::default();
        c.server.listen = "127.0.0.1:18080".parse().unwrap();
        c.server.forwarded_client_cert = Some(crate::config::ForwardedClientCertSection {
            listen: "127.0.0.1:18110".parse().unwrap(),
            trusted_peers: vec!["127.0.0.1".into()],
        });
        c.admin.listen = Some("127.0.0.1:18090".parse().unwrap());
        c.metrics.enabled = true;
        c.metrics.listen = "127.0.0.1:18100".parse().unwrap();
        c.admin_ui.enabled = true;
        c.admin_ui.listen = "127.0.0.1:18101".parse().unwrap();
        c.admin_ui.scim = Some(
            serde_json::from_value(serde_json::json!({
                "listen": "127.0.0.1:18104",
                "name": "corp-idp",
                "join_claim": "sub",
                "unknown_accounts": "refuse",
            }))
            .unwrap(),
        );
        c.tenancy = Some(crate::config::TenancySection {
            own_addresses: vec!["198.51.100.7".into()],
            ..Default::default()
        });
        let own = OwnListeners::of(&c).unwrap();
        for (kind, at) in [
            ("main", "127.0.0.1:18080"),
            ("forwarding", "127.0.0.1:18110"),
            ("admin", "127.0.0.1:18090"),
            ("metrics", "127.0.0.1:18100"),
            ("console", "127.0.0.1:18101"),
            ("identity provider", "127.0.0.1:18104"),
            ("own address", "198.51.100.7:1"),
        ] {
            assert!(own.reached_by(at.parse().unwrap()), "{kind}: {at}");
        }
        assert!(!own.reached_by("127.0.0.1:18081".parse().unwrap()));
        // Listeners that are off are not held.
        c.metrics.enabled = false;
        c.admin_ui.enabled = false;
        let own = OwnListeners::of(&c).unwrap();
        assert!(!own.reached_by("127.0.0.1:18100".parse().unwrap()));
        assert!(!own.reached_by("127.0.0.1:18101".parse().unwrap()));
        assert!(!own.reached_by("127.0.0.1:18104".parse().unwrap()));
        // An entry that is not an address or a range is refused.
        c.tenancy = Some(crate::config::TenancySection {
            own_addresses: vec!["lb.example.com".into()],
            ..Default::default()
        });
        assert!(OwnListeners::of(&c).is_err());
    }

    /// `[tenancy] own_addresses` reach this server at every port: an address or range listed
    /// there is refused by the resolver, the target check and the connect check, whatever
    /// the port, and an address outside them is not. An IPv4-mapped or NAT64 form of a listed
    /// address is the same address.
    #[test]
    fn own_addresses_are_refused_at_every_port() {
        let own = OwnListeners::new([])
            .with_addresses(&["203.0.113.10".into(), "10.96.0.0/12".into()])
            .unwrap()
            .with_host_addrs_for_tests(Some(Vec::new()));
        for a in [
            "203.0.113.10:443",
            "203.0.113.10:1",
            "10.96.0.1:80",
            "10.111.255.254:6443",
            "[::ffff:203.0.113.10]:443",
            "[64:ff9b::cb00:710a]:443",
        ] {
            assert!(own.reached_by(a.parse().unwrap()), "{a}");
        }
        for a in ["203.0.113.11:443", "10.95.255.255:80", "10.112.0.0:80"] {
            assert!(!own.reached_by(a.parse().unwrap()), "{a}");
        }
        let a = allow(&["10.0.0.0/8", "203.0.113.0/24"]).with_own_listeners(own);
        let e = a.check_url("https://10.96.0.10:8443/").unwrap_err();
        assert!(e.contains("own listeners or own addresses"), "{e}");
        a.check_url("https://10.95.0.10:8443/").unwrap();
    }

    /// An `egress_allow` range in NAT64 form is the NAT64 addresses it names, never the IPv4
    /// addresses they carry: `64:ff9b::/96` does not open loopback, the metadata address or
    /// the private ranges. A range of IPv4-mapped addresses is refused (it would read as the
    /// IPv4 range); a single mapped address is the IPv4 address. The NAT64 form still counts
    /// for an own address.
    #[test]
    fn a_nat64_allow_range_is_only_the_nat64_addresses() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        for entry in ["64:ff9b::/96", "64:ff9b::a00:0/104"] {
            let a = allow(&[entry]);
            for v4 in [
                "127.0.0.1",
                "169.254.169.254",
                "10.1.2.3",
                "8.8.8.8",
                "0.0.0.0",
            ] {
                assert!(!a.allows_address(ip(v4)), "{entry} allows {v4}");
                assert!(
                    !a.allows_address(ip(&format!("::ffff:{v4}"))),
                    "{entry} allows ::ffff:{v4}"
                );
            }
            assert!(a.allows_address(ip("64:ff9b::a01:203")), "{entry}");
            assert!(!a.allows_address(ip("64:ff9c::a01:203")), "{entry}");
            let e = a.check_url("https://127.0.0.1/").unwrap_err();
            assert!(!e.is_empty());
            let e = a.check_url("https://10.1.2.3/").unwrap_err();
            assert!(!e.is_empty());
        }
        assert!(!allow(&["64:ff9b::/104"]).allows_address(ip("64:ff9b::a01:203")));
        for entry in [
            "::ffff:0:0/96",
            "::ffff:10.0.0.0/104",
            "::ffff:127.0.0.1/128",
        ] {
            let e = EgressAllow::parse(&[entry.to_owned()]).unwrap_err();
            assert!(e.contains("write it as an IPv4 range"), "{entry}: {e}");
        }
        let a = allow(&["::ffff:10.0.0.1"]);
        assert!(a.allows_address(ip("10.0.0.1")));
        assert!(a.allows_address(ip("::ffff:10.0.0.1")));
        assert!(!a.allows_address(ip("10.0.0.2")));
        assert!(!a.allows_address(ip("64:ff9b::a00:1")));
        // An own address: each form counts, a range written in NAT64 form too.
        let own = OwnListeners::new([])
            .with_addresses(&["64:ff9b::a60:0/108".into(), "203.0.113.10".into()])
            .unwrap()
            .with_host_addrs_for_tests(Some(Vec::new()));
        for a in [
            "10.96.0.1:80",
            "[64:ff9b::a60:1]:80",
            "[::ffff:10.96.0.1]:80",
            "[64:ff9b::cb00:710a]:443",
        ] {
            assert!(own.reached_by(a.parse().unwrap()), "{a}");
        }
        assert!(!own.reached_by("10.112.0.1:80".parse().unwrap()));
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
        ])
        .with_host_addrs_for_tests(Some(vec!["192.0.2.50".parse().unwrap()]));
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

    /// Two listeners at one port: on 127.0.0.2, and on 127.0.0.1. The system gives a port
    /// that is free on the first address; another test of this process may hold the same
    /// number on the second, so this asks again until both are free.
    async fn listeners_at_one_port() -> (tokio::net::TcpListener, tokio::net::TcpListener) {
        for _ in 0..100 {
            let other = tokio::net::TcpListener::bind("127.0.0.2:0").await.unwrap();
            let port = other.local_addr().unwrap().port();
            match tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port))).await {
                Ok(own) => return (other, own),
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {}
                Err(e) => panic!("127.0.0.1:{port} cannot be bound: {e}"),
            }
        }
        panic!("no port was free on both 127.0.0.2 and 127.0.0.1");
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

    /// The chain of `e`'s errors, as one text, with the reason of a refusal by the egress
    /// rule (which its text leaves out) after it.
    fn chain(e: &reqwest::Error) -> String {
        let text = crate::idp::jwks::error_chain(e);
        match refusal_in(e) {
            Some(r) => format!("{text} [{}]", r.detail()),
            None => text,
        }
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
            let checked = e
                .for_urls("t", [&reqwest::Url::parse(&url).unwrap()])
                .unwrap();
            let c = checked
                .apply(attenuo_tls::http_client_builder(attenuo_tls::Peer::Other))
                .build()
                .unwrap();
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
            let why = e.check_target(&url).unwrap_err().detail().to_owned();
            assert!(why.contains("own listeners"), "{literal}: {why}");
            assert!(e.for_urls("t", [&url]).is_err(), "{literal}");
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
            assert!(e.for_urls("t", [&url]).is_err(), "{literal}");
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
        let c = e.for_urls("t", [&at("https://ok.test:8443/a")]).unwrap();
        c.check_target(&at("https://ok.test:8443/b?x=1")).unwrap();
        c.check_target(&at("https://OK.TEST.:8443/c")).unwrap();
        for refused in [
            "https://ok.test/a",
            "http://ok.test:8443/a",
            "https://other.test:8443/a",
        ] {
            let why = c
                .check_target(&at(refused))
                .unwrap_err()
                .detail()
                .to_owned();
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
        // A refusal shows only the one text; the reason is for the platform's log.
        let refused = c
            .check_target(&at("https://other.test:8443/a"))
            .unwrap_err();
        assert_eq!(refused.to_string(), REFUSED);
        // A URL the rule refuses is never learnt.
        let fresh = e.for_fetches("t").for_source([]);
        assert!(fresh.check_target(&at("https://nowhere.test/")).is_err());
        assert!(fresh.origins.ports_of("nowhere.test").is_empty());
    }

    /// The key fetches of one tenant state: each source's configured URLs are in the set
    /// from the start and never count; each source learns at most `MAX_LEARNT_PER_SOURCE`
    /// more, so a source that learns many origins (a federated IdP naming a `jwks_uri` at
    /// one port after another) fills only its own allowance, and the other sources keep
    /// theirs and their configured URLs. Two calls of `for_fetches` (two tenant states, two
    /// tenants) never share a set.
    #[test]
    fn each_key_source_learns_within_its_own_bound() {
        let (e, _) = egress(&["idp.test", "keys.test", "other.test"], &[]);
        let at = |u: &str| reqwest::Url::parse(u).unwrap();
        let alpha = e.for_fetches("alpha");
        let greedy = alpha.for_source(["https://idp.test/.well-known/openid-configuration"]);
        let other = alpha.for_source(["https://other.test/jwks"]);
        for i in 0..MAX_LEARNT_PER_SOURCE {
            greedy
                .check_target(&at(&format!("https://keys.test:{}/", 1000 + i)))
                .unwrap();
        }
        // Learnt already: still in.
        greedy
            .check_target(&at("https://keys.test:1000/again"))
            .unwrap();
        // Past its allowance: refused, also its own configured origin stays in.
        let refused = greedy
            .check_target(&at("https://keys.test:9/"))
            .unwrap_err();
        assert!(
            refused.detail().contains("not an origin"),
            "{}",
            refused.detail()
        );
        greedy
            .check_target(&at("https://idp.test/.well-known/openid-configuration"))
            .unwrap();
        // The other source: its configured URL, and an allowance of its own.
        other.check_target(&at("https://other.test/jwks")).unwrap();
        for i in 0..MAX_LEARNT_PER_SOURCE {
            other
                .check_target(&at(&format!("https://keys.test:{}/", 2000 + i)))
                .unwrap();
        }
        assert!(other.check_target(&at("https://keys.test:9/")).is_err());
        // The client resolves the names of every origin in the set.
        assert_eq!(
            alpha.origins.ports_of("keys.test").len(),
            2 * MAX_LEARNT_PER_SOURCE
        );
        // Another tenant's set holds none of them.
        let beta = e.for_fetches("beta");
        assert!(!Arc::ptr_eq(&alpha.origins, &beta.origins));
        assert!(beta.origins.ports_of("keys.test").is_empty());
        assert!(beta.origins.ports_of("idp.test").is_empty());
        let beta_source = beta.for_source([]);
        beta_source
            .check_target(&at("https://keys.test:1000/"))
            .unwrap();
        assert_eq!(beta.origins.ports_of("keys.test"), [1000]);
        assert_eq!(beta.tenant(), "beta");
        assert_eq!(greedy.tenant(), "alpha");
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
        if !attenuo_proxy::testing::second_loopback_available([127, 0, 0, 2].into()) {
            return;
        }
        // Another listener on 127.0.0.2, and the own one on 127.0.0.1 at the same port: the
        // URL's port is one, and only the address tells them apart.
        let (l, own_listener) = listeners_at_one_port().await;
        let other = l.local_addr().unwrap();
        let port = other.port();
        let other_hits = counting(l, OK);
        let own_hits = counting(own_listener, OK);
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
                .for_urls("t", [&reqwest::Url::parse(&url).unwrap()])
                .unwrap()
                .apply(
                    attenuo_tls::http_client_builder(attenuo_tls::Peer::Other)
                        .pool_max_idle_per_host(0),
                )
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
                .for_urls("t", [&reqwest::Url::parse(&url).unwrap()])
                .unwrap()
                .apply(attenuo_tls::http_client_builder(attenuo_tls::Peer::Other))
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
