//! Connections without TLS ([`TlsSetting::Disable`](super::TlsSetting::Disable)): to a Unix
//! socket or a loopback address only, opened here rather than by `tokio-postgres`, for two
//! reasons.
//!
//! * **No name lookup.** Every target is an IP address or a socket path fixed when the config
//!   is checked; `localhost` is taken as `127.0.0.1` then `::1`, never looked up, so a hosts
//!   file or resolver cannot send the connection anywhere else.
//! * **SCRAM only.** `tokio-postgres` answers a server that asks for a cleartext or an MD5
//!   password. Without TLS, anything listening on the port (another local process that took
//!   it) could ask and read the password. The socket is wrapped in [`ScramOnly`], which reads
//!   the server's messages up to the end of authentication and fails the connection, before
//!   the client sees the request, when the server asks for either. SCRAM never sends the
//!   password; a server that needs none (trust, peer) is accepted.
//! * **A real SCRAM cost.** The client's SCRAM proof lets whoever reads it test password
//!   guesses offline, at the cost of the iteration count the server picked. `tokio-postgres`
//!   accepts any count, even 1, so a listener on the port could ask for a cheap one.
//!   [`ScramOnly`] fails the connection when the server's first SCRAM message asks for fewer
//!   than [`MIN_SCRAM_ITERATIONS`] (Postgres uses 4096 unless `scram_iterations` is
//!   lowered), before the client sees it, so no proof is sent.
//!
//! The socket gets the keepalive and `TCP_USER_TIMEOUT` of the config, as `tokio-postgres`
//! would set them.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_postgres::config::Host;
use tokio_postgres::tls::{NoTls, NoTlsStream};
use tokio_postgres::{Client, Connection};

use super::pool::{db_error, pg_error};
use crate::error::AuditError;

/// Where a connection without TLS may go: one of these, tried in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Target {
    /// A loopback address and port.
    Tcp(SocketAddr),
    /// A Unix socket file.
    #[cfg(unix)]
    Unix(PathBuf),
}

/// The addresses `localhost` stands for.
const LOCALHOST: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::LOCALHOST),
    IpAddr::V6(Ipv6Addr::LOCALHOST),
];

/// The targets of `pg`, in order, or why it names a host that is not a Unix socket or a
/// loopback address. `hostaddr`, when given, is where the connection goes, as libpq does.
pub(crate) fn targets(pg: &tokio_postgres::Config) -> Result<Vec<Target>, String> {
    let hosts = pg.get_hosts();
    let addrs = pg.get_hostaddrs();
    if !hosts.is_empty() && !addrs.is_empty() && hosts.len() != addrs.len() {
        return Err("`host` and `hostaddr` name a different number of hosts".into());
    }
    let n = hosts.len().max(addrs.len());
    let ports = pg.get_ports();
    if ports.len() > 1 && ports.len() != n {
        return Err("`port` names a different number of ports than there are hosts".into());
    }
    let not_local =
        || "TLS is required to a host that is not a Unix socket or a loopback address".to_owned();
    let mut out = Vec::new();
    for i in 0..n {
        let port = ports.get(i).or(ports.first()).copied().unwrap_or(5432);
        let ips: Vec<IpAddr> = match (addrs.get(i), hosts.get(i)) {
            (Some(ip), _) => vec![*ip],
            (None, Some(Host::Tcp(name))) => {
                let bare = name.trim_start_matches('[').trim_end_matches(']');
                match bare.parse::<IpAddr>() {
                    Ok(ip) => vec![ip],
                    Err(_) if name.eq_ignore_ascii_case("localhost") => LOCALHOST.to_vec(),
                    Err(_) => return Err(not_local()),
                }
            }
            #[cfg(unix)]
            (None, Some(Host::Unix(dir))) => {
                out.push(Target::Unix(dir.join(format!(".s.PGSQL.{port}"))));
                continue;
            }
            (None, None) => return Err("the URL names no host".into()),
        };
        // A `host` given beside a `hostaddr` is only a name (for TLS, unused here), but a
        // name other than a loopback one says the URL means another machine: refused too.
        if let Some(Host::Tcp(name)) = hosts.get(i) {
            let bare = name.trim_start_matches('[').trim_end_matches(']');
            let named_local = name.eq_ignore_ascii_case("localhost")
                || bare.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
            if !named_local {
                return Err(not_local());
            }
        }
        if !ips.iter().all(IpAddr::is_loopback) {
            return Err(not_local());
        }
        out.extend(
            ips.into_iter()
                .map(|ip| Target::Tcp(SocketAddr::new(ip, port))),
        );
    }
    if out.is_empty() {
        return Err("the URL names no host".into());
    }
    Ok(out)
}

/// The socket options of each TCP connection.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SocketLimits {
    pub(crate) keepalive_idle: Duration,
    pub(crate) keepalive_interval: Duration,
    pub(crate) keepalive_retries: u32,
    pub(crate) tcp_user_timeout: Duration,
}

/// A TCP or Unix socket.
pub(crate) enum PlainStream {
    Tcp(tokio::net::TcpStream),
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
}

impl AsyncRead for PlainStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            PlainStream::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(unix)]
            PlainStream::Unix(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for PlainStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            PlainStream::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(unix)]
            PlainStream::Unix(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            PlainStream::Tcp(s) => Pin::new(s).poll_flush(cx),
            #[cfg(unix)]
            PlainStream::Unix(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            PlainStream::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(unix)]
            PlainStream::Unix(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Why a connection without TLS was failed: the server asked for a password that would be sent
/// readable.
pub const NOT_SCRAM: &str = "the server asked for a cleartext or MD5 password over a \
     connection without TLS; only SCRAM (or no password) is accepted there, so the password \
     was not sent";

/// Why a connection without TLS was failed: the server's SCRAM challenge asked for fewer
/// iterations than [`MIN_SCRAM_ITERATIONS`], or could not be read.
pub const WEAK_SCRAM: &str = "the server asked for a SCRAM iteration count under 4096 over \
     a connection without TLS, which would make the client's proof cheap to guess against; \
     no proof was sent";

/// The fewest SCRAM iterations a server may ask for over a connection without TLS: the
/// Postgres default.
pub const MIN_SCRAM_ITERATIONS: u32 = 4096;

/// The authentication request codes `ScramOnly` refuses: cleartext and MD5.
const REFUSED: [u32; 2] = [3, 5];

/// The authentication request code of the server's first SCRAM message (`SASLContinue`).
const SASL_CONTINUE: u32 = 11;

/// The longest server-first SCRAM message read; a real one is about a hundred bytes.
const MAX_SASL_FIRST: usize = 4096;

/// Whether a server-first SCRAM message (`r=...,s=...,i=...`) asks for at least
/// [`MIN_SCRAM_ITERATIONS`]. A message without a readable `i=` fails.
fn iterations_ok(message: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(message) else {
        return false;
    };
    text.split(',')
        .find_map(|attr| attr.strip_prefix("i="))
        .and_then(|i| i.parse::<u32>().ok())
        .is_some_and(|i| i >= MIN_SCRAM_ITERATIONS)
}

/// A stream that fails, instead of passing it on, a server's request for a cleartext or MD5
/// password, or a SCRAM challenge with too few iterations (see the module docs). It reads message frames (a type byte and a 4-byte length)
/// until authentication ends (`AuthenticationOk` or an error), then only passes bytes through.
pub(crate) struct ScramOnly<S> {
    inner: S,
    done: bool,
    /// The frame header read so far.
    header: [u8; 5],
    header_len: usize,
    /// Body bytes of the current frame still to come.
    body_left: usize,
    /// The first four body bytes of an `R` frame (its request code), read so far.
    code: [u8; 4],
    code_len: usize,
    /// The rest of a `SASLContinue` frame's body, read so far.
    sasl: Vec<u8>,
}

impl<S> ScramOnly<S> {
    pub(crate) fn new(inner: S) -> Self {
        Self {
            inner,
            done: false,
            header: [0; 5],
            header_len: 0,
            body_left: 0,
            code: [0; 4],
            code_len: 0,
            sasl: Vec::new(),
        }
    }

    /// Read `bytes`, the next bytes from the server; an error when they complete a refused
    /// request.
    fn feed(&mut self, bytes: &[u8]) -> io::Result<()> {
        let mut at = 0;
        while at < bytes.len() && !self.done {
            if self.header_len < 5 {
                let n = (5 - self.header_len).min(bytes.len() - at);
                self.header[self.header_len..self.header_len + n]
                    .copy_from_slice(&bytes[at..at + n]);
                self.header_len += n;
                at += n;
                if self.header_len == 5 {
                    let len = u32::from_be_bytes([
                        self.header[1],
                        self.header[2],
                        self.header[3],
                        self.header[4],
                    ]);
                    let Some(body) = len.checked_sub(4) else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "a malformed message from the server",
                        ));
                    };
                    self.body_left = usize::try_from(body).unwrap_or(usize::MAX);
                    self.code_len = 0;
                    self.sasl.clear();
                    if self.body_left == 0 {
                        self.end_frame()?;
                    }
                }
                continue;
            }
            let n = self.body_left.min(bytes.len() - at);
            let mut c = 0;
            if self.header[0] == b'R' && self.code_len < 4 {
                c = (4 - self.code_len).min(n);
                self.code[self.code_len..self.code_len + c].copy_from_slice(&bytes[at..at + c]);
                self.code_len += c;
                if self.code_len == 4 && REFUSED.contains(&u32::from_be_bytes(self.code)) {
                    return Err(io::Error::new(io::ErrorKind::PermissionDenied, NOT_SCRAM));
                }
            }
            if self.header[0] == b'R'
                && self.code_len == 4
                && u32::from_be_bytes(self.code) == SASL_CONTINUE
            {
                if self.sasl.len() + (n - c) > MAX_SASL_FIRST {
                    return Err(io::Error::new(io::ErrorKind::PermissionDenied, WEAK_SCRAM));
                }
                self.sasl.extend_from_slice(&bytes[at + c..at + n]);
            }
            self.body_left -= n;
            at += n;
            if self.body_left == 0 {
                self.end_frame()?;
            }
        }
        Ok(())
    }

    /// The end of a frame: an error for a SCRAM challenge with too few iterations.
    fn end_frame(&mut self) -> io::Result<()> {
        self.header_len = 0;
        if self.header[0] != b'R' || self.code_len != 4 {
            if self.header[0] == b'E' {
                self.done = true;
            }
            return Ok(());
        }
        match u32::from_be_bytes(self.code) {
            0 => self.done = true,
            SASL_CONTINUE if !iterations_ok(&self.sasl) => {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, WEAK_SCRAM));
            }
            _ => {}
        }
        Ok(())
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ScramOnly<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) if !this.done => {
                let fresh = buf.filled()[before..].to_vec();
                if let Err(e) = this.feed(&fresh) {
                    // None of these bytes reach the client.
                    buf.set_filled(before);
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ScramOnly<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// The socket of `target`, with the socket options set.
async fn socket(target: &Target, limits: SocketLimits) -> io::Result<PlainStream> {
    match target {
        Target::Tcp(addr) => {
            let stream = tokio::net::TcpStream::connect(addr).await?;
            stream.set_nodelay(true)?;
            let sock = socket2::SockRef::from(&stream);
            let keepalive = socket2::TcpKeepalive::new()
                .with_time(limits.keepalive_idle)
                .with_interval(limits.keepalive_interval)
                .with_retries(limits.keepalive_retries);
            sock.set_tcp_keepalive(&keepalive)?;
            #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
            sock.set_tcp_user_timeout(Some(limits.tcp_user_timeout))?;
            Ok(PlainStream::Tcp(stream))
        }
        #[cfg(unix)]
        Target::Unix(path) => Ok(PlainStream::Unix(
            tokio::net::UnixStream::connect(path).await?,
        )),
    }
}

/// A connection without TLS: each target in order, the first that connects and authenticates.
/// When none does, the error of the first target that answered (an authentication failure
/// says more than a refused connection to the next address), else the last socket error.
pub(crate) async fn connect(
    pg: &tokio_postgres::Config,
    targets: &[Target],
    limits: SocketLimits,
) -> Result<(Client, Connection<ScramOnly<PlainStream>, NoTlsStream>), AuditError> {
    let mut answered = None;
    let mut unreached = None;
    for target in targets {
        let stream = match socket(target, limits).await {
            Ok(s) => s,
            Err(e) => {
                unreached = Some(db_error(e));
                continue;
            }
        };
        match pg.connect_raw(ScramOnly::new(stream), NoTls).await {
            Ok(pair) => return Ok(pair),
            Err(e) => {
                answered.get_or_insert(pg_error(e));
            }
        }
    }
    Err(answered
        .or(unreached)
        .unwrap_or_else(|| AuditError::Storage("Postgres: no host to connect to".into())))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![kind];
        out.extend_from_slice(&(u32::try_from(body.len()).unwrap() + 4).to_be_bytes());
        out.extend_from_slice(body);
        out
    }

    fn auth(code: u32, rest: &[u8]) -> Vec<u8> {
        let mut body = code.to_be_bytes().to_vec();
        body.extend_from_slice(rest);
        frame(b'R', &body)
    }

    /// Feed `bytes` one byte at a time, then all at once: the same answer either way.
    fn verdict(bytes: &[u8]) -> (bool, bool) {
        let mut one = ScramOnly::new(());
        let byte_wise = bytes.iter().all(|b| one.feed(&[*b]).is_ok());
        let mut all = ScramOnly::new(());
        let whole = all.feed(bytes).is_ok();
        assert_eq!(byte_wise, whole);
        assert_eq!(one.done, all.done);
        (whole, all.done)
    }

    #[test]
    fn cleartext_and_md5_requests_are_refused() {
        assert_eq!(verdict(&auth(3, &[])), (false, false));
        assert_eq!(verdict(&auth(5, &[1, 2, 3, 4])), (false, false));
        // After a notice, still refused.
        let mut notice = frame(b'N', b"Sx\0\0");
        notice.extend(auth(3, &[]));
        assert!(!verdict(&notice).0);
    }

    #[test]
    fn scram_and_no_password_pass_and_end_the_watch() {
        let mut scram = auth(10, b"SCRAM-SHA-256\0\0");
        scram.extend(auth(11, b"r=abc,s=c2FsdA==,i=4096"));
        scram.extend(auth(12, b"v=xyz"));
        scram.extend(auth(0, &[]));
        // A query result later may hold anything, even bytes that look like a request.
        scram.extend(auth(3, &[]));
        assert_eq!(verdict(&scram), (true, true));
        let mut trust = auth(0, &[]);
        trust.extend(auth(5, &[0; 4]));
        assert_eq!(verdict(&trust), (true, true));
        assert_eq!(verdict(&frame(b'E', b"SFATAL\0\0")), (true, true));
        assert!(!verdict(&[b'R', 0, 0, 0, 2]).0, "a length under 4");
    }

    #[test]
    fn a_cheap_scram_challenge_is_refused() {
        let sasl = auth(10, b"SCRAM-SHA-256\0\0");
        for weak in [
            &b"r=abc,s=c2FsdA==,i=1"[..],
            b"r=abc,s=c2FsdA==,i=4095",
            b"r=abc,s=c2FsdA==",
            b"r=abc,s=c2FsdA==,i=many",
            b"r=abc,s=c2FsdA==,i=-1",
            b"r=abc,s=c2FsdA==,i=\xff",
        ] {
            let mut bytes = sasl.clone();
            bytes.extend(auth(11, weak));
            assert_eq!(verdict(&bytes), (false, false), "{weak:?}");
        }
        for strong in [
            &b"r=abc,s=c2FsdA==,i=4096"[..],
            b"i=600000,r=abc,s=c2FsdA==",
        ] {
            let mut bytes = sasl.clone();
            bytes.extend(auth(11, strong));
            assert_eq!(verdict(&bytes), (true, false), "{strong:?}");
        }
        let mut long = b"r=".to_vec();
        long.extend(std::iter::repeat_n(b'a', MAX_SASL_FIRST));
        long.extend_from_slice(b",i=4096");
        let mut bytes = sasl;
        bytes.extend(auth(11, &long));
        assert!(!verdict(&bytes).0, "an over-long challenge");
    }

    fn config(url: &str) -> tokio_postgres::Config {
        url.parse().unwrap()
    }

    #[test]
    fn targets_are_loopback_addresses_and_sockets_only() {
        let v4 = |port| Target::Tcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
        let v6 = |port| Target::Tcp(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port));
        assert_eq!(
            targets(&config("host=localhost port=7 user=u")).unwrap(),
            vec![v4(7), v6(7)]
        );
        assert_eq!(
            targets(&config("host=127.0.0.1,::1 port=1,2 user=u")).unwrap(),
            vec![v4(1), v6(2)]
        );
        assert_eq!(
            targets(&config("hostaddr=127.0.0.1 user=u")).unwrap(),
            vec![v4(5432)]
        );
        #[cfg(unix)]
        assert_eq!(
            targets(&config("host=/run/pg port=6 user=u")).unwrap(),
            vec![Target::Unix(PathBuf::from("/run/pg/.s.PGSQL.6"))]
        );
        for refused in [
            "host=db.example user=u",
            "host=localhost.example user=u",
            "host=10.0.0.1 user=u",
            "host=localhost hostaddr=10.0.0.1 user=u",
            "host=db.example hostaddr=127.0.0.1 user=u",
            "host=127.0.0.1,db.example user=u",
            "hostaddr=10.0.0.1 user=u",
        ] {
            assert!(targets(&config(refused)).is_err(), "{refused}");
        }
    }
}
