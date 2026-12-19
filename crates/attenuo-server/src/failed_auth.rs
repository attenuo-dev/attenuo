//! Failed sign-ins: client authentication of `[[agents]]` (`POST /token`) and `[[peps]]` (the
//! AuthZEN routes), and the admin bearer of `/admin/*` and the console.
//!
//! Every failure is counted (`client_auth_failures_total` by kind and reason,
//! `admin_auth_failures_total` by reason), and logged at warn level at most once per
//! [`LOG_WINDOW`] for each kind and peer address or client, with the number of failures left
//! out since the last line ([`FailedAuthLog`], on the bounded
//! [`crate::tenancy::log_limit::LogLimit`]). The labels come from fixed sets: never a client id,
//! an address or anything else the request sent.
//!
//! What a line names:
//!
//! - the kind (`agent`, `pep`, `admin`) and the reason, from the same fixed sets, and the
//!   answer's code;
//! - the peer address as the per-peer limits key it ([`crate::limits::peer_key`]: the TCP peer,
//!   an IPv6 address by its /64, `forwarded:` before it on the forwarding listener), never a
//!   header such as `X-Forwarded-For`;
//! - for a client, the id the request named: whole when an entry of the list has it, else at
//!   most [`MAX_SHOWN_UNKNOWN_ID`] characters of it, with `client_known = false`, so a made-up
//!   id cannot make a long line. Control characters are escaped either way.
//!
//! A line never holds a secret, an assertion, a bearer token, or a certificate. A failure
//! writes no audit record, as before: an anonymous caller cannot write to the audit log
//! (SR-18). The answer to the client does not change.
//!
//! Lines are keyed by the client when an entry names it (a client whose credential went stale
//! has one line a minute, wherever it calls from) and by the peer address otherwise (a caller
//! that tries many ids has one line a minute). The table of keys is bounded; when it is full of
//! keys inside their window, a new key logs nothing until one ends, and the counters still
//! count.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, Request, State};
use axum::http::Extensions;
use axum::middleware::Next;
use axum::response::Response;

use crate::clientauth::ClientKind;
use crate::limits::Limits;
use crate::metrics::{AdminAuthFailure, ClientAuthFailure, Metrics};
use crate::tenancy::log_limit::LogLimit;

/// How long a warning stands for further failures of the same kind and peer or client.
pub(crate) const LOG_WINDOW: Duration = Duration::from_secs(60);

/// Most characters of a client id that no entry has, as a warning shows it.
pub(crate) const MAX_SHOWN_UNKNOWN_ID: usize = 32;

/// A failed client authentication, carried in the extensions of the answer that refuses it
/// ([`crate::error::ApiError::with_failed_client`]) to [`observe`], which counts and logs it
/// with the request's peer address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FailedClient {
    /// The list the client was checked against.
    pub(crate) kind: ClientKind,
    /// The kind of credential that was refused.
    pub(crate) reason: ClientAuthFailure,
    /// The answer's code.
    pub(crate) code: &'static str,
    /// The id the request named: whole when `known`, else at most
    /// [`MAX_SHOWN_UNKNOWN_ID`] characters of it. Not escaped yet.
    pub(crate) client: Option<String>,
    /// Whether an entry of the list has that id.
    pub(crate) known: bool,
}

impl FailedClient {
    /// A failure of `kind` for `reason` with the code `code`, for the id `id` the request
    /// named, which an entry has when `known`.
    pub(crate) fn new(
        kind: ClientKind,
        reason: ClientAuthFailure,
        code: &'static str,
        id: Option<&str>,
        known: bool,
    ) -> Self {
        let client = id.map(|id| {
            if known {
                id.to_owned()
            } else {
                id.chars().take(MAX_SHOWN_UNKNOWN_ID + 1).collect()
            }
        });
        Self {
            kind,
            reason,
            code,
            client,
            known,
        }
    }

    /// The id as a warning shows it: escaped, and cut to [`MAX_SHOWN_UNKNOWN_ID`] characters
    /// with `...` after it when no entry has it and it is longer.
    pub(crate) fn shown_client(&self) -> String {
        let Some(id) = &self.client else {
            return String::new();
        };
        if self.known {
            return id.escape_debug().to_string();
        }
        let mut shown: String = id
            .chars()
            .take(MAX_SHOWN_UNKNOWN_ID)
            .collect::<String>()
            .escape_debug()
            .to_string();
        if id.chars().count() > MAX_SHOWN_UNKNOWN_ID {
            shown.push_str("...");
        }
        shown
    }

    /// The key of the warning's window: the client when an entry has it, else the peer.
    fn log_key(&self, peer: &str) -> String {
        match (&self.client, self.known) {
            (Some(id), true) => format!("{}\u{0}client\u{0}{id}", self.kind.label()),
            _ => format!("{}\u{0}peer\u{0}{peer}", self.kind.label()),
        }
    }
}

/// The mark of a failed client authentication on an [`crate::error::ApiError`]: never sent,
/// and left out of the error's equality, so two refusals that answer alike compare equal
/// whatever id each one named.
#[derive(Debug, Clone, Default)]
pub(crate) struct Unsent(pub(crate) Option<Box<FailedClient>>);

impl PartialEq for Unsent {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for Unsent {}

/// The counters and the bounded warning of failed sign-ins (see the module docs).
#[derive(Debug)]
pub(crate) struct FailedAuthLog {
    log: LogLimit,
    metrics: Arc<Metrics>,
}

impl FailedAuthLog {
    pub(crate) fn new(metrics: Arc<Metrics>) -> Self {
        Self {
            log: LogLimit::new(LOG_WINDOW),
            metrics,
        }
    }

    /// Count `failed`, a client authentication that failed for a request from `peer` (a key
    /// of [`request_peer`]), and log it unless a line of its window was written. Returns the
    /// number of failures left out before the line written, or `None` when it was left out.
    pub(crate) fn client(&self, failed: &FailedClient, peer: &str, now: Instant) -> Option<u64> {
        self.metrics
            .client_auth_failed(failed.kind == ClientKind::Pep, failed.reason);
        let suppressed = self.log.allow_at(&failed.log_key(peer), now)?;
        tracing::warn!(
            kind = failed.kind.label(),
            reason = failed.reason.label(),
            code = failed.code,
            client = %failed.shown_client(),
            client_known = failed.known,
            peer,
            suppressed,
            "client authentication failed; further failures of this client or address are \
             counted in client_auth_failures_total and logged again after a minute"
        );
        Some(suppressed)
    }

    /// Count a failed admin sign-in for `reason` from `peer`, and log it as
    /// [`client`](Self::client) does. A request with no bearer is counted and not logged at
    /// warn level: it guessed nothing. Returns as `client` does.
    pub(crate) fn admin(&self, reason: AdminAuthFailure, peer: &str, now: Instant) -> Option<u64> {
        self.metrics.admin_auth_failed(reason);
        if reason == AdminAuthFailure::Missing {
            tracing::debug!("admin request without a bearer token");
            return None;
        }
        let suppressed = self
            .log
            .allow_at(&format!("admin\u{0}peer\u{0}{peer}"), now)?;
        tracing::warn!(
            kind = "admin",
            reason = reason.label(),
            peer,
            suppressed,
            "admin sign-in failed; further failures from this address are counted in \
             admin_auth_failures_total and logged again after a minute"
        );
        Some(suppressed)
    }
}

/// The peer key of a request, as the per-peer limits read it: [`crate::limits::peer_key`] of
/// the TCP peer the accept loop attached, with `forwarded:` before it on the forwarding
/// listener (`[server.forwarded_client_cert]`, where every peer is the proxy). Never a header.
pub(crate) fn request_peer(extensions: &Extensions) -> String {
    let peer = extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    let key = crate::limits::peer_key(peer);
    if extensions.get::<crate::listen::ServedForwarded>().is_some() {
        format!("forwarded:{key}")
    } else {
        key
    }
}

/// Middleware around the main and the admin listener: count and log the failed client
/// authentication an answer refuses ([`FailedClient`] in its extensions).
pub(crate) async fn observe(
    State(limits): State<Arc<Limits>>,
    req: Request,
    next: Next,
) -> Response {
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().copied();
    let forwarded = req
        .extensions()
        .get::<crate::listen::ServedForwarded>()
        .copied();
    let resp = next.run(req).await;
    if let Some(failed) = resp.extensions().get::<FailedClient>() {
        let mut ext = Extensions::new();
        if let Some(p) = peer {
            ext.insert(p);
        }
        if let Some(f) = forwarded {
            ext.insert(f);
        }
        limits
            .failed_log
            .client(failed, &request_peer(&ext), Instant::now());
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failed(id: Option<&str>, known: bool) -> FailedClient {
        FailedClient::new(
            ClientKind::Agent,
            ClientAuthFailure::Secret,
            "client_authentication_failed",
            id,
            known,
        )
    }

    /// An unknown id is cut to its first characters and escaped, so a made-up id cannot make a
    /// long line or forge one; a configured id is shown whole, escaped.
    #[test]
    fn an_unknown_id_is_bounded_and_every_id_is_escaped() {
        let long = format!("{}\nforged line", "x".repeat(100));
        let f = failed(Some(&long), false);
        let shown = f.shown_client();
        assert_eq!(shown, format!("{}...", "x".repeat(MAX_SHOWN_UNKNOWN_ID)));
        assert!(f.client.as_ref().unwrap().chars().count() <= MAX_SHOWN_UNKNOWN_ID + 1);
        let f = failed(Some("ab\ncd\u{7}"), false);
        assert_eq!(f.shown_client(), "ab\\ncd\\u{7}");
        let known = "a-configured-client-id-that-is-longer-than-thirty-two-characters";
        assert_eq!(failed(Some(known), true).shown_client(), known);
        assert_eq!(failed(Some("x\ty"), true).shown_client(), "x\\ty");
        assert_eq!(failed(None, false).shown_client(), "");
    }

    /// One line per kind and peer (or configured client) and window, with the count of the
    /// failures left out; every failure is counted in the metrics.
    #[test]
    fn one_line_per_key_and_window_and_every_failure_counted() {
        let metrics = Metrics::new();
        let log = FailedAuthLog::new(Arc::clone(&metrics));
        let t0 = Instant::now();
        let s = Duration::from_secs(1);
        let unknown = failed(Some("nobody"), false);
        let other_unknown = failed(Some("somebody"), false);
        // Unknown ids from one peer share its line, whatever id they name.
        assert_eq!(log.client(&unknown, "192.0.2.1", t0), Some(0));
        assert_eq!(log.client(&other_unknown, "192.0.2.1", t0 + s), None);
        assert_eq!(log.client(&unknown, "192.0.2.1", t0 + 59 * s), None);
        // Another peer has a line of its own; so does a configured client, from any peer.
        assert_eq!(log.client(&unknown, "192.0.2.2", t0 + s), Some(0));
        let known = failed(Some("coder"), true);
        assert_eq!(log.client(&known, "192.0.2.1", t0 + s), Some(0));
        assert_eq!(log.client(&known, "192.0.2.9", t0 + 2 * s), None);
        // A PEP of the same name is another kind.
        let pep = FailedClient {
            kind: ClientKind::Pep,
            ..known.clone()
        };
        assert_eq!(log.client(&pep, "192.0.2.1", t0 + 2 * s), Some(0));
        // The window ends: one line, with the failures left out.
        assert_eq!(log.client(&unknown, "192.0.2.1", t0 + 60 * s), Some(2));
        let text = metrics.render();
        assert!(text
            .contains("attenuo_client_auth_failures_total{kind=\"agent\",reason=\"secret\"} 7\n"));
        assert!(
            text.contains("attenuo_client_auth_failures_total{kind=\"pep\",reason=\"secret\"} 1\n")
        );
        // Admin: a missing bearer is counted, never logged; the others per peer and window.
        assert_eq!(log.admin(AdminAuthFailure::Missing, "192.0.2.1", t0), None);
        assert_eq!(
            log.admin(AdminAuthFailure::Invalid, "192.0.2.1", t0),
            Some(0)
        );
        assert_eq!(
            log.admin(AdminAuthFailure::Expired, "192.0.2.1", t0 + s),
            None
        );
        assert_eq!(
            log.admin(AdminAuthFailure::Invalid, "192.0.2.1", t0 + 61 * s),
            Some(1)
        );
        let text = metrics.render();
        for (reason, n) in [("missing", 1), ("invalid", 2), ("expired", 1)] {
            assert!(
                text.contains(&format!(
                    "attenuo_admin_auth_failures_total{{reason=\"{reason}\"}} {n}\n"
                )),
                "{reason}"
            );
        }
    }

    /// The peer key of a request: the TCP peer, `forwarded:` on the forwarding listener, and
    /// never a header.
    #[test]
    fn the_peer_is_the_tcp_peer() {
        let mut ext = Extensions::new();
        assert_eq!(request_peer(&ext), "unknown");
        ext.insert(ConnectInfo(SocketAddr::from(([192, 0, 2, 7], 4000))));
        assert_eq!(request_peer(&ext), "192.0.2.7");
        ext.insert(crate::listen::ServedForwarded);
        assert_eq!(request_peer(&ext), "forwarded:192.0.2.7");
    }
}
