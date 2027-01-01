//! Sender-constrained delegation tokens (SR-24): DPoP (RFC 9449) on every route that issues or
//! accepts a token.
//!
//! **Binding.** A request to `POST /token` (exchange or hop-0 intake), or to the dev
//! `POST /admin/root-token`, that carries a valid `DPoP` header gets a token bound to the
//! proof's key: the token's `cnf.jkt` is the key's RFC 7638 thumbprint, and the token response
//! says `token_type: "DPoP"`. `[token] dpop` decides when that happens:
//!
//! | `[token] dpop` | request without a proof | request with a proof |
//! |---|---|---|
//! | `off` | unbound token | proof ignored, unbound token |
//! | `optional` (default) | unbound token | bound token |
//! | `required` | 401 `dpop_required` | bound token |
//!
//! **Use.** A bound token is accepted only with a valid proof from its key: by the proxy, at
//! `POST /token/renew`, AuthZEN and `GET /approvals/{id}`, and as the `subject_token` of an
//! exchange. In an `Authorization` header it takes the `DPoP` scheme only: with `Bearer` it is
//! `dpop_required`, also with a good proof (`crate::cert_binding::check_presented`). The
//! proof must name the request's method (`htm`) and URL (`htu`: `[server] public_url` plus
//! the request path, or `http://<Host>` plus the path when `public_url` is unset; scheme, host,
//! port and path are compared, the query is not), carry `ath` = base64url(SHA-256(token)),
//! have an `iat` at most `[token] dpop_max_age_seconds` behind the server's clock and at most
//! `[token] dpop_future_skew_seconds` ahead of it, not be from before a restart (see "Restart
//! fence"), and have a `jti` this process has not seen. This holds whatever `[token] dpop` says: once bound, always bound.
//! With `dpop = "required"`, an unbound token is refused on these routes too.
//!
//! **Attenuation.** A child of a bound token must be bound (`TokenError::BindingRequired`).
//! The `DPoP` header names the key the child is bound to. When that is the parent's key, the
//! header proof must also carry the subject token's `ath`. When it is another key (a sub-agent
//! with its own key), the parent's holder must authorize the exchange with a second proof in
//! the body field `subject_token_dpop`: made by the parent's key for `POST` and the `/token`
//! URL, with `ath` of the subject token, and naming the child's key in `child_jkt` and the
//! actor in `child_actor` (SR-40), so the parent can make it and hand it to the sub-agent
//! without handing over its own key, and it is good for that key and that agent only. A stolen
//! bound token is then useless for exchange, too.
//!
//! A proof's `jti` is recorded only once every check of the request's proofs has passed
//! (including the key match and the sign-off's names), so proofs that are refused anyway never
//! take a replay-cache slot (SR-41).
//!
//! **Errors.** 401 with `error` `dpop_required` (no proof where one is needed) or
//! `invalid_dpop_proof` (the proof fails a check, is made by another key, or is replayed), the
//! same value in `error_description`, and a `WWW-Authenticate: DPoP` challenge (RFC 9449
//! §7.1). The proxy answers with JSON-RPC `-32001` and the same reason codes.
//!
//! **Server nonces** (RFC 9449 §8). With `[token] dpop_nonce = "required"`, every proof the
//! server checks in a `DPoP` header must also carry a `nonce` the server issued. Nonces need no
//! storage: a nonce is base64url(HMAC-SHA256(k, bucket)), where `bucket` is the Unix time
//! divided by `[token] dpop_max_age_seconds` and `k` is derived from the issuer's signing key
//! (an ephemeral issuer key gives an ephemeral nonce key; servers that share a signing key
//! share nonces). The current and the previous bucket's nonces are accepted, so a nonce lives
//! between one and two windows. Every response to a request with a `DPoP` header, and every
//! `WWW-Authenticate: DPoP` challenge, carries the current nonce in `DPoP-Nonce`
//! ([`nonce_header`]). A proof with no nonce, or a stale or foreign one, is refused with 401
//! `use_dpop_nonce` (and `WWW-Authenticate: DPoP error="use_dpop_nonce"`) before its `jti` is
//! recorded, so the client retries once with a new proof carrying the nonce from that
//! response. The nonce is checked after the proof's signature and claims, so a bad proof is
//! still `invalid_dpop_proof`. The exchange sign-off (`subject_token_dpop`) is not a request
//! proof and needs no nonce: the parent makes it ahead of time, and it is already limited to
//! one key, one agent and the `iat` window. With `dpop_nonce = "off"` (default) a proof's
//! `nonce` is ignored.
//!
//! **Replay.** Proof `jti`s are kept in a bounded in-memory cache, per process, until the
//! proof's `iat` plus the window has passed (after that the `iat` check refuses it anyway).
//! Entries sit in time buckets, so expired ones are dropped a bucket at a time. When the cache
//! holds `[token] dpop_replay_capacity` live entries, new proofs are refused with 503
//! `temporarily_unavailable` (`dpop_replay_cache_full`): fail closed, as the credential replay
//! cache does (`crate::replay`). With tenancy on, the cache has one part per tenant, each
//! holding up to that many entries: a proof is kept in the part of the tenant whose route
//! received it, which the caller passes (never a URL, since an `[[ext_authz]] dpop_url` is
//! written by the tenant and could name another tenant's routes or none), so one tenant that
//! fills its part refuses no other tenant's proofs. Replay detection is the same as with one
//! table: a proof can be accepted only at the routes of one tenant. A proof with a token
//! carries `ath`, the token's hash, and the token verifies only at its own tenant's routes; a
//! proof without one (hop 0, the dev root mint, an exchange's new key) names in its `htu` a
//! URL the server builds under the tenant's own prefix. So a proof used at one tenant's routes
//! is never accepted at another's, and needs no entry there. A tenants reload that removes or
//! disables a tenant drops its part.
//!
//! Unlike the credential markers, proof `jti`s are not written to the database. A proof is
//! checked on every proxied call with a bound token, so persisting them would put a write,
//! through the file's write gate and behind the audit appends, on the per-call path. The cache
//! is per process: it is not shared between replicas.
//!
//! **Restart fence.** A new process has an empty cache, so without more it would accept once
//! more a proof the previous process had already accepted. It refuses instead every proof the
//! previous process could have accepted. A proof is accepted at server second `n` only when
//! `iat - F <= n <= iat + M` (`F` = `dpop_future_skew_seconds`, default 10, or `M` when that is
//! smaller; `M` = `dpop_max_age_seconds`, default 300).
//!
//! - While it runs, the server keeps a liveness marker in the database file (the
//!   `dpop_max_iat` row of `audit_meta`). One thread writes it ([`LivenessHeartbeat`]): `now +
//!   10 + F` at start and again every 5 seconds, each write committed with
//!   `synchronous=FULL`. That is the whole write cost: one small synced write every 5
//!   seconds. No request writes it. It runs whatever `[token] dpop` says, since bound tokens
//!   are checked in every mode, and a failed first write stops the start-up.
//! - After a write `now + 10 + F` is on disk, the server accepts proofs until `now + 10`, and
//!   never later. A request that comes past that second wakes the heartbeat and is refused at
//!   once with 503 `temporarily_unavailable` (`dpop_liveness_stale`, `Retry-After: 1`). A
//!   failed write is retried every half second and logged once per run of failures. So every
//!   proof the server accepted has `iat <= n + F <= marker`. Once the heartbeat is stopped
//!   (the state is dropped), nothing moves the marker and no proof is accepted.
//! - At start, before its own first write, the server reads the marker the previous process
//!   left (`B`) and refuses every proof with `iat <= B` as `invalid_dpop_proof` (detail: from
//!   before this server started). A proof with `iat = B + 1` could not have been accepted
//!   before, and is accepted. The check runs after the signature and every other check, and
//!   before the `jti` is recorded, so a refused proof takes no cache slot. The marker only
//!   grows: a clock that went back keeps it, and the fence then holds until the clock passes
//!   it again. `/readyz` answers 503 while the clock is at or before `B`.
//! - So a proof made before a restart is refused after it, whether the restart was quick or
//!   slow (outside the `iat` window it is refused anyway). That includes an exchange sign-off
//!   (`subject_token_dpop`) made ahead of time, and a request retried across a deploy: the
//!   client makes a new proof.
//! - There is no fence when there is no marker: a new file, or a file only builds from before
//!   this one have used. A file that went back to such a build and then forward again keeps
//!   the marker of the last newer run, which covers nothing the older build accepted: that
//!   restart is not fenced against the older build. Restoring an older backup, or replacing
//!   the file, moves the marker back the same way. With `sqlite_path = ":memory:"` there is
//!   no marker and no fence: nothing survives such a restart anyway, tokens included.
//!
//! The cost: proofs made after the start are refused only when the restart comes within about
//! `F + 10` seconds (20 by default) of the old process's last marker write, and then until the
//! clock passes `B`: at most about 21 seconds by default. A client whose clock is slow waits
//! that much longer. Clients do not retry `invalid_dpop_proof` by themselves: the CLI and the
//! SDKs retry only `use_dpop_nonce`. Once the clock is past `B + M`, the fence refuses nothing
//! the `iat` check would not. A marker far ahead of the clock (the clock was ahead when it was
//! written) is logged at start as an error: every proof is refused until the clock passes it,
//! unless an operator deletes the row while the server is stopped, which gives up the fence
//! for that one start. Server nonces do not replace the fence: they are derived from the
//! issuer key and the time, so they stay valid across a restart.
//!
//! **On Postgres** (ADR-0037 section 2, step 5; plan PR 7b-2b) the marker is the same row of
//! `audit_meta`, shared by every node, and a failover is the restart. A node starts with no
//! marker of its own and accepts no proof. Each time it takes over it reads the marker at the
//! new epoch (the old leader's writes are refused from then on, so it can raise it no more),
//! refuses every proof with `iat` at or before it, and writes its own before it serves
//! (`crate::takeover`). Its heartbeat writes only while it serves, each write admitted in its
//! term. So a proof any earlier leader accepted is refused by the next, whatever their replay
//! caches held, and the cost is the one above: up to about `F + 10` seconds of refused proofs
//! after a failover, during which `/leaderz` answers 503 when DPoP is on. Nonces need nothing
//! more: each node derives them from the issuer key it started with, so nodes started from
//! the same keys file accept each other's nonces; when the keys differ (a rotation between
//! the two starts) the next leader answers `use_dpop_nonce` with its own nonce once, and the
//! client retries with it, as after a restart.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Condvar, Mutex};

use std::sync::Arc;

use attenuo_proxy::AuthError;
use attenuo_token::dpop::{
    verify_proof, ProofCheck, VerifiedProof, DPOP_NONCE_HEADER, USE_DPOP_NONCE,
};
use attenuo_token::{Confirmation, DpopError};
use aws_lc_rs::hmac;
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::Response;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use time::{Duration, OffsetDateTime};

use crate::config::{DpopMode, DpopNonceMode};
use crate::error::ApiError;

/// `error` / `error_description` when a proof is needed and absent.
pub const DPOP_REQUIRED: &str = "dpop_required";
/// `error` / `error_description` when a proof is present and fails.
pub const INVALID_DPOP_PROOF: &str = "invalid_dpop_proof";
/// `error` / `error_description` when a proof lacks a current server nonce (RFC 9449 §8, §9).
pub const USE_NONCE: &str = USE_DPOP_NONCE;
/// `error_description` (and the proxy's `data.reason`, with HTTP 503) when the replay cache is
/// full of live proofs.
pub const DPOP_REPLAY_CACHE_FULL: &str = "dpop_replay_cache_full";
/// `error_description` (and the proxy's `data.reason`, with HTTP 503) when the server could
/// not move its liveness marker ahead of its clock, so it may not accept proofs (see
/// "Restart fence" in the module docs).
pub const DPOP_LIVENESS_STALE: &str = "dpop_liveness_stale";
/// The value of [`Dpop`]'s fence when there is none.
const NO_FENCE: i64 = i64::MIN;
/// The text of `invalid_dpop_proof` for a proof the takeover's fence refuses
/// ([`Dpop::raise_fence`]): the last leader could have accepted it, so this node does not.
pub const BEFORE_TAKEOVER: &str =
    "DPoP proof iat is from before this server took over as leader; make a new proof";
/// Seconds between two writes of the liveness marker ([`Liveness::extend`]).
pub const LIVENESS_HEARTBEAT_SECONDS: i64 = 5;
/// How far ahead of the clock a marker write reaches: two heartbeats, so one late or failed
/// write does not stop the server from accepting proofs.
pub const LIVENESS_LEAD_SECONDS: i64 = 2 * LIVENESS_HEARTBEAT_SECONDS;

/// Why DPoP refused a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DpopFailure {
    /// A proof is needed and none was sent.
    Required(String),
    /// The proof failed a check.
    Invalid(String),
    /// The proof is fine but carries no current server nonce (`[token] dpop_nonce`).
    UseNonce(String),
    /// The replay cache is full of live entries.
    Unavailable,
    /// The liveness marker is behind the clock (or closed): the proof may be fine.
    LivenessStale,
}

impl From<DpopError> for DpopFailure {
    fn from(e: DpopError) -> Self {
        DpopFailure::Invalid(e.to_string())
    }
}

impl From<DpopFailure> for ApiError {
    fn from(f: DpopFailure) -> Self {
        match f {
            DpopFailure::Required(detail) => {
                ApiError::new(StatusCode::UNAUTHORIZED, DPOP_REQUIRED, detail)
                    .with_description(DPOP_REQUIRED)
            }
            DpopFailure::Invalid(detail) => {
                ApiError::new(StatusCode::UNAUTHORIZED, INVALID_DPOP_PROOF, detail)
                    .with_description(INVALID_DPOP_PROOF)
            }
            DpopFailure::UseNonce(detail) => {
                ApiError::new(StatusCode::UNAUTHORIZED, USE_NONCE, detail)
                    .with_description(USE_NONCE)
            }
            DpopFailure::Unavailable => ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                "too many DPoP proofs in flight; retry later",
            )
            .with_description(DPOP_REPLAY_CACHE_FULL),
            DpopFailure::LivenessStale => ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                "the server has not yet recorded that it is running, so it accepts no DPoP proof \
                 for now; retry in a second",
            )
            .with_description(DPOP_LIVENESS_STALE)
            .with_retry_after(1),
        }
    }
}

impl From<DpopFailure> for AuthError {
    fn from(f: DpopFailure) -> Self {
        match f {
            DpopFailure::Required(_) => AuthError::DpopRequired,
            DpopFailure::Invalid(detail) => AuthError::InvalidDpopProof(detail),
            DpopFailure::UseNonce(detail) => AuthError::UseDpopNonce(detail),
            // 503, not 401: the proof may be fine (SR-47).
            DpopFailure::Unavailable => AuthError::Unavailable(DPOP_REPLAY_CACHE_FULL.into()),
            // The heartbeat was woken and writes at once: retry in a second.
            DpopFailure::LivenessStale => AuthError::UnavailableFor {
                reason: DPOP_LIVENESS_STALE.into(),
                seconds: 1,
            },
        }
    }
}

/// Persist the liveness marker: store the given second, or keep the stored one when it is
/// later, and return the value now stored. `Ok` means the value is on disk.
pub type MarkerWrite = Box<dyn Fn(i64) -> Result<i64, String> + Send + Sync>;

/// How soon the heartbeat tries again after a failed marker write.
pub const LIVENESS_RETRY: std::time::Duration = std::time::Duration::from_millis(500);

/// The running server's side of the restart fence: the marker it keeps ahead of its clock, and
/// the second until which it may accept proofs. See "Restart fence" in the module docs.
///
/// Requests only read it ([`Liveness::admits`]); the one thread that writes the marker is the
/// [`LivenessHeartbeat`]. A request that finds the marker behind wakes that thread and is
/// refused at once, so no request waits on the database.
pub struct Liveness {
    write: MarkerWrite,
    /// How far ahead of `now` a proof's `iat` may be (`[token] dpop_future_skew_seconds`).
    future_skew: i64,
    /// The last second at which a proof may be accepted: a marker this process wrote minus
    /// `future_skew`. Only raised, and only after the write that covers it succeeded.
    alive_until: AtomicI64,
    /// Set once the heartbeat is stopped: no write and no accepted proof after that.
    closed: AtomicBool,
    /// Set by a request that found the marker behind; the heartbeat waits on it.
    wake: Mutex<bool>,
    woken: Condvar,
}

impl Liveness {
    /// Write the first marker at `now` (Unix seconds) and start from it. The caller reads the
    /// previous marker before this, since the write may replace it.
    ///
    /// # Errors
    ///
    /// The write's error: the server does not start without a marker.
    pub fn start(write: MarkerWrite, future_skew_seconds: u64, now: i64) -> Result<Self, String> {
        let live = Self::unwritten(write, future_skew_seconds);
        live.extend(now)?;
        Ok(live)
    }

    /// A marker this process has not written yet: no proof is accepted until a first
    /// [`extend`](Self::extend) succeeds. A node on Postgres starts so, since it may not lead:
    /// it writes the marker when it takes over, and only while it serves
    /// ([`LivenessHeartbeat::spawn`] with a gate).
    pub fn unwritten(write: MarkerWrite, future_skew_seconds: u64) -> Self {
        Self {
            write,
            future_skew: i64::try_from(future_skew_seconds).unwrap_or(i64::MAX),
            alive_until: AtomicI64::new(i64::MIN),
            closed: AtomicBool::new(false),
            wake: Mutex::new(false),
            woken: Condvar::new(),
        }
    }

    /// Move the marker to `now + LIVENESS_LEAD_SECONDS + future_skew`, and once that is on
    /// disk, accept proofs until `now + LIVENESS_LEAD_SECONDS`. Only the heartbeat calls this
    /// (and tests that move a clock, through `AppState::beat_dpop_liveness`); never a request.
    ///
    /// # Errors
    ///
    /// The write's error, or "closed" once the heartbeat has stopped; nothing changes then.
    pub fn extend(&self, now: i64) -> Result<(), String> {
        if self.is_closed() {
            return Err("the DPoP liveness marker is closed".into());
        }
        let until = now.saturating_add(LIVENESS_LEAD_SECONDS);
        // The stored value may be later (a previous process, a clock that went back): it only
        // grows, and this process accepts only up to what it wrote itself.
        (self.write)(until.saturating_add(self.future_skew))?;
        self.alive_until.fetch_max(until, Ordering::SeqCst);
        Ok(())
    }

    /// The last second at which this process may accept a proof.
    pub fn alive_until(&self) -> i64 {
        self.alive_until.load(Ordering::SeqCst)
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// May a proof be accepted at `now`? Reads only. When the marker is behind (the heartbeat
    /// is late, or its writes fail), wakes the heartbeat and answers no.
    pub fn admits(&self, now: i64) -> bool {
        if self.is_closed() {
            return false;
        }
        if now <= self.alive_until() {
            return true;
        }
        self.wake();
        false
    }

    /// Ask the heartbeat to write now. Never waits for the write; the lock is held only to set
    /// a flag.
    fn wake(&self) {
        *self.wake.lock().unwrap_or_else(|e| e.into_inner()) = true;
        self.woken.notify_one();
    }

    /// Stop: no more writes, no more accepted proofs.
    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.wake();
    }

    /// Wait up to `timeout`, or until woken (only when `wakeable`) or closed.
    fn wait(&self, timeout: std::time::Duration, wakeable: bool) {
        let deadline = std::time::Instant::now() + timeout;
        let mut flag = self.wake.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if self.is_closed() || (wakeable && *flag) {
                break;
            }
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                break;
            }
            flag = self
                .woken
                .wait_timeout(flag, left)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        *flag = false;
    }
}

/// The thread that keeps a [`Liveness`] marker ahead of the clock: a write every `period`,
/// at once when a request finds the marker behind, and every [`LIVENESS_RETRY`] after a
/// failed write (one log line per run of failures). Dropping it closes the marker, then joins
/// the thread, so once the drop returns nothing moves the marker and no proof is accepted
/// through any [`Dpop`] that shares it.
pub struct LivenessHeartbeat {
    live: Arc<Liveness>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl LivenessHeartbeat {
    /// Start the thread, reading the time from `clock`. With a `gate` (a node on Postgres,
    /// ADR-0037 section 2; plan PR 7b-2b) it writes only while the node serves, each write
    /// under [`crate::cluster::Scope::Term`] of the term served, so a node that does not lead
    /// writes nothing (its store would refuse it) and logs nothing for it.
    ///
    /// # Errors
    ///
    /// When the thread cannot be started.
    pub fn spawn(
        live: Arc<Liveness>,
        clock: Arc<dyn attenuo_core::Clock>,
        period: std::time::Duration,
        gate: Option<crate::cluster::Workers>,
    ) -> std::io::Result<Self> {
        let beat = live.clone();
        let thread = std::thread::Builder::new()
            .name("attenuo-dpop-liveness".into())
            .spawn(move || {
                let mut failing = false;
                loop {
                    if failing {
                        // A retry storm is no help to a failing disk: requests do not shorten
                        // the backoff.
                        beat.wait(LIVENESS_RETRY, false);
                    } else {
                        beat.wait(period, true);
                    }
                    if beat.is_closed() {
                        return;
                    }
                    let scope = match &gate {
                        None => None,
                        Some(g) => match g.scope() {
                            Some(s) => Some(s),
                            // Not serving: nothing to keep ahead, and nothing to log.
                            None => {
                                failing = false;
                                continue;
                            }
                        },
                    };
                    let now = clock.now_utc().unix_timestamp();
                    match crate::cluster::Scope::run(scope, || beat.extend(now)) {
                        Ok(()) if failing => {
                            failing = false;
                            tracing::info!("the DPoP liveness marker is written again");
                        }
                        Ok(()) => {}
                        Err(e) => {
                            if !failing {
                                tracing::error!(
                                    error = %e,
                                    "cannot write the DPoP liveness marker; DPoP proofs are \
                                     refused with 503 dpop_liveness_stale once it falls behind \
                                     the clock (retrying)"
                                );
                            }
                            failing = true;
                        }
                    }
                }
            })?;
        Ok(Self {
            live,
            thread: Some(thread),
        })
    }

    /// The marker this heartbeat keeps.
    pub fn liveness(&self) -> &Arc<Liveness> {
        &self.live
    }
}

impl Drop for LivenessHeartbeat {
    fn drop(&mut self) {
        self.live.close();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// The DPoP checks, configured from `[token]`.
pub struct Dpop {
    mode: DpopMode,
    max_age: Duration,
    future_skew: Duration,
    public_url: Option<String>,
    replay: ProofReplayCache,
    nonces: Option<Nonces>,
    /// The previous process's liveness marker, or on Postgres the marker the last leader left
    /// when this node took over (the highest so far): a proof with `iat` at or before it is
    /// refused. [`NO_FENCE`] without one.
    fence: AtomicI64,
    /// Whether a takeover set the fence in force ([`Self::raise_fence`]), not the start: only
    /// the text of the refusal depends on it.
    fence_by_takeover: AtomicBool,
    /// This process's marker; `None` with no database file (`:memory:`).
    liveness: Option<Arc<Liveness>>,
}

impl Dpop {
    /// DPoP checks in `mode`, accepting proofs whose `iat` is within `max_age_seconds` of the
    /// clock (at least 1) and remembering up to `replay_capacity` of them for replay detection.
    /// `public_url` (a trailing `/` dropped) is the base of the expected `htu`. A proof's `iat`
    /// may be [`DEFAULT_DPOP_FUTURE_SKEW_SECONDS`](crate::config::DEFAULT_DPOP_FUTURE_SKEW_SECONDS)
    /// ahead of the clock (at most `max_age_seconds`) until [`Self::with_future_skew`]. No
    /// server nonces until [`Self::with_nonce`], and no restart fence until
    /// [`Self::with_restart_fence`].
    pub fn new(
        mode: DpopMode,
        max_age_seconds: u64,
        replay_capacity: usize,
        public_url: Option<String>,
    ) -> Self {
        let secs = i64::try_from(max_age_seconds).unwrap_or(i64::MAX).max(1);
        Self {
            mode,
            max_age: Duration::seconds(secs),
            future_skew: Duration::seconds(
                i64::try_from(crate::config::DEFAULT_DPOP_FUTURE_SKEW_SECONDS)
                    .unwrap_or(i64::MAX)
                    .min(secs),
            ),
            public_url: public_url.map(|u| u.trim_end_matches('/').to_owned()),
            replay: ProofReplayCache::new(replay_capacity, secs),
            nonces: None,
            fence: AtomicI64::new(NO_FENCE),
            fence_by_takeover: AtomicBool::new(false),
            liveness: None,
        }
    }

    /// Accept proofs whose `iat` is up to `seconds` ahead of the clock (`[token]
    /// dpop_future_skew_seconds`), at most the past allowance.
    pub fn with_future_skew(mut self, seconds: u64) -> Self {
        let secs = i64::try_from(seconds).unwrap_or(i64::MAX);
        self.future_skew = Duration::seconds(secs.min(self.max_age.whole_seconds()));
        self
    }

    /// The restart fence: refuse every proof with `iat <= previous` (the marker the previous
    /// process on this database left, `None` when there was none), and accept a proof only
    /// while `liveness` is ahead of the clock. See "Restart fence" in the module docs.
    pub fn with_restart_fence(mut self, previous: Option<i64>, liveness: Arc<Liveness>) -> Self {
        self.fence = AtomicI64::new(previous.unwrap_or(NO_FENCE));
        self.liveness = Some(liveness);
        self
    }

    /// The takeover's DPoP fence (ADR-0037 section 2, step 5; plan PR 7b-2b): from now on
    /// refuse every proof with `iat <= marker` too, `marker` being the liveness marker the
    /// last leader left, read at the new epoch. The fence only rises.
    pub fn raise_fence(&self, marker: i64) {
        if self.fence.fetch_max(marker, Ordering::SeqCst) < marker {
            self.fence_by_takeover.store(true, Ordering::SeqCst);
        }
    }

    /// This process's liveness marker, if it keeps one.
    pub fn liveness(&self) -> Option<&Arc<Liveness>> {
        self.liveness.as_ref()
    }

    /// `[token] dpop_future_skew_seconds`, as applied.
    pub fn future_skew_seconds(&self) -> u64 {
        u64::try_from(self.future_skew.whole_seconds()).unwrap_or(0)
    }

    /// Require server nonces when `mode` says so, with a nonce key derived from `secret` (the
    /// issuer's private key material). Nonce buckets are `dpop_max_age_seconds` wide.
    pub fn with_nonce(mut self, mode: DpopNonceMode, secret: &[u8]) -> Self {
        self.nonces = match mode {
            DpopNonceMode::Off => None,
            DpopNonceMode::Required => Some(Nonces::new(secret, self.max_age.whole_seconds())),
        };
        self
    }

    /// The nonce to hand out at `now`, when `[token] dpop_nonce = "required"`.
    pub fn current_nonce(&self, now: OffsetDateTime) -> Option<String> {
        self.nonces.as_ref().map(|n| n.issue(now.unix_timestamp()))
    }

    /// `[token] dpop`.
    pub fn mode(&self) -> DpopMode {
        self.mode
    }

    /// The URL a proof for a request to `path` must name in `htu`: `[server] public_url` plus
    /// the path, or `http://<Host>` plus the path when no public URL is configured. Without a
    /// public URL the server listens on loopback only (SR-19), and only a loopback `Host`
    /// (`localhost`, `127.0.0.1`, `[::1]`, optional port) is taken from the request; any other
    /// `Host` counts as `localhost`, so a proof made for another server cannot be replayed here
    /// by sending that server's name as `Host` (SR-42).
    pub fn expected_url(&self, host: Option<&str>, path: &str) -> String {
        match &self.public_url {
            Some(base) => format!("{base}{path}"),
            None => {
                let host = host
                    .filter(|h| crate::config::is_loopback_host(h))
                    .unwrap_or("localhost");
                format!("http://{host}{path}")
            }
        }
    }

    /// [`Dpop::expected_url`] with the `Host` of `headers`.
    pub fn expected_url_for(&self, headers: &HeaderMap, path: &str) -> String {
        let host = headers.get(header::HOST).and_then(|h| h.to_str().ok());
        self.expected_url(host, path)
    }

    /// Verify `proof` for a request (`method`, `url`), with `ath` checked when `access_token`
    /// is given, and use its `jti` once in the replay cache's part of `tenant`, the tenant whose
    /// route the request was sent to (never taken from the URL).
    ///
    /// # Errors
    ///
    /// [`DpopFailure::Invalid`] when the proof does not verify (signature, `htm`, `htu`, `iat`
    /// window, `ath`), is from before the restart fence, or its `jti` was already used,
    /// or it is a sign-off, which names a child key or agent and is never a request's own
    /// proof,
    /// [`DpopFailure::UseNonce`] when it lacks a current server nonce that `[token] dpop_nonce`
    /// asks for, [`DpopFailure::Unavailable`] when the replay cache is full of live entries, and
    /// [`DpopFailure::LivenessStale`] when the liveness marker cannot be kept ahead of the
    /// clock.
    pub fn verify(
        &self,
        proof: &str,
        method: &str,
        url: &str,
        access_token: Option<&str>,
        tenant: &attenuo_core::TenantId,
        now: OffsetDateTime,
    ) -> Result<VerifiedProof, DpopFailure> {
        let verified = self.check(proof, method, url, access_token, now)?;
        not_a_sign_off(&verified)?;
        self.use_once(&[&verified], tenant, now)?;
        Ok(verified)
    }

    /// [`Dpop::verify`] without using up the `jti`. A caller that has more to check about the
    /// proof (whose key it is, what a sign-off names) calls [`Dpop::use_once`] after those
    /// checks, so a proof that is refused anyway never takes a replay-cache slot (SR-41). With
    /// `[token] dpop_nonce = "required"` the proof must carry a current server nonce.
    fn check(
        &self,
        proof: &str,
        method: &str,
        url: &str,
        access_token: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<VerifiedProof, DpopFailure> {
        let verified = self.check_without_nonce(proof, method, url, access_token, now)?;
        if let Some(nonces) = &self.nonces {
            match verified.nonce.as_deref() {
                None => {
                    return Err(DpopFailure::UseNonce(
                        "this server requires a nonce in DPoP proofs: retry with the \
                         `DPoP-Nonce` of this response"
                            .into(),
                    ))
                }
                Some(n) if !nonces.accepts(n, now.unix_timestamp()) => {
                    return Err(DpopFailure::UseNonce(
                        "the DPoP proof's nonce is not current: retry with the `DPoP-Nonce` of \
                         this response"
                            .into(),
                    ))
                }
                Some(_) => {}
            }
        }
        Ok(verified)
    }

    /// [`Dpop::check`] without the server nonce: for the exchange sign-off, which is made by
    /// the parent ahead of time and is not a proof of the request itself.
    fn check_without_nonce(
        &self,
        proof: &str,
        method: &str,
        url: &str,
        access_token: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<VerifiedProof, DpopFailure> {
        let verified = verify_proof(
            proof,
            &ProofCheck {
                method,
                url,
                access_token,
                now,
                max_age: self.max_age,
                future_skew: self.future_skew,
            },
        )?;
        // The restart fence, after the signature and every other check, so it tells a caller
        // without a valid proof nothing new. The previous process accepted a proof only at a
        // second `n` with `iat - future_skew <= n <= its alive_until`, and its marker is at
        // least `alive_until + future_skew`, so every proof it could have accepted has
        // `iat <= marker`: refuse exactly those. `iat = marker + 1` could not have been
        // accepted there, and is accepted here.
        if self.fence().is_some_and(|marker| verified.iat <= marker) {
            if self.fence_by_takeover.load(Ordering::SeqCst) {
                return Err(DpopFailure::Invalid(BEFORE_TAKEOVER.to_owned()));
            }
            return Err(DpopError::BeforeRestart.into());
        }
        Ok(verified)
    }

    /// Record the `jti`s of `proofs` as used: all of them, or none when one was already used,
    /// the cache is full, or the liveness marker is behind the clock. This is where a proof is
    /// accepted, so it is where the marker must cover `now`: a proof accepted at `now` has
    /// `iat <= now + future_skew`, which the stored marker then covers for the next process.
    ///
    /// The `jti`s are kept in the replay cache's part of `tenant`, the tenant whose route the
    /// request was sent to. It is given by the caller, never read from a URL: a URL can be
    /// one a tenant wrote (an `[[ext_authz]] dpop_url`), which could name another tenant.
    fn use_once(
        &self,
        proofs: &[&VerifiedProof],
        tenant: &attenuo_core::TenantId,
        now: OffsetDateTime,
    ) -> Result<(), DpopFailure> {
        self.admits(now)?;
        let keys: Vec<(String, i64)> = proofs
            .iter()
            .map(|p| (p.replay_key(), p.replay_until(self.max_age)))
            .collect();
        self.replay
            .use_all_once(tenant.as_str(), &keys, now.unix_timestamp())
    }

    /// Ask `served` whether a tenant is served before a replay-cache part is kept for it (see
    /// `ProofReplayCache`). Set once, when the server's state is made; a later call does
    /// nothing.
    pub(crate) fn watch_served(&self, served: crate::tenant::ServedCheck) {
        let _ = self.replay.served.set(served);
    }

    /// Drop the replay-cache parts of every tenant but the default and those in `keep` (a
    /// tenants reload that removed or disabled a tenant), each once none of its entries is
    /// live at `now` or later: a tenant served again within the window keeps its entries, so
    /// a replay of a proof it accepted before is still refused.
    pub(crate) fn drop_replay_parts_except(
        &self,
        keep: &dyn Fn(&str) -> bool,
        now: OffsetDateTime,
    ) {
        self.replay.retain_parts(keep, now.unix_timestamp());
    }

    /// The tenants with a part in the replay cache, sorted.
    #[cfg(test)]
    pub(crate) fn replay_parts(&self) -> Vec<String> {
        self.replay.parts()
    }

    /// A presented token (proxy, renewal, AuthZEN, approvals), its `Authorization` scheme
    /// already judged by `crate::cert_binding::check_presented`: when it is bound
    /// (`cnf`), require a proof by its key for this request with `ath` of `token`. With
    /// `[token] dpop = "required"`, an unbound token is refused. Returns whether the request
    /// was bound. A proof sent with an unbound token is not checked.
    ///
    /// # Errors
    ///
    /// [`DpopFailure::Required`] for a bound token without a proof, or an unbound one under `dpop =
    /// "required"`; [`DpopFailure::Invalid`] for a proof that fails [`verify`](Self::verify)'s
    /// checks or is by another key than the token's; and the nonce and replay-cache failures of
    /// [`verify`](Self::verify).
    #[allow(clippy::too_many_arguments)]
    pub fn check_presented(
        &self,
        cnf: Option<&Confirmation>,
        token: &str,
        proof: Option<&str>,
        method: &str,
        url: &str,
        tenant: &attenuo_core::TenantId,
        now: OffsetDateTime,
    ) -> Result<bool, DpopFailure> {
        let Some(cnf) = cnf else {
            if self.mode == DpopMode::Required {
                return Err(DpopFailure::Required(
                    "this server accepts only DPoP-bound tokens ([token] dpop = \"required\")"
                        .into(),
                ));
            }
            return Ok(false);
        };
        // A token bound to a certificate is never taken on a DPoP proof: its binding is
        // checked by `crate::cert_binding`, which does not call this for it.
        let Some(jkt) = cnf.key_thumbprint() else {
            return Err(DpopFailure::Invalid(
                "the token is bound to a TLS client certificate, not to a key".into(),
            ));
        };
        let proof = proof.ok_or_else(|| {
            DpopFailure::Required("the token is bound to a key: send a DPoP proof".into())
        })?;
        let verified = self.check(proof, method, url, Some(token), now)?;
        not_a_sign_off(&verified)?;
        if verified.jkt != jkt {
            // Checked before the `jti` is recorded: the holder of a stolen token, who can make
            // proofs only with keys of its own, must not be able to fill the cache (SR-41).
            return Err(DpopError::KeyMismatch.into());
        }
        self.use_once(&[&verified], tenant, now)?;
        Ok(true)
    }

    /// The key a newly issued token is bound to, from the request's `DPoP` header (a proof with
    /// no `ath` requirement): `None` without a proof (refused with `dpop = "required"`) and
    /// whenever `dpop = "off"`. For hop 0 and the dev root mint.
    ///
    /// # Errors
    ///
    /// [`DpopFailure::Required`] when no proof is sent under `dpop = "required"`, and otherwise the
    /// failures of [`verify`](Self::verify) for the proof that is sent.
    pub fn bind_new(
        &self,
        proof: Option<&str>,
        method: &str,
        url: &str,
        tenant: &attenuo_core::TenantId,
        now: OffsetDateTime,
    ) -> Result<Option<Confirmation>, DpopFailure> {
        match (self.mode, proof) {
            (DpopMode::Off, _) => Ok(None),
            (DpopMode::Required, None) => Err(DpopFailure::Required(
                "this server issues only DPoP-bound tokens: send a DPoP proof".into(),
            )),
            (DpopMode::Optional, None) => Ok(None),
            (_, Some(p)) => {
                let v = self.check(p, method, url, None, now)?;
                not_a_sign_off(&v)?;
                self.use_once(&[&v], tenant, now)?;
                Ok(Some(Confirmation::jkt(v.jkt)))
            }
        }
    }

    /// The checks [`bind_new`](Self::bind_new) and [`bind_exchange`](Self::bind_exchange) make
    /// on the request's `DPoP` header proof for `POST url`, the server nonce included, without
    /// using up its `jti`; nothing when there is no header or `dpop = "off"`. For a `POST
    /// /token` that is about to use up a client assertion before the binding runs: a proof
    /// that will be refused, `use_dpop_nonce` above all, is refused first, so the client can
    /// send the same request again with a new proof (SR-111). It only refuses: the binding
    /// still checks the proof and records it.
    ///
    /// # Errors
    ///
    /// As [`bind_new`](Self::bind_new) for a proof that is sent, except the replay-cache
    /// failures: [`DpopFailure::LivenessStale`] is among them, but not a replayed `jti` or a
    /// full cache.
    pub fn check_header_first(
        &self,
        header: Option<&str>,
        url: &str,
        now: OffsetDateTime,
    ) -> Result<(), DpopFailure> {
        match (self.mode, header) {
            (DpopMode::Off, _) | (_, None) => Ok(()),
            (_, Some(p)) => {
                // The binding refuses a sign-off sent as the header: so does this, before
                // the assertion is spent.
                not_a_sign_off(&self.check(p, "POST", url, None, now)?)?;
                // The binding would refuse a stale marker too: refuse it first, before the
                // assertion is spent. Reads only.
                self.admits(now)
            }
        }
    }

    /// [`Liveness::admits`] when there is a marker: [`DpopFailure::LivenessStale`] otherwise.
    fn admits(&self, now: OffsetDateTime) -> Result<(), DpopFailure> {
        match &self.liveness {
            Some(live) if !live.admits(now.unix_timestamp()) => Err(DpopFailure::LivenessStale),
            _ => Ok(()),
        }
    }

    /// The previous process's liveness marker this checker fences on: proofs with `iat` at or
    /// before it are refused. `None` without a previous marker.
    pub fn fence(&self) -> Option<i64> {
        Some(self.fence.load(Ordering::SeqCst)).filter(|&f| f != NO_FENCE)
    }

    /// The binding of a child token in an exchange for `actor`, and whether the requester
    /// proved possession of a bound parent's key. `header` is the request's `DPoP` header and
    /// `subject_proof` the body's `subject_token_dpop`; see the module docs for the rule.
    ///
    /// # Errors
    ///
    /// [`DpopFailure::Required`] for a bound parent without a `DPoP` header, or a child bound to
    /// another key without `subject_token_dpop`; [`DpopFailure::Invalid`] when the header proof
    /// does not cover the subject token (one key), when the sign-off proof is not by the parent's
    /// key or names another key or actor than the child's (two keys), or when a proof fails
    /// [`verify`](Self::verify)'s checks; and the nonce and replay-cache failures. An unbound
    /// parent fails as [`bind_new`](Self::bind_new).
    #[allow(clippy::too_many_arguments)]
    pub fn bind_exchange(
        &self,
        parent_cnf: Option<&Confirmation>,
        subject_token: &str,
        actor: &str,
        header: Option<&str>,
        subject_proof: Option<&str>,
        url: &str,
        tenant: &attenuo_core::TenantId,
        now: OffsetDateTime,
    ) -> Result<Option<Confirmation>, DpopFailure> {
        let Some(parent) = parent_cnf else {
            return self.bind_new(header, "POST", url, tenant, now);
        };
        // A certificate-bound parent has its own rule (`crate::cert_binding::bind_exchange`),
        // which does not call this for it.
        let Some(parent_jkt) = parent.key_thumbprint() else {
            return Err(DpopFailure::Invalid(
                "the subject token is bound to a TLS client certificate, not to a key".into(),
            ));
        };
        let Some(header) = header else {
            return Err(DpopFailure::Required(
                "the subject token is bound to a key: send a DPoP proof, and the new token is \
                 bound too"
                    .into(),
            ));
        };
        let child = self.check(header, "POST", url, None, now)?;
        not_a_sign_off(&child)?;
        if child.jkt == parent_jkt {
            // One proof by the parent's key: it must cover the subject token.
            if !child.covers(subject_token) {
                return Err(DpopError::AthMismatch.into());
            }
            self.use_once(&[&child], tenant, now)?;
        } else {
            // A new key for the child: the parent's holder signs off with its own proof, which
            // names the child's key and agent (SR-40), so it cannot be used for another key or
            // another agent than the one the parent agreed to.
            let proof = subject_proof.ok_or_else(|| {
                DpopFailure::Required(
                    "binding the new token to another key than the subject token's needs \
                     `subject_token_dpop`, a proof by the subject token's key"
                        .into(),
                )
            })?;
            let parent_proof =
                self.check_without_nonce(proof, "POST", url, Some(subject_token), now)?;
            if parent_proof.jkt != parent_jkt {
                return Err(DpopError::KeyMismatch.into());
            }
            if parent_proof.child_jkt.as_deref() != Some(child.jkt.as_str())
                || parent_proof.child_actor.as_deref() != Some(actor)
            {
                return Err(DpopError::SignOffMismatch.into());
            }
            self.use_once(&[&child, &parent_proof], tenant, now)?;
        }
        Ok(Some(Confirmation::jkt(child.jkt)))
    }
}

/// Refuse a sign-off (a proof that names a child key or agent) used as a request's own proof.
/// A sign-off agrees to one key and one agent, and is taken only as `subject_token_dpop`; as
/// the `DPoP` header or a bearer's proof it would pass as a plain proof by its key and let
/// another agent use it. Checked before its `jti` is recorded, so the agent it names can still
/// use it.
fn not_a_sign_off(proof: &VerifiedProof) -> Result<(), DpopFailure> {
    if proof.child_jkt.is_some() || proof.child_actor.is_some() {
        return Err(DpopError::SignOffMismatch.into());
    }
    Ok(())
}

/// Stateless server nonces (RFC 9449 §8): HMAC-SHA256 over a time bucket.
struct Nonces {
    key: hmac::Key,
    width: i64,
}

impl Nonces {
    /// Label of the nonce key derivation, so the key is used for nothing else.
    const LABEL: &'static [u8] = b"attenuo/dpop-nonce/v1";

    fn new(secret: &[u8], width_seconds: i64) -> Self {
        let derived = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, secret), Self::LABEL);
        Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, derived.as_ref()),
            width: width_seconds.max(1),
        }
    }

    fn bucket(&self, now: i64) -> i64 {
        now.div_euclid(self.width)
    }

    fn for_bucket(&self, bucket: i64) -> String {
        URL_SAFE_NO_PAD.encode(hmac::sign(&self.key, &bucket.to_be_bytes()))
    }

    /// The nonce of the current bucket.
    fn issue(&self, now: i64) -> String {
        self.for_bucket(self.bucket(now))
    }

    /// Is `nonce` the current or the previous bucket's? Compared in constant time.
    fn accepts(&self, nonce: &str, now: i64) -> bool {
        let Ok(tag) = URL_SAFE_NO_PAD.decode(nonce) else {
            return false;
        };
        let current = self.bucket(now);
        [current, current.saturating_sub(1)]
            .iter()
            .any(|b| hmac::verify(&self.key, &b.to_be_bytes(), &tag).is_ok())
    }
}

/// Middleware: with `[token] dpop_nonce = "required"`, put the current nonce in a `DPoP-Nonce`
/// header on every response to a request that sent a `DPoP` proof, and on every
/// `WWW-Authenticate: DPoP` challenge (RFC 9449 §8.1), so a client always has the nonce its
/// next proof needs.
pub async fn nonce_header(State(dpop): State<Arc<Dpop>>, req: Request, next: Next) -> Response {
    let proof_sent = req.headers().contains_key("dpop");
    let mut resp = next.run(req).await;
    let Some(nonce) = dpop.current_nonce(OffsetDateTime::now_utc()) else {
        return resp;
    };
    // Any of the challenges: the proxy's answer to a request with no token has `Bearer` first
    // and `DPoP` second (RFC 9449 §7.2).
    let challenged = resp
        .headers()
        .get_all(header::WWW_AUTHENTICATE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| v.starts_with("DPoP"));
    if proof_sent || challenged {
        if let Ok(v) = HeaderValue::from_str(&nonce) {
            resp.headers_mut().insert(DPOP_NONCE_HEADER, v);
        }
    }
    resp
}

/// The request's single `DPoP` header (RFC 9449 §4.3), or `None` when there is none.
///
/// # Errors
///
/// [`DpopFailure::Invalid`] when the request carries more than one `DPoP` header or a value that is
/// not ASCII.
pub fn header_proof(headers: &HeaderMap) -> Result<Option<&str>, DpopFailure> {
    let mut values = headers.get_all("dpop").iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(DpopFailure::Invalid("more than one DPoP header".into()));
    }
    first
        .to_str()
        .map(Some)
        .map_err(|_| DpopFailure::Invalid("DPoP header is not ASCII".into()))
}

/// Bounded one-time-use cache of proof `jti`s.
///
/// Keys are stored as 16-byte SHA-256 prefixes in buckets by expiry (a quarter of the window
/// wide), so one proof costs a few dozen bytes and expired proofs are dropped a bucket at a
/// time, without scanning. An entry may outlive its expiry by up to one bucket width, which
/// only makes the cache stricter. Full of live entries, it refuses (fail closed).
///
/// One part per tenant, by the tenant's name, each with `capacity` entries of its own: a part
/// is made at a tenant's first proof, only for a tenant whose routes were found (any other
/// `/t/{segment}/` is answered `404 tenant_unknown` before a proof is read). When a tenants
/// reload removes or disables a tenant, its part is dropped once none of its entries is live
/// (at once when none is), so the parts follow the tenants served and a tenant served again
/// within the window still refuses a replay of its earlier proofs.
///
/// A part is kept for a tenant only while it is served: the cache asks
/// ([`Dpop::watch_served`]) under its lock when a part is made, or used while it is leaving,
/// and the part of a tenant no longer served stays leaving. So a request still in flight for a
/// tenant that a reload just removed or disabled does not leave a part behind that nothing
/// drops.
struct ProofReplayCache {
    inner: Mutex<Parts>,
    capacity: usize,
    width: i64,
    /// Whether a tenant is served now; unset, every tenant is.
    served: std::sync::OnceLock<crate::tenant::ServedCheck>,
}

#[derive(Default)]
struct Parts {
    /// By tenant name.
    by_tenant: HashMap<String, Buckets>,
    /// The tenants no longer served whose part still holds live entries: each is dropped at
    /// the first use of the cache after its last entry expired.
    leaving: HashSet<String>,
}

#[derive(Default)]
struct Buckets {
    by_end: BTreeMap<i64, HashSet<[u8; 16]>>,
    len: usize,
}

impl Buckets {
    /// Drop every bucket whose entries have all expired at `now`.
    fn expire(&mut self, now: i64) {
        while let Some((&end, _)) = self.by_end.first_key_value() {
            if end > now {
                break;
            }
            if let Some(set) = self.by_end.remove(&end) {
                self.len -= set.len();
            }
        }
    }
}

impl Parts {
    /// Drop the part of each tenant in `leaving` other than `served` whose entries have all
    /// expired at `now`; `served` is served again and leaves the list.
    fn drop_expired_leaving(&mut self, served: Option<&str>, now: i64) {
        if let Some(name) = served {
            self.leaving.remove(name);
        }
        let by_tenant = &mut self.by_tenant;
        self.leaving.retain(|name| {
            let Some(b) = by_tenant.get_mut(name) else {
                return false;
            };
            b.expire(now);
            if b.len == 0 {
                by_tenant.remove(name);
                return false;
            }
            true
        });
    }
}

impl ProofReplayCache {
    fn new(capacity: usize, window_seconds: i64) -> Self {
        Self {
            inner: Mutex::new(Parts::default()),
            capacity: capacity.max(1),
            width: (window_seconds / 4).max(1),
            served: std::sync::OnceLock::new(),
        }
    }

    #[cfg(test)]
    fn use_once(&self, key: &str, until: i64, now: i64) -> Result<(), DpopFailure> {
        self.use_all_once("default", &[(key.to_owned(), until)], now)
    }

    /// Record every `(key, until)` as used in the part `part`, or none: a key already used
    /// there (or given twice) is [`DpopError::Replayed`], and a part without room for all of
    /// them is [`DpopFailure::Unavailable`].
    fn use_all_once(
        &self,
        part: &str,
        keys: &[(String, i64)],
        now: i64,
    ) -> Result<(), DpopFailure> {
        let digests: Vec<[u8; 16]> = keys.iter().map(|(k, _)| key_digest(k)).collect();
        let mut parts = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        // A part made now, or one leaving, is kept only for a tenant served now; asked under
        // the lock `retain_parts` takes, so a sweep after the tenants changed sees every part
        // made before it, and a part made after it is put with the leaving ones.
        let gone = part != attenuo_core::tenant::DEFAULT_TENANT
            && (parts.leaving.contains(part) || !parts.by_tenant.contains_key(part))
            && self.served.get().is_some_and(|served| !served(part));
        if !parts.leaving.is_empty() {
            parts.drop_expired_leaving((!gone).then_some(part), now);
        }
        if gone {
            parts.leaving.insert(part.to_owned());
        }
        let b = parts.by_tenant.entry(part.to_owned()).or_default();
        b.expire(now);
        for (i, digest) in digests.iter().enumerate() {
            if digests[..i].contains(digest) || b.by_end.values().any(|set| set.contains(digest)) {
                return Err(DpopError::Replayed.into());
            }
        }
        if b.len.saturating_add(digests.len()) > self.capacity {
            // Once per proof while the cache is full: an error line a minute per tenant, with
            // the count left out, and the rest at debug.
            static LOG: attenuo_core::log_limit::LogLimit =
                attenuo_core::log_limit::LogLimit::new(std::time::Duration::from_secs(60));
            match LOG.allow(part) {
                Some(suppressed) => tracing::error!(
                    capacity = self.capacity,
                    tenant = part,
                    suppressed,
                    "DPoP replay cache full of live proofs; refusing"
                ),
                None => tracing::debug!(
                    capacity = self.capacity,
                    tenant = part,
                    "DPoP replay cache full of live proofs; refusing"
                ),
            }
            return Err(DpopFailure::Unavailable);
        }
        for ((_, until), digest) in keys.iter().zip(digests) {
            // The bucket ends at the first multiple of `width` after `until`.
            let end = (until.div_euclid(self.width) + 1).saturating_mul(self.width);
            b.by_end.entry(end).or_default().insert(digest);
            b.len += 1;
        }
        Ok(())
    }

    /// The default tenant's part and the parts `keep` names are kept; each other part is
    /// dropped once none of its entries is live at `now` or later.
    fn retain_parts(&self, keep: &dyn Fn(&str) -> bool, now: i64) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let parts = &mut *guard;
        parts.leaving = parts
            .by_tenant
            .keys()
            .filter(|name| name.as_str() != attenuo_core::tenant::DEFAULT_TENANT && !keep(name))
            .cloned()
            .collect();
        parts.drop_expired_leaving(None, now);
    }

    #[cfg(test)]
    fn parts(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .by_tenant
            .keys()
            .cloned()
            .collect();
        names.sort();
        names
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .by_tenant
            .values()
            .map(|b| b.len)
            .sum()
    }
}

fn key_digest(key: &str) -> [u8; 16] {
    use sha2::{Digest, Sha256};
    let full = Sha256::digest(key.as_bytes());
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use attenuo_token::DpopKey;

    fn t(secs: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(secs).unwrap()
    }

    #[test]
    fn replay_cache_refuses_reuse_until_expiry_and_fails_closed_when_full() {
        let c = ProofReplayCache::new(2, 300);
        c.use_once("a", 1_300, 1_000).unwrap();
        assert_eq!(
            c.use_once("a", 1_300, 1_000),
            Err(DpopFailure::Invalid(DpopError::Replayed.to_string()))
        );
        c.use_once("b", 1_300, 1_000).unwrap();
        assert_eq!(c.use_once("c", 1_300, 1_000), Err(DpopFailure::Unavailable));
        // Once both have expired (plus at most one bucket), the slots are free again.
        c.use_once("c", 1_500, 1_400).unwrap();
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn replayed_proof_is_refused() {
        let d = Dpop::new(DpopMode::Optional, 300, 100, None);
        let key = DpopKey::generate().unwrap();
        let now = t(1_000_000);
        let url = d.expected_url(Some("127.0.0.1:8080"), "/token");
        assert_eq!(url, "http://127.0.0.1:8080/token");
        let proof = key.proof("POST", &url, None, now);
        assert!(d
            .bind_new(Some(&proof), "POST", &url, &dt(), now)
            .unwrap()
            .is_some());
        assert!(matches!(
            d.bind_new(Some(&proof), "POST", &url, &dt(), now),
            Err(DpopFailure::Invalid(_))
        ));
    }

    /// The default tenant.
    fn dt() -> attenuo_core::TenantId {
        attenuo_core::TenantId::default_tenant()
    }

    /// The tenants `alpha` and `beta` and the default tenant.
    fn tenants() -> [attenuo_core::TenantId; 3] {
        [
            attenuo_core::TenantId::parse("alpha").unwrap(),
            attenuo_core::TenantId::parse("beta").unwrap(),
            attenuo_core::TenantId::default_tenant(),
        ]
    }

    /// One tenant that fills its part of the replay cache refuses its own new proofs only:
    /// another tenant's and the default tenant's are accepted. The part is the one the caller
    /// names, whatever the URL: proofs checked against a URL under another tenant's prefix, or
    /// outside `public_url`, still fill only the caller's part. A replay is refused in its own
    /// part.
    #[test]
    fn a_full_replay_part_of_one_tenant_refuses_no_other_tenant() {
        let d = Dpop::new(
            DpopMode::Optional,
            300,
            2,
            Some("https://ob.example".into()),
        );
        let [alpha, beta, default] = tenants();
        let key = DpopKey::generate().unwrap();
        let now = t(1_000_000);
        // URLs alpha's own file could name: beta's prefix, and one outside the public URL.
        let urls = [
            d.expected_url(None, "/t/beta/ext-authz/v1/mcp/s"),
            "https://gw.example/mcp/s".to_owned(),
        ];
        let first = key.proof("POST", &urls[0], None, now);
        d.bind_new(Some(&first), "POST", &urls[0], &alpha, now)
            .unwrap();
        d.bind_new(
            Some(&key.proof("POST", &urls[1], None, now)),
            "POST",
            &urls[1],
            &alpha,
            now,
        )
        .unwrap();
        assert!(matches!(
            d.bind_new(
                Some(&key.proof("POST", &urls[1], None, now)),
                "POST",
                &urls[1],
                &alpha,
                now
            ),
            Err(DpopFailure::Unavailable)
        ));
        for (tenant, url) in [(&beta, &urls[0]), (&default, &urls[1])] {
            d.bind_new(
                Some(&key.proof("POST", url, None, now)),
                "POST",
                url,
                tenant,
                now,
            )
            .unwrap();
        }
        assert!(matches!(
            d.bind_new(Some(&first), "POST", &urls[0], &alpha, now),
            Err(DpopFailure::Invalid(_))
        ));
        assert_eq!(d.replay.parts(), ["alpha", "beta", "default"]);
    }

    /// A tenants reload drops the parts of the tenants it no longer serves, each once none of
    /// its entries is live, and keeps the default tenant's and the served ones'. A tenant served
    /// again while its entries are live still refuses a replay of its earlier proof.
    #[test]
    fn replay_parts_of_tenants_no_longer_served_are_dropped() {
        let d = Dpop::new(DpopMode::Optional, 300, 10, None);
        let key = DpopKey::generate().unwrap();
        let now = t(1_000_000);
        let url = d.expected_url(None, "/token");
        let [alpha, beta, default] = tenants();
        let mut first = None;
        for tenant in [&alpha, &beta, &default] {
            let proof = key.proof("POST", &url, None, now);
            d.bind_new(Some(&proof), "POST", &url, tenant, now).unwrap();
            first.get_or_insert(proof);
        }
        let alphas = first.unwrap();
        // Live entries: nothing is dropped yet, and `alpha`, served again, refuses its replay.
        d.drop_replay_parts_except(&|name| name == "beta", now);
        assert_eq!(d.replay.parts(), ["alpha", "beta", "default"]);
        assert!(matches!(
            d.bind_new(Some(&alphas), "POST", &url, &alpha, now),
            Err(DpopFailure::Invalid(_))
        ));
        // `alpha` not served again: its part goes at the first use after its entries expired.
        d.drop_replay_parts_except(&|name| name == "beta", now);
        let later = now + Duration::seconds(300 + 75 + 1);
        let proof = key.proof("POST", &url, None, later);
        d.bind_new(Some(&proof), "POST", &url, &default, later)
            .unwrap();
        assert_eq!(d.replay.parts(), ["beta", "default"]);
        // Expired at the reload itself: dropped at once.
        d.drop_replay_parts_except(&|_| false, later);
        assert_eq!(d.replay.parts(), ["default"]);
    }

    /// A request still in flight for a tenant that a reload just stopped serving does not
    /// leave a replay part behind: a proof it checks after the sweep is still refused when
    /// replayed, but its part stays leaving (or is made leaving) and goes once its entries
    /// expired. A tenant served now keeps the part it makes.
    #[test]
    fn a_part_used_after_the_sweep_for_a_tenant_no_longer_served_still_goes() {
        let d = Dpop::new(DpopMode::Optional, 300, 10, None);
        let served = Arc::new(Mutex::new(vec!["alpha".to_owned(), "beta".to_owned()]));
        let seen = Arc::clone(&served);
        d.watch_served(Arc::new(move |name: &str| {
            seen.lock().unwrap().iter().any(|s| s == name)
        }));
        let key = DpopKey::generate().unwrap();
        let now = t(1_000_000);
        let url = d.expected_url(None, "/token");
        let [alpha, beta, default] = tenants();
        let gamma = attenuo_core::TenantId::parse("gamma").unwrap();
        let first = key.proof("POST", &url, None, now);
        d.bind_new(Some(&first), "POST", &url, &alpha, now).unwrap();
        // `alpha` and `beta` removed; the reload's sweep finds `alpha`'s entry live.
        served.lock().unwrap().clear();
        let keep = |name: &str| served.lock().unwrap().iter().any(|s| s == name);
        d.drop_replay_parts_except(&keep, now);
        assert_eq!(d.replay.parts(), ["alpha"]);
        // Requests that were past the tenant lookup before the reload.
        let late = key.proof("POST", &url, None, now);
        d.bind_new(Some(&late), "POST", &url, &alpha, now).unwrap();
        assert!(matches!(
            d.bind_new(Some(&late), "POST", &url, &alpha, now),
            Err(DpopFailure::Invalid(_))
        ));
        let other = key.proof("POST", &url, None, now);
        d.bind_new(Some(&other), "POST", &url, &beta, now).unwrap();
        // `gamma` added and served.
        served.lock().unwrap().push("gamma".to_owned());
        let added = key.proof("POST", &url, None, now);
        d.bind_new(Some(&added), "POST", &url, &gamma, now).unwrap();
        assert_eq!(d.replay.parts(), ["alpha", "beta", "gamma"]);
        let later = now + Duration::seconds(300 + 75 + 1);
        let proof = key.proof("POST", &url, None, later);
        d.bind_new(Some(&proof), "POST", &url, &default, later)
            .unwrap();
        assert_eq!(d.replay.parts(), ["default", "gamma"]);
    }

    /// A tenant disabled, a proof of a request still in flight checked against its leaving
    /// part, then the tenant enabled again within the proof window: the same proof replayed
    /// is refused, and the part is served again (off the leaving list), so it is kept once its
    /// entries expire, as a served tenant's part is.
    #[test]
    fn a_tenant_served_again_keeps_its_part_and_refuses_a_replay_made_while_it_was_leaving() {
        let d = Dpop::new(DpopMode::Optional, 300, 10, None);
        let served = Arc::new(Mutex::new(vec!["alpha".to_owned()]));
        let seen = Arc::clone(&served);
        d.watch_served(Arc::new(move |name: &str| {
            seen.lock().unwrap().iter().any(|s| s == name)
        }));
        let leaving = |d: &Dpop| d.replay.inner.lock().unwrap().leaving.contains("alpha");
        let key = DpopKey::generate().unwrap();
        let now = t(1_000_000);
        let url = d.expected_url(None, "/token");
        let [alpha, _, default] = tenants();
        let first = key.proof("POST", &url, None, now);
        d.bind_new(Some(&first), "POST", &url, &alpha, now).unwrap();
        // Disabled: the sweep finds a live entry, so the part is leaving.
        served.lock().unwrap().clear();
        d.drop_replay_parts_except(&|name| seen_by(&served, name), now);
        assert!(leaving(&d));
        // A request past the tenant lookup before the reload checks its proof there.
        let late = key.proof("POST", &url, None, now);
        d.bind_new(Some(&late), "POST", &url, &alpha, now).unwrap();
        assert!(leaving(&d));
        // Enabled again within the window: both proofs are still refused.
        served.lock().unwrap().push("alpha".to_owned());
        d.drop_replay_parts_except(&|name| seen_by(&served, name), now);
        for proof in [&late, &first] {
            assert!(matches!(
                d.bind_new(Some(proof), "POST", &url, &alpha, now),
                Err(DpopFailure::Invalid(_))
            ));
        }
        assert!(!leaving(&d));
        // Served, its part stays once its entries expired.
        let later = now + Duration::seconds(300 + 75 + 1);
        let proof = key.proof("POST", &url, None, later);
        d.bind_new(Some(&proof), "POST", &url, &default, later)
            .unwrap();
        assert_eq!(d.replay.parts(), ["alpha", "default"]);
        // The same without a sweep at the second reload: the part's first use while served
        // takes it off the leaving list.
        let d2 = Dpop::new(DpopMode::Optional, 300, 10, None);
        let seen = Arc::clone(&served);
        d2.watch_served(Arc::new(move |name: &str| seen_by(&seen, name)));
        served.lock().unwrap().clear();
        d2.bind_new(Some(&first), "POST", &url, &alpha, now)
            .unwrap();
        assert!(leaving(&d2));
        served.lock().unwrap().push("alpha".to_owned());
        assert!(matches!(
            d2.bind_new(Some(&first), "POST", &url, &alpha, now),
            Err(DpopFailure::Invalid(_))
        ));
        assert!(!leaving(&d2));
    }

    fn seen_by(served: &Mutex<Vec<String>>, name: &str) -> bool {
        served.lock().unwrap().iter().any(|s| s == name)
    }

    #[test]
    fn presented_tokens_need_a_proof_by_their_key() {
        let d = Dpop::new(
            DpopMode::Optional,
            300,
            100,
            Some("https://ob.example/".into()),
        );
        let (key, other) = (DpopKey::generate().unwrap(), DpopKey::generate().unwrap());
        let now = t(1_000_000);
        let url = d.expected_url(Some("ignored"), "/token/renew");
        assert_eq!(url, "https://ob.example/token/renew");
        let cnf = Confirmation::jkt(key.thumbprint());
        let check = |proof: Option<&str>| {
            d.check_presented(Some(&cnf), "tok", proof, "POST", &url, &dt(), now)
        };
        assert!(matches!(check(None), Err(DpopFailure::Required(_))));
        let wrong_key = other.proof("POST", &url, Some("tok"), now);
        assert_eq!(check(Some(&wrong_key)), Err(DpopError::KeyMismatch.into()));
        assert_eq!(
            check(Some(&key.proof("POST", &url, Some("tok"), now))),
            Ok(true)
        );
        // Unbound tokens pass unless DPoP is required.
        assert_eq!(
            d.check_presented(None, "tok", None, "POST", &url, &dt(), now),
            Ok(false)
        );
        let strict = Dpop::new(DpopMode::Required, 300, 100, None);
        assert!(matches!(
            strict.check_presented(None, "tok", None, "POST", &url, &dt(), now),
            Err(DpopFailure::Required(_))
        ));
    }

    #[test]
    fn exchange_binding_rule() {
        let d = Dpop::new(DpopMode::Optional, 300, 100, None);
        let (parent, child) = (DpopKey::generate().unwrap(), DpopKey::generate().unwrap());
        let now = t(1_000_000);
        let url = d.expected_url(None, "/token");
        let cnf = Confirmation::jkt(parent.thumbprint());
        let bind = |h: Option<&str>, s: Option<&str>| {
            d.bind_exchange(Some(&cnf), "sub", "coder", h, s, &url, &dt(), now)
        };
        // No proof at all: the child cannot be unbound.
        assert!(matches!(bind(None, None), Err(DpopFailure::Required(_))));
        // Parent key, but without `ath` of the subject token.
        let no_ath = parent.proof("POST", &url, None, now);
        assert_eq!(
            bind(Some(&no_ath), None),
            Err(DpopError::AthMismatch.into())
        );
        // Parent key with `ath`: the child is bound to the same key.
        let same = parent.proof("POST", &url, Some("sub"), now);
        assert_eq!(bind(Some(&same), None), Ok(Some(cnf.clone())));
        // Another key needs the parent's sign-off, by the parent's key.
        let new_key = child.proof("POST", &url, None, now);
        assert!(matches!(
            bind(Some(&new_key), None),
            Err(DpopFailure::Required(_))
        ));
        let forged = child.sign_off(&url, "sub", child.thumbprint(), "coder", now);
        let new_key = child.proof("POST", &url, None, now);
        assert_eq!(
            bind(Some(&new_key), Some(&forged)),
            Err(DpopError::KeyMismatch.into())
        );
        // SR-40: the sign-off must name this child's key and this actor. A plain proof by the
        // parent's key, or a sign-off for another key or another agent, is refused; none of
        // the refused attempts uses up the child's header proof (SR-41).
        let other = DpopKey::generate().unwrap();
        for wrong in [
            parent.proof("POST", &url, Some("sub"), now),
            parent.sign_off(&url, "sub", other.thumbprint(), "coder", now),
            parent.sign_off(&url, "sub", child.thumbprint(), "reviewer", now),
        ] {
            assert_eq!(
                bind(Some(&new_key), Some(&wrong)),
                Err(DpopError::SignOffMismatch.into())
            );
        }
        let sign_off = parent.sign_off(&url, "sub", child.thumbprint(), "coder", now);
        assert_eq!(
            bind(Some(&new_key), Some(&sign_off)),
            Ok(Some(Confirmation::jkt(child.thumbprint())))
        );
        // Both proofs are now used.
        let fresh = child.proof("POST", &url, None, now);
        assert_eq!(
            bind(Some(&fresh), Some(&sign_off)),
            Err(DpopError::Replayed.into())
        );
        // `off` and an unbound parent: no binding; `required`: a proof is needed.
        let off = Dpop::new(DpopMode::Off, 300, 100, None);
        let p = child.proof("POST", &url, None, now);
        assert_eq!(
            off.bind_exchange(None, "sub", "coder", Some(&p), None, &url, &dt(), now),
            Ok(None)
        );
        let strict = Dpop::new(DpopMode::Required, 300, 100, None);
        assert!(matches!(
            strict.bind_exchange(None, "sub", "coder", None, None, &url, &dt(), now),
            Err(DpopFailure::Required(_))
        ));
    }

    /// SR-41: proofs by the wrong key never reach the replay cache, so a stolen bound token
    /// cannot be used to fill it and lock out the key's holder.
    #[test]
    fn wrong_key_proofs_do_not_fill_the_replay_cache() {
        let d = Dpop::new(DpopMode::Optional, 300, 1, None);
        let (key, thief) = (DpopKey::generate().unwrap(), DpopKey::generate().unwrap());
        let now = t(1_000_000);
        let url = d.expected_url(None, "/mcp/github");
        let cnf = Confirmation::jkt(key.thumbprint());
        for _ in 0..5 {
            let p = thief.proof("POST", &url, Some("tok"), now);
            assert_eq!(
                d.check_presented(Some(&cnf), "tok", Some(&p), "POST", &url, &dt(), now),
                Err(DpopError::KeyMismatch.into())
            );
        }
        assert_eq!(d.replay.len(), 0);
        let p = key.proof("POST", &url, Some("tok"), now);
        assert_eq!(
            d.check_presented(Some(&cnf), "tok", Some(&p), "POST", &url, &dt(), now),
            Ok(true)
        );
    }

    fn nonced(width: u64) -> Dpop {
        Dpop::new(DpopMode::Optional, width, 100, None)
            .with_nonce(DpopNonceMode::Required, b"issuer key material")
    }

    #[test]
    fn nonce_buckets_roll_over_and_the_previous_one_is_accepted() {
        let d = nonced(300);
        let n = |secs| d.current_nonce(t(secs)).unwrap();
        // One nonce per 300-second bucket.
        assert_eq!(n(1_000_200), n(1_000_499));
        assert_ne!(n(1_000_499), n(1_000_500));
        let nonces = d.nonces.as_ref().unwrap();
        let issued = n(1_000_200); // bucket [1_000_200, 1_000_500)
        assert!(nonces.accepts(&issued, 1_000_499));
        // The next bucket still takes it, the one after does not.
        assert!(nonces.accepts(&issued, 1_000_500));
        assert!(nonces.accepts(&issued, 1_000_799));
        assert!(!nonces.accepts(&issued, 1_000_800));
        // A nonce of a bucket that has not started yet is not accepted either.
        assert!(!nonces.accepts(&n(1_000_500), 1_000_499));
        // The key is the server's: another key's nonces are refused.
        let other = Dpop::new(DpopMode::Optional, 300, 100, None)
            .with_nonce(DpopNonceMode::Required, b"another key");
        assert!(!nonces.accepts(&other.current_nonce(t(1_000_200)).unwrap(), 1_000_200));
        assert!(!nonces.accepts("not base64url!", 1_000_200));
        assert!(!nonces.accepts("", 1_000_200));
    }

    #[test]
    fn proofs_need_a_current_nonce_when_required() {
        let d = nonced(300);
        let key = DpopKey::generate().unwrap();
        let now = t(1_000_000);
        let url = d.expected_url(None, "/token");
        let current = d.current_nonce(now).unwrap();
        let bind = |p: &str| d.bind_new(Some(p), "POST", &url, &dt(), now);
        // Missing.
        assert!(matches!(
            bind(&key.proof("POST", &url, None, now)),
            Err(DpopFailure::UseNonce(_))
        ));
        // Wrong, and stale (two buckets old).
        for wrong in ["bm9wZQ".to_string(), d.current_nonce(t(999_000)).unwrap()] {
            let p = key.proof_with_nonce("POST", &url, None, Some(&wrong), now);
            assert!(matches!(bind(&p), Err(DpopFailure::UseNonce(_))));
        }
        // A bad proof is still `invalid_dpop_proof`, nonce or not.
        let wrong_url = key.proof_with_nonce("POST", "http://localhost/x", None, None, now);
        assert!(matches!(bind(&wrong_url), Err(DpopFailure::Invalid(_))));
        // Refused proofs did not use up a replay slot; the right nonce is accepted.
        assert_eq!(d.replay.len(), 0);
        let good = key.proof_with_nonce("POST", &url, None, Some(&current), now);
        assert!(bind(&good).unwrap().is_some());
        // The same holds for a presented bound token.
        let cnf = Confirmation::jkt(key.thumbprint());
        let mcp = d.expected_url(None, "/mcp/github");
        let without = key.proof("POST", &mcp, Some("tok"), now);
        assert!(matches!(
            d.check_presented(Some(&cnf), "tok", Some(&without), "POST", &mcp, &dt(), now),
            Err(DpopFailure::UseNonce(_))
        ));
        let with = key.proof_with_nonce("POST", &mcp, Some("tok"), Some(&current), now);
        assert_eq!(
            d.check_presented(Some(&cnf), "tok", Some(&with), "POST", &mcp, &dt(), now),
            Ok(true)
        );
        // The failure maps to 401 `use_dpop_nonce` and the matching proxy reason.
        let api: ApiError = DpopFailure::UseNonce("x".into()).into();
        assert_eq!(api.status, StatusCode::UNAUTHORIZED);
        assert_eq!(api.code, USE_NONCE);
        let auth: AuthError = DpopFailure::UseNonce("x".into()).into();
        assert_eq!(auth.reason(), "use_dpop_nonce");
        assert!(auth
            .challenge()
            .starts_with("DPoP error=\"use_dpop_nonce\""));
    }

    #[test]
    fn exchange_sign_off_needs_no_nonce() {
        let d = nonced(300);
        let (parent, child) = (DpopKey::generate().unwrap(), DpopKey::generate().unwrap());
        let now = t(1_000_000);
        let url = d.expected_url(None, "/token");
        let nonce = d.current_nonce(now).unwrap();
        let cnf = Confirmation::jkt(parent.thumbprint());
        let header = child.proof_with_nonce("POST", &url, None, Some(&nonce), now);
        let sign_off = parent.sign_off(&url, "sub", child.thumbprint(), "coder", now);
        assert_eq!(
            d.bind_exchange(
                Some(&cnf),
                "sub",
                "coder",
                Some(&header),
                Some(&sign_off),
                &url,
                &dt(),
                now
            ),
            Ok(Some(Confirmation::jkt(child.thumbprint())))
        );
    }

    /// A sign-off is a valid proof by the parent's key that covers the subject token. Sent as
    /// the `DPoP` header, it must not let an agent it does not name exchange with it.
    #[test]
    fn a_sign_off_is_not_a_header_proof() {
        let d = Dpop::new(DpopMode::Optional, 300, 100, None);
        let (parent, child) = (DpopKey::generate().unwrap(), DpopKey::generate().unwrap());
        let now = t(1_000_000);
        let url = d.expected_url(None, "/token");
        let cnf = Confirmation::jkt(parent.thumbprint());
        let sign_off = parent.sign_off(&url, "sub", child.thumbprint(), "coder", now);
        assert_eq!(
            d.bind_exchange(
                Some(&cnf),
                "sub",
                "other",
                Some(&sign_off),
                None,
                &url,
                &dt(),
                now
            ),
            Err(DpopError::SignOffMismatch.into())
        );
        // Refused before its `jti` is recorded: the agent it names can still use it.
        let header = child.proof("POST", &url, None, now);
        assert_eq!(
            d.bind_exchange(
                Some(&cnf),
                "sub",
                "coder",
                Some(&header),
                Some(&sign_off),
                &url,
                &dt(),
                now
            ),
            Ok(Some(Confirmation::jkt(child.thumbprint())))
        );
    }

    #[test]
    fn nonce_is_ignored_when_off() {
        let d = Dpop::new(DpopMode::Optional, 300, 100, None)
            .with_nonce(DpopNonceMode::Off, b"issuer key material");
        assert_eq!(d.current_nonce(t(1_000_000)), None);
        let key = DpopKey::generate().unwrap();
        let now = t(1_000_000);
        let url = d.expected_url(None, "/token");
        for nonce in [None, Some("anything at all")] {
            let p = key.proof_with_nonce("POST", &url, None, nonce, now);
            assert!(d
                .bind_new(Some(&p), "POST", &url, &dt(), now)
                .unwrap()
                .is_some());
        }
    }

    /// A marker kept in memory for the restart fence tests: `fail` makes every write fail.
    struct Marker {
        stored: Arc<Mutex<Option<i64>>>,
        fail: Arc<std::sync::atomic::AtomicBool>,
    }

    impl Marker {
        fn new(previous: Option<i64>) -> Self {
            Self {
                stored: Arc::new(Mutex::new(previous)),
                fail: Arc::default(),
            }
        }

        fn stored(&self) -> Option<i64> {
            *self.stored.lock().unwrap()
        }

        fn write(&self) -> MarkerWrite {
            let (stored, fail) = (self.stored.clone(), self.fail.clone());
            Box::new(move |until| {
                if fail.load(Ordering::SeqCst) {
                    return Err("disk full".into());
                }
                let mut s = stored.lock().unwrap();
                let v = s.map_or(until, |old| old.max(until));
                *s = Some(v);
                Ok(v)
            })
        }
    }

    /// A checker (max age 300, future skew 10) started at `start` on a database whose previous
    /// marker is `previous`, as `AppState` builds it: the marker is read, then written.
    fn fenced(previous: Option<i64>, start: i64) -> (Dpop, Marker) {
        let marker = Marker::new(previous);
        let d = Dpop::new(DpopMode::Optional, 300, 100, None).with_future_skew(10);
        let live = Liveness::start(marker.write(), d.future_skew_seconds(), start).unwrap();
        (d.with_restart_fence(previous, Arc::new(live)), marker)
    }

    #[test]
    fn the_liveness_marker_covers_every_iat_this_process_may_accept() {
        let (d, marker) = fenced(None, 1_000_000);
        // Written at start: accept until start + 10, and every such proof has iat <= that + 10.
        assert_eq!(marker.stored(), Some(1_000_020));
        let live = d.liveness.clone().unwrap();
        assert_eq!(live.alive_until(), 1_000_010);
        live.extend(1_000_005).unwrap();
        assert_eq!(
            (marker.stored(), live.alive_until()),
            (Some(1_000_025), 1_000_015)
        );
        // A clock that goes back never lowers either.
        live.extend(999_000).unwrap();
        assert_eq!(
            (marker.stored(), live.alive_until()),
            (Some(1_000_025), 1_000_015)
        );
    }

    /// The fence refuses exactly `iat <= previous marker`, after the other checks and before
    /// the `jti` is stored.
    #[test]
    fn restart_fence_refuses_proofs_from_before_the_restart() {
        let marker = 1_000_020; // the previous process accepted proofs until 1_000_010
        let (d, _) = fenced(Some(marker), 1_000_012);
        let key = DpopKey::generate().unwrap();
        let url = d.expected_url(None, "/token");
        let now = t(1_000_015);
        let bind = |iat: i64| {
            d.bind_new(
                Some(&key.proof("POST", &url, None, t(iat))),
                "POST",
                &url,
                &dt(),
                now,
            )
        };
        let before = DpopFailure::Invalid(DpopError::BeforeRestart.to_string());
        // Before the start, at the start, and up to the marker: refused.
        for iat in [999_990, 1_000_012, 1_000_015, marker] {
            assert_eq!(bind(iat), Err(before.clone()), "iat {iat}");
        }
        assert_eq!(d.replay.len(), 0, "a fenced proof takes no replay slot");
        // The same proof again is fenced again, not a replay: its `jti` was not stored.
        let p = key.proof("POST", &url, None, t(marker));
        assert_eq!(
            d.bind_new(Some(&p), "POST", &url, &dt(), now),
            Err(before.clone())
        );
        assert_eq!(
            d.bind_new(Some(&p), "POST", &url, &dt(), now),
            Err(before.clone())
        );
        assert_eq!(d.replay.len(), 0);
        // Just after the marker: accepted (within the 10 s future skew of `now`).
        assert!(bind(marker + 1).unwrap().is_some());
        assert_eq!(d.replay.len(), 1);
        // A bad proof is still refused for what is wrong with it first.
        let wrong_url = key.proof("POST", "http://localhost/x", None, t(marker));
        assert_eq!(
            d.bind_new(Some(&wrong_url), "POST", &url, &dt(), now),
            Err(DpopError::UrlMismatch.into())
        );
        // The same holds for a presented bound token and for an exchange sign-off.
        let cnf = Confirmation::jkt(key.thumbprint());
        let old = key.proof("POST", &url, Some("tok"), t(marker));
        assert_eq!(
            d.check_presented(Some(&cnf), "tok", Some(&old), "POST", &url, &dt(), now),
            Err(before.clone())
        );
        let child = DpopKey::generate().unwrap();
        let header = child.proof("POST", &url, None, t(marker + 2));
        let sign_off = key.sign_off(&url, "tok", child.thumbprint(), "coder", t(marker));
        assert_eq!(
            d.bind_exchange(
                Some(&cnf),
                "tok",
                "coder",
                Some(&header),
                Some(&sign_off),
                &url,
                &dt(),
                now
            ),
            Err(before.clone())
        );
        assert_eq!(
            d.check_header_first(Some(&key.proof("POST", &url, None, t(marker))), &url, now),
            Err(before)
        );
    }

    /// A sign-off is refused as the header before a client assertion is spent, as a new
    /// token's header proof, and as the proof of a presented token, and stays usable for the
    /// exchange it names.
    #[test]
    fn a_sign_off_is_refused_wherever_a_request_proof_is_taken() {
        let d = Dpop::new(DpopMode::Optional, 300, 100, None);
        let (parent, child) = (DpopKey::generate().unwrap(), DpopKey::generate().unwrap());
        let now = t(1_000_000);
        let url = d.expected_url(None, "/token");
        let sign_off = parent.sign_off(&url, "sub", child.thumbprint(), "coder", now);
        let refused = Err(DpopError::SignOffMismatch.into());
        assert_eq!(d.check_header_first(Some(&sign_off), &url, now), refused);
        assert_eq!(
            d.verify(&sign_off, "POST", &url, Some("sub"), &dt(), now)
                .map(|_| ()),
            refused
        );
        assert_eq!(
            d.bind_new(Some(&sign_off), "POST", &url, &dt(), now),
            refused.clone().map(|()| None)
        );
        let cnf = Confirmation::jkt(parent.thumbprint());
        assert_eq!(
            d.check_presented(Some(&cnf), "sub", Some(&sign_off), "POST", &url, &dt(), now),
            refused.map(|()| false)
        );
        let header = child.proof("POST", &url, None, now);
        assert_eq!(
            d.bind_exchange(
                Some(&cnf),
                "sub",
                "coder",
                Some(&header),
                Some(&sign_off),
                &url,
                &dt(),
                now
            ),
            Ok(Some(Confirmation::jkt(child.thumbprint())))
        );
    }

    /// Once the clock is past the marker plus the past allowance, every proof the fence would
    /// refuse is too old anyway: the fence changes nothing.
    #[test]
    fn restart_fence_is_inert_after_its_window() {
        let marker = 1_000_020;
        let (d, _) = fenced(Some(marker), 1_000_012);
        let key = DpopKey::generate().unwrap();
        let url = d.expected_url(None, "/token");
        let now = marker + 300 + 1;
        d.liveness.as_ref().unwrap().extend(now).unwrap();
        for iat in [marker - 5, marker] {
            let p = key.proof("POST", &url, None, t(iat));
            assert_eq!(
                d.bind_new(Some(&p), "POST", &url, &dt(), t(now)),
                Err(DpopError::Stale.into()),
                "iat {iat}"
            );
        }
        let fresh = key.proof("POST", &url, None, t(now));
        assert!(d
            .bind_new(Some(&fresh), "POST", &url, &dt(), t(now))
            .unwrap()
            .is_some());
    }

    /// A node on Postgres (plan PR 7b-2b): it starts with no marker of its own and accepts no
    /// proof; each takeover raises the fence to the marker the last leader left (never lowers
    /// it) and writes its own marker, after which a proof past the fence is accepted.
    #[test]
    fn a_takeover_raises_the_fence_and_accepts_only_after_its_own_write() {
        let marker = Marker::new(None);
        let d = Dpop::new(DpopMode::Optional, 300, 100, None).with_future_skew(10);
        let live = Arc::new(Liveness::unwritten(marker.write(), d.future_skew_seconds()));
        let d = d.with_restart_fence(None, live.clone());
        let key = DpopKey::generate().unwrap();
        let url = d.expected_url(None, "/token");
        let bind = |iat: i64, now: i64| {
            d.bind_new(
                Some(&key.proof("POST", &url, None, t(iat))),
                "POST",
                &url,
                &dt(),
                t(now),
            )
        };
        // Not written yet: no proof (503 dpop_liveness_stale), and no marker on disk.
        assert_eq!(bind(1_000_000, 1_000_000), Err(DpopFailure::LivenessStale));
        assert_eq!((d.fence(), marker.stored()), (None, None));
        // The takeover: the last leader's marker, then this node's write.
        d.raise_fence(1_000_020);
        live.extend(1_000_012).unwrap();
        // Its own text: this node did not restart, it took over.
        let before = DpopFailure::Invalid(BEFORE_TAKEOVER.to_owned());
        assert_eq!(bind(1_000_020, 1_000_015), Err(before.clone()));
        assert!(bind(1_000_021, 1_000_015).unwrap().is_some());
        // A later takeover with an older marker (it cannot be, but) never lowers the fence.
        d.raise_fence(1_000_000);
        assert_eq!(d.fence(), Some(1_000_020));
        assert_eq!(bind(1_000_019, 1_000_015), Err(before));
    }

    /// No marker (a new database): nothing is fenced, even a proof made before the start.
    #[test]
    fn no_previous_marker_no_fence() {
        let (d, marker) = fenced(None, 1_000_000);
        let key = DpopKey::generate().unwrap();
        let url = d.expected_url(None, "/token");
        let p = key.proof("POST", &url, None, t(999_990));
        assert!(d
            .bind_new(Some(&p), "POST", &url, &dt(), t(1_000_000))
            .unwrap()
            .is_some());
        assert_eq!(marker.stored(), Some(1_000_020));
    }

    /// A marker behind the clock stops the server from accepting proofs (503
    /// `dpop_liveness_stale`, `Retry-After: 1`) instead of accepting past what is on disk. The
    /// request does not write: only the heartbeat does. A failed write changes nothing.
    #[test]
    fn a_stale_liveness_marker_refuses_proofs() {
        let (d, marker) = fenced(None, 1_000_000);
        let live = d.liveness.clone().unwrap();
        let key = DpopKey::generate().unwrap();
        let url = d.expected_url(None, "/token");
        let bind = |now: i64| {
            let p = key.proof("POST", &url, None, t(now));
            d.bind_new(Some(&p), "POST", &url, &dt(), t(now))
        };
        // Still covered by the last write (alive until 1_000_010): accepted.
        assert!(bind(1_000_010).unwrap().is_some());
        // Past it: refused, nothing stored, and the request wrote nothing.
        assert_eq!(bind(1_000_011), Err(DpopFailure::LivenessStale));
        assert_eq!(d.replay.len(), 1);
        assert_eq!(marker.stored(), Some(1_000_020));
        assert_eq!(live.alive_until(), 1_000_010);
        // `check_header_first`, which runs before a client assertion is spent, refuses too.
        let p = key.proof("POST", &url, None, t(1_000_011));
        assert_eq!(
            d.check_header_first(Some(&p), &url, t(1_000_011)),
            Err(DpopFailure::LivenessStale)
        );
        // A failed heartbeat write leaves the stored marker and `alive_until` as they were.
        marker.fail.store(true, Ordering::SeqCst);
        assert!(live.extend(1_000_100).is_err());
        assert_eq!(marker.stored(), Some(1_000_020));
        assert_eq!(live.alive_until(), 1_000_010);
        assert_eq!(bind(1_000_100), Err(DpopFailure::LivenessStale));
        // The heartbeat writes again: accepted.
        marker.fail.store(false, Ordering::SeqCst);
        live.extend(1_000_100).unwrap();
        assert_eq!(marker.stored(), Some(1_000_120));
        assert!(bind(1_000_100).unwrap().is_some());
        // The 503 forms.
        let api: ApiError = DpopFailure::LivenessStale.into();
        assert_eq!(api.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(api.code, "temporarily_unavailable");
        assert_eq!(api.retry_after, Some(1));
        let auth: AuthError = DpopFailure::LivenessStale.into();
        assert_eq!(auth.reason(), DPOP_LIVENESS_STALE);
        assert!(matches!(auth, AuthError::UnavailableFor { seconds: 1, .. }));
    }

    /// Wait (at most 5 s) until `cond` holds.
    fn eventually(what: &str, cond: impl Fn() -> bool) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !cond() {
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for {what}"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    /// The real heartbeat thread, with a short period: it moves the marker as the clock moves,
    /// a request that finds the marker behind wakes it, and once it is dropped nothing writes
    /// and no proof is accepted.
    #[test]
    fn the_heartbeat_keeps_the_marker_ahead_and_stops_on_drop() {
        let clock = attenuo_core::ManualClock::new();
        let now = || attenuo_core::Clock::now_utc(&*clock).unix_timestamp();
        let marker = Marker::new(None);
        let live = Arc::new(Liveness::start(marker.write(), 10, now()).unwrap());
        let first = live.alive_until();
        // A long period: only a wake makes it write soon.
        let beat = LivenessHeartbeat::spawn(
            live.clone(),
            clock.clone(),
            std::time::Duration::from_secs(3600),
            None,
        )
        .unwrap();
        clock.advance(std::time::Duration::from_secs(60));
        assert!(
            !live.admits(now()),
            "behind the clock: refused, and the heartbeat woken"
        );
        eventually("the woken heartbeat to write", || {
            live.alive_until() > first
        });
        assert!(live.admits(now()));
        assert!(marker.stored().unwrap() >= now() + LIVENESS_LEAD_SECONDS);
        drop(beat);
        // Closed: no write, no accepted proof, through every holder of the marker.
        let stored = marker.stored();
        assert!(!live.admits(now()));
        assert!(live.extend(now() + 100).is_err());
        assert_eq!(marker.stored(), stored);

        // A short period moves the marker without any request.
        let marker = Marker::new(None);
        let live = Arc::new(Liveness::start(marker.write(), 10, now()).unwrap());
        let first = live.alive_until();
        let _beat = LivenessHeartbeat::spawn(
            live.clone(),
            clock.clone(),
            std::time::Duration::from_millis(10),
            None,
        )
        .unwrap();
        clock.advance(std::time::Duration::from_secs(30));
        eventually("a periodic write", || live.alive_until() >= first + 30);
    }

    /// A gated heartbeat (a node on Postgres, plan PR 7b-2b) writes only while the node
    /// serves, and each write runs under the term served, so a store that fences by term
    /// refuses a write of a node that no longer leads.
    #[test]
    fn a_gated_heartbeat_writes_only_under_the_term_served() {
        let clock = attenuo_core::ManualClock::new();
        let scopes: Arc<Mutex<Vec<Option<crate::cluster::Scope>>>> = Arc::default();
        let seen = scopes.clone();
        let write: MarkerWrite = Box::new(move |until| {
            seen.lock().unwrap().push(crate::cluster::Scope::current());
            Ok(until)
        });
        let live = Arc::new(Liveness::unwritten(write, 10));
        let l = Arc::new(crate::cluster::Leadership::manual(Some(2)));
        let gate = crate::cluster::Workers::of(&l);
        let _beat = LivenessHeartbeat::spawn(
            live.clone(),
            clock.clone(),
            std::time::Duration::from_millis(1),
            Some(gate.clone()),
        )
        .unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(l.ensure_ready());
        let served = gate.scope().expect("serves");
        eventually("writes in the term", || scopes.lock().unwrap().len() >= 3);
        let got = scopes.lock().unwrap().clone();
        assert!(
            got.iter().all(|s| *s == Some(served)),
            "every write under the term served: {got:?}"
        );
    }

    /// A failing write is retried soon (not after a whole period) and the marker is written
    /// again once the write works.
    #[test]
    fn the_heartbeat_retries_a_failed_write_promptly() {
        let clock = attenuo_core::ManualClock::new();
        let now = || attenuo_core::Clock::now_utc(&*clock).unix_timestamp();
        let marker = Marker::new(None);
        let live = Arc::new(Liveness::start(marker.write(), 10, now()).unwrap());
        let _beat = LivenessHeartbeat::spawn(
            live.clone(),
            clock.clone(),
            std::time::Duration::from_secs(3600),
            None,
        )
        .unwrap();
        marker.fail.store(true, Ordering::SeqCst);
        clock.advance(std::time::Duration::from_secs(60));
        assert!(!live.admits(now()));
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(!live.admits(now()), "the write fails");
        marker.fail.store(false, Ordering::SeqCst);
        eventually("the retry", || live.admits(now()));
    }

    /// With server nonces, a nonce from before the restart is still good (nonces are
    /// stateless), but the fence still refuses the old proof; a new proof with that nonce
    /// works once past the marker.
    #[test]
    fn restart_fence_with_nonces() {
        let marker = 1_000_020;
        let key = DpopKey::generate().unwrap();
        let mk = |previous| {
            Dpop::new(DpopMode::Optional, 300, 100, None)
                .with_nonce(DpopNonceMode::Required, b"issuer key material")
                .with_restart_fence(
                    previous,
                    Arc::new(
                        Liveness::start(Marker::new(previous).write(), 10, 1_000_012).unwrap(),
                    ),
                )
        };
        let before = mk(None);
        let url = before.expected_url(None, "/mcp/github");
        let nonce = before.current_nonce(t(1_000_005)).unwrap();
        let cnf = Confirmation::jkt(key.thumbprint());
        let old = key.proof_with_nonce("POST", &url, Some("tok"), Some(&nonce), t(1_000_005));
        let after = mk(Some(marker));
        let now = t(1_000_015);
        assert_eq!(
            after.check_presented(Some(&cnf), "tok", Some(&old), "POST", &url, &dt(), now),
            Err(DpopError::BeforeRestart.into())
        );
        let fresh = key.proof_with_nonce("POST", &url, Some("tok"), Some(&nonce), t(marker + 1));
        assert_eq!(
            after.check_presented(Some(&cnf), "tok", Some(&fresh), "POST", &url, &dt(), now),
            Ok(true)
        );
    }

    /// SR-42: without `public_url`, only a loopback `Host` goes into the expected `htu`.
    #[test]
    fn htu_takes_only_a_loopback_host() {
        let d = Dpop::new(DpopMode::Optional, 300, 10, None);
        for host in ["127.0.0.1:8080", "localhost", "[::1]:9"] {
            assert_eq!(
                d.expected_url(Some(host), "/token"),
                format!("http://{host}/token")
            );
        }
        for host in ["evil.example", "attenuo.example.com:443", "127.0.0.1.evil"] {
            assert_eq!(
                d.expected_url(Some(host), "/token"),
                "http://localhost/token"
            );
        }
    }
}
